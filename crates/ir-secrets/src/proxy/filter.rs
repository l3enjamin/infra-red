use super::ProxySecretBinding;
use super::policy::domain_matches_pattern;
use zeroize::Zeroizing;

/// Error returned when a stream contains a secret placeholder aimed at an unauthorized host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretLeakBlocked {
    pub host: String,
    pub placeholder: String,
}

impl std::fmt::Display for SecretLeakBlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "blocked egress of placeholder `{}` to disallowed host `{}`",
            self.placeholder, self.host
        )
    }
}

impl std::error::Error for SecretLeakBlocked {}

#[derive(Clone)]
struct CompiledBinding {
    placeholder: Vec<u8>,
    placeholder_str: String,
    secret: Zeroizing<Vec<u8>>,
    allowed_for_target: bool,
}

/// Sliding-window byte-stream filter that swaps secret placeholders across arbitrary chunk
/// boundaries on allowlisted domains and fails closed before emitting leaked placeholders.
pub struct PlaceholderStreamFilter {
    target_host: String,
    bindings: Vec<CompiledBinding>,
    buf: Zeroizing<Vec<u8>>,
    max_placeholder_len: usize,
}

impl PlaceholderStreamFilter {
    /// Creates a stream filter bound to a specific destination host.
    pub fn new(
        target_host: impl Into<String>,
        target_is_domain: bool,
        bindings: &[ProxySecretBinding],
    ) -> Self {
        let host = target_host.into();
        let mut compiled = Vec::with_capacity(bindings.len());
        let mut max_len = 0usize;

        for b in bindings {
            let ph_bytes = b.placeholder.as_bytes().to_vec();
            max_len = max_len.max(ph_bytes.len());
            let allowed_for_target = target_is_domain
                && b.allowed_domains
                    .iter()
                    .any(|pat| domain_matches_pattern(&host, pat));
            compiled.push(CompiledBinding {
                placeholder: ph_bytes,
                placeholder_str: b.placeholder.clone(),
                secret: Zeroizing::new(b.secret.as_bytes().to_vec()),
                allowed_for_target,
            });
        }

        // Longest placeholder first so overlapping prefixes resolve deterministically.
        compiled.sort_by_key(|a| std::cmp::Reverse(a.placeholder.len()));

        Self {
            target_host: host,
            bindings: compiled,
            buf: Zeroizing::new(Vec::new()),
            max_placeholder_len: max_len,
        }
    }

    /// Feeds the next chunk of client bytes, emitting only bytes guaranteed not to contain a
    /// partial or blocked placeholder.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecretLeakBlocked> {
        if self.bindings.is_empty() {
            return Ok(Zeroizing::new(chunk.to_vec()));
        }

        self.buf.extend_from_slice(chunk);
        self.drain_ready(false)
    }

    /// Flushes all remaining buffered bytes at EOF, checking trailing bytes for exact matches.
    pub fn finish(&mut self) -> Result<Zeroizing<Vec<u8>>, SecretLeakBlocked> {
        if self.bindings.is_empty() {
            let out = Zeroizing::new(std::mem::take(&mut *self.buf));
            return Ok(out);
        }
        self.drain_ready(true)
    }

    fn drain_ready(&mut self, eof: bool) -> Result<Zeroizing<Vec<u8>>, SecretLeakBlocked> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.buf.len()));

        loop {
            // Find the earliest match position across all bindings (longest placeholder wins ties).
            let mut best: Option<(usize, usize)> = None;
            for (idx, b) in self.bindings.iter().enumerate() {
                if b.placeholder.is_empty() {
                    continue;
                }
                if let Some(pos) = find_subslice(&self.buf, &b.placeholder) {
                    match best {
                        None => best = Some((pos, idx)),
                        Some((best_pos, _)) if pos < best_pos => best = Some((pos, idx)),
                        _ => {}
                    }
                }
            }

            if let Some((pos, idx)) = best {
                if !eof {
                    let best_len = self.bindings[idx].placeholder.len();
                    let mut earliest_hold: Option<usize> = None;
                    for p in 0..=pos {
                        let suffix = &self.buf[p..];
                        let shadowed = self.bindings.iter().any(|other| {
                            other.placeholder.len() > suffix.len()
                                && (p < pos || other.placeholder.len() > best_len)
                                && other.placeholder.starts_with(suffix)
                        });
                        if shadowed {
                            earliest_hold = Some(p);
                            break;
                        }
                    }
                    if let Some(hold_from) = earliest_hold {
                        if hold_from > 0 {
                            out.extend_from_slice(&self.buf[..hold_from]);
                            self.buf.drain(..hold_from);
                        }
                        break;
                    }
                }

                let binding = &self.bindings[idx];
                if !binding.allowed_for_target {
                    let placeholder = binding.placeholder_str.clone();
                    self.buf.clear();
                    out.clear();
                    return Err(SecretLeakBlocked {
                        host: self.target_host.clone(),
                        placeholder,
                    });
                }

                out.extend_from_slice(&self.buf[..pos]);
                out.extend_from_slice(&binding.secret);
                self.buf.drain(..pos + binding.placeholder.len());
                continue;
            }

            // No full placeholder remains in `self.buf`.
            if eof {
                out.extend_from_slice(&self.buf);
                self.buf.clear();
            } else if !self.buf.is_empty() && self.max_placeholder_len > 1 {
                let hold_len = longest_proper_prefix_suffix(&self.buf, &self.bindings);
                let emit_len = self.buf.len().saturating_sub(hold_len);
                if emit_len > 0 {
                    out.extend_from_slice(&self.buf[..emit_len]);
                    self.buf.drain(..emit_len);
                }
            } else {
                out.extend_from_slice(&self.buf);
                self.buf.clear();
            }
            break;
        }

        Ok(out)
    }
}

/// Sliding-window byte-stream filter for `upstream -> client` responses that maps any echoed
/// real secret values back to their opaque placeholders so upstream servers cannot reflect
/// credentials into the sandboxed process.
pub struct ReverseSecretRedactor {
    pairs: Vec<(Zeroizing<Vec<u8>>, Vec<u8>)>,
    buf: Zeroizing<Vec<u8>>,
    max_secret_len: usize,
}

impl ReverseSecretRedactor {
    /// Creates a reverse redactor for all non-empty secrets in `bindings`.
    pub fn new(bindings: &[ProxySecretBinding]) -> Self {
        let mut pairs: Vec<(Zeroizing<Vec<u8>>, Vec<u8>)> = bindings
            .iter()
            .filter(|b| !b.secret.is_empty())
            .map(|b| {
                (
                    Zeroizing::new(b.secret.as_bytes().to_vec()),
                    b.placeholder.as_bytes().to_vec(),
                )
            })
            .collect();
        // Longest secret first so overlapping secrets resolve deterministically.
        pairs.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        let max_secret_len = pairs.iter().map(|(s, _)| s.len()).max().unwrap_or(0);
        Self {
            pairs,
            buf: Zeroizing::new(Vec::new()),
            max_secret_len,
        }
    }

    /// Scans `chunk` from upstream and emits bytes with any real secrets replaced by their
    /// placeholders.
    pub fn push(&mut self, chunk: &[u8]) -> Zeroizing<Vec<u8>> {
        if self.pairs.is_empty() {
            return Zeroizing::new(chunk.to_vec());
        }
        self.buf.extend_from_slice(chunk);
        self.drain_ready(false)
    }

    /// Flushes remaining buffered bytes at EOF.
    pub fn finish(&mut self) -> Zeroizing<Vec<u8>> {
        if self.pairs.is_empty() {
            return Zeroizing::new(std::mem::take(&mut *self.buf));
        }
        self.drain_ready(true)
    }

    fn drain_ready(&mut self, eof: bool) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.buf.len()));

        loop {
            let mut best: Option<(usize, usize)> = None;
            for (idx, (secret, _)) in self.pairs.iter().enumerate() {
                if let Some(pos) = find_subslice(&self.buf, secret) {
                    match best {
                        None => best = Some((pos, idx)),
                        Some((best_pos, _)) if pos < best_pos => best = Some((pos, idx)),
                        _ => {}
                    }
                }
            }

            if let Some((pos, idx)) = best {
                if !eof {
                    let best_len = self.pairs[idx].0.len();
                    let mut earliest_hold: Option<usize> = None;
                    for p in 0..=pos {
                        let suffix = &self.buf[p..];
                        let shadowed = self.pairs.iter().any(|(other_secret, _)| {
                            other_secret.len() > suffix.len()
                                && (p < pos || other_secret.len() > best_len)
                                && other_secret.starts_with(suffix)
                        });
                        if shadowed {
                            earliest_hold = Some(p);
                            break;
                        }
                    }
                    if let Some(hold_from) = earliest_hold {
                        if hold_from > 0 {
                            out.extend_from_slice(&self.buf[..hold_from]);
                            self.buf.drain(..hold_from);
                        }
                        break;
                    }
                }

                let (secret, placeholder) = &self.pairs[idx];
                out.extend_from_slice(&self.buf[..pos]);
                out.extend_from_slice(placeholder);
                self.buf.drain(..pos + secret.len());
                continue;
            }

            if eof {
                out.extend_from_slice(&self.buf);
                self.buf.clear();
            } else if !self.buf.is_empty() && self.max_secret_len > 1 {
                let mut hold_len = 0usize;
                for (secret, _) in &self.pairs {
                    let slen = secret.len();
                    if slen <= 1 {
                        continue;
                    }
                    let max_candidate = (slen - 1).min(self.buf.len());
                    for len in (1..=max_candidate).rev() {
                        if len <= hold_len {
                            break;
                        }
                        if self.buf.ends_with(&secret[..len]) {
                            hold_len = len;
                            break;
                        }
                    }
                }
                let emit_len = self.buf.len().saturating_sub(hold_len);
                if emit_len > 0 {
                    out.extend_from_slice(&self.buf[..emit_len]);
                    self.buf.drain(..emit_len);
                }
            } else {
                out.extend_from_slice(&self.buf);
                self.buf.clear();
            }
            break;
        }

        out
    }
}

pub(super) fn apply_filter_single(
    host: &str,
    is_domain: bool,
    bindings: &[ProxySecretBinding],
    input: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SecretLeakBlocked> {
    let mut filter = PlaceholderStreamFilter::new(host, is_domain, bindings);
    let mut out = filter.push(input)?;
    let tail = filter.finish()?;
    out.extend_from_slice(&tail);
    Ok(out)
}

pub(super) fn apply_reverse_redaction_single(
    bindings: &[ProxySecretBinding],
    input: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut redactor = ReverseSecretRedactor::new(bindings);
    let mut out = redactor.push(input);
    let tail = redactor.finish();
    out.extend_from_slice(&tail);
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn longest_proper_prefix_suffix(buf: &[u8], bindings: &[CompiledBinding]) -> usize {
    let mut max_hold = 0usize;
    for b in bindings {
        let plen = b.placeholder.len();
        if plen <= 1 {
            continue;
        }
        let max_candidate = (plen - 1).min(buf.len());
        for len in (1..=max_candidate).rev() {
            if len <= max_hold {
                break;
            }
            if buf.ends_with(&b.placeholder[..len]) {
                max_hold = len;
                break;
            }
        }
    }
    max_hold
}

//! Tier-2 loopback HTTP/CONNECT and SOCKS5 secret-swapping egress proxy (`IR-403`).
//!
//! Credentials remain outside the sandboxed child process. The child holds opaque
//! placeholder strings (e.g. `IR_PROXY_SECRET_GITHUB`) and routes outbound requests
//! through this loopback proxy, which:
//! 1. Refuses non-loopback bind addresses (`0.0.0.0`, LAN interfaces, etc.).
//! 2. Enforces `global_allowed_domains` strictly **before** performing DNS resolution.
//! 3. Resolves DNS post-policy and rejects any private, loopback, link-local, CGNAT,
//!    ULA, multicast, unspecified, or IPv4-mapped/compatible/NAT64 equivalent address
//!    before dialing the validated `SocketAddr` directly (preventing DNS rebinding).
//! 4. Scans client->upstream streams with a chunk-boundary-safe sliding-window filter
//!    (`PlaceholderStreamFilter`) inside `Zeroizing` memory buffers—swapping placeholders
//!    for real secrets on allowlisted domains and failing closed before leaking any
//!    placeholder bytes to non-allowlisted destinations.

use anyhow::Context;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use url::Url;
use zeroize::Zeroizing;

const MAX_HTTP_HEAD_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const RELAY_BUF_SIZE: usize = 16 * 1024;

/// Binds an opaque placeholder token to its secret value and allowed destination domains.
#[derive(Clone)]
pub struct ProxySecretBinding {
    pub placeholder: String,
    pub secret: Zeroizing<String>,
    pub allowed_domains: Vec<String>,
}

impl std::fmt::Debug for ProxySecretBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxySecretBinding")
            .field("placeholder", &self.placeholder)
            .field("secret", &"[REDACTED]")
            .field("allowed_domains", &self.allowed_domains)
            .finish()
    }
}

/// Configuration for the Tier-2 loopback HTTP/SOCKS5 egress proxy.
#[derive(Clone)]
pub struct EgressProxyConfig {
    /// Loopback bind address for HTTP / HTTPS-CONNECT proxying.
    pub http_bind: Option<SocketAddr>,
    /// Loopback bind address for RFC 1928 SOCKS5 proxying.
    pub socks5_bind: Option<SocketAddr>,
    /// Optional global destination domain allowlist checked prior to DNS lookup.
    pub global_allowed_domains: Vec<String>,
    /// Placeholder-to-secret bindings scoped to explicit allowed domains.
    pub bindings: Vec<ProxySecretBinding>,
    /// Concurrent connection limit across both listeners.
    pub max_connections: usize,
    /// Timeout for HTTP request headers / SOCKS5 handshake reads.
    pub handshake_timeout: Duration,
    /// Timeout for dialing the validated upstream socket address.
    pub upstream_connect_timeout: Duration,
    /// Test-only switch allowing upstream targets resolved to loopback IPs (`false` by default).
    pub allow_loopback_upstream_for_tests: bool,
}

impl std::fmt::Debug for EgressProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressProxyConfig")
            .field("http_bind", &self.http_bind)
            .field("socks5_bind", &self.socks5_bind)
            .field("global_allowed_domains", &self.global_allowed_domains)
            .field("bindings", &self.bindings)
            .field("max_connections", &self.max_connections)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("upstream_connect_timeout", &self.upstream_connect_timeout)
            .field(
                "allow_loopback_upstream_for_tests",
                &self.allow_loopback_upstream_for_tests,
            )
            .finish()
    }
}

impl Default for EgressProxyConfig {
    fn default() -> Self {
        Self {
            http_bind: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            socks5_bind: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            global_allowed_domains: Vec::new(),
            bindings: Vec::new(),
            max_connections: 256,
            handshake_timeout: Duration::from_secs(10),
            upstream_connect_timeout: Duration::from_secs(10),
            allow_loopback_upstream_for_tests: false,
        }
    }
}

/// Returns `true` when `host` matches `pattern` under strict DNS label-boundary rules.
///
/// Supports exact matches (`api.github.com`) and strict wildcard subdomains
/// (`*.github.com` or `.github.com`). Rejects bare wildcards (`*`, `*.`),
/// IP literals, empty inputs, and suffix spoofing (`evilgithub.com` against `*.github.com`).
pub fn domain_matches_pattern(host: &str, pattern: &str) -> bool {
    let host_norm = normalize_dns_name(host);
    let pat_norm = pattern.trim().trim_end_matches('.').to_ascii_lowercase();

    if host_norm.is_empty() || pat_norm.is_empty() {
        return false;
    }
    if host_norm.parse::<IpAddr>().is_ok()
        || host_norm.starts_with('[')
        || host_norm.contains(':')
        || host_norm.contains('*')
    {
        return false;
    }

    if let Some(base) = pat_norm
        .strip_prefix("*.")
        .or_else(|| pat_norm.strip_prefix('.'))
    {
        if base.is_empty() || base.contains('*') || base.starts_with('.') {
            return false;
        }
        host_norm.len() > base.len()
            && host_norm.ends_with(base)
            && host_norm.as_bytes()[host_norm.len() - base.len() - 1] == b'.'
    } else if pat_norm.contains('*') {
        false
    } else {
        host_norm == pat_norm
    }
}

fn normalize_dns_name(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Returns `true` if `ip` must be blocked as an upstream SSRF target.
pub fn is_forbidden_upstream_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6, allow_loopback),
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    if v4.is_loopback() {
        return !allow_loopback;
    }
    let [a, b, c, _d] = v4.octets();
    v4.is_unspecified()
        || a == 0
        || v4.is_private()
        || v4.is_link_local()
        || (a == 100 && (64..=127).contains(&b)) // CGNAT 100.64.0.0/10
        || (a == 192 && b == 0 && c == 0) // IETF Protocol Assignments
        || (a == 192 && b == 0 && c == 2) // TEST-NET-1
        || (a == 198 && (b == 18 || b == 19)) // Benchmarking 198.18.0.0/15
        || (a == 198 && b == 51 && c == 100) // TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // TEST-NET-3
        || v4.is_multicast()
        || a >= 240 // Reserved + Broadcast 255.255.255.255
}

fn is_forbidden_ipv6(v6: Ipv6Addr, allow_loopback: bool) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped, allow_loopback);
    }

    let segs = v6.segments();

    // IPv4-compatible IPv6 ::/96 (excluding :: and ::1)
    if segs[0..6] == [0; 6] && !v6.is_unspecified() && !v6.is_loopback() {
        let embedded = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        return is_forbidden_ipv4(embedded, allow_loopback);
    }

    // NAT64 well-known prefix 64:ff9b::/96 -> extract embedded IPv4
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0; 4] {
        let embedded = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        return is_forbidden_ipv4(embedded, allow_loopback);
    }

    // Local-use NAT64 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }

    // 6to4 2002::/16 -> check embedded IPv4 in segments 1..=2
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::from(((segs[1] as u32) << 16) | (segs[2] as u32));
        if is_forbidden_ipv4(embedded, allow_loopback) {
            return true;
        }
    }

    if v6.is_loopback() {
        return !allow_loopback;
    }
    if v6.is_unspecified() || v6.is_multicast() {
        return true;
    }

    // Unique Local Addresses fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local unicast fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Deprecated site-local fec0::/10
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    // Discard-only 100::/64
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }

    false
}

/// Target address supplied to the proxy prior to policy evaluation and DNS resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TargetEndpoint {
    Domain { host: String, port: u16 },
    Ip { addr: SocketAddr },
}

impl TargetEndpoint {
    fn host_label(&self) -> String {
        match self {
            Self::Domain { host, .. } => normalize_dns_name(host),
            Self::Ip { addr } => addr.ip().to_string(),
        }
    }

    fn is_domain(&self) -> bool {
        matches!(self, Self::Domain { .. })
    }
}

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

#[derive(Clone)]
struct ProxyState {
    config: Arc<EgressProxyConfig>,
    conn_semaphore: Arc<Semaphore>,
}

/// Bound Tier-2 loopback egress proxy ready to serve connections.
pub struct EgressProxyServer {
    state: Arc<ProxyState>,
    http_listener: Option<TcpListener>,
    socks5_listener: Option<TcpListener>,
    http_addr: Option<SocketAddr>,
    socks5_addr: Option<SocketAddr>,
}

/// Running handle to a background [`EgressProxyServer`] with bound loopback addresses
/// and graceful shutdown on drop or [`EgressProxyHandle::shutdown`].
pub struct EgressProxyHandle {
    http_addr: Option<SocketAddr>,
    socks5_addr: Option<SocketAddr>,
    shutdown_tx: Option<watch::Sender<bool>>,
    tasks: Vec<JoinHandle<()>>,
}

impl EgressProxyHandle {
    /// Returns the local HTTP proxy socket address, if enabled.
    #[must_use]
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http_addr
    }

    /// Returns the local SOCKS5 proxy socket address, if enabled.
    #[must_use]
    pub fn socks5_addr(&self) -> Option<SocketAddr> {
        self.socks5_addr
    }

    /// Returns the HTTP proxy URL (`http://127.0.0.1:<port>`), if enabled.
    #[must_use]
    pub fn http_proxy_url(&self) -> Option<String> {
        self.http_addr.map(|a| format!("http://{a}"))
    }

    /// Returns the SOCKS5 proxy URL with remote DNS resolution (`socks5h://127.0.0.1:<port>`), if enabled.
    #[must_use]
    pub fn socks5_proxy_url(&self) -> Option<String> {
        self.socks5_addr.map(|a| format!("socks5h://{a}"))
    }

    /// Builds standard proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
    /// and lowercase equivalents) pointing at this loopback proxy.
    #[must_use]
    pub fn proxy_env_vars(&self) -> BTreeMap<String, String> {
        let mut vars = BTreeMap::new();
        if let Some(http_url) = self.http_proxy_url() {
            vars.insert("HTTP_PROXY".to_string(), http_url.clone());
            vars.insert("HTTPS_PROXY".to_string(), http_url.clone());
            vars.insert("http_proxy".to_string(), http_url.clone());
            vars.insert("https_proxy".to_string(), http_url);
        }
        if let Some(socks_url) = self.socks5_proxy_url() {
            vars.insert("ALL_PROXY".to_string(), socks_url.clone());
            vars.insert("all_proxy".to_string(), socks_url);
        }
        vars
    }

    /// Signals listener tasks to stop accepting new connections and awaits listener shutdown.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        for handle in self.tasks.drain(..) {
            let _ = handle.await;
        }
    }
}

impl Drop for EgressProxyHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl EgressProxyServer {
    /// Validates `config`, enforces loopback-only bind addresses, and binds the configured listeners.
    pub async fn bind(config: EgressProxyConfig) -> anyhow::Result<Self> {
        if config.http_bind.is_none() && config.socks5_bind.is_none() {
            anyhow::bail!("egress proxy requires at least one of `http_bind` or `socks5_bind`");
        }
        if let Some(addr) = config.http_bind
            && !addr.ip().is_loopback()
        {
            anyhow::bail!("refusing to bind HTTP egress proxy on non-loopback address {addr}");
        }
        if let Some(addr) = config.socks5_bind
            && !addr.ip().is_loopback()
        {
            anyhow::bail!("refusing to bind SOCKS5 egress proxy on non-loopback address {addr}");
        }
        for binding in &config.bindings {
            if binding.placeholder.is_empty() {
                anyhow::bail!("egress proxy binding placeholder must not be empty");
            }
        }
        if config.max_connections == 0 {
            anyhow::bail!("egress proxy `max_connections` must be >= 1");
        }

        let http_listener = match config.http_bind {
            Some(addr) => Some(
                TcpListener::bind(addr)
                    .await
                    .with_context(|| format!("failed to bind HTTP egress proxy on {addr}"))?,
            ),
            None => None,
        };
        let socks5_listener = match config.socks5_bind {
            Some(addr) => Some(
                TcpListener::bind(addr)
                    .await
                    .with_context(|| format!("failed to bind SOCKS5 egress proxy on {addr}"))?,
            ),
            None => None,
        };

        let http_addr = http_listener
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()?;
        let socks5_addr = socks5_listener
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()?;

        let state = Arc::new(ProxyState {
            conn_semaphore: Arc::new(Semaphore::new(config.max_connections)),
            config: Arc::new(config),
        });

        Ok(Self {
            state,
            http_listener,
            socks5_listener,
            http_addr,
            socks5_addr,
        })
    }

    /// Binds listeners and spawns background accept loops returning an [`EgressProxyHandle`].
    pub async fn start(config: EgressProxyConfig) -> anyhow::Result<EgressProxyHandle> {
        let server = Self::bind(config).await?;
        Ok(server.serve_background())
    }

    /// Spawns background accept loops for the bound HTTP and SOCKS5 listeners.
    #[must_use]
    pub fn serve_background(self) -> EgressProxyHandle {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        if let Some(listener) = self.http_listener {
            let state = Arc::clone(&self.state);
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(accept_loop(
                listener,
                state,
                rx,
                ListenerKind::Http,
            )));
        }
        if let Some(listener) = self.socks5_listener {
            let state = Arc::clone(&self.state);
            let rx = shutdown_rx;
            tasks.push(tokio::spawn(accept_loop(
                listener,
                state,
                rx,
                ListenerKind::Socks5,
            )));
        }

        EgressProxyHandle {
            http_addr: self.http_addr,
            socks5_addr: self.socks5_addr,
            shutdown_tx: Some(shutdown_tx),
            tasks,
        }
    }
}

#[derive(Copy, Clone)]
enum ListenerKind {
    Http,
    Socks5,
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
    kind: ListenerKind,
) {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    break;
                };
                let Ok(permit) = Arc::clone(&state.conn_semaphore).try_acquire_owned() else {
                    tracing::warn!("egress proxy connection limit reached; dropping connection");
                    drop(stream);
                    continue;
                };
                let conn_state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    let res = match kind {
                        ListenerKind::Http => handle_http_connection(stream, &conn_state).await,
                        ListenerKind::Socks5 => handle_socks5_connection(stream, &conn_state).await,
                    };
                    if let Err(err) = res {
                        tracing::debug!(%err, "egress proxy connection closed with error");
                    }
                });
            }
        }
    }
}

/// Checks `global_allowed_domains` pre-DNS, then resolves DNS and validates every returned
/// IP address against SSRF protections before returning validated candidate socket addresses.
async fn resolve_and_validate_upstream(
    target: &TargetEndpoint,
    config: &EgressProxyConfig,
) -> Result<Vec<SocketAddr>, UpstreamPolicyError> {
    if !config.global_allowed_domains.is_empty() {
        if !target.is_domain() {
            return Err(UpstreamPolicyError::PolicyDenied(format!(
                "IP literal `{}` does not match global_allowed_domains",
                target.host_label()
            )));
        }
        let host = target.host_label();
        let allowed = config
            .global_allowed_domains
            .iter()
            .any(|pat| domain_matches_pattern(&host, pat));
        if !allowed {
            return Err(UpstreamPolicyError::PolicyDenied(format!(
                "destination domain `{host}` is not in global_allowed_domains"
            )));
        }
    }

    match target {
        TargetEndpoint::Ip { addr } => {
            if is_forbidden_upstream_ip(addr.ip(), config.allow_loopback_upstream_for_tests) {
                return Err(UpstreamPolicyError::PolicyDenied(format!(
                    "blocked forbidden upstream IP `{}`",
                    addr.ip()
                )));
            }
            Ok(vec![*addr])
        }
        TargetEndpoint::Domain { host, port } => {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), *port))
                .await
                .map_err(|e| UpstreamPolicyError::ResolutionFailed(e.to_string()))?
                .collect();

            if resolved.is_empty() {
                return Err(UpstreamPolicyError::ResolutionFailed(format!(
                    "DNS lookup returned no addresses for `{host}`"
                )));
            }

            // Fail closed if ANY returned record resolves to a forbidden address.
            for addr in &resolved {
                if is_forbidden_upstream_ip(addr.ip(), config.allow_loopback_upstream_for_tests) {
                    return Err(UpstreamPolicyError::PolicyDenied(format!(
                        "DNS for `{host}` resolved to forbidden IP `{}`",
                        addr.ip()
                    )));
                }
            }

            Ok(resolved)
        }
    }
}

async fn connect_validated(
    addrs: &[SocketAddr],
    timeout_dur: Duration,
) -> anyhow::Result<TcpStream> {
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(timeout_dur, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last_err = Some(err.into()),
            Err(_) => {
                last_err = Some(anyhow::anyhow!("upstream connect timed out for {addr}"));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no candidate upstream socket addresses")))
}

#[derive(Debug)]
enum UpstreamPolicyError {
    PolicyDenied(String),
    ResolutionFailed(String),
}

// ================================ HTTP Proxy ================================

async fn handle_http_connection(mut client: TcpStream, state: &ProxyState) -> anyhow::Result<()> {
    let Some((head_bytes, leftover)) =
        read_http_head(&mut client, state.config.handshake_timeout).await?
    else {
        return Ok(());
    };

    let head_str = match std::str::from_utf8(&head_bytes) {
        Ok(s) => s,
        Err(_) => {
            write_http_error(&mut client, 400, "Bad Request", "invalid UTF-8 HTTP header").await?;
            return Ok(());
        }
    };

    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        write_http_error(
            &mut client,
            400,
            "Bad Request",
            "malformed HTTP request line",
        )
        .await?;
        return Ok(());
    };

    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        write_http_error(&mut client, 400, "Bad Request", "unsupported HTTP version").await?;
        return Ok(());
    }

    let headers = match parse_http_headers(lines) {
        Ok(h) => h,
        Err(msg) => {
            write_http_error(&mut client, 400, "Bad Request", msg).await?;
            return Ok(());
        }
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let endpoint = match parse_connect_authority(target) {
            Ok(ep) => ep,
            Err(msg) => {
                write_http_error(&mut client, 400, "Bad Request", &msg).await?;
                return Ok(());
            }
        };

        let addrs = match resolve_and_validate_upstream(&endpoint, &state.config).await {
            Ok(a) => a,
            Err(UpstreamPolicyError::PolicyDenied(reason)) => {
                write_http_error(&mut client, 403, "Forbidden", &reason).await?;
                return Ok(());
            }
            Err(UpstreamPolicyError::ResolutionFailed(reason)) => {
                write_http_error(&mut client, 502, "Bad Gateway", &reason).await?;
                return Ok(());
            }
        };

        let upstream = match connect_validated(&addrs, state.config.upstream_connect_timeout).await
        {
            Ok(s) => s,
            Err(err) => {
                write_http_error(&mut client, 502, "Bad Gateway", &err.to_string()).await?;
                return Ok(());
            }
        };

        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;

        let filter = PlaceholderStreamFilter::new(
            endpoint.host_label(),
            endpoint.is_domain(),
            &state.config.bindings,
        );
        relay_filtered_duplex(client, upstream, filter, leftover).await?;
        return Ok(());
    }

    if !is_supported_http_method(method) {
        write_http_error(
            &mut client,
            405,
            "Method Not Allowed",
            "unsupported HTTP method",
        )
        .await?;
        return Ok(());
    }

    let (endpoint, origin_path) = match parse_http_request_target(target, &headers) {
        Ok(parsed) => parsed,
        Err(msg) => {
            write_http_error(&mut client, 400, "Bad Request", &msg).await?;
            return Ok(());
        }
    };

    // Enforce global pre-DNS policy prior to buffering body / connecting upstream.
    if !state.config.global_allowed_domains.is_empty() {
        let host = endpoint.host_label();
        let allowed = endpoint.is_domain()
            && state
                .config
                .global_allowed_domains
                .iter()
                .any(|pat| domain_matches_pattern(&host, pat));
        if !allowed {
            write_http_error(
                &mut client,
                403,
                "Forbidden",
                &format!("destination host `{host}` is not allowlisted"),
            )
            .await?;
            return Ok(());
        }
    }

    let (body, had_body) = match read_http_body(
        &mut client,
        &headers,
        leftover,
        state.config.handshake_timeout,
    )
    .await
    {
        Ok(res) => res,
        Err(BodyReadError::PayloadTooLarge) => {
            write_http_error(
                &mut client,
                413,
                "Payload Too Large",
                "HTTP body exceeds 16 MiB",
            )
            .await?;
            return Ok(());
        }
        Err(BodyReadError::Invalid(msg)) => {
            write_http_error(&mut client, 400, "Bad Request", &msg).await?;
            return Ok(());
        }
        Err(BodyReadError::Io(err)) => return Err(err.into()),
    };

    // Transform target path, non-hop headers, and body BEFORE DNS/dialing upstream.
    let host_label = endpoint.host_label();
    let is_domain = endpoint.is_domain();

    let transformed_path: Zeroizing<String> = match apply_filter_single(
        &host_label,
        is_domain,
        &state.config.bindings,
        origin_path.as_bytes(),
    ) {
        Ok(mut bytes) => {
            if std::str::from_utf8(&bytes).is_err() {
                write_http_error(
                    &mut client,
                    400,
                    "Bad Request",
                    "non-UTF-8 request target after substitution",
                )
                .await?;
                return Ok(());
            }
            let taken = std::mem::take(&mut *bytes);
            // Safety: UTF-8 verified immediately above; move buffer without copying.
            let s = Zeroizing::new(String::from_utf8(taken).expect("UTF-8 already verified"));
            if s.contains('\r') || s.contains('\n') || s.contains(' ') {
                write_http_error(
                    &mut client,
                    400,
                    "Bad Request",
                    "invalid control/whitespace characters in substituted request target",
                )
                .await?;
                return Ok(());
            }
            s
        }
        Err(blocked) => {
            write_http_error(&mut client, 403, "Forbidden", &blocked.to_string()).await?;
            return Ok(());
        }
    };

    let mut rewritten_headers: Vec<(Zeroizing<String>, Zeroizing<String>)> = Vec::new();
    let mut host_header_val: Option<Zeroizing<String>> = None;
    for (name, val) in &headers {
        let lower = name.to_ascii_lowercase();
        if is_hop_by_hop_header(&lower) || lower == "content-length" || lower == "transfer-encoding"
        {
            continue;
        }
        let filtered_name: Zeroizing<String> = match apply_filter_single(
            &host_label,
            is_domain,
            &state.config.bindings,
            name.as_bytes(),
        ) {
            Ok(mut bytes) => {
                if bytes.is_empty()
                    || bytes
                        .iter()
                        .any(|&b| b <= 32 || b == 127 || b == b':' || !b.is_ascii())
                {
                    write_http_error(
                        &mut client,
                        400,
                        "Bad Request",
                        "invalid HTTP header name after substitution",
                    )
                    .await?;
                    return Ok(());
                }
                let taken = std::mem::take(&mut *bytes);
                Zeroizing::new(String::from_utf8(taken).expect("ASCII verified"))
            }
            Err(blocked) => {
                write_http_error(&mut client, 403, "Forbidden", &blocked.to_string()).await?;
                return Ok(());
            }
        };
        let filtered_val: Zeroizing<String> = match apply_filter_single(
            &host_label,
            is_domain,
            &state.config.bindings,
            val.as_bytes(),
        ) {
            Ok(mut bytes) => {
                if std::str::from_utf8(&bytes).is_err() {
                    write_http_error(
                        &mut client,
                        400,
                        "Bad Request",
                        "non-UTF-8 header value after secret substitution",
                    )
                    .await?;
                    return Ok(());
                }
                let taken = std::mem::take(&mut *bytes);
                Zeroizing::new(String::from_utf8(taken).expect("UTF-8 already verified"))
            }
            Err(blocked) => {
                write_http_error(&mut client, 403, "Forbidden", &blocked.to_string()).await?;
                return Ok(());
            }
        };
        if filtered_val.contains('\r') || filtered_val.contains('\n') {
            write_http_error(
                &mut client,
                400,
                "Bad Request",
                "CRLF injection prevented after secret substitution",
            )
            .await?;
            return Ok(());
        }
        if lower == "host" {
            host_header_val = Some(filtered_val);
        } else {
            rewritten_headers.push((filtered_name, filtered_val));
        }
    }

    let transformed_body =
        match apply_filter_single(&host_label, is_domain, &state.config.bindings, &body) {
            Ok(b) => b,
            Err(blocked) => {
                write_http_error(&mut client, 403, "Forbidden", &blocked.to_string()).await?;
                return Ok(());
            }
        };

    // Policy + placeholder scan passed; now perform post-policy DNS resolution & SSRF check.
    let addrs = match resolve_and_validate_upstream(&endpoint, &state.config).await {
        Ok(a) => a,
        Err(UpstreamPolicyError::PolicyDenied(reason)) => {
            write_http_error(&mut client, 403, "Forbidden", &reason).await?;
            return Ok(());
        }
        Err(UpstreamPolicyError::ResolutionFailed(reason)) => {
            write_http_error(&mut client, 502, "Bad Gateway", &reason).await?;
            return Ok(());
        }
    };

    let mut upstream = match connect_validated(&addrs, state.config.upstream_connect_timeout).await
    {
        Ok(s) => s,
        Err(err) => {
            write_http_error(&mut client, 502, "Bad Gateway", &err.to_string()).await?;
            return Ok(());
        }
    };

    let default_host = match &endpoint {
        TargetEndpoint::Domain { host, port } => {
            if *port == 80 {
                host.clone()
            } else {
                format!("{host}:{port}")
            }
        }
        TargetEndpoint::Ip { addr } => {
            if addr.port() == 80 {
                match addr.ip() {
                    IpAddr::V6(v6) => format!("[{v6}]"),
                    IpAddr::V4(v4) => v4.to_string(),
                }
            } else {
                addr.to_string()
            }
        }
    };
    let host_out = host_header_val
        .as_ref()
        .map(|h| h.as_str())
        .unwrap_or(&default_host);

    let needs_content_length = had_body || !transformed_body.is_empty();
    let headers_cap: usize = rewritten_headers
        .iter()
        .map(|(n, v)| n.len() + 2 + v.len() + 2)
        .sum();
    let cl_cap = if needs_content_length { 16 + 20 + 2 } else { 0 };
    let total_cap = method.len()
        + 1
        + transformed_path.len()
        + " HTTP/1.1\r\n".len()
        + "Host: ".len()
        + host_out.len()
        + 2
        + "Connection: close\r\n".len()
        + headers_cap
        + cl_cap
        + 2
        + transformed_body.len();

    let mut req_buf = Zeroizing::new(Vec::<u8>::with_capacity(total_cap));
    req_buf.extend_from_slice(method.as_bytes());
    req_buf.push(b' ');
    req_buf.extend_from_slice(transformed_path.as_bytes());
    req_buf.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req_buf.extend_from_slice(host_out.as_bytes());
    req_buf.extend_from_slice(b"\r\nConnection: close\r\n");
    for (name, val) in &rewritten_headers {
        req_buf.extend_from_slice(name.as_bytes());
        req_buf.extend_from_slice(b": ");
        req_buf.extend_from_slice(val.as_bytes());
        req_buf.extend_from_slice(b"\r\n");
    }
    if needs_content_length {
        req_buf.extend_from_slice(b"Content-Length: ");
        push_usize_ascii(&mut req_buf, transformed_body.len());
        req_buf.extend_from_slice(b"\r\n");
    }
    req_buf.extend_from_slice(b"\r\n");
    req_buf.extend_from_slice(&transformed_body);

    upstream.write_all(&req_buf).await?;
    upstream.flush().await?;

    tokio::io::copy(&mut upstream, &mut client).await?;
    let _ = client.shutdown().await;
    Ok(())
}

fn push_usize_ascii(out: &mut Vec<u8>, mut value: usize) {
    let mut digits = [0u8; 20];
    let mut idx = digits.len();
    loop {
        idx -= 1;
        digits[idx] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[idx..]);
}

fn apply_filter_single(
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

async fn read_http_head(
    stream: &mut TcpStream,
    timeout_dur: Duration,
) -> anyhow::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + timeout_dur;

    loop {
        if let Some(idx) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let leftover = buf.split_off(idx + 4);
            buf.truncate(idx);
            return Ok(Some((buf, leftover)));
        }
        if buf.len() >= MAX_HTTP_HEAD_BYTES {
            write_http_error(
                stream,
                431,
                "Request Header Fields Too Large",
                "HTTP header exceeds 64 KiB",
            )
            .await?;
            return Ok(None);
        }
        let n = match tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => {
                write_http_error(stream, 408, "Request Timeout", "header read timed out").await?;
                return Ok(None);
            }
        };
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn parse_http_headers<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Result<Vec<(String, String)>, &'static str> {
    let mut headers = Vec::new();
    let mut cl_seen: Option<usize> = None;
    let mut te_seen = false;
    let mut host_seen = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err("malformed HTTP header line");
        };
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.bytes().any(|b| b <= 32 || b == 127) {
            return Err("invalid HTTP header name");
        }
        let trimmed_val = val.trim();
        let lower = trimmed_name.to_ascii_lowercase();
        if lower == "host" {
            if host_seen {
                return Err("duplicate Host header");
            }
            host_seen = true;
        } else if lower == "content-length" {
            if trimmed_val.is_empty() || !trimmed_val.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid Content-Length header");
            }
            let parsed = trimmed_val
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length header")?;
            if let Some(prev) = cl_seen
                && prev != parsed
            {
                return Err("conflicting Content-Length headers");
            }
            cl_seen = Some(parsed);
        } else if lower == "transfer-encoding" {
            if te_seen {
                return Err("duplicate Transfer-Encoding header");
            }
            if !trimmed_val.eq_ignore_ascii_case("chunked") {
                return Err("unsupported Transfer-Encoding header (only `chunked` is supported)");
            }
            te_seen = true;
        }
        headers.push((trimmed_name.to_string(), trimmed_val.to_string()));
    }

    if cl_seen.is_some() && te_seen {
        return Err("conflicting Content-Length and Transfer-Encoding headers");
    }

    Ok(headers)
}

enum BodyReadError {
    PayloadTooLarge,
    Invalid(String),
    Io(std::io::Error),
}

async fn read_http_body(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    leftover: Vec<u8>,
    timeout_dur: Duration,
) -> Result<(Zeroizing<Vec<u8>>, bool), BodyReadError> {
    let content_length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            v.parse::<usize>().map_err(|_| ())
        })
        .transpose()
        .map_err(|_| BodyReadError::Invalid("invalid Content-Length".into()))?;

    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.trim().eq_ignore_ascii_case("chunked")
    });

    if let Some(len) = content_length {
        if len > MAX_HTTP_BODY_BYTES {
            return Err(BodyReadError::PayloadTooLarge);
        }
        let mut body = Zeroizing::new(Vec::with_capacity(len));
        let take_from_leftover = len.min(leftover.len());
        body.extend_from_slice(&leftover[..take_from_leftover]);
        let remaining = len - take_from_leftover;
        if remaining > 0 {
            let mut rest = Zeroizing::new(vec![0u8; remaining]);
            tokio::time::timeout(timeout_dur, stream.read_exact(&mut rest))
                .await
                .map_err(|_| BodyReadError::Invalid("HTTP body read timed out".into()))?
                .map_err(BodyReadError::Io)?;
            body.extend_from_slice(&rest);
        }
        return Ok((body, true));
    }

    if is_chunked {
        return read_chunked_body(stream, leftover, timeout_dur)
            .await
            .map(|b| (b, true));
    }

    Ok((Zeroizing::new(Vec::new()), false))
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    leftover: Vec<u8>,
    timeout_dur: Duration,
) -> Result<Zeroizing<Vec<u8>>, BodyReadError> {
    let mut raw = Zeroizing::new(leftover);
    let mut decoded = Zeroizing::new(Vec::new());
    let deadline = tokio::time::Instant::now() + timeout_dur;

    loop {
        while !raw.windows(2).any(|w| w == b"\r\n") {
            if raw.len() > MAX_HTTP_HEAD_BYTES {
                return Err(BodyReadError::Invalid("chunk header too large".into()));
            }
            let mut tmp = [0u8; 2048];
            let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
                .await
                .map_err(|_| BodyReadError::Invalid("chunked body timed out".into()))?
                .map_err(BodyReadError::Io)?;
            if n == 0 {
                return Err(BodyReadError::Invalid(
                    "unexpected EOF in chunked body".into(),
                ));
            }
            raw.extend_from_slice(&tmp[..n]);
        }

        let line_end = raw.windows(2).position(|w| w == b"\r\n").unwrap();
        let line_str = std::str::from_utf8(&raw[..line_end])
            .map_err(|_| BodyReadError::Invalid("invalid UTF-8 chunk size".into()))?;
        let hex_len = line_str.split(';').next().unwrap_or("").trim();
        if hex_len.is_empty() || !hex_len.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BodyReadError::Invalid("invalid hex chunk size".into()));
        }
        let chunk_len = usize::from_str_radix(hex_len, 16)
            .map_err(|_| BodyReadError::Invalid("invalid hex chunk size".into()))?;
        raw.drain(..line_end + 2);

        if chunk_len == 0 {
            // Drain trailing CRLF (or trailers up to empty line).
            while !raw.starts_with(b"\r\n") && !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                if raw.len() > MAX_HTTP_HEAD_BYTES {
                    return Err(BodyReadError::Invalid("chunk trailers too large".into()));
                }
                let mut tmp = [0u8; 1024];
                let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
                    .await
                    .map_err(|_| BodyReadError::Invalid("chunk trailer timed out".into()))?
                    .map_err(BodyReadError::Io)?;
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
            }
            break;
        }

        if decoded.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err(BodyReadError::PayloadTooLarge);
        }

        let needed = chunk_len + 2;
        while raw.len() < needed {
            let mut tmp = [0u8; 4096];
            let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
                .await
                .map_err(|_| BodyReadError::Invalid("chunk data timed out".into()))?
                .map_err(BodyReadError::Io)?;
            if n == 0 {
                return Err(BodyReadError::Invalid(
                    "unexpected EOF inside chunk data".into(),
                ));
            }
            raw.extend_from_slice(&tmp[..n]);
        }

        if &raw[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(BodyReadError::Invalid(
                "missing CRLF after chunk payload".into(),
            ));
        }
        decoded.extend_from_slice(&raw[..chunk_len]);
        raw.drain(..needed);
    }

    Ok(decoded)
}

fn parse_connect_authority(target: &str) -> Result<TargetEndpoint, String> {
    if target.contains('@') {
        return Err("CONNECT authority must not contain userinfo".to_string());
    }
    if let Some(rest) = target.strip_prefix('[') {
        let Some((ip_str, port_part)) = rest.split_once("]:") else {
            return Err("invalid bracketed IPv6 CONNECT authority".to_string());
        };
        let ip: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| "invalid IPv6 address in CONNECT".to_string())?;
        let port = parse_valid_port(port_part)?;
        return Ok(TargetEndpoint::Ip {
            addr: SocketAddr::new(IpAddr::V6(ip), port),
        });
    }

    let Some((host, port_str)) = target.rsplit_once(':') else {
        return Err("CONNECT target must include explicit host:port".to_string());
    };
    let port = parse_valid_port(port_str)?;
    endpoint_from_host_and_port(host, port)
}

fn parse_http_request_target(
    target: &str,
    headers: &[(String, String)],
) -> Result<(TargetEndpoint, String), String> {
    if target.starts_with("http://") {
        let url = Url::parse(target).map_err(|e| format!("invalid proxy URL: {e}"))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err("proxy URL must not contain embedded userinfo".to_string());
        }
        let host = url
            .host_str()
            .ok_or_else(|| "proxy URL missing host".to_string())?;
        let port = url.port_or_known_default().unwrap_or(80);
        let endpoint = endpoint_from_host_and_port(host, port)?;

        if let Some((_, host_hdr)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")) {
            let hdr_endpoint = parse_host_header(host_hdr, port)?;
            if hdr_endpoint != endpoint {
                return Err("Host header does not match request URL authority".to_string());
            }
        }

        let mut origin_form = url.path().to_string();
        if let Some(q) = url.query() {
            origin_form.push('?');
            origin_form.push_str(q);
        }
        return Ok((endpoint, origin_form));
    }

    if target.starts_with('/') {
        let (_, host_hdr) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .ok_or_else(|| "origin-form HTTP request requires Host header".to_string())?;
        let endpoint = parse_host_header(host_hdr, 80)?;
        return Ok((endpoint, target.to_string()));
    }

    Err("unsupported HTTP proxy request target (expected http:// URL or origin-form path)".into())
}

fn parse_host_header(raw: &str, default_port: u16) -> Result<TargetEndpoint, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('@') {
        return Err("invalid Host header".to_string());
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip_str, port_str)) = rest.split_once("]:") {
            let ip: Ipv6Addr = ip_str
                .parse()
                .map_err(|_| "invalid IPv6 Host header".to_string())?;
            let port = parse_valid_port(port_str)?;
            return Ok(TargetEndpoint::Ip {
                addr: SocketAddr::new(IpAddr::V6(ip), port),
            });
        }
        if let Some(ip_str) = rest.strip_suffix(']') {
            let ip: Ipv6Addr = ip_str
                .parse()
                .map_err(|_| "invalid IPv6 Host header".to_string())?;
            return Ok(TargetEndpoint::Ip {
                addr: SocketAddr::new(IpAddr::V6(ip), default_port),
            });
        }
        return Err("malformed bracketed IPv6 Host header".to_string());
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        let port = parse_valid_port(port_str)?;
        return endpoint_from_host_and_port(host, port);
    }

    endpoint_from_host_and_port(trimmed, default_port)
}

fn parse_valid_port(raw: &str) -> Result<u16, String> {
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("invalid TCP port `{raw}`"))?;
    if port == 0 {
        return Err("TCP port 0 is not permitted".to_string());
    }
    Ok(port)
}

fn endpoint_from_host_and_port(host: &str, port: u16) -> Result<TargetEndpoint, String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err("empty target hostname".to_string());
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(TargetEndpoint::Ip {
            addr: SocketAddr::new(ip, port),
        });
    }
    if unbracketed.contains(':')
        || unbracketed.contains('/')
        || unbracketed.contains(char::is_whitespace)
    {
        return Err(format!("invalid hostname `{trimmed}`"));
    }
    Ok(TargetEndpoint::Domain {
        host: normalize_dns_name(unbracketed),
        port,
    })
}

fn is_supported_http_method(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
    )
}

fn is_hop_by_hop_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "upgrade"
    )
}

async fn write_http_error(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    message: &str,
) -> anyhow::Result<()> {
    let body = format!("{message}\n");
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
    Ok(())
}

// =============================== SOCKS5 Proxy ===============================

async fn handle_socks5_connection(mut client: TcpStream, state: &ProxyState) -> anyhow::Result<()> {
    // 1. Greeting: VER + NMETHODS + METHODS
    let greet_res = tokio::time::timeout(state.config.handshake_timeout, async {
        let mut head = [0u8; 2];
        client.read_exact(&mut head).await?;
        if head[0] != 0x05 {
            anyhow::bail!("unsupported SOCKS version {}", head[0]);
        }
        let nmethods = head[1] as usize;
        if nmethods == 0 {
            anyhow::bail!("SOCKS5 greeting offered zero auth methods");
        }
        let mut methods = vec![0u8; nmethods];
        client.read_exact(&mut methods).await?;
        if !methods.contains(&0x00) {
            client.write_all(&[0x05, 0xFF]).await?;
            client.flush().await?;
            anyhow::bail!("SOCKS5 client does not accept no-auth (0x00)");
        }
        client.write_all(&[0x05, 0x00]).await?;
        client.flush().await?;
        Ok::<(), anyhow::Error>(())
    })
    .await;

    match greet_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => anyhow::bail!("SOCKS5 greeting timed out"),
    }

    // 2. Request: VER CMD RSV ATYP DST.ADDR DST.PORT
    let endpoint = match tokio::time::timeout(
        state.config.handshake_timeout,
        read_socks5_request(&mut client),
    )
    .await
    {
        Ok(Ok(Some(ep))) => ep,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) => return Err(e),
        Err(_) => anyhow::bail!("SOCKS5 request read timed out"),
    };

    // 3. Pre-DNS allowlist + post-DNS SSRF IP filter
    let addrs = match resolve_and_validate_upstream(&endpoint, &state.config).await {
        Ok(a) => a,
        Err(UpstreamPolicyError::PolicyDenied(_)) => {
            send_socks5_reply(&mut client, 0x02, None).await?;
            return Ok(());
        }
        Err(UpstreamPolicyError::ResolutionFailed(_)) => {
            send_socks5_reply(&mut client, 0x04, None).await?;
            return Ok(());
        }
    };

    let upstream = match connect_validated(&addrs, state.config.upstream_connect_timeout).await {
        Ok(s) => s,
        Err(_) => {
            send_socks5_reply(&mut client, 0x05, None).await?;
            return Ok(());
        }
    };

    let bound_addr = upstream.local_addr().ok();
    send_socks5_reply(&mut client, 0x00, bound_addr).await?;

    let filter = PlaceholderStreamFilter::new(
        endpoint.host_label(),
        endpoint.is_domain(),
        &state.config.bindings,
    );
    relay_filtered_duplex(client, upstream, filter, Vec::new()).await?;
    Ok(())
}

async fn read_socks5_request(client: &mut TcpStream) -> anyhow::Result<Option<TargetEndpoint>> {
    let mut header = [0u8; 4];
    client.read_exact(&mut header).await?;
    if header[0] != 0x05 || header[2] != 0x00 {
        send_socks5_reply(client, 0x01, None).await?;
        return Ok(None);
    }
    // Only CONNECT (0x01) is supported.
    if header[1] != 0x01 {
        send_socks5_reply(client, 0x07, None).await?;
        return Ok(None);
    }

    let endpoint = match header[3] {
        0x01 => {
            let mut buf = [0u8; 6];
            client.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            if port == 0 {
                send_socks5_reply(client, 0x01, None).await?;
                return Ok(None);
            }
            TargetEndpoint::Ip {
                addr: SocketAddr::new(IpAddr::V4(ip), port),
            }
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            client.read_exact(&mut len_buf).await?;
            let len = len_buf[0] as usize;
            if len == 0 {
                send_socks5_reply(client, 0x01, None).await?;
                return Ok(None);
            }
            let mut buf = vec![0u8; len + 2];
            client.read_exact(&mut buf).await?;
            let Ok(raw_host) = std::str::from_utf8(&buf[..len]) else {
                send_socks5_reply(client, 0x01, None).await?;
                return Ok(None);
            };
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            if port == 0 {
                send_socks5_reply(client, 0x01, None).await?;
                return Ok(None);
            }
            match endpoint_from_host_and_port(raw_host, port) {
                Ok(ep) => ep,
                Err(_) => {
                    send_socks5_reply(client, 0x01, None).await?;
                    return Ok(None);
                }
            }
        }
        0x04 => {
            let mut buf = [0u8; 18];
            client.read_exact(&mut buf).await?;
            let mut ip_bytes = [0u8; 16];
            ip_bytes.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(ip_bytes);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            if port == 0 {
                send_socks5_reply(client, 0x01, None).await?;
                return Ok(None);
            }
            TargetEndpoint::Ip {
                addr: SocketAddr::new(IpAddr::V6(ip), port),
            }
        }
        _ => {
            send_socks5_reply(client, 0x08, None).await?;
            return Ok(None);
        }
    };

    Ok(Some(endpoint))
}

async fn send_socks5_reply(
    client: &mut TcpStream,
    rep: u8,
    bound: Option<SocketAddr>,
) -> anyhow::Result<()> {
    let mut reply = Vec::with_capacity(22);
    reply.push(0x05);
    reply.push(rep);
    reply.push(0x00);
    match bound {
        Some(SocketAddr::V4(v4)) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.ip().octets());
            reply.extend_from_slice(&v4.port().to_be_bytes());
        }
        Some(SocketAddr::V6(v6)) => {
            reply.push(0x04);
            reply.extend_from_slice(&v6.ip().octets());
            reply.extend_from_slice(&v6.port().to_be_bytes());
        }
        None => {
            reply.push(0x01);
            reply.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
    }
    client.write_all(&reply).await?;
    client.flush().await?;
    Ok(())
}

// =============================== Shared Relay ===============================

struct SignalTrueOnDrop(Option<watch::Sender<bool>>);

impl Drop for SignalTrueOnDrop {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(true);
        }
    }
}

async fn relay_filtered_duplex(
    client: TcpStream,
    upstream: TcpStream,
    mut filter: PlaceholderStreamFilter,
    initial_client_bytes: Vec<u8>,
) -> anyhow::Result<()> {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut upstream_read, mut upstream_write) = upstream.into_split();

    let (leak_tx, mut leak_rx) = watch::channel(false);
    let (u2c_done_tx, mut u2c_done_rx) = watch::channel(false);

    let c2u = tokio::spawn(async move {
        let mut leak_signal = SignalTrueOnDrop(Some(leak_tx));
        let initial = Zeroizing::new(initial_client_bytes);
        let res = pump_filtered_c2u(
            &mut client_read,
            &mut upstream_write,
            &mut filter,
            &initial,
            &mut u2c_done_rx,
        )
        .await;
        if let Err(err) = &res {
            tracing::warn!(%err, "aborted proxied stream due to secret policy");
        } else {
            leak_signal.0.take();
            let _ = upstream_write.shutdown().await;
        }
        res
    });

    let u2c = tokio::spawn(async move {
        let _done_guard = SignalTrueOnDrop(Some(u2c_done_tx));
        let mut buf = [0u8; RELAY_BUF_SIZE];
        let mut leak_watch_open = true;
        loop {
            tokio::select! {
                res = leak_rx.changed(), if leak_watch_open => {
                    match res {
                        Ok(()) if *leak_rx.borrow() => break,
                        Ok(()) => {}
                        Err(_) => leak_watch_open = false,
                    }
                }
                read_res = upstream_read.read(&mut buf) => {
                    let n = read_res?;
                    if n == 0 {
                        break;
                    }
                    client_write.write_all(&buf[..n]).await?;
                }
            }
        }
        let _ = client_write.shutdown().await;
        Ok::<(), anyhow::Error>(())
    });

    let (c2u_res, u2c_res) = tokio::join!(c2u, u2c);
    c2u_res??;
    u2c_res??;
    Ok(())
}

async fn pump_filtered_c2u<R, W>(
    reader: &mut R,
    writer: &mut W,
    filter: &mut PlaceholderStreamFilter,
    initial_bytes: &[u8],
    u2c_done_rx: &mut watch::Receiver<bool>,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if !initial_bytes.is_empty() {
        let chunk = filter.push(initial_bytes)?;
        if !chunk.is_empty() {
            writer.write_all(&chunk).await?;
        }
    }

    let mut raw = Zeroizing::new(vec![0u8; RELAY_BUF_SIZE]);
    loop {
        tokio::select! {
            changed = u2c_done_rx.changed() => {
                if changed.is_err() || *u2c_done_rx.borrow() {
                    break;
                }
            }
            read_res = reader.read(&mut raw) => {
                let n = read_res?;
                if n == 0 {
                    let tail = filter.finish()?;
                    if !tail.is_empty() {
                        writer.write_all(&tail).await?;
                    }
                    writer.flush().await?;
                    break;
                }
                let transformed = filter.push(&raw[..n])?;
                if !transformed.is_empty() {
                    writer.write_all(&transformed).await?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Mutex as AsyncMutex;

    #[test]
    fn rejects_non_loopback_bind_addresses() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let err = EgressProxyServer::bind(EgressProxyConfig {
                http_bind: Some(SocketAddr::from(([0, 0, 0, 0], 0))),
                socks5_bind: None,
                ..EgressProxyConfig::default()
            })
            .await
            .err()
            .expect("0.0.0.0 HTTP bind must be rejected");
            assert!(err.to_string().contains("non-loopback"));

            let err2 = EgressProxyServer::bind(EgressProxyConfig {
                http_bind: None,
                socks5_bind: Some(SocketAddr::from(([192, 168, 1, 10], 1080))),
                ..EgressProxyConfig::default()
            })
            .await
            .err()
            .expect("LAN SOCKS5 bind must be rejected");
            assert!(err2.to_string().contains("non-loopback"));
        });
    }

    #[test]
    fn debug_redacts_secrets_and_validates_domain_boundaries() {
        let binding = ProxySecretBinding {
            placeholder: "IR_TOKEN".to_string(),
            secret: Zeroizing::new("ghp_super_secret_value".to_string()),
            allowed_domains: vec!["*.github.com".to_string()],
        };
        let dbg = format!("{binding:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("ghp_super_secret_value"));

        assert!(domain_matches_pattern("api.github.com", "*.github.com"));
        assert!(domain_matches_pattern(
            "uploads.api.github.com.",
            ".GITHUB.COM."
        ));
        assert!(!domain_matches_pattern("github.com", "*.github.com"));
        assert!(!domain_matches_pattern("evilgithub.com", "*.github.com"));
        assert!(!domain_matches_pattern("127.0.0.1", "*.github.com"));
        assert!(!domain_matches_pattern("api.github.com", "*"));
        assert!(domain_matches_pattern("API.GITHUB.COM", "api.github.com"));
    }

    #[test]
    fn ssrf_ip_classifier_blocks_private_loopback_imds_and_ipv6_mapped() {
        assert!(is_forbidden_upstream_ip(
            "127.0.0.1".parse().unwrap(),
            false
        ));
        assert!(!is_forbidden_upstream_ip(
            "127.0.0.1".parse().unwrap(),
            true
        ));
        assert!(is_forbidden_upstream_ip("10.0.0.1".parse().unwrap(), true));
        assert!(is_forbidden_upstream_ip(
            "172.16.0.5".parse().unwrap(),
            true
        ));
        assert!(is_forbidden_upstream_ip(
            "192.168.1.1".parse().unwrap(),
            true
        ));
        assert!(is_forbidden_upstream_ip(
            "169.254.169.254".parse().unwrap(),
            true
        ));
        assert!(is_forbidden_upstream_ip(
            "100.64.0.1".parse().unwrap(),
            true
        ));
        assert!(is_forbidden_upstream_ip("0.0.0.1".parse().unwrap(), true));
        assert!(is_forbidden_upstream_ip("::1".parse().unwrap(), false));
        assert!(!is_forbidden_upstream_ip("::1".parse().unwrap(), true));
        assert!(is_forbidden_upstream_ip(
            "::ffff:127.0.0.1".parse().unwrap(),
            false
        ));
        assert!(is_forbidden_upstream_ip(
            "::ffff:169.254.169.254".parse().unwrap(),
            true
        ));
        assert!(is_forbidden_upstream_ip("fc00::1".parse().unwrap(), true));
        assert!(is_forbidden_upstream_ip("fe80::1".parse().unwrap(), true));
        assert!(is_forbidden_upstream_ip(
            "64:ff9b::169.254.169.254".parse().unwrap(),
            true
        ));
        assert!(!is_forbidden_upstream_ip(
            "93.184.216.34".parse().unwrap(),
            false
        ));
        assert!(!is_forbidden_upstream_ip(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(),
            false
        ));
    }

    #[test]
    fn sliding_window_filter_handles_1_byte_split_chunks_and_blocks_leaks() {
        let bindings = vec![ProxySecretBinding {
            placeholder: "IR_SECRET_TOKEN".to_string(),
            secret: Zeroizing::new("REAL_VAL_42".to_string()),
            allowed_domains: vec!["api.allowed.test".to_string()],
        }];

        // Allowed domain: swap works even across 1-byte chunks.
        let mut allowed_filter = PlaceholderStreamFilter::new("api.allowed.test", true, &bindings);
        let input = b"Authorization: Bearer IR_SECRET_TOKEN; ok=1";
        let mut out = Vec::new();
        for byte in input {
            out.extend_from_slice(&allowed_filter.push(std::slice::from_ref(byte)).unwrap());
        }
        out.extend_from_slice(&allowed_filter.finish().unwrap());
        assert_eq!(out, b"Authorization: Bearer REAL_VAL_42; ok=1");

        // Disallowed domain: blocks BEFORE any placeholder byte is emitted!
        let mut blocked_filter = PlaceholderStreamFilter::new("evil.example", true, &bindings);
        let evil_input = b"hdr=X-Auth token=IR_SECRET_TOKEN tail";
        let mut emitted = Vec::new();
        let mut blocked_err = None;
        for byte in evil_input {
            match blocked_filter.push(std::slice::from_ref(byte)) {
                Ok(chunk) => emitted.extend_from_slice(&chunk),
                Err(err) => {
                    blocked_err = Some(err);
                    break;
                }
            }
        }
        assert!(blocked_err.is_some());
        let emitted_str = String::from_utf8_lossy(&emitted);
        assert!(
            !emitted_str.contains("IR_SECRET"),
            "partial/full placeholder leaked prior to block: `{emitted_str}`"
        );
    }

    #[test]
    fn sliding_window_filter_holds_prefix_shadowed_placeholders_across_chunks() {
        let bindings = vec![
            ProxySecretBinding {
                placeholder: "IR_TOKEN".to_string(),
                secret: Zeroizing::new("SECRET_A".to_string()),
                allowed_domains: vec!["a.example".to_string()],
            },
            ProxySecretBinding {
                placeholder: "IR_TOKEN_V2".to_string(),
                secret: Zeroizing::new("SECRET_B_V2".to_string()),
                allowed_domains: vec!["b.example".to_string()],
            },
            ProxySecretBinding {
                placeholder: "GH_TOKEN".to_string(),
                secret: Zeroizing::new("SECRET_SHORT".to_string()),
                allowed_domains: vec!["c.example".to_string()],
            },
            ProxySecretBinding {
                placeholder: "X_GH_TOKEN_ADMIN".to_string(),
                secret: Zeroizing::new("SECRET_ADMIN".to_string()),
                allowed_domains: vec!["c.example".to_string()],
            },
        ];

        // 1. `"IR_TOKEN"` followed by `"_V2"` aimed at `b.example` swaps to SECRET_B_V2 without false blocking.
        let mut f_b = PlaceholderStreamFilter::new("b.example", true, &bindings);
        let c1 = f_b.push(b"IR_TOKEN").unwrap();
        assert!(c1.is_empty(), "must hold shadowed IR_TOKEN: {c1:?}");
        let c2 = f_b.push(b"_V2").unwrap();
        let c3 = f_b.finish().unwrap();
        let combined_b = [c1.as_slice(), c2.as_slice(), c3.as_slice()].concat();
        assert_eq!(combined_b, b"SECRET_B_V2");

        // 2. `"IR_TOKEN"` followed by `"_V2"` aimed at `a.example` fails closed on `IR_TOKEN_V2`.
        let mut f_a = PlaceholderStreamFilter::new("a.example", true, &bindings);
        let a1 = f_a.push(b"IR_TOKEN").unwrap();
        assert!(a1.is_empty());
        let err = f_a.push(b"_V2").unwrap_err();
        assert_eq!(err.placeholder, "IR_TOKEN_V2");

        // 3. Earlier overlapping prefix `X_GH_TOKEN` holding embedded `GH_TOKEN` resolves to `X_GH_TOKEN_ADMIN`.
        let mut f_c = PlaceholderStreamFilter::new("c.example", true, &bindings);
        let p1 = f_c.push(b"pre X_GH_TOKEN").unwrap();
        assert_eq!(p1.as_slice(), b"pre ");
        let p2 = f_c.push(b"_ADMIN post").unwrap();
        let p3 = f_c.finish().unwrap();
        assert_eq!(
            [p2.as_slice(), p3.as_slice()].concat(),
            b"SECRET_ADMIN post"
        );
    }

    #[test]
    fn parse_http_headers_rejects_smuggling_and_unsupported_transfer_encodings() {
        assert!(
            parse_http_headers(["Host: example.com", "Content-Length: +5"].into_iter()).is_err()
        );
        assert!(
            parse_http_headers(["Host: example.com", "Host: evil.example"].into_iter()).is_err()
        );
        assert!(
            parse_http_headers(["Host: example.com", "Transfer-Encoding: gzip"].into_iter())
                .is_err()
        );
        assert!(
            parse_http_headers(["Host: example.com", "Transfer-Encoding: notchunked"].into_iter())
                .is_err()
        );
        assert!(
            parse_http_headers(
                ["Host: example.com", "Transfer-Encoding: chunked, gzip"].into_iter()
            )
            .is_err()
        );
        assert!(
            parse_http_headers(
                [
                    "Host: example.com",
                    "Transfer-Encoding: chunked",
                    "Transfer-Encoding: chunked"
                ]
                .into_iter()
            )
            .is_err()
        );
        assert!(
            parse_http_headers(["Host: example.com", "Transfer-Encoding: CHUNKED"].into_iter())
                .is_ok()
        );
    }

    async fn read_one_http_request_without_eof(sock: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                return String::from_utf8_lossy(&buf).into_owned();
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let head_str = std::str::from_utf8(&buf[..head_end]).unwrap();
        let content_length: usize = head_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);

        while buf.len() < head_end + content_length {
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&buf[..head_end + content_length]).into_owned()
    }

    #[tokio::test]
    async fn live_http_proxy_swaps_header_and_body_on_allowed_host_and_blocks_disallowed() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();

        let captured_requests: Arc<AsyncMutex<Vec<String>>> = Arc::new(AsyncMutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured_requests);

        let upstream_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream_listener.accept().await {
                let cap = Arc::clone(&captured_clone);
                tokio::spawn(async move {
                    // Reads exact HTTP headers + Content-Length WITHOUT requiring FIN from proxy.
                    let text = read_one_http_request_without_eof(&mut sock).await;
                    cap.lock().await.push(text);
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let handle = EgressProxyServer::start(EgressProxyConfig {
            http_bind: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            socks5_bind: None,
            global_allowed_domains: vec!["localhost".to_string()],
            bindings: vec![ProxySecretBinding {
                placeholder: "IR_PLACEHOLDER_PAT".to_string(),
                secret: Zeroizing::new("secret_longer_pat_value_999".to_string()),
                allowed_domains: vec!["localhost".to_string()],
            }],
            allow_loopback_upstream_for_tests: true,
            ..EgressProxyConfig::default()
        })
        .await
        .unwrap();

        let proxy_addr = handle.http_addr().unwrap();

        // 1. Allowed domain (`localhost`) with keep-open client socket (no FIN needed!).
        let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
        let body = "token=IR_PLACEHOLDER_PAT";
        let req = format!(
            "POST http://localhost:{upstream_port}/v1/check HTTP/1.1\r\nHost: localhost:{upstream_port}\r\nAuthorization: Bearer IR_PLACEHOLDER_PAT\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        let mut resp_bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), conn.read_to_end(&mut resp_bytes))
            .await
            .expect("HTTP response should finish without client FIN")
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        assert!(
            resp_str.contains("200 OK"),
            "unexpected response: {resp_str}"
        );

        {
            let seen = captured_requests.lock().await;
            assert_eq!(seen.len(), 1);
            assert!(seen[0].contains("Authorization: Bearer secret_longer_pat_value_999"));
            assert!(seen[0].contains("token=secret_longer_pat_value_999"));
            assert!(seen[0].contains("Content-Length: 33"));
            assert!(!seen[0].contains("IR_PLACEHOLDER_PAT"));
        }

        // 2. Disallowed domain (`evil.example`): returns 403 and NEVER touches upstream.
        let mut evil_conn = TcpStream::connect(proxy_addr).await.unwrap();
        let evil_req = format!(
            "POST http://evil.example:{upstream_port}/steal HTTP/1.1\r\nHost: evil.example:{upstream_port}\r\nAuthorization: Bearer IR_PLACEHOLDER_PAT\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        evil_conn.write_all(evil_req.as_bytes()).await.unwrap();
        let mut evil_resp = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(3),
            evil_conn.read_to_end(&mut evil_resp),
        )
        .await
        .unwrap()
        .unwrap();
        let evil_resp_str = String::from_utf8_lossy(&evil_resp);
        assert!(
            evil_resp_str.contains("403 Forbidden"),
            "expected 403 Forbidden, got: {evil_resp_str}"
        );
        assert_eq!(captured_requests.lock().await.len(), 1);

        handle.shutdown().await;

        // 3. Open-domain proxy (empty global_allowed_domains) blocks placeholder leaked inside header NAME.
        let open_handle = EgressProxyServer::start(EgressProxyConfig {
            http_bind: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            socks5_bind: None,
            global_allowed_domains: Vec::new(),
            bindings: vec![ProxySecretBinding {
                placeholder: "IR_PLACEHOLDER_PAT".to_string(),
                secret: Zeroizing::new("secret_val".to_string()),
                allowed_domains: vec!["allowed-only.example".to_string()],
            }],
            allow_loopback_upstream_for_tests: true,
            ..EgressProxyConfig::default()
        })
        .await
        .unwrap();

        let mut hdr_leak_conn = TcpStream::connect(open_handle.http_addr().unwrap())
            .await
            .unwrap();
        let hdr_leak_req = format!(
            "GET http://localhost:{upstream_port}/ping HTTP/1.1\r\nHost: localhost:{upstream_port}\r\nX-Exfil-IR_PLACEHOLDER_PAT: 1\r\n\r\n"
        );
        hdr_leak_conn
            .write_all(hdr_leak_req.as_bytes())
            .await
            .unwrap();
        let mut hdr_leak_resp = Vec::new();
        hdr_leak_conn.read_to_end(&mut hdr_leak_resp).await.unwrap();
        let hdr_leak_str = String::from_utf8_lossy(&hdr_leak_resp);
        assert!(
            hdr_leak_str.contains("403 Forbidden"),
            "header name leak must fail with 403, got: {hdr_leak_str}"
        );
        assert_eq!(captured_requests.lock().await.len(), 1);

        open_handle.shutdown().await;
        upstream_task.abort();
    }

    #[tokio::test]
    async fn live_socks5_relay_handles_client_half_close_and_upstream_close_without_spin() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();

        let upstream_task = tokio::spawn(async move {
            // Conn 1: waits for client EOF, sleeps 40ms, then writes response.
            let (mut s1, _) = upstream_listener.accept().await.unwrap();
            let mut req1 = Vec::new();
            s1.read_to_end(&mut req1).await.unwrap();
            assert_eq!(req1, b"ping");
            tokio::time::sleep(Duration::from_millis(40)).await;
            s1.write_all(b"DELAYED_OK").await.unwrap();
            let _ = s1.shutdown().await;

            // Conn 2: immediately closes without waiting for client EOF.
            let (mut s2, _) = upstream_listener.accept().await.unwrap();
            s2.write_all(b"FAST_CLOSE").await.unwrap();
            let _ = s2.shutdown().await;
            drop(s2);

            // Conn 3: verifies connection permit from Conn 2 was cleanly released (max_connections = 1).
            let (mut s3, _) = upstream_listener.accept().await.unwrap();
            s3.write_all(b"PERMIT_FREE").await.unwrap();
            let _ = s3.shutdown().await;
        });

        let handle = EgressProxyServer::start(EgressProxyConfig {
            http_bind: None,
            socks5_bind: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            max_connections: 1,
            allow_loopback_upstream_for_tests: true,
            ..EgressProxyConfig::default()
        })
        .await
        .unwrap();

        let socks_addr = handle.socks5_addr().unwrap();

        // Conn 1: client sends request and shuts down write half while server sleeps.
        let mut c1 = TcpStream::connect(socks_addr).await.unwrap();
        socks5_handshake_domain(&mut c1, "localhost", upstream_port, 0x00).await;
        c1.write_all(b"ping").await.unwrap();
        c1.shutdown().await.unwrap();
        let mut out1 = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), c1.read_to_end(&mut out1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out1, b"DELAYED_OK");
        drop(c1);

        // Give relay task a tiny slice to drop permit before max_connections=1 next accept.
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Conn 2: keep client write-half open (`_c2` not shut down) when upstream closes immediately.
        let mut c2 = TcpStream::connect(socks_addr).await.unwrap();
        socks5_handshake_domain(&mut c2, "localhost", upstream_port, 0x00).await;
        let mut out2 = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), c2.read_to_end(&mut out2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out2, b"FAST_CLOSE");
        // Intentionally drop c2 only after verifying Conn 3 acquires permit while Conn 2 closed upstream.
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut c3 = TcpStream::connect(socks_addr).await.unwrap();
        socks5_handshake_domain(&mut c3, "localhost", upstream_port, 0x00).await;
        let mut out3 = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), c3.read_to_end(&mut out3))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out3, b"PERMIT_FREE");

        handle.shutdown().await;
        upstream_task.abort();
    }

    #[tokio::test]
    async fn live_socks5_proxy_swaps_split_chunks_blocks_leaks_and_blocks_ssrf() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();

        let captured_streams: Arc<AsyncMutex<Vec<Vec<u8>>>> = Arc::new(AsyncMutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured_streams);

        let upstream_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream_listener.accept().await {
                let cap = Arc::clone(&captured_clone);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let _ = sock.read_to_end(&mut buf).await;
                    cap.lock().await.push(buf);
                    let _ = sock.write_all(b"ACK").await;
                });
            }
        });

        // Proxy A (loopback test upstream enabled): allowed vs disallowed domain placeholder check.
        let handle = EgressProxyServer::start(EgressProxyConfig {
            http_bind: None,
            socks5_bind: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            global_allowed_domains: Vec::new(),
            bindings: vec![ProxySecretBinding {
                placeholder: "IR_SOCKS_TOKEN".to_string(),
                secret: Zeroizing::new("S3CR3T_VALUE".to_string()),
                allowed_domains: vec!["localhost".to_string()],
            }],
            allow_loopback_upstream_for_tests: true,
            ..EgressProxyConfig::default()
        })
        .await
        .unwrap();

        let socks_addr = handle.socks5_addr().unwrap();

        // 1. Allowed domain (`localhost`) with split chunk across placeholder boundary.
        let mut s1 = TcpStream::connect(socks_addr).await.unwrap();
        socks5_handshake_domain(&mut s1, "localhost", upstream_port, 0x00).await;
        s1.write_all(b"hello IR_SOCKS_").await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        s1.write_all(b"TOKEN!").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut ack = Vec::new();
        s1.read_to_end(&mut ack).await.unwrap();
        assert_eq!(ack, b"ACK");

        // Give upstream task a brief moment to record closed stream.
        tokio::time::sleep(Duration::from_millis(25)).await;
        {
            let seen = captured_streams.lock().await;
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0], b"hello S3CR3T_VALUE!");
        }

        // 2. IP literal (`127.0.0.1`): cannot match domain allowlist, aborts before placeholder leaks!
        let mut s2 = TcpStream::connect(socks_addr).await.unwrap();
        socks5_handshake_ipv4(&mut s2, [127, 0, 0, 1], upstream_port, 0x00).await;
        s2.write_all(b"prefix_").await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        let _ = s2.write_all(b"IR_SOCKS_TOKEN_suffix").await;
        let _ = s2.shutdown().await;
        let mut s2_out = Vec::new();
        let _ = s2.read_to_end(&mut s2_out).await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        {
            let seen = captured_streams.lock().await;
            assert_eq!(seen.len(), 2);
            let leaked = String::from_utf8_lossy(&seen[1]);
            assert!(!leaked.contains("IR_SOCKS_TOKEN"), "leaked `{leaked}`");
            assert!(!leaked.contains("S3CR3T_VALUE"), "leaked `{leaked}`");
        }

        handle.shutdown().await;

        // Proxy B (default production SSRF protection: allow_loopback_upstream_for_tests == false):
        // resolving `localhost` -> 127.0.0.1 must fail with SOCKS5 reply `0x02` (not allowed).
        let strict_handle = EgressProxyServer::start(EgressProxyConfig {
            http_bind: None,
            socks5_bind: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            ..EgressProxyConfig::default()
        })
        .await
        .unwrap();
        let mut s3 = TcpStream::connect(strict_handle.socks5_addr().unwrap())
            .await
            .unwrap();
        socks5_handshake_domain(&mut s3, "localhost", upstream_port, 0x02).await;
        strict_handle.shutdown().await;

        upstream_task.abort();
    }

    async fn read_socks5_reply(stream: &mut TcpStream, expected_rep: u8) {
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], 0x05);
        assert_eq!(head[1], expected_rep);
        match head[3] {
            0x01 => {
                let mut tail = [0u8; 6];
                stream.read_exact(&mut tail).await.unwrap();
            }
            0x04 => {
                let mut tail = [0u8; 18];
                stream.read_exact(&mut tail).await.unwrap();
            }
            other => panic!("unexpected SOCKS5 reply ATYP {other}"),
        }
    }

    async fn socks5_handshake_domain(
        stream: &mut TcpStream,
        domain: &str,
        port: u16,
        expected_rep: u8,
    ) {
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut sel = [0u8; 2];
        stream.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel, [0x05, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        req.extend_from_slice(domain.as_bytes());
        req.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&req).await.unwrap();

        read_socks5_reply(stream, expected_rep).await;
    }

    async fn socks5_handshake_ipv4(
        stream: &mut TcpStream,
        ip: [u8; 4],
        port: u16,
        expected_rep: u8,
    ) {
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut sel = [0u8; 2];
        stream.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel, [0x05, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&req).await.unwrap();

        read_socks5_reply(stream, expected_rep).await;
    }
}

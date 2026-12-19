use super::EgressProxyConfig;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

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

pub(super) fn normalize_dns_name(raw: &str) -> String {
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

    // Teredo 2001::/32 (can embed arbitrary obfuscated IPv4 endpoints)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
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
pub(super) enum TargetEndpoint {
    Domain { host: String, port: u16 },
    Ip { addr: SocketAddr },
}

impl TargetEndpoint {
    pub(super) fn host_label(&self) -> String {
        match self {
            Self::Domain { host, .. } => normalize_dns_name(host),
            Self::Ip { addr } => addr.ip().to_string(),
        }
    }

    pub(super) fn is_domain(&self) -> bool {
        matches!(self, Self::Domain { .. })
    }
}

#[derive(Debug)]
pub(super) enum UpstreamPolicyError {
    PolicyDenied(String),
    ResolutionFailed(String),
}

/// Checks `global_allowed_domains` pre-DNS, then resolves DNS and validates every returned
/// IP address against SSRF protections before returning validated candidate socket addresses.
pub(super) async fn resolve_and_validate_upstream(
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

pub(super) async fn connect_validated(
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

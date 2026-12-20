//! Tier-2 loopback HTTP/CONNECT and SOCKS5 secret-swapping egress proxy (`IR-403`).
//!
//! Credentials remain outside the sandboxed child process. The child holds opaque
//! placeholder strings (e.g. `IR_PROXY_SECRET_GITHUB`) and routes outbound requests
//! through this loopback proxy, which:
//! 1. Refuses non-loopback bind addresses (`0.0.0.0`, LAN interfaces, etc.).
//! 2. Enforces `global_allowed_domains` strictly **before** performing DNS resolution.
//! 3. Resolves DNS post-policy and rejects any private, loopback, link-local, CGNAT,
//!    ULA, Teredo, multicast, unspecified, or IPv4-mapped/compatible/NAT64 equivalent address
//!    before dialing the validated `SocketAddr` directly (preventing DNS rebinding).
//! 4. Scans client->upstream streams with a chunk-boundary-safe sliding-window filter
//!    ([`PlaceholderStreamFilter`]) inside `Zeroizing` memory buffers—swapping placeholders
//!    for real secrets on allowlisted domains and failing closed before leaking any
//!    placeholder bytes to non-allowlisted destinations.
//! 5. Scans upstream->client responses with [`ReverseSecretRedactor`] so echoed real
//!    secrets are redacted back to their placeholders before reaching the sandbox.
//!
//! ## TLS Limitation
//! HTTPS `CONNECT` and TLS-over-SOCKS5 tunnels carry end-to-end encrypted TLS ciphertext;
//! without a local TLS-terminating MITM CA, [`PlaceholderStreamFilter`] cannot match or swap
//! placeholders inside encrypted TLS payloads. Secret swapping therefore applies to plaintext
//! `http://` (and unencrypted TCP/SOCKS5) traffic—which should only be used against local TLS
//! terminators or trusted internal endpoints—while `CONNECT`/SOCKS5 still enforce pre-DNS
//! domain allowlisting, post-DNS SSRF blocking, and fail-closed plaintext leak detection.

mod filter;
mod http;
mod policy;
mod socks5;
#[cfg(test)]
mod tests;

pub use filter::{PlaceholderStreamFilter, ReverseSecretRedactor, SecretLeakBlocked};
pub use policy::{domain_matches_pattern, is_forbidden_upstream_ip};

use anyhow::Context;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

pub(super) const MAX_HTTP_HEAD_BYTES: usize = 64 * 1024;
pub(super) const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
pub(super) const RELAY_BUF_SIZE: usize = 16 * 1024;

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
    /// Timeout for buffered HTTP request/response body reads (up to 16 MiB).
    pub body_io_timeout: Duration,
    /// Idle read timeout for upstream HTTP responses and duplex tunnel relays.
    pub idle_timeout: Duration,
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
            .field("body_io_timeout", &self.body_io_timeout)
            .field("idle_timeout", &self.idle_timeout)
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
            body_io_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
            upstream_connect_timeout: Duration::from_secs(10),
            allow_loopback_upstream_for_tests: false,
        }
    }
}

#[derive(Clone)]
pub(super) struct ProxyState {
    pub(super) config: Arc<EgressProxyConfig>,
    pub(super) conn_semaphore: Arc<Semaphore>,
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
                        ListenerKind::Http => http::handle_http_connection(stream, &conn_state).await,
                        ListenerKind::Socks5 => socks5::handle_socks5_connection(stream, &conn_state).await,
                    };
                    if let Err(err) = res {
                        tracing::debug!(%err, "egress proxy connection closed with error");
                    }
                });
            }
        }
    }
}

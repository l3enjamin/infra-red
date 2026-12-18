use super::filter::{PlaceholderStreamFilter, ReverseSecretRedactor};
use super::{ProxyState, RELAY_BUF_SIZE};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use zeroize::Zeroizing;

pub(super) async fn handle_socks5_connection(
    mut client: TcpStream,
    state: &ProxyState,
) -> anyhow::Result<()> {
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
    let addrs = match super::policy::resolve_and_validate_upstream(&endpoint, &state.config).await {
        Ok(a) => a,
        Err(super::policy::UpstreamPolicyError::PolicyDenied(_)) => {
            send_socks5_reply(&mut client, 0x02, None).await?;
            return Ok(());
        }
        Err(super::policy::UpstreamPolicyError::ResolutionFailed(_)) => {
            send_socks5_reply(&mut client, 0x04, None).await?;
            return Ok(());
        }
    };

    let upstream =
        match super::policy::connect_validated(&addrs, state.config.upstream_connect_timeout).await
        {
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
    let redactor = ReverseSecretRedactor::new(&state.config.bindings);
    relay_filtered_duplex(
        client,
        upstream,
        filter,
        redactor,
        Vec::new(),
        state.config.idle_timeout,
    )
    .await?;
    Ok(())
}

async fn read_socks5_request(
    client: &mut TcpStream,
) -> anyhow::Result<Option<super::policy::TargetEndpoint>> {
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
            super::policy::TargetEndpoint::Ip {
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
            match super::http::endpoint_from_host_and_port(raw_host, port) {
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
            super::policy::TargetEndpoint::Ip {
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

struct SignalTrueOnDrop(Option<watch::Sender<bool>>);

impl Drop for SignalTrueOnDrop {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(true);
        }
    }
}

pub(super) async fn relay_filtered_duplex(
    client: TcpStream,
    upstream: TcpStream,
    mut filter: PlaceholderStreamFilter,
    mut redactor: ReverseSecretRedactor,
    initial_client_bytes: Vec<u8>,
    idle_timeout: Duration,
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
            idle_timeout,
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
        let mut buf = Zeroizing::new(vec![0u8; RELAY_BUF_SIZE]);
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
                read_res = tokio::time::timeout(idle_timeout, upstream_read.read(&mut buf)) => {
                    let n = match read_res {
                        Ok(Ok(n)) => n,
                        Ok(Err(e)) => return Err(e.into()),
                        Err(_) => anyhow::bail!("upstream relay read timed out"),
                    };
                    if n == 0 {
                        let tail = redactor.finish();
                        if !tail.is_empty() {
                            client_write.write_all(&tail).await?;
                        }
                        client_write.flush().await?;
                        break;
                    }
                    let redacted = redactor.push(&buf[..n]);
                    if !redacted.is_empty() {
                        client_write.write_all(&redacted).await?;
                    }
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
    idle_timeout: Duration,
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
            read_res = tokio::time::timeout(idle_timeout, reader.read(&mut raw)) => {
                let n = match read_res {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => anyhow::bail!("client relay read timed out"),
                };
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

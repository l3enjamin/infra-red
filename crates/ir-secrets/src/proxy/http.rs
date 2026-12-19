use super::filter::{
    PlaceholderStreamFilter, ReverseSecretRedactor, apply_filter_single,
    apply_reverse_redaction_single,
};
use super::policy::{
    TargetEndpoint, UpstreamPolicyError, connect_validated, domain_matches_pattern,
    normalize_dns_name, resolve_and_validate_upstream,
};
use super::socks5::relay_filtered_duplex;
use super::{MAX_HTTP_BODY_BYTES, MAX_HTTP_HEAD_BYTES, ProxyState, RELAY_BUF_SIZE};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;
use zeroize::Zeroizing;

pub(super) async fn handle_http_connection(
    mut client: TcpStream,
    state: &ProxyState,
) -> anyhow::Result<()> {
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
        let redactor = ReverseSecretRedactor::new(&state.config.bindings);
        relay_filtered_duplex(
            client,
            upstream,
            filter,
            redactor,
            leftover,
            state.config.idle_timeout,
        )
        .await?;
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
        state.config.body_io_timeout,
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
    // Drop original body immediately so we don't retain an extra copy during upstream I/O.
    drop(body);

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
    let head_cap = method.len()
        + 1
        + transformed_path.len()
        + " HTTP/1.1\r\n".len()
        + "Host: ".len()
        + host_out.len()
        + 2
        + "Connection: close\r\n".len()
        + headers_cap
        + cl_cap
        + 2;

    let mut req_head = Zeroizing::new(Vec::<u8>::with_capacity(head_cap));
    req_head.extend_from_slice(method.as_bytes());
    req_head.push(b' ');
    req_head.extend_from_slice(transformed_path.as_bytes());
    req_head.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req_head.extend_from_slice(host_out.as_bytes());
    req_head.extend_from_slice(b"\r\nConnection: close\r\n");
    for (name, val) in &rewritten_headers {
        req_head.extend_from_slice(name.as_bytes());
        req_head.extend_from_slice(b": ");
        req_head.extend_from_slice(val.as_bytes());
        req_head.extend_from_slice(b"\r\n");
    }
    if needs_content_length {
        req_head.extend_from_slice(b"Content-Length: ");
        push_usize_ascii(&mut req_head, transformed_body.len());
        req_head.extend_from_slice(b"\r\n");
    }
    req_head.extend_from_slice(b"\r\n");

    upstream.write_all(&req_head).await?;
    drop(req_head);
    if !transformed_body.is_empty() {
        upstream.write_all(&transformed_body).await?;
    }
    drop(transformed_body);
    upstream.flush().await?;

    forward_http_response_with_redaction(
        &mut upstream,
        &mut client,
        method.eq_ignore_ascii_case("HEAD"),
        &state.config.bindings,
        state.config.idle_timeout,
        state.config.body_io_timeout,
    )
    .await?;
    let _ = client.shutdown().await;
    Ok(())
}

async fn forward_http_response_with_redaction(
    upstream: &mut TcpStream,
    client: &mut TcpStream,
    is_head_request: bool,
    bindings: &[super::ProxySecretBinding],
    idle_timeout: Duration,
    body_io_timeout: Duration,
) -> anyhow::Result<()> {
    if bindings.is_empty() {
        let mut buf = [0u8; RELAY_BUF_SIZE];
        loop {
            let n = tokio::time::timeout(idle_timeout, upstream.read(&mut buf))
                .await
                .map_err(|_| anyhow::anyhow!("upstream HTTP response timed out"))??;
            if n == 0 {
                break;
            }
            client.write_all(&buf[..n]).await?;
        }
        client.flush().await?;
        return Ok(());
    }

    let Some((resp_head_bytes, leftover)) = read_http_head_raw(upstream, idle_timeout).await?
    else {
        return Ok(());
    };
    let head_str = std::str::from_utf8(&resp_head_bytes)
        .map_err(|_| anyhow::anyhow!("upstream HTTP response header is not valid UTF-8"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let raw_headers: Vec<(String, String)> = lines
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect();

    type RedactedHeader = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);
    let redacted_status = apply_reverse_redaction_single(bindings, status_line.as_bytes());
    let mut redacted_headers: Vec<RedactedHeader> = Vec::with_capacity(raw_headers.len());
    let mut had_cl = false;
    let mut is_chunked = false;
    let mut cl_len: Option<usize> = None;

    for (name, val) in &raw_headers {
        let lower = name.to_ascii_lowercase();
        if lower == "content-length" {
            had_cl = true;
            cl_len = val.parse::<usize>().ok();
            continue;
        }
        if lower == "transfer-encoding" {
            if val.trim().eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            }
            continue;
        }
        redacted_headers.push((
            apply_reverse_redaction_single(bindings, name.as_bytes()),
            apply_reverse_redaction_single(bindings, val.as_bytes()),
        ));
    }

    let redacted_body = if is_head_request {
        Zeroizing::new(Vec::new())
    } else if is_chunked {
        let body = read_chunked_body(upstream, leftover, body_io_timeout)
            .await
            .map_err(|e| anyhow::anyhow!("failed reading chunked upstream response: {e:?}"))?;
        apply_reverse_redaction_single(bindings, &body)
    } else if let Some(len) = cl_len {
        let mut body = Zeroizing::new(Vec::with_capacity(len.min(MAX_HTTP_BODY_BYTES)));
        if len > MAX_HTTP_BODY_BYTES {
            anyhow::bail!("upstream HTTP response exceeds 16 MiB");
        }
        let from_leftover = len.min(leftover.len());
        body.extend_from_slice(&leftover[..from_leftover]);
        let rem = len - from_leftover;
        if rem > 0 {
            let mut rest = Zeroizing::new(vec![0u8; rem]);
            tokio::time::timeout(body_io_timeout, upstream.read_exact(&mut rest))
                .await
                .map_err(|_| anyhow::anyhow!("upstream HTTP response body timed out"))??;
            body.extend_from_slice(&rest);
        }
        apply_reverse_redaction_single(bindings, &body)
    } else {
        let mut body = Zeroizing::new(leftover);
        let mut tmp = Zeroizing::new([0u8; RELAY_BUF_SIZE]);
        loop {
            let n = tokio::time::timeout(idle_timeout, upstream.read(&mut *tmp))
                .await
                .map_err(|_| anyhow::anyhow!("upstream HTTP response timed out"))??;
            if n == 0 {
                break;
            }
            if body.len().saturating_add(n) > MAX_HTTP_BODY_BYTES {
                anyhow::bail!("upstream HTTP response exceeds 16 MiB");
            }
            body.extend_from_slice(&tmp[..n]);
        }
        apply_reverse_redaction_single(bindings, &body)
    };

    let mut out_head = Zeroizing::new(Vec::with_capacity(resp_head_bytes.len() + 64));
    out_head.extend_from_slice(&redacted_status);
    out_head.extend_from_slice(b"\r\n");
    for (k, v) in &redacted_headers {
        out_head.extend_from_slice(k);
        out_head.extend_from_slice(b": ");
        out_head.extend_from_slice(v);
        out_head.extend_from_slice(b"\r\n");
    }
    if had_cl || is_chunked {
        out_head.extend_from_slice(b"Content-Length: ");
        push_usize_ascii(&mut out_head, redacted_body.len());
        out_head.extend_from_slice(b"\r\n");
    }
    out_head.extend_from_slice(b"\r\n");

    client.write_all(&out_head).await?;
    if !redacted_body.is_empty() {
        client.write_all(&redacted_body).await?;
    }
    client.flush().await?;
    Ok(())
}

async fn read_http_head_raw(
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
            anyhow::bail!("upstream HTTP response header exceeds 64 KiB");
        }
        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
            .await
            .map_err(|_| anyhow::anyhow!("upstream HTTP response header timed out"))??;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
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

pub(super) fn parse_http_headers<'a>(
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

#[derive(Debug)]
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

pub(super) fn endpoint_from_host_and_port(host: &str, port: u16) -> Result<TargetEndpoint, String> {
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

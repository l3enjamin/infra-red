use super::http::parse_http_headers;
use super::*;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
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
fn ssrf_ip_classifier_blocks_private_loopback_imds_teredo_and_ipv6_mapped() {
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
    // Teredo 2001::/32
    assert!(is_forbidden_upstream_ip(
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap(),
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

    let mut f_b = PlaceholderStreamFilter::new("b.example", true, &bindings);
    let c1 = f_b.push(b"IR_TOKEN").unwrap();
    assert!(c1.is_empty(), "must hold shadowed IR_TOKEN: {c1:?}");
    let c2 = f_b.push(b"_V2").unwrap();
    let c3 = f_b.finish().unwrap();
    let combined_b = [c1.as_slice(), c2.as_slice(), c3.as_slice()].concat();
    assert_eq!(combined_b, b"SECRET_B_V2");

    let mut f_a = PlaceholderStreamFilter::new("a.example", true, &bindings);
    let a1 = f_a.push(b"IR_TOKEN").unwrap();
    assert!(a1.is_empty());
    let err = f_a.push(b"_V2").unwrap_err();
    assert_eq!(err.placeholder, "IR_TOKEN_V2");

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
fn reverse_secret_redactor_maps_secrets_back_to_placeholders_across_1_byte_chunks() {
    let bindings = vec![ProxySecretBinding {
        placeholder: "IR_PLACEHOLDER_PAT".to_string(),
        secret: Zeroizing::new("ghp_real_secret_value_123".to_string()),
        allowed_domains: vec!["api.github.com".to_string()],
    }];

    let mut redactor = ReverseSecretRedactor::new(&bindings);
    let input = b"echo: Bearer ghp_real_secret_value_123; done";
    let mut out = Vec::new();
    for byte in input {
        out.extend_from_slice(&redactor.push(std::slice::from_ref(byte)));
    }
    out.extend_from_slice(&redactor.finish());
    assert_eq!(out, b"echo: Bearer IR_PLACEHOLDER_PAT; done");
}

#[test]
fn parse_http_headers_rejects_smuggling_and_unsupported_transfer_encodings() {
    assert!(parse_http_headers(["Host: example.com", "Content-Length: +5"].into_iter()).is_err());
    assert!(parse_http_headers(["Host: example.com", "Host: evil.example"].into_iter()).is_err());
    assert!(
        parse_http_headers(["Host: example.com", "Transfer-Encoding: gzip"].into_iter()).is_err()
    );
    assert!(
        parse_http_headers(["Host: example.com", "Transfer-Encoding: notchunked"].into_iter())
            .is_err()
    );
    assert!(
        parse_http_headers(["Host: example.com", "Transfer-Encoding: chunked, gzip"].into_iter())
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
        parse_http_headers(["Host: example.com", "Transfer-Encoding: CHUNKED"].into_iter()).is_ok()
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
async fn live_http_proxy_swaps_header_and_body_on_allowed_host_redacts_echoed_responses_and_blocks_disallowed()
 {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();

    let captured_requests: Arc<AsyncMutex<Vec<String>>> = Arc::new(AsyncMutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured_requests);

    let upstream_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            let cap = Arc::clone(&captured_clone);
            tokio::spawn(async move {
                let text = read_one_http_request_without_eof(&mut sock).await;
                cap.lock().await.push(text);
                // Intentionally echo the real secret in both response header and body to test reverse redaction!
                let echo_body = "echo=secret_longer_pat_value_999";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nX-Echoed-Auth: Bearer secret_longer_pat_value_999\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{echo_body}",
                    echo_body.len()
                );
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
    assert!(
        !resp_str.contains("secret_longer_pat_value_999"),
        "echoed secret leaked into sandbox HTTP response: {resp_str}"
    );
    assert!(
        resp_str.contains("X-Echoed-Auth: Bearer IR_PLACEHOLDER_PAT"),
        "expected reverse-redacted header: {resp_str}"
    );
    assert!(
        resp_str.contains("echo=IR_PLACEHOLDER_PAT"),
        "expected reverse-redacted body: {resp_str}"
    );
    let expected_cl = "echo=IR_PLACEHOLDER_PAT".len();
    assert!(
        resp_str.contains(&format!("Content-Length: {expected_cl}")),
        "expected updated Content-Length {expected_cl}: {resp_str}"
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
        let (mut s1, _) = upstream_listener.accept().await.unwrap();
        let mut req1 = Vec::new();
        s1.read_to_end(&mut req1).await.unwrap();
        assert_eq!(req1, b"ping");
        tokio::time::sleep(Duration::from_millis(40)).await;
        s1.write_all(b"DELAYED_OK").await.unwrap();
        let _ = s1.shutdown().await;

        let (mut s2, _) = upstream_listener.accept().await.unwrap();
        s2.write_all(b"FAST_CLOSE").await.unwrap();
        let _ = s2.shutdown().await;
        drop(s2);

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

    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut c2 = TcpStream::connect(socks_addr).await.unwrap();
    socks5_handshake_domain(&mut c2, "localhost", upstream_port, 0x00).await;
    let mut out2 = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), c2.read_to_end(&mut out2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out2, b"FAST_CLOSE");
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
async fn live_socks5_proxy_swaps_split_chunks_redacts_echo_blocks_leaks_and_blocks_ssrf() {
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
                // Echo real secret split across chunks to verify SOCKS5 reverse redaction!
                let _ = sock.write_all(b"ACK:S3CR3T_").await;
                tokio::time::sleep(Duration::from_millis(10)).await;
                let _ = sock.write_all(b"VALUE").await;
                let _ = sock.shutdown().await;
            });
        }
    });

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

    let mut s1 = TcpStream::connect(socks_addr).await.unwrap();
    socks5_handshake_domain(&mut s1, "localhost", upstream_port, 0x00).await;
    s1.write_all(b"hello IR_SOCKS_").await.unwrap();
    tokio::time::sleep(Duration::from_millis(15)).await;
    s1.write_all(b"TOKEN!").await.unwrap();
    s1.shutdown().await.unwrap();
    let mut ack = Vec::new();
    s1.read_to_end(&mut ack).await.unwrap();
    assert_eq!(ack, b"ACK:IR_SOCKS_TOKEN");

    tokio::time::sleep(Duration::from_millis(25)).await;
    {
        let seen = captured_streams.lock().await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0], b"hello S3CR3T_VALUE!");
    }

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

async fn socks5_handshake_ipv4(stream: &mut TcpStream, ip: [u8; 4], port: u16, expected_rep: u8) {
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

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use blood_proxy::{
    EphemeralCa, MitmProxy, PhantomVault, ProxyConfig, ProxyError, ResponseEncoding, VcrCassette,
    VcrMode, VcrRequestKey, build_child_proxy_env, decompress_body, normalize_host,
    should_bypass_proxy_for_port,
};
use blood_store::BloodStore;
use flate2::Compression;
use flate2::write::GzEncoder;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[test]
fn vcr_key_scrubs_auth_headers_canonicalizes_json_and_sorts_query() {
    let mut h1 = HeaderMap::new();
    for (k, v) in [
        ("authorization", "Bearer sk-super-secret"),
        ("x-api-key", "secret-key-1"),
        ("api-key", "secret-key-2"),
        ("x-goog-api-key", "secret-key-3"),
        ("cookie", "sid=topsecret"),
        ("set-cookie", "sid=topsecret"),
        ("idempotency-key", "idem-1"),
        ("x-correlation-id", "corr-1"),
        ("x-goog-api-client", "gl-rust/1.0"),
        ("x-stainless-os", "Linux"),
        ("x-stainless-retry-count", "2"),
        ("content-type", "application/json; charset=utf-8"),
    ] {
        h1.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }

    let mut h2 = HeaderMap::new();
    for (k, v) in [
        ("authorization", "Bearer DIFFERENT"),
        ("idempotency-key", "idem-2"),
        ("x-stainless-os", "macOS"),
        ("content-type", "application/json; charset=utf-8"),
    ] {
        h2.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }

    let k1 = VcrRequestKey::from_parts(
        "POST",
        "api.openai.com",
        "/v1/chat?b=2&a=1",
        &h1,
        br#"{"z": 1, "a": {"y": 2, "x": 3}}"#,
    );
    let k2 = VcrRequestKey::from_parts(
        "POST",
        "api.openai.com",
        "/v1/chat?a=1&b=2",
        &h2,
        br#"{"a":{"x":3,"y":2},"z":1}"#,
    );

    // No sensitive auth headers persisted in normalized_headers.
    for forbidden in [
        "authorization",
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "cookie",
        "set-cookie",
        "idempotency-key",
        "x-correlation-id",
        "x-goog-api-client",
        "x-stainless-os",
    ] {
        assert!(
            !k1.normalized_headers.contains_key(forbidden),
            "header {forbidden} must not be persisted in VCR key"
        );
    }

    assert_eq!(k1.path, "/v1/chat?a=1&b=2");
    assert_eq!(k1.fingerprint(), k2.fingerprint());

    // Verify cassette remaining_len & replayed_count.
    let mut cassette = VcrCassette::new();
    cassette.record(blood_proxy::VcrExchange::new(
        k1.clone(),
        200,
        Vec::new(),
        b"ok".to_vec(),
        false,
    ));
    assert_eq!(cassette.len(), 1);
    assert_eq!(cassette.remaining_len(), 1);
    assert_eq!(cassette.replayed_count(), 0);
    assert!(cassette.replay(&k2).is_some());
    assert_eq!(cassette.remaining_len(), 0);
    assert_eq!(cassette.replayed_count(), 1);
}

#[test]
fn vault_injects_url_escapes_json_and_masks_encoded_variants() {
    let mut vault = PhantomVault::new();
    let real_secret = "sk-test-\"quote\"\\slash\nline&q=1";
    let phantom = vault
        .register("MY_SECRET", real_secret, vec!["api.example.com".to_owned()])
        .unwrap();

    // URL injection percent-encodes the real secret.
    let url_in = format!("/v1/search?key={phantom}&ok=1");
    let url_out = vault.inject_url_for_host("api.example.com", &url_in);
    assert!(!url_out.text.contains(&phantom));
    assert!(url_out.text.contains("%22quote%22"));
    assert!(url_out.text.contains("%26q%3D1"));

    // JSON injection escapes quotes, backslashes, and newlines so JSON stays valid.
    let json_in = format!(r#"{{"token":"{phantom}"}}"#);
    let json_out = vault.inject_json_for_host("api.example.com", &json_in);
    let parsed: serde_json::Value =
        serde_json::from_str(&json_out.text).expect("injected JSON must remain valid JSON");
    assert_eq!(parsed["token"].as_str(), Some(real_secret));

    // Output mask redacts raw, JSON-escaped, URL-encoded, and Base64 variants.
    let mut mask = vault.build_output_mask().unwrap();
    let b64_std = base64::engine::general_purpose::STANDARD.encode(real_secret.as_bytes());
    let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(real_secret.as_bytes());
    let leaked = format!("raw={real_secret} b64={b64_std} b64url={b64_url}");
    let mut out = mask.push_chunk(leaked.as_bytes());
    out.extend_from_slice(&mask.finish());
    let masked_str = String::from_utf8_lossy(&out);
    assert!(!masked_str.contains("sk-test-"));
    assert!(!masked_str.contains(&b64_std));
    assert!(!masked_str.contains(&b64_url));
    assert!(masked_str.contains(&phantom));
}

#[test]
fn no_proxy_handles_cidr_ipv6_ports_fqdn_and_child_env_has_lowercase() {
    let rules: Vec<String> = vec![
        "10.0.0.0/8".to_owned(),
        "::1".to_owned(),
        "127.0.0.1:8080".to_owned(),
        "localhost.".to_owned(),
    ];
    assert!(should_bypass_proxy_for_port("10.42.1.5", Some(443), &rules));
    assert!(!should_bypass_proxy_for_port(
        "192.168.1.5",
        Some(443),
        &rules
    ));
    assert!(should_bypass_proxy_for_port("[::1]", Some(443), &rules));
    assert!(should_bypass_proxy_for_port(
        "0:0:0:0:0:0:0:1",
        Some(443),
        &rules
    ));
    assert!(should_bypass_proxy_for_port(
        "127.0.0.1",
        Some(8080),
        &rules
    ));
    assert!(!should_bypass_proxy_for_port(
        "127.0.0.1",
        Some(443),
        &rules
    ));
    assert!(should_bypass_proxy_for_port("localhost.", Some(80), &rules));
    assert!(should_bypass_proxy_for_port("localhost", Some(80), &rules));

    assert_eq!(normalize_host("Example.COM."), "example.com");

    let env = build_child_proxy_env(
        SocketAddr::from(([127, 0, 0, 1], 8888)),
        std::path::Path::new("/tmp/ca.pem"),
        &["localhost".to_owned()],
        None,
    );
    assert!(env.contains_key("http_proxy"));
    assert!(env.contains_key("https_proxy"));
    assert!(env.contains_key("no_proxy"));
    assert!(env.contains_key("CURL_CA_BUNDLE"));
}

#[test]
fn decompress_body_handles_gzip_and_zstd() {
    let payload = b"hello compressed world";
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(payload).unwrap();
    let gz_bytes = gz.finish().unwrap();
    assert_eq!(decompress_body(ResponseEncoding::Gzip, &gz_bytes), payload);

    let zstd_bytes = zstd::stream::encode_all(&payload[..], 1).unwrap();
    assert_eq!(
        decompress_body(ResponseEncoding::Zstd, &zstd_bytes),
        payload
    );
}

#[tokio::test]
async fn proxy_decompresses_gzip_masks_body_and_headers_and_returns_502_on_failed_connect_bypass()
-> Result<(), ProxyError> {
    let dir = tempdir()?;
    let store = Arc::new(Mutex::new(BloodStore::init(dir.path(), Some("adv"))?));

    let secret = "sk-adv-gzip-secret-999999";
    let mut vault = PhantomVault::new();
    let phantom = vault.register("ADV_KEY", secret, vec!["127.0.0.1".to_owned()])?;

    // Mock upstream that ignores Accept-Encoding and returns gzip + secret in header & body.
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let upstream_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let secret_owned = secret.to_owned();
    let server_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let s = secret_owned.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                            let s = s.clone();
                            async move {
                                let body_plain = format!("leaked_body={s}");
                                let mut gz = GzEncoder::new(Vec::new(), Compression::default());
                                let _ = gz.write_all(body_plain.as_bytes());
                                let gz_bytes = gz.finish().unwrap_or_default();
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-encoding", "gzip")
                                    .header("x-leaked-header", format!("hdr={s}"))
                                    .body(Full::new(Bytes::from(gz_bytes)))
                                    .unwrap();
                                Ok::<_, hyper::Error>(resp)
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
            }
        }
    });

    // Start proxy with NO_PROXY not matching 127.0.0.1 so plain HTTP to 127.0.0.1 is intercepted.
    let ca = Arc::new(EphemeralCa::generate()?);
    let proxy = MitmProxy::start(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            no_proxy: vec!["198.51.100.1".to_owned()],
            vcr_mode: VcrMode::Record,
            mask_responses: true,
            upstream_tls_roots: None,
            ..ProxyConfig::default()
        },
        ca,
        Arc::new(Mutex::new(vault)),
        Arc::new(Mutex::new(VcrCassette::new())),
        Some(Arc::clone(&store)),
    )
    .await?;

    // Send plain HTTP request through the proxy.
    let stream = TcpStream::connect(proxy.addr()).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(format!("http://{upstream_addr}/leak"))
        .header("host", upstream_addr.to_string())
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    assert_eq!(resp.status(), StatusCode::OK);
    // Content-Encoding must be stripped after decompression.
    assert!(resp.headers().get("content-encoding").is_none());
    // Response header must have secret masked to phantom token.
    let hdr_val = resp
        .headers()
        .get("x-leaked-header")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(!hdr_val.contains(secret));
    assert!(hdr_val.contains(&phantom));

    let body_bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?
        .to_bytes();
    let body_str = String::from_utf8_lossy(&body_bytes);
    assert!(!body_str.contains(secret));
    assert!(body_str.contains(&phantom));

    proxy.shutdown().await;
    let _ = shutdown_tx.send(());
    let _ = server_task.await;

    // Test CONNECT bypass returns 502 Bad Gateway when upstream port is unreachable.
    let closed_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let closed_port = closed_listener.local_addr()?.port();
    drop(closed_listener);

    let proxy2 = MitmProxy::start(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            no_proxy: vec!["127.0.0.1".to_owned()],
            vcr_mode: VcrMode::Passthrough,
            mask_responses: true,
            upstream_tls_roots: None,
            ..ProxyConfig::default()
        },
        Arc::new(EphemeralCa::generate()?),
        Arc::new(Mutex::new(PhantomVault::new())),
        Arc::new(Mutex::new(VcrCassette::new())),
        None,
    )
    .await?;

    let mut raw = TcpStream::connect(proxy2.addr()).await?;
    let connect_req = format!(
        "CONNECT 127.0.0.1:{closed_port} HTTP/1.1\r\nHost: 127.0.0.1:{closed_port}\r\n\r\n"
    );
    raw.write_all(connect_req.as_bytes()).await?;
    let mut buf = vec![0u8; 512];
    let n = raw.read(&mut buf).await?;
    let status_line = String::from_utf8_lossy(&buf[..n]);
    assert!(
        status_line.starts_with("HTTP/1.1 502"),
        "expected 502 Bad Gateway on failed CONNECT bypass, got: {status_line}"
    );
    proxy2.shutdown().await;

    // Test ReplayStrict does NOT bypass NO_PROXY even for 127.0.0.1.
    let proxy3 = MitmProxy::start(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            no_proxy: vec!["127.0.0.1".to_owned()],
            vcr_mode: VcrMode::ReplayStrict,
            mask_responses: true,
            upstream_tls_roots: None,
            ..ProxyConfig::default()
        },
        Arc::new(EphemeralCa::generate()?),
        Arc::new(Mutex::new(PhantomVault::new())),
        Arc::new(Mutex::new(VcrCassette::new())),
        None,
    )
    .await?;
    let stream3 = TcpStream::connect(proxy3.addr()).await?;
    let (mut sender3, conn3) = hyper::client::conn::http1::handshake(TokioIo::new(stream3))
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn3.await;
    });
    let req3 = Request::builder()
        .method("GET")
        .uri("http://127.0.0.1:9999/should-not-bypass")
        .header("host", "127.0.0.1:9999")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp3 = sender3
        .send_request(req3)
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    assert_eq!(resp3.status(), StatusCode::BAD_GATEWAY);
    let body3 = resp3
        .into_body()
        .collect()
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?
        .to_bytes();
    assert!(String::from_utf8_lossy(&body3).contains("hermetic VCR miss"));
    proxy3.shutdown().await;

    Ok(())
}

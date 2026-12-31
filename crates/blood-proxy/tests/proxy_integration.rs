//! Real local zero-external-network integration tests for `blood-proxy`:
//! 1. End-to-end HTTPS `CONNECT` TLS MITM against a local `tokio-rustls` mock server
//! 2. Zero-buffer `SseTeeBody` passthrough for Anthropic, OpenAI, and Gemini SSE streams
//! 3. Phantom Secret Vault host-scoped injection (allowed vs blocked) and response masking
//! 4. Hermetic VCR: record -> shut down mock server -> deterministic offline replay

use blood_proxy::{
    EphemeralCa, LlmProvider, MitmProxy, PhantomVault, ProxyConfig, ProxyError, Result,
    VcrCassette, VcrMode, ensure_ring_provider, ring_crypto_provider,
};
use blood_store::BloodStore;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

struct MockHttpsServer {
    addr: SocketAddr,
    ca: Arc<EphemeralCa>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<()>,
}

impl MockHttpsServer {
    async fn start() -> Result<Self> {
        ensure_ring_provider();
        let upstream_ca = Arc::new(EphemeralCa::generate()?);
        let server_cfg = upstream_ca.server_config_for_host("127.0.0.1")?;
        let acceptor = TlsAcceptor::from(server_cfg);

        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let join = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else {
                            break;
                        };
                        let acc = acceptor.clone();
                        tokio::spawn(async move {
                            let Ok(tls) = acc.accept(tcp).await else {
                                return;
                            };
                            let io = TokioIo::new(tls);
                            let svc = service_fn(mock_upstream_handler);
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            ca: upstream_ca,
            shutdown_tx: Some(shutdown_tx),
            join,
        })
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join.await;
    }
}

async fn mock_upstream_handler(
    req: Request<Incoming>,
) -> std::result::Result<
    Response<http_body_util::combinators::BoxBody<Bytes, std::io::Error>>,
    hyper::Error,
> {
    let path = req.uri().path().to_owned();
    let auth_header = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let body_bytes = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();

    match path.as_str() {
        "/echo-auth" => {
            let json = serde_json::json!({
                "received_auth": auth_header,
                "body": String::from_utf8_lossy(&body_bytes),
            })
            .to_string();
            let body = Full::new(Bytes::from(json))
                .map_err(|never| match never {})
                .boxed();
            let mut resp = Response::new(body);
            resp.headers_mut().insert(
                CONTENT_TYPE,
                hyper::header::HeaderValue::from_static("application/json"),
            );
            Ok(resp)
        }
        "/sse/anthropic" => {
            let chunks = vec![
                "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":12}}}\n\n",
                "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello from \"}}\n\n",
                "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Anthropic\"}}\n\n",
                "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":8}}\n\n",
                "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
            ];
            Ok(sse_stream_response(chunks))
        }
        "/sse/openai" => {
            let chunks = vec![
                "data: {\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"OpenAI \"}}]}\n\n",
                "data: {\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"stream\"}}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":4,\"total_tokens\":9}}\n\n",
                "data: [DONE]\n\n",
            ];
            Ok(sse_stream_response(chunks))
        }
        "/sse/gemini" => {
            let chunks = vec![
                "data: {\"modelVersion\":\"gemini-2.5-pro\",\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Gemini \"}]}}]}\n\n",
                "data: {\"modelVersion\":\"gemini-2.5-pro\",\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"ok\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":7,\"candidatesTokenCount\":3,\"totalTokenCount\":10}}\n\n",
            ];
            Ok(sse_stream_response(chunks))
        }
        "/vcr/data" => {
            let json = serde_json::json!({
                "status": "live-response",
                "echo": String::from_utf8_lossy(&body_bytes),
            })
            .to_string();
            let body = Full::new(Bytes::from(json))
                .map_err(|never| match never {})
                .boxed();
            let mut resp = Response::new(body);
            resp.headers_mut().insert(
                CONTENT_TYPE,
                hyper::header::HeaderValue::from_static("application/json"),
            );
            Ok(resp)
        }
        _ => {
            let body = Full::new(Bytes::from_static(b"not found"))
                .map_err(|never| match never {})
                .boxed();
            let mut resp = Response::new(body);
            *resp.status_mut() = StatusCode::NOT_FOUND;
            Ok(resp)
        }
    }
}

fn sse_stream_response(
    chunks: Vec<&'static str>,
) -> Response<http_body_util::combinators::BoxBody<Bytes, std::io::Error>> {
    let body = ChunkStream {
        items: chunks.into_iter(),
    }
    .boxed();
    let mut resp = Response::new(body);
    resp.headers_mut().insert(
        CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/event-stream"),
    );
    resp
}

struct ChunkStream {
    items: std::vec::IntoIter<&'static str>,
}

impl hyper::body::Body for ChunkStream {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        match self.items.next() {
            Some(s) => {
                std::task::Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(s.as_bytes())))))
            }
            None => std::task::Poll::Ready(None),
        }
    }
}

/// Sends an HTTPS request through `blood-proxy` using HTTP `CONNECT` + `tokio-rustls` trusting
/// `proxy_ca`.
async fn send_https_via_proxy(
    proxy_addr: SocketAddr,
    proxy_ca: &EphemeralCa,
    target: (&str, u16),
    method: Method,
    path: &str,
    auth: Option<&str>,
    body: Bytes,
) -> Result<(StatusCode, Bytes)> {
    let (target_host, target_port) = target;
    // 1. Connect to proxy and issue CONNECT host:port.
    let tcp = TcpStream::connect(proxy_addr).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let authority = format!("{target_host}:{target_port}");
    let connect_req = Request::builder()
        .method(Method::CONNECT)
        .uri(&authority)
        .header(HOST, &authority)
        .body(Full::new(Bytes::new()))
        .map_err(|e| ProxyError::Http(e.to_string()))?;

    let connect_resp = sender
        .send_request(connect_req)
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    if connect_resp.status() != StatusCode::OK {
        return Err(ProxyError::Http(format!(
            "CONNECT failed with status {}",
            connect_resp.status()
        )));
    }

    let upgraded = hyper::upgrade::on(connect_resp)
        .await
        .map_err(|e| ProxyError::Http(format!("upgrade failed: {e}")))?;

    // 2. TLS handshake with blood-proxy trusting the ephemeral CA.
    let roots = proxy_ca.client_root_store()?;
    let provider = Arc::new(ring_crypto_provider());
    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name = if let Ok(ip) = target_host.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(target_host.to_owned()).map_err(|e| ProxyError::Tls(e.to_string()))?
    };

    let tls_stream = connector
        .connect(server_name, TokioIo::new(upgraded))
        .await
        .map_err(|e| ProxyError::Tls(format!("client TLS handshake failed: {e}")))?;

    // 3. Send inner HTTP/1.1 request over the MITM TLS tunnel.
    let (mut inner_sender, inner_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| ProxyError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = inner_conn.await;
    });

    let mut req_builder = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, &authority)
        .header(CONTENT_TYPE, "application/json");
    if let Some(a) = auth {
        req_builder = req_builder.header(AUTHORIZATION, a);
    }
    let inner_req = req_builder
        .body(Full::new(body))
        .map_err(|e| ProxyError::Http(e.to_string()))?;

    let resp = inner_sender
        .send_request(inner_req)
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    let status = resp.status();
    let resp_bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?
        .to_bytes();

    conn_task.abort();
    Ok((status, resp_bytes))
}

#[tokio::test]
async fn https_mitm_sse_tee_and_vault_end_to_end() -> Result<()> {
    let mock = MockHttpsServer::start().await?;
    let proxy_ca = Arc::new(EphemeralCa::generate()?);

    // Verify PEM export works cleanly.
    let dir = tempdir()?;
    let ca_pem_path = dir.path().join("blood-ca.pem");
    proxy_ca.write_ca_pem(&ca_pem_path)?;
    assert!(std::fs::read_to_string(&ca_pem_path)?.contains("BEGIN CERTIFICATE"));

    let mut vault = PhantomVault::new();
    let allowed_token = vault.register(
        "ALLOWED_KEY",
        "sk-real-allowed-secret-777",
        vec!["127.0.0.1".to_owned()],
    )?;
    let blocked_token = vault.register(
        "BLOCKED_KEY",
        "sk-real-blocked-secret-888",
        vec!["only.allowed.example.com".to_owned()],
    )?;

    let cfg = ProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        no_proxy: Vec::new(), // allow MITM on 127.0.0.1 for local mock server
        vcr_mode: VcrMode::Passthrough,
        mask_responses: true,
        upstream_tls_roots: Some(Arc::new(mock.ca.client_root_store()?)),
        ..ProxyConfig::default()
    };

    let handle = MitmProxy::start(
        cfg,
        Arc::clone(&proxy_ca),
        Arc::new(Mutex::new(vault)),
        Arc::new(Mutex::new(VcrCassette::new())),
        None,
    )
    .await?;

    // 1. Allowed secret is injected upstream, and echoed real secret in response is masked back!
    let (status, body) = send_https_via_proxy(
        handle.addr(),
        &proxy_ca,
        ("127.0.0.1", mock.addr.port()),
        Method::POST,
        "/echo-auth",
        Some(&format!("Bearer {allowed_token}")),
        Bytes::from_static(b"hello"),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let body_str = String::from_utf8_lossy(&body);
    // Upstream echoed the real secret, and StreamOutputMask redacted it back to the phantom token!
    assert!(!body_str.contains("sk-real-allowed-secret-777"));
    assert!(body_str.contains(&allowed_token));

    // 2. Disallowed secret is NOT injected for 127.0.0.1 and is recorded as blocked.
    let (status2, body2) = send_https_via_proxy(
        handle.addr(),
        &proxy_ca,
        ("127.0.0.1", mock.addr.port()),
        Method::POST,
        "/echo-auth",
        Some(&format!("Bearer {blocked_token}")),
        Bytes::from_static(b"check"),
    )
    .await?;
    assert_eq!(status2, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body2).contains(&blocked_token));

    let reports = handle.injection_reports()?;
    assert!(
        reports
            .iter()
            .any(|(_, r)| r.injected.contains(&"ALLOWED_KEY".to_owned()))
    );
    assert!(
        reports
            .iter()
            .any(|(_, r)| r.blocked.contains(&"BLOCKED_KEY".to_owned()))
    );

    // 3. Zero-buffer SSE tee for Anthropic, OpenAI, and Gemini over HTTPS MITM.
    for path in ["/sse/anthropic", "/sse/openai", "/sse/gemini"] {
        let (st, sse_bytes) = send_https_via_proxy(
            handle.addr(),
            &proxy_ca,
            ("127.0.0.1", mock.addr.port()),
            Method::GET,
            path,
            None,
            Bytes::new(),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        assert!(!sse_bytes.is_empty());
    }

    // Wait briefly for side-channel parser tasks to finalize summaries.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let summaries = handle.sse_summaries()?;
    assert_eq!(summaries.len(), 3);
    assert!(
        summaries
            .iter()
            .any(|s| s.provider == LlmProvider::Anthropic && s.text == "Hello from Anthropic")
    );
    assert!(
        summaries
            .iter()
            .any(|s| s.provider == LlmProvider::OpenAi && s.text == "OpenAI stream")
    );
    assert!(
        summaries
            .iter()
            .any(|s| s.provider == LlmProvider::Gemini && s.text == "Gemini ok")
    );

    handle.shutdown().await;
    mock.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn hermetic_vcr_records_and_replays_after_mock_server_shutdown() -> Result<()> {
    let dir = tempdir()?;
    let store = Arc::new(Mutex::new(BloodStore::init(dir.path(), Some("vcr-e2e"))?));

    // Phase A: Record against live local mock HTTPS server.
    let mock = MockHttpsServer::start().await?;
    let mock_port = mock.addr.port();
    let proxy_ca = Arc::new(EphemeralCa::generate()?);

    let record_cfg = ProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        no_proxy: Vec::new(),
        vcr_mode: VcrMode::Record,
        mask_responses: true,
        upstream_tls_roots: Some(Arc::new(mock.ca.client_root_store()?)),
        ..ProxyConfig::default()
    };

    let record_proxy = MitmProxy::start(
        record_cfg,
        Arc::clone(&proxy_ca),
        Arc::new(Mutex::new(PhantomVault::new())),
        Arc::new(Mutex::new(VcrCassette::new())),
        Some(Arc::clone(&store)),
    )
    .await?;

    let (status_live, body_live) = send_https_via_proxy(
        record_proxy.addr(),
        &proxy_ca,
        ("127.0.0.1", mock_port),
        Method::POST,
        "/vcr/data",
        None,
        Bytes::from_static(b"{\"prompt\":\"hi\"}"),
    )
    .await?;
    assert_eq!(status_live, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body_live).contains("live-response"));

    // Shut down BOTH the recording proxy AND the mock HTTPS server completely!
    record_proxy.shutdown().await;
    mock.shutdown().await;

    // Phase B: Load cassette from BloodStore and replay with ZERO upstream server running.
    let loaded_cassette = {
        let guard = store
            .lock()
            .map_err(|_| ProxyError::Http("store lock poisoned".to_owned()))?;
        VcrCassette::load_from_store(&guard)?
    };
    assert_eq!(loaded_cassette.len(), 1);

    let replay_cfg = ProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        no_proxy: Vec::new(),
        vcr_mode: VcrMode::ReplayStrict,
        mask_responses: true,
        upstream_tls_roots: None,
        ..ProxyConfig::default()
    };

    let replay_proxy = MitmProxy::start(
        replay_cfg,
        Arc::clone(&proxy_ca),
        Arc::new(Mutex::new(PhantomVault::new())),
        Arc::new(Mutex::new(loaded_cassette)),
        None,
    )
    .await?;

    // Exact recorded request succeeds deterministically with zero network access.
    let (status_replay, body_replay) = send_https_via_proxy(
        replay_proxy.addr(),
        &proxy_ca,
        ("127.0.0.1", mock_port),
        Method::POST,
        "/vcr/data",
        None,
        Bytes::from_static(b"{\"prompt\":\"hi\"}"),
    )
    .await?;
    assert_eq!(status_replay, StatusCode::OK);
    assert_eq!(body_replay, body_live);

    // Unrecorded request fails cleanly with 502 Bad Gateway in strict hermetic mode.
    let (status_miss, body_miss) = send_https_via_proxy(
        replay_proxy.addr(),
        &proxy_ca,
        ("127.0.0.1", mock_port),
        Method::POST,
        "/vcr/unrecorded",
        None,
        Bytes::from_static(b"{}"),
    )
    .await?;
    assert_eq!(status_miss, StatusCode::BAD_GATEWAY);
    assert!(String::from_utf8_lossy(&body_miss).contains("hermetic VCR miss"));

    replay_proxy.shutdown().await;
    Ok(())
}

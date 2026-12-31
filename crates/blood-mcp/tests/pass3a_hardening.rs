//! Hardening Pass 3A tests for `blood-mcp`:
//! - Streaming `GET /mcp` SSE passthrough (zero buffering, first chunk arrives before close)
//! - Streaming `POST /mcp` SSE with `notifications/progress` + multi-line `data:` + async VCR recording
//! - Compressed (`gzip`) upstream response decompression
//! - Phantom Vault header & URL injection on `HttpMcpProxy`
//! - `_meta.progressToken` stripped from `JsonRpcRequest::vcr_fingerprint`
//! - Stdio proxy resilience to non-JSON server banners and malformed client JSON (`-32700`)

use blood_mcp::{
    HttpMcpProxy, HttpMcpProxyConfig, JsonRpcId, JsonRpcRequest, JsonRpcResponse, McpCassette,
    McpError, Result, StdioProxyConfig, proxy_stdio_streams,
};
use blood_proxy::{PhantomVault, VcrMode};
use blood_store::BloodStore;
use bytes::Bytes;
use flate2::{Compression, write::GzEncoder};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::{Body, Frame};
use hyper::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::io::Write;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

struct ChannelBody {
    rx: mpsc::UnboundedReceiver<std::result::Result<Frame<Bytes>, BoxError>>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

#[test]
fn vcr_fingerprint_ignores_meta_progress_token() {
    let r1 = JsonRpcRequest::new(
        JsonRpcId::Number(1),
        "tools/call",
        Some(serde_json::json!({
            "name": "search",
            "arguments": {"q": "blood"},
            "_meta": {"progressToken": "tok-aaa-111"}
        })),
    );
    let r2 = JsonRpcRequest::new(
        JsonRpcId::Number(2),
        "tools/call",
        Some(serde_json::json!({
            "name": "search",
            "arguments": {"q": "blood"},
            "_meta": {"progressToken": "tok-bbb-999"}
        })),
    );
    let r3 = JsonRpcRequest::new(
        JsonRpcId::Number(3),
        "tools/call",
        Some(serde_json::json!({
            "name": "search",
            "arguments": {"q": "blood"}
        })),
    );
    assert_eq!(r1.vcr_fingerprint(), r2.vcr_fingerprint());
    assert_eq!(r1.vcr_fingerprint(), r3.vcr_fingerprint());
}

#[tokio::test]
async fn stdio_proxy_skips_server_banners_and_returns_parse_error_on_bad_client_json() -> Result<()>
{
    let (client_to_proxy_w, client_to_proxy_r) = duplex(8192);
    let (proxy_to_client_w, proxy_to_client_r) = duplex(8192);
    let (proxy_to_server_w, proxy_to_server_r) = duplex(8192);
    let (server_to_proxy_w, server_to_proxy_r) = duplex(8192);

    // Mock stdio MCP server: emits non-JSON startup banners, waits for the forwarded
    // JSON-RPC request before responding, and exits cleanly once its stdin reaches EOF.
    let server_task = tokio::spawn(async move {
        let mut reader = BufReader::new(proxy_to_server_r).lines();
        let mut writer = server_to_proxy_w;
        writer
            .write_all(b"MCP Server v1.2.3 starting up...\n[INFO] listening on stdio\n")
            .await?;
        writer.flush().await?;

        while let Some(line) = reader.next_line().await? {
            if line.contains("\"tools/list\"") {
                writer
                    .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[]}}\n")
                    .await?;
                writer.flush().await?;
            }
        }
        Ok::<(), McpError>(())
    });

    let proxy_task = tokio::spawn(async move {
        proxy_stdio_streams(
            BufReader::new(client_to_proxy_r),
            proxy_to_client_w,
            Some((BufReader::new(server_to_proxy_r), proxy_to_server_w)),
            StdioProxyConfig::default(),
        )
        .await
    });

    let mut cw = client_to_proxy_w;
    cw.write_all(
        concat!(
            "{not valid json\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n",
        )
        .as_bytes(),
    )
    .await?;
    cw.flush().await?;
    drop(cw);

    let mut cr = BufReader::new(proxy_to_client_r).lines();
    let mut resps = Vec::new();
    while let Some(line) = cr.next_line().await? {
        resps.push(serde_json::from_str::<JsonRpcResponse>(&line)?);
    }

    let stats = proxy_task
        .await
        .map_err(|e| McpError::Stdio(e.to_string()))??;
    server_task
        .await
        .map_err(|e| McpError::Stdio(e.to_string()))??;

    assert_eq!(stats.requests_seen, 1);
    assert_eq!(stats.responses_forwarded, 1);
    assert_eq!(resps.len(), 2);
    assert!(
        resps
            .iter()
            .any(|r| r.error.as_ref().map(|e| e.code) == Some(-32700)),
        "expected -32700 Parse Error response in {resps:?}"
    );
    assert!(
        resps
            .iter()
            .any(|r| r.id == JsonRpcId::Number(1) && r.result.is_some()),
        "expected valid id=1 response in {resps:?}"
    );
    Ok(())
}

#[tokio::test]
async fn http_mcp_streams_get_and_post_sse_decompresses_gzip_and_injects_vault() -> Result<()> {
    let dir = tempdir()?;
    let store = Arc::new(Mutex::new(BloodStore::init(dir.path(), Some("mcp-3a"))?));

    let mut vault = PhantomVault::new();
    let real_secret = "sk-mcp-real-secret-42";
    let phantom = vault.register("MCP_TOKEN", real_secret, vec!["127.0.0.1".to_owned()])?;
    let vault_arc = Arc::new(Mutex::new(vault));

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let upstream_addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (release_get_tx, release_get_rx) = oneshot::channel::<()>();
    let release_get_rx = Arc::new(Mutex::new(Some(release_get_rx)));

    let server_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let rx_holder = Arc::clone(&release_get_rx);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let rx_holder = Arc::clone(&rx_holder);
                            async move {
                                let method = req.method().clone();
                                let path = req.uri().path().to_owned();
                                let auth = req
                                    .headers()
                                    .get(AUTHORIZATION)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();

                                // 1. Long-lived GET SSE stream: sends first event immediately,
                                // then waits for release_get_rx before closing.
                                if method == Method::GET {
                                    let rx_opt = rx_holder.lock().ok().and_then(|mut g| g.take());
                                    let (tx, rx) = mpsc::unbounded_channel::<std::result::Result<Frame<Bytes>, BoxError>>();
                                    let _ = tx.send(Ok(Frame::data(Bytes::from_static(
                                        b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/ping\"}\n\n",
                                    ))));
                                    tokio::spawn(async move {
                                        if let Some(release) = rx_opt {
                                            let _ = release.await;
                                        }
                                        drop(tx);
                                    });
                                    let body: BoxBody<Bytes, BoxError> = ChannelBody { rx }.boxed();
                                    let mut resp = Response::new(body);
                                    resp.headers_mut().insert(
                                        CONTENT_TYPE,
                                        "text/event-stream".parse().unwrap_or_else(|_| unreachable!()),
                                    );
                                    return Ok::<_, hyper::Error>(resp);
                                }

                                // 2. POST /mcp-gzip: returns gzip-compressed JSON-RPC echoing auth header.
                                if path == "/mcp-gzip" {
                                    let payload = serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": 9,
                                        "result": {"echo_auth": auth}
                                    })
                                    .to_string();
                                    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                                    let _ = enc.write_all(payload.as_bytes());
                                    let gz = enc.finish().unwrap_or_default();
                                    let body: BoxBody<Bytes, BoxError> = Full::new(Bytes::from(gz))
                                        .map_err(|never| match never {})
                                        .boxed();
                                    let mut resp = Response::new(body);
                                    resp.headers_mut().insert(
                                        CONTENT_TYPE,
                                        "application/json".parse().unwrap_or_else(|_| unreachable!()),
                                    );
                                    resp.headers_mut().insert(
                                        CONTENT_ENCODING,
                                        "gzip".parse().unwrap_or_else(|_| unreachable!()),
                                    );
                                    return Ok(resp);
                                }

                                // 3. POST /mcp: returns SSE with notifications/progress + multi-line data final response.
                                let sse = concat!(
                                    "event: message\n",
                                    "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":50}}\n\n",
                                    "event: message\n",
                                    "data: {\"jsonrpc\":\"2.0\",\n",
                                    "data: \"id\":7,\n",
                                    "data: \"result\":{\"ok\":true}}\n\n",
                                );
                                let body: BoxBody<Bytes, BoxError> = Full::new(Bytes::from_static(sse.as_bytes()))
                                    .map_err(|never| match never {})
                                    .boxed();
                                let mut resp = Response::new(body);
                                resp.headers_mut().insert(
                                    CONTENT_TYPE,
                                    "text/event-stream".parse().unwrap_or_else(|_| unreachable!()),
                                );
                                Ok(resp)
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
            }
        }
    });

    // Proxy A: SSE streaming GET + POST.
    let cassette_arc = Arc::new(Mutex::new(McpCassette::new()));
    let proxy = HttpMcpProxy::start(HttpMcpProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        upstream_url: Some(format!("http://{upstream_addr}/mcp")),
        vcr_mode: VcrMode::Record,
        cassette: Arc::clone(&cassette_arc),
        store: Some(Arc::clone(&store)),
        vault: Some(Arc::clone(&vault_arc)),
        ..HttpMcpProxyConfig::default()
    })
    .await?;

    // Test 1: GET /mcp streams first SSE frame BEFORE upstream closes!
    let tcp = TcpStream::connect(proxy.addr()).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("/mcp")
        .header("host", proxy.addr().to_string())
        .header(AUTHORIZATION, format!("Bearer {}", proxy.auth_token()))
        .body(Full::new(Bytes::new()))
        .map_err(|e| McpError::Http(e.to_string()))?;
    let mut get_resp = sender
        .send_request(get_req)
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let first_frame = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        get_resp.body_mut().frame(),
    )
    .await
    .map_err(|_| McpError::Http("GET SSE hung waiting for EOF".to_owned()))?;
    assert!(first_frame.is_some());
    // Now release the upstream GET stream so it finishes cleanly.
    let _ = release_get_tx.send(());

    // Test 2: POST /mcp streams SSE preserving progress notification + records final response.
    let tcp2 = TcpStream::connect(proxy.addr()).await?;
    let (mut sender2, conn2) = hyper::client::conn::http1::handshake(TokioIo::new(tcp2))
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn2.await;
    });
    let post_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", proxy.addr().to_string())
        .header(AUTHORIZATION, format!("Bearer {}", proxy.auth_token()))
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"slow_tool","arguments":{}}}"#,
        )))
        .map_err(|e| McpError::Http(e.to_string()))?;
    let post_resp = sender2
        .send_request(post_req)
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    assert_eq!(post_resp.status(), StatusCode::OK);
    let post_bytes = post_resp
        .into_body()
        .collect()
        .await
        .map_err(|e| McpError::Http(e.to_string()))?
        .to_bytes();
    let post_text = String::from_utf8_lossy(&post_bytes);
    assert!(post_text.contains("notifications/progress"));
    assert!(post_text.contains("\"ok\":true"));

    proxy.shutdown().await;
    // After shutdown drains background tasks, cassette must have recorded the response!
    assert_eq!(
        cassette_arc.lock().map(|c| c.len()).unwrap_or(0),
        1,
        "expected async SSE recording task to persist final JSON-RPC response"
    );

    // Test 3: Compressed gzip upstream + Phantom Vault injection & response masking.
    let proxy_gz = HttpMcpProxy::start(HttpMcpProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        upstream_url: Some(format!("http://{upstream_addr}/mcp-gzip")),
        vcr_mode: VcrMode::Passthrough,
        vault: Some(Arc::clone(&vault_arc)),
        auth_token: Some(phantom.clone()),
        ..HttpMcpProxyConfig::default()
    })
    .await?;

    let tcp3 = TcpStream::connect(proxy_gz.addr()).await?;
    let (mut sender3, conn3) = hyper::client::conn::http1::handshake(TokioIo::new(tcp3))
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn3.await;
    });
    let gz_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", proxy_gz.addr().to_string())
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {phantom}"))
        .body(Full::new(Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{}}"#,
        )))
        .map_err(|e| McpError::Http(e.to_string()))?;
    let gz_resp = sender3
        .send_request(gz_req)
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    assert_eq!(gz_resp.status(), StatusCode::OK);
    assert!(gz_resp.headers().get(CONTENT_ENCODING).is_none());
    let gz_body = gz_resp
        .into_body()
        .collect()
        .await
        .map_err(|e| McpError::Http(e.to_string()))?
        .to_bytes();
    let gz_str = String::from_utf8_lossy(&gz_body);
    // Upstream received real_secret and echoed it; proxy masked it back to phantom!
    assert!(!gz_str.contains(real_secret));
    assert!(gz_str.contains(&phantom));

    proxy_gz.shutdown().await;
    let _ = stop_tx.send(());
    let _ = server_task.await;
    Ok(())
}

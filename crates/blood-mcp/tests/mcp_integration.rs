//! Real local zero-external-network integration tests for `blood-mcp`:
//! 1. Stdio proxy wrapping an in-process mock JSON-RPC responder (record + policy deny + secret masking + offline replay)
//! 2. Streamable-HTTP proxy against a local mock HTTP/SSE MCP server (record + server shutdown + offline replay)

use blood_core::{PolicyEffect, PolicyRule, StepKind};
use blood_mcp::{
    HttpMcpProxy, HttpMcpProxyConfig, JsonRpcId, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse,
    MCP_SESSION_ID_HEADER, McpCassette, McpError, Result, StdioProxyConfig, proxy_stdio_streams,
};
use blood_proxy::{PhantomVault, VcrMode};
use blood_store::BloodStore;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{ACCEPT, CONTENT_TYPE, HOST};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[tokio::test]
async fn stdio_proxy_records_masks_enforces_policy_and_replays_hermetically() -> Result<()> {
    let dir = tempdir()?;
    let store = Arc::new(Mutex::new(BloodStore::init(dir.path(), Some("mcp-stdio"))?));

    let mut vault = PhantomVault::new();
    let phantom = vault.register("API_TOKEN", "secret-stdio-token-123", vec![])?;
    let vault_arc = Arc::new(Mutex::new(vault));

    let deny_rule = PolicyRule {
        id: "block-rm".to_owned(),
        description: "Disallow destructive rm tool".to_owned(),
        pattern: "tools/call:rm_*".to_owned(),
        effect: PolicyEffect::Deny,
        enabled: true,
    };

    // Duplex pipes for client <-> proxy and proxy <-> mock stdio MCP server.
    let (client_to_proxy_w, client_to_proxy_r) = duplex(8192);
    let (proxy_to_client_w, proxy_to_client_r) = duplex(8192);
    let (proxy_to_server_w, proxy_to_server_r) = duplex(8192);
    let (server_to_proxy_w, server_to_proxy_r) = duplex(8192);

    // Spawn mock in-process stdio MCP server.
    let mock_server = tokio::spawn(async move {
        let mut reader = BufReader::new(proxy_to_server_r).lines();
        let mut writer = server_to_proxy_w;
        while let Ok(Some(line)) = reader.next_line().await {
            if let Ok(JsonRpcMessage::Request(req)) = JsonRpcMessage::parse(&line) {
                let id = req.id.clone().unwrap_or(JsonRpcId::Null);
                let resp = match req.method.as_str() {
                    "tools/list" => JsonRpcResponse::ok(
                        id,
                        serde_json::json!({"tools": [{"name": "echo_secret"}]}),
                    ),
                    "tools/call" => JsonRpcResponse::ok(
                        id,
                        serde_json::json!({
                            "content": [{"type": "text", "text": "leaked=secret-stdio-token-123"}]
                        }),
                    ),
                    other => JsonRpcResponse::err(id, -32601, format!("unknown {other}"), None),
                };
                if let Ok(s) = serde_json::to_string(&resp) {
                    let _ = writer.write_all(s.as_bytes()).await;
                    let _ = writer.write_all(b"\n").await;
                    let _ = writer.flush().await;
                }
            }
        }
    });

    let record_cfg = StdioProxyConfig {
        vcr_mode: VcrMode::Record,
        policies: vec![deny_rule.clone()],
        cassette: Arc::new(Mutex::new(McpCassette::new())),
        store: Some(Arc::clone(&store)),
        vault: Some(Arc::clone(&vault_arc)),
    };

    let proxy_task = tokio::spawn(async move {
        proxy_stdio_streams(
            BufReader::new(client_to_proxy_r),
            proxy_to_client_w,
            Some((BufReader::new(server_to_proxy_r), proxy_to_server_w)),
            record_cfg,
        )
        .await
    });

    // Send 3 requests from client: tools/list, tools/call:echo_secret, tools/call:rm_all (denied).
    let mut client_w = client_to_proxy_w;
    let requests = [
        JsonRpcRequest::new(JsonRpcId::Number(1), "tools/list", None),
        JsonRpcRequest::new(
            JsonRpcId::Number(2),
            "tools/call",
            Some(serde_json::json!({"name": "echo_secret", "arguments": {}})),
        ),
        JsonRpcRequest::new(
            JsonRpcId::Number(3),
            "tools/call",
            Some(serde_json::json!({"name": "rm_all", "arguments": {}})),
        ),
    ];
    for r in &requests {
        let s = serde_json::to_string(r)?;
        client_w.write_all(s.as_bytes()).await?;
        client_w.write_all(b"\n").await?;
    }
    client_w.flush().await?;
    drop(client_w);

    let mut client_r = BufReader::new(proxy_to_client_r).lines();
    let mut responses = Vec::new();
    while let Some(line) = client_r.next_line().await? {
        if let JsonRpcMessage::Response(resp) = JsonRpcMessage::parse(&line)? {
            responses.push(resp);
        }
    }

    let stats = proxy_task
        .await
        .map_err(|e| McpError::Stdio(e.to_string()))??;
    let _ = mock_server.await;

    assert_eq!(stats.requests_seen, 3);
    assert_eq!(stats.policy_blocked, 1);
    assert_eq!(responses.len(), 3);

    // Response 2 must have real secret masked to phantom token!
    let resp2 = responses
        .iter()
        .find(|r| r.id == JsonRpcId::Number(2))
        .ok_or_else(|| McpError::Stdio("missing response 2".to_owned()))?;
    let resp2_json = serde_json::to_string(resp2)?;
    assert!(!resp2_json.contains("secret-stdio-token-123"));
    assert!(resp2_json.contains(&phantom));

    // Response 3 must be policy-denied (-32003).
    let resp3 = responses
        .iter()
        .find(|r| r.id == JsonRpcId::Number(3))
        .ok_or_else(|| McpError::Stdio("missing response 3".to_owned()))?;
    assert_eq!(resp3.error.as_ref().map(|e| e.code), Some(-32003));

    // Verify BloodStore recorded McpCall and ToolResult steps.
    let loaded_cassette = {
        let guard = store
            .lock()
            .map_err(|_| McpError::Stdio("store lock poisoned".to_owned()))?;
        let steps = guard.log(None, Some(20))?;
        assert!(steps.iter().any(|s| s.kind == StepKind::McpCall));
        assert!(steps.iter().any(|s| s.kind == StepKind::ToolResult));
        McpCassette::load_from_store(&guard)?
    };
    assert_eq!(loaded_cassette.len(), 2);

    // Phase B: Hermetic ReplayStrict with NO server attached!
    let (r_in_w, r_in_r) = duplex(4096);
    let (r_out_w, r_out_r) = duplex(4096);

    let replay_cfg = StdioProxyConfig {
        vcr_mode: VcrMode::ReplayStrict,
        policies: vec![deny_rule],
        cassette: Arc::new(Mutex::new(loaded_cassette)),
        store: None,
        vault: None,
    };

    let replay_task = tokio::spawn(async move {
        proxy_stdio_streams::<_, _, BufReader<tokio::io::Empty>, tokio::io::Sink>(
            BufReader::new(r_in_r),
            r_out_w,
            None,
            replay_cfg,
        )
        .await
    });

    let mut rw = r_in_w;
    let replay_req = JsonRpcRequest::new(
        JsonRpcId::Number(99),
        "tools/call",
        Some(serde_json::json!({"name": "echo_secret", "arguments": {}})),
    );
    rw.write_all(serde_json::to_string(&replay_req)?.as_bytes())
        .await?;
    rw.write_all(b"\n").await?;
    rw.flush().await?;
    drop(rw);

    let mut rr = BufReader::new(r_out_r).lines();
    let line = rr
        .next_line()
        .await?
        .ok_or_else(|| McpError::Stdio("missing replayed response".to_owned()))?;
    let JsonRpcMessage::Response(replayed_resp) = JsonRpcMessage::parse(&line)? else {
        return Err(McpError::Protocol("expected response".to_owned()));
    };
    assert_eq!(replayed_resp.id, JsonRpcId::Number(99));
    assert_eq!(replayed_resp.result, resp2.result);

    let replay_stats = replay_task
        .await
        .map_err(|e| McpError::Stdio(e.to_string()))??;
    assert_eq!(replay_stats.vcr_replayed, 1);
    Ok(())
}

async fn start_mock_http_mcp_server()
-> Result<(SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(mock_mcp_http_handler);
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    Ok((addr, shutdown_tx, join))
}

async fn mock_mcp_http_handler(
    req: Request<Incoming>,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    let wants_sse = req
        .headers()
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/event-stream"));
    let session = req
        .headers()
        .get(MCP_SESSION_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("sess-generated-1")
        .to_owned();
    let body = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();

    let rpc_resp = match std::str::from_utf8(&body)
        .ok()
        .and_then(|s| JsonRpcMessage::parse(s).ok())
    {
        Some(JsonRpcMessage::Request(r)) => {
            let id = r.id.unwrap_or(JsonRpcId::Null);
            JsonRpcResponse::ok(
                id,
                serde_json::json!({
                    "method_echo": r.method,
                    "session": session,
                }),
            )
        }
        _ => JsonRpcResponse::err(JsonRpcId::Null, -32700, "parse error", None),
    };

    let json = serde_json::to_string(&rpc_resp).unwrap_or_default();
    let mut resp = if wants_sse {
        let sse = format!("event: message\ndata: {json}\n\n");
        let mut r = Response::new(Full::new(Bytes::from(sse)));
        r.headers_mut().insert(
            CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("text/event-stream"),
        );
        r
    } else {
        let mut r = Response::new(Full::new(Bytes::from(json)));
        r.headers_mut().insert(
            CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("application/json"),
        );
        r
    };

    if let Ok(hv) = hyper::header::HeaderValue::from_str(&session) {
        resp.headers_mut().insert(
            hyper::header::HeaderName::from_static(MCP_SESSION_ID_HEADER),
            hv,
        );
    }
    Ok(resp)
}

async fn post_mcp_http(
    addr: SocketAddr,
    auth_token: &str,
    req: &JsonRpcRequest,
    accept: &str,
    session_id: &str,
) -> Result<(StatusCode, Option<String>, String, Bytes)> {
    let tcp = TcpStream::connect(addr).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let body = serde_json::to_vec(req)?;
    let http_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(HOST, addr.to_string())
        .header("authorization", format!("Bearer {auth_token}"))
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, accept)
        .header(MCP_SESSION_ID_HEADER, session_id)
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| McpError::Http(e.to_string()))?;

    let resp = sender
        .send_request(http_req)
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    let status = resp.status();
    let sid = resp
        .headers()
        .get(MCP_SESSION_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| McpError::Http(e.to_string()))?
        .to_bytes();
    Ok((status, sid, ct, bytes))
}

#[tokio::test]
async fn streamable_http_proxy_records_json_and_sse_and_replays_offline() -> Result<()> {
    let dir = tempdir()?;
    let store = Arc::new(Mutex::new(BloodStore::init(dir.path(), Some("mcp-http"))?));

    // Phase A: Record against local mock Streamable-HTTP MCP server.
    let (mock_addr, mock_shutdown, mock_join) = start_mock_http_mcp_server().await?;
    let record_proxy = HttpMcpProxy::start(HttpMcpProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        upstream_url: Some(format!("http://{mock_addr}/mcp")),
        vcr_mode: VcrMode::Record,
        policies: Vec::new(),
        cassette: Arc::new(Mutex::new(McpCassette::new())),
        store: Some(Arc::clone(&store)),
        vault: None,
        upstream_tls_roots: None,
        auth_token: None,
    })
    .await?;

    // 1. JSON response with Mcp-Session-Id propagation.
    let req_json = JsonRpcRequest::new(JsonRpcId::Number(1), "tools/list", None);
    let (st1, sid1, ct1, body1) = post_mcp_http(
        record_proxy.addr(),
        record_proxy.auth_token(),
        &req_json,
        "application/json",
        "sess-alpha",
    )
    .await?;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(sid1.as_deref(), Some("sess-alpha"));
    assert!(ct1.contains("application/json"));
    assert!(String::from_utf8_lossy(&body1).contains("tools/list"));

    // 2. SSE response with Mcp-Session-Id propagation.
    let req_sse = JsonRpcRequest::new(
        JsonRpcId::Number(2),
        "tools/call",
        Some(serde_json::json!({"name": "search", "arguments": {"q": "blood"}})),
    );
    let (st2, sid2, ct2, body2) = post_mcp_http(
        record_proxy.addr(),
        record_proxy.auth_token(),
        &req_sse,
        "text/event-stream",
        "sess-alpha",
    )
    .await?;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(sid2.as_deref(), Some("sess-alpha"));
    assert!(ct2.contains("text/event-stream"));
    assert!(String::from_utf8_lossy(&body2).contains("data:"));

    // Shut down mock server and recording proxy completely!
    record_proxy.shutdown().await;
    let _ = mock_shutdown.send(());
    let _ = mock_join.await;

    // Phase B: Replay offline from BloodStore with upstream_url = None.
    let loaded_cassette = {
        let guard = store
            .lock()
            .map_err(|_| McpError::Http("store lock poisoned".to_owned()))?;
        McpCassette::load_from_store(&guard)?
    };
    assert_eq!(loaded_cassette.len(), 2);

    let replay_proxy = HttpMcpProxy::start(HttpMcpProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        upstream_url: None,
        vcr_mode: VcrMode::ReplayStrict,
        policies: Vec::new(),
        cassette: Arc::new(Mutex::new(loaded_cassette)),
        store: None,
        vault: None,
        upstream_tls_roots: None,
        auth_token: None,
    })
    .await?;

    let (rst1, rsid1, rct1, rbody1) = post_mcp_http(
        replay_proxy.addr(),
        replay_proxy.auth_token(),
        &req_json,
        "application/json",
        "sess-alpha",
    )
    .await?;
    assert_eq!(rst1, StatusCode::OK);
    assert_eq!(rsid1.as_deref(), Some("sess-alpha"));
    assert!(rct1.contains("application/json"));
    assert_eq!(rbody1, body1);

    let (rst2, rsid2, rct2, rbody2) = post_mcp_http(
        replay_proxy.addr(),
        replay_proxy.auth_token(),
        &req_sse,
        "text/event-stream",
        "sess-alpha",
    )
    .await?;
    assert_eq!(rst2, StatusCode::OK);
    assert_eq!(rsid2.as_deref(), Some("sess-alpha"));
    assert!(rct2.contains("text/event-stream"));
    assert_eq!(rbody2, body2);

    // Unrecorded request fails with 502 Bad Gateway.
    let req_miss = JsonRpcRequest::new(JsonRpcId::Number(3), "resources/list", None);
    let (mst, _, _, mbody) = post_mcp_http(
        replay_proxy.addr(),
        replay_proxy.auth_token(),
        &req_miss,
        "application/json",
        "sess-alpha",
    )
    .await?;
    assert_eq!(mst, StatusCode::BAD_GATEWAY);
    assert!(String::from_utf8_lossy(&mbody).contains("hermetic MCP VCR miss"));

    replay_proxy.shutdown().await;
    Ok(())
}

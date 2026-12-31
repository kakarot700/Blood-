#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use blood_core::{PolicyEffect, PolicyRule};
use blood_mcp::{
    HttpMcpProxy, HttpMcpProxyConfig, JsonRpcId, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse,
    McpCassette, McpError, PolicyDecision, StdioProxyConfig, evaluate_policy, proxy_stdio_streams,
    record_mcp_call_step_masked,
};
use blood_proxy::{EphemeralCa, PhantomVault, VcrMode};
use blood_store::BloodStore;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

#[test]
fn deny_precedence_over_allow_and_batch_parsing_and_masked_step_recording() -> Result<(), McpError>
{
    let req = JsonRpcRequest::new(
        JsonRpcId::Number(1),
        "tools/call",
        Some(
            serde_json::json!({"name": "dangerous_tool", "arguments": {"token": "sk-raw-secret-777"}}),
        ),
    );
    // Allow rule listed BEFORE Deny rule: Deny MUST still win.
    let rules = vec![
        PolicyRule {
            id: "allow-all".to_owned(),
            description: "allow".to_owned(),
            effect: PolicyEffect::Allow,
            pattern: "tools/call:*".to_owned(),
            enabled: true,
        },
        PolicyRule {
            id: "deny-danger".to_owned(),
            description: "deny dangerous".to_owned(),
            effect: PolicyEffect::Deny,
            pattern: "tools/call:dangerous_tool".to_owned(),
            enabled: true,
        },
    ];
    let decision = evaluate_policy(&req, &rules);
    assert!(
        matches!(decision, PolicyDecision::Deny { ref rule_id, .. } if rule_id == "deny-danger")
    );

    // JSON-RPC 2.0 batch parsing.
    let batch_json = r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","method":"notifications/initialized"}]"#;
    let parsed = JsonRpcMessage::parse(batch_json)?;
    match parsed {
        JsonRpcMessage::Batch(items) => assert_eq!(items.len(), 2),
        other => panic!("expected Batch, got {other:?}"),
    }

    // Masked McpCall recording: real secret must not appear in BloodStore step payload.
    let dir = tempdir()?;
    let mut store = BloodStore::init(dir.path(), Some("mcp-mask"))?;
    let mut vault = PhantomVault::new();
    let phantom = vault
        .register("TOK", "sk-raw-secret-777", vec!["*".to_owned()])
        .unwrap();
    let step_id = record_mcp_call_step_masked(&mut store, &req, Some(&vault))?;
    let step = store.get_step(&step_id)?;
    let payload_hash = step
        .payload_blob
        .as_ref()
        .expect("McpCall step must store payload in CAS");
    let (_, payload_bytes) = store.cas().get(payload_hash)?;
    let payload_str = String::from_utf8_lossy(&payload_bytes);
    assert!(!payload_str.contains("sk-raw-secret-777"));
    assert!(payload_str.contains(&phantom));

    Ok(())
}

#[tokio::test]
async fn stdio_proxy_handles_server_notifications_and_out_of_order_responses()
-> Result<(), McpError> {
    let (client_to_proxy_w, client_to_proxy_r) = duplex(8192);
    let (proxy_to_client_w, proxy_to_client_r) = duplex(8192);
    let (proxy_to_server_w, proxy_to_server_r) = duplex(8192);
    let (server_to_proxy_w, server_to_proxy_r) = duplex(8192);

    let secret = "sk-concurrent-secret-55555";
    let mut vault = PhantomVault::new();
    let phantom = vault
        .register("CONC", secret, vec!["*".to_owned()])
        .unwrap();

    // Server reads 2 requests, emits unsolicited server notification, then replies id=2 BEFORE id=1!
    let server_task = tokio::spawn(async move {
        let mut r = BufReader::new(proxy_to_server_r).lines();
        let mut w = server_to_proxy_w;
        let _line1 = r.next_line().await.unwrap().unwrap();
        let _line2 = r.next_line().await.unwrap().unwrap();

        let notif = JsonRpcRequest::notification(
            "notifications/progress",
            Some(serde_json::json!({"progress": 50, "note": format!("leak:{secret}")})),
        );
        let resp2 = JsonRpcResponse::ok(
            JsonRpcId::Number(2),
            serde_json::json!({"order": "second-first", "secret": secret}),
        );
        let resp1 = JsonRpcResponse::ok(
            JsonRpcId::Number(1),
            serde_json::json!({"order": "first-second"}),
        );
        for msg in [
            serde_json::to_string(&notif).unwrap(),
            serde_json::to_string(&resp2).unwrap(),
            serde_json::to_string(&resp1).unwrap(),
        ] {
            w.write_all(msg.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
        }
        w.flush().await.unwrap();
        drop(w);
    });

    let cfg = StdioProxyConfig {
        vcr_mode: VcrMode::Record,
        policies: Vec::new(),
        cassette: Arc::new(Mutex::new(McpCassette::new())),
        store: None,
        vault: Some(Arc::new(Mutex::new(vault))),
    };

    let proxy_task = tokio::spawn(async move {
        proxy_stdio_streams(
            BufReader::new(client_to_proxy_r),
            proxy_to_client_w,
            Some((BufReader::new(server_to_proxy_r), proxy_to_server_w)),
            cfg,
        )
        .await
    });

    let mut cw = client_to_proxy_w;
    for id in [1, 2] {
        let req = JsonRpcRequest::new(JsonRpcId::Number(id), "tools/list", None);
        cw.write_all(serde_json::to_string(&req)?.as_bytes())
            .await?;
        cw.write_all(b"\n").await?;
    }
    cw.flush().await?;
    drop(cw);

    let mut cr = BufReader::new(proxy_to_client_r).lines();
    let mut got_notif = false;
    let mut got_ids = Vec::new();
    while let Some(line) = cr.next_line().await? {
        assert!(!line.contains(secret), "secret leaked over stdio: {line}");
        match JsonRpcMessage::parse(&line)? {
            JsonRpcMessage::Request(n) if n.method == "notifications/progress" => {
                got_notif = true;
                assert!(line.contains(&phantom));
            }
            JsonRpcMessage::Response(r) => {
                if r.id == JsonRpcId::Number(2) {
                    assert!(line.contains(&phantom));
                }
                got_ids.push(r.id);
            }
            _ => {}
        }
    }

    let _ = proxy_task.await.unwrap()?;
    let _ = server_task.await;
    assert!(got_notif, "expected server-initiated notification");
    assert_eq!(got_ids, vec![JsonRpcId::Number(2), JsonRpcId::Number(1)]);
    Ok(())
}

#[tokio::test]
async fn http_mcp_supports_https_upstream_headers_get_delete_and_replay_202() -> Result<(), McpError>
{
    let ca = EphemeralCa::generate().map_err(|e| McpError::Http(e.to_string()))?;
    let server_tls = ca
        .server_config_for_host("localhost")
        .map_err(|e| McpError::Http(e.to_string()))?;
    let acceptor = TlsAcceptor::from(server_tls);

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(ca.ca_cert_der().to_vec().into())
        .map_err(|e| McpError::Http(e.to_string()))?;

    let secret = "sk-https-mcp-secret-88888";
    let mut vault = PhantomVault::new();
    let phantom = vault
        .register("HTTPS_MCP", secret, vec!["localhost".to_owned()])
        .unwrap();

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
                    let acceptor = acceptor.clone();
                    let secret_val = secret_owned.clone();
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(stream).await else { return };
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let secret_val = secret_val.clone();
                            async move {
                                let auth = req
                                    .headers()
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                let proto = req
                                    .headers()
                                    .get("mcp-protocol-version")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                match *req.method() {
                                    hyper::Method::GET => {
                                        Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .header("content-type", "text/event-stream")
                                                .body(Full::new(Bytes::from(format!(
                                                    "data: leak={secret_val}\n\n"
                                                ))))
                                                .unwrap(),
                                        )
                                    }
                                    hyper::Method::DELETE => {
                                        Ok(Response::builder()
                                            .status(StatusCode::NO_CONTENT)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap())
                                    }
                                    _ => {
                                        let resp = JsonRpcResponse::ok(
                                            JsonRpcId::Number(1),
                                            serde_json::json!({
                                                "auth": auth,
                                                "proto": proto,
                                                "secret": secret_val,
                                            }),
                                        );
                                        Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(
                                                serde_json::to_vec(&resp).unwrap(),
                                            )))
                                            .unwrap())
                                    }
                                }
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(tls_stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    let proxy = HttpMcpProxy::start(HttpMcpProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        upstream_url: Some(format!("https://localhost:{}/mcp", upstream_addr.port())),
        vcr_mode: VcrMode::Passthrough,
        policies: Vec::new(),
        cassette: Arc::new(Mutex::new(McpCassette::new())),
        store: None,
        vault: Some(Arc::new(Mutex::new(vault))),
        upstream_tls_roots: Some(Arc::new(roots)),
        auth_token: Some("client-token".to_owned()),
    })
    .await?;

    // 1. POST over HTTPS upstream forwards Authorization & MCP-Protocol-Version and masks secret.
    let stream = TcpStream::connect(proxy.addr()).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let rpc = JsonRpcRequest::new(JsonRpcId::Number(1), "tools/list", None);
    let post_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", proxy.addr().to_string())
        .header("content-type", "application/json")
        .header("authorization", "Bearer client-token")
        .header("mcp-protocol-version", "2025-03-26")
        .body(Full::new(Bytes::from(serde_json::to_vec(&rpc)?)))
        .unwrap();
    let post_resp = sender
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
    let post_str = String::from_utf8_lossy(&post_bytes);
    assert!(post_str.contains("Bearer client-token"));
    assert!(post_str.contains("2025-03-26"));
    assert!(!post_str.contains(secret));
    assert!(post_str.contains(&phantom));

    // 2. GET SSE passthrough masks secret.
    let stream_get = TcpStream::connect(proxy.addr()).await?;
    let (mut sender_get, conn_get) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream_get))
            .await
            .map_err(|e| McpError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn_get.await;
    });
    let get_req = Request::builder()
        .method("GET")
        .uri("/mcp")
        .header("host", proxy.addr().to_string())
        .header("authorization", format!("Bearer {}", proxy.auth_token()))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let get_resp = sender_get
        .send_request(get_req)
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_bytes = get_resp
        .into_body()
        .collect()
        .await
        .map_err(|e| McpError::Http(e.to_string()))?
        .to_bytes();
    let get_str = String::from_utf8_lossy(&get_bytes);
    assert!(!get_str.contains(secret));
    assert!(get_str.contains(&phantom));

    // 3. DELETE passthrough returns 204 No Content.
    let stream_del = TcpStream::connect(proxy.addr()).await?;
    let (mut sender_del, conn_del) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream_del))
            .await
            .map_err(|e| McpError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn_del.await;
    });
    let del_req = Request::builder()
        .method("DELETE")
        .uri("/mcp")
        .header("host", proxy.addr().to_string())
        .header("authorization", format!("Bearer {}", proxy.auth_token()))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let del_resp = sender_del
        .send_request(del_req)
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

    proxy.shutdown().await;
    let _ = shutdown_tx.send(());
    let _ = server_task.await;

    // 4. ReplayStrict returns 202 Accepted for JSON-RPC notifications.
    let replay_proxy = HttpMcpProxy::start(HttpMcpProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        upstream_url: None,
        vcr_mode: VcrMode::ReplayStrict,
        policies: Vec::new(),
        cassette: Arc::new(Mutex::new(McpCassette::new())),
        store: None,
        vault: None,
        upstream_tls_roots: None,
        auth_token: None,
    })
    .await?;
    let stream_n = TcpStream::connect(replay_proxy.addr()).await?;
    let (mut sender_n, conn_n) = hyper::client::conn::http1::handshake(TokioIo::new(stream_n))
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn_n.await;
    });
    let notif = JsonRpcRequest::notification("notifications/initialized", None);
    let notif_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", replay_proxy.addr().to_string())
        .header("content-type", "application/json")
        .header(
            "authorization",
            format!("Bearer {}", replay_proxy.auth_token()),
        )
        .body(Full::new(Bytes::from(serde_json::to_vec(&notif)?)))
        .unwrap();
    let notif_resp = sender_n
        .send_request(notif_req)
        .await
        .map_err(|e| McpError::Http(e.to_string()))?;
    assert_eq!(notif_resp.status(), StatusCode::ACCEPTED);
    replay_proxy.shutdown().await;

    Ok(())
}

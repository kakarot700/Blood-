//! MCP Streamable-HTTP proxy built on `hyper 1.13.1` + `hyper-util 0.1.23`.
//!
//! Proxies `POST` JSON-RPC 2.0 requests (preserving `Mcp-Session-Id`) to an upstream MCP server
//! or serves deterministic recorded responses from an [`McpCassette`] in `VcrMode::ReplayStrict`.
//! Supports both `application/json` and `text/event-stream` (SSE) MCP responses.

use crate::error::{McpError, Result};
use crate::protocol::{
    JsonRpcId, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, McpCassette, PolicyDecision,
    evaluate_policy, mask_response_secrets, record_mcp_call_step, record_mcp_result_step,
};
use blood_core::PolicyRule;
use blood_proxy::{PhantomVault, VcrMode};
use blood_store::BloodStore;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::header::{ACCEPT, CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type HttpBody = BoxBody<Bytes, BoxError>;

/// Standard MCP Streamable-HTTP session header name.
pub const MCP_SESSION_ID_HEADER: &str = "mcp-session-id";

/// Configuration for [`HttpMcpProxy`].
#[derive(Clone)]
pub struct HttpMcpProxyConfig {
    pub listen_addr: SocketAddr,
    /// Upstream Streamable-HTTP endpoint URL (e.g. `http://127.0.0.1:8080/mcp`).
    /// May be `None` in `VcrMode::ReplayStrict`.
    pub upstream_url: Option<String>,
    pub vcr_mode: VcrMode,
    pub policies: Vec<PolicyRule>,
    pub cassette: Arc<Mutex<McpCassette>>,
    pub store: Option<Arc<Mutex<BloodStore>>>,
    pub vault: Option<Arc<Mutex<PhantomVault>>>,
}

impl Default for HttpMcpProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            upstream_url: None,
            vcr_mode: VcrMode::Passthrough,
            policies: Vec::new(),
            cassette: Arc::new(Mutex::new(McpCassette::new())),
            store: None,
            vault: None,
        }
    }
}

/// Running handle for an [`HttpMcpProxy`].
pub struct HttpMcpProxyHandle {
    addr: SocketAddr,
    cassette: Arc<Mutex<McpCassette>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl HttpMcpProxyHandle {
    /// Returns the local bound `SocketAddr`.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the local proxy endpoint URL (`http://127.0.0.1:<port>/mcp`).
    #[must_use]
    pub fn endpoint_url(&self) -> String {
        format!("http://{}/mcp", self.addr)
    }

    /// Returns shared access to the MCP cassette.
    #[must_use]
    pub fn cassette(&self) -> &Arc<Mutex<McpCassette>> {
        &self.cassette
    }

    /// Gracefully stops the HTTP proxy.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join_handle.await;
    }
}

/// Local `hyper` Streamable-HTTP MCP proxy server.
pub struct HttpMcpProxy;

impl HttpMcpProxy {
    /// Starts the local Streamable-HTTP MCP proxy and returns a handle.
    pub async fn start(config: HttpMcpProxyConfig) -> Result<HttpMcpProxyHandle> {
        let listener = TcpListener::bind(config.listen_addr).await?;
        let addr = listener.local_addr()?;
        let cassette = Arc::clone(&config.cassette);
        let shared = Arc::new(config);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            break;
                        };
                        let cfg = Arc::clone(&shared);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                handle_mcp_http(req, Arc::clone(&cfg))
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                }
            }
        });

        Ok(HttpMcpProxyHandle {
            addr,
            cassette,
            shutdown_tx: Some(shutdown_tx),
            join_handle,
        })
    }
}

async fn handle_mcp_http(
    req: Request<Incoming>,
    config: Arc<HttpMcpProxyConfig>,
) -> std::result::Result<Response<HttpBody>, hyper::Error> {
    if req.method() != Method::POST {
        return Ok(json_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "MCP Streamable-HTTP proxy expects POST",
        ));
    }

    let session_id = req
        .headers()
        .get(MCP_SESSION_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let accept_hdr = req
        .headers()
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let body_bytes = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(err) => {
            return Ok(json_error_response(
                StatusCode::BAD_REQUEST,
                &format!("failed to read body: {err}"),
            ));
        }
    };

    let Ok(body_str) = std::str::from_utf8(&body_bytes) else {
        return Ok(json_error_response(
            StatusCode::BAD_REQUEST,
            "request body must be valid UTF-8 JSON-RPC",
        ));
    };

    let parsed = match JsonRpcMessage::parse(body_str) {
        Ok(JsonRpcMessage::Request(r)) => r,
        Ok(JsonRpcMessage::Response(_)) => {
            return Ok(json_error_response(
                StatusCode::BAD_REQUEST,
                "expected JSON-RPC request",
            ));
        }
        Err(err) => {
            return Ok(json_error_response(
                StatusCode::BAD_REQUEST,
                &err.to_string(),
            ));
        }
    };

    // 1. Policy check.
    if let PolicyDecision::Deny { rule_id, reason } = evaluate_policy(&parsed, &config.policies) {
        let resp = JsonRpcResponse::err(
            parsed.id.clone().unwrap_or(JsonRpcId::Null),
            -32003,
            format!("blocked by policy '{rule_id}': {reason}"),
            None,
        );
        return Ok(json_rpc_http_response(
            StatusCode::FORBIDDEN,
            &resp,
            session_id.as_deref(),
        ));
    }

    // 2. Record outbound MCP call step.
    if let Some(store_arc) = &config.store
        && let Ok(mut store) = store_arc.lock()
    {
        let _ = record_mcp_call_step(&mut store, &parsed);
    }

    // 3. Hermetic VCR replay mode (zero network access).
    if config.vcr_mode == VcrMode::ReplayStrict {
        let replayed = config
            .cassette
            .lock()
            .ok()
            .and_then(|mut c| c.replay(&parsed));

        return match replayed {
            Some(resp) => {
                let wants_sse = accept_hdr
                    .as_deref()
                    .is_some_and(|a| a.contains("text/event-stream"));
                if wants_sse {
                    Ok(sse_rpc_http_response(&resp, session_id.as_deref()))
                } else {
                    Ok(json_rpc_http_response(
                        StatusCode::OK,
                        &resp,
                        session_id.as_deref(),
                    ))
                }
            }
            None => {
                let resp = JsonRpcResponse::err(
                    parsed.id.clone().unwrap_or(JsonRpcId::Null),
                    -32001,
                    format!(
                        "hermetic MCP VCR miss for '{}' (fingerprint {})",
                        parsed.method,
                        parsed.vcr_fingerprint()
                    ),
                    None,
                );
                Ok(json_rpc_http_response(
                    StatusCode::BAD_GATEWAY,
                    &resp,
                    session_id.as_deref(),
                ))
            }
        };
    }

    // 4. Forward to upstream Streamable-HTTP MCP server.
    let Some(upstream_url) = config.upstream_url.as_deref() else {
        return Ok(json_error_response(
            StatusCode::BAD_GATEWAY,
            "upstream_url not configured",
        ));
    };

    let upstream_resp = match forward_to_upstream(
        upstream_url,
        &body_bytes,
        session_id.as_deref(),
        accept_hdr.as_deref(),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                &err.to_string(),
            ));
        }
    };

    let status = upstream_resp.status();
    let resp_session = upstream_resp
        .headers()
        .get(MCP_SESSION_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or(session_id);
    let is_sse = upstream_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

    let raw_body = match upstream_resp.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(err) => {
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                &format!("failed to read upstream response: {err}"),
            ));
        }
    };

    let vault_snapshot = config
        .vault
        .as_ref()
        .and_then(|v| v.lock().ok().map(|g| g.clone()));

    let rpc_resp = if is_sse {
        extract_jsonrpc_from_sse(&raw_body)
    } else {
        std::str::from_utf8(&raw_body)
            .ok()
            .and_then(|s| serde_json::from_str::<JsonRpcResponse>(s).ok())
    };

    if let Some(raw_rpc) = rpc_resp {
        let final_rpc = match persist_and_mask(&parsed, &raw_rpc, vault_snapshot.as_ref(), &config)
        {
            Ok(r) => r,
            Err(err) => {
                return Ok(json_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &err.to_string(),
                ));
            }
        };
        if is_sse {
            return Ok(sse_rpc_http_response(&final_rpc, resp_session.as_deref()));
        }
        return Ok(json_rpc_http_response(
            status,
            &final_rpc,
            resp_session.as_deref(),
        ));
    }

    // Fallback for non-JSON-RPC responses (e.g. 202 Accepted for notifications).
    let mut headers = HeaderMap::new();
    if let Some(sid) = resp_session
        && let Ok(hv) = HeaderValue::from_str(&sid)
    {
        headers.insert(HeaderName::from_static(MCP_SESSION_ID_HEADER), hv);
    }
    let body: HttpBody = Full::new(raw_body).map_err(|never| match never {}).boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    Ok(resp)
}

fn persist_and_mask(
    req: &JsonRpcRequest,
    raw_resp: &JsonRpcResponse,
    vault: Option<&PhantomVault>,
    config: &HttpMcpProxyConfig,
) -> Result<JsonRpcResponse> {
    let (step_id, masked) = if let Some(store_arc) = &config.store {
        let mut store = store_arc
            .lock()
            .map_err(|_| McpError::Http("store lock poisoned".to_owned()))?;
        let (sid, m) = record_mcp_result_step(&mut store, req, raw_resp, vault)?;
        (Some(sid), m)
    } else {
        (None, mask_response_secrets(raw_resp, vault)?)
    };

    if config.vcr_mode == VcrMode::Record {
        let exchange = config
            .cassette
            .lock()
            .map_err(|_| McpError::Http("cassette lock poisoned".to_owned()))?
            .record(req.clone(), masked.clone());

        if let Some(store_arc) = &config.store {
            let mut store = store_arc
                .lock()
                .map_err(|_| McpError::Http("store lock poisoned".to_owned()))?;
            McpCassette::persist_exchange(&mut store, step_id.as_ref(), &exchange)?;
        }
    }

    Ok(masked)
}

async fn forward_to_upstream(
    upstream_url: &str,
    body: &Bytes,
    session_id: Option<&str>,
    accept: Option<&str>,
) -> Result<Response<Incoming>> {
    let uri: Uri = upstream_url
        .parse()
        .map_err(|e| McpError::Http(format!("invalid upstream URL '{upstream_url}': {e}")))?;
    let host = uri
        .host()
        .ok_or_else(|| McpError::Http(format!("upstream URL missing host: '{upstream_url}'")))?;
    let port = uri.port_u16().unwrap_or(80);
    let path = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

    let tcp = TcpStream::connect((host, port))
        .await
        .map_err(|e| McpError::Http(format!("failed to connect upstream {host}:{port}: {e}")))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|e| McpError::Http(format!("upstream handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(HOST, format!("{host}:{port}"))
        .header(CONTENT_TYPE, "application/json")
        .header(
            ACCEPT,
            accept.unwrap_or("application/json, text/event-stream"),
        );

    if let Some(sid) = session_id {
        builder = builder.header(MCP_SESSION_ID_HEADER, sid);
    }

    let req = builder
        .body(Full::new(body.clone()))
        .map_err(|e| McpError::Http(format!("failed to build upstream request: {e}")))?;

    sender
        .send_request(req)
        .await
        .map_err(|e| McpError::Http(format!("upstream MCP request failed: {e}")))
}

fn extract_jsonrpc_from_sse(raw: &[u8]) -> Option<JsonRpcResponse> {
    let text = std::str::from_utf8(raw).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("data:") {
            let payload = rest.trim();
            if let Ok(resp) = serde_json::from_str::<JsonRpcResponse>(payload) {
                return Some(resp);
            }
        }
    }
    None
}

fn json_rpc_http_response(
    status: StatusCode,
    rpc: &JsonRpcResponse,
    session_id: Option<&str>,
) -> Response<HttpBody> {
    let bytes = serde_json::to_vec(rpc).unwrap_or_default();
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Some(sid) = session_id
        && let Ok(hv) = HeaderValue::from_str(sid)
    {
        headers.insert(HeaderName::from_static(MCP_SESSION_ID_HEADER), hv);
    }
    let body: HttpBody = Full::new(Bytes::from(bytes))
        .map_err(|never| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    resp
}

fn sse_rpc_http_response(rpc: &JsonRpcResponse, session_id: Option<&str>) -> Response<HttpBody> {
    let json = serde_json::to_string(rpc).unwrap_or_default();
    let sse = format!("event: message\ndata: {json}\n\n");
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    if let Some(sid) = session_id
        && let Ok(hv) = HeaderValue::from_str(sid)
    {
        headers.insert(HeaderName::from_static(MCP_SESSION_ID_HEADER), hv);
    }
    let body: HttpBody = Full::new(Bytes::from(sse))
        .map_err(|never| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    *resp.headers_mut() = headers;
    resp
}

fn json_error_response(status: StatusCode, message: &str) -> Response<HttpBody> {
    let payload = serde_json::json!({
        "error": message,
        "status": status.as_u16(),
    })
    .to_string();
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let body: HttpBody = Full::new(Bytes::from(payload))
        .map_err(|never| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    resp
}

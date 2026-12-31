//! MCP Streamable-HTTP proxy built on `hyper 1.13.1`, `hyper-util 0.1.23`, and `tokio-rustls`
//! (`ring` + `webpki-roots`).
//!
//! Proxies `POST` (JSON-RPC 2.0 single & batch), `GET` (SSE passthrough), and `DELETE` requests
//! to HTTP or HTTPS upstream MCP servers while preserving `Mcp-Session-Id`, `Authorization`,
//! `MCP-Protocol-Version`, `Last-Event-ID`, and non-hop-by-hop headers, or serves deterministic
//! recorded responses from an [`McpCassette`] in `VcrMode::ReplayStrict`.

use crate::error::{McpError, Result};
use crate::protocol::{
    JsonRpcId, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, McpCassette, PolicyDecision,
    evaluate_policy, mask_response_secrets, record_mcp_call_step_masked, record_mcp_result_step,
};
use blood_core::PolicyRule;
use blood_proxy::{
    PhantomVault, ResponseEncoding, SseTeeBody, VcrMode, decompress_body_bounded,
    ensure_ring_provider, normalize_host, ring_crypto_provider,
};
use blood_store::BloodStore;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::header::{
    ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue, ORIGIN, WWW_AUTHENTICATE,
};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
#[allow(deprecated)]
use ring::constant_time::verify_slices_are_equal;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type HttpBody = BoxBody<Bytes, BoxError>;

/// Standard MCP Streamable-HTTP session header name.
pub const MCP_SESSION_ID_HEADER: &str = "mcp-session-id";

/// Maximum accepted HTTP request/response body size (16 MiB) to prevent OOM DoS.
pub const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Configuration for [`HttpMcpProxy`].
#[derive(Clone)]
pub struct HttpMcpProxyConfig {
    pub listen_addr: SocketAddr,
    /// Upstream Streamable-HTTP endpoint URL (e.g. `https://mcp.example.com/mcp` or
    /// `http://127.0.0.1:8080/mcp`). May be `None` in `VcrMode::ReplayStrict`.
    pub upstream_url: Option<String>,
    pub vcr_mode: VcrMode,
    pub policies: Vec<PolicyRule>,
    pub cassette: Arc<Mutex<McpCassette>>,
    pub store: Option<Arc<Mutex<BloodStore>>>,
    pub vault: Option<Arc<Mutex<PhantomVault>>>,
    /// Optional custom TLS root store for verifying HTTPS upstreams (defaults to WebPKI roots).
    pub upstream_tls_roots: Option<Arc<RootCertStore>>,
    /// Optional explicit bearer token required via `Authorization: Bearer <token>`.
    /// When `None`, a 32-byte CSPRNG hex token is auto-generated on startup.
    pub auth_token: Option<String>,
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
            upstream_tls_roots: None,
            auth_token: None,
        }
    }
}

/// Running handle for an [`HttpMcpProxy`].
pub struct HttpMcpProxyHandle {
    addr: SocketAddr,
    auth_token: String,
    cassette: Arc<Mutex<McpCassette>>,
    bg_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl HttpMcpProxyHandle {
    /// Returns the local bound `SocketAddr`.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the active bearer authentication token required in `Authorization: Bearer <token>`.
    #[must_use]
    pub fn auth_token(&self) -> &str {
        &self.auth_token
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

    /// Gracefully stops the HTTP proxy and drains background SSE recording tasks.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join_handle.await;
        let tasks = if let Ok(mut guard) = self.bg_tasks.lock() {
            std::mem::take(&mut *guard)
        } else {
            Vec::new()
        };
        for task in tasks {
            let _ = task.await;
        }
    }
}

struct SharedHttpState {
    config: HttpMcpProxyConfig,
    auth_token: String,
    tls_config: Arc<ClientConfig>,
    bg_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

/// Generates a 32-byte CSPRNG hex-encoded bearer token using `ring::rand::SystemRandom`.
pub fn generate_bearer_token() -> Result<String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes).map_err(|_| {
        McpError::Http("CSPRNG failed to generate MCP HTTP bearer token".to_owned())
    })?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

/// Local `hyper` Streamable-HTTP MCP proxy server.
pub struct HttpMcpProxy;

impl HttpMcpProxy {
    /// Starts the local Streamable-HTTP MCP proxy and returns a handle.
    pub async fn start(config: HttpMcpProxyConfig) -> Result<HttpMcpProxyHandle> {
        ensure_ring_provider();
        let auth_token = match &config.auth_token {
            Some(tok) => {
                if tok.trim().is_empty() {
                    return Err(McpError::Http(
                        "MCP HTTP auth_token must not be empty".to_owned(),
                    ));
                }
                tok.clone()
            }
            None => generate_bearer_token()?,
        };
        let tls_config = Arc::new(build_upstream_tls_config(
            config.upstream_tls_roots.as_ref(),
        )?);
        let listener = TcpListener::bind(config.listen_addr).await?;
        let addr = listener.local_addr()?;
        let cassette = Arc::clone(&config.cassette);
        let bg_tasks = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(SharedHttpState {
            config,
            auth_token: auth_token.clone(),
            tls_config,
            bg_tasks: Arc::clone(&bg_tasks),
        });
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let (stream, _peer) = match accepted {
                            Ok(pair) => pair,
                            Err(_) => {
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                                continue;
                            }
                        };
                        let st = Arc::clone(&shared);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                handle_mcp_http(req, Arc::clone(&st))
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
            auth_token,
            cassette,
            bg_tasks,
            shutdown_tx: Some(shutdown_tx),
            join_handle,
        })
    }
}

async fn handle_mcp_http(
    req: Request<Incoming>,
    state: Arc<SharedHttpState>,
) -> std::result::Result<Response<HttpBody>, hyper::Error> {
    if let Err(msg) = validate_local_request_security(req.headers(), state.config.listen_addr) {
        return Ok(json_error_response(StatusCode::FORBIDDEN, &msg));
    }

    if !verify_bearer_token(req.headers(), &state.auth_token) {
        return Ok(unauthorized_bearer_response(
            "missing or invalid Authorization: Bearer token",
        ));
    }

    let method = req.method().clone();
    match method {
        Method::POST => {
            if !has_json_content_type(req.headers()) {
                return Ok(json_error_response(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "MCP Streamable-HTTP POST requires Content-Type: application/json",
                ));
            }
            handle_mcp_post(req, state).await
        }
        Method::GET | Method::DELETE => handle_mcp_passthrough(req, method, state).await,
        _ => Ok(json_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "MCP Streamable-HTTP proxy expects POST, GET, or DELETE",
        )),
    }
}

fn is_loopback_hostname(host: &str, listen_addr: SocketAddr) -> bool {
    let norm = normalize_host(host);
    if norm.is_empty() {
        return false;
    }
    if norm == "localhost" {
        return true;
    }
    if let Ok(ip) = norm.parse::<IpAddr>() {
        return ip.is_loopback() || ip == listen_addr.ip();
    }
    false
}

fn validate_local_request_security(
    headers: &HeaderMap,
    listen_addr: SocketAddr,
) -> std::result::Result<(), String> {
    // DNS rebinding protection: if Host is present, require a loopback host.
    if let Some(host_val) = headers.get(HOST) {
        let host_str = host_val
            .to_str()
            .map_err(|_| "invalid Host header".to_owned())?;
        if !is_loopback_hostname(host_str, listen_addr) {
            return Err(format!(
                "rejected non-loopback Host header '{host_str}' (DNS rebinding protection)"
            ));
        }
    }

    // CSRF protection: if Origin is present, require a loopback origin.
    if let Some(origin_val) = headers.get(ORIGIN) {
        let origin_str = origin_val
            .to_str()
            .map_err(|_| "invalid Origin header".to_owned())?;
        let uri: Uri = origin_str
            .parse()
            .map_err(|_| format!("rejected malformed Origin header '{origin_str}'"))?;
        let Some(auth) = uri.authority() else {
            return Err(format!(
                "rejected Origin header without host '{origin_str}'"
            ));
        };
        if !is_loopback_hostname(auth.host(), listen_addr) {
            return Err(format!("rejected cross-origin request from '{origin_str}'"));
        }
    }

    Ok(())
}

fn has_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let lower = ct.to_ascii_lowercase();
            lower.contains("application/json") || lower.contains("+json")
        })
}

async fn handle_mcp_passthrough(
    req: Request<Incoming>,
    method: Method,
    state: Arc<SharedHttpState>,
) -> std::result::Result<Response<HttpBody>, hyper::Error> {
    let config = &state.config;
    let req_headers = req.headers().clone();

    if config.vcr_mode == VcrMode::ReplayStrict {
        let status = if method == Method::DELETE {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::BAD_GATEWAY
        };
        if status == StatusCode::NO_CONTENT {
            let body: HttpBody = Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed();
            let mut resp = Response::new(body);
            *resp.status_mut() = StatusCode::NO_CONTENT;
            return Ok(resp);
        }
        return Ok(json_error_response(
            StatusCode::BAD_GATEWAY,
            "GET SSE stream is unavailable in ReplayStrict mode",
        ));
    }

    let Some(upstream_url) = config.upstream_url.as_deref() else {
        return Ok(json_error_response(
            StatusCode::BAD_GATEWAY,
            "upstream_url not configured",
        ));
    };

    let upstream_resp = match forward_to_upstream(
        upstream_url,
        method,
        &req_headers,
        Bytes::new(),
        &state.tls_config,
        config.vault.as_ref(),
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
    let mut resp_headers = upstream_resp.headers().clone();
    let encoding = ResponseEncoding::from_header_value(
        resp_headers
            .get(CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
    );
    let is_sse = resp_headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
    strip_hop_by_hop_headers(&mut resp_headers);
    resp_headers.remove(CONTENT_LENGTH);
    if encoding != ResponseEncoding::Identity {
        resp_headers.remove(CONTENT_ENCODING);
    }

    if is_sse {
        let output_mask = build_output_mask_from_config(config);
        let (tee_tx, _tee_rx) = tokio::sync::mpsc::unbounded_channel();
        let tee =
            SseTeeBody::new_with_encoding(upstream_resp.into_body(), tee_tx, output_mask, encoding);
        let body: HttpBody = tee.map_err(|e| -> BoxError { Box::new(e) }).boxed();
        let mut resp = Response::new(body);
        *resp.status_mut() = status;
        *resp.headers_mut() = resp_headers;
        return Ok(resp);
    }

    let raw_body = match Limited::new(upstream_resp.into_body(), MAX_HTTP_BODY_BYTES)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(err) => {
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                &format!("failed to read upstream response: {err}"),
            ));
        }
    };
    let decoded = if encoding != ResponseEncoding::Identity {
        let Some(bytes) = decompress_body_bounded(encoding, &raw_body, MAX_HTTP_BODY_BYTES) else {
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                "decompressed upstream response exceeded maximum allowed size",
            ));
        };
        Bytes::from(bytes)
    } else {
        raw_body
    };

    let masked_bytes = mask_raw_bytes(&decoded, config);
    let body: HttpBody = Full::new(masked_bytes)
        .map_err(|never| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = resp_headers;
    Ok(resp)
}

async fn handle_mcp_post(
    req: Request<Incoming>,
    state: Arc<SharedHttpState>,
) -> std::result::Result<Response<HttpBody>, hyper::Error> {
    let config = &state.config;
    let req_headers = req.headers().clone();
    let session_id = req_headers
        .get(MCP_SESSION_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let accept_hdr = req_headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let body_bytes = match Limited::new(req.into_body(), MAX_HTTP_BODY_BYTES)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(err) => {
            if err
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                return Ok(json_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &format!("request body exceeded limit of {MAX_HTTP_BODY_BYTES} bytes"),
                ));
            }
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

    let parsed_msg = match JsonRpcMessage::parse(body_str) {
        Ok(m) => m,
        Err(err) => {
            return Ok(json_error_response(
                StatusCode::BAD_REQUEST,
                &err.to_string(),
            ));
        }
    };

    let parsed = match parsed_msg {
        JsonRpcMessage::Request(r) => r,
        JsonRpcMessage::Batch(items) => {
            return Ok(handle_mcp_post_batch(
                items,
                &req_headers,
                body_bytes,
                session_id.as_deref(),
                &state,
            )
            .await);
        }
        JsonRpcMessage::Response(_) => {
            return Ok(json_error_response(
                StatusCode::BAD_REQUEST,
                "expected JSON-RPC request",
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

    let vault_snapshot = config
        .vault
        .as_ref()
        .and_then(|v| v.lock().ok().map(|g| g.clone()));

    // 2. Record outbound MCP call step (with secret masking).
    if let Some(store_arc) = &config.store
        && let Ok(mut store) = store_arc.lock()
    {
        let _ = record_mcp_call_step_masked(&mut store, &parsed, vault_snapshot.as_ref());
    }

    // 3. Hermetic VCR replay mode (zero network access).
    if config.vcr_mode == VcrMode::ReplayStrict {
        if parsed.is_notification() {
            return Ok(accepted_notification_response(session_id.as_deref()));
        }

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
        Method::POST,
        &req_headers,
        body_bytes,
        &state.tls_config,
        config.vault.as_ref(),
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
    let mut resp_headers = upstream_resp.headers().clone();
    let encoding = ResponseEncoding::from_header_value(
        resp_headers
            .get(CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
    );
    let resp_session = resp_headers
        .get(MCP_SESSION_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or(session_id);
    let is_sse = resp_headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

    if is_sse {
        strip_hop_by_hop_headers(&mut resp_headers);
        resp_headers.remove(CONTENT_LENGTH);
        if encoding != ResponseEncoding::Identity {
            resp_headers.remove(CONTENT_ENCODING);
        }
        if let Some(sid) = &resp_session
            && let Ok(hv) = HeaderValue::from_str(sid)
        {
            resp_headers.insert(HeaderName::from_static(MCP_SESSION_ID_HEADER), hv);
        }

        let output_mask = vault_snapshot
            .as_ref()
            .filter(|v| !v.is_empty())
            .and_then(|v| v.build_output_mask().ok());
        let (tee_tx, mut tee_rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();

        let bg_state = Arc::clone(&state);
        let bg_req = parsed;
        let bg_vault = vault_snapshot;
        let task = tokio::spawn(async move {
            let mut captured = Vec::new();
            while let Some(chunk) = tee_rx.recv().await {
                captured.extend_from_slice(&chunk);
            }
            if let Some(raw_rpc) = extract_jsonrpc_from_sse(&captured, bg_req.id.as_ref()) {
                let _ = persist_and_mask(&bg_req, &raw_rpc, bg_vault.as_ref(), &bg_state.config);
            }
        });
        if let Ok(mut guard) = state.bg_tasks.lock() {
            guard.push(task);
        }

        let tee =
            SseTeeBody::new_with_encoding(upstream_resp.into_body(), tee_tx, output_mask, encoding);
        let body: HttpBody = tee.map_err(|e| -> BoxError { Box::new(e) }).boxed();
        let mut resp = Response::new(body);
        *resp.status_mut() = status;
        *resp.headers_mut() = resp_headers;
        return Ok(resp);
    }

    let raw_body = match Limited::new(upstream_resp.into_body(), MAX_HTTP_BODY_BYTES)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(err) => {
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                &format!("failed to read upstream response: {err}"),
            ));
        }
    };
    let decoded_body = if encoding != ResponseEncoding::Identity {
        let Some(bytes) = decompress_body_bounded(encoding, &raw_body, MAX_HTTP_BODY_BYTES) else {
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                "decompressed upstream response exceeded maximum allowed size",
            ));
        };
        Bytes::from(bytes)
    } else {
        raw_body
    };

    let rpc_resp = std::str::from_utf8(&decoded_body)
        .ok()
        .and_then(|s| serde_json::from_str::<JsonRpcResponse>(s).ok());

    if let Some(raw_rpc) = rpc_resp {
        let final_rpc = match persist_and_mask(&parsed, &raw_rpc, vault_snapshot.as_ref(), config) {
            Ok(r) => r,
            Err(err) => {
                return Ok(json_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &err.to_string(),
                ));
            }
        };
        return Ok(json_rpc_http_response(
            status,
            &final_rpc,
            resp_session.as_deref(),
        ));
    }

    // Fallback for non-JSON-RPC responses (e.g. 202 Accepted or plain text): mask secrets!
    let masked_fallback = mask_raw_bytes(&decoded_body, config);
    let mut headers = HeaderMap::new();
    if let Some(sid) = resp_session
        && let Ok(hv) = HeaderValue::from_str(&sid)
    {
        headers.insert(HeaderName::from_static(MCP_SESSION_ID_HEADER), hv);
    }
    let body: HttpBody = Full::new(masked_fallback)
        .map_err(|never| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    Ok(resp)
}

async fn handle_mcp_post_batch(
    items: Vec<JsonRpcMessage>,
    req_headers: &HeaderMap,
    raw_body: Bytes,
    session_id: Option<&str>,
    state: &SharedHttpState,
) -> Response<HttpBody> {
    let config = &state.config;
    let vault_snapshot = config
        .vault
        .as_ref()
        .and_then(|v| v.lock().ok().map(|g| g.clone()));

    let mut requests = Vec::new();
    for item in items {
        let JsonRpcMessage::Request(req) = item else {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "JSON-RPC batch POST must contain only requests/notifications",
            );
        };
        if let PolicyDecision::Deny { rule_id, reason } = evaluate_policy(&req, &config.policies) {
            let err_resp = JsonRpcResponse::err(
                req.id.unwrap_or(JsonRpcId::Null),
                -32003,
                format!("blocked by policy '{rule_id}': {reason}"),
                None,
            );
            return json_rpc_http_response(StatusCode::FORBIDDEN, &err_resp, session_id);
        }
        if let Some(store_arc) = &config.store
            && let Ok(mut store) = store_arc.lock()
        {
            let _ = record_mcp_call_step_masked(&mut store, &req, vault_snapshot.as_ref());
        }
        requests.push(req);
    }

    if config.vcr_mode == VcrMode::ReplayStrict {
        let mut responses = Vec::new();
        for req in &requests {
            if req.is_notification() {
                continue;
            }
            let replayed = config.cassette.lock().ok().and_then(|mut c| c.replay(req));
            match replayed {
                Some(r) => responses.push(r),
                None => responses.push(JsonRpcResponse::err(
                    req.id.clone().unwrap_or(JsonRpcId::Null),
                    -32001,
                    format!(
                        "hermetic MCP VCR miss for '{}' (fingerprint {})",
                        req.method,
                        req.vcr_fingerprint()
                    ),
                    None,
                )),
            }
        }
        if responses.is_empty() {
            return accepted_notification_response(session_id);
        }
        let bytes = serde_json::to_vec(&responses).unwrap_or_default();
        return raw_json_http_response(StatusCode::OK, Bytes::from(bytes), session_id);
    }

    let Some(upstream_url) = config.upstream_url.as_deref() else {
        return json_error_response(StatusCode::BAD_GATEWAY, "upstream_url not configured");
    };

    let upstream_resp = match forward_to_upstream(
        upstream_url,
        Method::POST,
        req_headers,
        raw_body,
        &state.tls_config,
        config.vault.as_ref(),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return json_error_response(StatusCode::BAD_GATEWAY, &err.to_string()),
    };

    let status = upstream_resp.status();
    let encoding = ResponseEncoding::from_header_value(
        upstream_resp
            .headers()
            .get(CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
    );
    let resp_session = upstream_resp
        .headers()
        .get(MCP_SESSION_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| session_id.map(str::to_owned));
    let raw_upstream_bytes = match Limited::new(upstream_resp.into_body(), MAX_HTTP_BODY_BYTES)
        .collect()
        .await
    {
        Ok(b) => b.to_bytes(),
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_GATEWAY,
                &format!("failed to read upstream batch response: {err}"),
            );
        }
    };
    let upstream_bytes = if encoding != ResponseEncoding::Identity {
        let Some(bytes) =
            decompress_body_bounded(encoding, &raw_upstream_bytes, MAX_HTTP_BODY_BYTES)
        else {
            return json_error_response(
                StatusCode::BAD_GATEWAY,
                "decompressed upstream batch response exceeded maximum allowed size",
            );
        };
        Bytes::from(bytes)
    } else {
        raw_upstream_bytes
    };

    if let Ok(raw_resps) = serde_json::from_slice::<Vec<JsonRpcResponse>>(&upstream_bytes) {
        let mut final_resps = Vec::with_capacity(raw_resps.len());
        for raw_rpc in &raw_resps {
            if let Some(matching_req) = requests.iter().find(|r| r.id.as_ref() == Some(&raw_rpc.id))
            {
                match persist_and_mask(matching_req, raw_rpc, vault_snapshot.as_ref(), config) {
                    Ok(masked) => final_resps.push(masked),
                    Err(err) => {
                        return json_error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &err.to_string(),
                        );
                    }
                }
            } else if let Ok(masked) = mask_response_secrets(raw_rpc, vault_snapshot.as_ref()) {
                final_resps.push(masked);
            }
        }
        let bytes = serde_json::to_vec(&final_resps).unwrap_or_default();
        return raw_json_http_response(status, Bytes::from(bytes), resp_session.as_deref());
    }

    let masked_fallback = mask_raw_bytes(&upstream_bytes, config);
    raw_json_http_response(status, masked_fallback, resp_session.as_deref())
}

fn build_output_mask_from_config(
    config: &HttpMcpProxyConfig,
) -> Option<blood_proxy::StreamOutputMask> {
    let vault_arc = config.vault.as_ref()?;
    let vault = vault_arc.lock().ok()?;
    if vault.is_empty() {
        return None;
    }
    vault.build_output_mask().ok()
}

fn mask_raw_bytes(raw: &Bytes, config: &HttpMcpProxyConfig) -> Bytes {
    let Some(vault_arc) = &config.vault else {
        return raw.clone();
    };
    let Ok(vault) = vault_arc.lock() else {
        return raw.clone();
    };
    if vault.is_empty() {
        return raw.clone();
    }
    let Ok(mask) = vault.build_output_mask() else {
        return raw.clone();
    };
    Bytes::from(mask.mask_all(raw))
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
    method: Method,
    incoming_headers: &HeaderMap,
    body: Bytes,
    tls_config: &Arc<ClientConfig>,
    vault: Option<&Arc<Mutex<PhantomVault>>>,
) -> Result<Response<Incoming>> {
    let uri: Uri = upstream_url
        .parse()
        .map_err(|e| McpError::Http(format!("invalid upstream URL '{upstream_url}': {e}")))?;
    let is_https = uri.scheme_str() == Some("https");
    let host = uri
        .host()
        .ok_or_else(|| McpError::Http(format!("upstream URL missing host: '{upstream_url}'")))?;
    let default_port = if is_https { 443 } else { 80 };
    let port = uri.port_u16().unwrap_or(default_port);
    let raw_path = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let connect_host = host.trim_matches(|c| c == '[' || c == ']');

    let mut out_headers = incoming_headers.clone();
    strip_hop_by_hop_headers(&mut out_headers);
    out_headers.remove(CONTENT_LENGTH);
    out_headers.remove(HOST);

    let host_header = if port == default_port {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    if let Ok(hv) = HeaderValue::from_str(&host_header) {
        out_headers.insert(HOST, hv);
    }
    if method == Method::POST && !out_headers.contains_key(CONTENT_TYPE) {
        out_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    if !out_headers.contains_key(ACCEPT) {
        out_headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
    }
    // Prefer uncompressed upstream responses for reliable streaming SSE parsing and masking.
    out_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    // Inject Phantom Vault secrets into headers and query string if configured and host-authorized.
    let path = if let Some(vault_arc) = vault
        && let Ok(guard) = vault_arc.lock()
    {
        let _ = guard.inject_headers_for_host(connect_host, &mut out_headers);
        guard.inject_url_for_host(connect_host, raw_path).text
    } else {
        raw_path.to_owned()
    };

    let mut builder = Request::builder().method(method).uri(path.as_str());
    if let Some(hdrs) = builder.headers_mut() {
        *hdrs = out_headers;
    }
    let req = builder
        .body(Full::new(body))
        .map_err(|e| McpError::Http(format!("failed to build upstream request: {e}")))?;

    let tcp = TcpStream::connect((connect_host, port))
        .await
        .map_err(|e| McpError::Http(format!("failed to connect upstream {host}:{port}: {e}")))?;

    if is_https {
        let connector = TlsConnector::from(Arc::clone(tls_config));
        let server_name = parse_server_name(connect_host)?;
        let tls_stream = connector.connect(server_name, tcp).await.map_err(|e| {
            McpError::Http(format!(
                "upstream TLS handshake failed for {host}:{port}: {e}"
            ))
        })?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| McpError::Http(format!("upstream HTTPS handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| McpError::Http(format!("upstream MCP HTTPS request failed: {e}")))
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| McpError::Http(format!("upstream handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| McpError::Http(format!("upstream MCP request failed: {e}")))
    }
}

fn build_upstream_tls_config(custom_roots: Option<&Arc<RootCertStore>>) -> Result<ClientConfig> {
    let provider = Arc::new(ring_crypto_provider());
    let roots = match custom_roots {
        Some(store) => (**store).clone(),
        None => {
            let mut store = RootCertStore::empty();
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            store
        }
    };
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| McpError::Http(format!("failed to select client TLS versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

fn parse_server_name(host: &str) -> Result<ServerName<'static>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_owned())
        .map_err(|e| McpError::Http(format!("invalid TLS server name '{host}': {e}")))
}

fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| HeaderName::from_bytes(s.as_bytes()).ok())
        .collect();

    const HOP: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    for name in HOP {
        headers.remove(*name);
    }
    for name in nominated {
        headers.remove(&name);
    }
}

fn extract_jsonrpc_from_sse(
    raw: &[u8],
    expected_id: Option<&JsonRpcId>,
) -> Option<JsonRpcResponse> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut current_data: Vec<&str> = Vec::new();
    let mut last_resp: Option<JsonRpcResponse> = None;

    let flush_event = |data_lines: &mut Vec<&str>,
                       last: &mut Option<JsonRpcResponse>|
     -> Option<JsonRpcResponse> {
        if data_lines.is_empty() {
            return None;
        }
        let joined = data_lines.join("\n");
        data_lines.clear();
        let trimmed = joined.trim();
        if let Ok(resp) = serde_json::from_str::<JsonRpcResponse>(trimmed) {
            if expected_id.is_some_and(|id| id == &resp.id) {
                return Some(resp);
            }
            *last = Some(resp);
        }
        None
    };

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if let Some(matched) = flush_event(&mut current_data, &mut last_resp) {
                return Some(matched);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let payload = rest.strip_prefix(' ').unwrap_or(rest);
            current_data.push(payload);
        }
    }
    if let Some(matched) = flush_event(&mut current_data, &mut last_resp) {
        return Some(matched);
    }
    last_resp
}

fn accepted_notification_response(session_id: Option<&str>) -> Response<HttpBody> {
    let mut headers = HeaderMap::new();
    if let Some(sid) = session_id
        && let Ok(hv) = HeaderValue::from_str(sid)
    {
        headers.insert(HeaderName::from_static(MCP_SESSION_ID_HEADER), hv);
    }
    let body: HttpBody = Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::ACCEPTED;
    *resp.headers_mut() = headers;
    resp
}

fn raw_json_http_response(
    status: StatusCode,
    bytes: Bytes,
    session_id: Option<&str>,
) -> Response<HttpBody> {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Some(sid) = session_id
        && let Ok(hv) = HeaderValue::from_str(sid)
    {
        headers.insert(HeaderName::from_static(MCP_SESSION_ID_HEADER), hv);
    }
    let body: HttpBody = Full::new(bytes).map_err(|never| match never {}).boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    resp
}

fn json_rpc_http_response(
    status: StatusCode,
    rpc: &JsonRpcResponse,
    session_id: Option<&str>,
) -> Response<HttpBody> {
    let bytes = serde_json::to_vec(rpc).unwrap_or_default();
    raw_json_http_response(status, Bytes::from(bytes), session_id)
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

/// Verifies `Authorization: Bearer <token>` in constant time using `ring::constant_time`.
#[must_use]
pub fn verify_bearer_token(headers: &HeaderMap, expected_token: &str) -> bool {
    let Some(auth_val) = headers.get(AUTHORIZATION) else {
        return false;
    };
    let Ok(auth_str) = auth_val.to_str() else {
        return false;
    };
    let Some((scheme, provided)) = auth_str.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") || provided.is_empty() {
        return false;
    }
    #[allow(deprecated)]
    verify_slices_are_equal(provided.as_bytes(), expected_token.as_bytes()).is_ok()
}

fn unauthorized_bearer_response(message: &str) -> Response<HttpBody> {
    let mut resp = json_error_response(StatusCode::UNAUTHORIZED, message);
    resp.headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_loopback_host_origin_and_json_content_type() {
        let listen = SocketAddr::from(([127, 0, 0, 1], 8080));

        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(HOST, HeaderValue::from_static("127.0.0.1:8080"));
        ok_headers.insert(ORIGIN, HeaderValue::from_static("http://localhost:3000"));
        ok_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert!(validate_local_request_security(&ok_headers, listen).is_ok());
        assert!(has_json_content_type(&ok_headers));

        let mut rebind_headers = HeaderMap::new();
        rebind_headers.insert(HOST, HeaderValue::from_static("evil.attacker.com"));
        assert!(validate_local_request_security(&rebind_headers, listen).is_err());

        let mut csrf_headers = HeaderMap::new();
        csrf_headers.insert(HOST, HeaderValue::from_static("127.0.0.1:8080"));
        csrf_headers.insert(ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(validate_local_request_security(&csrf_headers, listen).is_err());

        let mut text_headers = HeaderMap::new();
        text_headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert!(!has_json_content_type(&text_headers));
    }

    #[test]
    fn bearer_token_generation_and_constant_time_verification() -> Result<()> {
        let token = generate_bearer_token()?;
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));

        // Missing header -> rejected
        let empty = HeaderMap::new();
        assert!(!verify_bearer_token(&empty, &token));

        // Invalid token -> rejected
        let mut wrong = HeaderMap::new();
        wrong.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer 0000000000000000"),
        );
        assert!(!verify_bearer_token(&wrong, &token));

        // Non-Bearer scheme -> rejected
        let mut basic = HeaderMap::new();
        basic.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {token}"))
                .map_err(|e| McpError::Http(e.to_string()))?,
        );
        assert!(!verify_bearer_token(&basic, &token));

        // Valid token -> accepted
        let mut valid = HeaderMap::new();
        valid.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|e| McpError::Http(e.to_string()))?,
        );
        assert!(verify_bearer_token(&valid, &token));
        Ok(())
    }

    #[tokio::test]
    async fn http_proxy_enforces_bearer_auth_401_and_200() -> Result<()> {
        let cassette = Arc::new(Mutex::new(McpCassette::new()));
        {
            let req = JsonRpcRequest::new(JsonRpcId::Number(1), "ping", None);
            let resp = JsonRpcResponse::ok(JsonRpcId::Number(1), serde_json::json!({}));
            if let Ok(mut guard) = cassette.lock() {
                guard.record(req, resp);
            }
        }
        let proxy = HttpMcpProxy::start(HttpMcpProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            vcr_mode: VcrMode::ReplayStrict,
            cassette,
            ..HttpMcpProxyConfig::default()
        })
        .await?;
        let token = proxy.auth_token().to_owned();
        assert_eq!(token.len(), 64);

        let send_ping = |auth_header: Option<String>| {
            let addr = proxy.addr();
            async move {
                let stream = TcpStream::connect(addr).await?;
                let (mut sender, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(stream))
                        .await
                        .map_err(|e| McpError::Http(e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let rpc = JsonRpcRequest::new(JsonRpcId::Number(1), "ping", None);
                let mut builder = Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", addr.to_string())
                    .header("content-type", "application/json");
                if let Some(auth) = auth_header {
                    builder = builder.header("authorization", auth);
                }
                let req = builder
                    .body(Full::new(Bytes::from(serde_json::to_vec(&rpc)?)))
                    .map_err(|e| McpError::Http(e.to_string()))?;
                sender
                    .send_request(req)
                    .await
                    .map_err(|e| McpError::Http(e.to_string()))
            }
        };

        // 1. Missing token -> 401 Unauthorized + WWW-Authenticate: Bearer
        let resp_missing = send_ping(None).await?;
        assert_eq!(resp_missing.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp_missing
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );

        // 2. Invalid token -> 401 Unauthorized + WWW-Authenticate: Bearer
        let resp_invalid = send_ping(Some("Bearer wrong-token".to_owned())).await?;
        assert_eq!(resp_invalid.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp_invalid
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );

        // 3. Valid token -> 200 OK
        let resp_valid = send_ping(Some(format!("Bearer {token}"))).await?;
        assert_eq!(resp_valid.status(), StatusCode::OK);

        proxy.shutdown().await;
        Ok(())
    }
}

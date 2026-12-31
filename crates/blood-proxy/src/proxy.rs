//! HTTP/HTTPS MITM proxy built on `hyper 1.13.1`, `hyper-util 0.1.23`, and `tokio-rustls` (`ring`).
//!
//! Features:
//! - Plain HTTP forwarding and HTTPS `CONNECT` TLS MITM with ephemeral ECDSA P-256 leaf certs
//! - `NO_PROXY` bypass rules (`localhost,127.0.0.1,::1` by default) and child-process env builder
//! - Host-allowlisted Phantom Secret injection and streaming output masking
//! - Zero-buffer `SseTeeBody` passthrough for streaming LLM responses
//! - Hermetic VCR recording and strict offline replay

use crate::ca::{EphemeralCa, ensure_ring_provider, normalize_host, ring_crypto_provider};
use crate::error::{ProxyError, Result};
use crate::sse::{ResponseEncoding, SseParser, SseSummary, SseTeeBody, decompress_body};
use crate::vault::{InjectionReport, PhantomVault, StreamOutputMask};
use crate::vcr::{VcrCassette, VcrExchange, VcrMode, VcrRequestKey};
use blood_core::StepKind;
use blood_store::BloodStore;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::header::{
    ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderMap,
    HeaderName, HeaderValue,
};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::{TlsAcceptor, TlsConnector};

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type ProxyBody = BoxBody<Bytes, BoxError>;

/// Default `NO_PROXY` bypass hosts.
pub const DEFAULT_NO_PROXY: &[&str] = &["localhost", "127.0.0.1", "::1"];

/// Configuration for [`MitmProxy`].
#[derive(Clone)]
pub struct ProxyConfig {
    /// Local listen address (defaults to `127.0.0.1:0` for an ephemeral port).
    pub listen_addr: SocketAddr,
    /// Hostnames/IPs that bypass MITM interception.
    pub no_proxy: Vec<String>,
    /// VCR operating mode (`Passthrough`, `Record`, or `ReplayStrict`).
    pub vcr_mode: VcrMode,
    /// Whether to mask real vault secrets appearing in upstream responses.
    pub mask_responses: bool,
    /// Optional custom TLS root store for verifying upstream HTTPS servers (used in local tests
    /// or private CAs).
    pub upstream_tls_roots: Option<Arc<RootCertStore>>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            no_proxy: DEFAULT_NO_PROXY.iter().map(|s| (*s).to_owned()).collect(),
            vcr_mode: VcrMode::Passthrough,
            mask_responses: true,
            upstream_tls_roots: None,
        }
    }
}

/// Shared state for a running [`MitmProxy`].
pub struct ProxyState {
    pub ca: Arc<EphemeralCa>,
    pub config: ProxyConfig,
    pub upstream_tls_config: Arc<ClientConfig>,
    pub vault: Arc<Mutex<PhantomVault>>,
    pub cassette: Arc<Mutex<VcrCassette>>,
    pub store: Option<Arc<Mutex<BloodStore>>>,
    pub sse_summaries: Arc<Mutex<Vec<SseSummary>>>,
    pub injection_reports: Arc<Mutex<Vec<(String, InjectionReport)>>>,
    bg_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

/// Running handle to a started [`MitmProxy`].
pub struct ProxyHandle {
    addr: SocketAddr,
    state: Arc<ProxyState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl ProxyHandle {
    /// Returns the bound local `SocketAddr` (`127.0.0.1:<ephemeral_port>`).
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the proxy HTTP URL (e.g. `http://127.0.0.1:54321`).
    #[must_use]
    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Returns the ephemeral CA used by this proxy.
    #[must_use]
    pub fn ca(&self) -> &Arc<EphemeralCa> {
        &self.state.ca
    }

    /// Returns shared access to the VCR cassette.
    #[must_use]
    pub fn cassette(&self) -> &Arc<Mutex<VcrCassette>> {
        &self.state.cassette
    }

    /// Returns shared access to the Phantom Secret Vault.
    #[must_use]
    pub fn vault(&self) -> &Arc<Mutex<PhantomVault>> {
        &self.state.vault
    }

    /// Returns a snapshot of all completed SSE summaries parsed so far.
    pub fn sse_summaries(&self) -> Result<Vec<SseSummary>> {
        let guard = self
            .state
            .sse_summaries
            .lock()
            .map_err(|_| ProxyError::Http("sse_summaries lock poisoned".to_owned()))?;
        Ok(guard.clone())
    }

    /// Returns a snapshot of all host secret injection/block reports recorded so far.
    pub fn injection_reports(&self) -> Result<Vec<(String, InjectionReport)>> {
        let guard = self
            .state
            .injection_reports
            .lock()
            .map_err(|_| ProxyError::Vault("injection_reports lock poisoned".to_owned()))?;
        Ok(guard.clone())
    }

    /// Builds child-process proxy and CA environment variables (`HTTP_PROXY`, `HTTPS_PROXY`,
    /// `NO_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`) plus phantom
    /// secret tokens from the vault.
    pub fn child_env_vars(&self, ca_cert_path: &Path) -> Result<BTreeMap<String, String>> {
        let vault_guard = self
            .state
            .vault
            .lock()
            .map_err(|_| ProxyError::Vault("vault lock poisoned".to_owned()))?;
        Ok(build_child_proxy_env(
            self.addr,
            ca_cert_path,
            &self.state.config.no_proxy,
            Some(&vault_guard),
        ))
    }

    /// Gracefully stops the proxy listener and drains any in-flight background SSE
    /// parsing/VCR-persistence tasks so no recordings are lost.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join_handle.await;

        let handles: Vec<tokio::task::JoinHandle<()>> = self
            .state
            .bg_tasks
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();
        for handle in handles {
            let _ = handle.await;
        }
    }
}

/// Entry point for starting an HTTP/HTTPS MITM proxy instance.
pub struct MitmProxy;

impl MitmProxy {
    /// Starts the proxy on `config.listen_addr` and returns a [`ProxyHandle`].
    pub async fn start(
        config: ProxyConfig,
        ca: Arc<EphemeralCa>,
        vault: Arc<Mutex<PhantomVault>>,
        cassette: Arc<Mutex<VcrCassette>>,
        store: Option<Arc<Mutex<BloodStore>>>,
    ) -> Result<ProxyHandle> {
        ensure_ring_provider();

        let upstream_tls_config = Arc::new(build_upstream_tls_config(&config)?);
        let listener = TcpListener::bind(config.listen_addr).await?;
        let addr = listener.local_addr()?;

        let state = Arc::new(ProxyState {
            ca,
            config,
            upstream_tls_config,
            vault,
            cassette,
            store,
            sse_summaries: Arc::new(Mutex::new(Vec::new())),
            injection_reports: Arc::new(Mutex::new(Vec::new())),
            bg_tasks: Mutex::new(Vec::new()),
        });

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let loop_state = Arc::clone(&state);

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            break;
                        };
                        let conn_state = Arc::clone(&loop_state);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let service = service_fn(move |req| {
                                handle_proxy_connection(req, Arc::clone(&conn_state))
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .preserve_header_case(true)
                                .title_case_headers(false)
                                .serve_connection(io, service)
                                .with_upgrades()
                                .await;
                        });
                    }
                }
            }
        });

        Ok(ProxyHandle {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            join_handle,
        })
    }
}

/// Checks whether `host` (which may include `:port` or `[ipv6]:port`) matches any `NO_PROXY`
/// bypass rule (`*`, exact host/IP, canonical IPv6, CIDR `10.0.0.0/8`/`fd00::/8`, port-qualified
/// `127.0.0.1:8080`, trailing FQDN dot `localhost.`, or `.domain` suffix).
#[must_use]
pub fn should_bypass_proxy(host: &str, no_proxy: &[String]) -> bool {
    let (parsed_host, parsed_port) = split_optional_host_port(host);
    should_bypass_proxy_for_port(&parsed_host, parsed_port, no_proxy)
}

/// Checks whether `(host, port)` matches any `NO_PROXY` bypass rule.
#[must_use]
pub fn should_bypass_proxy_for_port(host: &str, port: Option<u16>, no_proxy: &[String]) -> bool {
    let normalized = normalize_host(host);
    if normalized.is_empty() {
        return false;
    }
    let target_ip = normalized.parse::<IpAddr>().ok();

    no_proxy.iter().any(|rule| {
        let trimmed = rule.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed == "*" {
            return true;
        }

        // CIDR rule: e.g. `10.0.0.0/8` or `fd00::/8`
        if let Some((net_str, prefix_str)) = trimmed.split_once('/') {
            if let (Some(ip), Ok(net_ip), Ok(prefix_len)) = (
                target_ip,
                net_str
                    .trim_matches(|c| c == '[' || c == ']')
                    .parse::<IpAddr>(),
                prefix_str.parse::<u8>(),
            ) {
                return ip_in_cidr(ip, net_ip, prefix_len);
            }
            return false;
        }

        let (rule_host_raw, rule_port) = split_optional_host_port(&trimmed);
        if let Some(rp) = rule_port
            && port != Some(rp)
        {
            return false;
        }

        let rule_host = rule_host_raw.trim_end_matches('.');
        if rule_host.is_empty() {
            return false;
        }

        // Canonical IP comparison (handles `::1` vs `0:0:0:0:0:0:0:1`).
        if let (Some(ip), Ok(rule_ip)) = (target_ip, rule_host.parse::<IpAddr>()) {
            return ip == rule_ip;
        }

        if let Some(suffix) = rule_host.strip_prefix('.') {
            normalized == suffix
                || (normalized.len() > suffix.len()
                    && normalized.ends_with(suffix)
                    && normalized.as_bytes()[normalized.len() - suffix.len() - 1] == b'.')
        } else {
            normalized == rule_host
        }
    })
}

fn split_optional_host_port(raw: &str) -> (String, Option<u16>) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ip, after)) = rest.split_once(']')
    {
        let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        return (ip.to_ascii_lowercase(), port);
    }
    if trimmed.matches(':').count() == 1
        && let Some((h, p)) = trimmed.split_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.trim_end_matches('.').to_ascii_lowercase(), Some(port));
    }
    (trimmed.trim_end_matches('.').to_ascii_lowercase(), None)
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix_len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix_len > 32 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX
                .checked_shl(32 - u32::from(prefix_len))
                .unwrap_or(0);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix_len > 128 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = u128::MAX
                .checked_shl(128 - u32::from(prefix_len))
                .unwrap_or(0);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// Builds standard proxy & CA trust environment variables for a child process, plus any
/// phantom secret tokens from `vault`.
#[must_use]
pub fn build_child_proxy_env(
    proxy_addr: SocketAddr,
    ca_cert_path: &Path,
    no_proxy: &[String],
    vault: Option<&PhantomVault>,
) -> BTreeMap<String, String> {
    let proxy_url = format!("http://{proxy_addr}");
    let ca_str = ca_cert_path.display().to_string();
    let no_proxy_str = if no_proxy.is_empty() {
        DEFAULT_NO_PROXY.join(",")
    } else {
        no_proxy.join(",")
    };

    let mut env = BTreeMap::new();
    env.insert("HTTP_PROXY".to_owned(), proxy_url.clone());
    env.insert("HTTPS_PROXY".to_owned(), proxy_url.clone());
    env.insert("NO_PROXY".to_owned(), no_proxy_str.clone());
    env.insert("http_proxy".to_owned(), proxy_url.clone());
    env.insert("https_proxy".to_owned(), proxy_url);
    env.insert("no_proxy".to_owned(), no_proxy_str);
    env.insert("SSL_CERT_FILE".to_owned(), ca_str.clone());
    env.insert("NODE_EXTRA_CA_CERTS".to_owned(), ca_str.clone());
    env.insert("REQUESTS_CA_BUNDLE".to_owned(), ca_str.clone());
    env.insert("CURL_CA_BUNDLE".to_owned(), ca_str);

    if let Some(v) = vault {
        for (k, val) in v.phantom_env_vars() {
            env.insert(k, val);
        }
    }
    env
}

#[derive(Debug, Clone)]
struct UpstreamTarget {
    is_https: bool,
    host: String,
    port: u16,
}

async fn handle_proxy_connection(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
) -> std::result::Result<Response<ProxyBody>, hyper::Error> {
    if req.method() == Method::CONNECT {
        return Ok(handle_connect(req, state).await);
    }

    match extract_http_target(&req) {
        Ok(target) => Ok(handle_http_request(req, target, state).await),
        Err(err) => Ok(error_response(StatusCode::BAD_REQUEST, &err.to_string())),
    }
}

async fn handle_connect(req: Request<Incoming>, state: Arc<ProxyState>) -> Response<ProxyBody> {
    let Some(authority) = req.uri().authority() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "CONNECT request missing authority host:port",
        );
    };
    let host = normalize_host(authority.host());
    let port = authority.port_u16().unwrap_or(443);

    // In ReplayStrict mode, disable NO_PROXY live bypass so replay is strictly hermetic.
    if state.config.vcr_mode != VcrMode::ReplayStrict
        && should_bypass_proxy_for_port(&host, Some(port), &state.config.no_proxy)
    {
        let target_addr = format_host_port(&host, port);
        // Connect upstream TCP BEFORE sending 200 OK; return 502 on failure.
        let mut upstream = match TcpStream::connect(&target_addr).await {
            Ok(stream) => stream,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("CONNECT bypass failed to reach '{target_addr}': {err}"),
                );
            }
        };
        tokio::spawn(async move {
            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                let mut client = TokioIo::new(upgraded);
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
        });
        return empty_ok_response();
    }

    let target = UpstreamTarget {
        is_https: true,
        host: host.clone(),
        port,
    };

    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(req).await else {
            return;
        };
        let Ok(server_cfg) = state.ca.server_config_for_host(&host) else {
            return;
        };
        let acceptor = TlsAcceptor::from(server_cfg);
        let Ok(tls_stream) = acceptor.accept(TokioIo::new(upgraded)).await else {
            return;
        };

        let io = TokioIo::new(tls_stream);
        let service = service_fn(move |inner_req| {
            let inner_state = Arc::clone(&state);
            let inner_target = target.clone();
            async move {
                Ok::<_, hyper::Error>(
                    handle_http_request(inner_req, inner_target, inner_state).await,
                )
            }
        });

        let _ = hyper::server::conn::http1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(false)
            .serve_connection(io, service)
            .await;
    });

    empty_ok_response()
}

async fn handle_http_request(
    req: Request<Incoming>,
    target: UpstreamTarget,
    state: Arc<ProxyState>,
) -> Response<ProxyBody> {
    let (parts, incoming_body) = req.into_parts();
    let is_head = parts.method == Method::HEAD;
    let req_bytes = match incoming_body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                &format!("failed to read request body: {err}"),
            );
        }
    };

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());

    // Plain HTTP NO_PROXY bypass (disabled in ReplayStrict to guarantee hermeticity).
    if !target.is_https
        && state.config.vcr_mode != VcrMode::ReplayStrict
        && should_bypass_proxy_for_port(&target.host, Some(target.port), &state.config.no_proxy)
    {
        return forward_plain_bypass(parts, path_and_query, req_bytes, &target, &state).await;
    }

    // Canonical VCR key is computed BEFORE secret injection so real secrets are never persisted.
    let vcr_key = VcrRequestKey::from_parts(
        parts.method.as_str(),
        &target.host,
        &path_and_query,
        &parts.headers,
        &req_bytes,
    );

    if state.config.vcr_mode == VcrMode::ReplayStrict {
        return handle_vcr_replay(&vcr_key, &state);
    }

    let mut out_headers = parts.headers.clone();
    strip_hop_by_hop_headers(&mut out_headers);
    out_headers.remove(CONTENT_LENGTH);
    out_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    let host_header_val = format_host_header(&target.host, target.port, target.is_https);
    if let Ok(hv) = HeaderValue::from_str(&host_header_val) {
        out_headers.insert(HOST, hv);
    }

    let req_is_json = out_headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let lower = ct.to_ascii_lowercase();
            lower.contains("application/json") || lower.contains("+json")
        });

    // Apply host-scoped Phantom Secret injection to URL path_and_query, outbound headers, and body.
    let mut out_path_and_query = path_and_query;
    let mut out_body = req_bytes.to_vec();
    if let Ok(vault) = state.vault.lock()
        && !vault.is_empty()
    {
        let mut combined_report =
            match vault.inject_headers_for_host(&target.host, &mut out_headers) {
                Ok(rep) => rep,
                Err(err) => {
                    return error_response(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string());
                }
            };

        let url_injected = vault.inject_url_for_host(&target.host, &out_path_and_query);
        if !url_injected.report.injected.is_empty() {
            out_path_and_query = url_injected.text;
        }
        merge_injection_reports(&mut combined_report, url_injected.report);

        if let Ok(body_str) = std::str::from_utf8(&out_body) {
            let injected = if req_is_json {
                vault.inject_json_for_host(&target.host, body_str)
            } else {
                vault.inject_for_host(&target.host, body_str)
            };
            if !injected.report.injected.is_empty() {
                out_body = injected.text.into_bytes();
            }
            merge_injection_reports(&mut combined_report, injected.report);
        }

        if (!combined_report.injected.is_empty() || !combined_report.blocked.is_empty())
            && let Ok(mut reports) = state.injection_reports.lock()
        {
            reports.push((target.host.clone(), combined_report));
        }
    }

    // Build upstream request with origin-form URI.
    let Ok(origin_uri) = out_path_and_query.parse::<Uri>() else {
        return error_response(StatusCode::BAD_REQUEST, "invalid request path");
    };
    let mut upstream_req_builder = Request::builder().method(parts.method).uri(origin_uri);
    if let Some(hdrs) = upstream_req_builder.headers_mut() {
        *hdrs = out_headers;
    }
    let Ok(upstream_req) = upstream_req_builder.body(Full::new(Bytes::from(out_body))) else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to build upstream request",
        );
    };

    let upstream_resp = match send_upstream(upstream_req, &target, &state).await {
        Ok(resp) => resp,
        Err(err) => return error_response(StatusCode::BAD_GATEWAY, &err.to_string()),
    };

    let status = upstream_resp.status();
    let mut resp_headers = upstream_resp.headers().clone();
    strip_hop_by_hop_headers(&mut resp_headers);

    let encoding = ResponseEncoding::from_header_value(
        resp_headers
            .get(CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
    );
    if encoding != ResponseEncoding::Identity {
        resp_headers.remove(CONTENT_ENCODING);
        resp_headers.remove(CONTENT_LENGTH);
    } else if !is_head {
        resp_headers.remove(CONTENT_LENGTH);
    }

    let is_sse = !is_head && is_sse_response(&resp_headers);

    let output_mask = if state.config.mask_responses {
        state.vault.lock().ok().and_then(|v| {
            if v.is_empty() {
                None
            } else {
                v.build_output_mask().ok()
            }
        })
    } else {
        None
    };

    // Mask any real secrets appearing in response header values before forwarding or recording.
    if let Some(mask) = output_mask.as_ref() {
        mask_response_headers(&mut resp_headers, mask);
    }

    if is_sse {
        let (tee_tx, mut tee_rx) = mpsc::unbounded_channel::<Bytes>();
        let tee_body =
            SseTeeBody::new_with_encoding(upstream_resp.into_body(), tee_tx, output_mask, encoding);

        let record_mode = state.config.vcr_mode == VcrMode::Record;
        let bg_state = Arc::clone(&state);
        let bg_key = vcr_key;
        let bg_headers = serialize_headers(&resp_headers);
        let status_code = status.as_u16();

        let task_handle = tokio::spawn(async move {
            let mut parser = SseParser::new();
            let mut recorded_bytes = Vec::new();
            while let Some(chunk) = tee_rx.recv().await {
                parser.feed(&chunk);
                if record_mode {
                    recorded_bytes.extend_from_slice(&chunk);
                }
            }
            let summary = parser.finish();
            if let Ok(mut summaries) = bg_state.sse_summaries.lock() {
                summaries.push(summary.clone());
            }

            if record_mode {
                let exchange =
                    VcrExchange::new(bg_key, status_code, bg_headers, recorded_bytes, true);
                if let Ok(mut cassette) = bg_state.cassette.lock() {
                    cassette.record(exchange.clone());
                }
                if let Some(store_arc) = &bg_state.store
                    && let Ok(mut store) = store_arc.lock()
                {
                    let _ = VcrCassette::persist_exchange(&mut store, &exchange);
                }
            } else if let Some(store_arc) = &bg_state.store
                && let Ok(mut store) = store_arc.lock()
            {
                let payload = serde_json::to_vec(&summary).ok();
                let step_summary = format!(
                    "SSE {:?} ({} events, {} tool calls)",
                    summary.provider,
                    summary.event_count,
                    summary.tool_calls.len()
                );
                let _ = store.record_step(
                    StepKind::LlmResponse,
                    &step_summary,
                    payload.as_deref(),
                    None,
                );
            }
        });

        if let Ok(mut tasks) = state.bg_tasks.lock() {
            tasks.retain(|h| !h.is_finished());
            tasks.push(task_handle);
        }

        let boxed: ProxyBody = tee_body.map_err(|e| Box::new(e) as BoxError).boxed();
        return build_response(status, resp_headers, boxed);
    }

    // Non-SSE response path.
    let raw_bytes = match upstream_resp.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(err) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("failed to read upstream response: {err}"),
            );
        }
    };

    let decompressed = if encoding != ResponseEncoding::Identity && !raw_bytes.is_empty() {
        decompress_body(encoding, &raw_bytes)
    } else {
        raw_bytes.to_vec()
    };

    let final_bytes = match output_mask {
        Some(mask) => mask.mask_all(&decompressed),
        None => decompressed,
    };

    if state.config.vcr_mode == VcrMode::Record {
        let exchange = VcrExchange::new(
            vcr_key,
            status.as_u16(),
            serialize_headers(&resp_headers),
            final_bytes.clone(),
            false,
        );
        if let Ok(mut cassette) = state.cassette.lock() {
            cassette.record(exchange.clone());
        }
        if let Some(store_arc) = &state.store
            && let Ok(mut store) = store_arc.lock()
        {
            let _ = VcrCassette::persist_exchange(&mut store, &exchange);
        }
    }

    let body: ProxyBody = Full::new(Bytes::from(final_bytes))
        .map_err(|never| match never {})
        .boxed();
    build_response(status, resp_headers, body)
}

async fn forward_plain_bypass(
    parts: hyper::http::request::Parts,
    path_and_query: String,
    req_bytes: Bytes,
    target: &UpstreamTarget,
    state: &ProxyState,
) -> Response<ProxyBody> {
    let is_head = parts.method == Method::HEAD;
    let mut out_headers = parts.headers;
    strip_hop_by_hop_headers(&mut out_headers);
    out_headers.remove(CONTENT_LENGTH);
    let host_header_val = format_host_header(&target.host, target.port, target.is_https);
    if let Ok(hv) = HeaderValue::from_str(&host_header_val) {
        out_headers.insert(HOST, hv);
    }

    let Ok(origin_uri) = path_and_query.parse::<Uri>() else {
        return error_response(StatusCode::BAD_REQUEST, "invalid request path");
    };
    let mut builder = Request::builder().method(parts.method).uri(origin_uri);
    if let Some(hdrs) = builder.headers_mut() {
        *hdrs = out_headers;
    }
    let Ok(upstream_req) = builder.body(Full::new(req_bytes)) else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to build bypass upstream request",
        );
    };

    let upstream_resp = match send_upstream(upstream_req, target, state).await {
        Ok(r) => r,
        Err(err) => return error_response(StatusCode::BAD_GATEWAY, &err.to_string()),
    };
    let status = upstream_resp.status();
    let mut resp_headers = upstream_resp.headers().clone();
    strip_hop_by_hop_headers(&mut resp_headers);
    if !is_head {
        resp_headers.remove(CONTENT_LENGTH);
    }
    let body: ProxyBody = upstream_resp
        .into_body()
        .map_err(|e| Box::new(e) as BoxError)
        .boxed();
    build_response(status, resp_headers, body)
}

fn merge_injection_reports(dst: &mut InjectionReport, src: InjectionReport) {
    for name in src.injected {
        if !dst.injected.contains(&name) {
            dst.injected.push(name);
        }
    }
    for name in src.blocked {
        if !dst.blocked.contains(&name) {
            dst.blocked.push(name);
        }
    }
}

fn mask_response_headers(headers: &mut HeaderMap, mask: &StreamOutputMask) {
    let keys: Vec<HeaderName> = headers.keys().cloned().collect();
    for name in keys {
        let mut updated = Vec::new();
        let mut changed = false;
        for val in headers.get_all(&name) {
            let raw = val.as_bytes();
            let masked = mask.mask_all(raw);
            if masked != raw {
                changed = true;
                if let Ok(hv) = HeaderValue::from_bytes(&masked) {
                    updated.push(hv);
                } else {
                    updated.push(HeaderValue::from_static("[REDACTED]"));
                }
            } else {
                updated.push(val.clone());
            }
        }
        if changed {
            headers.remove(&name);
            for hv in updated {
                headers.append(&name, hv);
            }
        }
    }
}

fn handle_vcr_replay(key: &VcrRequestKey, state: &Arc<ProxyState>) -> Response<ProxyBody> {
    let exchange = state.cassette.lock().ok().and_then(|mut c| c.replay(key));

    let Some(ex) = exchange else {
        let miss = ProxyError::VcrMiss {
            method: key.method.clone(),
            host: key.host.clone(),
            path: key.path.clone(),
            fingerprint: key.fingerprint().to_string(),
        };
        return error_response(StatusCode::BAD_GATEWAY, &miss.to_string());
    };

    let status = StatusCode::from_u16(ex.status).unwrap_or(StatusCode::OK);
    let mut headers = HeaderMap::new();
    for (k, v) in &ex.response_headers {
        if k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.append(name, val);
        }
    }

    let body: ProxyBody = Full::new(Bytes::from(ex.response_body))
        .map_err(|never| match never {})
        .boxed();
    build_response(status, headers, body)
}

async fn send_upstream(
    req: Request<Full<Bytes>>,
    target: &UpstreamTarget,
    state: &ProxyState,
) -> Result<Response<Incoming>> {
    let addr = format_host_port(&target.host, target.port);
    let tcp = TcpStream::connect(&addr)
        .await
        .map_err(|e| ProxyError::Http(format!("failed to connect upstream '{addr}': {e}")))?;

    if target.is_https {
        let connector = TlsConnector::from(Arc::clone(&state.upstream_tls_config));
        let server_name = parse_server_name(&target.host)?;
        let tls_stream = connector.connect(server_name, tcp).await.map_err(|e| {
            ProxyError::Tls(format!("upstream TLS handshake failed for '{addr}': {e}"))
        })?;

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| ProxyError::Http(format!("upstream HTTP/1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| ProxyError::Http(format!("upstream request failed: {e}")))
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| ProxyError::Http(format!("upstream HTTP/1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| ProxyError::Http(format!("upstream request failed: {e}")))
    }
}

fn build_upstream_tls_config(config: &ProxyConfig) -> Result<ClientConfig> {
    let provider = Arc::new(ring_crypto_provider());
    let roots = match &config.upstream_tls_roots {
        Some(store) => (**store).clone(),
        None => {
            let mut store = RootCertStore::empty();
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            store
        }
    };
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::Tls(format!("failed to select client TLS versions: {e}")))?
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
        .map_err(|e| ProxyError::Tls(format!("invalid TLS server name '{host}': {e}")))
}

fn extract_http_target(req: &Request<Incoming>) -> Result<UpstreamTarget> {
    if let Some(auth) = req.uri().authority() {
        let is_https = req.uri().scheme_str() == Some("https");
        let default_port = if is_https { 443 } else { 80 };
        return Ok(UpstreamTarget {
            is_https,
            host: normalize_host(auth.host()),
            port: auth.port_u16().unwrap_or(default_port),
        });
    }

    if let Some(host_val) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) {
        let (host, port) = split_host_port(host_val, 80);
        if !host.is_empty() {
            return Ok(UpstreamTarget {
                is_https: false,
                host,
                port,
            });
        }
    }

    Err(ProxyError::Http(
        "HTTP proxy request missing authority and Host header".to_owned(),
    ))
}

fn split_host_port(raw: &str, default_port: u16) -> (String, u16) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ip, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (ip.to_ascii_lowercase(), port);
    }
    if trimmed.matches(':').count() == 1
        && let Some((h, p)) = trimmed.split_once(':')
    {
        let port = p.parse::<u16>().unwrap_or(default_port);
        return (h.to_ascii_lowercase(), port);
    }
    (trimmed.to_ascii_lowercase(), default_port)
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn format_host_header(host: &str, port: u16, is_https: bool) -> String {
    let is_default = (is_https && port == 443) || (!is_https && port == 80);
    if is_default {
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_owned()
        }
    } else {
        format_host_port(host, port)
    }
}

fn is_sse_response(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
}

fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    // First collect any additional header names nominated by `Connection:` header(s).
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

fn serialize_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_owned(), val.to_owned()))
        })
        .collect()
}

fn build_response(status: StatusCode, headers: HeaderMap, body: ProxyBody) -> Response<ProxyBody> {
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    resp
}

fn empty_ok_response() -> Response<ProxyBody> {
    let body: ProxyBody = Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed();
    Response::new(body)
}

fn error_response(status: StatusCode, message: &str) -> Response<ProxyBody> {
    let payload = serde_json::json!({
        "error": message,
        "status": status.as_u16(),
    })
    .to_string();
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let body: ProxyBody = Full::new(Bytes::from(payload))
        .map_err(|never| match never {})
        .boxed();
    build_response(status, headers, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn no_proxy_bypass_rules_work() {
        let rules: Vec<String> = DEFAULT_NO_PROXY.iter().map(|s| (*s).to_owned()).collect();
        assert!(should_bypass_proxy("localhost", &rules));
        assert!(should_bypass_proxy("127.0.0.1:8080", &rules));
        assert!(should_bypass_proxy("[::1]:443", &rules));
        assert!(!should_bypass_proxy("api.anthropic.com", &rules));

        let suffix_rules = vec![".internal.local".to_owned()];
        assert!(should_bypass_proxy("db.internal.local", &suffix_rules));
        assert!(!should_bypass_proxy("notinternal.local", &suffix_rules));
    }

    #[test]
    fn child_env_builder_populates_proxy_and_ca_vars() -> Result<()> {
        let mut vault = PhantomVault::new();
        let tok = vault.register(
            "OPENAI_API_KEY",
            "sk-real-secret",
            vec!["api.openai.com".to_owned()],
        )?;
        let addr = SocketAddr::from(([127, 0, 0, 1], 45678));
        let ca_path = PathBuf::from("/tmp/blood-ca.pem");
        let env = build_child_proxy_env(addr, &ca_path, &[], Some(&vault));

        assert_eq!(
            env.get("HTTP_PROXY").map(String::as_str),
            Some("http://127.0.0.1:45678")
        );
        assert_eq!(
            env.get("HTTPS_PROXY").map(String::as_str),
            Some("http://127.0.0.1:45678")
        );
        assert_eq!(
            env.get("NO_PROXY").map(String::as_str),
            Some("localhost,127.0.0.1,::1")
        );
        assert_eq!(
            env.get("SSL_CERT_FILE").map(String::as_str),
            Some("/tmp/blood-ca.pem")
        );
        assert_eq!(
            env.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
            Some("/tmp/blood-ca.pem")
        );
        assert_eq!(
            env.get("REQUESTS_CA_BUNDLE").map(String::as_str),
            Some("/tmp/blood-ca.pem")
        );
        assert_eq!(
            env.get("OPENAI_API_KEY").map(String::as_str),
            Some(tok.as_str())
        );
        Ok(())
    }
}

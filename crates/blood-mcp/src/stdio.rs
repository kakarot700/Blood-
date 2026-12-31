//! MCP stdio proxy: wraps a child process's newline-delimited JSON-RPC stdin/stdout
//! (or arbitrary async streams) to intercept, policy-check, record, mask, and replay MCP calls.
//!
//! Uses concurrent bidirectional forwarding with a pending-ID `HashMap<JsonRpcId, JsonRpcRequest>`
//! so server-initiated notifications/requests (`notifications/progress`, etc.) and out-of-order
//! pipelined responses work cleanly without deadlocking or crashing.

use crate::error::{McpError, Result};
use crate::protocol::{
    JsonRpcId, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, McpCassette, PolicyDecision,
    evaluate_policy, mask_request_secrets, mask_response_secrets, record_mcp_call_step_masked,
    record_mcp_result_step,
};
use blood_core::PolicyRule;
use blood_proxy::{PhantomVault, VcrMode};
use blood_store::BloodStore;
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::process::Command;

/// Maximum accepted JSON-RPC line size in the stdio proxy (16 MiB).
pub const MAX_STDIO_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Configuration for the MCP stdio proxy.
#[derive(Clone)]
pub struct StdioProxyConfig {
    pub vcr_mode: VcrMode,
    pub policies: Vec<PolicyRule>,
    pub cassette: Arc<Mutex<McpCassette>>,
    pub store: Option<Arc<Mutex<BloodStore>>>,
    pub vault: Option<Arc<Mutex<PhantomVault>>>,
}

impl Default for StdioProxyConfig {
    fn default() -> Self {
        Self {
            vcr_mode: VcrMode::Passthrough,
            policies: Vec::new(),
            cassette: Arc::new(Mutex::new(McpCassette::new())),
            store: None,
            vault: None,
        }
    }
}

/// Statistics returned when a stdio proxy session finishes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StdioProxyStats {
    pub requests_seen: usize,
    pub responses_forwarded: usize,
    pub policy_blocked: usize,
    pub vcr_replayed: usize,
}

/// Proxies newline-delimited JSON-RPC 2.0 messages concurrently between a client stream pair and
/// an optional MCP server stream pair (in `VcrMode::ReplayStrict`, `server` may be `None`).
pub async fn proxy_stdio_streams<CR, CW, SR, SW>(
    mut client_in: CR,
    mut client_out: CW,
    server: Option<(SR, SW)>,
    config: StdioProxyConfig,
) -> Result<StdioProxyStats>
where
    CR: AsyncBufRead + Unpin,
    CW: AsyncWrite + Unpin,
    SR: AsyncBufRead + Unpin,
    SW: AsyncWrite + Unpin,
{
    let mut stats = StdioProxyStats::default();

    // Hermetic replay path: no server stream needed.
    if config.vcr_mode == VcrMode::ReplayStrict {
        while let Some(line) = read_bounded_stdio_line(&mut client_in, MAX_STDIO_LINE_BYTES).await?
        {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let msg = match JsonRpcMessage::parse(trimmed) {
                Ok(m) => m,
                Err(err) => {
                    let parse_err = JsonRpcResponse::err(
                        JsonRpcId::Null,
                        -32700,
                        format!("parse error: {err}"),
                        None,
                    );
                    let serialized = serde_json::to_string(&parse_err)?;
                    write_json_line(&mut client_out, &serialized).await?;
                    continue;
                }
            };
            handle_replay_message(msg, &mut client_out, &config, &mut stats).await?;
        }
        client_out.flush().await?;
        return Ok(stats);
    }

    let Some((mut server_out, server_in)) = server else {
        return Err(McpError::Stdio(
            "no MCP server attached outside ReplayStrict mode".to_owned(),
        ));
    };

    let mut server_in = Some(server_in);
    let mut pending: HashMap<JsonRpcId, JsonRpcRequest> = HashMap::new();
    let mut client_eof = false;
    let mut server_eof = false;

    while !server_eof && !(client_eof && pending.is_empty()) {
        tokio::select! {
            res = read_bounded_stdio_line(&mut client_in, MAX_STDIO_LINE_BYTES), if !client_eof => {
                match res? {
                    Some(line) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let msg = match JsonRpcMessage::parse(trimmed) {
                            Ok(m) => m,
                            Err(err) => {
                                let parse_err = JsonRpcResponse::err(
                                    JsonRpcId::Null,
                                    -32700,
                                    format!("parse error: {err}"),
                                    None,
                                );
                                let serialized = serde_json::to_string(&parse_err)?;
                                write_json_line(&mut client_out, &serialized).await?;
                                continue;
                            }
                        };
                        if let Some(sin) = server_in.as_mut() {
                            handle_client_message(
                                msg,
                                trimmed,
                                &mut client_out,
                                sin,
                                &mut pending,
                                &config,
                                &mut stats,
                            ).await?;
                        }
                    }
                    None => {
                        client_eof = true;
                        if let Some(mut sin) = server_in.take() {
                            let _ = sin.shutdown().await;
                            drop(sin);
                        }
                    }
                }
            }
            res = read_bounded_stdio_line(&mut server_out, MAX_STDIO_LINE_BYTES), if !server_eof => {
                match res? {
                    Some(line) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let msg = match JsonRpcMessage::parse(trimmed) {
                            Ok(m) => m,
                            Err(_) => {
                                // Real-world stdio MCP servers sometimes emit startup banners or
                                // log lines to stdout; skip non-JSON lines without terminating
                                // the proxy session.
                                continue;
                            }
                        };
                        handle_server_message(
                            msg,
                            &mut client_out,
                            &mut pending,
                            &config,
                            &mut stats,
                        ).await?;
                    }
                    None => {
                        server_eof = true;
                    }
                }
            }
        }
    }

    client_out.flush().await?;
    Ok(stats)
}

async fn handle_replay_message<CW: AsyncWrite + Unpin>(
    msg: JsonRpcMessage,
    client_out: &mut CW,
    config: &StdioProxyConfig,
    stats: &mut StdioProxyStats,
) -> Result<()> {
    match msg {
        JsonRpcMessage::Request(req) => {
            if let Some(resp) = process_replay_request(req, config, stats)? {
                let serialized = serde_json::to_string(&resp)?;
                write_json_line(client_out, &serialized).await?;
            }
        }
        JsonRpcMessage::Batch(items) => {
            let mut responses = Vec::new();
            for item in items {
                if let JsonRpcMessage::Request(req) = item
                    && let Some(resp) = process_replay_request(req, config, stats)?
                {
                    responses.push(resp);
                }
            }
            if !responses.is_empty() {
                let serialized = serde_json::to_string(&responses)?;
                write_json_line(client_out, &serialized).await?;
            }
        }
        JsonRpcMessage::Response(_) => {}
    }
    Ok(())
}

fn process_replay_request(
    req: JsonRpcRequest,
    config: &StdioProxyConfig,
    stats: &mut StdioProxyStats,
) -> Result<Option<JsonRpcResponse>> {
    stats.requests_seen += 1;

    if let PolicyDecision::Deny { rule_id, reason } = evaluate_policy(&req, &config.policies) {
        stats.policy_blocked += 1;
        return Ok(req.id.map(|id| {
            JsonRpcResponse::err(
                id,
                -32003,
                format!("blocked by policy '{rule_id}': {reason}"),
                None,
            )
        }));
    }

    let vault_snapshot = snapshot_vault(config);
    if let Some(store_arc) = &config.store
        && let Ok(mut store) = store_arc.lock()
    {
        let _ = record_mcp_call_step_masked(&mut store, &req, vault_snapshot.as_ref())?;
    }

    if req.is_notification() {
        return Ok(None);
    }

    let replayed = config
        .cassette
        .lock()
        .map_err(|_| McpError::Stdio("cassette lock poisoned".to_owned()))?
        .replay(&req);

    let resp = match replayed {
        Some(r) => {
            stats.vcr_replayed += 1;
            r
        }
        None => JsonRpcResponse::err(
            req.id.clone().unwrap_or(JsonRpcId::Null),
            -32001,
            format!(
                "hermetic MCP VCR miss for '{}' (fingerprint {})",
                req.method,
                req.vcr_fingerprint()
            ),
            None,
        ),
    };
    stats.responses_forwarded += 1;
    Ok(Some(resp))
}

async fn handle_client_message<CW: AsyncWrite + Unpin, SW: AsyncWrite + Unpin>(
    msg: JsonRpcMessage,
    raw_trimmed: &str,
    client_out: &mut CW,
    server_in: &mut SW,
    pending: &mut HashMap<JsonRpcId, JsonRpcRequest>,
    config: &StdioProxyConfig,
    stats: &mut StdioProxyStats,
) -> Result<()> {
    match msg {
        JsonRpcMessage::Response(_) => {
            // Client replying to a server-initiated JSON-RPC request: forward verbatim.
            write_json_line(server_in, raw_trimmed).await?;
        }
        JsonRpcMessage::Request(req) => {
            if let Some(forward_req) =
                prepare_live_request(req, client_out, pending, config, stats).await?
            {
                let req_line = serde_json::to_string(&forward_req)?;
                write_json_line(server_in, &req_line).await?;
            }
        }
        JsonRpcMessage::Batch(items) => {
            let mut to_forward = Vec::new();
            let mut blocked_resps = Vec::new();
            for item in items {
                match item {
                    JsonRpcMessage::Request(req) => {
                        stats.requests_seen += 1;
                        if let PolicyDecision::Deny { rule_id, reason } =
                            evaluate_policy(&req, &config.policies)
                        {
                            stats.policy_blocked += 1;
                            if let Some(id) = req.id {
                                blocked_resps.push(JsonRpcResponse::err(
                                    id,
                                    -32003,
                                    format!("blocked by policy '{rule_id}': {reason}"),
                                    None,
                                ));
                            }
                            continue;
                        }
                        let vault_snapshot = snapshot_vault(config);
                        if let Some(store_arc) = &config.store
                            && let Ok(mut store) = store_arc.lock()
                        {
                            let _ = record_mcp_call_step_masked(
                                &mut store,
                                &req,
                                vault_snapshot.as_ref(),
                            )?;
                        }
                        if let Some(id) = req.id.clone() {
                            pending.insert(id, req.clone());
                        }
                        to_forward.push(serde_json::to_value(&req)?);
                    }
                    JsonRpcMessage::Response(resp) => {
                        to_forward.push(serde_json::to_value(&resp)?);
                    }
                    JsonRpcMessage::Batch(_) => {}
                }
            }
            if !blocked_resps.is_empty() {
                let err_line = serde_json::to_string(&blocked_resps)?;
                write_json_line(client_out, &err_line).await?;
            }
            if !to_forward.is_empty() {
                let batch_line = serde_json::to_string(&to_forward)?;
                write_json_line(server_in, &batch_line).await?;
            }
        }
    }
    Ok(())
}

async fn prepare_live_request<CW: AsyncWrite + Unpin>(
    req: JsonRpcRequest,
    client_out: &mut CW,
    pending: &mut HashMap<JsonRpcId, JsonRpcRequest>,
    config: &StdioProxyConfig,
    stats: &mut StdioProxyStats,
) -> Result<Option<JsonRpcRequest>> {
    stats.requests_seen += 1;

    if let PolicyDecision::Deny { rule_id, reason } = evaluate_policy(&req, &config.policies) {
        stats.policy_blocked += 1;
        if let Some(id) = req.id {
            let err_resp = JsonRpcResponse::err(
                id,
                -32003,
                format!("blocked by policy '{rule_id}': {reason}"),
                None,
            );
            let serialized = serde_json::to_string(&err_resp)?;
            write_json_line(client_out, &serialized).await?;
        }
        return Ok(None);
    }

    let vault_snapshot = snapshot_vault(config);
    if let Some(store_arc) = &config.store
        && let Ok(mut store) = store_arc.lock()
    {
        let _ = record_mcp_call_step_masked(&mut store, &req, vault_snapshot.as_ref())?;
    }

    if let Some(id) = req.id.clone() {
        pending.insert(id, req.clone());
    }
    Ok(Some(req))
}

async fn handle_server_message<CW: AsyncWrite + Unpin>(
    msg: JsonRpcMessage,
    client_out: &mut CW,
    pending: &mut HashMap<JsonRpcId, JsonRpcRequest>,
    config: &StdioProxyConfig,
    stats: &mut StdioProxyStats,
) -> Result<()> {
    let vault_snapshot = snapshot_vault(config);
    match msg {
        JsonRpcMessage::Response(raw_resp) => {
            let final_resp = if let Some(req) = pending.remove(&raw_resp.id) {
                record_and_mask_response(&req, &raw_resp, vault_snapshot.as_ref(), config)?
            } else {
                mask_response_secrets(&raw_resp, vault_snapshot.as_ref())?
            };
            let out_line = serde_json::to_string(&final_resp)?;
            write_json_line(client_out, &out_line).await?;
            stats.responses_forwarded += 1;
        }
        JsonRpcMessage::Request(server_req) => {
            // Server-initiated notification (e.g. `notifications/progress`) or server-to-client
            // request (e.g. `sampling/createMessage`): mask secrets and forward cleanly.
            let masked_req = mask_request_secrets(&server_req, vault_snapshot.as_ref())?;
            let out_line = serde_json::to_string(&masked_req)?;
            write_json_line(client_out, &out_line).await?;
        }
        JsonRpcMessage::Batch(items) => {
            let mut out_items = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    JsonRpcMessage::Response(raw_resp) => {
                        let final_resp = if let Some(req) = pending.remove(&raw_resp.id) {
                            record_and_mask_response(
                                &req,
                                &raw_resp,
                                vault_snapshot.as_ref(),
                                config,
                            )?
                        } else {
                            mask_response_secrets(&raw_resp, vault_snapshot.as_ref())?
                        };
                        stats.responses_forwarded += 1;
                        out_items.push(serde_json::to_value(&final_resp)?);
                    }
                    JsonRpcMessage::Request(server_req) => {
                        let masked_req =
                            mask_request_secrets(&server_req, vault_snapshot.as_ref())?;
                        out_items.push(serde_json::to_value(&masked_req)?);
                    }
                    JsonRpcMessage::Batch(_) => {}
                }
            }
            if !out_items.is_empty() {
                let out_line = serde_json::to_string(&out_items)?;
                write_json_line(client_out, &out_line).await?;
            }
        }
    }
    Ok(())
}

/// Spawns an MCP server child process with piped stdin/stdout/stderr (masking any secrets written
/// to child stderr) and proxies `client_in`/`client_out` through [`proxy_stdio_streams`].
pub async fn run_stdio_child_proxy<CR, CW>(
    program: &str,
    args: &[String],
    client_in: CR,
    client_out: CW,
    config: StdioProxyConfig,
) -> Result<StdioProxyStats>
where
    CR: AsyncBufRead + Unpin,
    CW: AsyncWrite + Unpin,
{
    if config.vcr_mode == VcrMode::ReplayStrict {
        return proxy_stdio_streams::<CR, CW, BufReader<tokio::io::Empty>, tokio::io::Sink>(
            client_in, client_out, None, config,
        )
        .await;
    }

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| McpError::Stdio(format!("failed to spawn MCP server '{program}': {e}")))?;

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| McpError::Stdio("failed to capture child stdin".to_owned()))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| McpError::Stdio("failed to capture child stdout".to_owned()))?;
    let child_stderr = child.stderr.take();

    let stderr_mask = snapshot_vault(&config).and_then(|v| {
        if v.is_empty() {
            None
        } else {
            v.build_output_mask().ok()
        }
    });
    let stderr_task = child_stderr.map(|mut err_reader| {
        tokio::spawn(async move {
            let mut sink = tokio::io::stderr();
            let mut buf = [0u8; 4096];
            let mut mask = stderr_mask;
            while let Ok(n) = err_reader.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let out = match mask.as_mut() {
                    Some(m) => m.push_chunk(&buf[..n]),
                    None => buf[..n].to_vec(),
                };
                if !out.is_empty() {
                    let _ = sink.write_all(&out).await;
                }
            }
            if let Some(mut m) = mask {
                let tail = m.finish();
                if !tail.is_empty() {
                    let _ = sink.write_all(&tail).await;
                }
            }
            let _ = sink.flush().await;
        })
    });

    let stats = proxy_stdio_streams(
        client_in,
        client_out,
        Some((BufReader::new(child_stdout), child_stdin)),
        config,
    )
    .await?;

    let _ = child.wait().await;
    if let Some(handle) = stderr_task {
        let _ = handle.await;
    }
    Ok(stats)
}

fn snapshot_vault(config: &StdioProxyConfig) -> Option<PhantomVault> {
    config
        .vault
        .as_ref()
        .and_then(|v| v.lock().ok().map(|g| g.clone()))
}

fn record_and_mask_response(
    req: &JsonRpcRequest,
    raw_resp: &JsonRpcResponse,
    vault: Option<&PhantomVault>,
    config: &StdioProxyConfig,
) -> Result<JsonRpcResponse> {
    let (step_id, masked_resp) = if let Some(store_arc) = &config.store {
        let mut store = store_arc
            .lock()
            .map_err(|_| McpError::Stdio("store lock poisoned".to_owned()))?;
        let (sid, masked) = record_mcp_result_step(&mut store, req, raw_resp, vault)?;
        (Some(sid), masked)
    } else {
        (None, mask_response_secrets(raw_resp, vault)?)
    };

    if config.vcr_mode == VcrMode::Record {
        let exchange = config
            .cassette
            .lock()
            .map_err(|_| McpError::Stdio("cassette lock poisoned".to_owned()))?
            .record(req.clone(), masked_resp.clone());

        if let Some(store_arc) = &config.store {
            let mut store = store_arc
                .lock()
                .map_err(|_| McpError::Stdio("store lock poisoned".to_owned()))?;
            McpCassette::persist_exchange(&mut store, step_id.as_ref(), &exchange)?;
        }
    }

    Ok(masked_resp)
}

async fn write_json_line<W: AsyncWrite + Unpin>(writer: &mut W, line: &str) -> Result<()> {
    writer.write_all(line.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}

async fn read_bounded_stdio_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    let n = reader.take(limit).read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(McpError::Stdio(format!(
            "JSON-RPC line exceeded maximum size of {max_bytes} bytes"
        )));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

//! MCP stdio proxy: wraps a child process's newline-delimited JSON-RPC stdin/stdout
//! (or arbitrary async streams) to intercept, policy-check, record, mask, and replay MCP calls.

use crate::error::{McpError, Result};
use crate::protocol::{
    JsonRpcId, JsonRpcMessage, JsonRpcRequest, JsonRpcResponse, McpCassette, PolicyDecision,
    evaluate_policy, mask_response_secrets, record_mcp_call_step, record_mcp_result_step,
};
use blood_core::PolicyRule;
use blood_proxy::{PhantomVault, VcrMode};
use blood_store::BloodStore;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;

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

/// Proxies newline-delimited JSON-RPC 2.0 messages between a client stream pair and an optional
/// MCP server stream pair (in `VcrMode::ReplayStrict`, `server` may be `None`).
pub async fn proxy_stdio_streams<CR, CW, SR, SW>(
    client_in: CR,
    mut client_out: CW,
    mut server: Option<(SR, SW)>,
    config: StdioProxyConfig,
) -> Result<StdioProxyStats>
where
    CR: AsyncBufRead + Unpin,
    CW: AsyncWrite + Unpin,
    SR: AsyncBufRead + Unpin,
    SW: AsyncWrite + Unpin,
{
    let mut stats = StdioProxyStats::default();
    let mut client_lines = client_in.lines();

    while let Some(line) = client_lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let msg = JsonRpcMessage::parse(trimmed)?;
        let JsonRpcMessage::Request(req) = msg else {
            // Forward non-request messages verbatim if a server is attached.
            if let Some((_, ref mut server_in)) = server {
                write_json_line(server_in, trimmed).await?;
            }
            continue;
        };

        stats.requests_seen += 1;

        // 1. Policy check.
        if let PolicyDecision::Deny { rule_id, reason } = evaluate_policy(&req, &config.policies) {
            stats.policy_blocked += 1;
            if let Some(id) = req.id.clone() {
                let err_resp = JsonRpcResponse::err(
                    id,
                    -32003,
                    format!("blocked by policy '{rule_id}': {reason}"),
                    None,
                );
                let serialized = serde_json::to_string(&err_resp)?;
                write_json_line(&mut client_out, &serialized).await?;
            }
            continue;
        }

        // 2. Record outbound MCP call step if BloodStore is attached.
        if let Some(store_arc) = &config.store
            && let Ok(mut store) = store_arc.lock()
        {
            let _ = record_mcp_call_step(&mut store, &req)?;
        }

        // 3. Hermetic replay mode: zero child process / upstream I/O.
        if config.vcr_mode == VcrMode::ReplayStrict {
            if req.is_notification() {
                continue;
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
            let serialized = serde_json::to_string(&resp)?;
            write_json_line(&mut client_out, &serialized).await?;
            stats.responses_forwarded += 1;
            continue;
        }

        // 4. Live forwarding to attached MCP server.
        let Some((ref mut server_out, ref mut server_in)) = server else {
            return Err(McpError::Stdio(
                "no MCP server attached outside ReplayStrict mode".to_owned(),
            ));
        };

        let req_line = serde_json::to_string(&req)?;
        write_json_line(server_in, &req_line).await?;

        if req.is_notification() {
            continue;
        }

        let Some(resp_line) = read_non_empty_line(server_out).await? else {
            return Err(McpError::Stdio(
                "MCP server closed stdout before sending response".to_owned(),
            ));
        };

        let resp_msg = JsonRpcMessage::parse(&resp_line)?;
        let JsonRpcMessage::Response(raw_resp) = resp_msg else {
            return Err(McpError::Protocol(
                "expected JSON-RPC response from MCP server".to_owned(),
            ));
        };

        let vault_snapshot = config
            .vault
            .as_ref()
            .and_then(|v| v.lock().ok().map(|g| g.clone()));

        let final_resp =
            record_and_mask_response(&req, &raw_resp, vault_snapshot.as_ref(), &config)?;
        let out_line = serde_json::to_string(&final_resp)?;
        write_json_line(&mut client_out, &out_line).await?;
        stats.responses_forwarded += 1;
    }

    client_out.flush().await?;
    Ok(stats)
}

/// Spawns an MCP server child process with piped stdio and proxies `client_in`/`client_out`
/// through [`proxy_stdio_streams`].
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
        .stderr(Stdio::inherit())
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

    let stats = proxy_stdio_streams(
        client_in,
        client_out,
        Some((BufReader::new(child_stdout), child_stdin)),
        config,
    )
    .await?;

    let _ = child.wait().await;
    Ok(stats)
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

async fn read_non_empty_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Option<String>> {
    let mut buf = String::new();
    loop {
        buf.clear();
        let n = reader.read_line(&mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = buf.trim();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.to_owned()));
        }
    }
}

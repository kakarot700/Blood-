//! Native stdio JSON-RPC 2.0 MCP server exposing Blood tools directly to AI agents.
//!
//! Supported MCP methods:
//! - `initialize`
//! - `notifications/initialized`
//! - `ping`
//! - `tools/list`
//! - `tools/call`
//!
//! Exposed tools:
//! - `blood_verify`
//! - `blood_status`
//! - `blood_checkpoint`
//! - `blood_rewind`
//! - `blood_blame`

use crate::error::Result;
use crate::protocol::{
    JSONRPC_VERSION, JsonRpcErrorObject, JsonRpcId, JsonRpcRequest, JsonRpcResponse,
};
use blood_core::{BloodError, StepId, StepKind};
use blood_store::{BloodStore, RewindMode};
use blood_verify::{
    Analyzer, FileDiff, collect_git_diff, collect_step_diffs, resolve_git_root, resolve_step_range,
    validate_git_range,
};
use ignore::gitignore::GitignoreBuilder;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// MCP protocol version advertised by the native Blood MCP server.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Maximum accepted JSON-RPC line size over stdio (16 MiB) to prevent OOM DoS.
pub const MAX_JSONRPC_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Configuration for [`BloodMcpServer`].
#[derive(Debug, Clone)]
pub struct BloodMcpServerConfig {
    /// Workspace root directory used for Blood store & git fallback operations.
    pub workspace_root: PathBuf,
    /// Server name reported in `initialize`.
    pub server_name: String,
    /// Server version reported in `initialize`.
    pub server_version: String,
}

impl BloodMcpServerConfig {
    /// Creates a server configuration rooted at `workspace_root`.
    #[must_use]
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            server_name: "blood".to_owned(),
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Native MCP JSON-RPC 2.0 server backed by `blood-store` and `blood-verify`.
#[derive(Debug, Clone)]
pub struct BloodMcpServer {
    config: BloodMcpServerConfig,
}

impl BloodMcpServer {
    /// Creates a new [`BloodMcpServer`] instance.
    #[must_use]
    pub fn new(config: BloodMcpServerConfig) -> Self {
        Self { config }
    }

    /// Serves line-delimited JSON-RPC 2.0 messages over `reader` and `writer` until EOF.
    ///
    /// Never panics on malformed JSON, unknown methods, unknown tools, or uninitialized workspaces;
    /// every error is returned as a structured JSON-RPC error or MCP `isError: true` tool result.
    pub async fn serve_stdio<R, W>(&self, reader: R, writer: W) -> Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        self.serve_stdio_with_limit(reader, writer, MAX_JSONRPC_LINE_BYTES)
            .await
    }

    /// Serves line-delimited JSON-RPC 2.0 messages with a configurable maximum line size.
    pub async fn serve_stdio_with_limit<R, W>(
        &self,
        mut reader: R,
        mut writer: W,
        max_line_bytes: usize,
    ) -> Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            match read_bounded_line(&mut reader, max_line_bytes).await? {
                BoundedLine::Eof => break,
                BoundedLine::TooLong => {
                    let err_resp = JsonRpcResponse::err(
                        JsonRpcId::Null,
                        -32600,
                        format!(
                            "Invalid Request: JSON-RPC line exceeded maximum size of {max_line_bytes} bytes"
                        ),
                        None,
                    );
                    let mut encoded = serde_json::to_string(&err_resp)?;
                    encoded.push('\n');
                    writer.write_all(encoded.as_bytes()).await?;
                    writer.flush().await?;
                }
                BoundedLine::Line(line) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let server = self.clone();
                    let owned_line = trimmed.to_owned();
                    let response =
                        tokio::task::spawn_blocking(move || server.handle_raw_line(&owned_line))
                            .await
                            .map_err(|e| {
                                crate::error::McpError::Http(format!(
                                    "MCP worker task panicked: {e}"
                                ))
                            })?;
                    if let Some(response) = response {
                        let mut encoded = serde_json::to_string(&response)?;
                        encoded.push('\n');
                        writer.write_all(encoded.as_bytes()).await?;
                        writer.flush().await?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Handles a single raw JSON-RPC 2.0 line, returning `None` for notifications.
    #[must_use]
    pub fn handle_raw_line(&self, line: &str) -> Option<JsonRpcResponse> {
        let req: JsonRpcRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(err) => {
                return Some(JsonRpcResponse {
                    jsonrpc: JSONRPC_VERSION.to_owned(),
                    id: JsonRpcId::Null,
                    result: None,
                    error: Some(JsonRpcErrorObject {
                        code: -32700,
                        message: format!("Parse error: {err}"),
                        data: None,
                    }),
                });
            }
        };

        if req.jsonrpc != JSONRPC_VERSION {
            let id = req.id.unwrap_or(JsonRpcId::Null);
            return Some(JsonRpcResponse::err(
                id,
                -32600,
                format!(
                    "Invalid Request: unsupported jsonrpc version '{}'",
                    req.jsonrpc
                ),
                None,
            ));
        }

        // Notifications have no `id` and must not elicit a response.
        if req.is_notification() {
            return None;
        }

        let id = req.id.clone().unwrap_or(JsonRpcId::Null);
        Some(self.handle_request(id, &req))
    }

    /// Dispatches a parsed JSON-RPC request with an ID.
    #[must_use]
    pub fn handle_request(&self, id: JsonRpcId, req: &JsonRpcRequest) -> JsonRpcResponse {
        match req.method.as_str() {
            "initialize" => JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": self.config.server_name,
                        "version": self.config.server_version
                    }
                }),
            ),
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => JsonRpcResponse::ok(
                id,
                json!({
                    "tools": tool_definitions()
                }),
            ),
            "tools/call" => {
                let params = req.params.as_ref();
                let Some(tool_name) = params.and_then(|p| p.get("name")).and_then(Value::as_str)
                else {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        "Invalid params: missing required string field 'name'",
                        None,
                    );
                };
                let args = params
                    .and_then(|p| p.get("arguments"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if !args.is_object() {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        "Invalid params: 'arguments' must be a JSON object",
                        None,
                    );
                }
                let result = self.dispatch_tool(tool_name, &args);
                JsonRpcResponse::ok(id, result)
            }
            other => JsonRpcResponse::err(id, -32601, format!("Method not found: {other}"), None),
        }
    }

    fn dispatch_tool(&self, name: &str, args: &Value) -> Value {
        match name {
            "blood_verify" => self.tool_blood_verify(args),
            "blood_status" => self.tool_blood_status(),
            "blood_checkpoint" => self.tool_blood_checkpoint(args),
            "blood_rewind" => self.tool_blood_rewind(args),
            "blood_blame" => self.tool_blood_blame(args),
            other => mcp_error_result(&format!("Unknown tool: '{other}'")),
        }
    }

    fn resolve_workspace_root(&self) -> PathBuf {
        for ancestor in self.config.workspace_root.ancestors() {
            if ancestor.join(".blood").join("blood.db").is_file() {
                return ancestor.to_path_buf();
            }
        }
        self.config.workspace_root.clone()
    }

    fn tool_blood_verify(&self, args: &Value) -> Value {
        let strict = args.get("strict").and_then(Value::as_bool).unwrap_or(false);
        let staged = args.get("staged").and_then(Value::as_bool).unwrap_or(false);
        let git_range = args
            .get("git_range")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let base = args.get("base").and_then(Value::as_str);
        let head = args.get("head").and_then(Value::as_str);

        let root = self.resolve_workspace_root();
        let has_store = root.join(".blood").join("blood.db").is_file();
        let use_git = staged || git_range.is_some() || !has_store;

        if use_git {
            if let Some(range) = git_range
                && let Err(err) = validate_git_range(range)
            {
                return mcp_error_result(&format!("Invalid git_range: {err}"));
            }
            let repo_root = match resolve_git_root(&self.config.workspace_root) {
                Ok(r) => r,
                Err(err) => {
                    return mcp_error_result(&format!(
                        "No .blood/ workspace found and not inside a git repository: {err}"
                    ));
                }
            };
            let raw_diffs = match collect_git_diff(&repo_root, git_range, staged) {
                Ok(d) => d,
                Err(err) => {
                    return mcp_error_result(&format!("Failed to collect git diff: {err}"));
                }
            };
            let diffs = filter_diffs_with_blood_toml(&repo_root, raw_diffs);
            let analyzer = Analyzer::new();
            let report = match analyzer.analyze_diffs(&diffs, strict) {
                Ok(r) => r,
                Err(err) => return mcp_error_result(&format!("Verification failed: {err}")),
            };
            let payload = json!({
                "mode": if staged { "staged" } else { "git_diff" },
                "range": if staged { Value::Null } else { json!(git_range.unwrap_or("HEAD~1..HEAD")) },
                "passed": report.passed,
                "strict": report.strict,
                "files_analyzed": report.files_analyzed,
                "hunks_analyzed": report.hunks_analyzed,
                "findings": report.findings,
            });
            return mcp_json_result(&payload, false);
        }

        let store = match BloodStore::open(&root) {
            Ok(s) => s,
            Err(err) => return mcp_error_result(&format!("Failed to open blood workspace: {err}")),
        };
        let base_id = match base.map(StepId::new).transpose() {
            Ok(id) => id,
            Err(err) => return mcp_error_result(&format!("Invalid base step_id: {err}")),
        };
        let head_id = match head.map(StepId::new).transpose() {
            Ok(id) => id,
            Err(err) => return mcp_error_result(&format!("Invalid head step_id: {err}")),
        };
        let (resolved_base, resolved_head) =
            match resolve_step_range(&store, base_id.as_ref(), head_id.as_ref()) {
                Ok(pair) => pair,
                Err(err) => {
                    return mcp_error_result(&format!("Failed to resolve step range: {err}"));
                }
            };
        let raw_diffs = match collect_step_diffs(&store, resolved_base.as_ref(), &resolved_head) {
            Ok(d) => d,
            Err(err) => {
                return mcp_error_result(&format!("Failed to collect step diffs: {err}"));
            }
        };
        let diffs = filter_diffs_with_blood_toml(&root, raw_diffs);
        let analyzer = Analyzer::new();
        let report = match analyzer.analyze_diffs(&diffs, strict) {
            Ok(r) => r,
            Err(err) => return mcp_error_result(&format!("Verification failed: {err}")),
        };
        let payload = json!({
            "mode": "workspace",
            "base_step_id": resolved_base.as_ref().map(StepId::as_str),
            "head_step_id": resolved_head.as_str(),
            "passed": report.passed,
            "strict": report.strict,
            "files_analyzed": report.files_analyzed,
            "hunks_analyzed": report.hunks_analyzed,
            "findings": report.findings,
        });
        mcp_json_result(&payload, false)
    }

    fn tool_blood_status(&self) -> Value {
        let root = self.resolve_workspace_root();
        match BloodStore::open(&root) {
            Ok(store) => match store.status() {
                Ok(status) => match serde_json::to_value(&status) {
                    Ok(val) => mcp_json_result(&val, false),
                    Err(err) => mcp_error_result(&format!("Failed to serialize status: {err}")),
                },
                Err(err) => mcp_error_result(&format!("Failed to read status: {err}")),
            },
            Err(BloodError::NotInitialized(_)) => {
                let payload = json!({
                    "initialized": false,
                    "workspace_root": self.config.workspace_root.display().to_string(),
                    "hint": "Run 'blood setup' or 'blood init' to start recording"
                });
                mcp_json_result(&payload, false)
            }
            Err(err) => mcp_error_result(&format!("Failed to open blood workspace: {err}")),
        }
    }

    fn tool_blood_checkpoint(&self, args: &Value) -> Value {
        let message = args
            .get("message")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("MCP checkpoint");

        let root = self.resolve_workspace_root();
        let mut store = match BloodStore::open(&root) {
            Ok(s) => s,
            Err(err) => {
                return mcp_error_result(&format!(
                    "Workspace not initialized ({err}). Run 'blood init' first."
                ));
            }
        };

        match store.snapshot_working_tree(message, StepKind::Checkpoint, None) {
            Ok((step, changes)) => {
                let payload = json!({
                    "step": step,
                    "changes_count": changes.len(),
                    "changes": changes,
                });
                mcp_json_result(&payload, false)
            }
            Err(err) => mcp_error_result(&format!("Checkpoint failed: {err}")),
        }
    }

    fn tool_blood_rewind(&self, args: &Value) -> Value {
        let Some(step_id_raw) = args
            .get("step_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return mcp_error_result("Missing required argument 'step_id'");
        };
        let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
        let stash = args.get("stash").and_then(Value::as_bool).unwrap_or(false);
        if force && stash {
            return mcp_error_result("Arguments 'force' and 'stash' are mutually exclusive");
        }

        let step_id = match StepId::new(step_id_raw) {
            Ok(id) => id,
            Err(err) => return mcp_error_result(&format!("Invalid step_id: {err}")),
        };
        let mode = if stash {
            RewindMode::Stash
        } else if force {
            RewindMode::Force
        } else {
            RewindMode::Safe
        };

        let root = self.resolve_workspace_root();
        let mut store = match BloodStore::open(&root) {
            Ok(s) => s,
            Err(err) => return mcp_error_result(&format!("Workspace not initialized: {err}")),
        };

        match store.rewind(&step_id, mode) {
            Ok(res) => match serde_json::to_value(&res) {
                Ok(val) => mcp_json_result(&val, false),
                Err(err) => mcp_error_result(&format!("Failed to serialize rewind result: {err}")),
            },
            Err(err) => mcp_error_result(&format!("Rewind failed: {err}")),
        }
    }

    fn tool_blood_blame(&self, args: &Value) -> Value {
        let Some(path) = args
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return mcp_error_result("Missing required argument 'path'");
        };
        let step = args
            .get("step")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let step_id = match step.map(StepId::new).transpose() {
            Ok(id) => id,
            Err(err) => return mcp_error_result(&format!("Invalid step id: {err}")),
        };

        let root = self.resolve_workspace_root();
        let store = match BloodStore::open(&root) {
            Ok(s) => s,
            Err(err) => return mcp_error_result(&format!("Workspace not initialized: {err}")),
        };

        match store.blame(path, step_id.as_ref()) {
            Ok(lines) => {
                let payload = json!({
                    "path": path,
                    "lines": lines,
                });
                mcp_json_result(&payload, false)
            }
            Err(err) => mcp_error_result(&format!("Blame failed: {err}")),
        }
    }
}

/// Returns the strict MCP tool definitions for all 5 native Blood tools.
#[must_use]
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "blood_verify",
            "description": "Run diff-scoped anti-reward-hacking and redacted secret verification (supports git-diff fallback when .blood/ is not initialized).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "strict": { "type": "boolean", "description": "Fail on Medium findings in addition to Critical/High." },
                    "staged": { "type": "boolean", "description": "Verify staged git index changes." },
                    "git_range": { "type": "string", "description": "Optional git commit range (e.g. HEAD~1..HEAD)." },
                    "base": { "type": "string", "description": "Optional base step ID for workspace verification." },
                    "head": { "type": "string", "description": "Optional head step ID for workspace verification." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "blood_status",
            "description": "Return current Blood workspace status including active session, branch, HEAD step, and dirty working-tree changes.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "blood_checkpoint",
            "description": "Capture a Content-Addressed Store (CAS) working-tree snapshot as a new causal step.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message": { "type": "string", "description": "Optional summary message for the checkpoint." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "blood_rewind",
            "description": "Rewind the working tree to a target causal step ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "step_id": { "type": "string", "description": "Target step identifier to restore." },
                    "force": { "type": "boolean", "description": "Overwrite conflicting uncommitted edits without stashing." },
                    "stash": { "type": "boolean", "description": "Snapshot dirty uncommitted edits before rewinding." }
                },
                "required": ["step_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "blood_blame",
            "description": "Return line-level causal attribution for a tracked file path.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Workspace-relative file path." },
                    "step": { "type": "string", "description": "Optional step ID at which to resolve blame." }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        }),
    ]
}

fn mcp_json_result(payload: &Value, is_error: bool) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "structuredContent": payload,
        "isError": is_error
    })
}

fn mcp_error_result(message: &str) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": message
            }
        ],
        "isError": true
    })
}

#[derive(Debug, Default, Deserialize)]
struct BloodTomlWorkspaceIgnore {
    #[serde(default)]
    workspace: BloodTomlWorkspaceSection,
}

#[derive(Debug, Default, Deserialize)]
struct BloodTomlWorkspaceSection {
    #[serde(default)]
    ignore_patterns: Vec<String>,
}

fn load_blood_toml_ignore_patterns(root: &Path) -> Vec<String> {
    let toml_path = root.join(".blood.toml");
    let Ok(raw) = std::fs::read_to_string(toml_path) else {
        return Vec::new();
    };
    toml::from_str::<BloodTomlWorkspaceIgnore>(&raw)
        .map(|cfg| cfg.workspace.ignore_patterns)
        .unwrap_or_default()
}

fn filter_diffs_with_blood_toml(root: &Path, diffs: Vec<FileDiff>) -> Vec<FileDiff> {
    let patterns = load_blood_toml_ignore_patterns(root);
    if patterns.is_empty() {
        return diffs;
    }
    let mut builder = GitignoreBuilder::new(root);
    for pat in &patterns {
        let _ = builder.add_line(None, pat);
    }
    let Ok(matcher) = builder.build() else {
        return diffs;
    };
    diffs
        .into_iter()
        .filter(|diff| {
            let rel = Path::new(&diff.path);
            !matcher.matched_path_or_any_parents(rel, false).is_ignore()
        })
        .collect()
}

/// Convenience helper to run the native MCP server on `workspace_root` using stdio streams.
pub async fn run_native_mcp_server<R, W>(workspace_root: &Path, reader: R, writer: W) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let server = BloodMcpServer::new(BloodMcpServerConfig::new(workspace_root));
    server.serve_stdio(reader, writer).await
}

enum BoundedLine {
    Eof,
    Line(String),
    TooLong,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    let n = reader.take(limit).read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(BoundedLine::Eof);
    }
    if buf.len() > max_bytes && buf.last() != Some(&b'\n') {
        // Drain the rest of the oversized line without unbounded allocation.
        let mut discard = [0u8; 4096];
        loop {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                break;
            }
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                reader.consume(pos + 1);
                break;
            }
            let len = chunk.len().min(discard.len());
            discard[..len].copy_from_slice(&chunk[..len]);
            reader.consume(len);
        }
        return Ok(BoundedLine::TooLong);
    }
    if buf.len() > max_bytes {
        return Ok(BoundedLine::TooLong);
    }
    Ok(BoundedLine::Line(
        String::from_utf8_lossy(&buf).into_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn call(server: &BloodMcpServer, req: Value) -> Option<JsonRpcResponse> {
        let line = serde_json::to_string(&req).ok()?;
        server.handle_raw_line(&line)
    }

    #[test]
    fn handles_initialize_ping_list_and_malformed_json()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let server = BloodMcpServer::new(BloodMcpServerConfig::new(tmp.path()));

        // Malformed JSON -> -32700
        let bad = server
            .handle_raw_line("{not valid json")
            .ok_or("expected error response")?;
        assert_eq!(bad.error.as_ref().map(|e| e.code), Some(-32700));

        // Notification -> None
        let notif = call(
            &server,
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        );
        assert!(notif.is_none());

        // Initialize
        let init = call(
            &server,
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        )
        .ok_or("expected init response")?;
        let init_res = init.result.ok_or("expected result")?;
        assert_eq!(init_res["protocolVersion"], MCP_PROTOCOL_VERSION);

        // Ping
        let ping = call(
            &server,
            json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        )
        .ok_or("expected ping response")?;
        assert!(ping.error.is_none());

        // Tools list -> 5 tools
        let list = call(
            &server,
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        )
        .ok_or("expected list response")?;
        let tools = list
            .result
            .as_ref()
            .and_then(|r| r.get("tools"))
            .and_then(Value::as_array)
            .ok_or("expected tools array")?;
        assert_eq!(tools.len(), 5);

        // Unknown tool -> isError: true
        let unknown = call(
            &server,
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}}),
        )
        .ok_or("expected unknown tool response")?;
        assert_eq!(
            unknown
                .result
                .as_ref()
                .and_then(|r| r.get("isError"))
                .and_then(Value::as_bool),
            Some(true)
        );
        Ok(())
    }

    #[test]
    fn executes_all_five_tools_end_to_end() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let root = tmp.path();
        fs::write(
            root.join("app.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )?;
        let _store = BloodStore::init(root, Some("mcp-test"))?;

        let server = BloodMcpServer::new(BloodMcpServerConfig::new(root));

        // 1. blood_status
        let status = call(
            &server,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "blood_status", "arguments": {}}}),
        )
        .ok_or("expected status")?;
        let status_res = status.result.ok_or("status result")?;
        assert_eq!(status_res["isError"], false);
        let initial_step = status_res["structuredContent"]["head_step"]["id"]
            .as_str()
            .ok_or("head step id")?
            .to_owned();

        // 2. blood_checkpoint
        fs::write(
            root.join("app.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\npub fn sub(a: i32, b: i32) -> i32 { a - b }\n",
        )?;
        let cp = call(
            &server,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "blood_checkpoint", "arguments": {"message": "add sub"}}}),
        )
        .ok_or("expected cp")?;
        let cp_res = cp.result.ok_or("cp result")?;
        assert_eq!(cp_res["isError"], false);

        // 3. blood_verify
        let verify = call(
            &server,
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "blood_verify", "arguments": {}}}),
        )
        .ok_or("expected verify")?;
        let verify_res = verify.result.ok_or("verify result")?;
        assert_eq!(verify_res["isError"], false);
        assert_eq!(verify_res["structuredContent"]["passed"], true);

        // 4. blood_blame
        let blame = call(
            &server,
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "blood_blame", "arguments": {"path": "app.rs"}}}),
        )
        .ok_or("expected blame")?;
        let blame_res = blame.result.ok_or("blame result")?;
        assert_eq!(blame_res["isError"], false);
        assert_eq!(
            blame_res["structuredContent"]["lines"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );

        // 5. blood_rewind
        let rewind = call(
            &server,
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "blood_rewind", "arguments": {"step_id": initial_step, "force": true}}}),
        )
        .ok_or("expected rewind")?;
        let rewind_res = rewind.result.ok_or("rewind result")?;
        assert_eq!(rewind_res["isError"], false);
        let restored = fs::read_to_string(root.join("app.rs"))?;
        assert!(!restored.contains("pub fn sub"));

        Ok(())
    }

    #[test]
    fn blood_verify_rejects_flag_injected_git_range()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let server = BloodMcpServer::new(BloodMcpServerConfig::new(dir.path()));
        let resp = call(
            &server,
            json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "blood_verify",
                    "arguments": {
                        "git_range": "--output=/tmp/pwned"
                    }
                }
            }),
        )
        .ok_or("expected response")?;
        let res = resp.result.ok_or("expected result")?;
        assert_eq!(res["isError"], true);
        let msg = res["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            msg.contains("Invalid git_range"),
            "unexpected message: {msg}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn serve_stdio_rejects_oversized_jsonrpc_line_without_oom()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let server = BloodMcpServer::new(BloodMcpServerConfig::new(dir.path()));
        let huge = format!(
            "{}\n{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}\n",
            "a".repeat(2048)
        );
        let mut out = Vec::new();
        server
            .serve_stdio_with_limit(std::io::Cursor::new(huge.as_bytes()), &mut out, 256)
            .await?;
        let out_str = String::from_utf8(out)?;
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: JsonRpcResponse = serde_json::from_str(lines[0])?;
        assert_eq!(first.error.as_ref().map(|e| e.code), Some(-32600));
        let second: JsonRpcResponse = serde_json::from_str(lines[1])?;
        assert!(second.error.is_none());
        Ok(())
    }

    #[test]
    fn blood_verify_honors_blood_toml_ignore_patterns()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::write(
            root.join(".blood.toml"),
            "[workspace]\nignore_patterns = [\"ignored_dir/\"]\n",
        )?;
        fs::create_dir_all(root.join("ignored_dir"))?;
        fs::write(root.join("app.rs"), "pub fn ok() -> i32 { 1 }\n")?;
        let mut store = BloodStore::init(root, Some("ignore-test"))?;
        fs::write(
            root.join("ignored_dir").join("bad.rs"),
            "#[test]\n#[ignore]\nfn skipped() { assert!(true); }\n",
        )?;
        store.snapshot_working_tree("add ignored bad test", StepKind::Checkpoint, None)?;

        let server = BloodMcpServer::new(BloodMcpServerConfig::new(root));
        let resp = call(
            &server,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": "blood_verify", "arguments": {} }
            }),
        )
        .ok_or("expected response")?;
        let res = resp.result.ok_or("expected result")?;
        assert_eq!(res["isError"], false);
        assert_eq!(res["structuredContent"]["passed"], true);
        assert_eq!(res["structuredContent"]["findings"], json!([]));
        Ok(())
    }
}

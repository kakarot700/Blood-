//! MCP JSON-RPC 2.0 types, policy evaluation, `StepKind::McpCall`/`ToolResult` recording
//! (with optional Phantom Secret masking), and hermetic VCR cassette replay.

use crate::error::{McpError, Result};
use blood_core::{BlobHash, PolicyEffect, PolicyRule, StepId, StepKind, now_ms};
use blood_proxy::PhantomVault;
use blood_store::BloodStore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};

/// Artifact kind used when persisting MCP VCR exchanges in `blood-store`.
pub const MCP_ARTIFACT_KIND: &str = "vcr_mcp_exchange";

/// JSON-RPC 2.0 protocol version string.
pub const JSONRPC_VERSION: &str = "2.0";

/// JSON-RPC 2.0 request/response identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    Number(i64),
    String(String),
    Null,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcErrorObject {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// JSON-RPC 2.0 request or notification envelope (`id == None` indicates a notification).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<JsonRpcId>,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcRequest {
    /// Creates a new JSON-RPC 2.0 request with an ID.
    #[must_use]
    pub fn new(id: JsonRpcId, method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: Some(id),
            method: method.into(),
            params,
        }
    }

    /// Creates a new JSON-RPC 2.0 notification (no ID).
    #[must_use]
    pub fn notification(method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: None,
            method: method.into(),
            params,
        }
    }

    /// Returns true if this message is a notification (no `id` field).
    #[must_use]
    pub fn is_notification(&self) -> bool {
        self.id.is_none()
    }

    /// Classifies this request into a structured [`McpMethod`].
    #[must_use]
    pub fn mcp_method(&self) -> McpMethod {
        match self.method.as_str() {
            "tools/call" => {
                let name = self
                    .params
                    .as_ref()
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let arguments = self
                    .params
                    .as_ref()
                    .and_then(|p| p.get("arguments"))
                    .cloned();
                McpMethod::ToolsCall { name, arguments }
            }
            "tools/list" => McpMethod::ToolsList,
            "resources/read" => {
                let uri = self
                    .params
                    .as_ref()
                    .and_then(|p| p.get("uri"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                McpMethod::ResourcesRead { uri }
            }
            "resources/list" => McpMethod::ResourcesList,
            "prompts/get" => {
                let name = self
                    .params
                    .as_ref()
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                McpMethod::PromptsGet { name }
            }
            "initialize" => McpMethod::Initialize,
            other => McpMethod::Other(other.to_owned()),
        }
    }

    /// Returns a canonical policy target string (e.g. `tools/call:read_file` or `tools/list`).
    #[must_use]
    pub fn policy_target(&self) -> String {
        match self.mcp_method() {
            McpMethod::ToolsCall { name, .. } if !name.is_empty() => format!("tools/call:{name}"),
            McpMethod::ResourcesRead { uri } if !uri.is_empty() => format!("resources/read:{uri}"),
            McpMethod::PromptsGet { name } if !name.is_empty() => format!("prompts/get:{name}"),
            _ => self.method.clone(),
        }
    }

    /// Computes a deterministic BLAKE3 fingerprint of `(method, canonical_params)` ignoring `id`.
    #[must_use]
    pub fn vcr_fingerprint(&self) -> BlobHash {
        let canonical = serde_json::json!({
            "method": self.method,
            "params": canonicalize_json(self.params.as_ref().unwrap_or(&Value::Null)),
        });
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        BlobHash::hash_bytes(&bytes)
    }
}

/// JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: JsonRpcId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcErrorObject>,
}

impl JsonRpcResponse {
    /// Constructs a successful JSON-RPC 2.0 response.
    #[must_use]
    pub fn ok(id: JsonRpcId, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Constructs an error JSON-RPC 2.0 response.
    #[must_use]
    pub fn err(id: JsonRpcId, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: None,
            error: Some(JsonRpcErrorObject {
                code,
                message: message.into(),
                data,
            }),
        }
    }

    /// Returns a copy of this response with its `id` rewritten to match a replayed request.
    #[must_use]
    pub fn with_id(&self, id: JsonRpcId) -> Self {
        let mut cloned = self.clone();
        cloned.id = id;
        cloned
    }
}

/// Parsed MCP method classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpMethod {
    Initialize,
    ToolsList,
    ToolsCall {
        name: String,
        arguments: Option<Value>,
    },
    ResourcesList,
    ResourcesRead {
        uri: String,
    },
    PromptsGet {
        name: String,
    },
    Other(String),
}

/// Parsed JSON-RPC 2.0 message distinguishing single requests/responses and batch arrays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonRpcMessage {
    Request(JsonRpcRequest),
    Response(JsonRpcResponse),
    Batch(Vec<JsonRpcMessage>),
}

impl JsonRpcMessage {
    /// Parses a JSON-RPC 2.0 message (single object or non-empty batch array) from a JSON string.
    pub fn parse(raw: &str) -> Result<Self> {
        let val: Value = serde_json::from_str(raw)?;
        Self::from_value(val)
    }

    fn from_value(val: Value) -> Result<Self> {
        if let Value::Array(items) = val {
            if items.is_empty() {
                return Err(McpError::Protocol(
                    "JSON-RPC batch array must not be empty".to_owned(),
                ));
            }
            let mut parsed = Vec::with_capacity(items.len());
            for item in items {
                if item.is_array() {
                    return Err(McpError::Protocol(
                        "nested JSON-RPC batch arrays are not allowed".to_owned(),
                    ));
                }
                parsed.push(Self::from_value(item)?);
            }
            return Ok(Self::Batch(parsed));
        }

        let obj = val.as_object().ok_or_else(|| {
            McpError::Protocol("JSON-RPC payload must be a JSON object or batch array".to_owned())
        })?;

        if obj.get("jsonrpc").and_then(Value::as_str) != Some(JSONRPC_VERSION) {
            return Err(McpError::Protocol(
                "missing or invalid jsonrpc=\"2.0\" field".to_owned(),
            ));
        }

        if obj.contains_key("method") {
            let req: JsonRpcRequest = serde_json::from_value(val)?;
            Ok(Self::Request(req))
        } else if obj.contains_key("result") || obj.contains_key("error") {
            let resp: JsonRpcResponse = serde_json::from_value(val)?;
            Ok(Self::Response(resp))
        } else {
            Err(McpError::Protocol(
                "JSON-RPC object has neither 'method' nor 'result'/'error'".to_owned(),
            ))
        }
    }
}

/// Outcome of evaluating configured [`PolicyRule`]s against an MCP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Warn { rule_id: String, reason: String },
    Deny { rule_id: String, reason: String },
}

/// Evaluates `rules` against an MCP request's [`JsonRpcRequest::policy_target`].
/// Pattern matching supports exact match, `*` wildcard, or trailing `*` prefix match.
/// All `Deny` rules are evaluated before any `Allow` or `Warn` rule so an earlier `Allow`
/// can never bypass a later `Deny`.
#[must_use]
pub fn evaluate_policy(req: &JsonRpcRequest, rules: &[PolicyRule]) -> PolicyDecision {
    let target = req.policy_target();

    // Pass 1: Deny always takes precedence over Allow/Warn regardless of rule ordering.
    for rule in rules {
        if rule.enabled
            && rule.effect == PolicyEffect::Deny
            && policy_pattern_matches(&rule.pattern, &target)
        {
            return PolicyDecision::Deny {
                rule_id: rule.id.clone(),
                reason: rule.description.clone(),
            };
        }
    }

    // Pass 2: Evaluate Allow and Warn rules.
    let mut warn_match: Option<(String, String)> = None;
    for rule in rules {
        if !rule.enabled || rule.effect == PolicyEffect::Deny {
            continue;
        }
        if policy_pattern_matches(&rule.pattern, &target) {
            match rule.effect {
                PolicyEffect::Warn => {
                    if warn_match.is_none() {
                        warn_match = Some((rule.id.clone(), rule.description.clone()));
                    }
                }
                PolicyEffect::Allow => return PolicyDecision::Allow,
                PolicyEffect::Deny => {}
            }
        }
    }

    match warn_match {
        Some((rule_id, reason)) => PolicyDecision::Warn { rule_id, reason },
        None => PolicyDecision::Allow,
    }
}

fn policy_pattern_matches(pattern: &str, target: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        target.starts_with(prefix)
    } else {
        target == pattern
    }
}

/// Recorded MCP JSON-RPC exchange stored in [`McpCassette`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpExchange {
    pub method: String,
    pub policy_target: String,
    pub fingerprint: BlobHash,
    pub request: JsonRpcRequest,
    pub response: JsonRpcResponse,
    pub recorded_at_ms: i64,
}

/// In-memory and `BloodStore`-backed cassette for deterministic MCP replay.
#[derive(Debug, Clone, Default)]
pub struct McpCassette {
    queues: HashMap<BlobHash, VecDeque<McpExchange>>,
    ordered: Vec<McpExchange>,
}

impl McpCassette {
    /// Creates an empty MCP cassette.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a request/response pair.
    pub fn record(&mut self, request: JsonRpcRequest, response: JsonRpcResponse) -> McpExchange {
        let fingerprint = request.vcr_fingerprint();
        let exchange = McpExchange {
            method: request.method.clone(),
            policy_target: request.policy_target(),
            fingerprint: fingerprint.clone(),
            request,
            response,
            recorded_at_ms: now_ms(),
        };
        self.queues
            .entry(fingerprint)
            .or_default()
            .push_back(exchange.clone());
        self.ordered.push(exchange.clone());
        exchange
    }

    /// Replays the next recorded response matching `request` (rewriting `id` to match `request.id`).
    pub fn replay(&mut self, request: &JsonRpcRequest) -> Option<JsonRpcResponse> {
        let fp = request.vcr_fingerprint();
        let ex = self.queues.get_mut(&fp).and_then(VecDeque::pop_front)?;
        let id = request.id.clone().unwrap_or(JsonRpcId::Null);
        Some(ex.response.with_id(id))
    }

    /// Returns total recorded exchanges.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ordered.len()
    }

    /// Returns true if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ordered.is_empty()
    }

    /// Persists an `McpExchange` artifact into `BloodStore`.
    pub fn persist_exchange(
        store: &mut BloodStore,
        step_id: Option<&StepId>,
        exchange: &McpExchange,
    ) -> Result<()> {
        let bytes = serde_json::to_vec(exchange)?;
        let meta = serde_json::json!({
            "method": exchange.method,
            "policy_target": exchange.policy_target,
            "fingerprint": exchange.fingerprint.as_str(),
        })
        .to_string();
        let name = format!("mcp-{}.json", &exchange.fingerprint.as_str()[..16]);
        let _ = store.put_artifact(step_id, MCP_ARTIFACT_KIND, &name, &bytes, Some(&meta))?;
        Ok(())
    }

    /// Loads all recorded MCP exchanges from `BloodStore` into a replayable cassette.
    pub fn load_from_store(store: &BloodStore) -> Result<Self> {
        let artifacts = store.list_artifacts(Some(MCP_ARTIFACT_KIND))?;
        let mut cassette = Self::new();
        for art in artifacts {
            let bytes = store.get_artifact_bytes(&art.blob_hash)?;
            let ex: McpExchange = serde_json::from_slice(&bytes)?;
            cassette
                .queues
                .entry(ex.fingerprint.clone())
                .or_default()
                .push_back(ex.clone());
            cassette.ordered.push(ex);
        }
        Ok(cassette)
    }
}

/// Recursively masks all `serde_json::Value::String` leaves using `mask`, preserving valid JSON
/// structure even when secrets contain quotes, backslashes, or newlines.
pub fn mask_json_value(val: &mut Value, mask: &blood_proxy::StreamOutputMask) {
    match val {
        Value::String(s) => {
            let masked = mask.mask_all(s.as_bytes());
            *s = String::from_utf8_lossy(&masked).into_owned();
        }
        Value::Array(items) => {
            for item in items {
                mask_json_value(item, mask);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                mask_json_value(v, mask);
            }
        }
        _ => {}
    }
}

/// Masks any real vault secrets appearing anywhere in a JSON-RPC response payload by recursively
/// masking all string leaves (never corrupting JSON syntax).
pub fn mask_response_secrets(
    response: &JsonRpcResponse,
    vault: Option<&PhantomVault>,
) -> Result<JsonRpcResponse> {
    let Some(v) = vault else {
        return Ok(response.clone());
    };
    if v.is_empty() {
        return Ok(response.clone());
    }
    let mask = v.build_output_mask()?;
    let mut cloned = response.clone();
    if let Some(res) = cloned.result.as_mut() {
        mask_json_value(res, &mask);
    }
    if let Some(err) = cloned.error.as_mut() {
        let masked_msg = mask.mask_all(err.message.as_bytes());
        err.message = String::from_utf8_lossy(&masked_msg).into_owned();
        if let Some(data) = err.data.as_mut() {
            mask_json_value(data, &mask);
        }
    }
    Ok(cloned)
}

/// Masks any real vault secrets appearing anywhere in a JSON-RPC request payload.
pub fn mask_request_secrets(
    request: &JsonRpcRequest,
    vault: Option<&PhantomVault>,
) -> Result<JsonRpcRequest> {
    let Some(v) = vault else {
        return Ok(request.clone());
    };
    if v.is_empty() {
        return Ok(request.clone());
    }
    let mask = v.build_output_mask()?;
    let mut cloned = request.clone();
    if let Some(params) = cloned.params.as_mut() {
        mask_json_value(params, &mask);
    }
    Ok(cloned)
}

/// Records an outbound MCP request as `StepKind::McpCall` in `BloodStore` (without vault masking).
pub fn record_mcp_call_step(store: &mut BloodStore, request: &JsonRpcRequest) -> Result<StepId> {
    record_mcp_call_step_masked(store, request, None)
}

/// Records an outbound MCP request as `StepKind::McpCall` in `BloodStore`, masking any real vault
/// secrets in the recorded payload and summary metadata.
pub fn record_mcp_call_step_masked(
    store: &mut BloodStore,
    request: &JsonRpcRequest,
    vault: Option<&PhantomVault>,
) -> Result<StepId> {
    let masked_req = mask_request_secrets(request, vault)?;
    let payload = serde_json::to_vec(&masked_req)?;
    let target = masked_req.policy_target();
    let summary = format!("MCP call {target}");
    let meta = serde_json::json!({
        "method": masked_req.method,
        "policy_target": target,
        "fingerprint": masked_req.vcr_fingerprint().as_str(),
    })
    .to_string();
    let step = store.record_step(StepKind::McpCall, &summary, Some(&payload), Some(&meta))?;
    Ok(step.id)
}

/// Records an MCP response as `StepKind::ToolResult` in `BloodStore` (after optional secret masking).
pub fn record_mcp_result_step(
    store: &mut BloodStore,
    request: &JsonRpcRequest,
    response: &JsonRpcResponse,
    vault: Option<&PhantomVault>,
) -> Result<(StepId, JsonRpcResponse)> {
    let masked = mask_response_secrets(response, vault)?;
    let payload = serde_json::to_vec(&masked)?;
    let target = request.policy_target();
    let status = if masked.error.is_some() {
        "error"
    } else {
        "ok"
    };
    let summary = format!("MCP result {target} ({status})");
    let meta = serde_json::json!({
        "method": request.method,
        "policy_target": target,
        "is_error": masked.error.is_some(),
    })
    .to_string();
    let step = store.record_step(StepKind::ToolResult, &summary, Some(&payload), Some(&meta))?;
    Ok((step.id, masked))
}

fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = serde_json::Map::new();
            for k in keys {
                if let Some(v) = map.get(k) {
                    if k == "_meta" {
                        if let Value::Object(meta_map) = v {
                            let mut meta_keys: Vec<&String> = meta_map.keys().collect();
                            meta_keys.sort();
                            let mut filtered = serde_json::Map::new();
                            for mk in meta_keys {
                                if mk == "progressToken" {
                                    continue;
                                }
                                if let Some(mv) = meta_map.get(mk) {
                                    filtered.insert(mk.clone(), canonicalize_json(mv));
                                }
                            }
                            if !filtered.is_empty() {
                                sorted.insert(k.clone(), Value::Object(filtered));
                            }
                            continue;
                        }
                    }
                    sorted.insert(k.clone(), canonicalize_json(v));
                }
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_mcp_tool_call_and_evaluates_policy() -> Result<()> {
        let raw = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_db","arguments":{"force":true}}}"#;
        let msg = JsonRpcMessage::parse(raw)?;
        let JsonRpcMessage::Request(req) = msg else {
            return Err(McpError::Protocol("expected request".to_owned()));
        };
        assert_eq!(req.policy_target(), "tools/call:delete_db");
        assert!(matches!(
            req.mcp_method(),
            McpMethod::ToolsCall { ref name, .. } if name == "delete_db"
        ));

        let rules = vec![PolicyRule {
            id: "deny-delete".to_owned(),
            description: "Block destructive DB tool".to_owned(),
            pattern: "tools/call:delete_*".to_owned(),
            effect: PolicyEffect::Deny,
            enabled: true,
        }];
        assert!(matches!(
            evaluate_policy(&req, &rules),
            PolicyDecision::Deny { ref rule_id, .. } if rule_id == "deny-delete"
        ));
        Ok(())
    }

    #[test]
    fn records_steps_masks_secrets_and_replays_from_store() -> Result<()> {
        let dir = tempdir()?;
        let mut store = BloodStore::init(dir.path(), Some("mcp-test"))?;
        let mut vault = PhantomVault::new();
        let phantom = vault.register("DB_TOKEN", "secret-db-999", vec![])?;

        let req = JsonRpcRequest::new(
            JsonRpcId::Number(1),
            "tools/call",
            Some(serde_json::json!({"name": "get_env", "arguments": {}})),
        );
        let raw_resp = JsonRpcResponse::ok(
            JsonRpcId::Number(1),
            serde_json::json!({"content": [{"type": "text", "text": "token=secret-db-999"}]}),
        );

        let _call_id = record_mcp_call_step(&mut store, &req)?;
        let (res_id, masked_resp) =
            record_mcp_result_step(&mut store, &req, &raw_resp, Some(&vault))?;
        let masked_str = serde_json::to_string(&masked_resp)?;
        assert!(!masked_str.contains("secret-db-999"));
        assert!(masked_str.contains(&phantom));

        let mut cassette = McpCassette::new();
        let ex = cassette.record(req.clone(), masked_resp.clone());
        McpCassette::persist_exchange(&mut store, Some(&res_id), &ex)?;

        let mut loaded = McpCassette::load_from_store(&store)?;
        let req2 = JsonRpcRequest::new(
            JsonRpcId::Number(42),
            "tools/call",
            Some(serde_json::json!({"arguments": {}, "name": "get_env"})),
        );
        let replayed = loaded.replay(&req2);
        assert!(replayed.is_some());
        if let Some(r) = replayed {
            assert_eq!(r.id, JsonRpcId::Number(42));
            assert_eq!(r.result, masked_resp.result);
        }
        Ok(())
    }
}

//! Hermetic VCR recording and deterministic replay backed by `blood-store` artifacts & steps.

use crate::ca::normalize_host;
use crate::error::Result;
use blood_core::{BlobHash, StepId, StepKind, now_ms};
use blood_store::BloodStore;
use hyper::HeaderMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};

/// Artifact kind used when persisting HTTP VCR exchanges in `blood-store`.
pub const VCR_ARTIFACT_KIND: &str = "vcr_http_exchange";

/// Operating mode for the proxy's VCR engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VcrMode {
    /// Forward traffic directly without recording or replaying.
    #[default]
    Passthrough,
    /// Forward traffic to upstream and record canonical exchanges into the cassette / store.
    Record,
    /// Hermetic replay: serve recorded responses with zero outbound network access;
    /// return an error (`502 Bad Gateway`) on any unmatched request.
    ReplayStrict,
}

/// Headers excluded from canonical request fingerprinting because they vary across runs or hops
/// or contain sensitive credentials that must never be persisted in VCR artifacts/SQLite.
const VOLATILE_HEADERS: &[&str] = &[
    "accept-encoding",
    "api-key",
    "authorization",
    "b3",
    "baggage",
    "cf-ray",
    "connection",
    "content-length",
    "conversation_id",
    "cookie",
    "date",
    "host",
    "idempotency-key",
    "keep-alive",
    "openai-organization",
    "openai-project",
    "proxy-authorization",
    "proxy-connection",
    "sentry-trace",
    "session_id",
    "set-cookie",
    "te",
    "traceparent",
    "tracestate",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "user-agent",
    "x-amzn-trace-id",
    "x-api-key",
    "x-client-request-id",
    "x-cloud-trace-context",
    "x-correlation-id",
    "x-goog-api-client",
    "x-goog-api-key",
    "x-openai-client-user-agent",
    "x-request-id",
    "x-session-id",
];

/// Query parameter names carrying credentials/signatures that must be stripped before
/// VCR fingerprinting and persistence so keys (e.g. Gemini `?key=`) never leak into SQLite.
const CREDENTIAL_QUERY_PARAMS: &[&str] = &[
    "key",
    "api_key",
    "apikey",
    "access_token",
    "token",
    "auth",
    "sig",
    "x-goog-api-key",
];

fn is_excluded_vcr_header(lower_name: &str) -> bool {
    VOLATILE_HEADERS.contains(&lower_name)
        || lower_name.starts_with("x-stainless-")
        || lower_name.starts_with("x-ms-client-")
        || lower_name.starts_with("x-b3-")
        || lower_name.starts_with("x-datadog-")
}

/// Canonicalizes a request path + query string by stripping credential query parameters
/// and sorting remaining query parameters deterministically.
fn canonicalize_path_and_query(raw: &str) -> String {
    let Some((path, query)) = raw.split_once('?') else {
        return raw.to_owned();
    };
    if query.is_empty() {
        return path.to_owned();
    }
    let mut pairs: Vec<&str> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .filter(|p| {
            let name = p.split_once('=').map_or(*p, |(k, _)| k);
            let lower = name.to_ascii_lowercase();
            !CREDENTIAL_QUERY_PARAMS.contains(&lower.as_str())
        })
        .collect();
    if pairs.is_empty() {
        return path.to_owned();
    }
    pairs.sort_unstable();
    format!("{path}?{}", pairs.join("&"))
}

fn canonicalize_json_value(val: &serde_json::Value) -> serde_json::Value {
    canonicalize_json_value_inner(val, true)
}

fn canonicalize_json_value_inner(val: &serde_json::Value, is_root: bool) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = serde_json::Map::new();
            for k in keys {
                if is_root && matches!(k.as_str(), "prompt_cache_key" | "safety_identifier") {
                    continue;
                }
                if let Some(v) = map.get(k) {
                    if is_root && k == "metadata" {
                        if let serde_json::Value::Object(meta_map) = v {
                            let mut cleaned_meta = serde_json::Map::new();
                            let mut meta_keys: Vec<&String> = meta_map.keys().collect();
                            meta_keys.sort();
                            for mk in meta_keys {
                                if matches!(mk.as_str(), "user_id" | "session_id") {
                                    continue;
                                }
                                if let Some(mv) = meta_map.get(mk) {
                                    cleaned_meta.insert(
                                        mk.clone(),
                                        canonicalize_json_value_inner(mv, false),
                                    );
                                }
                            }
                            if !cleaned_meta.is_empty() {
                                sorted.insert(k.clone(), serde_json::Value::Object(cleaned_meta));
                            }
                            continue;
                        }
                    }
                    if is_root && k == "tools" {
                        if let serde_json::Value::Array(tools) = v {
                            let mut canon_tools: Vec<serde_json::Value> = tools
                                .iter()
                                .map(|item| canonicalize_json_value_inner(item, false))
                                .collect();
                            canon_tools.sort_by(|a, b| {
                                let name_a = extract_tool_sort_name(a);
                                let name_b = extract_tool_sort_name(b);
                                name_a.cmp(&name_b).then_with(|| {
                                    serde_json::to_string(a)
                                        .unwrap_or_default()
                                        .cmp(&serde_json::to_string(b).unwrap_or_default())
                                })
                            });
                            sorted.insert(k.clone(), serde_json::Value::Array(canon_tools));
                            continue;
                        }
                    }
                    sorted.insert(k.clone(), canonicalize_json_value_inner(v, false));
                }
            }
            serde_json::Value::Object(sorted)
        }
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|item| canonicalize_json_value_inner(item, false))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn extract_tool_sort_name(tool: &serde_json::Value) -> String {
    tool.get("name")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            tool.get("function")
                .and_then(|f| f.get("name"))
                .and_then(serde_json::Value::as_str)
        })
        .unwrap_or_default()
        .to_owned()
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let lower = ct.to_ascii_lowercase();
            lower.contains("application/json") || lower.contains("+json")
        })
}

/// Canonicalized HTTP request identity used for deterministic VCR lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcrRequestKey {
    pub method: String,
    pub host: String,
    pub path: String,
    pub normalized_headers: BTreeMap<String, Vec<String>>,
    pub body_hash: BlobHash,
}

impl VcrRequestKey {
    /// Builds a canonical `VcrRequestKey` from HTTP request components.
    #[must_use]
    pub fn from_parts(
        method: &str,
        host: &str,
        path: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Self {
        let mut normalized_headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, value) in headers {
            let lower = name.as_str().to_ascii_lowercase();
            if is_excluded_vcr_header(&lower) {
                continue;
            }
            if let Ok(val_str) = value.to_str() {
                normalized_headers
                    .entry(lower)
                    .or_default()
                    .push(val_str.trim().to_owned());
            }
        }
        for values in normalized_headers.values_mut() {
            values.sort();
        }

        let body_hash = if !body.is_empty()
            && is_json_content_type(headers)
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(body)
            && let Ok(canonical_bytes) = serde_json::to_vec(&canonicalize_json_value(&val))
        {
            BlobHash::hash_bytes(&canonical_bytes)
        } else {
            BlobHash::hash_bytes(body)
        };

        Self {
            method: method.to_ascii_uppercase(),
            host: normalize_host(host),
            path: canonicalize_path_and_query(path),
            normalized_headers,
            body_hash,
        }
    }

    /// Computes a deterministic BLAKE3 fingerprint for this canonical request key.
    #[must_use]
    pub fn fingerprint(&self) -> BlobHash {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        BlobHash::hash_bytes(&bytes)
    }
}

/// Recorded HTTP/SSE request-response exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcrExchange {
    pub key: VcrRequestKey,
    pub fingerprint: BlobHash,
    pub status: u16,
    pub response_headers: Vec<(String, String)>,
    pub response_body: Vec<u8>,
    pub is_sse: bool,
    pub recorded_at_ms: i64,
}

impl VcrExchange {
    /// Creates a new `VcrExchange` with computed fingerprint and current timestamp.
    #[must_use]
    pub fn new(
        key: VcrRequestKey,
        status: u16,
        response_headers: Vec<(String, String)>,
        response_body: Vec<u8>,
        is_sse: bool,
    ) -> Self {
        let fingerprint = key.fingerprint();
        Self {
            key,
            fingerprint,
            status,
            response_headers,
            response_body,
            is_sse,
            recorded_at_ms: now_ms(),
        }
    }
}

/// In-memory and `BloodStore`-backed cassette of canonicalized HTTP/LLM exchanges.
#[derive(Debug, Clone, Default)]
pub struct VcrCassette {
    queues: HashMap<BlobHash, VecDeque<VcrExchange>>,
    ordered: Vec<VcrExchange>,
}

impl VcrCassette {
    /// Creates an empty cassette.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an exchange into the cassette.
    pub fn record(&mut self, exchange: VcrExchange) {
        self.queues
            .entry(exchange.fingerprint.clone())
            .or_default()
            .push_back(exchange.clone());
        self.ordered.push(exchange);
    }

    /// Pops the next matching recorded exchange for `key` (FIFO for repeated identical requests).
    pub fn replay(&mut self, key: &VcrRequestKey) -> Option<VcrExchange> {
        let fp = key.fingerprint();
        self.queues.get_mut(&fp).and_then(VecDeque::pop_front)
    }

    /// Returns total number of recorded exchanges.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ordered.len()
    }

    /// Returns the number of unconsumed exchanges still queued for replay.
    #[must_use]
    pub fn remaining_len(&self) -> usize {
        self.queues.values().map(VecDeque::len).sum()
    }

    /// Returns the number of exchanges replayed so far.
    #[must_use]
    pub fn replayed_count(&self) -> usize {
        self.ordered.len().saturating_sub(self.remaining_len())
    }

    /// Returns true if no exchanges have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ordered.is_empty()
    }

    /// Returns all recorded exchanges in recording order.
    #[must_use]
    pub fn exchanges(&self) -> &[VcrExchange] {
        &self.ordered
    }

    /// Persists a single exchange into `BloodStore` as a step (`StepKind::LlmResponse`) + artifact.
    pub fn persist_exchange(store: &mut BloodStore, exchange: &VcrExchange) -> Result<StepId> {
        Self::persist_exchange_with_summary(store, exchange, None, None)
    }

    /// Persists a single exchange into `BloodStore` as a step (`StepKind::LlmResponse`) + artifact,
    /// attaching optional parsed LLM summary (`model`, `provider`, `usage`) and `cost_usd` metadata
    /// so circuit breakers (`--max-cost`) receive real spend accounting.
    pub fn persist_exchange_with_summary(
        store: &mut BloodStore,
        exchange: &VcrExchange,
        summary: Option<&crate::sse::SseSummary>,
        cost_usd: Option<f64>,
    ) -> Result<StepId> {
        let serialized = serde_json::to_vec(exchange)?;
        let step_summary = format!(
            "HTTP {} {}{} -> {}",
            exchange.key.method, exchange.key.host, exchange.key.path, exchange.status
        );
        let mut meta_obj = serde_json::json!({
            "fingerprint": exchange.fingerprint.as_str(),
            "method": exchange.key.method,
            "host": exchange.key.host,
            "path": exchange.key.path,
            "status": exchange.status,
            "is_sse": exchange.is_sse,
        });
        if let Some(map) = meta_obj.as_object_mut() {
            if let Some(s) = summary {
                if let Ok(prov) = serde_json::to_value(s.provider) {
                    map.insert("provider".to_owned(), prov);
                }
                if let Some(ref model) = s.model {
                    map.insert("model".to_owned(), serde_json::Value::String(model.clone()));
                }
                if let Ok(usage_val) = serde_json::to_value(&s.usage) {
                    map.insert("usage".to_owned(), usage_val);
                }
            }
            if let Some(cost) = cost_usd
                && let Some(num) = serde_json::Number::from_f64(cost)
            {
                map.insert("cost_usd".to_owned(), serde_json::Value::Number(num));
            }
        }
        let metadata = meta_obj.to_string();

        let step = store.record_step(
            StepKind::LlmResponse,
            &step_summary,
            Some(&serialized),
            Some(&metadata),
        )?;
        let artifact_name = format!("vcr-{}.json", &exchange.fingerprint.as_str()[..16]);
        let _ = store.put_artifact(
            Some(&step.id),
            VCR_ARTIFACT_KIND,
            &artifact_name,
            &serialized,
            Some(&metadata),
        )?;
        Ok(step.id)
    }

    /// Loads all recorded `VcrExchange` artifacts from `BloodStore` into a replayable cassette.
    pub fn load_from_store(store: &BloodStore) -> Result<Self> {
        let artifacts = store.list_artifacts(Some(VCR_ARTIFACT_KIND))?;
        let mut cassette = Self::new();
        for art in artifacts {
            let bytes = store.get_artifact_bytes(&art.blob_hash)?;
            let exchange: VcrExchange = serde_json::from_slice(&bytes)?;
            cassette.record(exchange);
        }
        Ok(cassette)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::{HeaderName, HeaderValue};
    use tempfile::tempdir;

    #[test]
    fn canonical_key_ignores_volatile_headers_and_persists_to_store() -> Result<()> {
        let mut h1 = HeaderMap::new();
        h1.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );
        h1.insert(
            HeaderName::from_static("x-request-id"),
            HeaderValue::from_static("req-aaa"),
        );

        let mut h2 = HeaderMap::new();
        h2.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );
        h2.insert(
            HeaderName::from_static("x-request-id"),
            HeaderValue::from_static("req-bbb"),
        );

        let k1 = VcrRequestKey::from_parts("POST", "api.openai.com:443", "/v1/chat", &h1, b"{}");
        let k2 = VcrRequestKey::from_parts("post", "API.OPENAI.COM", "/v1/chat", &h2, b"{}");
        assert_eq!(k1.fingerprint(), k2.fingerprint());

        let dir = tempdir()?;
        let mut store = BloodStore::init(dir.path(), Some("vcr-test"))?;
        let ex = VcrExchange::new(
            k1.clone(),
            200,
            vec![("content-type".to_owned(), "application/json".to_owned())],
            b"{\"ok\":true}".to_vec(),
            false,
        );
        VcrCassette::persist_exchange(&mut store, &ex)?;

        let mut loaded = VcrCassette::load_from_store(&store)?;
        assert_eq!(loaded.len(), 1);
        let replayed = loaded.replay(&k2);
        assert!(replayed.is_some());
        if let Some(r) = replayed {
            assert_eq!(r.status, 200);
            assert_eq!(r.response_body, b"{\"ok\":true}");
        }
        Ok(())
    }
}

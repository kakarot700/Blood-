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

/// Headers excluded from canonical request fingerprinting because they vary across runs or hops.
const VOLATILE_HEADERS: &[&str] = &[
    "accept-encoding",
    "connection",
    "content-length",
    "date",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "traceparent",
    "tracestate",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "user-agent",
    "x-amzn-trace-id",
    "x-request-id",
    "cf-ray",
];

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
            if VOLATILE_HEADERS.contains(&lower.as_str()) {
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

        Self {
            method: method.to_ascii_uppercase(),
            host: normalize_host(host),
            path: path.to_owned(),
            normalized_headers,
            body_hash: BlobHash::hash_bytes(body),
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
        let serialized = serde_json::to_vec(exchange)?;
        let summary = format!(
            "HTTP {} {}{} -> {}",
            exchange.key.method, exchange.key.host, exchange.key.path, exchange.status
        );
        let metadata = serde_json::json!({
            "fingerprint": exchange.fingerprint.as_str(),
            "method": exchange.key.method,
            "host": exchange.key.host,
            "path": exchange.key.path,
            "status": exchange.status,
            "is_sse": exchange.is_sse,
        })
        .to_string();

        let step = store.record_step(
            StepKind::LlmResponse,
            &summary,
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

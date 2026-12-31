//! `$0` Offline VCR Bundles (`blood bundle export` & `blood bundle replay`).
//!
//! Container format (`*.blood.zst`):
//! - 8-byte magic header: `BLDBNDL1`
//! - 32-byte BLAKE3-256 digest of the compressed payload bytes (verified BEFORE decompressing)
//! - Zstandard-compressed deterministic JSON payload (`blood.bundle.v1`)
//!
//! `blood bundle export` is secret-gated by default using `blood-verify`'s secret scanner
//! and refuses to export raw secrets unless `--allow-secrets` is explicitly passed.

use anyhow::{Context, Result, bail};
use blood_core::{Session, Step, now_ms};
use blood_mcp::{MCP_ARTIFACT_KIND, McpExchange};
use blood_proxy::{VCR_ARTIFACT_KIND, VcrExchange};
use blood_store::BloodStore;
use blood_verify::{ChangedLines, Finding, scan_secrets};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::Path;

/// Magic header identifying a Blood zstd-compressed VCR bundle with BLAKE3 integrity framing.
pub const BUNDLE_MAGIC: &[u8; 8] = b"BLDBNDL1";

/// Schema version embedded in bundle payloads.
pub const BUNDLE_SCHEMA_VERSION: &str = "blood.bundle.v1";

/// Header length in bytes (`8` magic + `32` BLAKE3 digest).
const BUNDLE_HEADER_LEN: usize = 8 + 32;

/// Maximum decompressed `.blood.zst` bundle size (64 MiB) to guard against zstd decompression bombs.
pub const MAX_BUNDLE_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Deterministic JSON payload stored inside a `.blood.zst` bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VcrBundlePayload {
    pub schema_version: String,
    pub exported_at_ms: i64,
    pub session: Session,
    pub steps: Vec<Step>,
    pub http_exchanges: Vec<VcrExchange>,
    pub mcp_exchanges: Vec<McpExchange>,
    pub attestation_blake3: String,
}

/// Result of `blood bundle export`.
#[derive(Debug, Clone, Serialize)]
pub struct BundleExportOutput {
    pub exported: bool,
    pub output_path: String,
    pub session_id: String,
    pub steps_count: usize,
    pub http_exchanges_count: usize,
    pub mcp_exchanges_count: usize,
    pub compressed_bytes: usize,
    pub blake3_digest: String,
    pub secret_findings: Vec<Finding>,
}

/// Result of `blood bundle replay`.
#[derive(Debug, Clone, Serialize)]
pub struct BundleReplayOutput {
    pub verified: bool,
    pub bundle_path: String,
    pub schema_version: String,
    pub session_id: String,
    pub steps_count: usize,
    pub http_exchanges_count: usize,
    pub mcp_exchanges_count: usize,
    pub estimated_api_cost_usd: f64,
    pub blake3_digest: String,
    pub attestation_blake3: String,
}

/// Exports a session's steps and VCR exchanges into a secret-gated, BLAKE3-framed `.blood.zst` bundle.
pub fn execute_bundle_export(
    root: &Path,
    session_filter: Option<&str>,
    output_path: &Path,
    allow_secrets: bool,
) -> Result<BundleExportOutput> {
    let store = BloodStore::open(root)?;
    let session = store.active_session()?;

    if let Some(requested) = session_filter
        && requested != session.id.as_str()
    {
        bail!(
            "session '{requested}' not found (active session is '{}')",
            session.id
        );
    }

    let steps = store.log(None, None)?;

    let http_artifacts = store.list_artifacts(Some(VCR_ARTIFACT_KIND))?;
    let mut http_exchanges = Vec::new();
    for art in &http_artifacts {
        if art.session_id == session.id {
            let bytes = store.get_artifact_bytes(&art.blob_hash)?;
            let ex: VcrExchange = serde_json::from_slice(&bytes)
                .with_context(|| format!("failed to parse HTTP VCR artifact {}", art.id))?;
            http_exchanges.push(ex);
        }
    }

    let mcp_artifacts = store.list_artifacts(Some(MCP_ARTIFACT_KIND))?;
    let mut mcp_exchanges = Vec::new();
    for art in &mcp_artifacts {
        if art.session_id == session.id {
            let bytes = store.get_artifact_bytes(&art.blob_hash)?;
            let ex: McpExchange = serde_json::from_slice(&bytes)
                .with_context(|| format!("failed to parse MCP VCR artifact {}", art.id))?;
            mcp_exchanges.push(ex);
        }
    }

    let attestation_blake3 =
        compute_payload_attestation(&session, &steps, &http_exchanges, &mcp_exchanges)?;

    let payload = VcrBundlePayload {
        schema_version: BUNDLE_SCHEMA_VERSION.to_owned(),
        exported_at_ms: now_ms(),
        session: session.clone(),
        steps,
        http_exchanges,
        mcp_exchanges,
        attestation_blake3,
    };

    // Scan pretty-printed JSON with blood-verify's secret scanner before writing.
    let pretty_json = serde_json::to_string_pretty(&payload)?;
    let secret_findings = scan_all_lines_for_secrets("bundle.json", &pretty_json);

    if !secret_findings.is_empty() && !allow_secrets {
        return Ok(BundleExportOutput {
            exported: false,
            output_path: output_path.display().to_string(),
            session_id: session.id.to_string(),
            steps_count: payload.steps.len(),
            http_exchanges_count: payload.http_exchanges.len(),
            mcp_exchanges_count: payload.mcp_exchanges.len(),
            compressed_bytes: 0,
            blake3_digest: String::new(),
            secret_findings,
        });
    }

    let canonical_bytes = serde_json::to_vec(&payload)?;
    let compressed = zstd::encode_all(canonical_bytes.as_slice(), 3)
        .context("failed to zstd-compress bundle payload")?;
    let digest = blake3::hash(&compressed);

    let mut framed = Vec::with_capacity(BUNDLE_HEADER_LEN + compressed.len());
    framed.extend_from_slice(BUNDLE_MAGIC);
    framed.extend_from_slice(digest.as_bytes());
    framed.extend_from_slice(&compressed);

    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    fs::write(output_path, &framed)
        .with_context(|| format!("failed to write bundle to {}", output_path.display()))?;

    Ok(BundleExportOutput {
        exported: true,
        output_path: output_path.display().to_string(),
        session_id: session.id.to_string(),
        steps_count: payload.steps.len(),
        http_exchanges_count: payload.http_exchanges.len(),
        mcp_exchanges_count: payload.mcp_exchanges.len(),
        compressed_bytes: framed.len(),
        blake3_digest: digest.to_hex().to_string(),
        secret_findings,
    })
}

/// Verifies BLAKE3 integrity BEFORE decompressing and replays/validates a `.blood.zst` bundle offline ($0 cost).
pub fn execute_bundle_replay(bundle_path: &Path) -> Result<BundleReplayOutput> {
    let raw = fs::read(bundle_path)
        .with_context(|| format!("failed to read bundle {}", bundle_path.display()))?;

    if raw.len() < BUNDLE_HEADER_LEN {
        bail!(
            "corrupted bundle {}: file too short ({} bytes, expected >= {})",
            bundle_path.display(),
            raw.len(),
            BUNDLE_HEADER_LEN
        );
    }

    if &raw[..8] != BUNDLE_MAGIC {
        bail!(
            "invalid bundle {}: missing BLDBNDL1 magic header",
            bundle_path.display()
        );
    }

    let expected_digest = &raw[8..40];
    let compressed = &raw[40..];
    let actual_digest = blake3::hash(compressed);

    if actual_digest.as_bytes() != expected_digest {
        bail!(
            "BLAKE3 integrity check failed for {}: bundle was tampered or corrupted",
            bundle_path.display()
        );
    }

    let decompressed = decompress_bundle_bounded(compressed, MAX_BUNDLE_DECOMPRESSED_BYTES)
        .with_context(|| format!("failed to decompress zstd bundle {}", bundle_path.display()))?;

    let payload: VcrBundlePayload = serde_json::from_slice(&decompressed)
        .with_context(|| format!("failed to parse bundle payload {}", bundle_path.display()))?;

    if payload.schema_version != BUNDLE_SCHEMA_VERSION {
        bail!(
            "unsupported bundle schema_version '{}' (expected '{BUNDLE_SCHEMA_VERSION}')",
            payload.schema_version
        );
    }

    let recomputed_attestation = compute_payload_attestation(
        &payload.session,
        &payload.steps,
        &payload.http_exchanges,
        &payload.mcp_exchanges,
    )?;
    if recomputed_attestation != payload.attestation_blake3 {
        bail!(
            "inner payload attestation mismatch for {}",
            bundle_path.display()
        );
    }

    Ok(BundleReplayOutput {
        verified: true,
        bundle_path: bundle_path.display().to_string(),
        schema_version: payload.schema_version,
        session_id: payload.session.id.to_string(),
        steps_count: payload.steps.len(),
        http_exchanges_count: payload.http_exchanges.len(),
        mcp_exchanges_count: payload.mcp_exchanges.len(),
        estimated_api_cost_usd: 0.0,
        blake3_digest: actual_digest.to_hex().to_string(),
        attestation_blake3: payload.attestation_blake3,
    })
}

fn decompress_bundle_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let decoder = zstd::stream::read::Decoder::new(compressed)
        .context("failed to initialize zstd decoder")?;
    let limit = (max_bytes as u64).saturating_add(1);
    let mut decompressed = Vec::new();
    decoder
        .take(limit)
        .read_to_end(&mut decompressed)
        .context("zstd decompression failed")?;
    if decompressed.len() > max_bytes {
        bail!("decompressed bundle exceeds maximum allowed size of {max_bytes} bytes");
    }
    Ok(decompressed)
}

fn compute_payload_attestation(
    session: &Session,
    steps: &[Step],
    http_exchanges: &[VcrExchange],
    mcp_exchanges: &[McpExchange],
) -> Result<String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BUNDLE_SCHEMA_VERSION.as_bytes());
    hasher.update(&serde_json::to_vec(session)?);
    hasher.update(&serde_json::to_vec(steps)?);
    hasher.update(&serde_json::to_vec(http_exchanges)?);
    hasher.update(&serde_json::to_vec(mcp_exchanges)?);
    Ok(hasher.finalize().to_hex().to_string())
}

fn scan_all_lines_for_secrets(file_path: &str, content: &str) -> Vec<Finding> {
    let total_lines = content.lines().count();
    let lines: BTreeSet<usize> = (1..=total_lines).collect();
    let changed = ChangedLines {
        lines,
        hunks: Vec::new(),
        lines_added: total_lines,
        lines_removed: 0,
    };
    scan_secrets(file_path, content, &changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompress_bundle_bounded_rejects_zstd_bomb() -> Result<()> {
        let payload = vec![b'A'; 64 * 1024];
        let compressed = zstd::encode_all(payload.as_slice(), 3)?;
        assert!(
            compressed.len() < 1024,
            "highly compressible payload should compress below 1 KiB"
        );

        let err = decompress_bundle_bounded(&compressed, 4096)
            .err()
            .ok_or_else(|| anyhow::anyhow!("expected zstd bomb to be rejected"))?;
        assert!(err.to_string().contains("exceeds maximum allowed size"));

        let ok = decompress_bundle_bounded(&compressed, 64 * 1024)?;
        assert_eq!(ok.len(), payload.len());
        Ok(())
    }
}

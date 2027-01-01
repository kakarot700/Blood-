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
use blood_verify::{
    AttestationMode, ChangedLines, Finding, PROOF_SIGNATURE_ALGORITHM, resolve_signing_key,
    scan_secrets,
};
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

/// Canonical JSON payload hashed with keyed BLAKE3-256 to produce `signature`.
#[derive(Debug, Serialize)]
struct CanonicalBundleSigningPayload<'a> {
    schema_version: &'a str,
    exported_at_ms: i64,
    session: &'a Session,
    steps: &'a [Step],
    http_exchanges: &'a [VcrExchange],
    mcp_exchanges: &'a [McpExchange],
    attestation_blake3: &'a str,
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
}

impl VcrBundlePayload {
    fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        let canonical = CanonicalBundleSigningPayload {
            schema_version: &self.schema_version,
            exported_at_ms: self.exported_at_ms,
            session: &self.session,
            steps: &self.steps,
            http_exchanges: &self.http_exchanges,
            mcp_exchanges: &self.mcp_exchanges,
            attestation_blake3: &self.attestation_blake3,
        };
        Ok(serde_json::to_vec(&canonical)?)
    }

    /// Computes the keyed BLAKE3-256 MAC hex digest over the canonical bundle payload.
    pub fn compute_keyed_signature(&self, key: &[u8; 32]) -> Result<String> {
        let canonical = self.canonical_signing_bytes()?;
        Ok(blake3::keyed_hash(key, &canonical).to_hex().to_string())
    }

    /// Attaches a keyed BLAKE3-256 origin signature to this bundle payload.
    pub fn sign_with_key(&mut self, key: &[u8; 32]) -> Result<()> {
        self.signature = Some(self.compute_keyed_signature(key)?);
        self.signature_algorithm = Some(PROOF_SIGNATURE_ALGORITHM.to_owned());
        Ok(())
    }

    /// Returns `true` if this bundle carries a keyed origin signature.
    #[must_use]
    pub const fn has_signature(&self) -> bool {
        self.signature.is_some()
    }

    /// Validates the schema and format of `signature` and `signature_algorithm` whenever either
    /// field is present (even when cryptographic key verification is not performed).
    pub fn validate_signature_schema(&self) -> std::result::Result<(), String> {
        match (
            self.signature.as_deref(),
            self.signature_algorithm.as_deref(),
        ) {
            (None, None) => Ok(()),
            (Some(_), None) => {
                Err("bundle has 'signature' without 'signature_algorithm'".to_owned())
            }
            (None, Some(_)) => {
                Err("bundle has 'signature_algorithm' without 'signature'".to_owned())
            }
            (Some(sig), Some(algo)) => {
                if algo != PROOF_SIGNATURE_ALGORITHM {
                    return Err(format!(
                        "unsupported signature_algorithm '{algo}' (expected '{PROOF_SIGNATURE_ALGORITHM}')"
                    ));
                }
                if sig.is_empty() {
                    return Err("bundle 'signature' is empty".to_owned());
                }
                if sig.len() != 64
                    || !sig.bytes().all(|b| b.is_ascii_hexdigit())
                    || blake3::Hash::from_hex(sig).is_err()
                {
                    return Err(
                        "bundle 'signature' must be a valid 64-character hex BLAKE3-256 digest"
                            .to_owned(),
                    );
                }
                Ok(())
            }
        }
    }

    /// Verifies the keyed BLAKE3-256 MAC `signature` using constant-time `blake3::Hash` equality.
    pub fn verify_signature(&self, key: &[u8; 32]) -> Result<bool> {
        if self.signature_algorithm.as_deref() != Some(PROOF_SIGNATURE_ALGORITHM) {
            return Ok(false);
        }
        let Some(sig_hex) = self.signature.as_deref() else {
            return Ok(false);
        };
        let Ok(actual) = blake3::Hash::from_hex(sig_hex) else {
            return Ok(false);
        };
        let canonical = self.canonical_signing_bytes()?;
        let expected = blake3::keyed_hash(key, &canonical);
        Ok(expected == actual)
    }
}

/// Options for `blood bundle export`.
#[derive(Debug, Clone, Default)]
pub struct BundleExportOptions<'a> {
    pub session_filter: Option<&'a str>,
    pub allow_secrets: bool,
    pub signing_key: Option<&'a Path>,
    pub no_sign: bool,
}

/// Options for `blood bundle replay`.
#[derive(Debug, Clone, Default)]
pub struct BundleReplayOptions<'a> {
    pub verify_signature: bool,
    pub no_verify_signature: bool,
    pub signing_key: Option<&'a Path>,
    pub project_root: Option<&'a Path>,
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
    pub attestation_mode: AttestationMode,
    pub signature_present: bool,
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
    pub attestation_mode: AttestationMode,
    pub signature_present: bool,
    pub signature_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Exports a session's steps and VCR exchanges into a secret-gated, BLAKE3-framed `.blood.zst` bundle.
pub fn execute_bundle_export(
    root: &Path,
    output_path: &Path,
    opts: BundleExportOptions<'_>,
) -> Result<BundleExportOutput> {
    let store = BloodStore::open(root)?;
    let session = store.active_session()?;

    if let Some(requested) = opts.session_filter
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

    let mut payload = VcrBundlePayload {
        schema_version: BUNDLE_SCHEMA_VERSION.to_owned(),
        exported_at_ms: now_ms(),
        session: session.clone(),
        steps,
        http_exchanges,
        mcp_exchanges,
        attestation_blake3,
        signature: None,
        signature_algorithm: None,
    };

    // Scan raw unescaped exchange headers/bodies and step metadata with blood-verify's secret scanner.
    let secret_findings = scan_bundle_payload_for_secrets(&payload);

    if !secret_findings.is_empty() && !opts.allow_secrets {
        return Ok(BundleExportOutput {
            exported: false,
            output_path: output_path.display().to_string(),
            session_id: session.id.to_string(),
            steps_count: payload.steps.len(),
            http_exchanges_count: payload.http_exchanges.len(),
            mcp_exchanges_count: payload.mcp_exchanges.len(),
            compressed_bytes: 0,
            blake3_digest: String::new(),
            attestation_mode: AttestationMode::Unkeyed,
            signature_present: false,
            secret_findings,
        });
    }

    let attestation_mode = if opts.no_sign {
        AttestationMode::Unkeyed
    } else if let Some(key) = resolve_signing_key(opts.signing_key, Some(root), true)? {
        payload.sign_with_key(&key)?;
        if !payload.verify_signature(&key)? {
            bail!("bundle keyed BLAKE3-256 signature verification failed");
        }
        AttestationMode::KeyedVerified
    } else {
        AttestationMode::Unkeyed
    };
    let signature_present = payload.has_signature();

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
        attestation_mode,
        signature_present,
        secret_findings,
    })
}

/// Verifies BLAKE3 integrity BEFORE decompressing, checks optional/required keyed origin
/// signature, and replays/validates a `.blood.zst` bundle offline ($0 cost).
pub fn execute_bundle_replay(
    bundle_path: &Path,
    opts: BundleReplayOptions<'_>,
) -> Result<BundleReplayOutput> {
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

    // Always validate signature/signature_algorithm schema & format whenever either field is
    // present, regardless of whether a signing key is available or `--no-verify-signature` is set.
    if let Err(schema_err) = payload.validate_signature_schema() {
        bail!(
            "invalid bundle signature schema for {}: {schema_err}",
            bundle_path.display()
        );
    }

    let sig_present = payload.has_signature();
    let (attestation_mode, signature_verified, warning) = if opts.verify_signature {
        if !sig_present {
            bail!(
                "bundle {} is unsigned (missing signature); keyed signature required by --verify-signature",
                bundle_path.display()
            );
        }
        let key = match resolve_signing_key(opts.signing_key, opts.project_root, false) {
            Ok(Some(k)) => k,
            Ok(None) => {
                bail!(
                    "no signing key found (pass --signing-key <PATH>, set BLOOD_SIGNING_KEY, or provide .blood/signing.key)"
                );
            }
            Err(err) => {
                bail!("failed to load signing key: {err}");
            }
        };
        if !payload.verify_signature(&key)? {
            bail!(
                "keyed BLAKE3-256 signature verification failed for {} (wrong key or tampered bundle)",
                bundle_path.display()
            );
        }
        (AttestationMode::KeyedVerified, Some(true), None)
    } else if opts.no_verify_signature {
        (
            AttestationMode::Unkeyed,
            None,
            Some(
                "WARNING: Signature verification skipped via --no-verify-signature; only unkeyed BLAKE3 integrity and attestation were checked."
                    .to_owned(),
            ),
        )
    } else if sig_present {
        match resolve_signing_key(opts.signing_key, opts.project_root, false) {
            Ok(Some(key)) => {
                if !payload.verify_signature(&key)? {
                    bail!(
                        "keyed BLAKE3-256 signature verification failed for {} (wrong key or tampered bundle)",
                        bundle_path.display()
                    );
                }
                (AttestationMode::KeyedVerified, Some(true), None)
            }
            Ok(None) => (
                AttestationMode::Unkeyed,
                None,
                Some(
                    "WARNING: Bundle contains a signature, but no local signing key was found; signature was NOT cryptographically verified (pass --signing-key <PATH>, set BLOOD_SIGNING_KEY, or use --verify-signature to fail closed)."
                        .to_owned(),
                ),
            ),
            Err(err) => {
                bail!("failed to load signing key: {err}");
            }
        }
    } else {
        (
            AttestationMode::Unkeyed,
            None,
            Some(
                "WARNING: Bundle is unsigned (unkeyed BLAKE3 integrity and attestation only; pass --verify-signature to require a keyed signature)."
                    .to_owned(),
            ),
        )
    };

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
        attestation_mode,
        signature_present: sig_present,
        signature_verified,
        warning,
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

fn scan_bundle_payload_for_secrets(payload: &VcrBundlePayload) -> Vec<Finding> {
    let mut findings = Vec::new();

    for (idx, step) in payload.steps.iter().enumerate() {
        let label = format!("steps[{idx}]");
        findings.extend(scan_all_lines_for_secrets(&label, &step.summary));
        if let Some(meta) = step.metadata_json.as_deref() {
            findings.extend(scan_all_lines_for_secrets(
                &format!("{label}.metadata"),
                meta,
            ));
        }
    }

    for (idx, ex) in payload.http_exchanges.iter().enumerate() {
        let req_label = format!("http_exchanges[{idx}].request");
        findings.extend(scan_all_lines_for_secrets(
            &req_label,
            &format!("{} {}", ex.key.host, ex.key.path),
        ));
        for (k, values) in &ex.key.normalized_headers {
            for v in values {
                findings.extend(scan_all_lines_for_secrets(
                    &format!("{req_label}.header.{k}"),
                    &format!("{k}: {v}"),
                ));
            }
        }

        let resp_label = format!("http_exchanges[{idx}].response");
        for (k, v) in &ex.response_headers {
            findings.extend(scan_all_lines_for_secrets(
                &format!("{resp_label}.header.{k}"),
                &format!("{k}: {v}"),
            ));
        }
        if !ex.response_body.is_empty() {
            let raw_body = String::from_utf8_lossy(&ex.response_body);
            findings.extend(scan_all_lines_for_secrets(
                &format!("{resp_label}.body"),
                &raw_body,
            ));
        }
    }

    for (idx, ex) in payload.mcp_exchanges.iter().enumerate() {
        let mut raw_strings = Vec::new();
        if let Ok(req_val) = serde_json::to_value(&ex.request) {
            collect_json_strings(&req_val, &mut raw_strings);
        }
        let joined_req = raw_strings.join("\n");
        if !joined_req.is_empty() {
            findings.extend(scan_all_lines_for_secrets(
                &format!("mcp_exchanges[{idx}].request"),
                &joined_req,
            ));
        }

        raw_strings.clear();
        if let Ok(resp_val) = serde_json::to_value(&ex.response) {
            collect_json_strings(&resp_val, &mut raw_strings);
        }
        let joined_resp = raw_strings.join("\n");
        if !joined_resp.is_empty() {
            findings.extend(scan_all_lines_for_secrets(
                &format!("mcp_exchanges[{idx}].response"),
                &joined_resp,
            ));
        }
    }

    findings
}

fn collect_json_strings(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_json_strings(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                collect_json_strings(v, out);
            }
        }
        _ => {}
    }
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
    fn scans_raw_unescaped_http_and_mcp_headers_and_bodies_for_secrets() {
        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----";
        let mut req_headers = std::collections::BTreeMap::new();
        req_headers.insert(
            "x-custom-auth".to_owned(),
            vec!["ghp_aB3cD4eF5gH6iJ7kL8mN9pQ0rS1tU2vW3xY4".to_owned()],
        );
        let req_key = blood_proxy::VcrRequestKey {
            method: "POST".to_owned(),
            host: "api.example.com".to_owned(),
            path: "/v1".to_owned(),
            normalized_headers: req_headers,
            body_hash: blood_core::BlobHash::hash_bytes(b"{}"),
        };
        let http_ex = blood_proxy::VcrExchange::new(
            req_key,
            200,
            vec![("x-resp".to_owned(), "ok".to_owned())],
            pem.as_bytes().to_vec(),
            false,
        );
        let mcp_req = blood_mcp::JsonRpcRequest {
            jsonrpc: "2.0".to_owned(),
            id: Some(blood_mcp::JsonRpcId::Number(1)),
            method: "tools/call".to_owned(),
            params: Some(serde_json::json!({"pem": pem})),
        };
        let mcp_resp = blood_mcp::JsonRpcResponse::ok(
            blood_mcp::JsonRpcId::Number(1),
            serde_json::json!({"ok": true}),
        );
        let mcp_ex = blood_mcp::McpExchange {
            method: "tools/call".to_owned(),
            policy_target: "tools/call".to_owned(),
            fingerprint: blood_core::BlobHash::hash_bytes(b"m1"),
            request: mcp_req,
            response: mcp_resp,
            recorded_at_ms: 1,
        };

        let payload = VcrBundlePayload {
            schema_version: BUNDLE_SCHEMA_VERSION.to_owned(),
            exported_at_ms: 1,
            session: Session {
                id: blood_core::SessionId::generate(),
                name: None,
                created_at_ms: 1,
                updated_at_ms: 1,
                active_branch: blood_core::BranchId::generate(),
                metadata_json: None,
            },
            steps: vec![],
            http_exchanges: vec![http_ex],
            mcp_exchanges: vec![mcp_ex],
            attestation_blake3: String::new(),
            signature: None,
            signature_algorithm: None,
        };

        let findings = scan_bundle_payload_for_secrets(&payload);
        assert!(
            findings.iter().any(|f| f.rule_id == "secret.github_token"),
            "expected GitHub token in raw HTTP header to be detected"
        );
        assert!(
            findings.iter().any(
                |f| f.rule_id == "secret.private_key" && f.file_path.contains("http_exchanges")
            ),
            "expected raw PEM private key in HTTP body to be detected"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "secret.private_key" && f.file_path.contains("mcp_exchanges")),
            "expected raw PEM private key in MCP JSON string to be detected"
        );
    }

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

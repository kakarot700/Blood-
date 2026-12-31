//! `blood.proof.v1` Canonical JSON + Markdown PR Proof Bundle with BLAKE3 attestation.

use crate::analyzer::{Severity, VerifyReport};
use crate::ci_render::strip_bidi_and_ansi;
use crate::diff::collect_step_diffs;
use crate::error::{Result, VerifyError};
use blood_core::{FileChangeKind, Step, StepId, now_ms};
use blood_store::{ArtifactRecord, BloodStore};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Canonical schema version for PR Proof Bundles.
pub const PROOF_SCHEMA_VERSION: &str = "blood.proof.v1";

/// Artifact kind used when persisting proof bundles in `BloodStore`.
pub const PROOF_ARTIFACT_KIND: &str = "proof_bundle";

/// Signature algorithm identifier for keyed BLAKE3 proof bundle signatures.
pub const PROOF_SIGNATURE_ALGORITHM: &str = "blake3-keyed-256";

/// Default project-relative path for the auto-generated 32-byte signing key.
pub const DEFAULT_SIGNING_KEY_REL_PATH: &str = ".blood/signing.key";

/// Environment variable supplying either a 64-char hex signing key or a path to a signing key file.
pub const SIGNING_KEY_ENV: &str = "BLOOD_SIGNING_KEY";

/// Verification mode for a proof bundle attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttestationMode {
    /// Integrity-only unkeyed BLAKE3 digest (no cryptographic key verification).
    Unkeyed,
    /// Keyed BLAKE3 MAC verified with a 32-byte signing key.
    KeyedVerified,
}

impl AttestationMode {
    /// Canonical lowercase string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unkeyed => "unkeyed",
            Self::KeyedVerified => "keyed-verified",
        }
    }
}

/// Summary of a changed file included in a [`ProofBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangedFileSummary {
    pub path: String,
    pub kind: FileChangeKind,
    pub old_hash: Option<String>,
    pub new_hash: Option<String>,
    pub lines_added: usize,
    pub lines_removed: usize,
}

/// Summary of a policy denial recorded during the session/branch range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDenialRecord {
    pub step_id: String,
    pub timestamp_ms: i64,
    pub summary: String,
    pub reason: String,
}

/// Canonical payload hashed with BLAKE3 to produce `attestation_hash`.
#[derive(Debug, Serialize)]
struct CanonicalProofPayload<'a> {
    schema_version: &'a str,
    generated_at_ms: i64,
    session_id: &'a str,
    branch_name: &'a str,
    base_step_id: Option<&'a str>,
    head_step_id: &'a str,
    base_manifest_hash: Option<&'a str>,
    head_manifest_hash: Option<&'a str>,
    step_count: usize,
    changed_files: &'a [ChangedFileSummary],
    policy_denials: &'a [PolicyDenialRecord],
    verify_report: &'a VerifyReport,
}

/// Deterministic `blood.proof.v1` PR Proof Bundle with BLAKE3 attestation digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofBundle {
    pub schema_version: String,
    pub generated_at_ms: i64,
    pub session_id: String,
    pub branch_name: String,
    pub base_step_id: Option<String>,
    pub head_step_id: String,
    pub base_manifest_hash: Option<String>,
    pub head_manifest_hash: Option<String>,
    pub step_count: usize,
    pub changed_files: Vec<ChangedFileSummary>,
    pub policy_denials: Vec<PolicyDenialRecord>,
    pub verify_report: VerifyReport,
    pub attestation_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
}

impl ProofBundle {
    /// Builds a `blood.proof.v1` [`ProofBundle`] from `store` across `(base_step, head_step]`.
    pub fn build(
        store: &BloodStore,
        base_step: Option<&StepId>,
        head_step: &StepId,
        verify_report: VerifyReport,
    ) -> Result<Self> {
        let session = store.active_session()?;
        let branch = store.active_branch()?;
        let steps_in_range = collect_steps_in_range(store, base_step, head_step)?;
        let diffs = collect_step_diffs(store, base_step, head_step)?;

        let base_manifest_hash = match base_step {
            Some(id) => store
                .resolve_tree_blob_for_step(id)?
                .as_ref()
                .map(ToString::to_string),
            None => None,
        };
        let head_manifest_hash = store
            .resolve_tree_blob_for_step(head_step)?
            .as_ref()
            .map(ToString::to_string);

        let mut changed_files: Vec<ChangedFileSummary> = diffs
            .into_iter()
            .map(|d| ChangedFileSummary {
                path: d.path,
                kind: d.kind,
                old_hash: d.old_hash,
                new_hash: d.new_hash,
                lines_added: d.changed.lines_added,
                lines_removed: d.changed.lines_removed,
            })
            .collect();
        changed_files.sort_by(|a, b| a.path.cmp(&b.path));

        let policy_denials = extract_policy_denials(&steps_in_range);

        let mut bundle = Self {
            schema_version: PROOF_SCHEMA_VERSION.to_owned(),
            generated_at_ms: now_ms(),
            session_id: session.id.to_string(),
            branch_name: branch.name,
            base_step_id: base_step.map(ToString::to_string),
            head_step_id: head_step.to_string(),
            base_manifest_hash,
            head_manifest_hash,
            step_count: steps_in_range.len(),
            changed_files,
            policy_denials,
            verify_report,
            attestation_hash: String::new(),
            signature: None,
            signature_algorithm: None,
        };
        bundle.attestation_hash = bundle.compute_attestation_hash()?;
        Ok(bundle)
    }

    fn canonical_payload_bytes(&self) -> Result<Vec<u8>> {
        let payload = CanonicalProofPayload {
            schema_version: &self.schema_version,
            generated_at_ms: self.generated_at_ms,
            session_id: &self.session_id,
            branch_name: &self.branch_name,
            base_step_id: self.base_step_id.as_deref(),
            head_step_id: &self.head_step_id,
            base_manifest_hash: self.base_manifest_hash.as_deref(),
            head_manifest_hash: self.head_manifest_hash.as_deref(),
            step_count: self.step_count,
            changed_files: &self.changed_files,
            policy_denials: &self.policy_denials,
            verify_report: &self.verify_report,
        };
        Ok(serde_json::to_vec(&payload)?)
    }

    /// Computes the deterministic BLAKE3 hex digest over the canonical JSON payload
    /// (excluding `attestation_hash`, `signature`, and `signature_algorithm`).
    pub fn compute_attestation_hash(&self) -> Result<String> {
        let canonical = self.canonical_payload_bytes()?;
        Ok(blake3::hash(&canonical).to_hex().to_string())
    }

    /// Computes the keyed BLAKE3-256 MAC hex digest over the canonical JSON payload.
    pub fn compute_keyed_signature(&self, key: &[u8; 32]) -> Result<String> {
        let canonical = self.canonical_payload_bytes()?;
        Ok(blake3::keyed_hash(key, &canonical).to_hex().to_string())
    }

    /// Recomputes `attestation_hash` and attaches a keyed BLAKE3-256 signature.
    pub fn sign_with_key(&mut self, key: &[u8; 32]) -> Result<()> {
        self.attestation_hash = self.compute_attestation_hash()?;
        self.signature = Some(self.compute_keyed_signature(key)?);
        self.signature_algorithm = Some(PROOF_SIGNATURE_ALGORITHM.to_owned());
        Ok(())
    }

    /// Returns `true` if this bundle carries a keyed signature.
    #[must_use]
    pub const fn has_signature(&self) -> bool {
        self.signature.is_some()
    }

    /// Validates the schema and format of `signature` and `signature_algorithm` whenever either
    /// field is present (even when cryptographic key verification is not performed).
    ///
    /// Rejects:
    /// - mismatched pairs (one field present without the other),
    /// - unknown `signature_algorithm` values,
    /// - empty or non-64-char-hex `signature` values.
    pub fn validate_signature_schema(&self) -> std::result::Result<(), String> {
        match (
            self.signature.as_deref(),
            self.signature_algorithm.as_deref(),
        ) {
            (None, None) => Ok(()),
            (Some(_), None) => {
                Err("proof bundle has 'signature' without 'signature_algorithm'".to_owned())
            }
            (None, Some(_)) => {
                Err("proof bundle has 'signature_algorithm' without 'signature'".to_owned())
            }
            (Some(sig), Some(algo)) => {
                if algo != PROOF_SIGNATURE_ALGORITHM {
                    return Err(format!(
                        "unsupported signature_algorithm '{algo}' (expected '{PROOF_SIGNATURE_ALGORITHM}')"
                    ));
                }
                if sig.is_empty() {
                    return Err("proof bundle 'signature' is empty".to_owned());
                }
                if sig.len() != 64
                    || !sig.bytes().all(|b| b.is_ascii_hexdigit())
                    || blake3::Hash::from_hex(sig).is_err()
                {
                    return Err(
                        "proof bundle 'signature' must be a valid 64-character hex BLAKE3-256 digest"
                            .to_owned(),
                    );
                }
                Ok(())
            }
        }
    }

    /// Verifies that `self.attestation_hash` matches the recomputed unkeyed BLAKE3 digest.
    pub fn verify_attestation(&self) -> Result<bool> {
        if self.schema_version != PROOF_SCHEMA_VERSION || self.attestation_hash.len() != 64 {
            return Ok(false);
        }
        let expected = self.compute_attestation_hash()?;
        Ok(expected == self.attestation_hash)
    }

    /// Verifies both the unkeyed `attestation_hash` and the keyed BLAKE3-256 MAC `signature`
    /// using constant-time `blake3::Hash` equality.
    pub fn verify_signature(&self, key: &[u8; 32]) -> Result<bool> {
        if !self.verify_attestation()? {
            return Ok(false);
        }
        if self.signature_algorithm.as_deref() != Some(PROOF_SIGNATURE_ALGORITHM) {
            return Ok(false);
        }
        let Some(sig_hex) = self.signature.as_deref() else {
            return Ok(false);
        };
        let Ok(actual) = blake3::Hash::from_hex(sig_hex) else {
            return Ok(false);
        };
        let canonical = self.canonical_payload_bytes()?;
        let expected = blake3::keyed_hash(key, &canonical);
        Ok(expected == actual)
    }

    /// Serializes this proof bundle to canonical pretty-printed JSON.
    pub fn to_canonical_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Renders a human-readable PR Proof Bundle Markdown summary.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let status_badge = if self.verify_report.passed {
            "PASS"
        } else {
            "FAIL"
        };
        let base_display = self.base_step_id.as_deref().unwrap_or("(root)");
        let critical = self
            .verify_report
            .summary_by_severity
            .get(&Severity::Critical)
            .copied()
            .unwrap_or(0);
        let high = self
            .verify_report
            .summary_by_severity
            .get(&Severity::High)
            .copied()
            .unwrap_or(0);
        let medium = self
            .verify_report
            .summary_by_severity
            .get(&Severity::Medium)
            .copied()
            .unwrap_or(0);
        let low = self
            .verify_report
            .summary_by_severity
            .get(&Severity::Low)
            .copied()
            .unwrap_or(0);

        let mut out = String::new();
        out.push_str(&format!(
            "# Blood PR Proof Bundle (`{}`)\n\n",
            escape_md_cell(&self.schema_version)
        ));
        out.push_str(&format!(
            "**Verification Status:** `{status_badge}` (strict={})\n\n",
            self.verify_report.strict
        ));

        out.push_str("## Causal Session Summary\n\n");
        out.push_str(&format!(
            "- **Session:** `{}`\n",
            escape_md_cell(&self.session_id)
        ));
        out.push_str(&format!(
            "- **Branch:** `{}`\n",
            escape_md_cell(&self.branch_name)
        ));
        out.push_str(&format!(
            "- **Step Range:** `{}` -> `{}` ({} step(s))\n",
            escape_md_cell(base_display),
            escape_md_cell(&self.head_step_id),
            self.step_count
        ));
        out.push_str(&format!(
            "- **Policy Denials:** {}\n",
            self.policy_denials.len()
        ));
        out.push_str(&format!(
            "- **Files Analyzed:** {} ({} diff hunk(s))\n\n",
            self.verify_report.files_analyzed, self.verify_report.hunks_analyzed
        ));

        out.push_str("## Changed Files\n\n");
        if self.changed_files.is_empty() {
            out.push_str("_No file changes in range._\n\n");
        } else {
            out.push_str("| File | Change | +Lines | -Lines |\n");
            out.push_str("| --- | --- | ---: | ---: |\n");
            for f in &self.changed_files {
                out.push_str(&format!(
                    "| `{}` | `{}` | +{} | -{} |\n",
                    escape_md_cell(&f.path),
                    f.kind.as_str(),
                    f.lines_added,
                    f.lines_removed
                ));
            }
            out.push('\n');
        }

        out.push_str("## Anti-Reward-Hacking Verification\n\n");
        out.push_str(&format!(
            "- **Findings:** {} total (`critical={critical}`, `high={high}`, `medium={medium}`, `low={low}`)\n\n",
            self.verify_report.findings.len()
        ));
        if !self.verify_report.findings.is_empty() {
            out.push_str("| Severity | Rule | Location | Rationale |\n");
            out.push_str("| --- | --- | --- | --- |\n");
            for finding in &self.verify_report.findings {
                out.push_str(&format!(
                    "| `{}` | `{}` | `{}:{}-{}` | {} |\n",
                    finding.severity.as_str(),
                    escape_md_cell(&finding.rule_id),
                    escape_md_cell(&finding.file_path),
                    finding.start_line,
                    finding.end_line,
                    escape_md_cell(&finding.rationale)
                ));
            }
            out.push('\n');
        }

        if !self.policy_denials.is_empty() {
            out.push_str("## Policy Denials\n\n");
            for denial in &self.policy_denials {
                out.push_str(&format!(
                    "- `{}`: {} ({})\n",
                    escape_md_cell(&denial.step_id),
                    escape_md_cell(&denial.summary),
                    escape_md_cell(&denial.reason)
                ));
            }
            out.push('\n');
        }

        out.push_str("## Attestation\n\n");
        out.push_str(&format!(
            "- **Schema:** `{}`\n",
            escape_md_cell(&self.schema_version)
        ));
        if let Some(sig) = self.signature.as_deref() {
            let algo = self
                .signature_algorithm
                .as_deref()
                .unwrap_or(PROOF_SIGNATURE_ALGORITHM);
            out.push_str(&format!(
                "- **Attestation Mode:** `keyed` (`{}`)\n",
                escape_md_cell(algo)
            ));
            out.push_str(&format!(
                "- **BLAKE3 Digest:** `{}`\n",
                escape_md_cell(&self.attestation_hash)
            ));
            out.push_str(&format!(
                "- **BLAKE3 Keyed Signature:** `{}`\n",
                escape_md_cell(sig)
            ));
        } else {
            out.push_str("- **Attestation Mode:** `unkeyed` (integrity-only BLAKE3 digest)\n");
            out.push_str(&format!(
                "- **BLAKE3 Digest:** `{}`\n",
                escape_md_cell(&self.attestation_hash)
            ));
        }
        out
    }

    /// Persists this proof bundle as an artifact (`kind = "proof_bundle"`) in `BloodStore`.
    pub fn store_as_artifact(
        &self,
        store: &mut BloodStore,
        step_id: Option<&StepId>,
    ) -> Result<ArtifactRecord> {
        let json = self.to_canonical_json()?;
        let prefix = self
            .attestation_hash
            .get(..16)
            .unwrap_or(&self.attestation_hash);
        let name = format!("proof-{prefix}.json");
        let meta = serde_json::json!({
            "schema_version": self.schema_version,
            "attestation_hash": self.attestation_hash,
            "passed": self.verify_report.passed,
            "findings": self.verify_report.findings.len(),
        })
        .to_string();
        let record = store.put_artifact(
            step_id,
            PROOF_ARTIFACT_KIND,
            &name,
            json.as_bytes(),
            Some(&meta),
        )?;
        Ok(record)
    }
}

fn escape_md_cell(raw: &str) -> String {
    strip_bidi_and_ansi(raw)
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('`', "'")
        .replace(['\r', '\n'], " ")
}

/// Parses a 64-character hex string into a 32-byte signing key.
pub fn parse_signing_key_hex(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VerifyError::SigningKey(
            "expected a 64-character hex-encoded 32-byte signing key".to_owned(),
        ));
    }
    let mut key = [0u8; 32];
    for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| {
            VerifyError::SigningKey("invalid hex character in signing key".to_owned())
        })?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| {
            VerifyError::SigningKey("invalid hex character in signing key".to_owned())
        })?;
        key[idx] = (hi << 4) | lo;
    }
    Ok(key)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_hex_32(key: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in key {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Generates a fresh 32-byte CSPRNG signing key using `ring::rand::SystemRandom`.
pub fn generate_signing_key() -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| VerifyError::SigningKey("failed to generate random signing key".to_owned()))?;
    Ok(key)
}

/// Loads a 32-byte signing key from `path` (supports 64-char hex text or 32 raw bytes).
pub fn load_signing_key_from_path(path: &Path) -> Result<[u8; 32]> {
    let bytes = std::fs::read(path).map_err(|e| {
        VerifyError::SigningKey(format!(
            "failed to read signing key from {}: {e}",
            path.display()
        ))
    })?;
    if bytes.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        VerifyError::SigningKey(format!(
            "signing key file {} must contain either 32 raw bytes or 64 hex characters",
            path.display()
        ))
    })?;
    parse_signing_key_hex(text)
}

/// Loads a signing key from an environment variable value (either 64-char hex or a file path).
pub fn load_signing_key_from_env_value(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return parse_signing_key_hex(trimmed);
    }
    load_signing_key_from_path(Path::new(trimmed))
}

/// Loads `<project_root>/.blood/signing.key` if present, or generates and persists a new
/// 32-byte hex signing key with `0o600` Unix permissions.
pub fn load_or_create_signing_key(project_root: &Path) -> Result<([u8; 32], PathBuf)> {
    let key_path = project_root.join(DEFAULT_SIGNING_KEY_REL_PATH);
    if key_path.exists() {
        let key = load_signing_key_from_path(&key_path)?;
        return Ok((key, key_path));
    }

    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let key = generate_signing_key()?;
    let encoded = format!("{}\n", encode_hex_32(&key));

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    match open_opts.open(&key_path) {
        Ok(mut file) => {
            file.write_all(encoded.as_bytes())?;
            file.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
            }
            Ok((key, key_path))
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = load_signing_key_from_path(&key_path)?;
            Ok((existing, key_path))
        }
        Err(err) => Err(VerifyError::Io(err)),
    }
}

/// Resolves a signing key using the precedence:
/// 1. `explicit_path` (`--signing-key <PATH>`)
/// 2. `BLOOD_SIGNING_KEY` environment variable (64-char hex or path)
/// 3. `<project_root>/.blood/signing.key` (auto-created when `auto_create == true`)
pub fn resolve_signing_key(
    explicit_path: Option<&Path>,
    project_root: Option<&Path>,
    auto_create: bool,
) -> Result<Option<[u8; 32]>> {
    if let Some(path) = explicit_path {
        return load_signing_key_from_path(path).map(Some);
    }
    if let Ok(env_val) = std::env::var(SIGNING_KEY_ENV)
        && !env_val.trim().is_empty()
    {
        return load_signing_key_from_env_value(&env_val).map(Some);
    }
    if let Some(root) = project_root {
        let default_path = root.join(DEFAULT_SIGNING_KEY_REL_PATH);
        if default_path.exists() {
            return load_signing_key_from_path(&default_path).map(Some);
        }
        if auto_create {
            let (key, _) = load_or_create_signing_key(root)?;
            return Ok(Some(key));
        }
    }
    Ok(None)
}

/// Collects steps in the half-open range `(base_step, head_step]` in chronological order.
/// Returns `VerifyError::InvalidRange` if `base_step` is `Some` and is not an ancestor of `head_step`.
fn collect_steps_in_range(
    store: &BloodStore,
    base_step: Option<&StepId>,
    head_step: &StepId,
) -> Result<Vec<Step>> {
    let mut steps = Vec::new();
    let mut visited = HashSet::new();
    let mut current = Some(head_step.clone());
    let mut found_base = base_step.is_none();

    while let Some(id) = current {
        if !visited.insert(id.clone()) {
            break;
        }
        if base_step.is_some_and(|b| b == &id) {
            found_base = true;
            break;
        }
        let step = store.get_step(&id)?;
        let parent = step.parent_step_id.clone();
        steps.push(step);
        current = parent;
    }

    if let Some(b) = base_step
        && !found_base
    {
        return Err(VerifyError::InvalidRange(format!(
            "base step '{b}' is not an ancestor of head step '{head_step}'"
        )));
    }

    steps.reverse();
    Ok(steps)
}

fn extract_policy_denials(steps: &[Step]) -> Vec<PolicyDenialRecord> {
    let mut denials = Vec::new();
    for step in steps {
        let meta = step
            .metadata_json
            .as_deref()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
        let meta_denied = meta
            .as_ref()
            .and_then(|m| m.get("policy_denied"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if step.kind == blood_core::StepKind::PolicyDenial || meta_denied {
            let reason = meta
                .as_ref()
                .and_then(|m| m.get("reason"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("policy denied")
                .to_owned();
            denials.push(PolicyDenialRecord {
                step_id: step.id.to_string(),
                timestamp_ms: step.timestamp_ms,
                summary: step.summary.clone(),
                reason,
            });
        }
    }
    denials
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::Finding;
    use std::collections::BTreeMap;

    fn sample_bundle() -> Result<ProofBundle> {
        let mut bundle = ProofBundle {
            schema_version: PROOF_SCHEMA_VERSION.to_owned(),
            generated_at_ms: 1_700_000_000_000,
            session_id: "sess_test".to_owned(),
            branch_name: "main".to_owned(),
            base_step_id: Some("step_1".to_owned()),
            head_step_id: "step_2".to_owned(),
            base_manifest_hash: None,
            head_manifest_hash: None,
            step_count: 1,
            changed_files: vec![],
            policy_denials: vec![],
            verify_report: VerifyReport {
                passed: true,
                strict: false,
                files_analyzed: 1,
                hunks_analyzed: 1,
                findings: vec![Finding {
                    rule_id: "rust.test_skip".to_owned(),
                    severity: Severity::High,
                    file_path: "src/lib.rs".to_owned(),
                    start_line: 10,
                    end_line: 10,
                    snippet: "```#[ignore]```".to_owned(),
                    rationale: "Contains ```fence``` and `backticks` and \\| pipe".to_owned(),
                }],
                summary_by_severity: BTreeMap::new(),
            },
            attestation_hash: String::new(),
            signature: None,
            signature_algorithm: None,
        };
        bundle.attestation_hash = bundle.compute_attestation_hash()?;
        Ok(bundle)
    }

    #[test]
    fn keyed_signature_roundtrip_tamper_and_wrong_key() -> Result<()> {
        let mut bundle = sample_bundle()?;
        let key = generate_signing_key()?;
        let wrong_key = generate_signing_key()?;

        assert!(!bundle.has_signature());
        assert!(bundle.verify_attestation()?);
        assert!(!bundle.verify_signature(&key)?);

        bundle.sign_with_key(&key)?;
        assert!(bundle.has_signature());
        assert_eq!(
            bundle.signature_algorithm.as_deref(),
            Some(PROOF_SIGNATURE_ALGORITHM)
        );
        assert!(bundle.verify_attestation()?);
        assert!(bundle.verify_signature(&key)?);
        assert!(!bundle.verify_signature(&wrong_key)?);

        // Tamper with a field and verify both attestation and signature fail.
        let mut tampered = bundle.clone();
        tampered.step_count = 99;
        assert!(!tampered.verify_attestation()?);
        assert!(!tampered.verify_signature(&key)?);

        // Tamper with bundle and recompute unkeyed hash only -> signature must still fail.
        tampered.attestation_hash = tampered.compute_attestation_hash()?;
        assert!(tampered.verify_attestation()?);
        assert!(!tampered.verify_signature(&key)?);
        Ok(())
    }

    #[test]
    fn unkeyed_vs_keyed_markdown_and_backtick_escaping() -> Result<()> {
        let mut bundle = sample_bundle()?;
        let unkeyed_md = bundle.to_markdown();
        assert!(unkeyed_md.contains("`unkeyed`"));
        assert!(!unkeyed_md.contains("```fence```"));
        assert!(unkeyed_md.contains("\\\\\\|"));

        let key = generate_signing_key()?;
        bundle.sign_with_key(&key)?;
        let keyed_md = bundle.to_markdown();
        assert!(keyed_md.contains("`keyed` (`blake3-keyed-256`)"));
        assert!(keyed_md.contains("BLAKE3 Keyed Signature"));
        Ok(())
    }

    #[test]
    fn load_or_create_signing_key_sets_0600_and_persists() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (key1, path1) = load_or_create_signing_key(dir.path())?;
        assert!(path1.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path1)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (key2, path2) = load_or_create_signing_key(dir.path())?;
        assert_eq!(path1, path2);
        assert_eq!(key1, key2);
        Ok(())
    }
}

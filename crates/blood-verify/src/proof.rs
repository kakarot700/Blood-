//! `blood.proof.v1` Canonical JSON + Markdown PR Proof Bundle with BLAKE3 attestation.

use crate::analyzer::{Severity, VerifyReport};
use crate::diff::collect_step_diffs;
use crate::error::{Result, VerifyError};
use blood_core::{FileChangeKind, Step, StepId, now_ms};
use blood_store::{ArtifactRecord, BloodStore};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Canonical schema version for PR Proof Bundles.
pub const PROOF_SCHEMA_VERSION: &str = "blood.proof.v1";

/// Artifact kind used when persisting proof bundles in `BloodStore`.
pub const PROOF_ARTIFACT_KIND: &str = "proof_bundle";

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
        };
        bundle.attestation_hash = bundle.compute_attestation_hash()?;
        Ok(bundle)
    }

    /// Computes the deterministic BLAKE3 hex digest over the canonical JSON payload
    /// (excluding `attestation_hash`).
    pub fn compute_attestation_hash(&self) -> Result<String> {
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
        let canonical = serde_json::to_vec(&payload)?;
        Ok(blake3::hash(&canonical).to_hex().to_string())
    }

    /// Verifies that `self.attestation_hash` matches the recomputed BLAKE3 digest.
    pub fn verify_attestation(&self) -> Result<bool> {
        if self.schema_version != PROOF_SCHEMA_VERSION || self.attestation_hash.len() != 64 {
            return Ok(false);
        }
        let expected = self.compute_attestation_hash()?;
        Ok(expected == self.attestation_hash)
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
        out.push_str(&format!(
            "- **BLAKE3 Digest:** `{}`\n",
            escape_md_cell(&self.attestation_hash)
        ));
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
    raw.replace('|', "\\|").replace(['\r', '\n'], " ")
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

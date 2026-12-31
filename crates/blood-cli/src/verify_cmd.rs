//! Verification (`blood verify`, `blood verify --proof`) and PR Proof Bundle export (`blood export`).

use crate::cli::{ExportFormat, VerifyFormat};
use crate::config::load_and_apply_config;
use crate::env_detect::{CiKind, EnvContext};
use anyhow::{Context, Result, bail};
use blood_core::{StepId, StepKind};
use blood_store::BloodStore;
use blood_verify::{
    Analyzer, PROOF_SCHEMA_VERSION, ProofBundle, VerifyReport, collect_git_diff,
    render_github_step_summary, resolve_git_root, resolve_step_range,
};
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Options for `blood export`.
pub struct ExportOptions {
    pub base: Option<String>,
    pub head: Option<String>,
    pub format: ExportFormat,
    pub output_path: Option<PathBuf>,
    pub strict: bool,
    pub save_artifact: bool,
    pub force_json: bool,
}

/// Result returned by `execute_export`.
pub struct ExportOutcome {
    pub rendered: String,
    pub output_path: Option<PathBuf>,
    pub attestation_hash: String,
    pub passed: bool,
}

/// Compact summary emitted when `blood --json export --output <PATH>` is used.
#[derive(Debug, Serialize)]
pub struct ExportSummaryOutput {
    pub output_path: String,
    pub attestation_hash: String,
    pub passed: bool,
}

/// Structured output emitted by `blood verify`.
#[derive(Debug, Serialize)]
pub struct VerifyOutput {
    pub base_step_id: Option<String>,
    pub head_step_id: String,
    pub step_id: String,
    pub dirty_working_tree: bool,
    pub report: VerifyReport,
}

/// Structured output emitted by `blood verify --git-diff` or `blood verify --staged`.
#[derive(Debug, Serialize)]
pub struct GitVerifyOutput {
    pub mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range: Option<String>,
    pub repo_root: String,
    pub report: VerifyReport,
}

/// Structured output emitted by `blood verify --proof <PATH>`.
#[derive(Debug, Serialize)]
pub struct ProofVerifyOutput {
    pub proof_path: String,
    pub valid: bool,
    pub schema_version: Option<String>,
    pub attestation_hash: Option<String>,
    pub report_passed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Executes `blood verify`, recording a `StepKind::VerifyResult` in `BloodStore`.
pub fn execute_verify(
    root: &Path,
    base: Option<String>,
    head: Option<String>,
    strict: bool,
) -> Result<VerifyOutput> {
    let mut store = BloodStore::open(root)?;
    let _ = load_and_apply_config(root, &mut store)?;
    let base_id = base.map(StepId::new).transpose()?;
    let head_id = head.map(StepId::new).transpose()?;
    let (resolved_base, resolved_head) =
        resolve_step_range(&store, base_id.as_ref(), head_id.as_ref())?;

    let dirty_working_tree = !store.status()?.dirty_changes.is_empty();

    let analyzer = Analyzer::new();
    let report =
        analyzer.analyze_store_range(&store, resolved_base.as_ref(), &resolved_head, strict)?;

    let status_label = if report.passed { "PASS" } else { "FAIL" };
    let summary = format!(
        "Verify {status_label}: {} finding(s) across {} file(s)",
        report.findings.len(),
        report.files_analyzed
    );
    let payload = serde_json::to_vec(&report)?;
    let meta = serde_json::json!({
        "passed": report.passed,
        "strict": report.strict,
        "findings": report.findings.len(),
        "files_analyzed": report.files_analyzed,
        "base_step_id": resolved_base.as_ref().map(StepId::as_str),
        "head_step_id": resolved_head.as_str(),
        "dirty_working_tree": dirty_working_tree,
    })
    .to_string();

    let step = store.record_step(
        StepKind::VerifyResult,
        &summary,
        Some(&payload),
        Some(&meta),
    )?;

    Ok(VerifyOutput {
        base_step_id: resolved_base.map(|s| s.to_string()),
        head_step_id: resolved_head.to_string(),
        step_id: step.id.to_string(),
        dirty_working_tree,
        report,
    })
}

/// Resolves the effective [`VerifyFormat`] using `EnvContext` for `auto`, while preserving
/// global `--json` compatibility (`--json` implies `json` unless `--format sarif|gitlab` is explicit).
#[must_use]
pub fn effective_verify_format(
    format: VerifyFormat,
    global_json: bool,
    env: &EnvContext,
) -> VerifyFormat {
    match format {
        VerifyFormat::Sarif => VerifyFormat::Sarif,
        VerifyFormat::Gitlab => VerifyFormat::Gitlab,
        VerifyFormat::Json => VerifyFormat::Json,
        _ if global_json => VerifyFormat::Json,
        VerifyFormat::Github => VerifyFormat::Github,
        VerifyFormat::Human => VerifyFormat::Human,
        VerifyFormat::Concise => VerifyFormat::Concise,
        VerifyFormat::Text => VerifyFormat::Text,
        VerifyFormat::Auto => {
            if env.ci == Some(CiKind::GitHubActions) {
                VerifyFormat::Github
            } else if env.agent.is_some() || !env.is_stdout_tty {
                VerifyFormat::Concise
            } else {
                VerifyFormat::Human
            }
        }
    }
}

/// Appends a compact Markdown summary table to `$GITHUB_STEP_SUMMARY` when the environment
/// variable is set and neither `--quiet` nor `--json` is active.
pub fn maybe_append_github_step_summary(
    report: &VerifyReport,
    quiet: u8,
    global_json: bool,
) -> Result<()> {
    if quiet > 0 || global_json {
        return Ok(());
    }
    let Some(summary_path) = std::env::var_os("GITHUB_STEP_SUMMARY") else {
        return Ok(());
    };
    if summary_path.is_empty() {
        return Ok(());
    }
    let path = PathBuf::from(summary_path);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create parent directory for GITHUB_STEP_SUMMARY {}",
                parent.display()
            )
        })?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("failed to open GITHUB_STEP_SUMMARY at {}", path.display()))?;
    let markdown = render_github_step_summary(report);
    file.write_all(markdown.as_bytes())
        .with_context(|| format!("failed to write GITHUB_STEP_SUMMARY at {}", path.display()))?;
    file.write_all(b"\n")
        .with_context(|| format!("failed to write trailing newline to {}", path.display()))?;
    Ok(())
}

/// Writes `rendered` to `output_path` (creating parent directories if needed) or prints to stdout.
pub fn emit_verify_output(rendered: &str, output_path: Option<&Path>) -> Result<()> {
    if let Some(path) = output_path {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create parent directory {}", parent.display())
            })?;
        }
        fs::write(path, rendered)
            .with_context(|| format!("failed to write output to {}", path.display()))?;
    } else {
        let mut text = rendered.to_owned();
        if !text.ends_with('\n') {
            text.push('\n');
        }
        crate::output::write_stdout_checked(&text)?;
    }
    Ok(())
}

/// Executes zero-init `blood verify --git-diff [RANGE]` or `blood verify --staged` without `.blood/`.
pub fn execute_verify_git(
    dir: &Path,
    range: Option<&str>,
    staged: bool,
    strict: bool,
) -> Result<GitVerifyOutput> {
    let repo_root = resolve_git_root(dir)?;
    let normalized_range = range.map(str::trim).filter(|s| !s.is_empty());
    let diffs = collect_git_diff(&repo_root, normalized_range, staged)?;
    let analyzer = Analyzer::new();
    let report = analyzer.analyze_diffs(&diffs, strict)?;

    Ok(GitVerifyOutput {
        mode: if staged { "staged" } else { "git_diff" },
        range: if staged {
            None
        } else {
            Some(normalized_range.unwrap_or("HEAD~1..HEAD").to_owned())
        },
        repo_root: repo_root.display().to_string(),
        report,
    })
}

/// Executes `blood verify --proof <PATH>`, checking `blood.proof.v1` schema and BLAKE3 attestation.
pub fn execute_verify_proof(proof_path: &Path) -> Result<ProofVerifyOutput> {
    let path_str = proof_path.display().to_string();
    let raw = match fs::read_to_string(proof_path) {
        Ok(content) => content,
        Err(err) => {
            return Ok(ProofVerifyOutput {
                proof_path: path_str,
                valid: false,
                schema_version: None,
                attestation_hash: None,
                report_passed: None,
                reason: Some(format!("failed to read proof file: {err}")),
            });
        }
    };

    let bundle: ProofBundle = match serde_json::from_str(&raw) {
        Ok(b) => b,
        Err(err) => {
            return Ok(ProofVerifyOutput {
                proof_path: path_str,
                valid: false,
                schema_version: None,
                attestation_hash: None,
                report_passed: None,
                reason: Some(format!("invalid blood.proof.v1 schema: {err}")),
            });
        }
    };

    if bundle.schema_version != PROOF_SCHEMA_VERSION {
        return Ok(ProofVerifyOutput {
            proof_path: path_str,
            valid: false,
            schema_version: Some(bundle.schema_version),
            attestation_hash: Some(bundle.attestation_hash),
            report_passed: Some(bundle.verify_report.passed),
            reason: Some(format!(
                "unsupported schema_version (expected '{PROOF_SCHEMA_VERSION}')"
            )),
        });
    }

    let attestation_ok = bundle.verify_attestation()?;
    let reason = if attestation_ok {
        None
    } else {
        Some("BLAKE3 attestation_hash mismatch (proof bundle was tampered or corrupted)".to_owned())
    };

    Ok(ProofVerifyOutput {
        proof_path: path_str,
        valid: attestation_ok,
        schema_version: Some(bundle.schema_version),
        attestation_hash: Some(bundle.attestation_hash),
        report_passed: Some(bundle.verify_report.passed),
        reason,
    })
}

/// Executes `blood export`, building and verifying a `blood.proof.v1` PR Proof Bundle.
pub fn execute_export(root: &Path, opts: ExportOptions) -> Result<ExportOutcome> {
    let mut store = BloodStore::open(root)?;
    let _ = load_and_apply_config(root, &mut store)?;
    let base_id = opts.base.map(StepId::new).transpose()?;
    let head_id = opts.head.map(StepId::new).transpose()?;
    let (resolved_base, resolved_head) =
        resolve_step_range(&store, base_id.as_ref(), head_id.as_ref())?;

    let analyzer = Analyzer::new();
    let report = analyzer.analyze_store_range(
        &store,
        resolved_base.as_ref(),
        &resolved_head,
        opts.strict,
    )?;
    let passed = report.passed;
    let bundle = ProofBundle::build(&store, resolved_base.as_ref(), &resolved_head, report)?;

    if !bundle.verify_attestation()? {
        bail!("proof bundle BLAKE3 attestation verification failed");
    }

    if opts.save_artifact {
        let _ = bundle.store_as_artifact(&mut store, Some(&resolved_head))?;
    }

    let effective_format = if opts.force_json && opts.output_path.is_none() {
        ExportFormat::Json
    } else {
        opts.format
    };

    let rendered = match effective_format {
        ExportFormat::Json => bundle.to_canonical_json()?,
        ExportFormat::Markdown => bundle.to_markdown(),
    };

    if let Some(ref path) = opts.output_path {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, &rendered)?;
    }

    Ok(ExportOutcome {
        rendered,
        output_path: opts.output_path,
        attestation_hash: bundle.attestation_hash,
        passed,
    })
}

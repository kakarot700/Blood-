//! Verification (`blood verify`) and PR Proof Bundle export (`blood export`) command handlers.

use crate::cli::ExportFormat;
use anyhow::{Result, bail};
use blood_core::{StepId, StepKind};
use blood_store::BloodStore;
use blood_verify::{Analyzer, ProofBundle, VerifyReport, resolve_step_range};
use serde::Serialize;
use std::fs;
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

/// Structured output emitted by `blood verify`.
#[derive(Debug, Serialize)]
pub struct VerifyOutput {
    pub base_step_id: Option<String>,
    pub head_step_id: String,
    pub step_id: String,
    pub report: VerifyReport,
}

/// Executes `blood verify`, recording a `StepKind::VerifyResult` in `BloodStore`.
pub fn execute_verify(
    root: &Path,
    base: Option<String>,
    head: Option<String>,
    strict: bool,
) -> Result<VerifyOutput> {
    let mut store = BloodStore::open(root)?;
    let base_id = base.map(StepId::new).transpose()?;
    let head_id = head.map(StepId::new).transpose()?;
    let (resolved_base, resolved_head) =
        resolve_step_range(&store, base_id.as_ref(), head_id.as_ref())?;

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
        report,
    })
}

/// Executes `blood export`, building and verifying a `blood.proof.v1` PR Proof Bundle.
pub fn execute_export(root: &Path, opts: ExportOptions) -> Result<String> {
    let mut store = BloodStore::open(root)?;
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
    let bundle = ProofBundle::build(&store, resolved_base.as_ref(), &resolved_head, report)?;

    if !bundle.verify_attestation()? {
        bail!("proof bundle BLAKE3 attestation verification failed");
    }

    if opts.save_artifact {
        let _ = bundle.store_as_artifact(&mut store, Some(&resolved_head))?;
    }

    let effective_format = if opts.force_json {
        ExportFormat::Json
    } else {
        opts.format
    };

    let rendered = match effective_format {
        ExportFormat::Json => bundle.to_canonical_json()?,
        ExportFormat::Markdown => bundle.to_markdown(),
    };

    if let Some(path) = opts.output_path {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, &rendered)?;
    }

    Ok(rendered)
}

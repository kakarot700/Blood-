//! Verification (`blood verify`, `blood verify --proof`) and PR Proof Bundle export (`blood export`).

use crate::cli::{ExportFormat, VerifyFormat};
use crate::config::load_and_apply_config;
use crate::env_detect::{CiKind, EnvContext};
use anyhow::{Context, Result, bail};
use blood_core::{StepId, StepKind};
use blood_store::BloodStore;
use blood_verify::{
    Analyzer, AttestationMode, PROOF_SCHEMA_VERSION, ProofBundle, VerifyReport, collect_git_diff,
    render_github_step_summary, resolve_git_root, resolve_signing_key, resolve_step_range,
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
    pub signing_key: Option<PathBuf>,
}

/// Result returned by `execute_export`.
pub struct ExportOutcome {
    pub rendered: String,
    pub output_path: Option<PathBuf>,
    pub attestation_hash: String,
    pub attestation_mode: AttestationMode,
    pub passed: bool,
}

/// Compact summary emitted when `blood --json export --output <PATH>` is used.
#[derive(Debug, Serialize)]
pub struct ExportSummaryOutput {
    pub output_path: String,
    pub attestation_hash: String,
    pub attestation_mode: AttestationMode,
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
    pub attestation_mode: AttestationMode,
    pub signature_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_verified: Option<bool>,
    pub schema_version: Option<String>,
    pub attestation_hash: Option<String>,
    pub report_passed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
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

/// Best-effort append of a compact Markdown summary table to `$GITHUB_STEP_SUMMARY` when the
/// environment variable is set and neither `--quiet` nor `--json` is active.
///
/// Refuses symlinks and never aborts the primary command on I/O errors.
pub fn maybe_append_github_step_summary(report: &VerifyReport, quiet: u8, global_json: bool) {
    if quiet > 0 || global_json {
        return;
    }
    let Some(summary_path) = std::env::var_os("GITHUB_STEP_SUMMARY") else {
        return;
    };
    if summary_path.is_empty() {
        return;
    }
    let path = PathBuf::from(summary_path);
    if let Err(err) = append_step_summary_to_path(&path, report) {
        eprintln!(
            "blood: warning: failed to append GITHUB_STEP_SUMMARY ({}): {err}",
            path.display()
        );
    }
}

fn append_step_summary_to_path(path: &Path, report: &VerifyReport) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to write GITHUB_STEP_SUMMARY to symlink {}",
            path.display()
        );
    }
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
        .open(path)
        .with_context(|| format!("failed to open GITHUB_STEP_SUMMARY at {}", path.display()))?;
    let markdown = render_github_step_summary(report);
    file.write_all(markdown.as_bytes())
        .with_context(|| format!("failed to write GITHUB_STEP_SUMMARY at {}", path.display()))?;
    file.write_all(b"\n")
        .with_context(|| format!("failed to write trailing newline to {}", path.display()))?;
    Ok(())
}

/// Writes `rendered` to `output_path` (creating parent directories if needed) or prints to stdout.
/// Honors `-qq` (`quiet >= 2`) for stdout output and avoids unnecessary cloning.
pub fn emit_verify_output(rendered: &str, output_path: Option<&Path>, quiet: u8) -> Result<()> {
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
    } else if quiet < 2 {
        if rendered.ends_with('\n') {
            crate::output::write_stdout_checked(rendered)?;
        } else {
            crate::output::write_stdout_checked(rendered)?;
            crate::output::write_stdout_checked("\n")?;
        }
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

/// Executes `blood verify --proof <PATH>`, checking `blood.proof.v1` schema, BLAKE3 attestation
/// digest, signature field format, and keyed BLAKE3-256 MAC signature.
///
/// By default (unless `no_verify_signature` is `true`), when a proof bundle carries a signature
/// and a local signing key is available, the signature is verified cryptographically and failures
/// are rejected. When no local signing key is available, a prominent warning is emitted unless
/// `verify_signature` is `true` (which fails closed).
pub fn execute_verify_proof(
    proof_path: &Path,
    verify_signature: bool,
    no_verify_signature: bool,
    signing_key: Option<&Path>,
    project_root: Option<&Path>,
) -> Result<ProofVerifyOutput> {
    let path_str = proof_path.display().to_string();
    let raw = match fs::read_to_string(proof_path) {
        Ok(content) => content,
        Err(err) => {
            return Ok(ProofVerifyOutput {
                proof_path: path_str,
                valid: false,
                attestation_mode: AttestationMode::Unkeyed,
                signature_present: false,
                signature_verified: verify_signature.then_some(false),
                schema_version: None,
                attestation_hash: None,
                report_passed: None,
                reason: Some(format!("failed to read proof file: {err}")),
                warning: None,
            });
        }
    };

    let bundle: ProofBundle = match serde_json::from_str(&raw) {
        Ok(b) => b,
        Err(err) => {
            return Ok(ProofVerifyOutput {
                proof_path: path_str,
                valid: false,
                attestation_mode: AttestationMode::Unkeyed,
                signature_present: false,
                signature_verified: verify_signature.then_some(false),
                schema_version: None,
                attestation_hash: None,
                report_passed: None,
                reason: Some(format!("invalid blood.proof.v1 schema: {err}")),
                warning: None,
            });
        }
    };

    let sig_present = bundle.has_signature();

    if bundle.schema_version != PROOF_SCHEMA_VERSION {
        return Ok(ProofVerifyOutput {
            proof_path: path_str,
            valid: false,
            attestation_mode: AttestationMode::Unkeyed,
            signature_present: sig_present,
            signature_verified: verify_signature.then_some(false),
            schema_version: Some(bundle.schema_version),
            attestation_hash: Some(bundle.attestation_hash),
            report_passed: Some(bundle.verify_report.passed),
            reason: Some(format!(
                "unsupported schema_version (expected '{PROOF_SCHEMA_VERSION}')"
            )),
            warning: None,
        });
    }

    let attestation_ok = bundle.verify_attestation()?;
    if !attestation_ok {
        return Ok(ProofVerifyOutput {
            proof_path: path_str,
            valid: false,
            attestation_mode: AttestationMode::Unkeyed,
            signature_present: sig_present,
            signature_verified: verify_signature.then_some(false),
            schema_version: Some(bundle.schema_version),
            attestation_hash: Some(bundle.attestation_hash),
            report_passed: Some(bundle.verify_report.passed),
            reason: Some(
                "BLAKE3 attestation_hash mismatch (proof bundle was tampered or corrupted)"
                    .to_owned(),
            ),
            warning: None,
        });
    }

    // Always validate signature/signature_algorithm schema & format whenever either field is present,
    // regardless of whether a signing key is available or `--no-verify-signature` was passed.
    if let Err(schema_err) = bundle.validate_signature_schema() {
        return Ok(ProofVerifyOutput {
            proof_path: path_str,
            valid: false,
            attestation_mode: AttestationMode::Unkeyed,
            signature_present: sig_present,
            signature_verified: Some(false),
            schema_version: Some(bundle.schema_version),
            attestation_hash: Some(bundle.attestation_hash),
            report_passed: Some(bundle.verify_report.passed),
            reason: Some(schema_err),
            warning: None,
        });
    }

    if verify_signature {
        if !sig_present {
            return Ok(ProofVerifyOutput {
                proof_path: path_str,
                valid: false,
                attestation_mode: AttestationMode::Unkeyed,
                signature_present: false,
                signature_verified: Some(false),
                schema_version: Some(bundle.schema_version),
                attestation_hash: Some(bundle.attestation_hash),
                report_passed: Some(bundle.verify_report.passed),
                reason: Some(
                    "proof bundle is unkeyed (missing signature); keyed signature required by --verify-signature"
                        .to_owned(),
                ),
                warning: None,
            });
        }

        let key = match resolve_signing_key(signing_key, project_root, false) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return Ok(ProofVerifyOutput {
                    proof_path: path_str,
                    valid: false,
                    attestation_mode: AttestationMode::Unkeyed,
                    signature_present: true,
                    signature_verified: Some(false),
                    schema_version: Some(bundle.schema_version),
                    attestation_hash: Some(bundle.attestation_hash),
                    report_passed: Some(bundle.verify_report.passed),
                    reason: Some(
                        "no signing key found (pass --signing-key <PATH>, set BLOOD_SIGNING_KEY, or provide .blood/signing.key)"
                            .to_owned(),
                    ),
                    warning: None,
                });
            }
            Err(err) => {
                return Ok(ProofVerifyOutput {
                    proof_path: path_str,
                    valid: false,
                    attestation_mode: AttestationMode::Unkeyed,
                    signature_present: true,
                    signature_verified: Some(false),
                    schema_version: Some(bundle.schema_version),
                    attestation_hash: Some(bundle.attestation_hash),
                    report_passed: Some(bundle.verify_report.passed),
                    reason: Some(format!("failed to load signing key: {err}")),
                    warning: None,
                });
            }
        };

        let sig_ok = bundle.verify_signature(&key)?;
        return Ok(ProofVerifyOutput {
            proof_path: path_str,
            valid: sig_ok,
            attestation_mode: if sig_ok {
                AttestationMode::KeyedVerified
            } else {
                AttestationMode::Unkeyed
            },
            signature_present: true,
            signature_verified: Some(sig_ok),
            schema_version: Some(bundle.schema_version),
            attestation_hash: Some(bundle.attestation_hash),
            report_passed: Some(bundle.verify_report.passed),
            reason: if sig_ok {
                None
            } else {
                Some(
                    "keyed BLAKE3-256 signature verification failed (wrong key or tampered bundle)"
                        .to_owned(),
                )
            },
            warning: None,
        });
    }

    if no_verify_signature {
        return Ok(ProofVerifyOutput {
            proof_path: path_str,
            valid: true,
            attestation_mode: AttestationMode::Unkeyed,
            signature_present: sig_present,
            signature_verified: None,
            schema_version: Some(bundle.schema_version),
            attestation_hash: Some(bundle.attestation_hash),
            report_passed: Some(bundle.verify_report.passed),
            reason: None,
            warning: Some(
                "WARNING: Signature verification skipped via --no-verify-signature; only unkeyed BLAKE3 attestation was checked."
                    .to_owned(),
            ),
        });
    }

    // Default behavior: when a signature is present and a local signing key is available,
    // verify the signature cryptographically by default.
    if sig_present {
        match resolve_signing_key(signing_key, project_root, false) {
            Ok(Some(key)) => {
                let sig_ok = bundle.verify_signature(&key)?;
                return Ok(ProofVerifyOutput {
                    proof_path: path_str,
                    valid: sig_ok,
                    attestation_mode: if sig_ok {
                        AttestationMode::KeyedVerified
                    } else {
                        AttestationMode::Unkeyed
                    },
                    signature_present: true,
                    signature_verified: Some(sig_ok),
                    schema_version: Some(bundle.schema_version),
                    attestation_hash: Some(bundle.attestation_hash),
                    report_passed: Some(bundle.verify_report.passed),
                    reason: if sig_ok {
                        None
                    } else {
                        Some(
                            "keyed BLAKE3-256 signature verification failed (wrong key or tampered bundle)"
                                .to_owned(),
                        )
                    },
                    warning: None,
                });
            }
            Ok(None) => {
                return Ok(ProofVerifyOutput {
                    proof_path: path_str,
                    valid: true,
                    attestation_mode: AttestationMode::Unkeyed,
                    signature_present: true,
                    signature_verified: None,
                    schema_version: Some(bundle.schema_version),
                    attestation_hash: Some(bundle.attestation_hash),
                    report_passed: Some(bundle.verify_report.passed),
                    reason: None,
                    warning: Some(
                        "WARNING: Proof bundle contains a signature, but no local signing key was found; signature was NOT cryptographically verified (pass --signing-key <PATH>, set BLOOD_SIGNING_KEY, or use --verify-signature to fail closed)."
                            .to_owned(),
                    ),
                });
            }
            Err(err) => {
                return Ok(ProofVerifyOutput {
                    proof_path: path_str,
                    valid: false,
                    attestation_mode: AttestationMode::Unkeyed,
                    signature_present: true,
                    signature_verified: Some(false),
                    schema_version: Some(bundle.schema_version),
                    attestation_hash: Some(bundle.attestation_hash),
                    report_passed: Some(bundle.verify_report.passed),
                    reason: Some(format!("failed to load signing key: {err}")),
                    warning: None,
                });
            }
        }
    }

    Ok(ProofVerifyOutput {
        proof_path: path_str,
        valid: true,
        attestation_mode: AttestationMode::Unkeyed,
        signature_present: false,
        signature_verified: None,
        schema_version: Some(bundle.schema_version),
        attestation_hash: Some(bundle.attestation_hash),
        report_passed: Some(bundle.verify_report.passed),
        reason: None,
        warning: Some(
            "WARNING: Proof bundle is unsigned (unkeyed BLAKE3 attestation only; pass --verify-signature to require a keyed signature)."
                .to_owned(),
        ),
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
    let mut bundle = ProofBundle::build(&store, resolved_base.as_ref(), &resolved_head, report)?;

    let attestation_mode =
        if let Some(key) = resolve_signing_key(opts.signing_key.as_deref(), Some(root), true)? {
            bundle.sign_with_key(&key)?;
            if !bundle.verify_signature(&key)? {
                bail!("proof bundle keyed BLAKE3 signature verification failed");
            }
            AttestationMode::KeyedVerified
        } else {
            if !bundle.verify_attestation()? {
                bail!("proof bundle BLAKE3 attestation verification failed");
            }
            AttestationMode::Unkeyed
        };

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
        attestation_mode,
        passed,
    })
}

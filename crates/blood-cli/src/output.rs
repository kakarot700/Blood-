//! Human-readable and structured `--json` output renderers for `blood`.

use crate::exec_cmd::{ReplayOutput, RunOutput};
use crate::hook_cmd::HookOutput;
use crate::mcp_cmd::McpHttpSummary;
use crate::verify_cmd::{GitVerifyOutput, ProofVerifyOutput, VerifyOutput};
use anyhow::Result;
use blood_core::{Branch, FileChange, LineProvenance, Step};
use blood_exec::{IsolationCapabilities, IsolationTier};
use blood_store::{DoctorReport, GcReport, RewindResult, StepDetails, WorkspaceStatus};
use serde::Serialize;

/// A single remediation action performed by `blood doctor --fix`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorFix {
    pub action: String,
    pub details: String,
}

/// Extended `blood doctor` payload preserving `DoctorReport` fields at top level.
#[derive(Debug, Serialize)]
pub struct DoctorOutput {
    #[serde(flatten)]
    pub report: DoctorReport,
    pub workspace_initialized: bool,
    pub probed_tier: IsolationTier,
    pub enforced_tier_piped: IsolationTier,
    pub enforced_tier_pty: IsolationTier,
    pub isolation: IsolationCapabilities,
    pub mcp_cli_available: bool,
    pub mcp_jsonrpc_version: &'static str,
    pub fixes_applied: Vec<DoctorFix>,
}

/// Serializes `value` as pretty JSON when `json` is enabled, or calls `render_human`.
pub fn emit<T: Serialize>(
    json: bool,
    value: &T,
    render_human: impl FnOnce(&T) -> String,
) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else {
        print!("{}", render_human(value));
    }
    Ok(())
}

/// Renders `blood init` output.
#[must_use]
pub fn format_init(status: &WorkspaceStatus) -> String {
    let head = status
        .head_step
        .as_ref()
        .map(|s| s.id.as_str())
        .unwrap_or("none");
    format!(
        "Initialized blood workspace at {}\n  session: {}\n  branch:  {}\n  head:    {}\n",
        status.workspace_root, status.session.id, status.active_branch.name, head
    )
}

/// Renders `blood run` output.
#[must_use]
pub fn format_run(res: &RunOutput) -> String {
    let mut out = String::new();
    if !res.streamed_live && !res.output.is_empty() {
        out.push_str(&res.output);
        if !res.output.ends_with('\n') {
            out.push('\n');
        }
    }
    out.push_str(&format!(
        "Run finished (exit={}, {} ms, tier={:?}, files_changed={}, vcr_recorded={})\n",
        res.exit_code,
        res.duration_ms,
        res.isolation_tier,
        res.files_changed,
        res.vcr_exchanges_recorded
    ));
    out
}

/// Renders `blood replay` output.
#[must_use]
pub fn format_replay(res: &ReplayOutput) -> String {
    let mut out = String::new();
    if !res.output.is_empty() {
        out.push_str(&res.output);
        if !res.output.ends_with('\n') {
            out.push('\n');
        }
    }
    out.push_str(&format!(
        "Replay '{}' finished (exit={}, {} ms, loaded_vcr={}, replayed_vcr={})\n",
        res.target, res.exit_code, res.duration_ms, res.loaded_exchanges, res.replayed_exchanges
    ));
    out
}

/// Renders `blood verify` output.
#[must_use]
pub fn format_verify(res: &VerifyOutput) -> String {
    let status = if res.report.passed { "PASS" } else { "FAIL" };
    let mut out = format!(
        "Verification {status} (step={}, files={}, hunks={}, findings={})\n",
        res.step_id,
        res.report.files_analyzed,
        res.report.hunks_analyzed,
        res.report.findings.len()
    );
    if res.dirty_working_tree {
        out.push_str(
            "Warning: working tree has uncommitted edits not yet snapshotted (run `blood checkpoint` to include them).\n",
        );
    }
    for f in &res.report.findings {
        out.push_str(&format!(
            "  [{:8}] {}  {}:{}-{}  {}\n",
            f.severity.as_str(),
            f.rule_id,
            f.file_path,
            f.start_line,
            f.end_line,
            f.rationale
        ));
    }
    out
}

/// Renders zero-init `blood verify --git-diff` / `--staged` output.
#[must_use]
pub fn format_verify_git(res: &GitVerifyOutput) -> String {
    let status = if res.report.passed { "PASS" } else { "FAIL" };
    let scope = match &res.range {
        Some(range) => format!("mode={}, range={range}", res.mode),
        None => format!("mode={}", res.mode),
    };
    let mut out = format!(
        "Verification {status} ({scope}, files={}, hunks={}, findings={})\n",
        res.report.files_analyzed,
        res.report.hunks_analyzed,
        res.report.findings.len()
    );
    for f in &res.report.findings {
        out.push_str(&format!(
            "  [{:8}] {}  {}:{}-{}  {}\n",
            f.severity.as_str(),
            f.rule_id,
            f.file_path,
            f.start_line,
            f.end_line,
            f.rationale
        ));
    }
    out
}

/// Renders `blood hook install|uninstall` output.
#[must_use]
pub fn format_hook(res: &HookOutput) -> String {
    format!("Hook {} ({}): {}\n", res.action, res.hook_path, res.details)
}

/// Renders `blood checkpoint` output.
#[must_use]
pub fn format_checkpoint(step: &Step, changes: &[FileChange]) -> String {
    format!(
        "Recorded {} {} ({} file change(s)): {}\n",
        step.kind,
        step.id,
        changes.len(),
        step.summary
    )
}

/// Renders `blood status` output.
#[must_use]
pub fn format_status(status: &WorkspaceStatus) -> String {
    let mut out = String::new();
    out.push_str(&format!("Workspace: {}\n", status.workspace_root));
    out.push_str(&format!("Session:   {}", status.session.id));
    if let Some(name) = &status.session.name {
        out.push_str(&format!(" ({name})"));
    }
    out.push('\n');
    out.push_str(&format!(
        "Branch:    {} ({})\n",
        status.active_branch.name, status.active_branch.id
    ));
    match &status.head_step {
        Some(head) => out.push_str(&format!(
            "HEAD:      {} [{}] {}\n",
            head.id, head.kind, head.summary
        )),
        None => out.push_str("HEAD:      (none)\n"),
    }
    out.push_str(&format!(
        "Stats:     {} step(s), {} branch(es)\n",
        status.total_steps, status.total_branches
    ));

    if status.dirty_changes.is_empty() {
        out.push_str("Working tree clean\n");
    } else {
        out.push_str(&format!(
            "Dirty working tree ({} change(s)):\n",
            status.dirty_changes.len()
        ));
        for change in &status.dirty_changes {
            out.push_str(&format!("  {:8} {}\n", change.kind.as_str(), change.path));
        }
    }
    out
}

/// Renders `blood log` output.
#[must_use]
pub fn format_log(steps: &[Step]) -> String {
    if steps.is_empty() {
        return "No steps recorded.\n".to_owned();
    }
    let mut out = String::new();
    for step in steps {
        out.push_str(&format!(
            "#{:<4} {}  [{}]  {}\n",
            step.seq, step.id, step.kind, step.summary
        ));
    }
    out
}

/// Renders `blood show` output.
#[must_use]
pub fn format_show(details: &StepDetails) -> String {
    let s = &details.step;
    let mut out = String::new();
    out.push_str(&format!("Step:      {}\n", s.id));
    out.push_str(&format!("Seq:       {}\n", s.seq));
    out.push_str(&format!("Kind:      {}\n", s.kind));
    out.push_str(&format!("Session:   {}\n", s.session_id));
    out.push_str(&format!("Branch:    {}\n", s.branch_id));
    if let Some(parent) = &s.parent_step_id {
        out.push_str(&format!("Parent:    {parent}\n"));
    }
    out.push_str(&format!("Timestamp: {}\n", s.timestamp_ms));
    out.push_str(&format!("Summary:   {}\n", s.summary));
    if let Some(tree) = &s.tree_blob {
        out.push_str(&format!("Tree:      {tree}\n"));
    }
    if let Some(payload) = &details.payload_preview {
        out.push_str(&format!("Payload:   {payload}\n"));
    }
    if !details.file_changes.is_empty() {
        out.push_str("Files:\n");
        for change in &details.file_changes {
            out.push_str(&format!("  {:8} {}\n", change.kind.as_str(), change.path));
        }
    }
    out
}

/// Renders `blood rewind` output.
#[must_use]
pub fn format_rewind(res: &RewindResult) -> String {
    let mut out = format!(
        "Rewound to {} (step {}, restored {}, removed {})\n",
        res.target_step_id, res.rewind_step.id, res.restored_files, res.removed_files
    );
    if let Some(stash_id) = &res.stashed_step_id {
        out.push_str(&format!("Stashed dirty state in checkpoint {stash_id}\n"));
    }
    out
}

/// Renders `blood fork` output.
#[must_use]
pub fn format_fork(branch: &Branch, switched: bool) -> String {
    let base = branch
        .base_step_id
        .as_ref()
        .map(blood_core::StepId::as_str)
        .unwrap_or("none");
    let switch_note = if switched { " (active)" } else { "" };
    format!(
        "Created branch '{}' ({}) at step {}{}\n",
        branch.name, branch.id, base, switch_note
    )
}

/// Renders `blood blame` output.
#[must_use]
pub fn format_blame(lines: &[LineProvenance]) -> String {
    let mut out = String::new();
    for line in lines {
        out.push_str(&format!(
            "{:>4} | {} | {:12} | {}\n",
            line.line_number,
            line.step_id,
            line.step_kind.as_str(),
            line.content_preview
        ));
    }
    out
}

/// Renders `blood gc` output.
#[must_use]
pub fn format_gc(report: &GcReport) -> String {
    let mode = if report.dry_run { " (dry-run)" } else { "" };
    format!(
        "GC{mode}: reachable={}, unreachable={}, deleted={}, reclaimed={} bytes\n",
        report.reachable_blobs,
        report.unreachable_blobs,
        report.deleted_blobs,
        report.reclaimed_bytes
    )
}

/// Renders `blood verify --proof <PATH>` output.
#[must_use]
pub fn format_verify_proof(res: &ProofVerifyOutput) -> String {
    if res.valid {
        format!(
            "Proof VALID ({}, schema={}, report_passed={}, attestation={})\n",
            res.proof_path,
            res.schema_version.as_deref().unwrap_or("unknown"),
            res.report_passed
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unknown".to_owned()),
            res.attestation_hash.as_deref().unwrap_or("none"),
        )
    } else {
        format!(
            "Proof INVALID ({}): {}\n",
            res.proof_path,
            res.reason.as_deref().unwrap_or("verification failed"),
        )
    }
}

/// Renders `blood mcp http` summary output.
#[must_use]
pub fn format_mcp_http(res: &McpHttpSummary) -> String {
    format!(
        "MCP HTTP proxy stopped (endpoint={}, vcr_mode={:?}, recorded_exchanges={})\n",
        res.endpoint_url, res.vcr_mode, res.recorded_exchanges
    )
}

/// Renders `blood doctor` output including Linux isolation tier diagnostics.
#[must_use]
pub fn format_doctor(doc: &DoctorOutput) -> String {
    let mut out = String::new();
    for check in &doc.report.checks {
        let status = if check.passed { "PASS" } else { "FAIL" };
        out.push_str(&format!("[{status}] {:22} {}\n", check.name, check.details));
    }
    out.push_str(&format!(
        "Isolation: probed={}, enforced_piped={}, enforced_pty={} (os={}, arch={}, seccomp={}, bpf={}, userns={}, mountns={}, pdeathsig={})\n",
        doc.probed_tier,
        doc.enforced_tier_piped,
        doc.enforced_tier_pty,
        doc.isolation.os,
        doc.isolation.arch,
        doc.isolation.seccomp_available,
        doc.isolation.seccomp_bpf_compiled,
        doc.isolation.user_namespaces_available,
        doc.isolation.mount_namespaces_available,
        doc.isolation.pdeathsig_available,
    ));
    if !doc.fixes_applied.is_empty() {
        out.push_str("Fixes applied:\n");
        for fix in &doc.fixes_applied {
            out.push_str(&format!("  [FIX] {:22} {}\n", fix.action, fix.details));
        }
    }
    out.push_str(if doc.report.healthy {
        "Overall: HEALTHY\n"
    } else {
        "Overall: UNHEALTHY\n"
    });
    out
}

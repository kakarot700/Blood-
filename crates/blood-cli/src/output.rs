//! Human-readable and structured `--json` output renderers for `blood`.
//!
//! Uses [`RenderContext`] wrapping [`EnvContext`] for base16 ANSI styling (TTY only),
//! control-character sanitization (`escape_controls`), and `BrokenPipe`-safe stdout writes.

use crate::agent_hooks::InstallHooksOutput;
use crate::bundle_cmd::{BundleExportOutput, BundleReplayOutput};
use crate::daemon_cmd::DaemonOutput;
use crate::env_detect::{ColorMode, EnvContext};
use crate::exec_cmd::{ReplayOutput, RunOutput};
use crate::hook_cmd::HookOutput;
use crate::mcp_cmd::McpHttpSummary;
use crate::self_update_cmd::SelfUpdateOutput;
use crate::setup_cmd::SetupOutput;
use crate::skill_cmd::SkillInstallOutput;
use crate::verify_cmd::{GitVerifyOutput, ProofVerifyOutput, VerifyOutput};
use anyhow::Result;
use blood_core::{Branch, FileChange, LineProvenance, Step};
use blood_exec::{IsolationCapabilities, IsolationTier};
use blood_store::{DoctorReport, GcReport, RewindResult, StepDetails, WorkspaceStatus};
use blood_verify::{Finding, Severity, VerifyReport};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{self, Write};

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_BOLD: &str = "\x1b[1m";
const ANSI_DIM: &str = "\x1b[2m";
const ANSI_RED: &str = "\x1b[31m";
const ANSI_GREEN: &str = "\x1b[32m";
const ANSI_YELLOW: &str = "\x1b[33m";
const ANSI_CYAN: &str = "\x1b[36m";

/// Adaptive terminal rendering context wrapping [`EnvContext`].
#[derive(Debug, Clone)]
pub struct RenderContext {
    pub env: EnvContext,
    pub quiet: u8,
    pub json: bool,
}

impl RenderContext {
    /// Creates a new [`RenderContext`].
    #[must_use]
    pub const fn new(env: EnvContext, quiet: u8, json: bool) -> Self {
        Self { env, quiet, json }
    }

    /// Returns a copy with ANSI color and OSC-8 hyperlinks disabled (for file outputs).
    #[must_use]
    pub fn without_tty_escapes(&self) -> Self {
        let mut copy = self.clone();
        copy.env.color = ColorMode::Off;
        copy.env.osc8_hyperlinks = false;
        copy
    }

    /// Returns `true` when base16 ANSI colors should be emitted.
    #[must_use]
    pub const fn color_enabled(&self) -> bool {
        !self.json && matches!(self.env.color, ColorMode::On)
    }

    /// Wraps `text` with a base16 ANSI style code when color is enabled.
    #[must_use]
    pub fn style(&self, code: &str, text: &str) -> String {
        if self.color_enabled() {
            format!("{code}{text}{ANSI_RESET}")
        } else {
            text.to_owned()
        }
    }

    /// Renders `text` in base16 green when color is enabled.
    #[must_use]
    pub fn green(&self, text: &str) -> String {
        self.style(ANSI_GREEN, text)
    }

    /// Renders `text` in base16 red when color is enabled.
    #[must_use]
    pub fn red(&self, text: &str) -> String {
        self.style(ANSI_RED, text)
    }

    /// Renders `text` in base16 yellow when color is enabled.
    #[must_use]
    pub fn yellow(&self, text: &str) -> String {
        self.style(ANSI_YELLOW, text)
    }

    /// Renders `text` in base16 cyan when color is enabled.
    #[must_use]
    pub fn cyan(&self, text: &str) -> String {
        self.style(ANSI_CYAN, text)
    }

    /// Renders `text` in bold when color is enabled.
    #[must_use]
    pub fn bold(&self, text: &str) -> String {
        self.style(ANSI_BOLD, text)
    }

    /// Renders `text` in dim when color is enabled.
    #[must_use]
    pub fn dim(&self, text: &str) -> String {
        self.style(ANSI_DIM, text)
    }

    /// Wraps `label` in an OSC-8 terminal hyperlink when supported and allowed.
    #[must_use]
    pub fn hyperlink(&self, url: &str, label: &str) -> String {
        if !self.json && self.env.osc8_hyperlinks {
            format!(
                "\x1b]8;;{}\x1b\\{}\x1b]8;;\x1b\\",
                escape_controls(url),
                escape_controls(label)
            )
        } else {
            escape_controls(label)
        }
    }
}

/// Sanitizes untrusted strings (such as repository file paths or commit/step summaries)
/// by escaping ASCII control characters, C1 control bytes, and Unicode BiDi override/isolate
/// characters (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`).
#[must_use]
pub fn escape_controls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\x1b' => out.push_str("\\x1b"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push('\t'),
            '\u{061C}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}' => out.push_str(&format!("\\u{{{:04x}}}", ch as u32)),
            c if c.is_control() => out.push_str(&format!("\\u{{{:04x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Converts `file_path` into an absolute, RFC 3986 percent-encoded `file://` URL for OSC-8 hyperlinks.
#[must_use]
pub fn format_file_hyperlink_url(file_path: &str) -> String {
    let raw_path = std::path::Path::new(file_path);
    let abs = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(raw_path))
            .unwrap_or_else(|_| raw_path.to_path_buf())
    };
    let posix = abs.to_string_lossy().replace('\\', "/");
    let encoded = blood_verify::percent_encode_uri_path(&posix);
    if encoded.starts_with('/') {
        format!("file://{encoded}")
    } else {
        format!("file:///{encoded}")
    }
}

/// Writes `text` to stdout, gracefully swallowing `io::ErrorKind::BrokenPipe`
/// (so piping to `| head` exits `0` without panicking).
pub fn write_stdout_checked(text: &str) -> Result<()> {
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err.into()),
    }
}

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

/// Uninitialized `blood status` structured output.
#[derive(Debug, Serialize)]
pub struct UninitializedStatusOutput {
    pub initialized: bool,
    pub workspace_root: String,
    pub hint: &'static str,
}

/// Serializes `value` as pretty JSON when `ctx.json` is enabled, or calls `render_human`.
///
/// Honors `ctx.quiet >= 2` (suppresses non-JSON output) and handles `BrokenPipe` cleanly.
pub fn emit<T: Serialize>(
    ctx: &RenderContext,
    value: &T,
    render_human: impl FnOnce(&T, &RenderContext) -> String,
) -> Result<()> {
    if ctx.json {
        let mut s = serde_json::to_string_pretty(value)?;
        s.push('\n');
        write_stdout_checked(&s)?;
    } else if ctx.quiet < 2 {
        let rendered = render_human(value, ctx);
        write_stdout_checked(&rendered)?;
    }
    Ok(())
}

/// Renders `blood init` output.
#[must_use]
pub fn format_init(status: &WorkspaceStatus, ctx: &RenderContext) -> String {
    let head = status
        .head_step
        .as_ref()
        .map(|s| s.id.as_str())
        .unwrap_or("none");
    format!(
        "{} at {}\n  session: {}\n  branch:  {}\n  head:    {}\n",
        ctx.green("Initialized blood workspace"),
        escape_controls(&status.workspace_root),
        status.session.id,
        escape_controls(&status.active_branch.name),
        head
    )
}

/// Renders `blood run` output.
#[must_use]
pub fn format_run(res: &RunOutput, ctx: &RenderContext) -> String {
    let mut out = String::new();
    if !res.streamed_live && !res.output.is_empty() {
        out.push_str(&res.output);
        if !res.output.ends_with('\n') {
            out.push('\n');
        }
    }
    let header = format!(
        "Run finished (exit={}, {} ms, tier={:?}, files_changed={}, vcr_recorded={})\n",
        res.exit_code,
        res.duration_ms,
        res.isolation_tier,
        res.files_changed,
        res.vcr_exchanges_recorded
    );
    if res.exit_code == 0 {
        out.push_str(&ctx.dim(&header));
    } else {
        out.push_str(&ctx.red(&header));
    }
    out
}

/// Renders `blood replay` output.
#[must_use]
pub fn format_replay(res: &ReplayOutput, ctx: &RenderContext) -> String {
    let mut out = String::new();
    if !res.output.is_empty() {
        out.push_str(&res.output);
        if !res.output.ends_with('\n') {
            out.push('\n');
        }
    }
    let summary = format!(
        "Replay '{}' finished (exit={}, {} ms, loaded_vcr={}, replayed_vcr={})\n",
        escape_controls(&res.target),
        res.exit_code,
        res.duration_ms,
        res.loaded_exchanges,
        res.replayed_exchanges
    );
    out.push_str(&ctx.cyan(&summary));
    out
}

/// Renders `blood verify` findings in compact machine/agent-friendly format:
/// `file:line:col: severity[rule] msg` with zero ANSI and zero banners.
#[must_use]
pub fn format_verify_concise(report: &VerifyReport) -> String {
    if report.findings.is_empty() {
        return format!("ok ({} file(s), 0 findings)\n", report.files_analyzed);
    }
    let mut out = String::new();
    for f in &report.findings {
        let line = f.start_line.max(1);
        out.push_str(&format!(
            "{}:{}:1: {}[{}] {}\n",
            escape_controls(&f.file_path),
            line,
            f.severity.as_str(),
            escape_controls(&f.rule_id),
            escape_controls(&f.rationale),
        ));
    }
    out
}

fn append_grouped_human_findings(out: &mut String, findings: &[Finding], ctx: &RenderContext) {
    let mut by_file: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for finding in findings {
        by_file
            .entry(finding.file_path.as_str())
            .or_default()
            .push(finding);
    }

    for (file_path, items) in by_file {
        let url = format_file_hyperlink_url(file_path);
        let loc = ctx.hyperlink(&url, file_path);
        out.push_str(&format!("\n{}\n", ctx.bold(&loc)));
        for f in items {
            let sev_badge = match f.severity {
                Severity::Critical | Severity::High => ctx.red(f.severity.as_str()),
                Severity::Medium => ctx.yellow(f.severity.as_str()),
                Severity::Low => ctx.cyan(f.severity.as_str()),
            };
            let line_span = if f.start_line == f.end_line {
                format!("L{}", f.start_line.max(1))
            } else {
                format!("L{}-{}", f.start_line.max(1), f.end_line.max(f.start_line))
            };
            out.push_str(&format!(
                "  {:<8} [{}] {:<26} {}\n",
                line_span,
                sev_badge,
                escape_controls(&f.rule_id),
                escape_controls(&f.rationale),
            ));
        }
    }

    if !findings.is_empty() {
        out.push_str(&format!(
            "\n{}\n",
            ctx.dim("Hint: fix the reported issue(s) or run `blood rewind <step_id> --stash` to restore a clean checkpoint.")
        ));
    }
}

/// Renders `blood verify` output (grouped Base16 human format with OSC-8 hyperlinks).
#[must_use]
pub fn format_verify(res: &VerifyOutput, ctx: &RenderContext) -> String {
    let status = if res.report.passed {
        ctx.green("PASS")
    } else {
        ctx.red("FAIL")
    };
    let mut out = format!(
        "Verification {status} (step={}, files={}, hunks={}, findings={})\n",
        res.step_id,
        res.report.files_analyzed,
        res.report.hunks_analyzed,
        res.report.findings.len()
    );
    if res.dirty_working_tree {
        out.push_str(&ctx.yellow(
            "Warning: working tree has uncommitted edits not yet snapshotted (run `blood checkpoint` to include them).\n",
        ));
    }
    append_grouped_human_findings(&mut out, &res.report.findings, ctx);
    out
}

/// Renders zero-init `blood verify --git-diff` / `--staged` output (grouped Base16 human format).
#[must_use]
pub fn format_verify_git(res: &GitVerifyOutput, ctx: &RenderContext) -> String {
    let status = if res.report.passed {
        ctx.green("PASS")
    } else {
        ctx.red("FAIL")
    };
    let scope = match &res.range {
        Some(range) => format!("mode={}, range={}", res.mode, escape_controls(range)),
        None => format!("mode={}", res.mode),
    };
    let mut out = format!(
        "Verification {status} ({scope}, files={}, hunks={}, findings={})\n",
        res.report.files_analyzed,
        res.report.hunks_analyzed,
        res.report.findings.len()
    );
    append_grouped_human_findings(&mut out, &res.report.findings, ctx);
    out
}

/// Renders `blood hook install|uninstall` output.
#[must_use]
pub fn format_hook(res: &HookOutput, ctx: &RenderContext) -> String {
    format!(
        "Hook {} ({}): {}\n",
        ctx.cyan(res.action),
        escape_controls(&res.hook_path),
        escape_controls(&res.details)
    )
}

/// Renders `blood checkpoint` output.
#[must_use]
pub fn format_checkpoint(step: &Step, changes: &[FileChange], ctx: &RenderContext) -> String {
    format!(
        "Recorded {} {} ({} file change(s)): {}\n",
        step.kind,
        ctx.cyan(step.id.as_str()),
        changes.len(),
        escape_controls(&step.summary)
    )
}

/// Renders `blood status` output.
#[must_use]
pub fn format_status(status: &WorkspaceStatus, ctx: &RenderContext) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Workspace: {}\n",
        escape_controls(&status.workspace_root)
    ));
    out.push_str(&format!("Session:   {}", status.session.id));
    if let Some(name) = &status.session.name {
        out.push_str(&format!(" ({})", escape_controls(name)));
    }
    out.push('\n');
    out.push_str(&format!(
        "Branch:    {} ({})\n",
        escape_controls(&status.active_branch.name),
        status.active_branch.id
    ));
    match &status.head_step {
        Some(head) => out.push_str(&format!(
            "HEAD:      {} [{}] {}\n",
            head.id,
            head.kind,
            escape_controls(&head.summary)
        )),
        None => out.push_str("HEAD:      (none)\n"),
    }
    out.push_str(&format!(
        "Stats:     {} step(s), {} branch(es)\n",
        status.total_steps, status.total_branches
    ));

    if status.dirty_changes.is_empty() {
        out.push_str(&format!("{}\n", ctx.green("Working tree clean")));
    } else {
        out.push_str(&format!(
            "Dirty working tree ({} change(s)):\n",
            status.dirty_changes.len()
        ));
        for change in &status.dirty_changes {
            out.push_str(&format!(
                "  {:8} {}\n",
                change.kind.as_str(),
                escape_controls(&change.path)
            ));
        }
    }
    out
}

/// Renders concise 1-line hint when `blood status` is invoked outside `.blood/`.
#[must_use]
pub fn format_status_uninitialized(res: &UninitializedStatusOutput, ctx: &RenderContext) -> String {
    format!("{}\n", ctx.yellow(res.hint))
}

/// Renders `blood log` output.
#[must_use]
pub fn format_log(steps: &[Step], _ctx: &RenderContext) -> String {
    if steps.is_empty() {
        return "No steps recorded.\n".to_owned();
    }
    let mut out = String::new();
    for step in steps {
        out.push_str(&format!(
            "#{:<4} {}  [{}]  {}\n",
            step.seq,
            step.id,
            step.kind,
            escape_controls(&step.summary)
        ));
    }
    out
}

/// Renders `blood show` output.
#[must_use]
pub fn format_show(details: &StepDetails, _ctx: &RenderContext) -> String {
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
    out.push_str(&format!("Summary:   {}\n", escape_controls(&s.summary)));
    if let Some(tree) = &s.tree_blob {
        out.push_str(&format!("Tree:      {tree}\n"));
    }
    if let Some(payload) = &details.payload_preview {
        out.push_str(&format!("Payload:   {}\n", escape_controls(payload)));
    }
    if !details.file_changes.is_empty() {
        out.push_str("Files:\n");
        for change in &details.file_changes {
            out.push_str(&format!(
                "  {:8} {}\n",
                change.kind.as_str(),
                escape_controls(&change.path)
            ));
        }
    }
    out
}

/// Renders `blood rewind` output.
#[must_use]
pub fn format_rewind(res: &RewindResult, ctx: &RenderContext) -> String {
    let mut out = format!(
        "{} {} (step {}, restored {}, removed {})\n",
        ctx.green("Rewound to"),
        res.target_step_id,
        res.rewind_step.id,
        res.restored_files,
        res.removed_files
    );
    if let Some(stash_id) = &res.stashed_step_id {
        out.push_str(&format!("Stashed dirty state in checkpoint {stash_id}\n"));
    }
    out
}

/// Renders `blood fork` output.
#[must_use]
pub fn format_fork(branch: &Branch, switched: bool, _ctx: &RenderContext) -> String {
    let base = branch
        .base_step_id
        .as_ref()
        .map(blood_core::StepId::as_str)
        .unwrap_or("none");
    let switch_note = if switched { " (active)" } else { "" };
    format!(
        "Created branch '{}' ({}) at step {}{}\n",
        escape_controls(&branch.name),
        branch.id,
        base,
        switch_note
    )
}

/// Renders `blood blame` output.
#[must_use]
pub fn format_blame(lines: &[LineProvenance], _ctx: &RenderContext) -> String {
    let mut out = String::new();
    for line in lines {
        out.push_str(&format!(
            "{:>4} | {} | {:12} | {}\n",
            line.line_number,
            line.step_id,
            line.step_kind.as_str(),
            escape_controls(&line.content_preview)
        ));
    }
    out
}

/// Renders `blood gc` output.
#[must_use]
pub fn format_gc(report: &GcReport, _ctx: &RenderContext) -> String {
    let mode = if report.dry_run { " (dry-run)" } else { "" };
    if report.corrupt_blobs_pruned > 0 {
        format!(
            "GC{mode}: reachable={}, unreachable={}, deleted={}, corrupt_pruned={}, reclaimed={} bytes\n",
            report.reachable_blobs,
            report.unreachable_blobs,
            report.deleted_blobs,
            report.corrupt_blobs_pruned,
            report.reclaimed_bytes
        )
    } else {
        format!(
            "GC{mode}: reachable={}, unreachable={}, deleted={}, reclaimed={} bytes\n",
            report.reachable_blobs,
            report.unreachable_blobs,
            report.deleted_blobs,
            report.reclaimed_bytes
        )
    }
}

/// Renders `blood verify --proof <PATH>` output in human-readable format.
#[must_use]
pub fn format_verify_proof(res: &ProofVerifyOutput, ctx: &RenderContext) -> String {
    let mut out = if res.valid {
        format!(
            "Proof {} ({}, mode={}, schema={}, report_passed={}, attestation={})\n",
            ctx.green("VALID"),
            escape_controls(&res.proof_path),
            res.attestation_mode.as_str(),
            res.schema_version.as_deref().unwrap_or("unknown"),
            res.report_passed
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unknown".to_owned()),
            res.attestation_hash.as_deref().unwrap_or("none"),
        )
    } else {
        format!(
            "Proof {} ({}, mode={}): {}\n",
            ctx.red("INVALID"),
            escape_controls(&res.proof_path),
            res.attestation_mode.as_str(),
            escape_controls(res.reason.as_deref().unwrap_or("verification failed")),
        )
    };
    if let Some(ref warning) = res.warning {
        out.push_str(&format!("{}\n", ctx.yellow(&escape_controls(warning))));
    }
    out
}

/// Renders `blood verify --proof <PATH>` output in concise single-line format.
#[must_use]
pub fn format_verify_proof_concise(res: &ProofVerifyOutput) -> String {
    if res.valid {
        format!(
            "{}: ok ({}, report_passed={})\n",
            escape_controls(&res.proof_path),
            res.attestation_mode.as_str(),
            res.report_passed
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unknown".to_owned()),
        )
    } else {
        format!(
            "{}: invalid ({}): {}\n",
            escape_controls(&res.proof_path),
            res.attestation_mode.as_str(),
            escape_controls(res.reason.as_deref().unwrap_or("verification failed")),
        )
    }
}

/// Renders `blood verify --proof <PATH>` output as a GitHub Actions workflow annotation.
#[must_use]
pub fn format_verify_proof_github(res: &ProofVerifyOutput) -> String {
    let file_prop = blood_verify::escape_github_property(&res.proof_path);
    let mode = res.attestation_mode.as_str();
    if res.valid {
        let msg = blood_verify::escape_github_message(&format!(
            "Proof bundle valid (mode={mode}, attestation={})",
            res.attestation_hash.as_deref().unwrap_or("none")
        ));
        let mut out = format!("::notice title=blood (proof),file={file_prop}::{msg}\n");
        if let Some(ref warning) = res.warning {
            let warn_msg = blood_verify::escape_github_message(warning);
            out.push_str(&format!(
                "::warning title=blood (proof),file={file_prop}::{warn_msg}\n"
            ));
        }
        out
    } else {
        let msg = blood_verify::escape_github_message(
            res.reason.as_deref().unwrap_or("proof verification failed"),
        );
        format!("::error title=blood (proof),file={file_prop}::{msg}\n")
    }
}

/// Renders `blood mcp http` summary output.
#[must_use]
pub fn format_mcp_http(res: &McpHttpSummary, _ctx: &RenderContext) -> String {
    format!(
        "MCP HTTP proxy stopped (endpoint={}, vcr_mode={:?}, recorded_exchanges={})\n",
        res.endpoint_url, res.vcr_mode, res.recorded_exchanges
    )
}

/// Renders `blood doctor` output including Linux isolation tier diagnostics.
#[must_use]
pub fn format_doctor(doc: &DoctorOutput, ctx: &RenderContext) -> String {
    let mut out = String::new();
    for check in &doc.report.checks {
        let status = if check.passed {
            ctx.green("PASS")
        } else {
            ctx.red("FAIL")
        };
        out.push_str(&format!(
            "[{status}] {:22} {}\n",
            check.name,
            escape_controls(&check.details)
        ));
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
            out.push_str(&format!(
                "  [FIX] {:22} {}\n",
                fix.action,
                escape_controls(&fix.details)
            ));
        }
    }
    if doc.report.healthy {
        out.push_str(&format!("Overall: {}\n", ctx.green("HEALTHY")));
    } else {
        out.push_str(&format!("Overall: {}\n", ctx.red("UNHEALTHY")));
    }
    out
}

/// Renders `blood install-hooks` output.
#[must_use]
pub fn format_install_hooks(res: &InstallHooksOutput, ctx: &RenderContext) -> String {
    let mode = if res.dry_run { " (dry-run)" } else { "" };
    let mut out = format!("Agent hooks {}{mode}:\n", ctx.bold(res.action));
    for t in &res.targets {
        out.push_str(&format!(
            "  [{:15}] {:12} {}\n",
            t.status,
            t.target,
            escape_controls(&t.path)
        ));
        if let Some(ref preview) = t.preview {
            out.push_str(preview);
        }
    }
    for w in &res.warnings {
        out.push_str(&format!("  Warning: {}\n", ctx.yellow(&escape_controls(w))));
    }
    out
}

/// Renders `blood setup` output.
#[must_use]
pub fn format_setup(res: &SetupOutput, ctx: &RenderContext) -> String {
    let mode = if res.dry_run { " (dry-run)" } else { "" };
    let mut out = format!("Blood {}{mode}:\n", ctx.bold(res.action));
    for s in &res.steps {
        out.push_str(&format!(
            "  [{:15}] {:16} {}\n",
            s.status,
            s.component,
            escape_controls(&s.details)
        ));
    }
    for w in &res.warnings {
        out.push_str(&format!("  Warning: {}\n", ctx.yellow(&escape_controls(w))));
    }
    out
}

/// Renders `blood skill install` output.
#[must_use]
pub fn format_skill_install(res: &SkillInstallOutput, ctx: &RenderContext) -> String {
    let mode = if res.dry_run { " (dry-run)" } else { "" };
    let mut out = format!("Skill {}{mode}:\n", ctx.bold(res.action));
    for t in &res.targets {
        out.push_str(&format!(
            "  [{:13}] {:10} {}\n",
            t.status,
            t.agent,
            escape_controls(&t.path)
        ));
    }
    for w in &res.warnings {
        out.push_str(&format!("  Warning: {}\n", ctx.yellow(&escape_controls(w))));
    }
    out
}

/// Renders `blood daemon start|status|stop` output.
#[must_use]
pub fn format_daemon(res: &DaemonOutput, ctx: &RenderContext) -> String {
    let mut out = format!("Daemon {}: {}\n", ctx.bold(res.action), res.details);
    if let Some(ref snippet) = res.env_snippet {
        out.push_str(&format!("  {}\n", ctx.cyan(snippet)));
    }
    out
}

/// Renders `blood bundle export` output.
#[must_use]
pub fn format_bundle_export(res: &BundleExportOutput, ctx: &RenderContext) -> String {
    if !res.exported {
        let mut out = format!(
            "{} Refused to export {} ({} secret finding(s); pass --allow-secrets to override):\n",
            ctx.red("BLOCKED"),
            escape_controls(&res.output_path),
            res.secret_findings.len()
        );
        for f in &res.secret_findings {
            out.push_str(&format!(
                "  [{:8}] {}  line {}  {}\n",
                f.severity.as_str(),
                f.rule_id,
                f.start_line,
                escape_controls(&f.rationale)
            ));
        }
        return out;
    }
    format!(
        "{} {} (session={}, steps={}, http_vcr={}, mcp_vcr={}, bytes={}, mode={}, blake3={})\n",
        ctx.green("Exported bundle"),
        escape_controls(&res.output_path),
        res.session_id,
        res.steps_count,
        res.http_exchanges_count,
        res.mcp_exchanges_count,
        res.compressed_bytes,
        res.attestation_mode.as_str(),
        res.blake3_digest
    )
}

/// Renders `blood bundle replay` output.
#[must_use]
pub fn format_bundle_replay(res: &BundleReplayOutput, ctx: &RenderContext) -> String {
    let mut out = format!(
        "{} {} (schema={}, mode={}, session={}, steps={}, http_vcr={}, mcp_vcr={}, cost=${:.2}, blake3={})\n",
        ctx.green("Verified offline bundle"),
        escape_controls(&res.bundle_path),
        res.schema_version,
        res.attestation_mode.as_str(),
        res.session_id,
        res.steps_count,
        res.http_exchanges_count,
        res.mcp_exchanges_count,
        res.estimated_api_cost_usd,
        res.blake3_digest
    );
    if let Some(ref warning) = res.warning {
        out.push_str(&format!("{}\n", ctx.yellow(&escape_controls(warning))));
    }
    out
}

/// Renders `blood self update` output.
#[must_use]
pub fn format_self_update(res: &SelfUpdateOutput, ctx: &RenderContext) -> String {
    let badge = if res.updated {
        ctx.green("Updated")
    } else {
        ctx.cyan("Checked")
    };
    format!(
        "{badge}: {} (asset={}, sha256={})\n",
        escape_controls(&res.message),
        escape_controls(&res.asset_name),
        res.sha256
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_controls_neutralizes_ansi_bidi_and_control_bytes() {
        let hostile = "src/\x1b[31mevil\r\n\x07\u{202E}\u{2066}\u{061C}file.rs";
        let safe = escape_controls(hostile);
        assert!(!safe.contains('\x1b'));
        assert!(!safe.contains('\r'));
        assert!(!safe.contains('\n'));
        assert!(!safe.contains('\x07'));
        assert!(!safe.contains('\u{202E}'));
        assert!(!safe.contains('\u{2066}'));
        assert!(!safe.contains('\u{061C}'));
        assert!(safe.contains("\\x1b"));
        assert!(safe.contains("\\u{202e}"));
        assert!(safe.contains("file.rs"));
    }

    #[test]
    fn format_file_hyperlink_url_emits_absolute_percent_encoded_file_uri() {
        let url = format_file_hyperlink_url("src/my file #1.rs");
        assert!(url.starts_with("file:///"));
        assert!(url.ends_with("/src/my%20file%20%231.rs"));
    }
}

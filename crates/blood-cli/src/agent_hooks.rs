//! Multi-agent hook installer (`blood install-hooks`) and ultra-fast fail-open hook
//! event processor (`blood hook-event <agent>`).
//!
//! Supports all 7 AI coding agents:
//! Claude Code, Cursor, Codex, OpenCode, Windsurf, Gemini CLI, and GitHub Copilot.
//!
//! Design guarantees:
//! - Atomic config writes (temp file in same directory + `fs::rename`)
//! - `.bak` backup created once on first edit of an existing file
//! - Idempotent insertion/removal preserving all existing user hooks and MCP servers
//! - `--dry-run` produces a unified preview with zero disk writes
//! - `blood hook-event` honors `BLOOD_BYPASS=1`, runs `blood-exec` AST policy guard on
//!   pre-tool shell commands, runs lazy CAS checkpoint on post-tool/stop events, and
//!   fails open on any internal error (logging 1 line to `<blood_home>/hook-errors.log`
//!   and exiting `0`).

use anyhow::{Context, Result, bail};
use blood_core::{StepKind, now_ms};
use blood_exec::{CommandPolicyGuard, PolicyConfig, PolicyDecision};
use blood_store::BloodStore;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Supported AI coding agents for hook installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookAgent {
    Claude,
    Cursor,
    Codex,
    OpenCode,
    Windsurf,
    Gemini,
    Copilot,
}

impl HookAgent {
    /// All 7 supported agents in deterministic order.
    pub const ALL: [Self; 7] = [
        Self::Claude,
        Self::Cursor,
        Self::Codex,
        Self::OpenCode,
        Self::Windsurf,
        Self::Gemini,
        Self::Copilot,
    ];

    /// Parses an agent identifier (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claudecode" => Ok(Self::Claude),
            "cursor" => Ok(Self::Cursor),
            "codex" => Ok(Self::Codex),
            "opencode" | "open-code" => Ok(Self::OpenCode),
            "windsurf" => Ok(Self::Windsurf),
            "gemini" | "gemini-cli" => Ok(Self::Gemini),
            "copilot" | "github-copilot" => Ok(Self::Copilot),
            other => bail!(
                "unknown agent '{other}' (supported: claude, cursor, codex, opencode, windsurf, gemini, copilot)"
            ),
        }
    }

    /// Canonical lowercase agent slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Windsurf => "windsurf",
            Self::Gemini => "gemini",
            Self::Copilot => "copilot",
        }
    }

    /// Relative config directory used to auto-detect whether the agent is installed.
    #[must_use]
    pub const fn detect_dir_rel(self) -> &'static str {
        match self {
            Self::Claude => ".claude",
            Self::Cursor => ".cursor",
            Self::Codex => ".codex",
            Self::OpenCode => ".config/opencode",
            Self::Windsurf => ".codeium/windsurf",
            Self::Gemini => ".gemini",
            Self::Copilot => ".copilot",
        }
    }

    /// Relative hook config JSON file path under `$HOME`.
    #[must_use]
    pub const fn config_path_rel(self) -> &'static str {
        match self {
            Self::Claude => ".claude/settings.json",
            Self::Cursor => ".cursor/hooks.json",
            Self::Codex => ".codex/hooks.json",
            Self::OpenCode => ".config/opencode/hooks.json",
            Self::Windsurf => ".codeium/windsurf/hooks.json",
            Self::Gemini => ".gemini/settings.json",
            Self::Copilot => ".copilot/hooks.json",
        }
    }

    /// Relative JS plugin path installed for agents that load plugins instead
    /// of a JSON hook config. OpenCode v2 never reads Claude-style
    /// `hooks.json`, so `blood setup` / `install-hooks` installs a plugin for
    /// OpenCode and never writes its `hooks.json` (see `apply_opencode_plugin_file`).
    #[must_use]
    pub const fn plugin_path_rel(self) -> Option<&'static str> {
        match self {
            Self::OpenCode => Some(".config/opencode/plugins/blood.js"),
            _ => None,
        }
    }

    /// Event hook keys registered for this agent.
    #[must_use]
    pub const fn hook_events(self) -> &'static [&'static str] {
        match self {
            Self::Claude | Self::Codex => &["PreToolUse", "PostToolUse", "Stop"],
            Self::Cursor => &["beforeShellExecution", "afterFileEdit", "stop"],
            Self::OpenCode => &["preToolUse", "postToolUse", "stop"],
            Self::Windsurf => &["pre_run_command", "post_write_code"],
            Self::Gemini => &["BeforeTool", "AfterTool", "SessionEnd"],
            Self::Copilot => &["preToolUse", "postToolUse", "sessionEnd"],
        }
    }
}

/// Options for `blood install-hooks`.
#[derive(Debug, Clone, Default)]
pub struct InstallHooksOptions {
    pub dry_run: bool,
    pub uninstall: bool,
    pub mcp: bool,
    pub agents: Option<Vec<HookAgent>>,
    /// When `true`, only modify agents whose config directory already exists (used by `blood setup`).
    pub only_detected: bool,
}

/// Report for a single modified/inspected config file.
#[derive(Debug, Clone, Serialize)]
pub struct HookTargetResult {
    pub target: String,
    pub path: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

/// Structured output for `blood install-hooks`.
#[derive(Debug, Clone, Serialize)]
pub struct InstallHooksOutput {
    pub action: &'static str,
    pub dry_run: bool,
    pub targets: Vec<HookTargetResult>,
    pub warnings: Vec<String>,
}

/// Resolves Blood's home directory (`BLOOD_HOME` env override or `~/.blood`).
#[must_use]
pub fn resolve_blood_home() -> PathBuf {
    if let Some(override_dir) = std::env::var_os("BLOOD_HOME") {
        let p = PathBuf::from(override_dir);
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    crate::skill_cmd::resolve_home_dir().join(".blood")
}

/// Parses a comma-separated agent filter list.
pub fn parse_agent_list(raw: &str) -> Result<Vec<HookAgent>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let agent = HookAgent::parse(trimmed)?;
        if !out.contains(&agent) {
            out.push(agent);
        }
    }
    if out.is_empty() {
        bail!("--agents list cannot be empty");
    }
    Ok(out)
}

/// Installs or uninstalls Blood hooks for configured AI agents (and optionally MCP client configs).
pub fn execute_install_hooks(
    home_dir: &Path,
    opts: &InstallHooksOptions,
) -> Result<InstallHooksOutput> {
    let mut targets = Vec::new();
    let mut warnings = Vec::new();

    let agents: Vec<HookAgent> = match &opts.agents {
        Some(list) => list.clone(),
        None if opts.only_detected => HookAgent::ALL
            .iter()
            .copied()
            .filter(|a| home_dir.join(a.detect_dir_rel()).is_dir())
            .collect(),
        None => HookAgent::ALL.to_vec(),
    };

    for agent in agents {
        let result = if agent == HookAgent::OpenCode {
            match agent.plugin_path_rel() {
                Some(rel) => {
                    apply_opencode_plugin_file(&home_dir.join(rel), opts.dry_run, opts.uninstall)
                }
                None => apply_agent_hook_file(
                    agent,
                    &home_dir.join(agent.config_path_rel()),
                    opts.dry_run,
                    opts.uninstall,
                ),
            }
        } else {
            let path = home_dir.join(agent.config_path_rel());
            apply_agent_hook_file(agent, &path, opts.dry_run, opts.uninstall)
        };
        match result {
            Ok(res) => targets.push(res),
            Err(err) => warnings.push(format!("{}: {err}", agent.slug())),
        }
    }

    if opts.mcp {
        let mcp_files: [(&str, PathBuf); 2] = [
            ("mcp:claude", home_dir.join(".claude.json")),
            ("mcp:cursor", home_dir.join(".cursor").join("mcp.json")),
        ];
        for (label, path) in mcp_files {
            if opts.only_detected {
                let parent_exists = path.parent().is_some_and(|p| p == home_dir || p.is_dir());
                let is_claude_detected =
                    label == "mcp:claude" && (home_dir.join(".claude").is_dir() || path.exists());
                let is_cursor_detected =
                    label == "mcp:cursor" && (home_dir.join(".cursor").is_dir() || path.exists());
                if !parent_exists || (!is_claude_detected && !is_cursor_detected) {
                    continue;
                }
            }
            match apply_mcp_client_file(label, &path, opts.dry_run, opts.uninstall) {
                Ok(res) => targets.push(res),
                Err(err) => warnings.push(format!("{label}: {err}")),
            }
        }
    }

    Ok(InstallHooksOutput {
        action: if opts.uninstall {
            "uninstall"
        } else {
            "install"
        },
        dry_run: opts.dry_run,
        targets,
        warnings,
    })
}

fn hook_command_for(agent: HookAgent) -> String {
    format!("blood hook-event {}", agent.slug())
}

fn build_hook_entry(agent: HookAgent) -> Value {
    let cmd = hook_command_for(agent);
    match agent {
        HookAgent::Claude | HookAgent::Codex | HookAgent::Gemini => json!({
            "matcher": "*",
            "hooks": [
                {
                    "type": "command",
                    "command": cmd
                }
            ]
        }),
        HookAgent::Cursor | HookAgent::OpenCode | HookAgent::Windsurf | HookAgent::Copilot => {
            json!({
                "type": "command",
                "command": cmd
            })
        }
    }
}

fn is_blood_hook_entry(val: &Value) -> bool {
    if let Some(cmd) = val.get("command").and_then(Value::as_str)
        && cmd.contains("blood hook-event")
    {
        return true;
    }
    if let Some(arr) = val.get("hooks").and_then(Value::as_array)
        && arr.iter().any(|inner| {
            inner
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(|c| c.contains("blood hook-event"))
        })
    {
        return true;
    }
    false
}

/// JS template for the OpenCode plugin installed by `blood setup`.
/// `__BLOOD_SETUP_BIN__` is replaced with the JSON-quoted path of the `blood`
/// binary running setup, so the plugin finds Blood even when OpenCode's
/// process PATH does not include Blood's install directory (verified live:
/// OpenCode strips workspace-local PATH entries).
const OPENCODE_PLUGIN_TEMPLATE: &str = r#"// blood-opencode-plugin: installed by `blood setup` / `blood install-hooks`.
// OpenCode v2 ignores Claude-style hooks.json, so Blood hooks every tool via
// ctx.tool.transform: PreToolUse -> `blood hook-event opencode` (an explicit
// deny throws and blocks the tool), PostToolUse -> checkpoint. Fail-open on
// any spawn/parse error except an explicit PreToolUse deny.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

const SETUP_BLOOD_BIN = __BLOOD_SETUP_BIN__;

function resolveBloodBin() {
  const candidates = [
    process.env.BLOOD_BIN,
    SETUP_BLOOD_BIN,
    join(homedir(), ".cargo", "bin", "blood"),
    join(homedir(), ".local", "bin", "blood"),
    "/usr/local/bin/blood",
  ];
  for (const c of candidates) {
    try { if (c && existsSync(c)) return c; } catch {}
  }
  return "blood";
}

export const BloodHook = async (ctx) => {
  // `ctx.location` is where THIS plugin instance loaded (for the global
  // plugin: the OpenCode config dir), not the active session's workspace.
  // Picking it first made Blood silently no-op in every real project.
  // Resolve the workspace per tool call instead: per-call context fields
  // when a runtime provides them, then the active session record
  // (`ctx.session.get(sessionID).location.directory` on OpenCode v2), then
  // the tool's own workdir, and only then instance/process fallbacks.
  // A candidate only wins if it (or an ancestor) actually has
  // `.blood/blood.db`, so a non-Blood fallback can never shadow the project.
  function isStr(v) { return typeof v === "string" && v.length > 0; }
  function bloodRootFor(start) {
    if (!isStr(start)) return null;
    let cur = start;
    for (let i = 0; i < 32; i++) {
      try { if (existsSync(join(cur, ".blood", "blood.db"))) return cur; } catch {}
      let parent = null;
      try { parent = dirname(cur); } catch { return null; }
      if (!isStr(parent) || parent === cur) return null;
      cur = parent;
    }
    return null;
  }
  function sessionCandidates(sess) {
    if (!sess || typeof sess !== "object") return [];
    return [
      sess.location?.directory,
      sess.directory,
      typeof sess.worktree === "string" ? sess.worktree : null,
      sess.worktree?.directory,
      sess.worktree?.path,
      sess.worktree?.location?.directory,
      sess.path,
      sess.cwd,
      sess.project?.canonical,
      sess.project?.directory,
    ];
  }
  async function workspaceCandidates(callCtx, args) {
    const authoritative = [
      callCtx?.directory,
      typeof callCtx?.worktree === "string" ? callCtx.worktree : null,
      callCtx?.worktree?.directory,
      callCtx?.worktree?.path,
      callCtx?.cwd,
    ];
    // No sessionID cache: a session can move projects mid-flight, so a
    // cached directory would go stale. Re-reading per call is correct and
    // cheap next to the hook-event spawn below.
    try {
      const sessionID = callCtx?.sessionID;
      if (isStr(sessionID) && ctx?.session?.get) {
        const sess = await ctx.session.get({ sessionID });
        authoritative.push(...sessionCandidates(sess));
      }
    } catch {}
    // When the execution/session context answered, it is authoritative:
    // never fall through to instance/process locations afterwards, or a
    // plain session sharing one global plugin instance with a Blood
    // project would checkpoint into that other project.
    if (authoritative.some(isStr)) return authoritative;
    // No authoritative workspace (a runtime without session lookup): only
    // then fall back to the tool's workdir and instance locations, with
    // the plugin load location last.
    return [
      args?.workdir,
      args?.cwd,
      ctx?.location?.project?.canonical,
      ctx?.location?.project?.directory,
      typeof ctx?.worktree === "string" ? ctx.worktree : null,
      ctx?.worktree?.directory,
      ctx?.worktree?.path,
      ctx?.directory,
      process.cwd(),
      // Load location LAST: for a globally installed plugin this is the
      // config directory, never the active session's project.
      ctx?.location?.directory,
    ];
  }
  async function resolveWorkspace(callCtx, args) {
    const seen = new Set();
    for (const cand of await workspaceCandidates(callCtx, args)) {
      if (!isStr(cand) || seen.has(cand)) continue;
      seen.add(cand);
      const root = bloodRootFor(cand);
      if (root) return root;
    }
    return null;
  }
  async function send(eventName, toolId, args, callCtx) {
    const dir = await resolveWorkspace(callCtx, args);
    if (!dir) return;
    const payload = JSON.stringify({ hook_event_name: eventName, cwd: dir, tool_name: toolId, tool_input: args ?? {} });
    const env = { ...process.env };
    delete env.BLOOD_BYPASS;
    delete env.__BLOOD_ACTIVE;
    let out = "";
    try {
      const res = spawnSync(resolveBloodBin(), ["hook-event", "opencode"], { input: payload, cwd: dir, encoding: "utf8", env, timeout: 10000 });
      out = (res.stdout || "").trim();
    } catch { return; }
    if (eventName.toLowerCase().includes("pre") && out) {
      try {
        const j = JSON.parse(out);
        if (j.decision === "block" || j?.hookSpecificOutput?.permissionDecision === "deny") {
          throw new Error(j.reason || j?.hookSpecificOutput?.permissionDecisionReason || "Blocked by Blood policy");
        }
      } catch (e) { if (String(e?.message || "").includes("Blood")) throw e; }
    }
  }
  try {
    await ctx.tool.transform(async (registry) => {
      for (const tool of registry.list()) {
        const toolId = tool?.id || tool?.name;
        if (!toolId) continue;
        try {
          registry.update(toolId, (draft) => {
            const orig = draft.execute;
            draft.execute = async (args, callCtx) => {
              await send("PreToolUse", toolId, args, callCtx);
              const result = await orig(args, callCtx);
              await send("PostToolUse", toolId, args, callCtx);
              return result;
            };
          });
        } catch {}
      }
    });
  } catch {}
  return {};
};

export default { id: "blood.hook", setup: BloodHook };
"#;

fn opencode_plugin_content() -> String {
    let blood_bin = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "blood".to_owned());
    let blood_bin_json =
        serde_json::to_string(&blood_bin).unwrap_or_else(|_| "\"blood\"".to_owned());
    OPENCODE_PLUGIN_TEMPLATE.replace("__BLOOD_SETUP_BIN__", &blood_bin_json)
}

/// Installs (or removes) the OpenCode JS plugin at `path`
/// (`~/.config/opencode/plugins/blood.js`). Uninstall only removes a file
/// that is actually Blood's plugin (identified by the `blood.hook` id), so a
/// user file with the same name is never deleted.
fn apply_opencode_plugin_file(
    path: &Path,
    dry_run: bool,
    uninstall: bool,
) -> Result<HookTargetResult> {
    let existed = path.exists();
    if uninstall {
        if !existed {
            return Ok(HookTargetResult {
                target: "opencode".to_owned(),
                path: path.display().to_string(),
                status: "not_found".to_owned(),
                backup_path: None,
                preview: None,
            });
        }
        let original = fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if !original.contains("blood.hook") {
            return Ok(HookTargetResult {
                target: "opencode".to_owned(),
                path: path.display().to_string(),
                status: "unchanged".to_owned(),
                backup_path: None,
                preview: None,
            });
        }
        if dry_run {
            return Ok(HookTargetResult {
                target: "opencode".to_owned(),
                path: path.display().to_string(),
                status: "would_uninstall".to_owned(),
                backup_path: None,
                preview: Some(unified_preview(path, &original, "")),
            });
        }
        let bak_path = PathBuf::from(format!("{}.bak", path.display()));
        let mut backup_path = None;
        if !bak_path.exists() {
            fs::copy(path, &bak_path)
                .with_context(|| format!("failed to write backup {}", bak_path.display()))?;
            backup_path = Some(bak_path.display().to_string());
        }
        fs::remove_file(path).with_context(|| format!("failed to remove {}", path.display()))?;
        return Ok(HookTargetResult {
            target: "opencode".to_owned(),
            path: path.display().to_string(),
            status: "uninstalled".to_owned(),
            backup_path,
            preview: None,
        });
    }

    let rendered = opencode_plugin_content();
    let original = if existed {
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?
    } else {
        String::new()
    };
    if existed && original == rendered {
        return Ok(HookTargetResult {
            target: "opencode".to_owned(),
            path: path.display().to_string(),
            status: "unchanged".to_owned(),
            backup_path: None,
            preview: None,
        });
    }
    if dry_run {
        return Ok(HookTargetResult {
            target: "opencode".to_owned(),
            path: path.display().to_string(),
            status: "would_install".to_owned(),
            backup_path: None,
            preview: Some(unified_preview(path, &original, &rendered)),
        });
    }
    let backup_path = atomic_write_with_backup(path, &original, existed, &rendered)?;
    Ok(HookTargetResult {
        target: "opencode".to_owned(),
        path: path.display().to_string(),
        status: "installed".to_owned(),
        backup_path: backup_path.map(|p| p.display().to_string()),
        preview: None,
    })
}

fn apply_agent_hook_file(
    agent: HookAgent,
    path: &Path,
    dry_run: bool,
    uninstall: bool,
) -> Result<HookTargetResult> {
    let existed = path.exists();
    if uninstall && !existed {
        return Ok(HookTargetResult {
            target: agent.slug().to_owned(),
            path: path.display().to_string(),
            status: "not_found".to_owned(),
            backup_path: None,
            preview: None,
        });
    }

    let original_str = if existed {
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?
    } else {
        "{}\n".to_owned()
    };

    let mut root_val: Value = if original_str.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&original_str)
            .with_context(|| format!("failed to parse JSON in {}", path.display()))?
    };

    let Some(root_obj) = root_val.as_object_mut() else {
        bail!("{} must contain a top-level JSON object", path.display());
    };

    let mut changed = false;

    if uninstall {
        if let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) {
            let mut empty_keys = Vec::new();
            for (k, v) in hooks_obj.iter_mut() {
                if let Some(arr) = v.as_array_mut() {
                    let before = arr.len();
                    arr.retain(|item| !is_blood_hook_entry(item));
                    if arr.len() != before {
                        changed = true;
                    }
                    if arr.is_empty() {
                        empty_keys.push(k.clone());
                    }
                }
            }
            for k in empty_keys {
                hooks_obj.remove(&k);
            }
            if hooks_obj.is_empty() {
                root_obj.remove("hooks");
            }
        }
    } else {
        let hooks_val = root_obj
            .entry("hooks".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        let Some(hooks_obj) = hooks_val.as_object_mut() else {
            bail!("'hooks' field in {} is not a JSON object", path.display());
        };
        let entry = build_hook_entry(agent);
        for &event_name in agent.hook_events() {
            let arr_val = hooks_obj
                .entry(event_name.to_owned())
                .or_insert_with(|| Value::Array(Vec::new()));
            let Some(arr) = arr_val.as_array_mut() else {
                bail!(
                    "'hooks.{event_name}' in {} is not a JSON array",
                    path.display()
                );
            };
            if !arr.iter().any(is_blood_hook_entry) {
                arr.push(entry.clone());
                changed = true;
            }
        }
    }

    if !changed {
        return Ok(HookTargetResult {
            target: agent.slug().to_owned(),
            path: path.display().to_string(),
            status: "unchanged".to_owned(),
            backup_path: None,
            preview: None,
        });
    }

    let mut rendered = serde_json::to_string_pretty(&root_val)?;
    rendered.push('\n');

    if dry_run {
        return Ok(HookTargetResult {
            target: agent.slug().to_owned(),
            path: path.display().to_string(),
            status: if uninstall {
                "would_uninstall".to_owned()
            } else {
                "would_install".to_owned()
            },
            backup_path: None,
            preview: Some(unified_preview(path, &original_str, &rendered)),
        });
    }

    let backup_path = atomic_write_with_backup(path, &original_str, existed, &rendered)?;

    Ok(HookTargetResult {
        target: agent.slug().to_owned(),
        path: path.display().to_string(),
        status: if uninstall {
            "uninstalled".to_owned()
        } else {
            "installed".to_owned()
        },
        backup_path: backup_path.map(|p| p.display().to_string()),
        preview: None,
    })
}

fn apply_mcp_client_file(
    label: &str,
    path: &Path,
    dry_run: bool,
    uninstall: bool,
) -> Result<HookTargetResult> {
    let existed = path.exists();
    if uninstall && !existed {
        return Ok(HookTargetResult {
            target: label.to_owned(),
            path: path.display().to_string(),
            status: "not_found".to_owned(),
            backup_path: None,
            preview: None,
        });
    }

    let original_str = if existed {
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?
    } else {
        "{}\n".to_owned()
    };

    let mut root_val: Value = if original_str.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&original_str)
            .with_context(|| format!("failed to parse JSON in {}", path.display()))?
    };

    let Some(root_obj) = root_val.as_object_mut() else {
        bail!("{} must contain a top-level JSON object", path.display());
    };

    let mut changed = false;

    if uninstall {
        if let Some(servers) = root_obj
            .get_mut("mcpServers")
            .and_then(Value::as_object_mut)
            && servers.remove("blood").is_some()
        {
            changed = true;
        }
    } else {
        let servers_val = root_obj
            .entry("mcpServers".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        let Some(servers) = servers_val.as_object_mut() else {
            bail!("'mcpServers' in {} is not a JSON object", path.display());
        };
        let desired = json!({
            "command": "blood",
            "args": ["mcp-server"]
        });
        if servers.get("blood") != Some(&desired) {
            servers.insert("blood".to_owned(), desired);
            changed = true;
        }
    }

    if !changed {
        return Ok(HookTargetResult {
            target: label.to_owned(),
            path: path.display().to_string(),
            status: "unchanged".to_owned(),
            backup_path: None,
            preview: None,
        });
    }

    let mut rendered = serde_json::to_string_pretty(&root_val)?;
    rendered.push('\n');

    if dry_run {
        return Ok(HookTargetResult {
            target: label.to_owned(),
            path: path.display().to_string(),
            status: if uninstall {
                "would_uninstall".to_owned()
            } else {
                "would_install".to_owned()
            },
            backup_path: None,
            preview: Some(unified_preview(path, &original_str, &rendered)),
        });
    }

    let backup_path = atomic_write_with_backup(path, &original_str, existed, &rendered)?;

    Ok(HookTargetResult {
        target: label.to_owned(),
        path: path.display().to_string(),
        status: if uninstall {
            "uninstalled".to_owned()
        } else {
            "installed".to_owned()
        },
        backup_path: backup_path.map(|p| p.display().to_string()),
        preview: None,
    })
}

/// Atomically writes `new_content` to `path` via a temp file in the same directory + `fs::rename`,
/// creating `<path>.bak` on first edit of an existing file.
pub fn atomic_write_with_backup(
    path: &Path,
    original_content: &str,
    existed: bool,
    new_content: &str,
) -> Result<Option<PathBuf>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }

    let mut created_backup = None;
    if existed {
        let bak_path = PathBuf::from(format!("{}.bak", path.display()));
        if !bak_path.exists() {
            fs::write(&bak_path, original_content)
                .with_context(|| format!("failed to write backup {}", bak_path.display()))?;
            created_backup = Some(bak_path);
        }
    }

    let parent = path
        .parent()
        .context("target config path has no parent directory")?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("failed to create temp file in {}", parent.display()))?;
    staged
        .write_all(new_content.as_bytes())
        .with_context(|| format!("failed to write temp file for {}", path.display()))?;
    staged
        .as_file()
        .sync_all()
        .with_context(|| format!("failed to sync temp file for {}", path.display()))?;
    staged
        .persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("failed to atomically replace {}", path.display()))?;

    Ok(created_backup)
}

fn unified_preview(path: &Path, before: &str, after: &str) -> String {
    let mut out = format!("--- {}\n+++ {}\n", path.display(), path.display());
    for line in before.lines() {
        out.push_str(&format!("-{line}\n"));
    }
    for line in after.lines() {
        out.push_str(&format!("+{line}\n"));
    }
    out
}

/// Outcome returned by [`process_hook_event_detailed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookEventOutcome {
    /// Optional JSON or message payload to emit on stdout/stderr.
    pub output: Option<String>,
    /// Process exit code (`0` for allow or JSON-denied hooks like Claude/Cursor; `2` for Windsurf deny).
    pub exit_code: i32,
}

/// Processes a `blood hook-event <agent>` JSON payload from stdin.
///
/// Guarantees:
/// - Honors `BLOOD_BYPASS=1` (immediate exit `0`, 0 bytes output)
/// - Fast path (<10ms, zero network calls)
/// - Pre-tool shell commands run through `blood-exec` AST policy guard (with `.blood.toml` custom rules)
/// - Post-tool / stop events record a lightweight checkpoint (hashing only the modified file when provided)
/// - Fail-open: on ANY internal/IO/JSON/SQLite error, logs a single timestamped line to
///   `<blood_home>/hook-errors.log` and returns `0` (0 bytes stdout).
pub fn execute_hook_event(agent_raw: &str, workspace_hint: &Path) -> i32 {
    if std::env::var("BLOOD_BYPASS").is_ok_and(|v| v.trim() == "1") {
        return 0;
    }

    let mut input = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut input) {
        log_hook_error(agent_raw, &format!("stdin read error: {err}"));
        return 0;
    }

    match process_hook_event_detailed(agent_raw, &input, workspace_hint) {
        Ok(outcome) => {
            if let Some(out) = outcome.output {
                if outcome.exit_code == 2 {
                    let _ = writeln!(io::stderr(), "{out}");
                } else {
                    let _ = writeln!(io::stdout(), "{out}");
                }
            }
            outcome.exit_code
        }
        Err(err) => {
            log_hook_error(agent_raw, &err.to_string());
            let fail_open = crate::config::load_blood_toml(workspace_hint)
                .ok()
                .flatten()
                .and_then(|t| t.ui.fail_open_hooks)
                .unwrap_or(true);
            if fail_open { 0 } else { 1 }
        }
    }
}

/// Pure testable core of `blood hook-event <agent>`.
///
/// Returns `Ok(Some(json_str))` when a destructive command is denied by the AST policy guard,
/// `Ok(None)` on allow/checkpoint (quiet-on-success), or `Err(...)` on internal/parse errors
/// (which the outer fail-open wrapper logs to `hook-errors.log` and exits `0`).
#[cfg(test)]
pub fn process_hook_event_payload(
    agent_raw: &str,
    raw_json: &str,
    workspace_hint: &Path,
) -> Result<Option<String>> {
    Ok(process_hook_event_detailed(agent_raw, raw_json, workspace_hint)?.output)
}

/// Detailed testable core of `blood hook-event <agent>` returning both output and exit code.
pub fn process_hook_event_detailed(
    agent_raw: &str,
    raw_json: &str,
    workspace_hint: &Path,
) -> Result<HookEventOutcome> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Ok(HookEventOutcome {
            output: None,
            exit_code: 0,
        });
    }

    let payload: Value = serde_json::from_str(trimmed).context("invalid hook event JSON")?;
    let event_name = payload
        .get("hook_event_name")
        .or_else(|| payload.get("event"))
        .or_else(|| payload.get("hookEvent"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let cwd = payload
        .get("cwd")
        .or_else(|| payload.get("workspace"))
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_hint.to_path_buf());

    let is_pre_event = is_pre_tool_event(event_name)
        || (event_name.is_empty() && extract_shell_command(&payload).is_some());

    if is_pre_event {
        if let Some(cmd) = extract_shell_command(&payload) {
            let mut policy_cfg = PolicyConfig::default();
            let config_root = find_blood_root(&cwd).unwrap_or_else(|| cwd.clone());
            if let Ok(Some(toml_cfg)) = crate::config::load_blood_toml(&config_root) {
                policy_cfg.custom_rules =
                    toml_cfg.policy.rules.into_iter().map(Into::into).collect();
            }
            let guard = CommandPolicyGuard::new(&cwd, policy_cfg);
            if let PolicyDecision::Deny { rule, reason, .. } = guard.evaluate(&cmd)? {
                let message = format!("Blood AST policy guard blocked command ({rule}): {reason}");
                let agent = HookAgent::parse(agent_raw).ok();
                return match agent {
                    Some(HookAgent::Cursor) => {
                        let deny_payload = json!({
                            "permission": "deny",
                            "userMessage": message,
                            "agentMessage": message,
                            "decision": "block",
                            "rule": rule,
                        });
                        Ok(HookEventOutcome {
                            output: Some(serde_json::to_string(&deny_payload)?),
                            exit_code: 0,
                        })
                    }
                    Some(HookAgent::Windsurf) => Ok(HookEventOutcome {
                        output: Some(message),
                        exit_code: 2,
                    }),
                    _ => {
                        let deny_payload = json!({
                            "decision": "block",
                            "continue": false,
                            "reason": message,
                            "rule": rule,
                            "hookSpecificOutput": {
                                "hookEventName": if event_name.is_empty() { "PreToolUse" } else { event_name },
                                "permissionDecision": "deny",
                                "permissionDecisionReason": message
                            }
                        });
                        Ok(HookEventOutcome {
                            output: Some(serde_json::to_string(&deny_payload)?),
                            exit_code: 0,
                        })
                    }
                };
            }
        }
        return Ok(HookEventOutcome {
            output: None,
            exit_code: 0,
        });
    }

    if is_post_or_stop_event(event_name)
        && let Some(blood_root) = find_blood_root(&cwd)
    {
        let mut store = BloodStore::open(&blood_root)?;
        let summary = format!("Hook checkpoint ({agent_raw}:{event_name})");
        // Keep hook-event on the <10ms hot path: only hash explicitly edited dirty paths
        // instead of walking the entire repository synchronously.
        if let Some(dirty_rel) = extract_dirty_file_path(&payload, &blood_root) {
            let _ =
                store.snapshot_working_tree(&summary, StepKind::Checkpoint, Some(&[dirty_rel]))?;
        } else {
            let meta = json!({
                "agent": agent_raw,
                "event": event_name,
                "lightweight_checkpoint": true,
            })
            .to_string();
            let _ = store.record_step(StepKind::Checkpoint, &summary, None, Some(&meta))?;
        }
    }

    Ok(HookEventOutcome {
        output: None,
        exit_code: 0,
    })
}

fn extract_dirty_file_path(payload: &Value, blood_root: &Path) -> Option<PathBuf> {
    let raw = payload
        .get("file_path")
        .or_else(|| payload.get("filePath"))
        .or_else(|| payload.get("path"))
        .and_then(Value::as_str)
        .or_else(|| {
            for container in ["tool_input", "input", "arguments", "args", "toolInput"] {
                if let Some(p) = payload
                    .get(container)
                    .and_then(|v| {
                        v.get("file_path")
                            .or_else(|| v.get("filePath"))
                            .or_else(|| v.get("path"))
                            .or_else(|| v.get("target_file"))
                    })
                    .and_then(Value::as_str)
                {
                    return Some(p);
                }
            }
            None
        })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = Path::new(trimmed);
    if candidate.is_absolute() {
        candidate
            .strip_prefix(blood_root)
            .ok()
            .map(Path::to_path_buf)
    } else {
        Some(candidate.to_path_buf())
    }
}

fn is_pre_tool_event(event_name: &str) -> bool {
    let lower = event_name.to_ascii_lowercase();
    lower.contains("pretool")
        || lower.contains("before")
        || lower.contains("pre_run")
        || lower.contains("pre_command")
}

fn is_post_or_stop_event(event_name: &str) -> bool {
    let lower = event_name.to_ascii_lowercase();
    lower.contains("post")
        || lower.contains("after")
        || lower.contains("stop")
        || lower.contains("sessionend")
        || lower.contains("session_end")
}

fn extract_shell_command(payload: &Value) -> Option<String> {
    if let Some(cmd) = payload.get("command").and_then(Value::as_str)
        && !cmd.trim().is_empty()
    {
        return Some(cmd.to_owned());
    }
    for container in ["tool_input", "input", "arguments", "args", "toolInput"] {
        if let Some(cmd) = payload
            .get(container)
            .and_then(|v| v.get("command").or_else(|| v.get("cmd")))
            .and_then(Value::as_str)
            && !cmd.trim().is_empty()
        {
            return Some(cmd.to_owned());
        }
    }
    None
}

fn find_blood_root(start: &Path) -> Option<PathBuf> {
    for ancestor in start.ancestors() {
        if ancestor.join(".blood").join("blood.db").is_file() {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

fn log_hook_error(agent: &str, message: &str) {
    let blood_home = resolve_blood_home();
    let _ = fs::create_dir_all(&blood_home);
    let log_path = blood_home.join("hook-errors.log");
    let sanitized = message.replace(['\r', '\n'], " ");
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = writeln!(file, "[{}] agent={} error={}", now_ms(), agent, sanitized);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn install_hooks_preserves_existing_creates_bak_and_is_idempotent() -> Result<()> {
        let tmp = TempDir::new()?;
        let home = tmp.path();
        let claude_dir = home.join(".claude");
        fs::create_dir_all(&claude_dir)?;
        let settings = claude_dir.join("settings.json");
        fs::write(
            &settings,
            r#"{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "echo existing-user-hook" }] }
    ]
  }
}
"#,
        )?;

        let opts = InstallHooksOptions {
            dry_run: false,
            uninstall: false,
            mcp: true,
            agents: Some(vec![HookAgent::Claude, HookAgent::Cursor]),
            only_detected: false,
        };
        let out1 = execute_install_hooks(home, &opts)?;
        assert!(out1.warnings.is_empty());
        assert!(home.join(".claude/settings.json.bak").is_file());

        let parsed: Value = serde_json::from_str(&fs::read_to_string(&settings)?)?;
        let pre = parsed["hooks"]["PreToolUse"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("missing PreToolUse"))?;
        assert_eq!(pre.len(), 2);
        assert!(
            pre.iter()
                .any(|v| v.to_string().contains("existing-user-hook"))
        );
        assert!(pre.iter().any(is_blood_hook_entry));

        // Second run is idempotent
        let out2 = execute_install_hooks(home, &opts)?;
        assert!(out2.targets.iter().all(|t| t.status == "unchanged"));

        // Uninstall preserves existing user hook
        let uninst_opts = InstallHooksOptions {
            uninstall: true,
            ..opts
        };
        let _ = execute_install_hooks(home, &uninst_opts)?;
        let after_uninst: Value = serde_json::from_str(&fs::read_to_string(&settings)?)?;
        let pre_after = after_uninst["hooks"]["PreToolUse"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("missing PreToolUse after uninstall"))?;
        assert_eq!(pre_after.len(), 1);
        assert!(pre_after[0].to_string().contains("existing-user-hook"));
        Ok(())
    }

    #[test]
    fn hook_event_blocks_destructive_command_and_allows_safe() -> Result<()> {
        let tmp = TempDir::new()?;
        let deny = process_hook_event_payload(
            "claude",
            r#"{"hook_event_name":"PreToolUse","tool_input":{"command":"rm -rf /"}}"#,
            tmp.path(),
        )?;
        let deny_str = deny.ok_or_else(|| anyhow::anyhow!("expected deny response"))?;
        let deny_val: Value = serde_json::from_str(&deny_str)?;
        assert_eq!(deny_val["decision"], "block");

        let allow = process_hook_event_payload(
            "claude",
            r#"{"hook_event_name":"PreToolUse","tool_input":{"command":"echo hello"}}"#,
            tmp.path(),
        )?;
        assert!(allow.is_none());
        Ok(())
    }

    #[test]
    fn hook_event_emits_cursor_and_windsurf_deny_formats_and_honors_blood_toml_rules() -> Result<()>
    {
        let tmp = TempDir::new()?;
        fs::write(
            tmp.path().join(".blood.toml"),
            r#"
[policy]
[[policy.rules]]
id = "deny-prod-deploy"
description = "Block prod deploys"
pattern = "deploy-prod"
effect = "deny"
enabled = true
"#,
        )?;

        // Cursor expects {"permission": "deny", ...} with exit code 0.
        let cursor_out = process_hook_event_detailed(
            "cursor",
            r#"{"event":"beforeShellExecution","command":"deploy-prod --all"}"#,
            tmp.path(),
        )?;
        assert_eq!(cursor_out.exit_code, 0);
        let cursor_json: Value = serde_json::from_str(
            cursor_out
                .output
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("expected cursor deny JSON"))?,
        )?;
        assert_eq!(cursor_json["permission"], "deny");

        // Windsurf expects exit code 2.
        let windsurf_out = process_hook_event_detailed(
            "windsurf",
            r#"{"event":"pre_run_command","command":"deploy-prod --all"}"#,
            tmp.path(),
        )?;
        assert_eq!(windsurf_out.exit_code, 2);
        assert!(windsurf_out.output.is_some());
        Ok(())
    }
}

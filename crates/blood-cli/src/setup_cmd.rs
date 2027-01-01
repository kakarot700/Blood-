//! 1-Command `blood setup` orchestrating shell activation, AI agent hooks, MCP clients,
//! embedded agent skill installation, and Git repo pre-commit hook + `.gitignore`.

use crate::agent_hooks::{InstallHooksOptions, atomic_write_with_backup, execute_install_hooks};
use crate::config::ensure_gitignore_has_blood;
use crate::env_detect::{EnvContext, ShellKind};
use crate::hook_cmd::{execute_hook_install, execute_hook_uninstall};
use crate::skill_cmd::execute_skill_install;
use anyhow::{Context, Result};
use blood_verify::resolve_git_root;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

const SHELL_BEGIN_MARKER: &str = "# BEGIN BLOOD ACTIVATE";
const SHELL_END_MARKER: &str = "# END BLOOD ACTIVATE";

/// Options for `blood setup`.
#[derive(Debug, Clone, Default)]
pub struct SetupOptions {
    pub dry_run: bool,
    pub uninstall: bool,
    pub no_shell: bool,
    pub no_mcp: bool,
    pub no_git_hook: bool,
    pub no_skill: bool,
}

/// Summary of a single setup step.
#[derive(Debug, Clone, Serialize)]
pub struct SetupStepReport {
    pub component: String,
    pub status: String,
    pub details: String,
}

/// Structured output emitted by `blood setup`.
#[derive(Debug, Clone, Serialize)]
pub struct SetupOutput {
    pub action: &'static str,
    pub dry_run: bool,
    pub steps: Vec<SetupStepReport>,
    pub warnings: Vec<String>,
}

/// Executes 1-command `blood setup` (or `blood setup --uninstall`).
///
/// Follows warn-and-continue semantics so a single read-only or unavailable target
/// never aborts the remaining setup steps.
pub fn execute_setup(
    workspace_dir: &Path,
    home_dir: &Path,
    env_ctx: &EnvContext,
    opts: &SetupOptions,
) -> Result<SetupOutput> {
    let mut steps = Vec::new();
    let mut warnings = Vec::new();

    // 1. Active shell(s)
    if !opts.no_shell {
        let rc_targets = discover_shell_rc_files(home_dir, env_ctx.shell);
        if rc_targets.is_empty() {
            steps.push(SetupStepReport {
                component: "shell".to_owned(),
                status: "skipped".to_owned(),
                details: "no supported shell rc file detected".to_owned(),
            });
        } else {
            for (shell_name, rc_path, init_line) in rc_targets {
                match apply_shell_rc(&rc_path, init_line, opts.dry_run, opts.uninstall) {
                    Ok(status) => steps.push(SetupStepReport {
                        component: format!("shell:{shell_name}"),
                        status,
                        details: rc_path.display().to_string(),
                    }),
                    Err(err) => {
                        warnings.push(format!("shell:{shell_name} ({}): {err}", rc_path.display()))
                    }
                }
            }
        }
    }

    // 2 & 3. Detected AI agents + MCP clients
    let hook_opts = InstallHooksOptions {
        dry_run: opts.dry_run,
        uninstall: opts.uninstall,
        mcp: !opts.no_mcp,
        agents: None,
        only_detected: true,
    };
    match execute_install_hooks(home_dir, &hook_opts) {
        Ok(hook_out) => {
            warnings.extend(hook_out.warnings);
            if hook_out.targets.is_empty() {
                steps.push(SetupStepReport {
                    component: "agent_hooks".to_owned(),
                    status: "skipped".to_owned(),
                    details: "no AI agent config directories detected (use `blood install-hooks` to force all 7)".to_owned(),
                });
            } else {
                for t in hook_out.targets {
                    let component = if t.target.starts_with("mcp:") {
                        t.target
                    } else {
                        format!("hook:{}", t.target)
                    };
                    steps.push(SetupStepReport {
                        component,
                        status: t.status,
                        details: t.path,
                    });
                }
            }
        }
        Err(err) => warnings.push(format!("agent_hooks: {err}")),
    }

    // 4. Embedded agent skill
    if !opts.no_skill {
        match execute_skill_install(home_dir, None, opts.dry_run, opts.uninstall) {
            Ok(skill_out) => {
                warnings.extend(skill_out.warnings);
                for t in skill_out.targets {
                    steps.push(SetupStepReport {
                        component: format!("skill:{}", t.agent),
                        status: t.status,
                        details: t.path,
                    });
                }
            }
            Err(err) => warnings.push(format!("skill: {err}")),
        }
    }

    // 5. Current git repo pre-commit hook + .gitignore
    if !opts.no_git_hook {
        match resolve_git_root(workspace_dir) {
            Ok(git_root) => {
                if opts.dry_run {
                    steps.push(SetupStepReport {
                        component: "git_hook".to_owned(),
                        status: if opts.uninstall {
                            "would_uninstall".to_owned()
                        } else {
                            "would_install".to_owned()
                        },
                        details: format!("pre-commit hook in {}", git_root.display()),
                    });
                } else if opts.uninstall {
                    match execute_hook_uninstall(&git_root) {
                        Ok(res) => steps.push(SetupStepReport {
                            component: "git_hook".to_owned(),
                            status: if res.modified {
                                "uninstalled".to_owned()
                            } else {
                                "unchanged".to_owned()
                            },
                            details: res.hook_path,
                        }),
                        Err(err) => warnings.push(format!("git_hook: {err}")),
                    }
                } else {
                    match execute_hook_install(&git_root, false) {
                        Ok(res) => steps.push(SetupStepReport {
                            component: "git_hook".to_owned(),
                            status: "installed".to_owned(),
                            details: res.hook_path,
                        }),
                        Err(err) => warnings.push(format!("git_hook: {err}")),
                    }
                    match ensure_gitignore_has_blood(&git_root) {
                        Ok(modified) => steps.push(SetupStepReport {
                            component: "gitignore".to_owned(),
                            status: if modified {
                                "updated".to_owned()
                            } else {
                                "unchanged".to_owned()
                            },
                            details: git_root.join(".gitignore").display().to_string(),
                        }),
                        Err(err) => warnings.push(format!("gitignore: {err}")),
                    }
                }
            }
            Err(_) => {
                steps.push(SetupStepReport {
                    component: "git_hook".to_owned(),
                    status: "skipped".to_owned(),
                    details: "current directory is not inside a git repository".to_owned(),
                });
            }
        }
    }

    Ok(SetupOutput {
        action: if opts.uninstall { "uninstall" } else { "setup" },
        dry_run: opts.dry_run,
        steps,
        warnings,
    })
}

fn discover_shell_rc_files(
    home_dir: &Path,
    active_shell: Option<ShellKind>,
) -> Vec<(&'static str, PathBuf, &'static str)> {
    let candidates: [(&str, PathBuf, &str, ShellKind); 3] = [
        (
            "zsh",
            home_dir.join(".zshrc"),
            "eval \"$(blood activate zsh)\"",
            ShellKind::Zsh,
        ),
        (
            "bash",
            home_dir.join(".bashrc"),
            "eval \"$(blood activate bash)\"",
            ShellKind::Bash,
        ),
        (
            "fish",
            home_dir.join(".config").join("fish").join("config.fish"),
            "blood activate fish | source",
            ShellKind::Fish,
        ),
    ];

    let mut found = Vec::new();
    for (name, path, init_line, kind) in candidates {
        if path.exists() || active_shell == Some(kind) {
            found.push((name, path, init_line));
        }
    }
    found
}

fn apply_shell_rc(path: &Path, init_line: &str, dry_run: bool, uninstall: bool) -> Result<String> {
    let existed = path.exists();
    if uninstall && !existed {
        return Ok("not_found".to_owned());
    }

    let original = if existed {
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?
    } else {
        String::new()
    };

    let block = format!("{SHELL_BEGIN_MARKER}\n{init_line}\n{SHELL_END_MARKER}");

    if uninstall {
        if !original.contains(SHELL_BEGIN_MARKER) || !original.contains(SHELL_END_MARKER) {
            return Ok("unchanged".to_owned());
        }
        let stripped = strip_shell_block(&original);
        if dry_run {
            return Ok("would_uninstall".to_owned());
        }
        let _ = atomic_write_with_backup(path, &original, existed, &stripped)?;
        return Ok("uninstalled".to_owned());
    }

    if original.contains(SHELL_BEGIN_MARKER) && original.contains(SHELL_END_MARKER) {
        return Ok("unchanged".to_owned());
    }

    let mut updated = original.clone();
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    if !updated.is_empty() {
        updated.push('\n');
    }
    updated.push_str(&block);
    updated.push('\n');

    if dry_run {
        return Ok("would_install".to_owned());
    }

    let _ = atomic_write_with_backup(path, &original, existed, &updated)?;
    Ok("installed".to_owned())
}

fn strip_shell_block(content: &str) -> String {
    let mut out = Vec::new();
    let mut in_block = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == SHELL_BEGIN_MARKER {
            in_block = true;
            continue;
        }
        if trimmed == SHELL_END_MARKER {
            in_block = false;
            continue;
        }
        if !in_block {
            out.push(line);
        }
    }
    let mut joined = out.join("\n");
    while joined.ends_with("\n\n") {
        let _ = joined.pop();
    }
    if !joined.is_empty() && !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn setup_dry_run_install_and_uninstall_preserve_existing() -> Result<()> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        fs::create_dir_all(home.join(".claude"))?;
        fs::create_dir_all(&work)?;
        let zshrc = home.join(".zshrc");
        fs::write(&zshrc, "export PATH=\"$HOME/bin:$PATH\"\n")?;

        let env_ctx = EnvContext::detect_from(
            |k| match k {
                "ZSH_VERSION" => Some("5.9".to_owned()),
                _ => None,
            },
            false,
            false,
            false,
            None,
        );

        let dry = execute_setup(
            &work,
            &home,
            &env_ctx,
            &SetupOptions {
                dry_run: true,
                ..SetupOptions::default()
            },
        )?;
        assert!(dry.warnings.is_empty());
        assert!(!fs::read_to_string(&zshrc)?.contains(SHELL_BEGIN_MARKER));

        let applied = execute_setup(&work, &home, &env_ctx, &SetupOptions::default())?;
        assert!(applied.warnings.is_empty());
        let zsh_after = fs::read_to_string(&zshrc)?;
        assert!(zsh_after.contains("blood activate zsh"));
        assert!(zsh_after.contains("export PATH"));
        assert!(home.join(".claude/settings.json").is_file());
        assert!(home.join(".claude/skills/blood/SKILL.md").is_file());

        let uninst = execute_setup(
            &work,
            &home,
            &env_ctx,
            &SetupOptions {
                uninstall: true,
                ..SetupOptions::default()
            },
        )?;
        assert!(uninst.warnings.is_empty());
        let zsh_reverted = fs::read_to_string(&zshrc)?;
        assert!(!zsh_reverted.contains(SHELL_BEGIN_MARKER));
        assert!(zsh_reverted.contains("export PATH"));
        Ok(())
    }

    #[test]
    fn setup_registers_and_uninstalls_mcp_for_all_seven_detected_agents() -> Result<()> {
        let tmp = TempDir::new()?;
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work)?;
        for rel in [
            ".claude",
            ".cursor",
            ".codex",
            ".config/opencode",
            ".codeium/windsurf",
            ".gemini",
            ".copilot",
        ] {
            fs::create_dir_all(home.join(rel))?;
        }

        let env_ctx = EnvContext::detect_from(|_| None, false, false, false, None);
        let opts = SetupOptions {
            no_shell: true,
            no_git_hook: true,
            no_skill: true,
            ..SetupOptions::default()
        };

        let applied = execute_setup(&work, &home, &env_ctx, &opts)?;
        assert!(
            applied.warnings.is_empty(),
            "warnings: {:?}",
            applied.warnings
        );
        for mcp_component in [
            "mcp:claude",
            "mcp:cursor",
            "mcp:codex",
            "mcp:opencode",
            "mcp:windsurf",
            "mcp:gemini",
            "mcp:copilot",
        ] {
            assert!(
                applied
                    .steps
                    .iter()
                    .any(|s| s.component == mcp_component && s.status == "installed"),
                "expected installed step for {mcp_component}, got: {:?}",
                applied.steps
            );
        }

        let uninst = execute_setup(
            &work,
            &home,
            &env_ctx,
            &SetupOptions {
                uninstall: true,
                ..opts
            },
        )?;
        assert!(uninst.warnings.is_empty());
        for mcp_component in [
            "mcp:claude",
            "mcp:cursor",
            "mcp:codex",
            "mcp:opencode",
            "mcp:windsurf",
            "mcp:gemini",
            "mcp:copilot",
        ] {
            assert!(
                uninst
                    .steps
                    .iter()
                    .any(|s| s.component == mcp_component && s.status == "uninstalled"),
                "expected uninstalled step for {mcp_component}, got: {:?}",
                uninst.steps
            );
        }
        Ok(())
    }
}

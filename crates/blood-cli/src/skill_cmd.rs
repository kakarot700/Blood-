//! Embedded agent skill installer (`blood skill install`).
//!
//! Embeds `skills/blood/SKILL.md` via `include_str!` and installs it into detected
//! AI agent skill directories (or an explicit `--dir` override for testing).

use anyhow::{Context, Result};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

/// Embedded `agentskills`-spec `SKILL.md` stored at `skills/blood/SKILL.md`.
pub const EMBEDDED_SKILL_MD: &str = include_str!("../../../skills/blood/SKILL.md");

/// Action taken for a single skill target path.
#[derive(Debug, Clone, Serialize)]
pub struct SkillTargetReport {
    pub agent: String,
    pub path: String,
    pub status: String,
}

/// Structured output for `blood skill install`.
#[derive(Debug, Clone, Serialize)]
pub struct SkillInstallOutput {
    pub action: &'static str,
    pub dry_run: bool,
    pub targets: Vec<SkillTargetReport>,
    pub warnings: Vec<String>,
}

/// Agent skill directory definitions relative to the user's home directory.
const AGENT_SKILL_DIRS: &[(&str, &str, &str)] = &[
    ("claude", ".claude", ".claude/skills/blood/SKILL.md"),
    ("cursor", ".cursor", ".cursor/skills/blood/SKILL.md"),
    ("codex", ".codex", ".codex/skills/blood/SKILL.md"),
    (
        "opencode",
        ".config/opencode",
        ".config/opencode/skills/blood/SKILL.md",
    ),
    (
        "windsurf",
        ".codeium/windsurf",
        ".codeium/windsurf/skills/blood/SKILL.md",
    ),
    ("gemini", ".gemini", ".gemini/skills/blood/SKILL.md"),
    ("copilot", ".copilot", ".copilot/skills/blood/SKILL.md"),
];

/// Resolves the user home directory (respecting `HOME` / `USERPROFILE`).
#[must_use]
pub fn resolve_home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Installs or uninstalls the embedded `SKILL.md` into detected agent skill directories,
/// or into `override_dir/blood/SKILL.md` when `override_dir` is provided.
pub fn execute_skill_install(
    home_dir: &Path,
    override_dir: Option<&Path>,
    dry_run: bool,
    uninstall: bool,
) -> Result<SkillInstallOutput> {
    let mut targets = Vec::new();
    let mut warnings = Vec::new();

    let planned: Vec<(String, PathBuf)> = if let Some(dir) = override_dir {
        vec![("custom".to_owned(), dir.join("blood").join("SKILL.md"))]
    } else {
        let mut detected = Vec::new();
        for &(agent, marker_dir, skill_rel) in AGENT_SKILL_DIRS {
            if home_dir.join(marker_dir).is_dir() {
                detected.push((agent.to_owned(), home_dir.join(skill_rel)));
            }
        }
        // If no agent config directory exists yet, fall back to `~/.agents/skills/blood/SKILL.md`
        // (standard cross-agent skill directory) when installing, or report empty on uninstall.
        if detected.is_empty() && !uninstall {
            detected.push((
                "default".to_owned(),
                home_dir
                    .join(".agents")
                    .join("skills")
                    .join("blood")
                    .join("SKILL.md"),
            ));
        }
        detected
    };

    for (agent, skill_path) in planned {
        if uninstall {
            if !skill_path.exists() {
                targets.push(SkillTargetReport {
                    agent,
                    path: skill_path.display().to_string(),
                    status: "not_found".to_owned(),
                });
                continue;
            }
            if dry_run {
                targets.push(SkillTargetReport {
                    agent,
                    path: skill_path.display().to_string(),
                    status: "would_remove".to_owned(),
                });
                continue;
            }
            match fs::remove_file(&skill_path) {
                Ok(()) => {
                    if let Some(parent) = skill_path.parent() {
                        let _ = fs::remove_dir(parent);
                    }
                    targets.push(SkillTargetReport {
                        agent,
                        path: skill_path.display().to_string(),
                        status: "removed".to_owned(),
                    });
                }
                Err(err) => {
                    warnings.push(format!("failed to remove {}: {err}", skill_path.display()));
                }
            }
            continue;
        }

        let already_up_to_date = fs::read_to_string(&skill_path)
            .ok()
            .is_some_and(|existing| existing == EMBEDDED_SKILL_MD);
        if already_up_to_date {
            targets.push(SkillTargetReport {
                agent,
                path: skill_path.display().to_string(),
                status: "unchanged".to_owned(),
            });
            continue;
        }

        if dry_run {
            targets.push(SkillTargetReport {
                agent,
                path: skill_path.display().to_string(),
                status: "would_install".to_owned(),
            });
            continue;
        }

        if let Some(parent) = skill_path.parent()
            && let Err(err) = fs::create_dir_all(parent)
        {
            warnings.push(format!("failed to create {}: {err}", parent.display()));
            continue;
        }

        match atomic_write_text(&skill_path, EMBEDDED_SKILL_MD) {
            Ok(()) => targets.push(SkillTargetReport {
                agent,
                path: skill_path.display().to_string(),
                status: "installed".to_owned(),
            }),
            Err(err) => warnings.push(format!("failed to write {}: {err}", skill_path.display())),
        }
    }

    Ok(SkillInstallOutput {
        action: if uninstall { "uninstall" } else { "install" },
        dry_run,
        targets,
        warnings,
    })
}

fn atomic_write_text(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .context("skill target path has no parent directory")?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("failed to create temp file in {}", parent.display()))?;
    staged
        .write_all(content.as_bytes())
        .with_context(|| format!("failed to write temp file for {}", path.display()))?;
    staged
        .as_file()
        .sync_all()
        .with_context(|| format!("failed to sync temp file for {}", path.display()))?;
    staged
        .persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("failed to atomically replace {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn skill_install_dry_run_and_uninstall() -> Result<()> {
        let tmp = TempDir::new()?;
        let target_dir = tmp.path().join("custom_skills");

        let dry = execute_skill_install(tmp.path(), Some(&target_dir), true, false)?;
        assert_eq!(dry.targets.len(), 1);
        assert_eq!(dry.targets[0].status, "would_install");
        assert!(!target_dir.join("blood").join("SKILL.md").exists());

        let inst = execute_skill_install(tmp.path(), Some(&target_dir), false, false)?;
        assert_eq!(inst.targets[0].status, "installed");
        let content = fs::read_to_string(target_dir.join("blood").join("SKILL.md"))?;
        assert!(content.contains("blood verify"));

        // Idempotent second run
        let inst2 = execute_skill_install(tmp.path(), Some(&target_dir), false, false)?;
        assert_eq!(inst2.targets[0].status, "unchanged");

        // Uninstall
        let uninst = execute_skill_install(tmp.path(), Some(&target_dir), false, true)?;
        assert_eq!(uninst.targets[0].status, "removed");
        assert!(!target_dir.join("blood").join("SKILL.md").exists());
        Ok(())
    }
}

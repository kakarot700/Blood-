//! Managed Git `pre-commit` hook installation and removal (`blood hook install|uninstall`).

use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Opening marker for the Blood-managed section inside `.git/hooks/pre-commit`.
pub const BEGIN_MARKER: &str = "# BEGIN BLOOD MANAGED HOOK";

/// Closing marker for the Blood-managed section inside `.git/hooks/pre-commit`.
pub const END_MARKER: &str = "# END BLOOD MANAGED HOOK";

/// Generates the managed hook block executed on `git commit`, preferring `blood` on `PATH`
/// and falling back to the resolved executable path when `PATH` is minimal (e.g. GUI Git clients).
fn build_managed_block() -> String {
    let exe_fallback = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(str::to_owned))
        .filter(|s| !s.is_empty());

    match exe_fallback {
        Some(exe) => {
            let escaped = exe.replace('\'', "'\\''");
            format!(
                "{BEGIN_MARKER}\n\
if command -v blood >/dev/null 2>&1; then\n\
  blood verify --staged\n\
elif [ -x '{escaped}' ]; then\n\
  '{escaped}' verify --staged\n\
else\n\
  echo \"blood: binary not found in PATH\" >&2\n\
  exit 1\n\
fi\n\
{END_MARKER}"
            )
        }
        None => format!("{BEGIN_MARKER}\nblood verify --staged\n{END_MARKER}"),
    }
}

/// Returns `true` if `content` has no shebang or uses a POSIX-compatible shell shebang.
fn is_posix_shell_hook(content: &str) -> bool {
    let Some(first_line) = content.lines().next() else {
        return true;
    };
    let trimmed = first_line.trim();
    let Some(shebang) = trimmed.strip_prefix("#!") else {
        return true;
    };
    let parts: Vec<&str> = shebang.split_whitespace().collect();
    let Some(interp) = parts.first() else {
        return true;
    };
    let base = Path::new(interp)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(interp);
    let actual = if base == "env" {
        parts
            .iter()
            .skip(1)
            .find(|tok| !tok.starts_with('-'))
            .copied()
            .unwrap_or("")
    } else {
        base
    };
    matches!(actual, "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh")
}

/// Structured output emitted by `blood hook install` and `blood hook uninstall`.
#[derive(Debug, Serialize)]
pub struct HookOutput {
    pub action: &'static str,
    pub hook_path: String,
    pub modified: bool,
    pub preserved_existing: bool,
    pub details: String,
}

/// Resolves the Git hooks directory for `dir` using `git rev-parse --git-path hooks`
/// so both standard repositories and Git worktrees are handled accurately.
pub fn resolve_hooks_dir(dir: &Path) -> Result<PathBuf> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--git-path", "hooks"])
        .output()
        .context("failed to execute `git rev-parse --git-path hooks`")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        bail!(
            "not a git repository at {} (`git rev-parse --git-path hooks` failed: {stderr})",
            dir.display()
        );
    }

    let raw = String::from_utf8(output.stdout)
        .context("git hooks path is not valid UTF-8")?
        .trim()
        .to_owned();

    // Some CI/sandbox environments set global `core.hooksPath = /dev/null` to disable hooks;
    // fall back to `<git-common-dir>/hooks` (which also works for Git worktrees).
    if raw == "/dev/null" || raw.eq_ignore_ascii_case("nul") {
        let common_out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["rev-parse", "--git-common-dir"])
            .output()
            .context("failed to execute `git rev-parse --git-common-dir`")?;
        if !common_out.status.success() {
            let stderr = String::from_utf8_lossy(&common_out.stderr)
                .trim()
                .to_owned();
            bail!("failed to resolve git common dir: {stderr}");
        }
        let common_raw = String::from_utf8(common_out.stdout)
            .context("git common dir path is not valid UTF-8")?
            .trim()
            .to_owned();
        let common_path = PathBuf::from(&common_raw);
        let resolved_common = if common_path.is_absolute() {
            common_path
        } else {
            dir.join(common_path)
        };
        return Ok(resolved_common.join("hooks"));
    }

    let hooks_path = PathBuf::from(&raw);
    if hooks_path.is_absolute() {
        Ok(hooks_path)
    } else {
        Ok(dir.join(hooks_path))
    }
}

/// Installs (or updates) the managed Blood `pre-commit` hook.
pub fn execute_hook_install(dir: &Path, force: bool) -> Result<HookOutput> {
    let hooks_dir = resolve_hooks_dir(dir)?;
    fs::create_dir_all(&hooks_dir)
        .with_context(|| format!("failed to create hooks directory {}", hooks_dir.display()))?;

    let hook_path = hooks_dir.join("pre-commit");
    let mut preserved_existing = false;
    let managed_block = build_managed_block();

    let new_content = if !hook_path.exists() || force {
        format!("#!/bin/sh\nset -e\n\n{managed_block}\n")
    } else {
        let existing = fs::read_to_string(&hook_path)
            .with_context(|| format!("failed to read {}", hook_path.display()))?;
        if !is_posix_shell_hook(&existing) {
            bail!(
                "existing pre-commit hook at {} uses a non-POSIX interpreter (shebang); \
                 refusing to append POSIX shell syntax (pass --force to replace or invoke `blood verify --staged` from your existing hook)",
                hook_path.display()
            );
        }
        if let Some(replaced) = replace_managed_block(&existing, &managed_block) {
            preserved_existing = has_non_blood_content(&strip_managed_block(&existing));
            replaced
        } else {
            preserved_existing = true;
            let mut updated = existing;
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            if !updated.is_empty() {
                updated.push('\n');
            }
            updated.push_str(&managed_block);
            updated.push('\n');
            updated
        }
    };

    fs::write(&hook_path, new_content)
        .with_context(|| format!("failed to write {}", hook_path.display()))?;
    set_executable(&hook_path)?;

    let details = if force {
        "installed managed pre-commit hook (overwrote existing hook with --force)".to_owned()
    } else if preserved_existing {
        "installed managed pre-commit hook while preserving existing hook content".to_owned()
    } else {
        "installed managed pre-commit hook".to_owned()
    };

    Ok(HookOutput {
        action: "install",
        hook_path: hook_path.display().to_string(),
        modified: true,
        preserved_existing,
        details,
    })
}

/// Uninstalls only the Blood-managed block from `pre-commit` (or deletes the file if nothing
/// else remains).
pub fn execute_hook_uninstall(dir: &Path) -> Result<HookOutput> {
    let hooks_dir = resolve_hooks_dir(dir)?;
    let hook_path = hooks_dir.join("pre-commit");

    if !hook_path.exists() {
        return Ok(HookOutput {
            action: "uninstall",
            hook_path: hook_path.display().to_string(),
            modified: false,
            preserved_existing: false,
            details: "pre-commit hook does not exist".to_owned(),
        });
    }

    let existing = fs::read_to_string(&hook_path)
        .with_context(|| format!("failed to read {}", hook_path.display()))?;

    if !existing.contains(BEGIN_MARKER) || !existing.contains(END_MARKER) {
        return Ok(HookOutput {
            action: "uninstall",
            hook_path: hook_path.display().to_string(),
            modified: false,
            preserved_existing: true,
            details: "no Blood-managed hook block found; left existing hook untouched".to_owned(),
        });
    }

    let stripped = strip_managed_block(&existing);
    if has_non_blood_content(&stripped) {
        fs::write(&hook_path, &stripped)
            .with_context(|| format!("failed to update {}", hook_path.display()))?;
        Ok(HookOutput {
            action: "uninstall",
            hook_path: hook_path.display().to_string(),
            modified: true,
            preserved_existing: true,
            details: "removed Blood-managed block and preserved existing hook content".to_owned(),
        })
    } else {
        fs::remove_file(&hook_path)
            .with_context(|| format!("failed to remove {}", hook_path.display()))?;
        Ok(HookOutput {
            action: "uninstall",
            hook_path: hook_path.display().to_string(),
            modified: true,
            preserved_existing: false,
            details: "removed Blood-managed pre-commit hook file".to_owned(),
        })
    }
}

fn replace_managed_block(content: &str, managed_block: &str) -> Option<String> {
    let start = content.find(BEGIN_MARKER)?;
    let end_marker_start = content[start..].find(END_MARKER)? + start;
    let end = end_marker_start + END_MARKER.len();
    let mut out = String::with_capacity(content.len());
    out.push_str(&content[..start]);
    out.push_str(managed_block);
    out.push_str(&content[end..]);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Some(out)
}

fn strip_managed_block(content: &str) -> String {
    let mut out_lines: Vec<&str> = Vec::new();
    let mut in_block = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == BEGIN_MARKER {
            in_block = true;
            continue;
        }
        if trimmed == END_MARKER {
            in_block = false;
            continue;
        }
        if !in_block {
            out_lines.push(line);
        }
    }
    let mut joined = out_lines.join("\n");
    while joined.ends_with("\n\n") {
        let _ = joined.pop();
    }
    if !joined.is_empty() && !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn has_non_blood_content(content: &str) -> bool {
    content.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty() && !trimmed.starts_with("#!") && trimmed != "set -e"
    })
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = fs::Permissions::from_mode(0o755);
    fs::set_permissions(path, perms)
        .with_context(|| format!("failed to chmod 0755 {}", path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_shebang_check_rejects_python_and_node_hooks() {
        assert!(is_posix_shell_hook("#!/bin/sh\necho ok\n"));
        assert!(is_posix_shell_hook("#!/usr/bin/env bash\necho ok\n"));
        assert!(!is_posix_shell_hook("#!/usr/bin/env python3\nimport sys\n"));
        assert!(!is_posix_shell_hook(
            "#!/usr/bin/env node\nconsole.log(1)\n"
        ));
    }
}

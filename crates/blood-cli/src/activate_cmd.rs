//! Zero-latency shell wrapper activation (`blood activate zsh|bash|fish`).
//!
//! Generates shell wrapper functions for `claude`, `codex`, `opencode`, and `aider`
//! with immediate passthrough on `BLOOD_BYPASS=1` or `__BLOOD_ACTIVE=1` (recursion guard).

use clap::ValueEnum;

/// Supported shells for `blood activate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ActivateShell {
    Zsh,
    Bash,
    Fish,
}

impl ActivateShell {
    /// Returns the lowercase shell name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zsh => "zsh",
            Self::Bash => "bash",
            Self::Fish => "fish",
        }
    }
}

/// Wrapped coding agent CLIs.
pub const WRAPPED_TOOLS: &[&str] = &["claude", "codex", "opencode", "aider"];

/// Renders the zero-latency shell activation script for `shell`.
#[must_use]
pub fn render_activate_script(shell: ActivateShell) -> String {
    match shell {
        ActivateShell::Zsh | ActivateShell::Bash => render_posix_script(shell.as_str()),
        ActivateShell::Fish => render_fish_script(),
    }
}

fn render_posix_script(shell_name: &str) -> String {
    let mut out = format!(
        "# blood shell activation ({shell_name})\n\
         # Zero-latency wrappers with BLOOD_BYPASS=1 and __BLOOD_ACTIVE=1 recursion guard.\n\n\
         __blood_has_workspace() {{\n\
         \x20 _blood_dir=\"$PWD\"\n\
         \x20 while [ -n \"$_blood_dir\" ]; do\n\
         \x20   if [ -f \"$_blood_dir/.blood/blood.db\" ]; then\n\
         \x20     return 0\n\
         \x20   fi\n\
         \x20   [ \"$_blood_dir\" = \"/\" ] && break\n\
         \x20   _blood_dir=\"$(dirname \"$_blood_dir\")\"\n\
         \x20 done\n\
         \x20 return 1\n\
         }}\n\n"
    );
    for tool in WRAPPED_TOOLS {
        out.push_str(&format!(
            "{tool}() {{\n\
             \x20 if [ \"${{BLOOD_BYPASS:-0}}\" = \"1\" ] || [ \"${{__BLOOD_ACTIVE:-0}}\" = \"1\" ]; then\n\
             \x20   command {tool} \"$@\"\n\
             \x20   return $?\n\
             \x20 fi\n\
             \x20 if command -v blood >/dev/null 2>&1 && __blood_has_workspace; then\n\
             \x20   __BLOOD_ACTIVE=1 blood run -- {tool} \"$@\"\n\
             \x20 else\n\
             \x20   __BLOOD_ACTIVE=1 command {tool} \"$@\"\n\
             \x20 fi\n\
             }}\n\n"
        ));
    }
    out
}

fn render_fish_script() -> String {
    let mut out = String::from(
        "# blood shell activation (fish)\n\
         # Zero-latency wrappers with BLOOD_BYPASS=1 and __BLOOD_ACTIVE=1 recursion guard.\n\n\
         function __blood_has_workspace\n\
         \x20 set -l _blood_dir (pwd)\n\
         \x20 while test -n \"$_blood_dir\"\n\
         \x20   if test -f \"$_blood_dir/.blood/blood.db\"\n\
         \x20     return 0\n\
         \x20   end\n\
         \x20   if test \"$_blood_dir\" = \"/\"\n\
         \x20     break\n\
         \x20   end\n\
         \x20   set _blood_dir (dirname \"$_blood_dir\")\n\
         \x20 end\n\
         \x20 return 1\n\
         end\n\n",
    );
    for tool in WRAPPED_TOOLS {
        out.push_str(&format!(
            "function {tool} --wraps={tool}\n\
             \x20 if test \"$BLOOD_BYPASS\" = \"1\"; or test \"$__BLOOD_ACTIVE\" = \"1\"\n\
             \x20   command {tool} $argv\n\
             \x20   return $status\n\
             \x20 end\n\
             \x20 if type -q blood; and __blood_has_workspace\n\
             \x20   env __BLOOD_ACTIVE=1 blood run -- {tool} $argv\n\
             \x20 else\n\
             \x20   env __BLOOD_ACTIVE=1 command {tool} $argv\n\
             \x20 end\n\
             end\n\n"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_shells_with_guards_and_tools() {
        for shell in [ActivateShell::Zsh, ActivateShell::Bash, ActivateShell::Fish] {
            let script = render_activate_script(shell);
            assert!(script.contains("BLOOD_BYPASS"));
            assert!(script.contains("__BLOOD_ACTIVE"));
            for tool in WRAPPED_TOOLS {
                assert!(script.contains(tool), "missing {tool} in {shell:?}");
            }
        }
        assert!(render_activate_script(ActivateShell::Fish).contains("function claude"));
        assert!(render_activate_script(ActivateShell::Zsh).contains("claude()"));
        assert!(render_activate_script(ActivateShell::Bash).contains("claude()"));
    }
}

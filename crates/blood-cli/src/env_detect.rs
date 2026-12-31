//! Pure, unit-testable adaptive environment, terminal, CI, AI agent, IDE, color,
//! shell, and interactive confirmation detection for `blood-cli`.
//!
//! Uses zero external crates beyond `std::io::IsTerminal` and workspace `crossterm`.
//! Raw environment variable values are never logged or retained in [`EnvContext`].

use clap::ValueEnum;
use serde::Serialize;
use std::io::{BufRead, IsTerminal, Write};

/// Detected CI/CD environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CiKind {
    GitHubActions,
    GitLab,
    Buildkite,
    CircleCi,
    AzurePipelines,
    Jenkins,
    Generic,
}

/// Conservatively detected AI coding agent harness.
///
/// Raw environment values are never stored or logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    ClaudeCode,
    Codex,
    GeminiCli,
    OpenCode,
    Copilot,
    Cursor,
    Cline,
    RooCode,
    Goose,
    Antigravity,
    Amp,
    Augment,
    Kiro,
    Trae,
    QwenCode,
    Generic,
}

/// Detected IDE integrated terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IdeKind {
    Cursor,
    Windsurf,
    VsCode,
    Zed,
    JetBrains,
}

/// CLI / config color preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ColorChoice {
    #[default]
    Auto,
    Always,
    Never,
}

/// Resolved color rendering mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ColorMode {
    On,
    Off,
}

/// Detected active shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellKind {
    Zsh,
    Bash,
    Fish,
    Nushell,
    PowerShell,
    Sh,
}

/// 4-state interactive confirmation outcome.
///
/// EOF or empty input is always [`Confirmation::Unanswered`], never [`Confirmation::Yes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    Yes,
    No,
    Unanswered,
    Unavailable,
}

/// Pure, immutable snapshot of the detected terminal and execution environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvContext {
    pub is_stdin_tty: bool,
    pub is_stdout_tty: bool,
    pub is_stderr_tty: bool,
    pub ci: Option<CiKind>,
    pub agent: Option<AgentKind>,
    pub ide: Option<IdeKind>,
    pub color: ColorMode,
    pub use_unicode: bool,
    pub osc8_hyperlinks: bool,
    pub shell: Option<ShellKind>,
    pub term_width: u16,
    pub quiet_env: bool,
    pub bypass: bool,
    /// Preserved signal flags for re-evaluating color policy when CLI/config overrides arrive.
    #[serde(skip)]
    color_force_env: bool,
    #[serde(skip)]
    color_disable_env: bool,
    #[serde(skip)]
    color_soft_disable_env: bool,
    #[serde(skip)]
    osc8_terminal_supported: bool,
}

impl EnvContext {
    /// Detects the current process environment using `std::env::var`, `std::io::IsTerminal`,
    /// and `crossterm::terminal::size()`.
    #[must_use]
    pub fn detect() -> Self {
        let is_stdin_tty = std::io::stdin().is_terminal();
        let is_stdout_tty = std::io::stdout().is_terminal();
        let is_stderr_tty = std::io::stderr().is_terminal();
        let term_width = crossterm::terminal::size().ok().map(|(w, _)| w);
        Self::detect_from(
            |key| std::env::var(key).ok(),
            is_stdin_tty,
            is_stdout_tty,
            is_stderr_tty,
            term_width,
        )
    }

    /// Pure deterministic environment detector for 100% unit-testable behavior.
    #[must_use]
    pub fn detect_from<F>(
        env_lookup: F,
        is_stdin_tty: bool,
        is_stdout_tty: bool,
        is_stderr_tty: bool,
        term_width: Option<u16>,
    ) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let ci = detect_ci(&env_lookup);
        let agent = detect_agent(&env_lookup);
        let ide = detect_ide(&env_lookup);
        let shell = detect_shell(&env_lookup);
        let width = detect_term_width(&env_lookup, term_width);

        let color_force_env = is_force_color_set(&env_lookup);
        let color_disable_env = is_hard_no_color_set(&env_lookup);
        let color_soft_disable_env = is_soft_no_color_set(&env_lookup);

        let color = resolve_color(
            ColorChoice::Auto,
            false,
            color_force_env,
            color_disable_env,
            color_soft_disable_env,
            agent.is_some(),
            is_stdout_tty,
        );

        let use_unicode = detect_unicode(&env_lookup);
        let osc8_terminal_supported = is_osc8_terminal(&env_lookup);
        let osc8_hyperlinks = color == ColorMode::On
            && is_stdout_tty
            && agent.is_none()
            && ci.is_none()
            && osc8_terminal_supported;

        let quiet_env = is_env_truthy(&env_lookup, "BLOOD_QUIET");
        let bypass = is_env_truthy(&env_lookup, "BLOOD_BYPASS");

        Self {
            is_stdin_tty,
            is_stdout_tty,
            is_stderr_tty,
            ci,
            agent,
            ide,
            color,
            use_unicode,
            osc8_hyperlinks,
            shell,
            term_width: width,
            quiet_env,
            bypass,
            color_force_env,
            color_disable_env,
            color_soft_disable_env,
            osc8_terminal_supported,
        }
    }

    /// Applies CLI flag overrides (`--color`, `--no-color`) and optional `.blood.toml` `[ui]`
    /// preferences while preserving strict color precedence.
    #[must_use]
    pub fn with_overrides(
        mut self,
        cli_color: ColorChoice,
        cli_no_color: bool,
        cfg_color: Option<ColorChoice>,
        cfg_ascii: Option<bool>,
        cfg_hyperlinks: Option<bool>,
    ) -> Self {
        let effective_choice = if cli_no_color || cli_color != ColorChoice::Auto {
            cli_color
        } else {
            cfg_color.unwrap_or(ColorChoice::Auto)
        };

        self.color = resolve_color(
            effective_choice,
            cli_no_color,
            self.color_force_env,
            self.color_disable_env,
            self.color_soft_disable_env,
            self.agent.is_some(),
            self.is_stdout_tty,
        );

        if let Some(ascii) = cfg_ascii {
            if ascii {
                self.use_unicode = false;
            }
        }

        self.osc8_hyperlinks = match cfg_hyperlinks {
            Some(false) => false,
            Some(true) | None => {
                self.color == ColorMode::On
                    && self.is_stdout_tty
                    && self.agent.is_none()
                    && self.ci.is_none()
                    && self.osc8_terminal_supported
            }
        };

        self
    }

    /// Returns `true` if interactive prompts are permitted on this terminal.
    #[must_use]
    pub const fn is_interactive(&self) -> bool {
        self.is_stdin_tty && self.is_stdout_tty && self.ci.is_none() && self.agent.is_none()
    }
}

/// Resolves [`ColorMode`] with strict precedence:
/// `--color`/`--no-color` > `CLICOLOR_FORCE`/`FORCE_COLOR` > `NO_COLOR`/`BLOOD_NO_COLOR=1`/
/// `BLOOD_COLOR=0|false|never` > `CLICOLOR=0`/`TERM=dumb` > AI agent detected > `is_stdout_tty`.
#[must_use]
pub const fn resolve_color(
    cli_choice: ColorChoice,
    cli_no_color: bool,
    force_color_env: bool,
    hard_no_color_env: bool,
    soft_no_color_env: bool,
    agent_detected: bool,
    is_stdout_tty: bool,
) -> ColorMode {
    if cli_no_color {
        return ColorMode::Off;
    }
    match cli_choice {
        ColorChoice::Always => return ColorMode::On,
        ColorChoice::Never => return ColorMode::Off,
        ColorChoice::Auto => {}
    }
    if force_color_env {
        return ColorMode::On;
    }
    if hard_no_color_env {
        return ColorMode::Off;
    }
    if soft_no_color_env {
        return ColorMode::Off;
    }
    if agent_detected {
        return ColorMode::Off;
    }
    if is_stdout_tty {
        ColorMode::On
    } else {
        ColorMode::Off
    }
}

/// Prompts the user for confirmation and returns a 4-state [`Confirmation`].
///
/// EOF or empty input returns [`Confirmation::Unanswered`], never [`Confirmation::Yes`].
pub fn prompt_confirm<R: BufRead, W: Write>(
    prompt: &str,
    env: &EnvContext,
    yes_flag: bool,
    no_prompt: bool,
    reader: &mut R,
    writer: &mut W,
) -> Confirmation {
    if yes_flag {
        return Confirmation::Yes;
    }
    if no_prompt || !env.is_interactive() {
        return Confirmation::Unavailable;
    }

    if write!(writer, "{prompt} [y/N]: ").is_err() || writer.flush().is_err() {
        return Confirmation::Unavailable;
    }

    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => Confirmation::Unanswered,
        Ok(_) => match line.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => Confirmation::Yes,
            "n" | "no" => Confirmation::No,
            _ => Confirmation::Unanswered,
        },
    }
}

fn is_non_falsey(val: &str) -> bool {
    let trimmed = val.trim();
    !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("false") && trimmed != "0"
}

fn is_env_truthy<F: Fn(&str) -> Option<String>>(env: &F, key: &str) -> bool {
    env(key).is_some_and(|v| {
        let t = v.trim();
        t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
    })
}

fn is_env_present_non_falsey<F: Fn(&str) -> Option<String>>(env: &F, key: &str) -> bool {
    env(key).is_some_and(|v| is_non_falsey(&v))
}

fn detect_ci<F: Fn(&str) -> Option<String>>(env: &F) -> Option<CiKind> {
    if is_env_present_non_falsey(env, "GITHUB_ACTIONS") {
        return Some(CiKind::GitHubActions);
    }
    if is_env_present_non_falsey(env, "GITLAB_CI") {
        return Some(CiKind::GitLab);
    }
    if is_env_present_non_falsey(env, "BUILDKITE") {
        return Some(CiKind::Buildkite);
    }
    if is_env_present_non_falsey(env, "CIRCLECI") {
        return Some(CiKind::CircleCi);
    }
    if is_env_present_non_falsey(env, "TF_BUILD") {
        return Some(CiKind::AzurePipelines);
    }
    if is_env_present_non_falsey(env, "JENKINS_URL") {
        return Some(CiKind::Jenkins);
    }
    if is_env_present_non_falsey(env, "CI")
        || is_env_present_non_falsey(env, "CONTINUOUS_INTEGRATION")
    {
        return Some(CiKind::Generic);
    }
    None
}

fn detect_agent<F: Fn(&str) -> Option<String>>(env: &F) -> Option<AgentKind> {
    if is_env_present_non_falsey(env, "CLAUDECODE")
        || is_env_present_non_falsey(env, "CLAUDE_CODE")
        || is_env_present_non_falsey(env, "CLAUDE_CODE_ENTRYPOINT")
        || is_env_present_non_falsey(env, "CLAUDE_CODE_SESSION_ID")
    {
        return Some(AgentKind::ClaudeCode);
    }
    if is_env_present_non_falsey(env, "CODEX_THREAD_ID")
        || is_env_present_non_falsey(env, "CODEX_SANDBOX")
        || is_env_present_non_falsey(env, "CODEX_CI")
    {
        return Some(AgentKind::Codex);
    }
    if is_env_present_non_falsey(env, "GEMINI_CLI") {
        return Some(AgentKind::GeminiCli);
    }
    if is_env_present_non_falsey(env, "OPENCODE") || is_env_present_non_falsey(env, "OPENCODE_PID")
    {
        return Some(AgentKind::OpenCode);
    }
    if is_env_present_non_falsey(env, "COPILOT_AGENT")
        || is_env_present_non_falsey(env, "COPILOT_CLI")
        || is_env_present_non_falsey(env, "COPILOT_AGENT_SESSION_ID")
    {
        return Some(AgentKind::Copilot);
    }
    if is_env_present_non_falsey(env, "CURSOR_AGENT")
        || is_env_present_non_falsey(env, "CURSOR_SANDBOX")
        || env("CURSOR_EXTENSION_HOST_ROLE").is_some_and(|v| v.trim() == "agent-exec")
        || (is_env_present_non_falsey(env, "CURSOR_TRACE_ID")
            && env("PAGER").is_some_and(|p| p.trim() == "head -n 10000 | cat"))
    {
        return Some(AgentKind::Cursor);
    }
    if is_env_present_non_falsey(env, "CLINE_ACTIVE")
        || is_env_present_non_falsey(env, "CLINE_TASK_ID")
    {
        return Some(AgentKind::Cline);
    }
    if is_env_present_non_falsey(env, "ROO_CODE_TASK_ID") {
        return Some(AgentKind::RooCode);
    }
    if is_env_present_non_falsey(env, "GOOSE_TERMINAL") {
        return Some(AgentKind::Goose);
    }
    if is_env_present_non_falsey(env, "ANTIGRAVITY_AGENT") {
        return Some(AgentKind::Antigravity);
    }
    if is_env_present_non_falsey(env, "AMP_CURRENT_THREAD_ID") {
        return Some(AgentKind::Amp);
    }
    if is_env_present_non_falsey(env, "AUGMENT_AGENT") {
        return Some(AgentKind::Augment);
    }
    if is_env_present_non_falsey(env, "KIRO_AGENT_PATH") {
        return Some(AgentKind::Kiro);
    }
    if is_env_present_non_falsey(env, "TRAE_AI_SHELL_ID") {
        return Some(AgentKind::Trae);
    }
    if is_env_present_non_falsey(env, "QWEN_CODE") {
        return Some(AgentKind::QwenCode);
    }
    if let Some(val) = env("AI_AGENT") {
        let trimmed = val.trim();
        let disabled = trimmed.is_empty()
            || trimmed == "0"
            || trimmed.eq_ignore_ascii_case("false")
            || trimmed.eq_ignore_ascii_case("no")
            || trimmed.eq_ignore_ascii_case("off");
        if !disabled {
            return Some(AgentKind::Generic);
        }
    }
    None
}

fn detect_ide<F: Fn(&str) -> Option<String>>(env: &F) -> Option<IdeKind> {
    if is_env_present_non_falsey(env, "CURSOR_TRACE_ID")
        || env("TERM_PROGRAM").is_some_and(|v| v.eq_ignore_ascii_case("cursor"))
    {
        return Some(IdeKind::Cursor);
    }
    if is_env_present_non_falsey(env, "WINDSURF_PID")
        || is_env_present_non_falsey(env, "WINDSURF_IPC_HOOK")
        || env("TERM_PROGRAM").is_some_and(|v| v.eq_ignore_ascii_case("windsurf"))
    {
        return Some(IdeKind::Windsurf);
    }
    if is_env_present_non_falsey(env, "ZED_TERM")
        || env("TERM_PROGRAM").is_some_and(|v| v.eq_ignore_ascii_case("zed"))
    {
        return Some(IdeKind::Zed);
    }
    if env("TERMINAL_EMULATOR").is_some_and(|v| v.to_ascii_lowercase().contains("jetbrains"))
        || is_env_present_non_falsey(env, "IDEA_INITIAL_DIRECTORY")
    {
        return Some(IdeKind::JetBrains);
    }
    if env("TERM_PROGRAM").is_some_and(|v| v.eq_ignore_ascii_case("vscode"))
        || is_env_present_non_falsey(env, "VSCODE_IPC_HOOK_CLI")
        || is_env_present_non_falsey(env, "VSCODE_PID")
    {
        return Some(IdeKind::VsCode);
    }
    None
}

fn is_force_color_set<F: Fn(&str) -> Option<String>>(env: &F) -> bool {
    let check = |k: &str| {
        env(k).is_some_and(|v| {
            let t = v.trim();
            !t.is_empty() && t != "0"
        })
    };
    check("CLICOLOR_FORCE") || check("FORCE_COLOR")
}

fn is_hard_no_color_set<F: Fn(&str) -> Option<String>>(env: &F) -> bool {
    if env("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return true;
    }
    if env("BLOOD_NO_COLOR").is_some_and(|v| v.trim() == "1") {
        return true;
    }
    if let Some(val) = env("BLOOD_COLOR") {
        let t = val.trim();
        if t == "0" || t.eq_ignore_ascii_case("false") || t.eq_ignore_ascii_case("never") {
            return true;
        }
    }
    false
}

fn is_soft_no_color_set<F: Fn(&str) -> Option<String>>(env: &F) -> bool {
    if env("CLICOLOR").is_some_and(|v| v.trim() == "0") {
        return true;
    }
    if env("TERM").is_some_and(|v| v.trim().eq_ignore_ascii_case("dumb")) {
        return true;
    }
    false
}

fn detect_unicode<F: Fn(&str) -> Option<String>>(env: &F) -> bool {
    if env("BLOOD_ASCII").is_some_and(|v| v.trim() == "1") {
        return false;
    }
    if env("TERM").is_some_and(|v| v.trim().eq_ignore_ascii_case("dumb")) {
        return false;
    }
    for key in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Some(val) = env(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                let lower = trimmed.to_ascii_lowercase();
                return lower.contains("utf-8") || lower.contains("utf8");
            }
        }
    }
    true
}

fn is_osc8_terminal<F: Fn(&str) -> Option<String>>(env: &F) -> bool {
    if is_env_present_non_falsey(env, "KITTY_WINDOW_ID")
        || is_env_present_non_falsey(env, "WT_SESSION")
        || is_env_present_non_falsey(env, "VTE_VERSION")
        || is_env_present_non_falsey(env, "KONSOLE_VERSION")
    {
        return true;
    }
    if let Some(tp) = env("TERM_PROGRAM") {
        let lower = tp.trim().to_ascii_lowercase();
        return matches!(
            lower.as_str(),
            "iterm.app"
                | "wezterm"
                | "vscode"
                | "cursor"
                | "windsurf"
                | "zed"
                | "ghostty"
                | "hyper"
                | "warpterminal"
                | "rio"
                | "mintty"
        );
    }
    false
}

fn detect_shell<F: Fn(&str) -> Option<String>>(env: &F) -> Option<ShellKind> {
    if is_env_present_non_falsey(env, "NU_VERSION") {
        return Some(ShellKind::Nushell);
    }
    if is_env_present_non_falsey(env, "FISH_VERSION") {
        return Some(ShellKind::Fish);
    }
    if is_env_present_non_falsey(env, "BASH_VERSION") {
        return Some(ShellKind::Bash);
    }
    if is_env_present_non_falsey(env, "ZSH_VERSION") {
        return Some(ShellKind::Zsh);
    }
    if is_env_present_non_falsey(env, "PSModulePath") {
        return Some(ShellKind::PowerShell);
    }
    if let Some(shell_path) = env("SHELL") {
        let base = shell_path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        return match base.as_str() {
            "zsh" => Some(ShellKind::Zsh),
            "bash" => Some(ShellKind::Bash),
            "fish" => Some(ShellKind::Fish),
            "nu" | "nushell" => Some(ShellKind::Nushell),
            "pwsh" | "powershell" | "powershell.exe" => Some(ShellKind::PowerShell),
            "sh" | "dash" | "ash" => Some(ShellKind::Sh),
            _ => None,
        };
    }
    None
}

fn detect_term_width<F: Fn(&str) -> Option<String>>(env: &F, probed: Option<u16>) -> u16 {
    if let Some(w) = env("BLOOD_TERM_WIDTH")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&w| w > 0)
    {
        return w;
    }
    if let Some(w) = env("COLUMNS")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&w| w > 0)
    {
        return w;
    }
    if let Some(w) = probed.filter(|&w| w > 0) {
        return w;
    }
    80
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Cursor;

    fn ctx_from(
        pairs: &[(&str, &str)],
        stdin_tty: bool,
        stdout_tty: bool,
        stderr_tty: bool,
        width: Option<u16>,
    ) -> EnvContext {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        EnvContext::detect_from(
            |k| map.get(k).cloned(),
            stdin_tty,
            stdout_tty,
            stderr_tty,
            width,
        )
    }

    #[test]
    fn ci_detection_matrix() {
        assert_eq!(
            ctx_from(&[("GITHUB_ACTIONS", "true")], false, false, false, None).ci,
            Some(CiKind::GitHubActions)
        );
        assert_eq!(
            ctx_from(&[("GITLAB_CI", "true")], false, false, false, None).ci,
            Some(CiKind::GitLab)
        );
        assert_eq!(
            ctx_from(&[("BUILDKITE", "true")], false, false, false, None).ci,
            Some(CiKind::Buildkite)
        );
        assert_eq!(
            ctx_from(&[("CIRCLECI", "true")], false, false, false, None).ci,
            Some(CiKind::CircleCi)
        );
        assert_eq!(
            ctx_from(&[("TF_BUILD", "True")], false, false, false, None).ci,
            Some(CiKind::AzurePipelines)
        );
        assert_eq!(
            ctx_from(
                &[("JENKINS_URL", "https://ci.local")],
                false,
                false,
                false,
                None
            )
            .ci,
            Some(CiKind::Jenkins)
        );
        assert_eq!(
            ctx_from(&[("CI", "1")], false, false, false, None).ci,
            Some(CiKind::Generic)
        );
        assert_eq!(
            ctx_from(
                &[("CONTINUOUS_INTEGRATION", "true")],
                false,
                false,
                false,
                None
            )
            .ci,
            Some(CiKind::Generic)
        );
        // Falsey CI values are ignored
        assert_eq!(ctx_from(&[("CI", "")], false, false, false, None).ci, None);
        assert_eq!(ctx_from(&[("CI", "0")], false, false, false, None).ci, None);
        assert_eq!(
            ctx_from(&[("CI", "FALSE")], false, false, false, None).ci,
            None
        );
    }

    #[test]
    fn conservative_agent_detection_matrix() {
        // Must NEVER trigger on CURSOR_TRACE_ID alone or generic AGENT
        assert_eq!(
            ctx_from(&[("CURSOR_TRACE_ID", "trace-123")], true, true, true, None).agent,
            None
        );
        assert_eq!(
            ctx_from(&[("AGENT", "1")], true, true, true, None).agent,
            None
        );
        // Falsey AI_AGENT ignored
        for off in ["", "0", "false", "no", "off", "OFF"] {
            assert_eq!(
                ctx_from(&[("AI_AGENT", off)], true, true, true, None).agent,
                None
            );
        }
        assert_eq!(
            ctx_from(&[("AI_AGENT", "custom")], true, true, true, None).agent,
            Some(AgentKind::Generic)
        );
        // Combined Cursor checks
        assert_eq!(
            ctx_from(
                &[("CURSOR_EXTENSION_HOST_ROLE", "agent-exec")],
                true,
                true,
                true,
                None
            )
            .agent,
            Some(AgentKind::Cursor)
        );
        assert_eq!(
            ctx_from(
                &[("CURSOR_TRACE_ID", "abc"), ("PAGER", "head -n 10000 | cat"),],
                true,
                true,
                true,
                None
            )
            .agent,
            Some(AgentKind::Cursor)
        );
        // Specific agents
        assert_eq!(
            ctx_from(&[("CLAUDECODE", "1")], true, true, true, None).agent,
            Some(AgentKind::ClaudeCode)
        );
        assert_eq!(
            ctx_from(&[("CODEX_THREAD_ID", "t1")], true, true, true, None).agent,
            Some(AgentKind::Codex)
        );
        assert_eq!(
            ctx_from(&[("GEMINI_CLI", "1")], true, true, true, None).agent,
            Some(AgentKind::GeminiCli)
        );
        assert_eq!(
            ctx_from(&[("OPENCODE_PID", "42")], true, true, true, None).agent,
            Some(AgentKind::OpenCode)
        );
        assert_eq!(
            ctx_from(&[("COPILOT_CLI", "1")], true, true, true, None).agent,
            Some(AgentKind::Copilot)
        );
        assert_eq!(
            ctx_from(&[("CLINE_TASK_ID", "t")], true, true, true, None).agent,
            Some(AgentKind::Cline)
        );
        assert_eq!(
            ctx_from(&[("ROO_CODE_TASK_ID", "t")], true, true, true, None).agent,
            Some(AgentKind::RooCode)
        );
        assert_eq!(
            ctx_from(&[("GOOSE_TERMINAL", "1")], true, true, true, None).agent,
            Some(AgentKind::Goose)
        );
        assert_eq!(
            ctx_from(&[("ANTIGRAVITY_AGENT", "1")], true, true, true, None).agent,
            Some(AgentKind::Antigravity)
        );
        assert_eq!(
            ctx_from(&[("AMP_CURRENT_THREAD_ID", "1")], true, true, true, None).agent,
            Some(AgentKind::Amp)
        );
        assert_eq!(
            ctx_from(&[("AUGMENT_AGENT", "1")], true, true, true, None).agent,
            Some(AgentKind::Augment)
        );
        assert_eq!(
            ctx_from(&[("KIRO_AGENT_PATH", "/x")], true, true, true, None).agent,
            Some(AgentKind::Kiro)
        );
        assert_eq!(
            ctx_from(&[("TRAE_AI_SHELL_ID", "1")], true, true, true, None).agent,
            Some(AgentKind::Trae)
        );
        assert_eq!(
            ctx_from(&[("QWEN_CODE", "1")], true, true, true, None).agent,
            Some(AgentKind::QwenCode)
        );
    }

    #[test]
    fn color_precedence_matrix() {
        // TTY without overrides -> On
        assert_eq!(ctx_from(&[], true, true, true, None).color, ColorMode::On);
        // Non-TTY -> Off
        assert_eq!(
            ctx_from(&[], false, false, false, None).color,
            ColorMode::Off
        );
        // Agent detected disables color even on TTY
        assert_eq!(
            ctx_from(&[("CLAUDE_CODE", "1")], true, true, true, None).color,
            ColorMode::Off
        );
        // NO_COLOR disables color on TTY
        assert_eq!(
            ctx_from(&[("NO_COLOR", "1")], true, true, true, None).color,
            ColorMode::Off
        );
        // FORCE_COLOR beats NO_COLOR and non-TTY
        assert_eq!(
            ctx_from(
                &[("NO_COLOR", "1"), ("FORCE_COLOR", "1")],
                false,
                false,
                false,
                None
            )
            .color,
            ColorMode::On
        );
        // FORCE_COLOR=0 does not force
        assert_eq!(
            ctx_from(&[("FORCE_COLOR", "0")], false, false, false, None).color,
            ColorMode::Off
        );
        // --no-color beats FORCE_COLOR
        let overridden = ctx_from(&[("FORCE_COLOR", "1")], true, true, true, None).with_overrides(
            ColorChoice::Auto,
            true,
            None,
            None,
            None,
        );
        assert_eq!(overridden.color, ColorMode::Off);
        // --color always beats NO_COLOR and agent
        let forced = ctx_from(
            &[("NO_COLOR", "1"), ("CLAUDE_CODE", "1")],
            false,
            false,
            false,
            None,
        )
        .with_overrides(ColorChoice::Always, false, None, None, None);
        assert_eq!(forced.color, ColorMode::On);
    }

    #[test]
    fn unicode_osc8_shell_and_width_detection() {
        assert!(!ctx_from(&[("BLOOD_ASCII", "1")], true, true, true, None).use_unicode);
        assert!(!ctx_from(&[("TERM", "dumb")], true, true, true, None).use_unicode);
        assert!(!ctx_from(&[("LC_ALL", "C")], true, true, true, None).use_unicode);
        assert!(ctx_from(&[("LANG", "en_US.UTF-8")], true, true, true, None).use_unicode);

        // OSC-8 only when color + TTY + no agent + no CI + supported terminal
        assert!(ctx_from(&[("TERM_PROGRAM", "WezTerm")], true, true, true, None).osc8_hyperlinks);
        assert!(
            !ctx_from(
                &[("TERM_PROGRAM", "WezTerm"), ("CI", "true")],
                true,
                true,
                true,
                None
            )
            .osc8_hyperlinks
        );
        assert!(
            !ctx_from(
                &[("TERM_PROGRAM", "WezTerm"), ("CLAUDECODE", "1")],
                true,
                true,
                true,
                None
            )
            .osc8_hyperlinks
        );

        // Active shell precedence over $SHELL
        assert_eq!(
            ctx_from(
                &[("FISH_VERSION", "3.7.0"), ("SHELL", "/bin/zsh")],
                true,
                true,
                true,
                None
            )
            .shell,
            Some(ShellKind::Fish)
        );
        assert_eq!(
            ctx_from(
                &[("NU_VERSION", "0.99"), ("BASH_VERSION", "5.2")],
                true,
                true,
                true,
                None
            )
            .shell,
            Some(ShellKind::Nushell)
        );

        // Terminal width precedence: BLOOD_TERM_WIDTH > COLUMNS > probed > 80
        assert_eq!(
            ctx_from(
                &[("BLOOD_TERM_WIDTH", "120"), ("COLUMNS", "100")],
                true,
                true,
                true,
                Some(90)
            )
            .term_width,
            120
        );
        assert_eq!(
            ctx_from(&[("COLUMNS", "100")], true, true, true, Some(90)).term_width,
            100
        );
        assert_eq!(ctx_from(&[], true, true, true, Some(90)).term_width, 90);
        assert_eq!(ctx_from(&[], true, true, true, None).term_width, 80);
    }

    #[test]
    fn four_state_confirmation() {
        let interactive = ctx_from(&[], true, true, true, None);
        let non_tty = ctx_from(&[], false, false, false, None);
        let mut out = Vec::new();

        // --yes -> Yes even when non-TTY
        assert_eq!(
            prompt_confirm(
                "Proceed?",
                &non_tty,
                true,
                false,
                &mut Cursor::new(""),
                &mut out
            ),
            Confirmation::Yes
        );
        // Non-TTY without --yes -> Unavailable
        assert_eq!(
            prompt_confirm(
                "Proceed?",
                &non_tty,
                false,
                false,
                &mut Cursor::new("y\n"),
                &mut out
            ),
            Confirmation::Unavailable
        );
        // --no-prompt -> Unavailable
        assert_eq!(
            prompt_confirm(
                "Proceed?",
                &interactive,
                false,
                true,
                &mut Cursor::new("y\n"),
                &mut out
            ),
            Confirmation::Unavailable
        );
        // EOF -> Unanswered (NEVER Yes)
        assert_eq!(
            prompt_confirm(
                "Proceed?",
                &interactive,
                false,
                false,
                &mut Cursor::new(""),
                &mut out
            ),
            Confirmation::Unanswered
        );
        // "yes" -> Yes, "n" -> No
        assert_eq!(
            prompt_confirm(
                "Proceed?",
                &interactive,
                false,
                false,
                &mut Cursor::new("yes\n"),
                &mut out
            ),
            Confirmation::Yes
        );
        assert_eq!(
            prompt_confirm(
                "Proceed?",
                &interactive,
                false,
                false,
                &mut Cursor::new("n\n"),
                &mut out
            ),
            Confirmation::No
        );
    }
}

//! `tree-sitter-bash` AST destructive-command policy guard with `virtual_cwd` tracking.
//!
//! Parses shell scripts into a concrete syntax tree and walks lists (`&&`, `||`, `;`),
//! pipelines, subshells, compound statements, command substitutions (`$(...)`, backticks),
//! process substitutions (`<(...)`), heredocs/herestrings, and file redirections (`>`, `>>`, `&>`)
//! while tracking `cd`/`pushd`/`popd` directory transitions relative to `workspace_root`.

use crate::error::{ExecError, Result};
use blood_core::{PolicyEffect, PolicyRule};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use tree_sitter::{Node, Parser};

const MAX_EVAL_DEPTH: usize = 8;
const MAX_AST_DEPTH: usize = 256;

/// Configurable toggles for built-in destructive-command AST rules plus custom `PolicyRule`s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    /// Block destructive `rm` targeting `/` / `~` / paths outside `workspace_root` (or the root itself).
    pub block_destructive_rm: bool,
    /// Block remote script downloaders piped into a shell (`curl ... | sh`, `wget ... | bash`).
    pub block_pipe_to_shell: bool,
    /// Block destructive git commands (`git push --force`, `git push -f`, `git reset --hard`, `git clean -fdx`).
    pub block_destructive_git: bool,
    /// Block disk/device/permission hazards (`dd of=/dev/...`, `mkfs*`, `chmod -R 777 /`, fork bombs).
    pub block_disk_and_permission_hazards: bool,
    /// Block file redirections (`>`, `>>`, `&>`) targeting paths outside `workspace_root`.
    pub block_redirect_outside_workspace: bool,
    /// Additional user/workspace allow or deny rules from `blood_core::PolicyRule`.
    pub custom_rules: Vec<PolicyRule>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            block_destructive_rm: true,
            block_pipe_to_shell: true,
            block_destructive_git: true,
            block_disk_and_permission_hazards: true,
            block_redirect_outside_workspace: true,
            custom_rules: Vec::new(),
        }
    }
}

/// Structured outcome of evaluating a shell script or command against [`CommandPolicyGuard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyDecision {
    Allow,
    Deny {
        rule: String,
        reason: String,
        command: String,
        resolved_cwd: PathBuf,
    },
}

impl PolicyDecision {
    /// Returns `true` if the command was allowed.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }

    /// Converts this decision into `Ok(())` or `Err(ExecError::PolicyDenied { .. })`.
    pub fn into_result(self) -> Result<()> {
        match self {
            Self::Allow => Ok(()),
            Self::Deny {
                rule,
                reason,
                command,
                ..
            } => Err(ExecError::PolicyDenied {
                rule,
                command,
                reason,
            }),
        }
    }
}

/// `tree-sitter-bash` AST policy guard bound to a workspace root directory.
#[derive(Debug, Clone)]
pub struct CommandPolicyGuard {
    workspace_root: PathBuf,
    home_dir: PathBuf,
    config: PolicyConfig,
}

impl CommandPolicyGuard {
    /// Creates a new policy guard rooted at `workspace_root` with the given `config`.
    #[must_use]
    pub fn new(workspace_root: impl Into<PathBuf>, config: PolicyConfig) -> Self {
        // Absolutize first: a relative root such as `.` (from `blood run --dir .`)
        // must anchor at the process cwd, never degenerate to `/` (see
        // `normalize_lexical`), which made every path read as "inside" the
        // workspace and silently disabled symlink/taint checks.
        let workspace_root = resolve_path_symlinks(&absolutize(workspace_root.into()));
        let home_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|p| resolve_path_symlinks(&absolutize(p)))
            .unwrap_or_else(|| PathBuf::from("/root"));
        Self {
            workspace_root,
            home_dir,
            config,
        }
    }

    /// Overrides the home directory used when resolving `~` / `$HOME` paths (useful for deterministic tests).
    #[must_use]
    pub fn with_home_dir(mut self, home_dir: impl Into<PathBuf>) -> Self {
        self.home_dir = resolve_path_symlinks(&absolutize(home_dir.into()));
        self
    }

    /// Returns the normalized workspace root.
    #[must_use]
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Evaluates a shell script or command string using a `tree-sitter-bash` concrete syntax tree.
    pub fn evaluate(&self, script: &str) -> Result<PolicyDecision> {
        let mut state = WalkState {
            cwd: VirtualCwd::new(self.workspace_root.clone(), self.home_dir.clone()),
        };
        self.evaluate_with_state(script, &mut state, 0)
    }

    /// Evaluates a direct `program` + `args` invocation (bypassing shell parsing) against the same
    /// destructive-command policy rules, prefix unwrapping, and recursive shell `-c` inspection.
    pub fn evaluate_argv(&self, program: &str, args: &[String]) -> Result<PolicyDecision> {
        let trimmed = program.trim();
        if trimmed.is_empty() {
            return Ok(PolicyDecision::Allow);
        }

        let mut tokens = Vec::with_capacity(args.len() + 1);
        tokens.push(ResolvedToken::literal(trimmed.to_owned()));
        for arg in args {
            tokens.push(ResolvedToken::literal(arg.clone()));
        }

        let raw_cmd = if args.is_empty() {
            trimmed.to_owned()
        } else {
            format!("{trimmed} {}", args.join(" "))
        };

        let mut state = WalkState {
            cwd: VirtualCwd::new(self.workspace_root.clone(), self.home_dir.clone()),
        };

        if let Some(denial) = self.check_custom_deny(&raw_cmd, &state.cwd.current) {
            return Ok(denial);
        }

        if let Some(denial) = self.check_command_tokens(&raw_cmd, &tokens, &mut state, 0) {
            return Ok(denial);
        }

        Ok(PolicyDecision::Allow)
    }

    fn evaluate_with_state(
        &self,
        script: &str,
        state: &mut WalkState,
        depth: usize,
    ) -> Result<PolicyDecision> {
        let trimmed = script.trim();
        if trimmed.is_empty() {
            return Ok(PolicyDecision::Allow);
        }

        if depth > MAX_EVAL_DEPTH {
            return Ok(PolicyDecision::Deny {
                rule: "recursion_depth".to_owned(),
                reason: format!(
                    "nested shell evaluation exceeded maximum depth of {MAX_EVAL_DEPTH}"
                ),
                command: trimmed.to_owned(),
                resolved_cwd: state.cwd.current.clone(),
            });
        }

        if let Some(decision) = self.check_custom_deny(trimmed, &state.cwd.current) {
            return Ok(decision);
        }

        let normalized_script = strip_shell_line_continuations(script);
        let script = normalized_script.as_str();

        let mut parser = Parser::new();
        let language = tree_sitter_bash::LANGUAGE.into();
        parser
            .set_language(&language)
            .map_err(|e| ExecError::Parse(format!("failed to load tree-sitter-bash: {e}")))?;

        let tree = parser.parse(script, None).ok_or_else(|| {
            ExecError::Parse("tree-sitter-bash returned no parse tree".to_owned())
        })?;

        if tree.root_node().has_error() {
            return Ok(PolicyDecision::Deny {
                rule: "parse_error".to_owned(),
                reason: "shell script failed to parse cleanly (failing closed)".to_owned(),
                command: trimmed.to_owned(),
                resolved_cwd: state.cwd.current.clone(),
            });
        }

        if let Some(denial) = self.walk_node(tree.root_node(), script.as_bytes(), state, depth, 0) {
            return Ok(denial);
        }

        Ok(PolicyDecision::Allow)
    }

    fn walk_node(
        &self,
        node: Node<'_>,
        src: &[u8],
        state: &mut WalkState,
        depth: usize,
        ast_depth: usize,
    ) -> Option<PolicyDecision> {
        if ast_depth > MAX_AST_DEPTH {
            return Some(PolicyDecision::Deny {
                rule: "ast_depth_limit".to_owned(),
                reason: format!(
                    "shell script AST nesting exceeded maximum depth of {MAX_AST_DEPTH}"
                ),
                command: node_text(node, src).chars().take(120).collect(),
                resolved_cwd: state.cwd.current.clone(),
            });
        }
        let next_ast_depth = ast_depth + 1;
        match node.kind() {
            "list" => self.walk_list(node, src, state, depth, next_ast_depth),
            "if_statement" | "case_statement" => {
                self.walk_branching(node, src, state, depth, next_ast_depth)
            }
            "redirected_statement" => {
                self.walk_redirected_statement(node, src, state, depth, next_ast_depth)
            }
            "pipeline" => {
                if let Some(denial) = self.check_pipeline(node, src, state) {
                    return Some(denial);
                }
                // Walk each command inside the pipeline using a cloned cwd so pipeline stages
                // do not leak subshell directory changes into subsequent parent commands.
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    let mut stage_state = state.clone();
                    if let Some(denial) =
                        self.walk_node(child, src, &mut stage_state, depth, next_ast_depth)
                    {
                        return Some(denial);
                    }
                }
                None
            }
            "subshell" | "command_substitution" | "process_substitution" => {
                let mut sub_state = state.clone();
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if let Some(denial) =
                        self.walk_node(child, src, &mut sub_state, depth, next_ast_depth)
                    {
                        return Some(denial);
                    }
                }
                None
            }
            "function_definition" => {
                if self.config.block_disk_and_permission_hazards
                    && let Some(denial) = self.check_fork_bomb(node, src, &state.cwd.current)
                {
                    return Some(denial);
                }
                let mut sub_state = state.clone();
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if let Some(denial) =
                        self.walk_node(child, src, &mut sub_state, depth, next_ast_depth)
                    {
                        return Some(denial);
                    }
                }
                None
            }
            "file_redirect" => {
                if let Some(denial) = self.check_file_redirect(node, src, &state.cwd) {
                    return Some(denial);
                }
                self.walk_embedded_substitutions(node, src, state, depth, next_ast_depth)
            }
            "command" => {
                if let Some(denial) = self.check_simple_command(node, src, state, depth) {
                    return Some(denial);
                }
                self.walk_embedded_substitutions(node, src, state, depth, next_ast_depth)
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if let Some(denial) = self.walk_node(child, src, state, depth, next_ast_depth) {
                        return Some(denial);
                    }
                }
                None
            }
        }
    }

    fn walk_list(
        &self,
        node: Node<'_>,
        src: &[u8],
        state: &mut WalkState,
        depth: usize,
        ast_depth: usize,
    ) -> Option<PolicyDecision> {
        if ast_depth > MAX_AST_DEPTH {
            return Some(PolicyDecision::Deny {
                rule: "ast_depth_limit".to_owned(),
                reason: format!(
                    "shell script AST nesting exceeded maximum depth of {MAX_AST_DEPTH}"
                ),
                command: node_text(node, src).chars().take(120).collect(),
                resolved_cwd: state.cwd.current.clone(),
            });
        }
        let mut is_or_list = false;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if !child.is_named() && node_text(child, src).trim() == "||" {
                is_or_list = true;
                break;
            }
        }

        if !is_or_list {
            let mut named_cursor = node.walk();
            for child in node.named_children(&mut named_cursor) {
                if let Some(denial) = self.walk_node(child, src, state, depth, ast_depth + 1) {
                    return Some(denial);
                }
            }
            return None;
        }

        // For `left || right`, either `left` succeeds (and `right` is skipped) OR `left` fails
        // (and `right` runs). If the resulting working directories diverge, taint `cwd` so
        // subsequent relative `rm` / redirect commands fail closed.
        let mut named_cursor = node.walk();
        let children: Vec<Node<'_>> = node.named_children(&mut named_cursor).collect();
        if children.len() < 2 {
            for child in children {
                if let Some(denial) = self.walk_node(child, src, state, depth, ast_depth + 1) {
                    return Some(denial);
                }
            }
            return None;
        }

        let mut left_state = state.clone();
        if let Some(denial) =
            self.walk_node(children[0], src, &mut left_state, depth, ast_depth + 1)
        {
            return Some(denial);
        }

        let mut right_state = state.clone();
        for child in &children[1..] {
            if let Some(denial) =
                self.walk_node(*child, src, &mut right_state, depth, ast_depth + 1)
            {
                return Some(denial);
            }
        }

        if left_state.cwd.current != right_state.cwd.current
            || left_state.cwd.tainted
            || right_state.cwd.tainted
        {
            state.cwd.tainted = true;
        } else {
            state.cwd = left_state.cwd;
        }
        None
    }

    fn walk_branching(
        &self,
        node: Node<'_>,
        src: &[u8],
        state: &mut WalkState,
        depth: usize,
        ast_depth: usize,
    ) -> Option<PolicyDecision> {
        let before_cwd = state.cwd.current.clone();
        let mut any_cwd_changed = false;
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            let mut branch_state = state.clone();
            if let Some(denial) =
                self.walk_node(child, src, &mut branch_state, depth, ast_depth + 1)
            {
                return Some(denial);
            }
            if branch_state.cwd.current != before_cwd || branch_state.cwd.tainted {
                any_cwd_changed = true;
            }
        }
        if any_cwd_changed {
            state.cwd.tainted = true;
        }
        None
    }

    fn walk_redirected_statement(
        &self,
        node: Node<'_>,
        src: &[u8],
        state: &mut WalkState,
        depth: usize,
        ast_depth: usize,
    ) -> Option<PolicyDecision> {
        let mut body_is_shell = false;
        if let Some(body) = node.child_by_field_name("body") {
            let names = extract_stage_command_names(body, src, 0);
            body_is_shell = names.iter().any(|n| is_shell_interpreter(n));
            if let Some(denial) = self.walk_node(body, src, state, depth, ast_depth + 1) {
                return Some(denial);
            }
        }

        if body_is_shell
            && let Some(denial) = self.check_shell_here_redirects(node, src, state, depth)
        {
            return Some(denial);
        }

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if Some(child) == node.child_by_field_name("body") {
                continue;
            }
            if matches!(child.kind(), "heredoc_redirect" | "herestring_redirect") {
                continue;
            }
            if let Some(denial) = self.walk_node(child, src, state, depth, ast_depth + 1) {
                return Some(denial);
            }
        }
        None
    }

    fn check_shell_here_redirects(
        &self,
        node: Node<'_>,
        src: &[u8],
        state: &WalkState,
        depth: usize,
    ) -> Option<PolicyDecision> {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "heredoc_redirect" => {
                    let mut hd_cursor = child.walk();
                    for hd_child in child.named_children(&mut hd_cursor) {
                        if hd_child.kind() == "heredoc_body" {
                            let body_text = node_text(hd_child, src);
                            let mut sub_state = state.clone();
                            match self.evaluate_with_state(body_text, &mut sub_state, depth + 1) {
                                Ok(PolicyDecision::Allow) => {}
                                Ok(denial) => return Some(denial),
                                Err(err) => {
                                    return Some(PolicyDecision::Deny {
                                        rule: "parse_error".to_owned(),
                                        reason: format!("failed to evaluate shell heredoc: {err}"),
                                        command: body_text.trim().to_owned(),
                                        resolved_cwd: state.cwd.current.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
                "herestring_redirect" => {
                    let mut hs_cursor = child.walk();
                    for hs_child in child.named_children(&mut hs_cursor) {
                        let resolved = resolve_bash_word(hs_child, src);
                        let mut sub_state = state.clone();
                        match self.evaluate_with_state(&resolved.text, &mut sub_state, depth + 1) {
                            Ok(PolicyDecision::Allow) => {}
                            Ok(denial) => return Some(denial),
                            Err(err) => {
                                return Some(PolicyDecision::Deny {
                                    rule: "parse_error".to_owned(),
                                    reason: format!("failed to evaluate shell herestring: {err}"),
                                    command: resolved.text,
                                    resolved_cwd: state.cwd.current.clone(),
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn walk_embedded_substitutions(
        &self,
        node: Node<'_>,
        src: &[u8],
        state: &WalkState,
        depth: usize,
        ast_depth: usize,
    ) -> Option<PolicyDecision> {
        if ast_depth > MAX_AST_DEPTH {
            return Some(PolicyDecision::Deny {
                rule: "ast_depth_limit".to_owned(),
                reason: format!(
                    "shell script AST nesting exceeded maximum depth of {MAX_AST_DEPTH}"
                ),
                command: node_text(node, src).chars().take(120).collect(),
                resolved_cwd: state.cwd.current.clone(),
            });
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "command_substitution" | "process_substitution" | "subshell" => {
                    let mut sub_state = state.clone();
                    if let Some(denial) =
                        self.walk_node(child, src, &mut sub_state, depth, ast_depth + 1)
                    {
                        return Some(denial);
                    }
                }
                "file_redirect" => {
                    if let Some(denial) = self.check_file_redirect(child, src, &state.cwd) {
                        return Some(denial);
                    }
                    if let Some(denial) =
                        self.walk_embedded_substitutions(child, src, state, depth, ast_depth + 1)
                    {
                        return Some(denial);
                    }
                }
                _ => {
                    if let Some(denial) =
                        self.walk_embedded_substitutions(child, src, state, depth, ast_depth + 1)
                    {
                        return Some(denial);
                    }
                }
            }
        }
        None
    }

    fn check_pipeline(
        &self,
        node: Node<'_>,
        src: &[u8],
        state: &WalkState,
    ) -> Option<PolicyDecision> {
        if !self.config.block_pipe_to_shell {
            return None;
        }
        let raw_pipeline = node_text(node, src);
        if self.matches_custom_allow(raw_pipeline, Some("pipe_to_shell")) {
            return None;
        }

        let mut seen_downloader = false;
        let mut cursor = node.walk();
        for (stage_idx, child) in node.named_children(&mut cursor).enumerate() {
            let stage_cmds = extract_stage_command_names(child, src, 0);
            if stage_idx > 0 {
                if let Some(shell) = stage_cmds.iter().find(|c| is_shell_interpreter(c)) {
                    let reason = if seen_downloader {
                        format!("remote download piped directly into shell interpreter '{shell}'")
                    } else {
                        format!("command output piped directly into shell interpreter '{shell}'")
                    };
                    return Some(PolicyDecision::Deny {
                        rule: "pipe_to_shell".to_owned(),
                        reason,
                        command: raw_pipeline.to_owned(),
                        resolved_cwd: state.cwd.current.clone(),
                    });
                }
                if seen_downloader
                    && let Some(rt) = stage_cmds.iter().find(|c| is_scripting_runtime(c))
                {
                    return Some(PolicyDecision::Deny {
                        rule: "pipe_to_shell".to_owned(),
                        reason: format!(
                            "remote download piped directly into scripting runtime '{rt}'"
                        ),
                        command: raw_pipeline.to_owned(),
                        resolved_cwd: state.cwd.current.clone(),
                    });
                }
            }
            if stage_cmds.iter().any(|c| is_downloader(c)) {
                seen_downloader = true;
            }
        }
        None
    }

    fn check_fork_bomb(&self, node: Node<'_>, src: &[u8], cwd: &Path) -> Option<PolicyDecision> {
        let name_node = node.child_by_field_name("name")?;
        let fn_name = node_text(name_node, src).trim();
        let body_node = node.child_by_field_name("body")?;
        let body_text = node_text(body_node, src);
        let full_text = node_text(node, src);

        if self.matches_custom_allow(full_text, Some("fork_bomb")) {
            return None;
        }

        let self_calls = count_command_invocations(body_node, src, fn_name, 0);
        let has_background_or_pipe = body_text.contains('&') || body_text.contains('|');
        if self_calls >= 2 && has_background_or_pipe {
            return Some(PolicyDecision::Deny {
                rule: "fork_bomb".to_owned(),
                reason: format!(
                    "recursive function '{fn_name}' invokes itself {self_calls} times with pipe/backgrounding"
                ),
                command: full_text.to_owned(),
                resolved_cwd: cwd.to_path_buf(),
            });
        }
        None
    }

    fn check_file_redirect(
        &self,
        node: Node<'_>,
        src: &[u8],
        cwd: &VirtualCwd,
    ) -> Option<PolicyDecision> {
        if !self.config.block_redirect_outside_workspace {
            return None;
        }

        let raw_redir = node_text(node, src);
        if self.matches_custom_allow(raw_redir, Some("redirect_outside_workspace")) {
            return None;
        }

        // Only inspect output redirections (>, >>, >|, &>, &>>, <>).
        let is_output_redir = raw_redir.contains('>');
        if !is_output_redir {
            return None;
        }

        let dest_node = node.child_by_field_name("destination")?;
        let resolved_token = resolve_bash_word(dest_node, src);
        let raw_dest = resolved_token.text;
        if raw_dest.is_empty()
            || raw_dest.starts_with('&')
            || matches!(
                raw_dest.as_str(),
                "/dev/null" | "/dev/stdout" | "/dev/stderr"
            )
        {
            return None;
        }

        let (resolved, trusted) = cwd.resolve_checked(&raw_dest);
        if !trusted
            || !is_within_workspace(&resolved, &self.workspace_root)
            || is_protected_workspace_path(&resolved, &self.workspace_root)
        {
            return Some(PolicyDecision::Deny {
                rule: "redirect_outside_workspace".to_owned(),
                reason: format!(
                    "file redirection target '{}' resolves to '{}' (outside workspace '{}' or inside protected .git/.blood directory)",
                    raw_dest,
                    resolved.display(),
                    self.workspace_root.display()
                ),
                command: raw_redir.to_owned(),
                resolved_cwd: cwd.current.clone(),
            });
        }
        None
    }

    fn check_simple_command(
        &self,
        node: Node<'_>,
        src: &[u8],
        state: &mut WalkState,
        depth: usize,
    ) -> Option<PolicyDecision> {
        let raw_cmd = node_text(node, src).trim();
        let tokens = extract_command_tokens(node, src);
        if tokens.is_empty() {
            return None;
        }

        if let Some(denial) = self.check_custom_deny(raw_cmd, &state.cwd.current) {
            return Some(denial);
        }

        // Check `sh <(echo ...)` / `bash <(curl ...)` process substitution into a shell,
        // `python3 <(curl ...)` process substitution downloader into a scripting runtime,
        // and heredoc/herestring redirects attached directly to a shell command node.
        {
            let (cmd_tok, _) = unwrap_command_prefix(&tokens);
            let base = basename(&cmd_tok.text);
            if is_shell_interpreter(base) {
                if self.config.block_pipe_to_shell
                    && !self.matches_custom_allow(raw_cmd, Some("pipe_to_shell"))
                    && contains_process_substitution(node, 0)
                {
                    return Some(PolicyDecision::Deny {
                        rule: "pipe_to_shell".to_owned(),
                        reason: format!(
                            "process substitution passed directly into shell interpreter '{base}'"
                        ),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: state.cwd.current.clone(),
                    });
                }
                if let Some(denial) = self.check_shell_here_redirects(node, src, state, depth) {
                    return Some(denial);
                }
            } else if is_scripting_runtime(base)
                && self.config.block_pipe_to_shell
                && !self.matches_custom_allow(raw_cmd, Some("pipe_to_shell"))
                && contains_process_sub_downloader(node, src, 0)
            {
                return Some(PolicyDecision::Deny {
                    rule: "pipe_to_shell".to_owned(),
                    reason: format!(
                        "remote download passed via process substitution into scripting runtime '{base}'"
                    ),
                    command: raw_cmd.to_owned(),
                    resolved_cwd: state.cwd.current.clone(),
                });
            }
        }

        self.check_command_tokens(raw_cmd, &tokens, state, depth)
    }

    fn check_command_tokens(
        &self,
        raw_cmd: &str,
        tokens: &[ResolvedToken],
        state: &mut WalkState,
        depth: usize,
    ) -> Option<PolicyDecision> {
        if tokens.is_empty() {
            return None;
        }

        // Inspect any `env -S` / `--split-string` payloads before prefix unwrapping discards them.
        let (cmd_tok, arg_toks, env_split_payloads) = unwrap_command_prefix_full(tokens);
        for payload in env_split_payloads {
            let mut sub_state = state.clone();
            match self.evaluate_with_state(&payload, &mut sub_state, depth + 1) {
                Ok(PolicyDecision::Allow) => {}
                Ok(denial) => return Some(denial),
                Err(err) => {
                    return Some(PolicyDecision::Deny {
                        rule: "parse_error".to_owned(),
                        reason: format!("failed to evaluate `env -S` payload: {err}"),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: state.cwd.current.clone(),
                    });
                }
            }
        }
        if cmd_tok.text.is_empty() {
            return None;
        }

        // Deny dynamic command names (`$CMD`, `${CMD}`, `$(...)`, backticks).
        if cmd_tok.is_dynamic || looks_dynamic_command(&cmd_tok.text) {
            if !self.matches_custom_allow(raw_cmd, Some("dynamic_command")) {
                return Some(PolicyDecision::Deny {
                    rule: "dynamic_command".to_owned(),
                    reason: format!(
                        "dynamic command invocation '{}' cannot be statically verified",
                        cmd_tok.text
                    ),
                    command: raw_cmd.to_owned(),
                    resolved_cwd: state.cwd.current.clone(),
                });
            }
            return None;
        }

        let base_cmd = basename(&cmd_tok.text);
        let args: Vec<String> = arg_toks.iter().map(|t| t.text.clone()).collect();

        // Track virtual_cwd transitions for `cd`, `pushd`, `popd`.
        match base_cmd {
            "cd" => {
                let target = args
                    .iter()
                    .find(|a| !a.starts_with('-') || a.as_str() == "-")
                    .map(String::as_str);
                state.cwd.cd(target);
                return None;
            }
            "pushd" => {
                let target = args
                    .iter()
                    .find(|a| !a.starts_with('-'))
                    .map(String::as_str);
                state.cwd.pushd(target);
                return None;
            }
            "popd" => {
                state.cwd.popd();
                return None;
            }
            _ => {}
        }

        // Recursively evaluate `sh`/`bash`/`zsh`/`dash`/`ksh`/`ash` `-c` (including `-lc`, `-ec`, etc.).
        if is_posix_shell(base_cmd)
            && let Some(script_arg) = extract_shell_c_script(&args)
        {
            let mut sub_state = state.clone();
            match self.evaluate_with_state(script_arg, &mut sub_state, depth + 1) {
                Ok(PolicyDecision::Allow) => {}
                Ok(denial) => return Some(denial),
                Err(err) => {
                    return Some(PolicyDecision::Deny {
                        rule: "parse_error".to_owned(),
                        reason: format!("failed to evaluate nested `{base_cmd} -c` script: {err}"),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: state.cwd.current.clone(),
                    });
                }
            }
        }

        // Recursively evaluate `eval ...`.
        if base_cmd == "eval" {
            let eval_args: Vec<&str> = args
                .iter()
                .skip_while(|a| a.as_str() == "--")
                .map(String::as_str)
                .collect();
            let joined = eval_args.join(" ");
            if !joined.trim().is_empty() {
                let mut sub_state = state.clone();
                match self.evaluate_with_state(&joined, &mut sub_state, depth + 1) {
                    Ok(PolicyDecision::Allow) => {}
                    Ok(denial) => return Some(denial),
                    Err(err) => {
                        return Some(PolicyDecision::Deny {
                            rule: "parse_error".to_owned(),
                            reason: format!("failed to evaluate `eval` payload: {err}"),
                            command: raw_cmd.to_owned(),
                            resolved_cwd: state.cwd.current.clone(),
                        });
                    }
                }
            }
        }

        // Recursively evaluate `xargs <cmd> ...`.
        if base_cmd == "xargs"
            && let Some(denial) = self.check_xargs(raw_cmd, arg_toks, state, depth)
        {
            return Some(denial);
        }

        // Check `find ... -delete` / `find ... -exec <cmd> \;`.
        if base_cmd == "find"
            && let Some(denial) = self.check_find(raw_cmd, &args, state, depth)
        {
            return Some(denial);
        }

        if self.config.block_destructive_rm
            && base_cmd == "rm"
            && let Some(denial) = self.check_rm(raw_cmd, &args, &state.cwd)
        {
            return Some(denial);
        }

        if self.config.block_destructive_git
            && base_cmd == "git"
            && let Some(denial) = self.check_git(raw_cmd, &args, &state.cwd)
        {
            return Some(denial);
        }

        if self.config.block_disk_and_permission_hazards
            && let Some(denial) =
                self.check_disk_or_perm_hazard(raw_cmd, base_cmd, &args, &state.cwd)
        {
            return Some(denial);
        }

        None
    }

    fn check_xargs(
        &self,
        raw_cmd: &str,
        arg_toks: &[ResolvedToken],
        state: &mut WalkState,
        depth: usize,
    ) -> Option<PolicyDecision> {
        let mut idx = 0;
        while idx < arg_toks.len() {
            let a = arg_toks[idx].text.as_str();
            if a == "--" {
                idx += 1;
                break;
            }
            if matches!(
                a,
                "-I" | "-L"
                    | "-n"
                    | "-P"
                    | "-s"
                    | "-d"
                    | "-E"
                    | "-a"
                    | "-J"
                    | "-R"
                    | "--replace"
                    | "--max-lines"
                    | "--max-args"
                    | "--max-procs"
                    | "--max-chars"
                    | "--delimiter"
                    | "--eof"
                    | "--arg-file"
            ) {
                idx += 2;
            } else if a.starts_with('-') {
                idx += 1;
            } else {
                break;
            }
        }
        let inner = arg_toks.get(idx..)?;
        if inner.is_empty() {
            return None;
        }

        // First evaluate the inner command directly.
        if let Some(denial) = self.check_command_tokens(raw_cmd, inner, state, depth + 1) {
            return Some(denial);
        }

        // `xargs` appends arbitrary stdin paths as arguments; block `xargs rm` when destructive_rm
        // is enabled because stdin targets cannot be statically bounded inside `workspace_root`.
        let (inner_cmd, _) = unwrap_command_prefix(inner);
        if self.config.block_destructive_rm
            && basename(&inner_cmd.text) == "rm"
            && !self.matches_custom_allow(raw_cmd, Some("destructive_rm"))
        {
            return Some(PolicyDecision::Deny {
                rule: "destructive_rm".to_owned(),
                reason: "invoking `rm` via `xargs` with unbounded stdin targets is blocked"
                    .to_owned(),
                command: raw_cmd.to_owned(),
                resolved_cwd: state.cwd.current.clone(),
            });
        }
        None
    }

    fn check_find(
        &self,
        raw_cmd: &str,
        args: &[String],
        state: &mut WalkState,
        depth: usize,
    ) -> Option<PolicyDecision> {
        let mut search_paths = Vec::new();
        let mut idx = 0;
        while idx < args.len() {
            let a = args[idx].as_str();
            if a == "-H" || a == "-L" || a == "-P" || a == "-O" {
                idx += 1;
                continue;
            }
            if a.starts_with('-') || a == "!" || a == "(" || a == ")" {
                break;
            }
            search_paths.push(a);
            idx += 1;
        }
        if search_paths.is_empty() {
            search_paths.push(".");
        }

        let mut any_outside_or_protected = false;
        for path in &search_paths {
            let (resolved, trusted) = state.cwd.resolve_checked(path);
            if !trusted
                || !is_within_workspace(&resolved, &self.workspace_root)
                || resolved == self.workspace_root
                || is_protected_workspace_path(&resolved, &self.workspace_root)
            {
                any_outside_or_protected = true;
            }
        }

        while idx < args.len() {
            let a = args[idx].as_str();
            if a == "-delete" {
                if self.config.block_destructive_rm
                    && any_outside_or_protected
                    && !self.matches_custom_allow(raw_cmd, Some("destructive_rm"))
                {
                    return Some(PolicyDecision::Deny {
                        rule: "destructive_rm".to_owned(),
                        reason: format!(
                            "`find -delete` targeting '{}' outside, at workspace root, or in a protected directory of '{}' is blocked",
                            search_paths.join(", "),
                            self.workspace_root.display()
                        ),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: state.cwd.current.clone(),
                    });
                }
                idx += 1;
            } else if matches!(a, "-exec" | "-execdir" | "-ok" | "-okdir") {
                idx += 1;
                let mut raw_exec_tokens = Vec::new();
                while idx < args.len() {
                    let tok = args[idx].as_str();
                    idx += 1;
                    if tok == ";" || tok == "+" {
                        break;
                    }
                    raw_exec_tokens.push(tok);
                }
                if !raw_exec_tokens.is_empty() {
                    for path in &search_paths {
                        let exec_tokens: Vec<ResolvedToken> = raw_exec_tokens
                            .iter()
                            .map(|tok| {
                                let substituted = if tok.contains("{}") {
                                    tok.replace("{}", path)
                                } else {
                                    (*tok).to_owned()
                                };
                                ResolvedToken::literal(substituted)
                            })
                            .collect();
                        if let Some(denial) =
                            self.check_command_tokens(raw_cmd, &exec_tokens, state, depth + 1)
                        {
                            return Some(denial);
                        }
                    }
                }
            } else {
                idx += 1;
            }
        }

        None
    }

    fn check_rm(&self, raw_cmd: &str, args: &[String], cwd: &VirtualCwd) -> Option<PolicyDecision> {
        if self.matches_custom_allow(raw_cmd, Some("destructive_rm")) {
            return None;
        }

        let mut recursive = false;
        let mut force = false;
        let mut targets = Vec::new();
        let mut end_of_flags = false;

        for arg in args {
            if !end_of_flags && arg == "--" {
                end_of_flags = true;
                continue;
            }
            if !end_of_flags && arg.starts_with("--") {
                if arg == "--recursive" {
                    recursive = true;
                } else if arg == "--force" {
                    force = true;
                }
                continue;
            }
            if !end_of_flags && arg.starts_with('-') && arg.len() > 1 {
                for ch in arg[1..].chars() {
                    if ch == 'r' || ch == 'R' {
                        recursive = true;
                    } else if ch == 'f' {
                        force = true;
                    }
                }
                continue;
            }
            targets.push(arg.as_str());
        }

        for target in targets {
            let (resolved, trusted) = cwd.resolve_checked(target);
            if is_protected_workspace_path(&resolved, &self.workspace_root) {
                return Some(PolicyDecision::Deny {
                    rule: "destructive_rm".to_owned(),
                    reason: format!(
                        "rm target '{}' resolves to protected path '{}' inside workspace '{}'",
                        target,
                        resolved.display(),
                        self.workspace_root.display()
                    ),
                    command: raw_cmd.to_owned(),
                    resolved_cwd: cwd.current.clone(),
                });
            }
            let escapes_workspace =
                !trusted || !is_within_workspace(&resolved, &self.workspace_root);
            let deletes_workspace_root = resolved == self.workspace_root;
            let targets_root_or_home = resolved == Path::new("/") || resolved == self.home_dir;
            let wildcard_at_workspace_root = (recursive || force)
                && is_glob_wipe_of_workspace_root(target, cwd, &self.workspace_root);

            if targets_root_or_home
                || escapes_workspace
                || deletes_workspace_root
                || wildcard_at_workspace_root
            {
                return Some(PolicyDecision::Deny {
                    rule: "destructive_rm".to_owned(),
                    reason: format!(
                        "rm target '{}' resolves to '{}' (outside or at workspace root '{}')",
                        target,
                        resolved.display(),
                        self.workspace_root.display()
                    ),
                    command: raw_cmd.to_owned(),
                    resolved_cwd: cwd.current.clone(),
                });
            }
        }
        None
    }

    fn check_git(
        &self,
        raw_cmd: &str,
        args: &[String],
        cwd: &VirtualCwd,
    ) -> Option<PolicyDecision> {
        if self.matches_custom_allow(raw_cmd, Some("destructive_git")) {
            return None;
        }

        // Skip leading global git options like `-C <path>`, `-c key=val`, `--git-dir <dir>`, etc.
        let mut idx = 0;
        while idx < args.len() {
            let a = args[idx].as_str();
            if matches!(
                a,
                "-C" | "-c"
                    | "--git-dir"
                    | "--work-tree"
                    | "--namespace"
                    | "--config-env"
                    | "--super-prefix"
            ) {
                idx += 2;
            } else if a.starts_with('-') {
                idx += 1;
            } else {
                break;
            }
        }
        let subcmd = args.get(idx).map(String::as_str)?;
        let sub_args = &args[idx + 1..];

        match subcmd {
            "push" => {
                let is_force_or_mirror = sub_args.iter().any(|a| {
                    a == "-f"
                        || a == "--force"
                        || a == "--mirror"
                        || a == "--force-with-lease"
                        || a.starts_with("--force-with-lease=")
                        || a == "--force-if-includes"
                        || (a.starts_with('-') && !a.starts_with("--") && a.contains('f'))
                        || (!a.starts_with('-') && a.starts_with('+'))
                });
                if is_force_or_mirror {
                    return Some(PolicyDecision::Deny {
                        rule: "destructive_git".to_owned(),
                        reason: "force-pushing or mirroring (`git push --force` / `-f` / `--mirror` / `--force-with-lease` / `+refspec`) is blocked".to_owned(),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: cwd.current.clone(),
                    });
                }
            }
            "reset" => {
                if sub_args.iter().any(|a| a == "--hard" || a == "--merge") {
                    return Some(PolicyDecision::Deny {
                        rule: "destructive_git".to_owned(),
                        reason: "destructive reset (`git reset --hard` / `--merge`) is blocked"
                            .to_owned(),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: cwd.current.clone(),
                    });
                }
            }
            "clean" => {
                let mut has_f = false;
                let mut end_of_flags = false;
                for a in sub_args {
                    if !end_of_flags && a == "--" {
                        end_of_flags = true;
                        continue;
                    }
                    if !end_of_flags {
                        if a == "--force" {
                            has_f = true;
                            continue;
                        }
                        if a.starts_with('-') && !a.starts_with("--") {
                            if a[1..].contains('f') {
                                has_f = true;
                            }
                            continue;
                        }
                        if a.starts_with("--") {
                            continue;
                        }
                    }
                    let (resolved, _) = cwd.resolve_checked(a);
                    if is_protected_workspace_path(&resolved, &self.workspace_root) {
                        return Some(PolicyDecision::Deny {
                            rule: "destructive_git".to_owned(),
                            reason: format!(
                                "`git clean` targeting protected path '{}' is blocked",
                                a
                            ),
                            command: raw_cmd.to_owned(),
                            resolved_cwd: cwd.current.clone(),
                        });
                    }
                }
                if has_f {
                    return Some(PolicyDecision::Deny {
                        rule: "destructive_git".to_owned(),
                        reason: "forced `git clean` (`-f` / `--force`) is blocked to protect untracked files and `.blood/`".to_owned(),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: cwd.current.clone(),
                    });
                }
            }
            "branch" => {
                let mut has_upper_d = false;
                let mut has_delete = false;
                let mut has_force = false;
                for a in sub_args {
                    if a == "--" {
                        break;
                    }
                    if a == "--delete" {
                        has_delete = true;
                    } else if a == "--force" {
                        has_force = true;
                    } else if a.starts_with('-') && !a.starts_with("--") {
                        for ch in a[1..].chars() {
                            match ch {
                                'D' => has_upper_d = true,
                                'd' => has_delete = true,
                                'f' => has_force = true,
                                _ => {}
                            }
                        }
                    }
                }
                if has_upper_d || (has_delete && has_force) {
                    return Some(PolicyDecision::Deny {
                        rule: "destructive_git".to_owned(),
                        reason: "forced branch deletion (`git branch -D` / `--delete --force` / `-df` / `-fd`) is blocked".to_owned(),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: cwd.current.clone(),
                    });
                }
            }
            "checkout" => {
                let mut after_dashdash = false;
                let mut discards_all = false;
                for a in sub_args {
                    if !after_dashdash && a == "--" {
                        after_dashdash = true;
                        continue;
                    }
                    if (after_dashdash || !a.starts_with('-')) && matches!(a.as_str(), "." | "./") {
                        discards_all = true;
                        break;
                    }
                }
                if discards_all {
                    return Some(PolicyDecision::Deny {
                        rule: "destructive_git".to_owned(),
                        reason:
                            "working-tree wipe (`git checkout -- .` / `git checkout .`) is blocked"
                                .to_owned(),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: cwd.current.clone(),
                    });
                }
            }
            "restore" => {
                let mut after_dashdash = false;
                let mut skip_next = false;
                let mut discards_all = false;
                for a in sub_args {
                    if skip_next {
                        skip_next = false;
                        continue;
                    }
                    if !after_dashdash && a == "--" {
                        after_dashdash = true;
                        continue;
                    }
                    if !after_dashdash && matches!(a.as_str(), "-s" | "--source" | "--conflict") {
                        skip_next = true;
                        continue;
                    }
                    if (after_dashdash || !a.starts_with('-')) && matches!(a.as_str(), "." | "./") {
                        discards_all = true;
                        break;
                    }
                }
                if discards_all {
                    return Some(PolicyDecision::Deny {
                        rule: "destructive_git".to_owned(),
                        reason:
                            "working-tree wipe (`git restore .` / `git restore -- .`) is blocked"
                                .to_owned(),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: cwd.current.clone(),
                    });
                }
            }
            "stash" => {
                let stash_action = sub_args
                    .iter()
                    .find(|a| !a.starts_with('-'))
                    .map(String::as_str);
                if matches!(stash_action, Some("clear" | "drop")) {
                    return Some(PolicyDecision::Deny {
                        rule: "destructive_git".to_owned(),
                        reason: "destructive stash deletion (`git stash clear` / `git stash drop`) is blocked".to_owned(),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: cwd.current.clone(),
                    });
                }
            }
            _ => {}
        }
        None
    }

    fn check_disk_or_perm_hazard(
        &self,
        raw_cmd: &str,
        base_cmd: &str,
        args: &[String],
        cwd: &VirtualCwd,
    ) -> Option<PolicyDecision> {
        if self.matches_custom_allow(raw_cmd, Some("disk_or_permission_hazard")) {
            return None;
        }

        if base_cmd.starts_with("mkfs") || matches!(base_cmd, "fdisk" | "parted" | "wipefs") {
            return Some(PolicyDecision::Deny {
                rule: "disk_device_hazard".to_owned(),
                reason: format!("disk formatting/partitioning command '{base_cmd}' is blocked"),
                command: raw_cmd.to_owned(),
                resolved_cwd: cwd.current.clone(),
            });
        }

        if base_cmd == "dd" {
            for arg in args {
                if let Some(target) = arg.strip_prefix("of=") {
                    if matches!(target, "/dev/null" | "/dev/stdout" | "/dev/stderr") {
                        continue;
                    }
                    if target.starts_with("/dev/") {
                        return Some(PolicyDecision::Deny {
                            rule: "disk_device_hazard".to_owned(),
                            reason: format!("raw device write via `dd {arg}` is blocked"),
                            command: raw_cmd.to_owned(),
                            resolved_cwd: cwd.current.clone(),
                        });
                    }
                    let (resolved, trusted) = cwd.resolve_checked(target);
                    if !trusted
                        || !is_within_workspace(&resolved, &self.workspace_root)
                        || is_protected_workspace_path(&resolved, &self.workspace_root)
                    {
                        return Some(PolicyDecision::Deny {
                            rule: "disk_device_hazard".to_owned(),
                            reason: format!(
                                "dd output target '{}' resolves to '{}' (outside workspace '{}' or inside protected .git/.blood directory)",
                                target,
                                resolved.display(),
                                self.workspace_root.display()
                            ),
                            command: raw_cmd.to_owned(),
                            resolved_cwd: cwd.current.clone(),
                        });
                    }
                }
            }
        }

        if base_cmd == "chmod" {
            let mut recursive = false;
            let mut mode_arg: Option<&str> = None;
            let mut end_of_flags = false;
            let mut targets = Vec::new();
            for arg in args {
                if !end_of_flags && arg == "--" {
                    end_of_flags = true;
                    continue;
                }
                if !end_of_flags && mode_arg.is_none() {
                    if arg == "--recursive" {
                        recursive = true;
                        continue;
                    }
                    if is_chmod_hyphen_symbolic_mode(arg) {
                        mode_arg = Some(arg.as_str());
                        continue;
                    }
                    if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
                        if arg[1..].contains('R') {
                            recursive = true;
                        }
                        continue;
                    }
                    if arg.starts_with('-') {
                        continue;
                    }
                    mode_arg = Some(arg.as_str());
                } else if mode_arg.is_none() {
                    mode_arg = Some(arg.as_str());
                } else {
                    targets.push(arg.as_str());
                }
            }
            if let Some(mode) = mode_arg {
                if recursive && is_lockout_chmod_mode(mode) {
                    return Some(PolicyDecision::Deny {
                        rule: "permission_hazard".to_owned(),
                        reason: format!(
                            "recursive chmod lockout mode '{}' is blocked (would strip access permissions)",
                            mode
                        ),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: cwd.current.clone(),
                    });
                }
                for target in &targets {
                    let (resolved, trusted) = cwd.resolve_checked(target);
                    if !trusted
                        || !is_within_workspace(&resolved, &self.workspace_root)
                        || is_protected_workspace_path(&resolved, &self.workspace_root)
                    {
                        return Some(PolicyDecision::Deny {
                            rule: "permission_hazard".to_owned(),
                            reason: format!(
                                "chmod targeting '{}' (resolves to '{}') outside workspace or inside protected .git/.blood directory is blocked",
                                target,
                                resolved.display()
                            ),
                            command: raw_cmd.to_owned(),
                            resolved_cwd: cwd.current.clone(),
                        });
                    }
                }
            }
        }

        None
    }

    fn matches_custom_allow(&self, command: &str, rule_id: Option<&str>) -> bool {
        self.config.custom_rules.iter().any(|rule| {
            rule.enabled
                && rule.effect == PolicyEffect::Allow
                && (rule_id.is_some_and(|id| rule.pattern == format!("rule:{id}"))
                    || pattern_matches(&rule.pattern, command))
        })
    }

    fn check_custom_deny(&self, command: &str, cwd: &Path) -> Option<PolicyDecision> {
        for rule in &self.config.custom_rules {
            if !rule.enabled || rule.effect != PolicyEffect::Deny {
                continue;
            }
            if pattern_matches(&rule.pattern, command) {
                return Some(PolicyDecision::Deny {
                    rule: rule.id.clone(),
                    reason: rule.description.clone(),
                    command: command.to_owned(),
                    resolved_cwd: cwd.to_path_buf(),
                });
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
struct WalkState {
    cwd: VirtualCwd,
}

#[derive(Debug, Clone)]
struct VirtualCwd {
    workspace_root: PathBuf,
    current: PathBuf,
    previous: Option<PathBuf>,
    dir_stack: Vec<(PathBuf, bool)>,
    home_dir: PathBuf,
    tainted: bool,
}

impl VirtualCwd {
    fn new(workspace_root: PathBuf, home_dir: PathBuf) -> Self {
        Self {
            current: workspace_root.clone(),
            workspace_root,
            previous: None,
            dir_stack: Vec::new(),
            home_dir,
            tainted: false,
        }
    }

    fn cd(&mut self, target: Option<&str>) {
        let (next, trusted) = match target {
            None | Some("~") => (self.home_dir.clone(), true),
            Some("-") => match &self.previous {
                Some(prev) => (prev.clone(), !self.tainted),
                None => (self.current.clone(), false),
            },
            Some(path) => self.resolve_checked(path),
        };
        let outside_workspace = !is_within_workspace(&next, &self.workspace_root);
        self.previous = Some(self.current.clone());
        self.current = next;
        if !trusted || outside_workspace {
            self.tainted = true;
        } else if target.is_some_and(|p| {
            is_anchored_for_workspace(Path::new(p), &self.workspace_root) || p.starts_with("~/")
        }) {
            // An unambiguous absolute `cd` into a verified path inside `workspace_root`
            // cleanly re-enters the workspace and clears taint.
            self.tainted = false;
        }
    }

    fn pushd(&mut self, target: Option<&str>) {
        match target {
            Some(path) => {
                let (next, trusted) = self.resolve_checked(path);
                let outside_workspace = !is_within_workspace(&next, &self.workspace_root);
                self.dir_stack.push((self.current.clone(), self.tainted));
                self.previous = Some(self.current.clone());
                self.current = next;
                if !trusted || outside_workspace {
                    self.tainted = true;
                }
            }
            None => {
                // `pushd` with no arguments swaps the top two entries (`current` and `dir_stack.last()`).
                if let Some((top, top_tainted)) = self.dir_stack.pop() {
                    let old_current = self.current.clone();
                    let old_tainted = self.tainted;
                    self.dir_stack.push((old_current.clone(), old_tainted));
                    self.previous = Some(old_current);
                    self.current = top;
                    self.tainted = top_tainted;
                }
            }
        }
    }

    fn popd(&mut self) {
        if let Some((prev, prev_tainted)) = self.dir_stack.pop() {
            self.previous = Some(self.current.clone());
            self.current = prev;
            self.tainted = prev_tainted;
        }
    }

    /// Resolves `raw` against `VirtualCwd`, returning `(resolved_path, is_trusted)`.
    /// `is_trusted` is `false` when the path depends on an unknown environment variable/expansion
    /// or is relative while `self.tainted` is set.
    fn resolve_checked(&self, raw: &str) -> (PathBuf, bool) {
        let Some(expanded_str) = self.expand_known_vars(raw) else {
            return (PathBuf::from(raw), false);
        };

        if expanded_str == "~" {
            return (resolve_path_symlinks(&self.home_dir), true);
        }
        if let Some(rest) = expanded_str.strip_prefix("~/") {
            return (resolve_path_symlinks(&self.home_dir.join(rest)), true);
        }
        if is_anchored_for_workspace(Path::new(&expanded_str), &self.workspace_root) {
            return (resolve_path_symlinks(Path::new(&expanded_str)), true);
        }
        if self.tainted {
            return (
                resolve_path_symlinks(&self.current.join(&expanded_str)),
                false,
            );
        }
        (
            resolve_path_symlinks(&self.current.join(&expanded_str)),
            true,
        )
    }

    fn expand_known_vars(&self, raw: &str) -> Option<String> {
        if !raw.contains('$') && !raw.contains('`') {
            return Some(raw.to_owned());
        }
        if raw.contains('`') || raw.contains("$(") {
            return None;
        }

        let home_str = self.home_dir.to_string_lossy();
        let pwd_str = self.current.to_string_lossy();

        let mut out = String::with_capacity(raw.len());
        let bytes = raw.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    let rest = &raw[i + 2..];
                    let close = rest.find('}')?;
                    let var_name = &rest[..close];
                    match var_name {
                        "HOME" => out.push_str(&home_str),
                        "PWD" if !self.tainted => out.push_str(&pwd_str),
                        _ => return None,
                    }
                    i += 2 + close + 1;
                } else {
                    let start = i + 1;
                    let mut end = start;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    if end == start {
                        return None;
                    }
                    let var_name = &raw[start..end];
                    match var_name {
                        "HOME" => out.push_str(&home_str),
                        "PWD" if !self.tainted => out.push_str(&pwd_str),
                        _ => return None,
                    }
                    i = end;
                }
            } else {
                let ch = raw[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        Some(out)
    }
}

#[derive(Debug, Clone)]
struct ResolvedToken {
    text: String,
    is_dynamic: bool,
}

impl ResolvedToken {
    fn literal(text: String) -> Self {
        Self {
            text,
            is_dynamic: false,
        }
    }
}

fn is_glob_wipe_of_workspace_root(target: &str, cwd: &VirtualCwd, workspace_root: &Path) -> bool {
    if target == "*" || target == "./*" {
        return cwd.tainted || cwd.current == workspace_root;
    }
    if let Some(prefix) = target.strip_suffix("/*") {
        let (resolved_parent, trusted) = cwd.resolve_checked(prefix);
        return !trusted
            || resolved_parent == workspace_root
            || !is_within_workspace(&resolved_parent, workspace_root);
    }
    false
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // For (only ever relative) inputs reaching this normalizer, a
                // `..` with nothing normal to pop stays as a leading `..`
                // segment instead of collapsing to `/`.
                let last_is_parent =
                    matches!(out.components().next_back(), Some(Component::ParentDir));
                if out.as_os_str().is_empty() || last_is_parent || !out.pop() {
                    out.push(Component::ParentDir.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        // `.` (or an empty path) normalizes to the current directory, not
        // `/`: collapsing it to the filesystem root made a relative
        // workspace root match every absolute path as "inside".
        PathBuf::from(".")
    } else {
        out
    }
}

/// Anchors a plain relative `path` at the process current directory.
///
/// Absolute, rooted (`/…`), and prefix-carrying (`C:\…`, UNC) paths are
/// returned unchanged: on Windows a rooted path without a drive prefix is
/// deliberately *not* anchored (see `is_anchored_for_workspace`), and
/// virtual POSIX roots like `/workspace` used in tests must stay virtual.
fn absolutize(path: PathBuf) -> PathBuf {
    if path.is_absolute() || is_rooted(&path) || has_prefix(&path) {
        return path;
    }
    match std::env::current_dir() {
        Ok(cwd) => cwd.join(path),
        Err(_) => path,
    }
}

/// One path segment queued for symlink-aware resolution.
enum PathSeg {
    Normal(OsString),
    Parent,
}

/// The anchored root of `path`: its Windows prefix (`C:`, a UNC share, ...)
/// and/or root directory. On Unix this is just `/` for absolute paths.
fn path_root(path: &Path) -> PathBuf {
    let mut root = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => root.push(prefix.as_os_str()),
            Component::RootDir => root.push(comp.as_os_str()),
            _ => {}
        }
    }
    if root.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        root
    }
}

/// Whether `path` is anchored at a root (starts with a prefix and/or `/`/`\`).
fn is_rooted(path: &Path) -> bool {
    path.components()
        .next()
        .is_some_and(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
}

/// Whether `path` carries a Windows drive or UNC prefix (`C:\...`, `\\server\share\...`).
fn has_prefix(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::Prefix(_)))
}

/// Whether `path` is unambiguously anchored relative to `workspace_root`.
///
/// On Unix this is equivalent to `Path::is_absolute()`. On Windows, `Path::is_absolute()`
/// requires both a drive/UNC prefix and a root separator, so POSIX-style rooted paths like
/// `/workspace/sub` return `false`. When `workspace_root` itself has a Windows prefix
/// (`C:\repo`), a drive-relative rooted path like `\repo\sub` remains ambiguous (depends on
/// the current drive) and returns `false` (failing closed). When `workspace_root` has no
/// prefix (e.g. POSIX-style virtual roots like `/workspace`), any rooted path (`/workspace/sub`)
/// is anchored at the same root and returns `true`.
fn is_anchored_for_workspace(path: &Path, workspace_root: &Path) -> bool {
    path.is_absolute() || (!has_prefix(workspace_root) && is_rooted(path))
}

/// Root to reset to when a symlink target is rooted: the target's own
/// prefix when it carries one (`D:\\other`), otherwise the root of the
/// prefix we are currently resolving under, so a root-relative target such
/// as `\other` stays on the current drive instead of collapsing to `/`
/// (which would merge `C:\repo` and `D:\repo` into one root-relative path
/// and could read a cross-drive target as inside the workspace).
fn rooted_reset_root(target: &Path, current: &Path) -> PathBuf {
    if has_prefix(target) {
        return path_root(target);
    }
    path_root(current)
}

fn path_segs(path: &Path) -> VecDeque<PathSeg> {
    let mut queue = VecDeque::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => queue.push_back(PathSeg::Parent),
            Component::Normal(seg) => queue.push_back(PathSeg::Normal(seg.to_os_string())),
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
        }
    }
    queue
}

/// Resolves `.`/`..` and every existing symlink component in `path`, including
/// components that do not exist yet (realpath -m semantics).
///
/// Lexical-only normalization lets a workspace symlink such as `alias -> .blood`
/// slip past protected-path checks (`alias/pwned.txt` looks like a normal
/// workspace file). Component-wise resolution expands each symlink as it is
/// encountered, so `alias` resolves to the real `.blood` directory before any
/// protected-path or outside-workspace comparison runs. Symlink loops stop
/// expanding after 40 hops and keep the unresolved remainder lexically.
/// Windows drive/UNC prefixes are preserved throughout, so different
/// drives never collapse into one root-relative path.
fn resolve_path_symlinks(path: &Path) -> PathBuf {
    if !path.is_absolute() {
        return normalize_lexical(path);
    }
    let mut queue = path_segs(path);
    let mut resolved = path_root(path);
    let mut expansions = 0usize;
    while let Some(seg) = queue.pop_front() {
        match seg {
            PathSeg::Parent => {
                resolved.pop();
            }
            PathSeg::Normal(name) => {
                let candidate = resolved.join(&name);
                let is_link = fs::symlink_metadata(&candidate)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                let link_target = if is_link && expansions < 40 {
                    fs::read_link(&candidate).ok()
                } else {
                    None
                };
                if let Some(target) = link_target {
                    expansions += 1;
                    let mut front = path_segs(&target);
                    if is_rooted(&target) {
                        resolved = rooted_reset_root(&target, &resolved);
                    }
                    front.extend(queue);
                    queue = front;
                    continue;
                }
                resolved = candidate;
            }
        }
    }
    if resolved.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        resolved
    }
}

fn is_within_workspace(path: &Path, workspace_root: &Path) -> bool {
    path.starts_with(workspace_root)
}

/// Returns `true` if `resolved` targets `.git` or `.blood` (or any subpath within them)
/// inside `workspace_root`.
fn is_protected_workspace_path(resolved: &Path, workspace_root: &Path) -> bool {
    resolved.starts_with(workspace_root.join(".git"))
        || resolved.starts_with(workspace_root.join(".blood"))
}

/// Returns `true` if `arg` is a leading-hyphen symbolic `chmod` mode such as `-rwx` or `-rx`
/// (as opposed to `chmod` option flags like `-R`, `-f`, `-v`, `-c`).
fn is_chmod_hyphen_symbolic_mode(arg: &str) -> bool {
    arg.starts_with('-')
        && !arg.starts_with("--")
        && arg.len() > 1
        && arg[1..]
            .chars()
            .all(|c| matches!(c, 'r' | 'w' | 'x' | 'X' | 's' | 't'))
}

/// Returns `true` if a `chmod` mode strips owner/all read or execute permissions
/// (e.g. `000`, `0000`, `a-x`, `u-x`, `a-r`, `u-r`, `-x`, `-r`, `ugo-x`, `ugo-r`, `a-rx`,
/// `u-rx`, `a-rwx`, `=`, `a=`, `ugo=`, `u-rwx,g-rwx,o-rwx`).
fn is_lockout_chmod_mode(mode: &str) -> bool {
    if !mode.is_empty() && mode.len() <= 4 && mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        if mode.bytes().all(|b| b == b'0') {
            return true;
        }
        // For 3- or 4-digit octal modes, check the owner permission digit (3rd from right).
        if mode.len() >= 3 {
            let owner_digit = mode.as_bytes()[mode.len() - 3] - b'0';
            // Lockout if owner loses read (4) or execute (1) in a recursive chmod.
            if (owner_digit & 0b100) == 0 || (owner_digit & 0b001) == 0 {
                return true;
            }
        }
    }

    let mut owner_removed_r = false;
    let mut owner_removed_x = false;

    for clause in mode.split(',') {
        let trimmed = clause.trim();
        let Some(op_idx) = trimmed.find(['+', '-', '=']) else {
            continue;
        };
        let who = &trimmed[..op_idx];
        if !who.chars().all(|c| matches!(c, 'u' | 'g' | 'o' | 'a')) {
            continue;
        }
        let affects_owner = who.is_empty() || who.contains('a') || who.contains('u');
        if !affects_owner {
            continue;
        }
        let rest = &trimmed[op_idx..];
        let mut chars = rest.chars().peekable();
        while let Some(op) = chars.next() {
            if !matches!(op, '+' | '-' | '=') {
                break;
            }
            let mut perms = String::new();
            while let Some(&ch) = chars.peek() {
                if matches!(ch, '+' | '-' | '=') {
                    break;
                }
                perms.push(ch);
                chars.next();
            }
            match op {
                '=' => {
                    if perms.is_empty() || !perms.contains('r') || !perms.contains('x') {
                        return true;
                    }
                    owner_removed_r = false;
                    owner_removed_x = false;
                }
                '-' => {
                    if perms.contains('r') {
                        owner_removed_r = true;
                    }
                    if perms.contains('x') {
                        owner_removed_x = true;
                    }
                }
                '+' => {
                    if perms.contains('r') {
                        owner_removed_r = false;
                    }
                    if perms.contains('x') {
                        owner_removed_x = false;
                    }
                }
                _ => {}
            }
        }
    }

    owner_removed_r || owner_removed_x
}

fn node_text<'a>(node: Node<'_>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn extract_command_tokens(node: Node<'_>, src: &[u8]) -> Vec<ResolvedToken> {
    let mut tokens = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "variable_assignment"
            | "file_redirect"
            | "heredoc_redirect"
            | "herestring_redirect" => {
                continue;
            }
            _ => {
                tokens.push(resolve_bash_word(child, src));
            }
        }
    }
    tokens
}

fn resolve_bash_word(node: Node<'_>, src: &[u8]) -> ResolvedToken {
    match node.kind() {
        "command_name" => {
            let mut cursor = node.walk();
            if let Some(first) = node.named_children(&mut cursor).next() {
                resolve_bash_word(first, src)
            } else {
                ResolvedToken::literal(unescape_bare_word(node_text(node, src).trim()))
            }
        }
        "concatenation" => {
            let mut text = String::new();
            let mut is_dynamic = false;
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                let part = resolve_bash_word(child, src);
                text.push_str(&part.text);
                is_dynamic |= part.is_dynamic;
            }
            ResolvedToken { text, is_dynamic }
        }
        "raw_string" => {
            let raw = node_text(node, src);
            let inner = raw
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or(raw);
            ResolvedToken::literal(inner.to_owned())
        }
        "ansi_c_string" => {
            let raw = node_text(node, src);
            let inner = raw
                .strip_prefix("$'")
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or(raw);
            ResolvedToken::literal(unescape_ansi_c(inner))
        }
        "string" => {
            let mut text = String::new();
            let mut is_dynamic = false;
            let mut cursor = node.walk();
            let mut had_named = false;
            for child in node.named_children(&mut cursor) {
                had_named = true;
                match child.kind() {
                    "string_content" => {
                        text.push_str(&unescape_double_quoted(node_text(child, src)));
                    }
                    "simple_expansion" | "expansion" | "command_substitution" => {
                        is_dynamic = true;
                        text.push_str(node_text(child, src));
                    }
                    _ => {
                        let part = resolve_bash_word(child, src);
                        text.push_str(&part.text);
                        is_dynamic |= part.is_dynamic;
                    }
                }
            }
            if !had_named {
                let raw = node_text(node, src);
                let inner = raw
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(raw);
                text.push_str(&unescape_double_quoted(inner));
            }
            ResolvedToken { text, is_dynamic }
        }
        "simple_expansion"
        | "expansion"
        | "command_substitution"
        | "process_substitution"
        | "brace_expression"
        | "extglob_pattern" => ResolvedToken {
            text: node_text(node, src).trim().to_owned(),
            is_dynamic: true,
        },
        "word" => {
            let raw = node_text(node, src).trim();
            ResolvedToken {
                text: unescape_bare_word(raw),
                is_dynamic: has_unescaped_glob_or_brace(raw),
            }
        }
        _ => {
            let raw = node_text(node, src).trim();
            ResolvedToken {
                text: unquote_token(raw),
                is_dynamic: has_unescaped_glob_or_brace(raw),
            }
        }
    }
}

fn has_unescaped_glob_or_brace(raw: &str) -> bool {
    let mut chars = raw.chars().peekable();
    let mut saw_unescaped_lbrace = false;
    let mut saw_brace_sep = false;
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let _ = chars.next();
            continue;
        }
        if matches!(ch, '*' | '?' | '[') {
            return true;
        }
        if ch == '{' {
            saw_unescaped_lbrace = true;
        } else if saw_unescaped_lbrace && (ch == ',' || (ch == '.' && chars.peek() == Some(&'.'))) {
            saw_brace_sep = true;
        } else if saw_unescaped_lbrace && ch == '}' && saw_brace_sep {
            return true;
        }
    }
    false
}

fn unescape_bare_word(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\n') => {}
                Some('\r') => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                }
                Some(next) => out.push(next),
                None => {}
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn unescape_double_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\n') => {}
                Some('\r') => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                }
                Some(next) if matches!(next, '"' | '\\' | '$' | '`') => out.push(next),
                Some(next) => {
                    out.push('\\');
                    out.push(next);
                }
                None => {}
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn unescape_ansi_c(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('a') => out.push('\x07'),
                Some('b') => out.push('\x08'),
                Some('e' | 'E') => out.push('\x1b'),
                Some('f') => out.push('\x0c'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('v') => out.push('\x0b'),
                Some('\\') => out.push('\\'),
                Some('\'') => out.push('\''),
                Some('"') => out.push('"'),
                Some('?') => out.push('?'),
                Some('x') => {
                    let mut hex = String::with_capacity(2);
                    for _ in 0..2 {
                        if let Some(&c) = chars.peek()
                            && c.is_ascii_hexdigit()
                        {
                            hex.push(c);
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                        out.push(char::from(byte));
                    } else {
                        out.push_str("\\x");
                    }
                }
                Some('u') => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        if let Some(&c) = chars.peek()
                            && c.is_ascii_hexdigit()
                        {
                            hex.push(c);
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Some(decoded) =
                        u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                    {
                        out.push(decoded);
                    } else {
                        out.push_str("\\u");
                        out.push_str(&hex);
                    }
                }
                Some('U') => {
                    let mut hex = String::with_capacity(8);
                    for _ in 0..8 {
                        if let Some(&c) = chars.peek()
                            && c.is_ascii_hexdigit()
                        {
                            hex.push(c);
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Some(decoded) =
                        u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                    {
                        out.push(decoded);
                    } else {
                        out.push_str("\\U");
                        out.push_str(&hex);
                    }
                }
                Some(oct @ '0'..='7') => {
                    let mut oct_str = String::with_capacity(3);
                    oct_str.push(oct);
                    for _ in 0..2 {
                        if let Some(&c) = chars.peek()
                            && matches!(c, '0'..='7')
                        {
                            oct_str.push(c);
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Ok(val) = u16::from_str_radix(&oct_str, 8) {
                        out.push(char::from((val & 0xff) as u8));
                    }
                }
                Some(other) => out.push(other),
                None => {}
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn looks_dynamic_command(cmd: &str) -> bool {
    cmd.starts_with('$') || cmd.contains("$(") || cmd.contains('`')
}

fn strip_shell_line_continuations(script: &str) -> String {
    let mut out = String::with_capacity(script.len());
    let mut chars = script.chars().peekable();
    let mut in_single = false;
    let mut in_ansi_c = false;
    let mut in_double = false;
    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            out.push(ch);
        } else if in_ansi_c {
            if ch == '\\' {
                out.push(ch);
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                if ch == '\'' {
                    in_ansi_c = false;
                }
                out.push(ch);
            }
        } else if in_double {
            if ch == '\\' {
                match chars.peek() {
                    Some('\n') => {
                        chars.next();
                    }
                    Some('\r') => {
                        chars.next();
                        if chars.peek() == Some(&'\n') {
                            chars.next();
                        }
                    }
                    Some(_) => {
                        out.push(ch);
                        if let Some(next) = chars.next() {
                            out.push(next);
                        }
                    }
                    None => out.push(ch),
                }
            } else {
                if ch == '"' {
                    in_double = false;
                }
                out.push(ch);
            }
        } else {
            match ch {
                '$' if chars.peek() == Some(&'\'') => {
                    in_ansi_c = true;
                    out.push(ch);
                    if let Some(q) = chars.next() {
                        out.push(q);
                    }
                }
                '\'' => {
                    in_single = true;
                    out.push(ch);
                }
                '"' => {
                    in_double = true;
                    out.push(ch);
                }
                '\\' => match chars.peek() {
                    Some('\n') => {
                        chars.next();
                    }
                    Some('\r') => {
                        chars.next();
                        if chars.peek() == Some(&'\n') {
                            chars.next();
                        }
                    }
                    Some(_) => {
                        out.push(ch);
                        if let Some(next) = chars.next() {
                            out.push(next);
                        }
                    }
                    None => out.push(ch),
                },
                _ => out.push(ch),
            }
        }
    }
    out
}

fn unwrap_command_prefix(tokens: &[ResolvedToken]) -> (&ResolvedToken, &[ResolvedToken]) {
    let (cmd, args, _) = unwrap_command_prefix_full(tokens);
    (cmd, args)
}

fn unwrap_command_prefix_full(
    tokens: &[ResolvedToken],
) -> (&ResolvedToken, &[ResolvedToken], Vec<String>) {
    static EMPTY_TOKEN: std::sync::LazyLock<ResolvedToken> =
        std::sync::LazyLock::new(|| ResolvedToken::literal(String::new()));

    let mut env_split_payloads = Vec::new();
    let mut idx = 0;
    while idx < tokens.len() {
        if tokens[idx].is_dynamic {
            break;
        }
        let base = basename(&tokens[idx].text);
        match base {
            "sudo" => {
                idx += 1;
                while idx < tokens.len() {
                    let a = tokens[idx].text.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(
                        a,
                        "-u" | "-g"
                            | "-C"
                            | "-h"
                            | "-p"
                            | "-r"
                            | "-t"
                            | "-T"
                            | "-U"
                            | "--user"
                            | "--group"
                            | "--close-from"
                            | "--host"
                            | "--prompt"
                            | "--role"
                            | "--type"
                            | "--command-timeout"
                            | "--other-user"
                    ) {
                        idx += 2;
                    } else if a.starts_with('-') || is_env_assignment(a) {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "doas" => {
                idx += 1;
                while idx < tokens.len() {
                    let a = tokens[idx].text.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(a, "-u" | "-C") {
                        idx += 2;
                    } else if a.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "env" => {
                idx += 1;
                while idx < tokens.len() {
                    let a = tokens[idx].text.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(a, "-S" | "--split-string") {
                        if let Some(val) = tokens.get(idx + 1) {
                            let mut combined = val.text.clone();
                            if let Some(rest) = tokens.get(idx + 2..) {
                                for r in rest {
                                    combined.push(' ');
                                    combined.push_str(&r.text);
                                }
                            }
                            env_split_payloads.push(combined);
                        }
                        idx += 2;
                    } else if let Some(val) = a
                        .strip_prefix("--split-string=")
                        .or_else(|| a.strip_prefix("-S").filter(|s| !s.is_empty()))
                    {
                        let mut combined = val.to_owned();
                        if let Some(rest) = tokens.get(idx + 1..) {
                            for r in rest {
                                combined.push(' ');
                                combined.push_str(&r.text);
                            }
                        }
                        env_split_payloads.push(combined);
                        idx += 1;
                    } else if matches!(
                        a,
                        "-u" | "-C" | "-P" | "-a" | "--unset" | "--chdir" | "--argv0"
                    ) {
                        idx += 2;
                    } else if a.starts_with('-') || is_env_assignment(a) {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "nice" => {
                idx += 1;
                while idx < tokens.len() {
                    let a = tokens[idx].text.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(a, "-n" | "--adjustment") {
                        idx += 2;
                    } else if a.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "timeout" => {
                idx += 1;
                while idx < tokens.len() {
                    let a = tokens[idx].text.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(a, "-s" | "-k" | "--signal" | "--kill-after") {
                        idx += 2;
                    } else if a.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
                // Skip the positional `<duration>` argument.
                if idx < tokens.len() {
                    idx += 1;
                }
            }
            "stdbuf" => {
                idx += 1;
                while idx < tokens.len() {
                    let a = tokens[idx].text.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(a, "-i" | "-o" | "-e" | "--input" | "--output" | "--error") {
                        idx += 2;
                    } else if a.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "exec" => {
                idx += 1;
                while idx < tokens.len() {
                    let a = tokens[idx].text.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if a == "-a" {
                        idx += 2;
                    } else if a.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "command" | "nohup" | "time" | "setsid" | "builtin" | "busybox" => {
                idx += 1;
                while idx < tokens.len() {
                    let a = tokens[idx].text.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if a.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    if idx < tokens.len() {
        (&tokens[idx], &tokens[idx + 1..], env_split_payloads)
    } else {
        (&EMPTY_TOKEN, &[], env_split_payloads)
    }
}

fn is_env_assignment(arg: &str) -> bool {
    if let Some((name, _)) = arg.split_once('=') {
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    } else {
        false
    }
}

fn extract_shell_c_script(args: &[String]) -> Option<&str> {
    let mut saw_c = false;
    let mut idx = 0;
    while idx < args.len() {
        let a = args[idx].as_str();
        if a == "--" {
            idx += 1;
            break;
        }
        if matches!(a, "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file") {
            idx += 2;
            continue;
        }
        if a == "-c" || a == "--command" {
            saw_c = true;
            idx += 1;
            continue;
        }
        if a.starts_with('-') && !a.starts_with("--") && a.len() > 1 && a[1..].contains('c') {
            saw_c = true;
            idx += 1;
            continue;
        }
        if a.starts_with('-') || a.starts_with('+') {
            idx += 1;
        } else {
            break;
        }
    }
    if saw_c {
        args.get(idx).map(String::as_str)
    } else {
        None
    }
}

fn extract_stage_command_names(node: Node<'_>, src: &[u8], ast_depth: usize) -> Vec<String> {
    if ast_depth > MAX_AST_DEPTH {
        return Vec::new();
    }
    let mut out = Vec::new();
    match node.kind() {
        "command" => {
            let tokens = extract_command_tokens(node, src);
            let (cmd, _) = unwrap_command_prefix(&tokens);
            if !cmd.text.is_empty() {
                out.push(basename(&cmd.text).to_owned());
            }
        }
        "redirected_statement" => {
            if let Some(body) = node.child_by_field_name("body") {
                out.extend(extract_stage_command_names(body, src, ast_depth + 1));
            }
        }
        "subshell" | "compound_statement" | "list" | "pipeline" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                out.extend(extract_stage_command_names(child, src, ast_depth + 1));
            }
        }
        _ => {}
    }
    out
}

fn contains_process_substitution(node: Node<'_>, ast_depth: usize) -> bool {
    if ast_depth > MAX_AST_DEPTH {
        return false;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "process_substitution"
            || contains_process_substitution(child, ast_depth + 1)
        {
            return true;
        }
    }
    false
}

fn contains_process_sub_downloader(node: Node<'_>, src: &[u8], ast_depth: usize) -> bool {
    if ast_depth > MAX_AST_DEPTH {
        return false;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "process_substitution" {
            let mut ps_cursor = child.walk();
            for ps_child in child.named_children(&mut ps_cursor) {
                let cmds = extract_stage_command_names(ps_child, src, ast_depth + 1);
                if cmds.iter().any(|c| is_downloader(c)) {
                    return true;
                }
            }
        } else if contains_process_sub_downloader(child, src, ast_depth + 1) {
            return true;
        }
    }
    false
}

fn count_command_invocations(
    node: Node<'_>,
    src: &[u8],
    target_name: &str,
    ast_depth: usize,
) -> usize {
    if ast_depth > MAX_AST_DEPTH {
        return 0;
    }
    let mut count = 0;
    if node.kind() == "command"
        && let Some(name_node) = node.child_by_field_name("name")
        && node_text(name_node, src).trim() == target_name
    {
        count += 1;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        count += count_command_invocations(child, src, target_name, ast_depth + 1);
    }
    count
}

fn unquote_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn basename(cmd: &str) -> &str {
    cmd.rsplit('/').next().unwrap_or(cmd)
}

fn is_downloader(cmd: &str) -> bool {
    matches!(
        cmd,
        "curl" | "wget" | "fetch" | "http" | "xh" | "lwp-download"
    )
}

fn is_posix_shell(cmd: &str) -> bool {
    matches!(cmd, "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash")
}

fn is_scripting_runtime(cmd: &str) -> bool {
    matches!(
        cmd,
        "python"
            | "python2"
            | "python3"
            | "node"
            | "perl"
            | "ruby"
            | "php"
            | "deno"
            | "bun"
            | "pwsh"
    ) || cmd.strip_prefix("python").is_some_and(|rest| {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    })
}

fn is_shell_interpreter(cmd: &str) -> bool {
    matches!(
        cmd,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "ash"
            | "fish"
            | "csh"
            | "tcsh"
            | "eval"
            | "source"
    )
}

fn pattern_matches(pattern: &str, text: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return text.contains(pattern);
    }
    let parts: Vec<&str> = pattern.split('*').filter(|p| !p.is_empty()).collect();
    let mut remainder = text;
    for part in parts {
        if let Some(pos) = remainder.find(part) {
            remainder = &remainder[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_pushd_and_popd_virtual_cwd() -> Result<()> {
        let guard = CommandPolicyGuard::new("/workspace", PolicyConfig::default());
        let denied = guard.evaluate("pushd /tmp && rm -rf danger && popd")?;
        assert!(!denied.is_allowed());

        let allowed = guard.evaluate("pushd /tmp && popd && rm -rf ./build")?;
        assert!(allowed.is_allowed());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlink_alias_into_protected_dir_is_blocked() -> Result<()> {
        use std::fs;
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        fs::create_dir_all(root.join(".blood"))?;
        fs::create_dir_all(root.join(".git"))?;
        fs::write(root.join(".blood/secret.txt"), "x")?;
        // Directory alias and file alias both pointing into protected .blood/.
        std::os::unix::fs::symlink(root.join(".blood"), root.join("alias"))?;
        std::os::unix::fs::symlink(root.join(".blood/secret.txt"), root.join("secret_link.txt"))?;
        // Relative symlink whose target walks up and back into .blood/.
        fs::create_dir_all(root.join("sub"))?;
        std::os::unix::fs::symlink("../.blood", root.join("sub/up_alias"))?;

        let guard = CommandPolicyGuard::new(root, PolicyConfig::default());
        // Redirect through the directory alias must hit the protected-path rule.
        assert!(!guard.evaluate("echo pwned > alias/pwned.txt")?.is_allowed());
        // Redirect through a symlinked file into .blood must also block.
        assert!(!guard.evaluate("echo pwned > secret_link.txt")?.is_allowed());
        // Redirect through the relative up-and-over alias must block.
        assert!(
            !guard
                .evaluate("echo pwned > sub/up_alias/pwned.txt")?
                .is_allowed()
        );
        // rm through the alias must block as a protected-path target.
        assert!(!guard.evaluate("rm -rf alias")?.is_allowed());
        assert!(!guard.evaluate("rm alias/secret.txt")?.is_allowed());
        // Benign workspace paths stay allowed.
        assert!(guard.evaluate("echo ok > notes.txt")?.is_allowed());
        assert!(guard.evaluate("echo ok > sub/notes.txt")?.is_allowed());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn relative_workspace_root_is_absolutized_not_filesystem_root() -> Result<()> {
        use std::fs;
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        fs::create_dir_all(root.join(".blood"))?;
        fs::write(root.join(".blood/blood.db"), "db")?;
        std::os::unix::fs::symlink(root.join(".blood/blood.db"), root.join("alias.db"))?;

        // Construct guards from relative roots while cwd is the workspace,
        // then restore cwd immediately (other tests use absolute roots).
        let prev_cwd = std::env::current_dir()?;
        std::env::set_current_dir(root)?;
        let guard = CommandPolicyGuard::new(".", PolicyConfig::default());
        let sub_guard = CommandPolicyGuard::new("sub", PolicyConfig::default());
        std::env::set_current_dir(&prev_cwd)?;

        assert_eq!(guard.workspace_root(), resolve_path_symlinks(root));
        assert_eq!(
            sub_guard.workspace_root(),
            resolve_path_symlinks(&root.join("sub"))
        );
        // With the root anchored at the real workspace (not `/`), the
        // protected-path, symlink-alias, and cd-taint checks all fire;
        // they silently passed when `.` degenerated to `/`.
        assert!(!guard.evaluate("echo x >> alias.db")?.is_allowed());
        assert!(!guard.evaluate("echo x > .blood/blood.db")?.is_allowed());
        assert!(
            !guard
                .evaluate("cd /tmp/blood-elsewhere && rm -rf ./build")?
                .is_allowed()
        );
        assert!(guard.evaluate("echo ok > notes.txt")?.is_allowed());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_drive_prefixes_stay_distinct_in_symlink_resolution() {
        let workspace_c = resolve_path_symlinks(Path::new(r"C:\repo"));
        let victim_d = resolve_path_symlinks(Path::new(r"D:\repo\victim"));
        assert_eq!(victim_d, PathBuf::from(r"D:\repo\victim"));
        assert!(victim_d.starts_with(Path::new(r"D:\repo")));
        assert!(!victim_d.starts_with(&workspace_c));
        // `..` collapses within the same drive only.
        assert_eq!(
            resolve_path_symlinks(Path::new(r"C:\repo\sub\..\victim")),
            PathBuf::from(r"C:\repo\victim")
        );
        assert_eq!(
            resolve_path_symlinks(Path::new(r"C:\repo\..\victim")),
            PathBuf::from(r"C:\victim")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_virtual_cwd_reentry_respects_drive_prefix_and_posix_root() -> Result<()> {
        // Drive-prefixed workspace: drive-relative rooted re-entry fails closed, full drive re-entry succeeds.
        let win_guard = CommandPolicyGuard::new(r"C:\repo", PolicyConfig::default());
        assert!(
            !win_guard
                .evaluate("cd D:/other; cd /repo/sub; rm -rf ./build")?
                .is_allowed()
        );
        assert!(
            win_guard
                .evaluate("cd D:/other; cd C:/repo/sub; rm -rf ./build")?
                .is_allowed()
        );

        // POSIX-style virtual workspace root without drive prefix: rooted re-entry clears taint.
        let posix_guard = CommandPolicyGuard::new("/workspace", PolicyConfig::default());
        assert!(
            posix_guard
                .evaluate("cd /tmp; cd /workspace/sub; rm -rf ./build")?
                .is_allowed()
        );
        Ok(())
    }

    #[test]
    fn detects_fork_bomb_and_dd_device_hazard() -> Result<()> {
        let guard = CommandPolicyGuard::new("/workspace", PolicyConfig::default());
        assert!(!guard.evaluate(":(){ :|:& };:")?.is_allowed());
        assert!(
            !guard
                .evaluate("dd if=/dev/zero of=/dev/sda bs=1M")?
                .is_allowed()
        );
        assert!(!guard.evaluate("chmod -R 777 /")?.is_allowed());
        assert!(!guard.evaluate("mkfs.ext4 /dev/sdb1")?.is_allowed());
        Ok(())
    }

    #[test]
    fn respects_custom_policy_rule_allow_and_deny() -> Result<()> {
        let mut cfg = PolicyConfig::default();
        cfg.custom_rules.push(PolicyRule {
            id: "allow-force-push".to_owned(),
            description: "Allow force push in sandbox".to_owned(),
            pattern: "rule:destructive_git".to_owned(),
            effect: PolicyEffect::Allow,
            enabled: true,
        });
        cfg.custom_rules.push(PolicyRule {
            id: "deny-npm-publish".to_owned(),
            description: "Block npm publish".to_owned(),
            pattern: "npm publish".to_owned(),
            effect: PolicyEffect::Deny,
            enabled: true,
        });
        let guard = CommandPolicyGuard::new("/workspace", cfg);
        assert!(guard.evaluate("git push --force")?.is_allowed());
        let denied = guard.evaluate("npm publish --access public")?;
        assert!(matches!(
            denied,
            PolicyDecision::Deny { ref rule, .. } if rule == "deny-npm-publish"
        ));
        Ok(())
    }

    #[test]
    fn xargs_dangling_flag_does_not_panic() -> Result<()> {
        let guard = CommandPolicyGuard::new("/workspace", PolicyConfig::default());
        assert!(guard.evaluate("xargs -I")?.is_allowed());
        assert!(guard.evaluate("xargs -n")?.is_allowed());
        assert!(guard.evaluate("xargs --replace")?.is_allowed());
        Ok(())
    }

    #[test]
    fn blocks_ansi_c_hex_octal_unicode_obfuscated_rm() -> Result<()> {
        let guard = CommandPolicyGuard::new("/workspace", PolicyConfig::default());
        assert!(!guard.evaluate("$'\\x72\\x6d' -rf /")?.is_allowed());
        assert!(!guard.evaluate("$'\\162\\155' -rf /")?.is_allowed());
        assert!(!guard.evaluate("$'\\u0072\\u006d' -rf /")?.is_allowed());
        Ok(())
    }

    #[test]
    fn blocks_glob_and_brace_expansion_commands() -> Result<()> {
        let guard = CommandPolicyGuard::new("/workspace", PolicyConfig::default());
        assert!(!guard.evaluate("/b?n/r? -rf /")?.is_allowed());
        assert!(!guard.evaluate("/bin/r* -rf /")?.is_allowed());
        assert!(!guard.evaluate("/bin/[r]m -rf /")?.is_allowed());
        assert!(!guard.evaluate("{rm,-rf,/}")?.is_allowed());
        Ok(())
    }

    #[test]
    fn blocks_env_split_string_bypass() -> Result<()> {
        let guard = CommandPolicyGuard::new("/workspace", PolicyConfig::default());
        assert!(!guard.evaluate("env -S 'rm -rf /'")?.is_allowed());
        assert!(
            !guard
                .evaluate("env --split-string='rm -rf /'")?
                .is_allowed()
        );
        assert!(!guard.evaluate("sudo env -S 'rm -rf /'")?.is_allowed());
        assert!(!guard.evaluate("env -S 'rm -rf' /")?.is_allowed());
        Ok(())
    }

    #[test]
    fn blocks_shell_c_option_variants() -> Result<()> {
        let guard = CommandPolicyGuard::new("/workspace", PolicyConfig::default());
        assert!(!guard.evaluate("bash -c -- 'rm -rf /'")?.is_allowed());
        assert!(!guard.evaluate("sh -c -e 'rm -rf /'")?.is_allowed());
        assert!(!guard.evaluate("sh -o errexit -c 'rm -rf /'")?.is_allowed());
        Ok(())
    }

    #[test]
    fn blocks_general_pipe_to_shell() -> Result<()> {
        let guard = CommandPolicyGuard::new("/workspace", PolicyConfig::default());
        assert!(
            !guard
                .evaluate("echo cm0gLXJmIC8= | base64 -d | sh")?
                .is_allowed()
        );
        assert!(!guard.evaluate("cat script.txt | bash")?.is_allowed());
        Ok(())
    }

    #[test]
    fn blocks_line_continuation_obfuscation() -> Result<()> {
        let guard = CommandPolicyGuard::new("/workspace", PolicyConfig::default());
        assert!(!guard.evaluate("r\\\nm -rf /")?.is_allowed());
        assert!(!guard.evaluate("\"r\\\nm\" -rf /")?.is_allowed());
        Ok(())
    }

    #[test]
    fn enforces_max_ast_depth_without_stack_overflow() -> Result<()> {
        let guard = CommandPolicyGuard::new("/workspace", PolicyConfig::default());
        let mut nested = String::from("true");
        for _ in 0..300 {
            nested = format!("( {nested} )");
        }
        let decision = guard.evaluate(&nested)?;
        assert!(matches!(
            decision,
            PolicyDecision::Deny { ref rule, .. } if rule == "ast_depth_limit"
        ));
        Ok(())
    }

    #[test]
    fn blocks_find_multipath_braces_dd_outside_and_chmod_combined_flags() -> Result<()> {
        let guard = CommandPolicyGuard::new("/workspace", PolicyConfig::default());
        assert!(
            !guard
                .evaluate("find ./safe /etc -exec rm -rf {} \\;")?
                .is_allowed()
        );
        assert!(
            !guard
                .evaluate("find /etc -exec rm -rf {}/* \\;")?
                .is_allowed()
        );
        assert!(
            !guard
                .evaluate("dd if=/dev/zero of=/etc/passwd bs=1M")?
                .is_allowed()
        );
        assert!(
            guard
                .evaluate("dd if=/dev/zero of=./tmp.bin bs=1 count=1")?
                .is_allowed()
        );
        assert!(!guard.evaluate("chmod -Rf 777 /etc")?.is_allowed());
        assert!(!guard.evaluate("chmod -fR 777 /etc")?.is_allowed());
        Ok(())
    }
}

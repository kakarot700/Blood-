//! `tree-sitter-bash` AST destructive-command policy guard with `virtual_cwd` tracking.
//!
//! Parses shell scripts into a concrete syntax tree and walks lists (`&&`, `||`, `;`),
//! pipelines, subshells, compound statements, command substitutions (`$(...)`, backticks),
//! and file redirections (`>`, `>>`, `&>`) while tracking `cd`/`pushd`/`popd` directory
//! transitions relative to `workspace_root`.

use crate::error::{ExecError, Result};
use blood_core::{PolicyEffect, PolicyRule};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use tree_sitter::{Node, Parser};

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
        let workspace_root = normalize_lexical(&workspace_root.into());
        let home_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|p| normalize_lexical(&p))
            .unwrap_or_else(|| PathBuf::from("/root"));
        Self {
            workspace_root,
            home_dir,
            config,
        }
    }

    /// Overrides the home directory used when resolving `~` paths (useful for deterministic tests).
    #[must_use]
    pub fn with_home_dir(mut self, home_dir: impl Into<PathBuf>) -> Self {
        self.home_dir = normalize_lexical(&home_dir.into());
        self
    }

    /// Returns the normalized workspace root.
    #[must_use]
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Evaluates a shell script or command string using a `tree-sitter-bash` concrete syntax tree.
    pub fn evaluate(&self, script: &str) -> Result<PolicyDecision> {
        let trimmed = script.trim();
        if trimmed.is_empty() {
            return Ok(PolicyDecision::Allow);
        }

        // Check top-level custom Allow rules first.
        if self.matches_custom_allow(trimmed, None) {
            return Ok(PolicyDecision::Allow);
        }
        if let Some(decision) = self.check_custom_deny(trimmed, &self.workspace_root) {
            return Ok(decision);
        }

        let mut parser = Parser::new();
        let language = tree_sitter_bash::LANGUAGE.into();
        parser
            .set_language(&language)
            .map_err(|e| ExecError::Parse(format!("failed to load tree-sitter-bash: {e}")))?;

        let tree = parser.parse(script, None).ok_or_else(|| {
            ExecError::Parse("tree-sitter-bash returned no parse tree".to_owned())
        })?;

        let mut state = WalkState {
            cwd: VirtualCwd::new(self.workspace_root.clone(), self.home_dir.clone()),
        };

        if let Some(denial) = self.walk_node(tree.root_node(), script.as_bytes(), &mut state) {
            return Ok(denial);
        }

        Ok(PolicyDecision::Allow)
    }

    fn walk_node(
        &self,
        node: Node<'_>,
        src: &[u8],
        state: &mut WalkState,
    ) -> Option<PolicyDecision> {
        match node.kind() {
            "pipeline" => {
                if let Some(denial) = self.check_pipeline(node, src, state) {
                    return Some(denial);
                }
                // Walk each command inside the pipeline using a cloned cwd so pipeline stages
                // do not leak subshell directory changes into subsequent parent commands.
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    let mut stage_state = state.clone();
                    if let Some(denial) = self.walk_node(child, src, &mut stage_state) {
                        return Some(denial);
                    }
                }
                None
            }
            "subshell" | "command_substitution" | "process_substitution" => {
                let mut sub_state = state.clone();
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if let Some(denial) = self.walk_node(child, src, &mut sub_state) {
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
                    if let Some(denial) = self.walk_node(child, src, &mut sub_state) {
                        return Some(denial);
                    }
                }
                None
            }
            "file_redirect" => {
                if let Some(denial) = self.check_file_redirect(node, src, &state.cwd) {
                    return Some(denial);
                }
                self.walk_embedded_substitutions(node, src, state)
            }
            "command" => {
                if let Some(denial) = self.check_simple_command(node, src, state) {
                    return Some(denial);
                }
                self.walk_embedded_substitutions(node, src, state)
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if let Some(denial) = self.walk_node(child, src, state) {
                        return Some(denial);
                    }
                }
                None
            }
        }
    }

    fn walk_embedded_substitutions(
        &self,
        node: Node<'_>,
        src: &[u8],
        state: &WalkState,
    ) -> Option<PolicyDecision> {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "command_substitution" | "process_substitution" | "subshell" => {
                    let mut sub_state = state.clone();
                    if let Some(denial) = self.walk_node(child, src, &mut sub_state) {
                        return Some(denial);
                    }
                }
                "file_redirect" => {
                    if let Some(denial) = self.check_file_redirect(child, src, &state.cwd) {
                        return Some(denial);
                    }
                    if let Some(denial) = self.walk_embedded_substitutions(child, src, state) {
                        return Some(denial);
                    }
                }
                _ => {
                    if let Some(denial) = self.walk_embedded_substitutions(child, src, state) {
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

        let mut stages = Vec::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if let Some(cmd_name) = extract_stage_command_name(child, src) {
                stages.push(cmd_name);
            }
        }

        let mut seen_downloader = false;
        for stage in &stages {
            if is_downloader(stage) {
                seen_downloader = true;
            } else if seen_downloader && is_shell_interpreter(stage) {
                return Some(PolicyDecision::Deny {
                    rule: "pipe_to_shell".to_owned(),
                    reason: format!(
                        "remote download piped directly into shell interpreter '{stage}'"
                    ),
                    command: raw_pipeline.to_owned(),
                    resolved_cwd: state.cwd.current.clone(),
                });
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

        let self_calls = count_command_invocations(body_node, src, fn_name);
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
        let raw_dest = unquote_token(node_text(dest_node, src));
        if raw_dest.is_empty()
            || raw_dest.starts_with('&')
            || matches!(
                raw_dest.as_str(),
                "/dev/null" | "/dev/stdout" | "/dev/stderr"
            )
        {
            return None;
        }

        let resolved = cwd.resolve(&raw_dest);
        if !is_within_workspace(&resolved, &self.workspace_root) {
            return Some(PolicyDecision::Deny {
                rule: "redirect_outside_workspace".to_owned(),
                reason: format!(
                    "file redirection target '{}' resolves to '{}' outside workspace '{}'",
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
    ) -> Option<PolicyDecision> {
        let raw_cmd = node_text(node, src).trim();
        let tokens = extract_command_tokens(node, src);
        if tokens.is_empty() {
            return None;
        }

        // Unwrap benign command prefixes (`sudo`, `env`, `command`, `nohup`).
        let (cmd, args) = unwrap_command_prefix(&tokens);
        let base_cmd = basename(cmd);

        if let Some(denial) = self.check_custom_deny(raw_cmd, &state.cwd.current) {
            return Some(denial);
        }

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

        if self.config.block_destructive_rm
            && base_cmd == "rm"
            && let Some(denial) = self.check_rm(raw_cmd, args, &state.cwd)
        {
            return Some(denial);
        }

        if self.config.block_destructive_git
            && base_cmd == "git"
            && let Some(denial) = self.check_git(raw_cmd, args, &state.cwd)
        {
            return Some(denial);
        }

        if self.config.block_disk_and_permission_hazards
            && let Some(denial) =
                self.check_disk_or_perm_hazard(raw_cmd, base_cmd, args, &state.cwd)
        {
            return Some(denial);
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
            let resolved = cwd.resolve(target);
            let escapes_workspace = !is_within_workspace(&resolved, &self.workspace_root);
            let deletes_workspace_root = resolved == self.workspace_root;
            let targets_root_or_home = resolved == Path::new("/") || resolved == self.home_dir;

            if targets_root_or_home
                || ((recursive || force) && (escapes_workspace || deletes_workspace_root))
            {
                return Some(PolicyDecision::Deny {
                    rule: "destructive_rm".to_owned(),
                    reason: format!(
                        "rm target '{}' resolves to '{}' (outside workspace '{}')",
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

        // Skip leading global git options like `-C <path>` or `-c key=val`.
        let mut idx = 0;
        while idx < args.len() {
            let a = args[idx].as_str();
            if matches!(a, "-C" | "-c" | "--git-dir" | "--work-tree") {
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
                let is_force = sub_args.iter().any(|a| {
                    a == "-f"
                        || a == "--force"
                        || (a.starts_with('-') && !a.starts_with("--") && a.contains('f'))
                });
                if is_force {
                    return Some(PolicyDecision::Deny {
                        rule: "destructive_git".to_owned(),
                        reason: "force-pushing (`git push --force` / `-f`) is blocked".to_owned(),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: cwd.current.clone(),
                    });
                }
            }
            "reset" => {
                if sub_args.iter().any(|a| a == "--hard") {
                    return Some(PolicyDecision::Deny {
                        rule: "destructive_git".to_owned(),
                        reason: "hard reset (`git reset --hard`) is blocked".to_owned(),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: cwd.current.clone(),
                    });
                }
            }
            "clean" => {
                let mut has_f = false;
                let mut has_d = false;
                let mut has_x = false;
                for a in sub_args {
                    if a == "--force" {
                        has_f = true;
                    } else if a.starts_with('-') && !a.starts_with("--") {
                        for ch in a[1..].chars() {
                            match ch {
                                'f' => has_f = true,
                                'd' => has_d = true,
                                'x' | 'X' => has_x = true,
                                _ => {}
                            }
                        }
                    }
                }
                if has_f && has_d && has_x {
                    return Some(PolicyDecision::Deny {
                        rule: "destructive_git".to_owned(),
                        reason: "destructive clean (`git clean -fdx`) is blocked".to_owned(),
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
                if let Some(target) = arg.strip_prefix("of=")
                    && target.starts_with("/dev/")
                    && target != "/dev/null"
                {
                    return Some(PolicyDecision::Deny {
                        rule: "disk_device_hazard".to_owned(),
                        reason: format!("raw device write via `dd {arg}` is blocked"),
                        command: raw_cmd.to_owned(),
                        resolved_cwd: cwd.current.clone(),
                    });
                }
            }
        }

        if base_cmd == "chmod" {
            let mut recursive = false;
            let mut permissive_mode = false;
            let mut targets = Vec::new();
            for arg in args {
                if arg == "-R" || arg == "--recursive" {
                    recursive = true;
                } else if arg.starts_with('-') {
                    continue;
                } else if !permissive_mode
                    && (arg == "777" || arg == "0777" || arg == "a+rwx" || arg == "ugo+rwx")
                {
                    permissive_mode = true;
                } else {
                    targets.push(arg.as_str());
                }
            }
            if permissive_mode {
                for target in targets {
                    let resolved = cwd.resolve(target);
                    if resolved == Path::new("/")
                        || (recursive && !is_within_workspace(&resolved, &self.workspace_root))
                    {
                        return Some(PolicyDecision::Deny {
                            rule: "permission_hazard".to_owned(),
                            reason: format!(
                                "broad chmod 777 targeting '{}' outside workspace is blocked",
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
    current: PathBuf,
    previous: Option<PathBuf>,
    dir_stack: Vec<PathBuf>,
    home_dir: PathBuf,
}

impl VirtualCwd {
    fn new(workspace_root: PathBuf, home_dir: PathBuf) -> Self {
        Self {
            current: workspace_root,
            previous: None,
            dir_stack: Vec::new(),
            home_dir,
        }
    }

    fn cd(&mut self, target: Option<&str>) {
        let next = match target {
            None | Some("~") => self.home_dir.clone(),
            Some("-") => self
                .previous
                .clone()
                .unwrap_or_else(|| self.current.clone()),
            Some(path) => self.resolve(path),
        };
        self.previous = Some(self.current.clone());
        self.current = next;
    }

    fn pushd(&mut self, target: Option<&str>) {
        if let Some(path) = target {
            let next = self.resolve(path);
            self.dir_stack.push(self.current.clone());
            self.previous = Some(self.current.clone());
            self.current = next;
        }
    }

    fn popd(&mut self) {
        if let Some(prev) = self.dir_stack.pop() {
            self.previous = Some(self.current.clone());
            self.current = prev;
        }
    }

    fn resolve(&self, raw: &str) -> PathBuf {
        let expanded = if raw == "~" {
            self.home_dir.clone()
        } else if let Some(rest) = raw.strip_prefix("~/") {
            self.home_dir.join(rest)
        } else if Path::new(raw).is_absolute() {
            PathBuf::from(raw)
        } else {
            self.current.join(raw)
        };
        normalize_lexical(&expanded)
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(Component::RootDir.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

fn is_within_workspace(path: &Path, workspace_root: &Path) -> bool {
    path.starts_with(workspace_root)
}

fn node_text<'a>(node: Node<'_>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn extract_command_tokens(node: Node<'_>, src: &[u8]) -> Vec<String> {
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
            "command_name" => {
                tokens.push(unquote_token(node_text(child, src)));
            }
            _ => {
                tokens.push(unquote_token(node_text(child, src)));
            }
        }
    }
    tokens
}

fn unwrap_command_prefix(tokens: &[String]) -> (&str, &[String]) {
    let mut idx = 0;
    while idx < tokens.len() {
        let base = basename(&tokens[idx]);
        match base {
            "sudo" | "command" | "nohup" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    idx += 1;
                }
            }
            "env" => {
                idx += 1;
                while idx < tokens.len()
                    && (tokens[idx].starts_with('-') || tokens[idx].contains('='))
                {
                    idx += 1;
                }
            }
            _ => break,
        }
    }
    if idx < tokens.len() {
        (&tokens[idx], &tokens[idx + 1..])
    } else {
        ("", &[])
    }
}

fn extract_stage_command_name(node: Node<'_>, src: &[u8]) -> Option<String> {
    match node.kind() {
        "command" => {
            let tokens = extract_command_tokens(node, src);
            let (cmd, _) = unwrap_command_prefix(&tokens);
            if cmd.is_empty() {
                None
            } else {
                Some(basename(cmd).to_owned())
            }
        }
        "redirected_statement" => {
            let body = node.child_by_field_name("body")?;
            extract_stage_command_name(body, src)
        }
        _ => None,
    }
}

fn count_command_invocations(node: Node<'_>, src: &[u8], target_name: &str) -> usize {
    let mut count = 0;
    if node.kind() == "command"
        && let Some(name_node) = node.child_by_field_name("name")
        && node_text(name_node, src).trim() == target_name
    {
        count += 1;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        count += count_command_invocations(child, src, target_name);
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
}

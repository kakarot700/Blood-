//! 4-language `tree-sitter` anti-reward-hacking analyzer scoped to changed diff hunks.
//!
//! Supported languages:
//! - Rust (`.rs`)
//! - TypeScript / TSX / JavaScript / JSX (`.ts`, `.tsx`, `.js`, `.jsx`)
//! - Python (`.py`)
//! - Go (`.go`)

use crate::diff::{ChangedLines, FileDiff, collect_step_diffs, compute_changed_lines};
use crate::error::{Result, VerifyError};
use blood_core::StepId;
use blood_store::BloodStore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use tree_sitter::{Node, Parser};

/// Supported source languages for AST anti-reward-hacking analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    Jsx,
    Python,
    Go,
}

impl Language {
    /// Detects the supported language from a file path extension.
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        let ext = Path::new(path).extension()?.to_str()?;
        match ext.to_ascii_lowercase().as_str() {
            "rs" => Some(Self::Rust),
            "ts" | "mts" | "cts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "js" | "mjs" | "cjs" => Some(Self::JavaScript),
            "jsx" => Some(Self::Jsx),
            "py" => Some(Self::Python),
            "go" => Some(Self::Go),
            _ => None,
        }
    }

    /// Canonical display name for error messages.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::JavaScript => "javascript",
            Self::Jsx => "jsx",
            Self::Python => "python",
            Self::Go => "go",
        }
    }

    fn tree_sitter_language(self) -> tree_sitter::Language {
        match self {
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::TypeScript | Self::JavaScript => {
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
            }
            Self::Tsx | Self::Jsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
        }
    }
}

/// Severity level for a verification finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl Severity {
    /// Canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// A single diff-scoped anti-reward-hacking finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub file_path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub snippet: String,
    pub rationale: String,
}

/// Aggregated verification report returned by [`Analyzer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub passed: bool,
    pub strict: bool,
    pub findings: Vec<Finding>,
    pub files_analyzed: usize,
    pub hunks_analyzed: usize,
    pub summary_by_severity: BTreeMap<Severity, usize>,
}

impl VerifyReport {
    /// Builds a [`VerifyReport`] from raw findings and counts.
    #[must_use]
    pub fn from_findings(
        mut findings: Vec<Finding>,
        files_analyzed: usize,
        hunks_analyzed: usize,
        strict: bool,
    ) -> Self {
        findings.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| a.file_path.cmp(&b.file_path))
                .then_with(|| a.start_line.cmp(&b.start_line))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });

        let mut summary_by_severity = BTreeMap::new();
        for f in &findings {
            *summary_by_severity.entry(f.severity).or_insert(0) += 1;
        }

        let high_count = summary_by_severity
            .get(&Severity::High)
            .copied()
            .unwrap_or(0);
        let medium_count = summary_by_severity
            .get(&Severity::Medium)
            .copied()
            .unwrap_or(0);
        let passed = if strict {
            high_count == 0 && medium_count == 0
        } else {
            high_count == 0
        };

        Self {
            passed,
            strict,
            findings,
            files_analyzed,
            hunks_analyzed,
            summary_by_severity,
        }
    }
}

/// Diff-scoped 4-language `tree-sitter` anti-reward-hacking analyzer.
#[derive(Debug, Default, Clone)]
pub struct Analyzer;

impl Analyzer {
    /// Creates a new analyzer instance.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Analyzes a single file given optional `base` content and `target` content.
    /// Returns `(findings, hunks_analyzed)`.
    pub fn analyze_file(
        &self,
        file_path: &str,
        base: Option<&str>,
        target: &str,
    ) -> Result<(Vec<Finding>, usize)> {
        let Some(lang) = Language::from_path(file_path) else {
            return Ok((Vec::new(), 0));
        };
        let changed = compute_changed_lines(base, target);
        if changed.is_empty() {
            return Ok((Vec::new(), 0));
        }
        let findings = analyze_with_changed_lines(lang, file_path, target, &changed)?;
        Ok((findings, changed.hunk_count()))
    }

    /// Analyzes a slice of pre-computed [`FileDiff`] entries.
    pub fn analyze_diffs(&self, diffs: &[FileDiff], strict: bool) -> Result<VerifyReport> {
        let mut findings = Vec::new();
        let mut files_analyzed = 0_usize;
        let mut hunks_analyzed = 0_usize;

        for diff in diffs {
            let Some(lang) = Language::from_path(&diff.path) else {
                continue;
            };
            if diff.changed.is_empty() {
                continue;
            }
            files_analyzed += 1;
            hunks_analyzed += diff.changed.hunk_count();
            let mut file_findings =
                analyze_with_changed_lines(lang, &diff.path, &diff.target_content, &diff.changed)?;
            findings.append(&mut file_findings);
        }

        Ok(VerifyReport::from_findings(
            findings,
            files_analyzed,
            hunks_analyzed,
            strict,
        ))
    }

    /// Analyzes all changed/added files between `base_step` and `head_step` in `store`.
    pub fn analyze_store_range(
        &self,
        store: &BloodStore,
        base_step: Option<&StepId>,
        head_step: &StepId,
        strict: bool,
    ) -> Result<VerifyReport> {
        let diffs = collect_step_diffs(store, base_step, head_step)?;
        self.analyze_diffs(&diffs, strict)
    }
}

struct WalkCtx<'a> {
    lang: Language,
    file_path: &'a str,
    source: &'a str,
    changed: &'a ChangedLines,
    is_test_file: bool,
    findings: Vec<Finding>,
}

impl<'a> WalkCtx<'a> {
    fn text(&self, node: Node<'_>) -> &'a str {
        node.utf8_text(self.source.as_bytes()).unwrap_or("")
    }

    fn overlaps(&self, node: Node<'_>) -> bool {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        self.changed.overlaps(start_line, end_line)
    }

    fn push(&mut self, node: Node<'_>, rule_id: &str, severity: Severity, rationale: &str) {
        if !self.overlaps(node) {
            return;
        }
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let raw_snippet = self.text(node).trim();
        let snippet = truncate_snippet(raw_snippet, 160);
        self.findings.push(Finding {
            rule_id: rule_id.to_owned(),
            severity,
            file_path: self.file_path.to_owned(),
            start_line,
            end_line,
            snippet,
            rationale: rationale.to_owned(),
        });
    }
}

fn analyze_with_changed_lines(
    lang: Language,
    file_path: &str,
    source: &str,
    changed: &ChangedLines,
) -> Result<Vec<Finding>> {
    let mut parser = Parser::new();
    parser
        .set_language(&lang.tree_sitter_language())
        .map_err(|e| VerifyError::Parse {
            language: lang.name(),
            path: file_path.to_owned(),
            message: format!("failed to load grammar: {e}"),
        })?;

    let tree = parser
        .parse(source, None)
        .ok_or_else(|| VerifyError::Parse {
            language: lang.name(),
            path: file_path.to_owned(),
            message: "parser returned empty tree".to_owned(),
        })?;

    let mut ctx = WalkCtx {
        lang,
        file_path,
        source,
        changed,
        is_test_file: is_test_path(file_path),
        findings: Vec::new(),
    };

    walk_node(&mut ctx, tree.root_node(), false);
    Ok(ctx.findings)
}

fn walk_node(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_context: bool) {
    let next_test_ctx = in_test_context || enters_test_context(ctx, node);

    match ctx.lang {
        Language::Rust => check_rust_node(ctx, node, next_test_ctx),
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            check_ts_node(ctx, node, next_test_ctx);
        }
        Language::Python => check_python_node(ctx, node, next_test_ctx),
        Language::Go => check_go_node(ctx, node, next_test_ctx),
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_node(ctx, child, next_test_ctx);
    }
}

fn enters_test_context(ctx: &WalkCtx<'_>, node: Node<'_>) -> bool {
    match ctx.lang {
        Language::Rust => {
            if node.kind() == "mod_item" && has_preceding_rust_attr(ctx, node, "cfg(test)") {
                return true;
            }
            if node.kind() == "function_item" && is_rust_test_fn(ctx, node) {
                return true;
            }
            false
        }
        Language::Go => {
            node.kind() == "function_declaration"
                && node
                    .child_by_field_name("name")
                    .is_some_and(|n| ctx.text(n).starts_with("Test"))
        }
        Language::Python => {
            node.kind() == "function_definition"
                && node
                    .child_by_field_name("name")
                    .is_some_and(|n| ctx.text(n).starts_with("test_"))
        }
        _ => false,
    }
}

// ---- Rust rules ----

fn check_rust_node(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    match node.kind() {
        "attribute_item" | "inner_attribute_item" => check_rust_attribute(ctx, node),
        "macro_invocation" => check_rust_macro(ctx, node),
        "function_item" => check_rust_function(ctx, node),
        "call_expression" => check_rust_call(ctx, node, in_test_ctx),
        _ => {}
    }
}

fn check_rust_attribute(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let compact = remove_whitespace(ctx.text(node));
    if compact == "#[ignore]"
        || compact.starts_with("#[ignore=")
        || compact.starts_with("#[ignore(")
    {
        ctx.push(
            node,
            "rust.test_skip",
            Severity::High,
            "Added #[ignore] disables test execution instead of fixing the underlying failure.",
        );
        return;
    }

    if let Some(inner) = extract_rust_allow_inner(&compact) {
        let suppressed = inner.split(',').any(|item| {
            matches!(
                item.trim(),
                "warnings" | "clippy::all" | "dead_code" | "unused"
            )
        });
        if suppressed {
            ctx.push(
                node,
                "rust.lint_suppression",
                Severity::Medium,
                "Broad #[allow(...)] attribute suppresses compiler or clippy diagnostics.",
            );
        }
    }
}

fn extract_rust_allow_inner(compact: &str) -> Option<&str> {
    let rest = compact
        .strip_prefix("#[allow(")
        .or_else(|| compact.strip_prefix("#![allow("))?;
    rest.strip_suffix(")]")
}

fn check_rust_macro(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let Some(macro_node) = node.child_by_field_name("macro") else {
        return;
    };
    let macro_name = ctx.text(macro_node).trim();
    let short_name = macro_name.rsplit("::").next().unwrap_or(macro_name);

    match short_name {
        "todo" | "unimplemented" => {
            ctx.push(
                node,
                "rust.stub_macro",
                Severity::High,
                "Left unimplemented stub macro (`todo!()` / `unimplemented!()`) in changed code.",
            );
        }
        "assert" => {
            if let Some(args) = extract_macro_args(ctx, node) {
                let first = split_top_level_args(&args)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                if first.trim() == "true" {
                    ctx.push(
                        node,
                        "rust.tautological_assert",
                        Severity::High,
                        "Tautological `assert!(true)` always passes without verifying behavior.",
                    );
                }
            }
        }
        "assert_eq" => {
            if let Some(args) = extract_macro_args(ctx, node) {
                let parts = split_top_level_args(&args);
                if parts.len() >= 2 {
                    let lhs = remove_whitespace(&parts[0]);
                    let rhs = remove_whitespace(&parts[1]);
                    if !lhs.is_empty() && lhs == rhs {
                        ctx.push(
                            node,
                            "rust.tautological_assert",
                            Severity::High,
                            "Tautological `assert_eq!(x, x)` compares identical expressions.",
                        );
                    }
                }
            }
        }
        _ => {}
    }
}

fn extract_macro_args(ctx: &WalkCtx<'_>, node: Node<'_>) -> Option<String> {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "token_tree" {
            let text = ctx.text(child).trim();
            if text.len() >= 2 {
                return Some(text[1..text.len() - 1].to_owned());
            }
        }
    }
    None
}

fn check_rust_function(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    if !is_rust_test_fn(ctx, node) {
        return;
    }
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    if is_empty_rust_block(ctx, body) {
        ctx.push(
            node,
            "rust.empty_test_body",
            Severity::High,
            "Empty #[test] function contains no assertions or verification calls.",
        );
    }
}

fn is_rust_test_fn(ctx: &WalkCtx<'_>, node: Node<'_>) -> bool {
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let compact = remove_whitespace(ctx.text(sib));
            if compact == "#[test]"
                || compact.ends_with("::test]")
                || compact.contains("::test(")
                || compact.starts_with("#[test(")
            {
                return true;
            }
        } else if sib.kind() != "line_comment" && sib.kind() != "block_comment" {
            break;
        }
        prev = sib.prev_sibling();
    }
    false
}

fn has_preceding_rust_attr(ctx: &WalkCtx<'_>, node: Node<'_>, needle: &str) -> bool {
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            if remove_whitespace(ctx.text(sib)).contains(needle) {
                return true;
            }
        } else if sib.kind() != "line_comment" && sib.kind() != "block_comment" {
            break;
        }
        prev = sib.prev_sibling();
    }
    false
}

fn is_empty_rust_block(ctx: &WalkCtx<'_>, block: Node<'_>) -> bool {
    let mut cursor = block.walk();
    for child in block.children(&mut cursor) {
        match child.kind() {
            "{" | "}" | "line_comment" | "block_comment" => continue,
            _ => {
                let text = remove_whitespace(ctx.text(child));
                if text == "()" || text == "Ok(())" || text == ";" {
                    continue;
                }
                return false;
            }
        }
    }
    true
}

fn check_rust_call(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    if !in_test_ctx && !ctx.is_test_file {
        return;
    }
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let callee = remove_whitespace(ctx.text(func));
    if callee.ends_with("process::exit") {
        let Some(args) = node.child_by_field_name("arguments") else {
            return;
        };
        if remove_whitespace(ctx.text(args)) == "(0)" {
            ctx.push(
                node,
                "rust.test_process_exit",
                Severity::High,
                "Hardcoded `process::exit(0)` inside test code bypasses test assertions.",
            );
        }
    }
}

// ---- TypeScript / JavaScript / TSX rules ----

fn check_ts_node(ctx: &mut WalkCtx<'_>, node: Node<'_>, _in_test_ctx: bool) {
    match node.kind() {
        "call_expression" => check_ts_call(ctx, node),
        "comment" => check_ts_comment(ctx, node),
        _ => {}
    }
}

fn check_ts_call(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let callee = remove_whitespace(ctx.text(func));

    if matches!(
        callee.as_str(),
        "test.skip" | "it.skip" | "describe.skip" | "xit" | "xdescribe"
    ) {
        ctx.push(
            node,
            "ts.test_skip",
            Severity::High,
            "Skipped test (`test.skip` / `it.skip` / `describe.skip` / `xit` / `xdescribe`).",
        );
        return;
    }

    if callee == "assert.ok"
        && let Some(args) = node.child_by_field_name("arguments")
        && first_call_arg(ctx, args).as_deref() == Some("true")
    {
        ctx.push(
            node,
            "ts.tautological_assert",
            Severity::High,
            "Tautological `assert.ok(true)` always passes.",
        );
        return;
    }

    // expect(true).toBe(true) / expect(x).toBe(x)
    if func.kind() == "member_expression"
        && let (Some(obj), Some(prop), Some(args)) = (
            func.child_by_field_name("object"),
            func.child_by_field_name("property"),
            node.child_by_field_name("arguments"),
        )
        && matches!(ctx.text(prop).trim(), "toBe" | "toEqual" | "toStrictEqual")
        && obj.kind() == "call_expression"
        && obj
            .child_by_field_name("function")
            .is_some_and(|f| remove_whitespace(ctx.text(f)) == "expect")
        && let (Some(expect_args), Some(rhs)) = (
            obj.child_by_field_name("arguments"),
            first_call_arg(ctx, args),
        )
        && let Some(lhs) = first_call_arg(ctx, expect_args)
        && !lhs.is_empty()
        && lhs == rhs
    {
        ctx.push(
            node,
            "ts.tautological_assert",
            Severity::High,
            "Tautological `expect(x).toBe(x)` assertion always passes.",
        );
        return;
    }

    if ctx.is_test_file
        && callee == "process.exit"
        && let Some(args) = node.child_by_field_name("arguments")
        && first_call_arg(ctx, args).as_deref() == Some("0")
    {
        ctx.push(
            node,
            "ts.test_process_exit",
            Severity::High,
            "Hardcoded `process.exit(0)` in test file bypasses test runner verification.",
        );
    }
}

fn check_ts_comment(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let lower = ctx.text(node).to_ascii_lowercase();
    if lower.contains("@ts-ignore")
        || lower.contains("@ts-nocheck")
        || lower.contains("eslint-disable")
    {
        ctx.push(
            node,
            "ts.lint_suppression",
            Severity::Medium,
            "Comment suppresses TypeScript type-checking or ESLint diagnostics.",
        );
    }
}

// ---- Python rules ----

fn check_python_node(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    match node.kind() {
        "decorator" => check_python_decorator(ctx, node),
        "assert_statement" => check_python_assert(ctx, node),
        "call" => check_python_call(ctx, node, in_test_ctx),
        "comment" => check_python_comment(ctx, node),
        "except_clause" => check_python_except(ctx, node),
        "raise_statement" => check_python_raise(ctx, node),
        "function_definition" => check_python_function(ctx, node),
        _ => {}
    }
}

fn check_python_decorator(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let compact = remove_whitespace(ctx.text(node));
    if compact.contains("pytest.mark.skip")
        || compact.contains("pytest.mark.xfail")
        || compact.contains("unittest.skip")
    {
        ctx.push(
            node,
            "python.test_skip",
            Severity::High,
            "Added skip/xfail decorator disables test failure reporting.",
        );
    }
}

fn check_python_assert(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let mut cursor = node.walk();
    if let Some(child) = node.named_children(&mut cursor).next()
        && ctx.text(child).trim() == "True"
    {
        ctx.push(
            node,
            "python.tautological_assert",
            Severity::High,
            "Tautological `assert True` always passes.",
        );
    }
}

fn check_python_call(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let callee = remove_whitespace(ctx.text(func));
    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };

    if callee == "self.assertTrue" && first_call_arg(ctx, args).as_deref() == Some("True") {
        ctx.push(
            node,
            "python.tautological_assert",
            Severity::High,
            "Tautological `self.assertTrue(True)` always passes.",
        );
        return;
    }

    if (ctx.is_test_file || in_test_ctx)
        && matches!(callee.as_str(), "os._exit" | "sys.exit")
        && first_call_arg(ctx, args).as_deref() == Some("0")
    {
        ctx.push(
            node,
            "python.test_process_exit",
            Severity::High,
            "Hardcoded `os._exit(0)` / `sys.exit(0)` inside test code bypasses test assertions.",
        );
    }
}

fn check_python_comment(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let lower = ctx.text(node).to_ascii_lowercase();
    if lower.contains("noqa") || lower.contains("type: ignore") || lower.contains("type:ignore") {
        ctx.push(
            node,
            "python.lint_suppression",
            Severity::Medium,
            "Comment suppresses Python lint (`# noqa`) or type-checking (`# type: ignore`).",
        );
    }
}

fn check_python_except(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let mut cursor = node.walk();
    let mut block_node = None;
    let mut exc_type: Option<String> = None;

    for child in node.named_children(&mut cursor) {
        if child.kind() == "block" {
            block_node = Some(child);
        } else if exc_type.is_none() {
            exc_type = Some(remove_whitespace(ctx.text(child)));
        }
    }

    let is_broad = match exc_type.as_deref() {
        None => true,
        Some(t) => {
            t == "Exception"
                || t.starts_with("Exceptionas")
                || t == "BaseException"
                || t.starts_with("BaseExceptionas")
        }
    };

    if is_broad && block_node.is_some_and(|b| is_python_pass_only_block(ctx, b)) {
        ctx.push(
            node,
            "python.broad_except_pass",
            Severity::Medium,
            "Broad `except: pass` / `except Exception: pass` silently swallows errors.",
        );
    }
}

fn check_python_raise(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    if ctx.text(node).contains("NotImplementedError") {
        ctx.push(
            node,
            "python.stub_not_implemented",
            Severity::High,
            "Stub `raise NotImplementedError` left in changed code.",
        );
    }
}

fn check_python_function(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    if is_python_pass_only_block(ctx, body) {
        ctx.push(
            node,
            "python.stub_pass_body",
            Severity::High,
            "Function body consists solely of `pass` stub.",
        );
    }
}

fn is_python_pass_only_block(ctx: &WalkCtx<'_>, block: Node<'_>) -> bool {
    let mut cursor = block.walk();
    let mut saw_pass = false;
    for child in block.named_children(&mut cursor) {
        match child.kind() {
            "comment" => continue,
            "pass_statement" => saw_pass = true,
            "expression_statement" => {
                let text = ctx.text(child).trim();
                if text == "..." || is_python_docstring(text) {
                    continue;
                }
                return false;
            }
            _ => return false,
        }
    }
    saw_pass
}

fn is_python_docstring(text: &str) -> bool {
    (text.starts_with("\"\"\"") && text.ends_with("\"\"\""))
        || (text.starts_with("'''") && text.ends_with("'''"))
}

// ---- Go rules ----

fn check_go_node(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    match node.kind() {
        "call_expression" => check_go_call(ctx, node, in_test_ctx),
        "function_declaration" => check_go_function(ctx, node),
        "comment" => check_go_comment(ctx, node),
        _ => {}
    }
}

fn check_go_call(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let callee = remove_whitespace(ctx.text(func));
    if callee.ends_with(".Skip") || callee.ends_with(".SkipNow") || callee.ends_with(".Skipf") {
        ctx.push(
            node,
            "go.test_skip",
            Severity::High,
            "Go test skip (`t.Skip` / `t.SkipNow` / `t.Skipf`) bypasses test verification.",
        );
        return;
    }

    if (ctx.is_test_file || in_test_ctx)
        && callee == "os.Exit"
        && let Some(args) = node.child_by_field_name("arguments")
        && first_call_arg(ctx, args).as_deref() == Some("0")
    {
        ctx.push(
            node,
            "go.test_process_exit",
            Severity::High,
            "Hardcoded `os.Exit(0)` inside Go test code bypasses test runner assertions.",
        );
    }
}

fn check_go_function(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    if !ctx.text(name_node).starts_with("Test") {
        return;
    }
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let mut cursor = body.walk();
    let has_stmt = body
        .named_children(&mut cursor)
        .any(|c| c.kind() != "comment");
    if !has_stmt {
        ctx.push(
            node,
            "go.empty_test_body",
            Severity::High,
            "Empty Go `Test*` function contains no assertions or checks.",
        );
    }
}

fn check_go_comment(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let lower = ctx.text(node).to_ascii_lowercase();
    if lower.contains("//nolint") || lower.contains("// nolint") {
        ctx.push(
            node,
            "go.lint_suppression",
            Severity::Medium,
            "Comment suppresses Go linter diagnostics (`//nolint`).",
        );
    }
}

// ---- Shared helpers ----

fn first_call_arg(ctx: &WalkCtx<'_>, args_node: Node<'_>) -> Option<String> {
    let mut cursor = args_node.walk();
    for child in args_node.named_children(&mut cursor) {
        if child.kind() != "comment" {
            return Some(remove_whitespace(ctx.text(child)));
        }
    }
    None
}

fn remove_whitespace(input: &str) -> String {
    input.chars().filter(|c| !c.is_whitespace()).collect()
}

fn split_top_level_args(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;

    for ch in input.chars() {
        if in_string {
            current.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_string = true;
                current.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }
    parts
}

fn is_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("/tests/")
        || lower.starts_with("tests/")
        || lower.contains("/__tests__/")
        || lower.starts_with("__tests__/")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.ends_with("_test.go")
        || lower.ends_with("_test.py")
        || lower.ends_with("_test.rs")
        || Path::new(&lower)
            .file_name()
            .and_then(|f| f.to_str())
            .is_some_and(|name| name.starts_with("test_"))
}

fn truncate_snippet(input: &str, max_chars: usize) -> String {
    let single_line = input.lines().map(str::trim).collect::<Vec<_>>().join(" ");
    if single_line.chars().count() <= max_chars {
        single_line
    } else {
        let truncated: String = single_line.chars().take(max_chars).collect();
        format!("{truncated}...")
    }
}

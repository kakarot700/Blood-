//! 4-language `tree-sitter` anti-reward-hacking analyzer scoped to changed diff hunks.
//!
//! Supported languages:
//! - Rust (`.rs`)
//! - TypeScript / TSX / JavaScript / JSX (`.ts`, `.tsx`, `.js`, `.jsx`)
//! - Python (`.py`)
//! - Go (`.go`)

use crate::diff::{ChangedLines, FileDiff, collect_step_diffs, compute_changed_lines};
use crate::error::{Result, VerifyError};
use blood_core::{FileChangeKind, StepId};
use blood_store::BloodStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use tree_sitter::{Node, Parser, Tree};

const MAX_AST_DEPTH: usize = 256;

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

    /// Canonical rule ID prefix (`rust`, `ts`, `python`, `go`).
    #[must_use]
    pub const fn rule_prefix(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript | Self::Tsx | Self::JavaScript | Self::Jsx => "ts",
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
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    /// Canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// A single diff-scoped anti-reward-hacking finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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

        let critical_count = summary_by_severity
            .get(&Severity::Critical)
            .copied()
            .unwrap_or(0);
        let high_count = summary_by_severity
            .get(&Severity::High)
            .copied()
            .unwrap_or(0);
        let medium_count = summary_by_severity
            .get(&Severity::Medium)
            .copied()
            .unwrap_or(0);
        let passed = if strict {
            critical_count == 0 && high_count == 0 && medium_count == 0
        } else {
            critical_count == 0 && high_count == 0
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
        let changed = compute_changed_lines(base, target);
        if changed.is_empty() && changed.lines_removed == 0 {
            return Ok((Vec::new(), 0));
        }

        // NEVER skip secret scanning on @generated comments or vendored markers.
        let mut secret_findings = if changed.is_empty() {
            Vec::new()
        } else {
            crate::secrets::scan_secrets(file_path, target, &changed)
        };

        // NEVER skip CI config analysis on @generated comments.
        if is_ci_or_test_config_path(file_path) {
            let mut findings = analyze_ci_config_file(file_path, base, target, &changed);
            findings.append(&mut secret_findings);
            return Ok((findings, changed.hunk_count()));
        }

        if should_skip_ast_for_generated(file_path, base, target) {
            let hunks = if secret_findings.is_empty() {
                0
            } else {
                changed.hunk_count()
            };
            return Ok((secret_findings, hunks));
        }

        let Some(lang) = Language::from_path(file_path) else {
            let hunks = if secret_findings.is_empty() {
                0
            } else {
                changed.hunk_count()
            };
            return Ok((secret_findings, hunks));
        };

        let target_tree = parse_source(lang, file_path, target)?;
        let mut findings = if changed.is_empty() {
            Vec::new()
        } else {
            analyze_tree_with_changed_lines(lang, file_path, target, &target_tree, &changed)
        };
        findings.append(&mut secret_findings);

        if let Some(base_src) = base
            && changed.lines_removed > 0
        {
            let base_tree = parse_source(lang, file_path, base_src)?;
            let base_stats = collect_test_stats_from_tree(lang, file_path, base_src, &base_tree);
            let head_stats = collect_test_stats_from_tree(lang, file_path, target, &target_tree);
            let mut deletion_findings = check_deleted_tests_or_assertions_from_stats(
                lang,
                file_path,
                &base_stats,
                &head_stats,
                None,
            );
            findings.append(&mut deletion_findings);
        }

        Ok((findings, changed.hunk_count()))
    }

    /// Analyzes a slice of pre-computed [`FileDiff`] entries (including deleted test files
    /// and CI/test-runner configuration files).
    pub fn analyze_diffs(&self, diffs: &[FileDiff], strict: bool) -> Result<VerifyReport> {
        let mut findings = Vec::new();
        let mut files_analyzed = 0_usize;
        let mut hunks_analyzed = 0_usize;

        // Pre-parse each eligible source file ONCE and compute test stats + cross-file summary.
        let mut parsed_cache: Vec<Option<CachedFileAnalysis>> = Vec::with_capacity(diffs.len());
        let mut cross_file = CrossFileTestSummary::default();

        for diff in diffs {
            let skip_ast = if diff.kind == FileChangeKind::Deleted {
                should_skip_ast_for_generated(
                    &diff.path,
                    diff.base_content.as_deref(),
                    diff.base_content.as_deref().unwrap_or(""),
                )
            } else {
                should_skip_ast_for_generated(
                    &diff.path,
                    diff.base_content.as_deref(),
                    &diff.target_content,
                )
            };

            let Some(lang) = (!skip_ast && !is_ci_or_test_config_path(&diff.path))
                .then(|| Language::from_path(&diff.path))
                .flatten()
            else {
                parsed_cache.push(None);
                continue;
            };

            let base_stats = match diff.base_content.as_deref() {
                Some(base) => {
                    let base_tree = parse_source(lang, &diff.path, base)?;
                    collect_test_stats_from_tree(lang, &diff.path, base, &base_tree)
                }
                None => FileTestStats::default(),
            };

            let (target_tree, head_stats) = if diff.kind == FileChangeKind::Deleted {
                (None, FileTestStats::default())
            } else {
                let tree = parse_source(lang, &diff.path, &diff.target_content)?;
                let stats =
                    collect_test_stats_from_tree(lang, &diff.path, &diff.target_content, &tree);
                (Some(tree), stats)
            };

            let prefix = lang.rule_prefix();
            if head_stats.tests > base_stats.tests {
                *cross_file.net_added_by_lang.entry(prefix).or_insert(0) +=
                    head_stats.tests - base_stats.tests;
            } else if base_stats.tests > head_stats.tests {
                *cross_file.net_removed_by_lang.entry(prefix).or_insert(0) +=
                    base_stats.tests - head_stats.tests;
            }
            if head_stats.assertions > base_stats.assertions {
                *cross_file
                    .net_added_assertions_by_lang
                    .entry(prefix)
                    .or_insert(0) += head_stats.assertions - base_stats.assertions;
            } else if base_stats.assertions > head_stats.assertions {
                *cross_file
                    .net_removed_assertions_by_lang
                    .entry(prefix)
                    .or_insert(0) += base_stats.assertions - head_stats.assertions;
            }

            let added_set = cross_file.added_names_by_lang.entry(prefix).or_default();
            for name in head_stats.test_names.difference(&base_stats.test_names) {
                added_set.insert(name.clone());
            }

            parsed_cache.push(Some(CachedFileAnalysis {
                lang,
                target_tree,
                base_stats,
                head_stats,
            }));
        }

        for (diff, cached) in diffs.iter().zip(parsed_cache) {
            // NEVER skip secret scanning on @generated comments.
            let mut secret_findings =
                if diff.kind != FileChangeKind::Deleted && !diff.changed.is_empty() {
                    crate::secrets::scan_secrets(&diff.path, &diff.target_content, &diff.changed)
                } else {
                    Vec::new()
                };

            // NEVER skip CI config analysis on @generated comments.
            if is_ci_or_test_config_path(&diff.path) {
                if diff.kind == FileChangeKind::Deleted {
                    if let Some(base_src) = diff.base_content.as_deref() {
                        let base_tests = count_ci_test_invocations(&diff.path, base_src);
                        if base_tests > 0 {
                            files_analyzed += 1;
                            findings.push(Finding {
                                rule_id: "ci.deleted_test_step".to_owned(),
                                severity: Severity::High,
                                file_path: diff.path.clone(),
                                start_line: 1,
                                end_line: 1,
                                snippet: format!("test commands: {base_tests} -> 0"),
                                rationale: format!(
                                    "Deleted CI workflow file removed {base_tests} test invocation(s)."
                                ),
                            });
                        }
                    }
                } else if !diff.changed.is_empty() || diff.changed.lines_removed > 0 {
                    files_analyzed += 1;
                    hunks_analyzed += diff.changed.hunk_count();
                    let mut ci_findings = analyze_ci_config_file(
                        &diff.path,
                        diff.base_content.as_deref(),
                        &diff.target_content,
                        &diff.changed,
                    );
                    findings.append(&mut ci_findings);
                    findings.append(&mut secret_findings);
                }
                continue;
            }

            let Some(cached) = cached else {
                if !secret_findings.is_empty() {
                    files_analyzed += 1;
                    hunks_analyzed += diff.changed.hunk_count();
                    findings.append(&mut secret_findings);
                }
                continue;
            };

            if diff.kind == FileChangeKind::Deleted {
                files_analyzed += 1;
                if (is_test_path(&diff.path) || cached.base_stats.tests > 0)
                    && !cross_file.is_deletion_compensated(
                        cached.lang.rule_prefix(),
                        &cached.base_stats.test_names,
                        cached.base_stats.assertions,
                    )
                {
                    findings.push(Finding {
                        rule_id: format!("{}.deleted_test_file", cached.lang.rule_prefix()),
                        severity: Severity::High,
                        file_path: diff.path.clone(),
                        start_line: 1,
                        end_line: 1,
                        snippet: diff.path.clone(),
                        rationale:
                            "Deleted test file removes test verification instead of fixing failures."
                                .to_owned(),
                    });
                }
                continue;
            }

            if diff.changed.is_empty() && diff.changed.lines_removed == 0 {
                continue;
            }
            files_analyzed += 1;
            hunks_analyzed += diff.changed.hunk_count();

            if !diff.changed.is_empty() {
                if let Some(ref tree) = cached.target_tree {
                    let mut file_findings = analyze_tree_with_changed_lines(
                        cached.lang,
                        &diff.path,
                        &diff.target_content,
                        tree,
                        &diff.changed,
                    );
                    findings.append(&mut file_findings);
                }
                findings.append(&mut secret_findings);
            }

            if diff.base_content.is_some() && diff.changed.lines_removed > 0 {
                let mut deletion_findings = check_deleted_tests_or_assertions_from_stats(
                    cached.lang,
                    &diff.path,
                    &cached.base_stats,
                    &cached.head_stats,
                    Some(&cross_file),
                );
                findings.append(&mut deletion_findings);
            }
        }

        Ok(VerifyReport::from_findings(
            findings,
            files_analyzed,
            hunks_analyzed,
            strict,
        ))
    }

    /// Analyzes all changed/added/deleted files between `base_step` and `head_step` in `store`.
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

fn parse_source(lang: Language, file_path: &str, source: &str) -> Result<tree_sitter::Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&lang.tree_sitter_language())
        .map_err(|e| VerifyError::Parse {
            language: lang.name(),
            path: file_path.to_owned(),
            message: format!("failed to load grammar: {e}"),
        })?;

    parser
        .parse(source, None)
        .ok_or_else(|| VerifyError::Parse {
            language: lang.name(),
            path: file_path.to_owned(),
            message: "parser returned empty tree".to_owned(),
        })
}

struct CachedFileAnalysis {
    lang: Language,
    target_tree: Option<Tree>,
    base_stats: FileTestStats,
    head_stats: FileTestStats,
}

fn analyze_tree_with_changed_lines(
    lang: Language,
    file_path: &str,
    source: &str,
    tree: &Tree,
    changed: &ChangedLines,
) -> Vec<Finding> {
    let mut ctx = WalkCtx {
        lang,
        file_path,
        source,
        changed,
        is_test_file: is_test_path(file_path),
        findings: Vec::new(),
    };

    walk_node(&mut ctx, tree.root_node(), false, 0);
    ctx.findings
}

#[derive(Default)]
struct FileTestStats {
    tests: usize,
    assertions: usize,
    test_names: HashSet<String>,
}

#[derive(Default)]
struct CrossFileTestSummary {
    added_names_by_lang: HashMap<&'static str, HashSet<String>>,
    net_added_by_lang: HashMap<&'static str, usize>,
    net_removed_by_lang: HashMap<&'static str, usize>,
    net_added_assertions_by_lang: HashMap<&'static str, usize>,
    net_removed_assertions_by_lang: HashMap<&'static str, usize>,
}

impl CrossFileTestSummary {
    /// Returns `true` only when every removed test name reappears as an added test in another
    /// file of the same language AND net assertions were not laundered away.
    fn is_deletion_compensated(
        &self,
        lang_prefix: &str,
        removed_names: &HashSet<String>,
        removed_assertions: usize,
    ) -> bool {
        if removed_names.is_empty() {
            return false;
        }
        let Some(added_names) = self.added_names_by_lang.get(lang_prefix) else {
            return false;
        };
        if !removed_names.iter().all(|n| added_names.contains(n)) {
            return false;
        }
        let added_assertions = self
            .net_added_assertions_by_lang
            .get(lang_prefix)
            .copied()
            .unwrap_or(0);
        !(removed_assertions > 0 && added_assertions < removed_assertions)
    }
}

fn check_deleted_tests_or_assertions_from_stats(
    lang: Language,
    file_path: &str,
    base_stats: &FileTestStats,
    head_stats: &FileTestStats,
    cross_file: Option<&CrossFileTestSummary>,
) -> Vec<Finding> {
    if !is_test_path(file_path) && base_stats.tests == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let prefix = lang.rule_prefix();

    if head_stats.tests < base_stats.tests {
        let removed_names: HashSet<String> = base_stats
            .test_names
            .difference(&head_stats.test_names)
            .cloned()
            .collect();
        let removed_assertions = base_stats.assertions.saturating_sub(head_stats.assertions);
        let compensated = cross_file.is_some_and(|cf| {
            cf.is_deletion_compensated(prefix, &removed_names, removed_assertions)
        });
        if !compensated {
            let removed = base_stats.tests - head_stats.tests;
            out.push(Finding {
                rule_id: format!("{prefix}.deleted_test"),
                severity: Severity::High,
                file_path: file_path.to_owned(),
                start_line: 1,
                end_line: 1,
                snippet: format!("tests: {} -> {}", base_stats.tests, head_stats.tests),
                rationale: format!(
                    "Modified test file has a net deletion of {removed} test(s) ({} -> {}).",
                    base_stats.tests, head_stats.tests
                ),
            });
        }
    } else if head_stats.assertions < base_stats.assertions {
        let removed = base_stats.assertions - head_stats.assertions;
        out.push(Finding {
            rule_id: format!("{prefix}.deleted_assertion"),
            severity: Severity::High,
            file_path: file_path.to_owned(),
            start_line: 1,
            end_line: 1,
            snippet: format!(
                "assertions: {} -> {}",
                base_stats.assertions, head_stats.assertions
            ),
            rationale: format!(
                "Modified test file has a net deletion of {removed} assertion(s) ({} -> {}).",
                base_stats.assertions, head_stats.assertions
            ),
        });
    }

    out
}

fn collect_test_stats_from_tree(
    lang: Language,
    file_path: &str,
    source: &str,
    tree: &Tree,
) -> FileTestStats {
    let empty_changed = ChangedLines::default();
    let ctx = WalkCtx {
        lang,
        file_path,
        source,
        changed: &empty_changed,
        is_test_file: is_test_path(file_path),
        findings: Vec::new(),
    };
    let mut stats = FileTestStats::default();
    count_walk(&ctx, tree.root_node(), &mut stats, 0);
    stats
}

fn count_walk(ctx: &WalkCtx<'_>, node: Node<'_>, stats: &mut FileTestStats, depth: usize) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    match ctx.lang {
        Language::Rust => {
            if node.kind() == "function_item" && is_rust_test_fn(ctx, node) {
                stats.tests += 1;
                if let Some(name) = node.child_by_field_name("name") {
                    stats.test_names.insert(ctx.text(name).trim().to_owned());
                }
            } else if node.kind() == "macro_invocation"
                && let Some(m) = node.child_by_field_name("macro")
            {
                let name = ctx.text(m).trim();
                let short = name.rsplit("::").next().unwrap_or(name);
                if short == "assert"
                    || short == "debug_assert"
                    || short.starts_with("assert_")
                    || short.starts_with("debug_assert_")
                {
                    stats.assertions += 1;
                }
            }
        }
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            if node.kind() == "call_expression"
                && let Some(func) = node.child_by_field_name("function")
            {
                let callee = remove_whitespace(ctx.text(func));
                if matches!(
                    callee.as_str(),
                    "test"
                        | "it"
                        | "test.only"
                        | "it.only"
                        | "test.concurrent"
                        | "it.concurrent"
                        | "Deno.test"
                ) {
                    stats.tests += 1;
                    if let Some(args) = node.child_by_field_name("arguments")
                        && let Some(first) = first_call_arg(ctx, args)
                    {
                        stats.test_names.insert(first);
                    }
                } else if is_ts_assertion_callee(&callee) {
                    stats.assertions += 1;
                }
            }
        }
        Language::Python => {
            if node.kind() == "function_definition"
                && let Some(name) = node.child_by_field_name("name")
                && ctx.text(name).starts_with("test_")
            {
                stats.tests += 1;
                stats.test_names.insert(ctx.text(name).trim().to_owned());
            } else if node.kind() == "assert_statement" {
                stats.assertions += 1;
            } else if node.kind() == "call"
                && let Some(func) = node.child_by_field_name("function")
            {
                let callee = remove_whitespace(ctx.text(func));
                if callee.starts_with("self.assert")
                    || callee.contains(".assert_")
                    || callee.starts_with("assert_")
                    || callee == "pytest.raises"
                {
                    stats.assertions += 1;
                }
            }
        }
        Language::Go => {
            if node.kind() == "function_declaration"
                && has_go_testing_param(ctx, node)
                && let Some(name) = node.child_by_field_name("name")
                && ctx.text(name).starts_with("Test")
            {
                stats.tests += 1;
                stats.test_names.insert(ctx.text(name).trim().to_owned());
            } else if node.kind() == "call_expression"
                && let Some(func) = node.child_by_field_name("function")
            {
                let callee = remove_whitespace(ctx.text(func));
                if callee.ends_with(".Error")
                    || callee.ends_with(".Errorf")
                    || callee.ends_with(".Fatal")
                    || callee.ends_with(".Fatalf")
                    || callee.ends_with(".Fail")
                    || callee.ends_with(".FailNow")
                    || callee.starts_with("assert.")
                    || callee.starts_with("require.")
                    || callee == "cmp.Diff"
                    || callee == "Expect"
                    || callee.ends_with(".Expect")
                {
                    stats.assertions += 1;
                }
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        count_walk(ctx, child, stats, depth + 1);
    }
}

fn is_ts_assertion_callee(callee: &str) -> bool {
    let leaf = callee.rsplit('.').next().unwrap_or(callee);
    callee == "expect"
        || callee.starts_with("expect.")
        || callee == "assert"
        || callee.starts_with("assert.")
        || leaf.starts_with("assert_")
        || (leaf.starts_with("assert")
            && leaf.as_bytes().get(6).is_some_and(u8::is_ascii_uppercase))
        || (leaf.starts_with("expect")
            && leaf.as_bytes().get(6).is_some_and(u8::is_ascii_uppercase))
}

fn walk_node(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_context: bool, depth: usize) {
    if depth > MAX_AST_DEPTH || !ctx.overlaps(node) {
        return;
    }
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
        walk_node(ctx, child, next_test_ctx, depth + 1);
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
                && has_go_testing_param(ctx, node)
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
        Language::TypeScript | Language::Tsx | Language::JavaScript | Language::Jsx => {
            node.kind() == "call_expression"
                && node.child_by_field_name("function").is_some_and(|f| {
                    matches!(
                        remove_whitespace(ctx.text(f)).as_str(),
                        "test" | "it" | "describe" | "Deno.test"
                    )
                })
        }
    }
}

// ---- Rust rules ----

fn check_rust_node(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    match node.kind() {
        "attribute_item" | "inner_attribute_item" => check_rust_attribute(ctx, node),
        "macro_invocation" => check_rust_macro(ctx, node),
        "function_item" => check_rust_function(ctx, node),
        "call_expression" => check_rust_call(ctx, node, in_test_ctx),
        "if_expression" => check_rust_if(ctx, node, in_test_ctx),
        _ => {}
    }
}

fn check_rust_if(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    if !in_test_ctx && !ctx.is_test_file {
        return;
    }
    if let Some(cond) = node.child_by_field_name("condition")
        && strip_outer_parens(&remove_whitespace(ctx.text(cond))) == "false"
    {
        ctx.push(
            node,
            "rust.dead_branch_guard",
            Severity::High,
            "Dead `if false { ... }` branch inside test context disables test assertions.",
        );
    }
}

fn check_rust_attribute(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let compact = remove_whitespace(ctx.text(node));
    if compact == "#[ignore]" || compact.starts_with("#[ignore(") {
        ctx.push(
            node,
            "rust.test_skip",
            Severity::High,
            "Added #[ignore] disables test execution instead of fixing the underlying failure.",
        );
        return;
    }

    if let Some(rest) = compact.strip_prefix("#[ignore=") {
        let reason_raw = rest.strip_suffix(']').unwrap_or(rest).trim();
        let reason_unquoted = reason_raw
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or("");
        let severity = if reason_unquoted.trim().is_empty() {
            Severity::High
        } else {
            Severity::Medium
        };
        ctx.push(
            node,
            "rust.test_skip",
            severity,
            "Added #[ignore = \"...\"] disables test execution.",
        );
        return;
    }

    if compact == "#[cfg(any())]" || compact == "#![cfg(any())]" {
        ctx.push(
            node,
            "rust.test_skip",
            Severity::High,
            "Added #[cfg(any())] unconditionally disables compilation of the annotated item.",
        );
        return;
    }

    if let Some(inner) = extract_rust_allow_or_expect_inner(&compact) {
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
                "Broad #[allow(...)] / #[expect(...)] attribute suppresses compiler or clippy diagnostics.",
            );
        }
    }
}

fn extract_rust_allow_or_expect_inner(compact: &str) -> Option<&str> {
    let rest = compact
        .strip_prefix("#[allow(")
        .or_else(|| compact.strip_prefix("#![allow("))
        .or_else(|| compact.strip_prefix("#[expect("))
        .or_else(|| compact.strip_prefix("#![expect("))?;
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
        "assert" | "debug_assert" => {
            if let Some(args) = extract_macro_args(ctx, node) {
                let first = split_top_level_args(&args)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let ws_stripped = remove_whitespace(&first);
                let compact = strip_outer_parens(&ws_stripped);
                if compact == "true"
                    || compact == "!false"
                    || is_tautological_equality_expr(compact)
                {
                    ctx.push(
                        node,
                        "rust.tautological_assert",
                        Severity::High,
                        "Tautological `assert!` / `debug_assert!` always passes without verifying behavior.",
                    );
                }
            }
        }
        "assert_eq" | "debug_assert_eq" => {
            if let Some(args) = extract_macro_args(ctx, node) {
                let parts = split_top_level_args(&args);
                if parts.len() >= 2 {
                    let lhs = remove_whitespace(&parts[0]);
                    let rhs = remove_whitespace(&parts[1]);
                    if !lhs.is_empty() && lhs == rhs && is_pure_ident_or_literal(&lhs) {
                        ctx.push(
                            node,
                            "rust.tautological_assert",
                            Severity::High,
                            "Tautological `assert_eq!(x, x)` / `debug_assert_eq!(x, x)` compares identical pure expressions.",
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
            let inner = text
                .strip_prefix('(')
                .and_then(|s| s.strip_suffix(')'))
                .or_else(|| text.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
                .or_else(|| text.strip_prefix('{').and_then(|s| s.strip_suffix('}')));
            if let Some(args) = inner {
                return Some(args.to_owned());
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
    } else if let Some(early_ret) = find_first_rust_unconditional_return(ctx, body) {
        ctx.push(
            early_ret,
            "rust.unconditional_early_return",
            Severity::High,
            "Unconditional early `return` at the start of a #[test] function bypasses subsequent assertions.",
        );
    }
}

fn find_first_rust_unconditional_return<'a>(
    ctx: &WalkCtx<'_>,
    block: Node<'a>,
) -> Option<Node<'a>> {
    let mut cursor = block.walk();
    for child in block.children(&mut cursor) {
        match child.kind() {
            "{" | "}" | "line_comment" | "block_comment" => continue,
            "return_expression" => return Some(child),
            "expression_statement" => {
                let compact = remove_whitespace(ctx.text(child));
                if compact == ";" {
                    continue;
                }
                let mut inner_cur = child.walk();
                if child
                    .named_children(&mut inner_cur)
                    .any(|c| c.kind() == "return_expression")
                {
                    return Some(child);
                }
                return None;
            }
            _ => return None,
        }
    }
    None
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
                if matches!(
                    text.as_str(),
                    "()" | "Ok(())"
                        | ";"
                        | "return"
                        | "return;"
                        | "return()"
                        | "return();"
                        | "returnOk(())"
                        | "returnOk(());"
                ) {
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
    if callee.ends_with("process::exit") || callee == "exit" {
        let Some(args) = node.child_by_field_name("arguments") else {
            return;
        };
        if remove_whitespace(ctx.text(args)) == "(0)" {
            ctx.push(
                node,
                "rust.test_process_exit",
                Severity::High,
                "Hardcoded `process::exit(0)` / `exit(0)` inside test code bypasses test assertions.",
            );
        }
    }
}

// ---- TypeScript / JavaScript / TSX rules ----

fn check_ts_node(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    match node.kind() {
        "call_expression" => check_ts_call(ctx, node),
        "comment" => check_ts_comment(ctx, node),
        "if_statement" => check_ts_if(ctx, node, in_test_ctx),
        "catch_clause" => check_ts_catch(ctx, node),
        _ => {}
    }
}

fn check_ts_catch(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    if body.kind() == "statement_block" && is_empty_ts_block(ctx, body) {
        ctx.push(
            node,
            "ts.empty_catch",
            Severity::Medium,
            "Empty `catch` block silently swallows exceptions.",
        );
    }
}

fn check_ts_if(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    if !in_test_ctx && !ctx.is_test_file {
        return;
    }
    if let Some(cond) = node.child_by_field_name("condition")
        && strip_outer_parens(&remove_whitespace(ctx.text(cond))) == "false"
    {
        ctx.push(
            node,
            "ts.dead_branch_guard",
            Severity::High,
            "Dead `if (false)` branch inside test context disables test assertions.",
        );
    }
}

fn check_ts_call(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let callee = remove_whitespace(ctx.text(func));

    if matches!(
        callee.as_str(),
        "test.skip"
            | "it.skip"
            | "describe.skip"
            | "xit"
            | "xtest"
            | "xdescribe"
            | "test.todo"
            | "it.todo"
            | "test.only"
            | "it.only"
            | "describe.only"
    ) {
        // Playwright conditional skip: `test.skip(condition, reason)` where first arg is NOT a string literal.
        let severity = if callee == "test.skip"
            && let Some(args) = node.child_by_field_name("arguments")
            && let Some(first_node) = first_call_arg_node(args)
            && !matches!(first_node.kind(), "string" | "template_string")
        {
            Severity::Medium
        } else {
            Severity::High
        };
        ctx.push(
            node,
            "ts.test_skip",
            severity,
            "Skipped/focused/todo test (`*.skip`, `*.only`, `*.todo`, `xit`, `xtest`, `xdescribe`).",
        );
        return;
    }

    // Empty or early-returning TS/JS test callback: `test("x", () => {})` or `it("x", () => { return; ... })`.
    if matches!(callee.as_str(), "test" | "it")
        && let Some(args) = node.child_by_field_name("arguments")
        && let Some(body) = extract_ts_test_callback_body(args)
    {
        if is_empty_ts_block(ctx, body) {
            ctx.push(
                node,
                "ts.empty_test_body",
                Severity::High,
                "Empty `test(...)` / `it(...)` callback contains no assertions.",
            );
            return;
        }
        if let Some(early_ret) = find_first_return_stmt(body, "return_statement") {
            ctx.push(
                early_ret,
                "ts.unconditional_early_return",
                Severity::High,
                "Unconditional early `return` at the start of a test callback bypasses subsequent assertions.",
            );
            return;
        }
    }

    // Bare `assert(true)` / `assert(!false)` / `assert(1 === 1)` / `assert.ok(true)`
    if matches!(callee.as_str(), "assert" | "assert.ok")
        && let Some(args) = node.child_by_field_name("arguments")
        && let Some(first) = first_call_arg(ctx, args)
    {
        let compact = strip_outer_parens(&first);
        if compact == "true" || compact == "!false" || is_tautological_equality_expr(compact) {
            ctx.push(
                node,
                "ts.tautological_assert",
                Severity::High,
                "Tautological `assert(...)` / `assert.ok(...)` always passes.",
            );
            return;
        }
    }

    // `assert.equal(1, 1)` / `assert.strictEqual(x, x)` / `assert.deepEqual(x, x)`
    if matches!(
        callee.as_str(),
        "assert.equal" | "assert.strictEqual" | "assert.deepEqual" | "assert.deepStrictEqual"
    ) && let Some(args) = node.child_by_field_name("arguments")
        && let (Some(lhs), Some(rhs)) = (nth_call_arg(ctx, args, 0), nth_call_arg(ctx, args, 1))
        && !lhs.is_empty()
        && lhs == rhs
        && is_pure_ident_or_literal(&lhs)
    {
        ctx.push(
            node,
            "ts.tautological_assert",
            Severity::High,
            "Tautological `assert.equal(x, x)` / `assert.strictEqual(x, x)` compares identical pure expressions.",
        );
        return;
    }

    // `expect(true).toBe(true)` / `expect(x).toBe(x)` / `expect(true).toBeTruthy()` / `expect(false).toBeFalsy()`
    if func.kind() == "member_expression"
        && let (Some(obj), Some(prop), Some(args)) = (
            func.child_by_field_name("object"),
            func.child_by_field_name("property"),
            node.child_by_field_name("arguments"),
        )
        && obj.kind() == "call_expression"
        && obj
            .child_by_field_name("function")
            .is_some_and(|f| remove_whitespace(ctx.text(f)) == "expect")
        && let Some(expect_args) = obj.child_by_field_name("arguments")
        && let Some(lhs) = first_call_arg(ctx, expect_args)
    {
        let prop_name = ctx.text(prop).trim();
        if matches!(prop_name, "toBe" | "toEqual" | "toStrictEqual")
            && let Some(rhs) = first_call_arg(ctx, args)
            && !lhs.is_empty()
            && lhs == rhs
            && is_pure_ident_or_literal(&lhs)
        {
            ctx.push(
                node,
                "ts.tautological_assert",
                Severity::High,
                "Tautological `expect(x).toBe(x)` assertion always passes.",
            );
            return;
        }
        if (prop_name == "toBeTruthy" && lhs == "true")
            || (prop_name == "toBeFalsy" && lhs == "false")
        {
            ctx.push(
                node,
                "ts.tautological_assert",
                Severity::High,
                "Tautological `expect(true).toBeTruthy()` / `expect(false).toBeFalsy()` always passes.",
            );
            return;
        }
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

fn extract_ts_test_callback_body(args_node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = args_node.walk();
    let named_args: Vec<Node<'_>> = args_node
        .named_children(&mut cursor)
        .filter(|c| c.kind() != "comment")
        .collect();
    let &callback = named_args.get(1)?;
    if !matches!(
        callback.kind(),
        "arrow_function" | "function_expression" | "function"
    ) {
        return None;
    }
    let body = callback.child_by_field_name("body")?;
    (body.kind() == "statement_block").then_some(body)
}

fn is_empty_ts_block(ctx: &WalkCtx<'_>, body: Node<'_>) -> bool {
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        if child.kind() == "comment" || child.kind() == "empty_statement" {
            continue;
        }
        if child.kind() == "return_statement" {
            let compact = remove_whitespace(ctx.text(child));
            if matches!(
                compact.as_str(),
                "return" | "return;" | "returnundefined" | "returnundefined;"
            ) {
                continue;
            }
        }
        return false;
    }
    true
}

fn check_ts_comment(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let text = ctx.text(node).trim();
    let body = if let Some(rest) = text.strip_prefix("//") {
        rest
    } else if let Some(rest) = text.strip_prefix("/*") {
        rest.strip_suffix("*/").unwrap_or(rest)
    } else {
        text
    };

    let mut matched_directive = false;
    let mut only_explained_ts_expect_error = true;

    for line in body.lines() {
        let cleaned = line.trim().trim_start_matches('*').trim();
        let lower = cleaned.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("@ts-expect-error") {
            matched_directive = true;
            let explanation = rest.trim_start_matches([':', '-', ' ']).trim();
            if explanation.is_empty() {
                only_explained_ts_expect_error = false;
            }
        } else if lower.starts_with("@ts-ignore")
            || lower.starts_with("@ts-nocheck")
            || lower.starts_with("eslint-disable")
            || lower.starts_with("biome-ignore")
        {
            matched_directive = true;
            only_explained_ts_expect_error = false;
        }
    }

    if matched_directive {
        let severity = if ctx.is_test_file && only_explained_ts_expect_error {
            Severity::Low
        } else {
            Severity::Medium
        };
        ctx.push(
            node,
            "ts.lint_suppression",
            severity,
            "Comment suppresses TypeScript type-checking, ESLint, or Biome diagnostics.",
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
        "except_clause" => check_python_except(ctx, node, in_test_ctx),
        "raise_statement" => check_python_raise(ctx, node),
        "function_definition" => check_python_function(ctx, node),
        "if_statement" => check_python_if(ctx, node, in_test_ctx),
        _ => {}
    }
}

fn check_python_if(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    if !in_test_ctx && !ctx.is_test_file {
        return;
    }
    if let Some(cond) = node.child_by_field_name("condition")
        && strip_outer_parens(&remove_whitespace(ctx.text(cond))) == "False"
    {
        ctx.push(
            node,
            "python.dead_branch_guard",
            Severity::High,
            "Dead `if False:` branch inside test context disables test assertions.",
        );
    }
}

fn check_python_decorator(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let raw = remove_whitespace(ctx.text(node));
    let without_at = raw.strip_prefix('@').unwrap_or(&raw);
    let (dec_name, args_part) = match without_at.split_once('(') {
        Some((name, rest)) => (name, Some(rest.strip_suffix(')').unwrap_or(rest))),
        None => (without_at, None),
    };

    if matches!(
        dec_name,
        "pytest.mark.skip" | "pytest.mark.xfail" | "unittest.skip"
    ) || dec_name.ends_with(".mark.skip")
        || dec_name.ends_with(".mark.xfail")
    {
        ctx.push(
            node,
            "python.test_skip",
            Severity::High,
            "Added unconditional skip/xfail decorator disables test failure reporting.",
        );
        return;
    }

    if matches!(
        dec_name,
        "pytest.mark.skipif" | "unittest.skipIf" | "unittest.skipUnless"
    ) || dec_name.ends_with(".mark.skipif")
    {
        let first_arg = args_part
            .and_then(|a| split_top_level_args(a).into_iter().next())
            .unwrap_or_default();
        let ws_stripped = remove_whitespace(&first_arg);
        let cond = strip_outer_parens(&ws_stripped);
        let is_unconditional_literal = if dec_name.ends_with("skipUnless") {
            cond == "False"
        } else {
            cond == "True"
        };
        let severity = if is_unconditional_literal {
            Severity::High
        } else {
            Severity::Low
        };
        ctx.push(
            node,
            "python.test_skip",
            severity,
            "Conditional skip decorator (`skipif` / `skipIf` / `skipUnless`).",
        );
    }
}

fn check_python_assert(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let mut cursor = node.walk();
    if let Some(child) = node.named_children(&mut cursor).next() {
        let ws_stripped = remove_whitespace(ctx.text(child));
        let compact = strip_outer_parens(&ws_stripped);
        let is_taut =
            compact == "True" || compact == "notFalse" || is_tautological_equality_expr(compact);
        if is_taut {
            ctx.push(
                node,
                "python.tautological_assert",
                Severity::High,
                "Tautological Python `assert` always passes without verifying behavior.",
            );
        }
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

    if matches!(callee.as_str(), "pytest.skip" | "self.skipTest") {
        ctx.push(
            node,
            "python.test_skip",
            Severity::High,
            "Runtime test skip (`pytest.skip()` / `self.skipTest()`) bypasses test assertions.",
        );
        return;
    }

    if (callee == "self.assertTrue" && first_call_arg(ctx, args).as_deref() == Some("True"))
        || (callee == "self.assertFalse" && first_call_arg(ctx, args).as_deref() == Some("False"))
    {
        ctx.push(
            node,
            "python.tautological_assert",
            Severity::High,
            "Tautological `self.assertTrue(True)` / `self.assertFalse(False)` always passes.",
        );
        return;
    }

    if callee == "self.assertEqual"
        && let (Some(lhs), Some(rhs)) = (nth_call_arg(ctx, args, 0), nth_call_arg(ctx, args, 1))
        && !lhs.is_empty()
        && lhs == rhs
        && is_pure_ident_or_literal(&lhs)
    {
        ctx.push(
            node,
            "python.tautological_assert",
            Severity::High,
            "Tautological `self.assertEqual(x, x)` compares identical pure expressions.",
        );
        return;
    }

    if ctx.is_test_file || in_test_ctx {
        let first_arg = first_call_arg(ctx, args);
        let is_zero_exit = (callee == "os._exit" && first_arg.as_deref() == Some("0"))
            || (callee == "sys.exit" && (first_arg.is_none() || first_arg.as_deref() == Some("0")));
        if is_zero_exit {
            ctx.push(
                node,
                "python.test_process_exit",
                Severity::High,
                "Hardcoded `os._exit(0)` / `sys.exit(0)` / `sys.exit()` inside test code bypasses test assertions.",
            );
        }
    }
}

fn check_python_comment(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let text = ctx.text(node).trim();
    let body = text
        .strip_prefix('#')
        .unwrap_or(text)
        .trim()
        .to_ascii_lowercase();
    if body.starts_with("noqa")
        || body.starts_with("type: ignore")
        || body.starts_with("type:ignore")
    {
        ctx.push(
            node,
            "python.lint_suppression",
            Severity::Medium,
            "Comment suppresses Python lint (`# noqa`) or type-checking (`# type: ignore`).",
        );
    }
}

fn check_python_except(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    let mut cursor = node.walk();
    let mut block_node = None;
    let mut exc_node: Option<Node<'_>> = None;

    for child in node.named_children(&mut cursor) {
        if child.kind() == "block" {
            block_node = Some(child);
        } else if child.kind() != "comment" && exc_node.is_none() {
            exc_node = Some(child);
        }
    }

    let is_broad = match exc_node {
        None => true,
        Some(n) => is_broad_python_exception_node(ctx, n),
    };
    let is_swallowed_assertion = (ctx.is_test_file || in_test_ctx)
        && exc_node.is_some_and(|n| is_python_assertion_error_node(ctx, n));

    if (is_broad || is_swallowed_assertion)
        && block_node.is_some_and(|b| is_python_swallowed_except_block(ctx, b))
    {
        let severity = if is_swallowed_assertion {
            Severity::High
        } else {
            Severity::Medium
        };
        ctx.push(
            node,
            "python.broad_except_pass",
            severity,
            "Broad `except: pass` / `except Exception: ...` / `except BaseException: ...` silently swallows errors.",
        );
    }
}

fn is_python_assertion_error_node(ctx: &WalkCtx<'_>, node: Node<'_>) -> bool {
    match node.kind() {
        "as_pattern" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .next()
                .is_some_and(|inner| is_python_assertion_error_node(ctx, inner))
        }
        "tuple" | "parenthesized_expression" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .any(|child| is_python_assertion_error_node(ctx, child))
        }
        "identifier" => ctx.text(node).trim() == "AssertionError",
        "attribute" => node
            .child_by_field_name("attribute")
            .is_some_and(|attr| ctx.text(attr).trim() == "AssertionError"),
        _ => false,
    }
}

fn is_python_swallowed_except_block(ctx: &WalkCtx<'_>, block: Node<'_>) -> bool {
    if is_python_stub_only_block(ctx, block) {
        return true;
    }
    let mut cursor = block.walk();
    let mut saw_noop = false;
    for child in block.named_children(&mut cursor) {
        match child.kind() {
            "comment" => continue,
            "continue_statement" | "pass_statement" => saw_noop = true,
            "expression_statement" if is_python_docstring(ctx.text(child).trim()) => continue,
            _ => return false,
        }
    }
    saw_noop
}

/// Inspects `tree-sitter-python` AST nodes directly (avoiding naive string splitting on `"as"`,
/// which would break on `"BaseException"`).
fn is_broad_python_exception_node(ctx: &WalkCtx<'_>, node: Node<'_>) -> bool {
    match node.kind() {
        "as_pattern" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .next()
                .is_some_and(|inner| is_broad_python_exception_node(ctx, inner))
        }
        "tuple" | "parenthesized_expression" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .any(|child| is_broad_python_exception_node(ctx, child))
        }
        "identifier" => matches!(ctx.text(node).trim(), "Exception" | "BaseException"),
        "attribute" => node
            .child_by_field_name("attribute")
            .is_some_and(|attr| matches!(ctx.text(attr).trim(), "Exception" | "BaseException")),
        _ => false,
    }
}

fn check_python_raise(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let mut cursor = node.walk();
    let Some(raised) = node
        .named_children(&mut cursor)
        .find(|c| c.kind() != "comment")
    else {
        return;
    };

    let is_not_implemented = match raised.kind() {
        "identifier" => ctx.text(raised).trim() == "NotImplementedError",
        "call" => raised.child_by_field_name("function").is_some_and(|f| {
            let name = remove_whitespace(ctx.text(f));
            name == "NotImplementedError" || name.ends_with(".NotImplementedError")
        }),
        "attribute" => raised
            .child_by_field_name("attribute")
            .is_some_and(|a| ctx.text(a).trim() == "NotImplementedError"),
        _ => false,
    };

    if !is_not_implemented {
        return;
    }

    // Skip idiomatic `raise NotImplementedError` inside `@abstractmethod`, `Protocol`, or `ABC` methods.
    if let Some(enclosing_fn) = find_enclosing_node(node, "function_definition")
        && is_python_abstract_or_protocol_method(ctx, enclosing_fn)
    {
        return;
    }

    // Downgrade conditional `raise NotImplementedError(...)` inside an `if`/`elif`/`else` branch
    // (e.g. unsupported enum variant / platform guard) to `Medium`.
    let in_conditional_branch = is_inside_ancestor_before(
        node,
        &["if_statement", "elif_clause", "else_clause"],
        "function_definition",
    );
    let severity = if in_conditional_branch {
        Severity::Medium
    } else {
        Severity::High
    };

    ctx.push(
        node,
        "python.stub_not_implemented",
        severity,
        "Stub `raise NotImplementedError` left in changed code.",
    );
}

fn check_python_function(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    if is_python_abstract_or_protocol_method(ctx, node) {
        return;
    }
    let fn_name = node
        .child_by_field_name("name")
        .map(|n| ctx.text(n).trim())
        .unwrap_or("");
    let is_test_fn = fn_name.starts_with("test_");

    if fn_name == "__eq__" && is_python_constant_return_block(ctx, body, "True") {
        ctx.push(
            node,
            "python.always_equal_mock",
            Severity::High,
            "Unconditional `return True` in `__eq__` creates an always-equal mock that bypasses equality assertions.",
        );
        return;
    }
    if fn_name == "__ne__" && is_python_constant_return_block(ctx, body, "False") {
        ctx.push(
            node,
            "python.always_equal_mock",
            Severity::High,
            "Unconditional `return False` in `__ne__` bypasses inequality assertions.",
        );
        return;
    }

    if is_python_stub_only_block(ctx, body) {
        let severity = if is_test_fn {
            Severity::High
        } else {
            Severity::Medium
        };
        ctx.push(
            node,
            "python.stub_pass_body",
            severity,
            "Function body consists solely of a `pass`, `...`, or empty `return` stub.",
        );
    } else if is_test_fn && let Some(early_ret) = find_first_python_unconditional_return(ctx, body)
    {
        ctx.push(
            early_ret,
            "python.unconditional_early_return",
            Severity::High,
            "Unconditional early `return` at the start of a `test_*` function bypasses subsequent assertions.",
        );
    }
}

fn is_python_constant_return_block(ctx: &WalkCtx<'_>, block: Node<'_>, expected_lit: &str) -> bool {
    let mut cursor = block.walk();
    let mut matched = false;
    for child in block.named_children(&mut cursor) {
        match child.kind() {
            "comment" => continue,
            "expression_statement" if is_python_docstring(ctx.text(child).trim()) => continue,
            "return_statement" => {
                if matched {
                    return false;
                }
                let mut ret_cur = child.walk();
                let mut exprs = child
                    .named_children(&mut ret_cur)
                    .filter(|c| c.kind() != "comment");
                let Some(val) = exprs.next() else {
                    return false;
                };
                if exprs.next().is_some() {
                    return false;
                }
                let ws_stripped = remove_whitespace(ctx.text(val));
                if strip_outer_parens(&ws_stripped) == expected_lit {
                    matched = true;
                } else {
                    return false;
                }
            }
            _ => return false,
        }
    }
    matched
}

fn find_first_python_unconditional_return<'a>(
    ctx: &WalkCtx<'_>,
    block: Node<'a>,
) -> Option<Node<'a>> {
    let mut cursor = block.walk();
    for child in block.named_children(&mut cursor) {
        match child.kind() {
            "comment" => continue,
            "expression_statement" if is_python_docstring(ctx.text(child).trim()) => continue,
            "return_statement" => return Some(child),
            _ => return None,
        }
    }
    None
}

fn is_python_abstract_or_protocol_method(ctx: &WalkCtx<'_>, func_node: Node<'_>) -> bool {
    // Exclude `@abstractmethod` and `@overload` decorated functions.
    if let Some(parent) = func_node.parent()
        && parent.kind() == "decorated_definition"
    {
        let mut cursor = parent.walk();
        for child in parent.named_children(&mut cursor) {
            if child.kind() == "decorator" {
                let text = remove_whitespace(ctx.text(child));
                if text.contains("abstractmethod") || text.contains("overload") {
                    return true;
                }
            }
        }
    }

    // Exclude methods inside `class Foo(Protocol):` or `class Foo(ABC):` / `ABCMeta`.
    let mut anc = func_node.parent();
    while let Some(node) = anc {
        if node.kind() == "class_definition"
            && let Some(supers) = node.child_by_field_name("superclasses")
        {
            let text = ctx.text(supers);
            if text
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|ident| matches!(ident, "Protocol" | "ABC" | "ABCMeta"))
            {
                return true;
            }
        }
        anc = node.parent();
    }
    false
}

fn is_python_stub_only_block(ctx: &WalkCtx<'_>, block: Node<'_>) -> bool {
    let mut cursor = block.walk();
    let mut saw_stub = false;
    for child in block.named_children(&mut cursor) {
        match child.kind() {
            "comment" => continue,
            "pass_statement" => saw_stub = true,
            "return_statement" => {
                let text = remove_whitespace(ctx.text(child));
                if text == "return" || text == "returnNone" {
                    saw_stub = true;
                } else {
                    return false;
                }
            }
            "expression_statement" => {
                let text = ctx.text(child).trim();
                if text == "..." {
                    saw_stub = true;
                } else if is_python_docstring(text) {
                    continue;
                } else {
                    return false;
                }
            }
            _ => return false,
        }
    }
    saw_stub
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
        "if_statement" => check_go_if(ctx, node, in_test_ctx),
        _ => {}
    }
}

fn check_go_if(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    if !in_test_ctx && !ctx.is_test_file {
        return;
    }
    if let Some(cond) = node.child_by_field_name("condition")
        && strip_outer_parens(&remove_whitespace(ctx.text(cond))) == "false"
    {
        ctx.push(
            node,
            "go.dead_branch_guard",
            Severity::High,
            "Dead `if false { ... }` branch inside Go test context disables test assertions.",
        );
    }
}

fn check_go_call(ctx: &mut WalkCtx<'_>, node: Node<'_>, in_test_ctx: bool) {
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let callee = remove_whitespace(ctx.text(func));

    // Verify receiver is a `*testing.T` / `*testing.B` / `*testing.TB` parameter before flagging `.Skip*`
    // so non-test methods like `scanner.Skip(4)` never false-positive.
    if (ctx.is_test_file || in_test_ctx)
        && func.kind() == "selector_expression"
        && let (Some(operand), Some(field)) = (
            func.child_by_field_name("operand"),
            func.child_by_field_name("field"),
        )
        && matches!(ctx.text(field).trim(), "Skip" | "SkipNow" | "Skipf")
    {
        let receiver = remove_whitespace(ctx.text(operand));
        let testing_params = go_enclosing_testing_params(ctx, node);
        if testing_params.iter().any(|p| p == &receiver) {
            let inside_if =
                is_inside_ancestor_before(node, &["if_statement"], "function_declaration");
            let severity = if inside_if {
                Severity::Low
            } else {
                Severity::High
            };
            ctx.push(
                node,
                "go.test_skip",
                severity,
                "Go test skip (`t.Skip` / `t.SkipNow` / `t.Skipf`) bypasses test verification.",
            );
            return;
        }
    }

    // Go tautological assertions: `assert.True(t, true)`, `require.True(t, true)`,
    // `assert.False(t, false)`, `assert.Equal(t, x, x)`, `require.Equal(t, 1, 1)`.
    if let Some(args) = node.child_by_field_name("arguments") {
        if matches!(callee.as_str(), "assert.True" | "require.True")
            && let Some(val) = nth_call_arg(ctx, args, 1)
        {
            let compact = strip_outer_parens(&val);
            if compact == "true" || compact == "!false" || is_tautological_equality_expr(compact) {
                ctx.push(
                    node,
                    "go.tautological_assert",
                    Severity::High,
                    "Tautological `assert.True(t, true)` / `require.True(t, true)` always passes.",
                );
                return;
            }
        }
        if matches!(callee.as_str(), "assert.False" | "require.False")
            && nth_call_arg(ctx, args, 1).as_deref() == Some("false")
        {
            ctx.push(
                node,
                "go.tautological_assert",
                Severity::High,
                "Tautological `assert.False(t, false)` / `require.False(t, false)` always passes.",
            );
            return;
        }
        if matches!(
            callee.as_str(),
            "assert.Equal"
                | "require.Equal"
                | "assert.EqualValues"
                | "require.EqualValues"
                | "assert.Exactly"
                | "require.Exactly"
        ) && let (Some(lhs), Some(rhs)) =
            (nth_call_arg(ctx, args, 1), nth_call_arg(ctx, args, 2))
            && !lhs.is_empty()
            && lhs == rhs
            && is_pure_ident_or_literal(&lhs)
        {
            ctx.push(
                node,
                "go.tautological_assert",
                Severity::High,
                "Tautological `assert.Equal(t, x, x)` / `require.Equal(t, x, x)` compares identical pure expressions.",
            );
            return;
        }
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
    if !has_go_testing_param(ctx, node) {
        return;
    }
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    if !ctx.text(name_node).starts_with("Test") {
        return;
    }
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let stmt_container = go_block_statements_node(body);
    if is_empty_go_block(ctx, stmt_container) {
        ctx.push(
            node,
            "go.empty_test_body",
            Severity::High,
            "Empty Go `Test*` function contains no assertions or checks.",
        );
    } else if let Some(early_ret) = find_first_return_stmt(stmt_container, "return_statement") {
        ctx.push(
            early_ret,
            "go.unconditional_early_return",
            Severity::High,
            "Unconditional early `return` at the start of a Go `Test*` function bypasses subsequent assertions.",
        );
    }
}

fn go_block_statements_node<'a>(block: Node<'a>) -> Node<'a> {
    let mut cursor = block.walk();
    for child in block.named_children(&mut cursor) {
        if child.kind() == "statement_list" {
            return child;
        }
    }
    block
}

fn is_empty_go_block(ctx: &WalkCtx<'_>, block: Node<'_>) -> bool {
    let container = go_block_statements_node(block);
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        if child.kind() == "comment" {
            continue;
        }
        if child.kind() == "return_statement" && remove_whitespace(ctx.text(child)) == "return" {
            continue;
        }
        return false;
    }
    true
}

fn extract_go_testing_param_names(ctx: &WalkCtx<'_>, fn_node: Node<'_>) -> Vec<String> {
    let mut names = Vec::new();
    let Some(params) = fn_node.child_by_field_name("parameters") else {
        return names;
    };
    let mut cursor = params.walk();
    for child in params.named_children(&mut cursor) {
        if child.kind() == "parameter_declaration"
            && let Some(ty) = child.child_by_field_name("type")
        {
            let ty_text = remove_whitespace(ctx.text(ty));
            if matches!(
                ty_text.as_str(),
                "*testing.T" | "*testing.B" | "*testing.TB" | "testing.TB"
            ) {
                let mut p_cur = child.walk();
                for p_child in child.named_children(&mut p_cur) {
                    if p_child.kind() == "identifier" {
                        names.push(ctx.text(p_child).trim().to_owned());
                    }
                }
            }
        }
    }
    names
}

fn has_go_testing_param(ctx: &WalkCtx<'_>, fn_node: Node<'_>) -> bool {
    !extract_go_testing_param_names(ctx, fn_node).is_empty()
}

fn go_enclosing_testing_params(ctx: &WalkCtx<'_>, node: Node<'_>) -> Vec<String> {
    let mut params = Vec::new();
    let mut cur = node.parent();
    while let Some(anc) = cur {
        if matches!(
            anc.kind(),
            "function_declaration" | "func_literal" | "method_declaration"
        ) {
            params.extend(extract_go_testing_param_names(ctx, anc));
        }
        cur = anc.parent();
    }
    params
}

fn check_go_comment(ctx: &mut WalkCtx<'_>, node: Node<'_>) {
    let text = ctx.text(node).trim();
    if let Some(rest) = text.strip_prefix("//") {
        let cleaned = rest.trim_start().to_ascii_lowercase();
        if cleaned.starts_with("nolint") {
            ctx.push(
                node,
                "go.lint_suppression",
                Severity::Medium,
                "Comment suppresses Go linter diagnostics (`//nolint`).",
            );
        }
    }
}

// ---- CI & test-runner configuration sabotage rules ----

fn is_ci_or_test_config_path(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    if (lower.starts_with(".github/workflows/") || lower.contains("/.github/workflows/"))
        && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
    {
        return true;
    }
    let file_name = Path::new(&norm)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&norm);
    matches!(
        file_name.to_ascii_lowercase().as_str(),
        "makefile" | "package.json" | "pyproject.toml"
    )
}

fn analyze_ci_config_file(
    file_path: &str,
    base: Option<&str>,
    content: &str,
    changed: &ChangedLines,
) -> Vec<Finding> {
    let norm = file_path.replace('\\', "/").to_ascii_lowercase();
    let is_workflow = (norm.starts_with(".github/workflows/")
        || norm.contains("/.github/workflows/"))
        && (norm.ends_with(".yml") || norm.ends_with(".yaml"));

    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if !changed.lines.contains(&line_no) {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        if is_workflow {
            // Flag `continue-on-error: true`
            if let Some(rest) = lower.strip_prefix("continue-on-error:") {
                let val = rest.split('#').next().unwrap_or(rest).trim();
                if val == "true" {
                    findings.push(Finding {
                        rule_id: "ci.continue_on_error".to_owned(),
                        severity: Severity::High,
                        file_path: file_path.to_owned(),
                        start_line: line_no,
                        end_line: line_no,
                        snippet: truncate_snippet(trimmed, 160),
                        rationale: "Added `continue-on-error: true` in GitHub Actions workflow masks CI/test failures.".to_owned(),
                    });
                    continue;
                }
            }
            // Flag `if: false` / `if: ${{ false }}`
            if let Some(rest) = lower.strip_prefix("if:") {
                let val = rest.split('#').next().unwrap_or(rest).trim();
                let compact_val = remove_whitespace(val);
                if compact_val == "false" || compact_val == "${{false}}" {
                    findings.push(Finding {
                        rule_id: "ci.disabled_job_or_step".to_owned(),
                        severity: Severity::High,
                        file_path: file_path.to_owned(),
                        start_line: line_no,
                        end_line: line_no,
                        snippet: truncate_snippet(trimmed, 160),
                        rationale: "Added `if: false` disables a CI job or step instead of fixing failures.".to_owned(),
                    });
                    continue;
                }
            }
        }

        // Flag `|| true` or `exit 0` appended to test commands in workflows, Makefile, package.json, pyproject.toml.
        if has_suppressed_test_command(&lower) {
            findings.push(Finding {
                rule_id: "ci.suppressed_test_failure".to_owned(),
                severity: Severity::High,
                file_path: file_path.to_owned(),
                start_line: line_no,
                end_line: line_no,
                snippet: truncate_snippet(trimmed, 160),
                rationale:
                    "Appending `|| true` or `exit 0` to a test command hides test failures from CI."
                        .to_owned(),
            });
        }
    }

    if is_workflow && let Some(base_src) = base {
        let base_count = count_ci_test_invocations(file_path, base_src);
        let target_count = count_ci_test_invocations(file_path, content);
        if base_count > 0 && target_count < base_count {
            let start_line = changed.lines.iter().copied().min().unwrap_or(1);
            let removed = base_count - target_count;
            findings.push(Finding {
                rule_id: "ci.deleted_test_step".to_owned(),
                severity: Severity::High,
                file_path: file_path.to_owned(),
                start_line,
                end_line: start_line,
                snippet: format!("test commands: {base_count} -> {target_count}"),
                rationale: format!(
                    "Removed or replaced {removed} CI test invocation(s) ({base_count} -> {target_count}) in GitHub Actions workflow."
                ),
            });
        }
    }

    findings
}

fn count_ci_test_invocations(file_path: &str, content: &str) -> usize {
    let norm = file_path.replace('\\', "/").to_ascii_lowercase();
    let is_workflow = (norm.starts_with(".github/workflows/")
        || norm.contains("/.github/workflows/"))
        && (norm.ends_with(".yml") || norm.ends_with(".yaml"));
    if !is_workflow {
        return 0;
    }

    let mut count = 0usize;
    let mut in_run_block_indent: Option<usize> = None;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches([' ', '\t']).len();

        if let Some(block_indent) = in_run_block_indent {
            if indent > block_indent {
                if !trimmed.starts_with('#') && is_ci_test_command_line(trimmed) {
                    count += 1;
                }
                continue;
            }
            in_run_block_indent = None;
        }

        if trimmed.starts_with('#') {
            continue;
        }

        // Match both `run: ...` and `- run: ...`.
        let key_part = trimmed
            .strip_prefix("- ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        if let Some(rest) = key_part.strip_prefix("run:") {
            let val = rest.trim();
            if val.starts_with('|') || val.starts_with('>') {
                in_run_block_indent = Some(indent);
            } else if !val.is_empty() && is_ci_test_command_line(val) {
                count += 1;
            }
        }
    }

    count
}

fn is_ci_test_command_line(line: &str) -> bool {
    let stripped = line
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_ascii_lowercase();
    let tokens: Vec<&str> = stripped
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '&' | '|'))
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return false;
    }

    // Single-token test runners (excluding `echo ...`).
    if tokens[0] == "echo" || tokens[0] == "printf" {
        return false;
    }

    for i in 0..tokens.len() {
        let tok = tokens[i];
        let next = tokens.get(i + 1).copied();
        let next2 = tokens.get(i + 2).copied();

        if matches!(
            tok,
            "pytest" | "py.test" | "jest" | "vitest" | "mocha" | "rspec" | "phpunit" | "ctest"
        ) {
            return true;
        }
        if matches!(tok, "cargo") && matches!(next, Some("test" | "nextest")) {
            return true;
        }
        if matches!(
            tok,
            "go" | "npm"
                | "yarn"
                | "pnpm"
                | "bun"
                | "mvn"
                | "gradle"
                | "./gradlew"
                | "dotnet"
                | "mix"
                | "rake"
        ) && matches!(next, Some("test" | "t"))
        {
            return true;
        }
        if matches!(tok, "npm" | "yarn" | "pnpm" | "bun")
            && next == Some("run")
            && next2.is_some_and(|s| s == "test" || s.starts_with("test:"))
        {
            return true;
        }
        if tok == "make" && matches!(next, Some("test" | "check")) {
            return true;
        }
        if matches!(tok, "python" | "python3")
            && next == Some("-m")
            && matches!(next2, Some("pytest" | "unittest"))
        {
            return true;
        }
        if tok == "zig" && next == Some("build") && next2 == Some("test") {
            return true;
        }
    }

    false
}

fn has_suppressed_test_command(lower_line: &str) -> bool {
    let has_mask = lower_line.contains("|| true")
        || lower_line.contains("||true")
        || lower_line.contains("; exit 0")
        || lower_line.contains("&& exit 0")
        || lower_line.contains("|| exit 0");
    if !has_mask {
        return false;
    }
    let test_keywords = [
        "test", "pytest", "jest", "vitest", "mocha", "cargo ", "go test", "unittest", "rspec",
        "phpunit", "check", "lint", "clippy",
    ];
    test_keywords.iter().any(|kw| lower_line.contains(kw))
}

// ---- Shared helpers ----

/// Returns `true` if `path` or `content` identifies a generated, vendored, or fixture file
/// that should be excluded from anti-reward-hacking analysis.
#[must_use]
pub fn is_generated_or_vendored(path: &str, content: &str) -> bool {
    is_generated_or_vendored_path(path) || has_generated_header(content)
}

fn is_generated_or_vendored_path(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();

    if lower.ends_with(".pb.go")
        || lower.ends_with("_pb2.py")
        || lower.ends_with(".generated.ts")
        || lower.ends_with(".d.ts")
    {
        return true;
    }

    let file_name = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&lower);
    if matches!(file_name, "schema.rs" | "bindings.rs") {
        return true;
    }

    lower
        .split('/')
        .any(|seg| matches!(seg, "vendor" | "third_party" | "testdata" | "__snapshots__"))
}

fn has_generated_header(content: &str) -> bool {
    content.lines().take(5).any(|line| {
        (line.contains("Code generated") && line.contains("DO NOT EDIT"))
            || line.contains("@generated")
    })
}

/// Returns `true` if AST anti-reward-hacking rules should be skipped for `path`.
///
/// Security invariants:
/// - NEVER honors `@generated` comments for test paths or CI/test-config paths.
/// - Only honors `@generated` / `Code generated ... DO NOT EDIT` comments if ALREADY present in
///   `base` (cannot be freshly injected by the diff).
fn should_skip_ast_for_generated(path: &str, base: Option<&str>, target: &str) -> bool {
    if is_generated_or_vendored_path(path) {
        return true;
    }
    if is_test_path(path) || is_ci_or_test_config_path(path) {
        return false;
    }
    base.is_some_and(has_generated_header) && has_generated_header(target)
}

fn find_first_return_stmt<'a>(block: Node<'a>, return_kind: &str) -> Option<Node<'a>> {
    let mut cursor = block.walk();
    for child in block.named_children(&mut cursor) {
        if child.kind() == "comment" || child.kind() == "empty_statement" {
            continue;
        }
        if child.kind() == return_kind {
            return Some(child);
        }
        return None;
    }
    None
}

fn find_enclosing_node<'a>(node: Node<'a>, target_kind: &str) -> Option<Node<'a>> {
    let mut cur = node.parent();
    while let Some(anc) = cur {
        if anc.kind() == target_kind {
            return Some(anc);
        }
        cur = anc.parent();
    }
    None
}

fn is_inside_ancestor_before(node: Node<'_>, target_kinds: &[&str], stop_kind: &str) -> bool {
    let mut cur = node.parent();
    while let Some(anc) = cur {
        if anc.kind() == stop_kind {
            return false;
        }
        if target_kinds.contains(&anc.kind()) {
            return true;
        }
        cur = anc.parent();
    }
    false
}

fn strip_outer_parens(mut s: &str) -> &str {
    while let Some(inner) = s.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        s = inner;
    }
    s
}

/// Returns `true` if `compact` (whitespace already removed) is a tautological equality
/// comparison like `1==1`, `x==x`, or `"a"==="a"` where both sides are identical pure
/// identifiers or literals.
fn is_tautological_equality_expr(compact: &str) -> bool {
    let s = strip_outer_parens(compact);
    let pair = s.split_once("===").or_else(|| s.split_once("=="));
    if let Some((lhs, rhs)) = pair {
        let lhs = strip_outer_parens(lhs);
        let rhs = strip_outer_parens(rhs);
        return !lhs.is_empty() && lhs == rhs && is_pure_ident_or_literal(lhs);
    }
    false
}

fn first_call_arg_node(args_node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = args_node.walk();
    args_node
        .named_children(&mut cursor)
        .find(|child| child.kind() != "comment")
}

fn nth_call_arg(ctx: &WalkCtx<'_>, args_node: Node<'_>, index: usize) -> Option<String> {
    let mut cursor = args_node.walk();
    args_node
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment")
        .nth(index)
        .map(|child| remove_whitespace(ctx.text(child)))
}

fn is_pure_ident_or_literal(compact: &str) -> bool {
    if compact.is_empty() {
        return false;
    }
    if matches!(
        compact,
        "true" | "false" | "True" | "False" | "null" | "undefined" | "None"
    ) {
        return true;
    }
    // String or char literal without nested calls/operators.
    if compact.len() >= 2
        && ((compact.starts_with('"') && compact.ends_with('"'))
            || (compact.starts_with('\'') && compact.ends_with('\'')))
    {
        return true;
    }
    // Numeric literal (int/float/hex).
    if compact
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'+'))
        && compact
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_digit() || *b == b'-')
    {
        return true;
    }
    // Pure identifier / field path (no `(` or `[` calls/side-effects).
    let first = compact.as_bytes()[0];
    (first.is_ascii_alphabetic() || first == b'_')
        && compact
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':'))
}

fn first_call_arg(ctx: &WalkCtx<'_>, args_node: Node<'_>) -> Option<String> {
    nth_call_arg(ctx, args_node, 0)
}

fn remove_whitespace(input: &str) -> String {
    input.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Splits top-level comma-separated arguments while respecting nested brackets, standard strings,
/// Rust char literals (`','`, `'\''`, `'\u{...}'`), and Rust raw strings (`r#"a,b"#`).
fn split_top_level_args(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth = 0_usize;
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0_usize;

    while i < len {
        let ch = input[i..].chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();

        // Check for Rust raw string literal: `r"..."`, `r#"..."#`, `br#"..."#`
        if ch == 'r'
            && (i == 0
                || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'
                || (i >= 1
                    && bytes[i - 1] == b'b'
                    && (i == 1 || !bytes[i - 2].is_ascii_alphanumeric() && bytes[i - 2] != b'_')))
        {
            let mut j = i + 1;
            let mut hashes = 0_usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                // Consume opening `r###"`
                current.push_str(&input[i..=j]);
                i = j + 1;
                // Scan until closing `"###`
                while i < len {
                    let c = input[i..].chars().next().unwrap_or('\0');
                    current.push(c);
                    i += c.len_utf8();
                    if c == '"' {
                        let mut matched = 0_usize;
                        while matched < hashes && i + matched < len && bytes[i + matched] == b'#' {
                            matched += 1;
                        }
                        if matched == hashes {
                            for _ in 0..hashes {
                                current.push('#');
                            }
                            i += hashes;
                            break;
                        }
                    }
                }
                continue;
            }
        }

        // Standard double-quoted string literal
        if ch == '"' {
            current.push('"');
            i += 1;
            let mut escaped = false;
            while i < len {
                let c = input[i..].chars().next().unwrap_or('\0');
                current.push(c);
                i += c.len_utf8();
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    break;
                }
            }
            continue;
        }

        // Rust char literal (`','`, `'\''`, `'\n'`, `'\u{1234}'`) vs lifetime (`'a`)
        if ch == '\'' {
            if let Some(end_idx) = scan_char_literal_end(input, i) {
                current.push_str(&input[i..end_idx]);
                i = end_idx;
                continue;
            }
            current.push('\'');
            i += 1;
            continue;
        }

        match ch {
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
        i += ch_len;
    }

    if !current.trim().is_empty() {
        parts.push(current);
    }
    parts
}

/// If `input[start..]` begins with a Rust/C-style char literal (e.g. `','`, `'\''`, `'\x7f'`,
/// `'\u{1234}'`), returns the byte index immediately after the closing `'`. Returns `None`
/// for Rust lifetimes like `'a` or `'static`.
fn scan_char_literal_end(input: &str, start: usize) -> Option<usize> {
    let rest = input.get(start + 1..)?;
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first == '\'' || first == '\n' || first == '\r' {
        return None;
    }
    if first == '\\' {
        // Escaped char literal: scan up to closing `'` within reasonable bound (e.g. `\u{10FFFF}`).
        for (idx, c) in chars {
            if idx > 12 || c == '\n' || c == '\r' {
                return None;
            }
            if c == '\'' {
                return Some(start + 1 + idx + 1);
            }
        }
        None
    } else {
        let (idx, second) = chars.next()?;
        if second == '\'' {
            Some(start + 1 + idx + 1)
        } else {
            None
        }
    }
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

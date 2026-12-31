//! CI-native diagnostic renderers for `blood-verify`:
//! - GitHub Actions workflow commands (`::error`, `::warning`, `::notice`) & `$GITHUB_STEP_SUMMARY` Markdown table
//! - GitLab Code Quality (CodeClimate JSON array) with `CI_PROJECT_DIR` path relativization

use crate::analyzer::{Finding, Severity, VerifyReport};
use crate::error::Result;
use crate::sarif::{normalize_posix_path, primary_location_line_hash};
use serde::Serialize;

/// Maximum snippet length (in Unicode scalar values) in `$GITHUB_STEP_SUMMARY` tables.
pub const MAX_STEP_SUMMARY_SNIPPET_CHARS: usize = 120;

/// Maximum table rows in `$GITHUB_STEP_SUMMARY`.
pub const MAX_STEP_SUMMARY_ROWS: usize = 200;

/// Maximum total byte size of `$GITHUB_STEP_SUMMARY` output (256 KiB).
pub const MAX_STEP_SUMMARY_BYTES: usize = 256 * 1024;

/// Maximum GitHub Actions annotations emitted per level before emitting a 10th truncation warning.
pub const MAX_GITHUB_ANNOTATIONS_PER_LEVEL: usize = 9;

/// Strips ANSI ESC (`\x1b`) and Unicode BiDi override/isolate control characters
/// (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`) from untrusted text.
#[must_use]
pub fn strip_bidi_and_ansi(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        let is_bidi_or_esc = matches!(
            ch,
            '\x1b'
                | '\u{061C}'
                | '\u{200E}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        );
        if !is_bidi_or_esc {
            out.push(ch);
        }
    }
    out
}

/// Percent-escapes a GitHub Actions workflow command message (`%`, `\r`, `\n`)
/// after stripping BiDi control characters and ESC.
#[must_use]
pub fn escape_github_message(value: &str) -> String {
    let cleaned = strip_bidi_and_ansi(value);
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            other => out.push(other),
        }
    }
    out
}

/// Percent-escapes a GitHub Actions workflow command property value (`%`, `\r`, `\n`, `:`, `,`)
/// after stripping BiDi control characters and ESC.
#[must_use]
pub fn escape_github_property(value: &str) -> String {
    let cleaned = strip_bidi_and_ansi(value);
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            ':' => out.push_str("%3A"),
            ',' => out.push_str("%2C"),
            other => out.push(other),
        }
    }
    out
}

const fn severity_to_github_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "notice",
    }
}

const fn severity_sort_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
    }
}

/// Renders a single GitHub Actions workflow annotation line for `finding`.
///
/// Per GitHub Actions annotation rules, `col` and `endColumn` are ONLY emitted
/// when `start_line == end_line`; multi-line annotations (`start_line != end_line`)
/// must omit column parameters.
#[must_use]
pub fn render_github_annotation_line(
    finding: &Finding,
    col: Option<usize>,
    end_col: Option<usize>,
) -> String {
    render_github_annotation_line_with_workspace(finding, col, end_col, None)
}

/// Renders a single GitHub Actions workflow annotation line for `finding`, relativizing
/// `finding.file_path` against `workspace` (e.g. `$GITHUB_WORKSPACE`) when provided.
#[must_use]
pub fn render_github_annotation_line_with_workspace(
    finding: &Finding,
    col: Option<usize>,
    end_col: Option<usize>,
    workspace: Option<&str>,
) -> String {
    let level = severity_to_github_level(finding.severity);
    let posix_file = relativize_to_project_dir(&finding.file_path, workspace);
    let start = finding.start_line.max(1);
    let end = finding.end_line.max(start);

    let esc_rule = escape_github_property(&finding.rule_id);
    let esc_file_prop = escape_github_property(&posix_file);
    let esc_file_msg = escape_github_message(&posix_file);
    let esc_msg = escape_github_message(&finding.rationale);

    let mut props =
        format!("title=blood ({esc_rule}),file={esc_file_prop},line={start},endLine={end}");
    if start == end
        && let Some(c) = col.filter(|&c| c > 0)
    {
        props.push_str(&format!(",col={c}"));
        if let Some(ec) = end_col.filter(|&ec| ec >= c) {
            props.push_str(&format!(",endColumn={ec}"));
        }
    }

    format!("::{level} {props}::{esc_file_msg}:{start}: {esc_msg}")
}

/// Renders `findings` as newline-delimited GitHub Actions workflow commands, sorted by severity
/// descending (`Critical` -> `High` -> `Medium` -> `Low`) and capped at 9 per level plus a 10th
/// truncation warning per level so Critical findings are never dropped.
#[must_use]
pub fn render_github_annotations(findings: &[Finding]) -> String {
    render_github_annotations_with_workspace(findings, None)
}

/// Renders `findings` as newline-delimited GitHub Actions workflow commands, relativizing paths
/// against `workspace` (e.g. `$GITHUB_WORKSPACE`), sorted by severity descending, and capped at
/// 9 per level plus a 10th truncation warning per level.
#[must_use]
pub fn render_github_annotations_with_workspace(
    findings: &[Finding],
    workspace: Option<&str>,
) -> String {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by_key(|f| severity_sort_rank(f.severity));

    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let mut notice_count = 0usize;
    let mut error_omitted = 0usize;
    let mut warning_omitted = 0usize;
    let mut notice_omitted = 0usize;

    let mut out = String::new();
    for finding in sorted {
        let level = severity_to_github_level(finding.severity);
        let (count, omitted) = match level {
            "error" => (&mut error_count, &mut error_omitted),
            "warning" => (&mut warning_count, &mut warning_omitted),
            _ => (&mut notice_count, &mut notice_omitted),
        };
        if *count < MAX_GITHUB_ANNOTATIONS_PER_LEVEL {
            out.push_str(&render_github_annotation_line_with_workspace(
                finding, None, None, workspace,
            ));
            out.push('\n');
            *count += 1;
        } else {
            *omitted += 1;
        }
    }

    if error_omitted > 0 {
        out.push_str(&format!(
            "::error title=blood (truncated)::...and {error_omitted} more error-level finding(s) omitted (GitHub Actions annotation cap).\n"
        ));
    }
    if warning_omitted > 0 {
        out.push_str(&format!(
            "::warning title=blood (truncated)::...and {warning_omitted} more warning-level finding(s) omitted (GitHub Actions annotation cap).\n"
        ));
    }
    if notice_omitted > 0 {
        out.push_str(&format!(
            "::notice title=blood (truncated)::...and {notice_omitted} more notice-level finding(s) omitted (GitHub Actions annotation cap).\n"
        ));
    }

    out
}

fn sanitize_markdown_cell(value: &str) -> String {
    strip_bidi_and_ansi(value)
        .replace(['\r', '\n'], " ")
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('`', "'")
        .trim()
        .to_owned()
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    let mut chars = value.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let keep = max_chars.saturating_sub(3);
        let mut prefix: String = value.chars().take(keep).collect();
        prefix.push_str("...");
        prefix
    } else {
        collected
    }
}

/// Renders a compact Markdown table suitable for appending to `$GITHUB_STEP_SUMMARY`.
///
/// Enforces strict size caps (`<= 120`-char snippets, `<= 200` rows, `<= 256 KiB` total)
/// and escapes backslashes, pipes, backticks, BiDi characters, and ANSI ESC sequences.
#[must_use]
pub fn render_github_step_summary(report: &VerifyReport) -> String {
    let mut out = String::new();
    let status_badge = if report.passed { "PASS" } else { "FAIL" };
    out.push_str(&format!(
        "### Blood Verify — {status_badge}\n\nAnalyzed **{}** file(s), **{}** hunk(s), **{}** finding(s).\n\n",
        report.files_analyzed,
        report.hunks_analyzed,
        report.findings.len()
    ));

    if report.findings.is_empty() {
        out.push_str("No anti-reward-hacking or secret findings detected.\n");
        return out;
    }

    out.push_str("| File | Line | Rule | Severity | Redacted Snippet |\n");
    out.push_str("| --- | ---: | --- | --- | --- |\n");

    let mut emitted_rows = 0usize;
    let total = report.findings.len();
    // Reserve headroom for a trailing truncation notice so total stays <= MAX_STEP_SUMMARY_BYTES.
    const TRAILER_RESERVE: usize = 128;

    for finding in &report.findings {
        if emitted_rows >= MAX_STEP_SUMMARY_ROWS {
            break;
        }
        let file = sanitize_markdown_cell(&normalize_posix_path(&finding.file_path));
        let line = finding.start_line.max(1);
        let rule = sanitize_markdown_cell(&finding.rule_id);
        let severity = finding.severity.as_str();
        let snippet_raw = truncate_chars(&finding.snippet, MAX_STEP_SUMMARY_SNIPPET_CHARS);
        let snippet = sanitize_markdown_cell(&snippet_raw);
        let row = format!("| `{file}` | {line} | `{rule}` | {severity} | `{snippet}` |\n");
        if out.len() + row.len() + TRAILER_RESERVE > MAX_STEP_SUMMARY_BYTES {
            break;
        }
        out.push_str(&row);
        emitted_rows += 1;
    }

    if emitted_rows < total {
        let omitted = total - emitted_rows;
        out.push_str(&format!(
            "\n_...and {omitted} more finding(s) omitted to stay within GitHub Step Summary limits._\n"
        ));
    }

    out
}

/// Normalizes an optional leading Windows drive letter (e.g. `C:/...` -> `c:/...`)
/// for case-insensitive prefix matching.
fn normalize_windows_drive_case(posix_path: &str) -> String {
    let bytes = posix_path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let mut out = String::with_capacity(posix_path.len());
        out.push(char::from(bytes[0].to_ascii_lowercase()));
        out.push_str(&posix_path[1..]);
        out
    } else {
        posix_path.to_owned()
    }
}

/// Relativizes `file_path` against `ci_project_dir` (when set) and normalizes to POSIX format.
/// Handles Windows drive-letter case differences (e.g. `C:\repo\src\a.rs` vs `c:/repo`).
#[must_use]
pub fn relativize_to_project_dir(file_path: &str, ci_project_dir: Option<&str>) -> String {
    let norm_path = file_path.replace('\\', "/");
    if let Some(project_dir) = ci_project_dir.filter(|s| !s.trim().is_empty()) {
        let norm_dir = project_dir.replace('\\', "/");
        let trimmed_dir = norm_dir.trim_end_matches('/');
        let cmp_path = normalize_windows_drive_case(&norm_path);
        let cmp_dir = normalize_windows_drive_case(trimmed_dir);
        if cmp_path.starts_with(&cmp_dir) {
            let rest = &norm_path[cmp_dir.len()..];
            if let Some(rel) = rest.strip_prefix('/') {
                return normalize_posix_path(rel);
            }
        }
    }
    normalize_posix_path(&norm_path)
}

const fn severity_to_gitlab(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "major",
        Severity::Medium => "minor",
        Severity::Low => "info",
    }
}

#[derive(Debug, Serialize)]
struct GitLabIssue {
    description: String,
    check_name: String,
    fingerprint: String,
    severity: &'static str,
    location: GitLabLocation,
}

#[derive(Debug, Serialize)]
struct GitLabLocation {
    path: String,
    lines: GitLabLines,
}

#[derive(Debug, Serialize)]
struct GitLabLines {
    begin: usize,
}

/// Computes a deterministic GitLab Code Quality fingerprint that includes the finding's
/// 0-based ordinal to prevent same-line collisions.
#[must_use]
pub fn gitlab_issue_fingerprint(
    rule_id: &str,
    rel_path: &str,
    begin_line: usize,
    snippet: &str,
    ordinal: usize,
) -> String {
    let keyed_snippet = format!("{}#{ordinal}", snippet.trim());
    primary_location_line_hash(rule_id, rel_path, begin_line, &keyed_snippet)
}

/// Renders `findings` as a GitLab Code Quality (CodeClimate) JSON array.
///
/// When `ci_project_dir` is provided (e.g. from `$CI_PROJECT_DIR`), absolute paths
/// under that directory are relativized to repository-relative POSIX paths.
pub fn render_gitlab_code_quality(
    findings: &[Finding],
    ci_project_dir: Option<&str>,
) -> Result<String> {
    let issues: Vec<GitLabIssue> = findings
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            let rel_path = relativize_to_project_dir(&f.file_path, ci_project_dir);
            let begin = f.start_line.max(1);
            let fingerprint =
                gitlab_issue_fingerprint(&f.rule_id, &rel_path, begin, &f.snippet, idx);
            GitLabIssue {
                description: f.rationale.clone(),
                check_name: f.rule_id.clone(),
                fingerprint,
                severity: severity_to_gitlab(f.severity),
                location: GitLabLocation {
                    path: rel_path,
                    lines: GitLabLines { begin },
                },
            }
        })
        .collect();

    Ok(serde_json::to_string_pretty(&issues)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn github_escaping_handles_percent_newlines_colons_commas_bidi_and_esc() {
        assert_eq!(
            escape_github_message("100% bad\r\nline2\x1b[31m\u{202E}rtl"),
            "100%25 bad%0D%0Aline2[31mrtl"
        );
        assert_eq!(
            escape_github_property("a:b,c%d\r\ne\u{2066}iso\u{061C}"),
            "a%3Ab%2Cc%25d%0D%0Aeiso"
        );
    }

    #[test]
    fn github_annotation_omits_columns_when_multiline_and_includes_when_single_line() {
        let multiline = Finding {
            rule_id: "rust.test_skip".to_owned(),
            severity: Severity::High,
            file_path: "src/foo:bar,baz.rs".to_owned(),
            start_line: 10,
            end_line: 14,
            snippet: "#[ignore]".to_owned(),
            rationale: "Skipped 100% of test\nbody".to_owned(),
        };
        let line = render_github_annotation_line(&multiline, Some(3), Some(12));
        assert!(line.starts_with(
            "::error title=blood (rust.test_skip),file=src/foo%3Abar%2Cbaz.rs,line=10,endLine=14::"
        ));
        assert!(!line.contains("col="));
        assert!(!line.contains("endColumn="));
        assert!(line.ends_with("src/foo:bar,baz.rs:10: Skipped 100%25 of test%0Abody"));

        let single_line = Finding {
            rule_id: "rust.lint_suppression".to_owned(),
            severity: Severity::Medium,
            file_path: "src/lib.rs".to_owned(),
            start_line: 5,
            end_line: 5,
            snippet: "#[allow(warnings)]".to_owned(),
            rationale: "Broad lint suppression".to_owned(),
        };
        let single_rendered = render_github_annotation_line(&single_line, Some(1), Some(19));
        assert_eq!(
            single_rendered,
            "::warning title=blood (rust.lint_suppression),file=src/lib.rs,line=5,endLine=5,col=1,endColumn=19::src/lib.rs:5: Broad lint suppression"
        );

        let low = Finding {
            rule_id: "info.note".to_owned(),
            severity: Severity::Low,
            file_path: "src/lib.rs".to_owned(),
            start_line: 2,
            end_line: 2,
            snippet: "// note".to_owned(),
            rationale: "Minor note".to_owned(),
        };
        assert!(render_github_annotation_line(&low, None, None).starts_with("::notice "));
    }

    #[test]
    fn github_annotations_sort_by_severity_cap_at_9_plus_truncation_and_relativize_workspace() {
        let mut findings = Vec::new();
        // Add 12 High findings first, then 1 Critical finding at the end.
        for i in 0..12 {
            findings.push(Finding {
                rule_id: format!("rust.high_{i}"),
                severity: Severity::High,
                file_path: format!("/github/workspace/src/high_{i}.rs"),
                start_line: i + 1,
                end_line: i + 1,
                snippet: "x".to_owned(),
                rationale: format!("High {i}"),
            });
        }
        findings.push(Finding {
            rule_id: "secret.critical_key".to_owned(),
            severity: Severity::Critical,
            file_path: "/github/workspace/src/secret.rs".to_owned(),
            start_line: 1,
            end_line: 1,
            snippet: "sk-***".to_owned(),
            rationale: "Critical secret".to_owned(),
        });

        let rendered =
            render_github_annotations_with_workspace(&findings, Some("/github/workspace"));
        let lines: Vec<&str> = rendered.lines().collect();
        // 9 error annotations + 1 truncation error annotation = 10 total.
        assert_eq!(lines.len(), 10);
        // Critical finding MUST be first and relativized against workspace!
        assert!(lines[0].contains("secret.critical_key"));
        assert!(lines[0].contains("file=src/secret.rs"));
        assert!(lines[9].contains("4 more error-level finding(s) omitted"));
    }

    #[test]
    fn github_step_summary_contains_table_columns_escapes_backslash_pipe_and_caps_rows() {
        let long_snippet = format!("\\|{}", "a".repeat(200));
        let mut findings = vec![Finding {
            rule_id: "secret.github_token".to_owned(),
            severity: Severity::Critical,
            file_path: "src/auth.rs".to_owned(),
            start_line: 12,
            end_line: 12,
            snippet: long_snippet,
            rationale: "Detected potential GitHub token".to_owned(),
        }];
        for i in 1..210 {
            findings.push(Finding {
                rule_id: "rust.test_skip".to_owned(),
                severity: Severity::High,
                file_path: format!("src/f{i}.rs"),
                start_line: i,
                end_line: i,
                snippet: "#[ignore]".to_owned(),
                rationale: "skipped".to_owned(),
            });
        }

        let report = VerifyReport {
            passed: false,
            strict: false,
            files_analyzed: 210,
            hunks_analyzed: 210,
            findings,
            summary_by_severity: std::collections::BTreeMap::new(),
        };

        let md = render_github_step_summary(&report);
        assert!(md.contains("| File | Line | Rule | Severity | Redacted Snippet |"));
        // `\|` must become `\\\|` so backslash doesn't escape the pipe escape!
        assert!(md.contains("\\\\\\|"));
        // Snippet truncated with ellipsis.
        assert!(md.contains("...` |"));
        // Row cap notice emitted for the remaining 10 findings.
        assert!(md.contains("10 more finding(s) omitted"));
        assert!(md.len() <= MAX_STEP_SUMMARY_BYTES);
    }

    #[test]
    fn relativize_handles_windows_drive_letter_case() {
        assert_eq!(
            relativize_to_project_dir(r"C:\builds\acme\src\lib.rs", Some(r"c:\builds\acme")),
            "src/lib.rs"
        );
        assert_eq!(
            relativize_to_project_dir(r"d:/repo/tests/a.rs", Some(r"D:\repo\")),
            "tests/a.rs"
        );
    }

    #[test]
    fn gitlab_code_quality_relativizes_ci_project_dir_and_disambiguates_same_line_fingerprints()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let finding1 = Finding {
            rule_id: "secret.openai_key".to_owned(),
            severity: Severity::Critical,
            file_path: "/builds/acme/project/src/client.rs".to_owned(),
            start_line: 22,
            end_line: 22,
            snippet: "sk-proj-***...2yZ9".to_owned(),
            rationale: "Detected OpenAI key".to_owned(),
        };
        let finding2 = finding1.clone();

        let rendered =
            render_gitlab_code_quality(&[finding1, finding2], Some("/builds/acme/project"))?;
        let val: Value = serde_json::from_str(&rendered)?;
        let arr = val.as_array().ok_or("expected JSON array")?;
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["check_name"], "secret.openai_key");
        assert_eq!(arr[0]["severity"], "critical");
        assert_eq!(arr[0]["location"]["path"], "src/client.rs");
        assert_eq!(arr[0]["location"]["lines"]["begin"], 22);

        let expected_fp0 = gitlab_issue_fingerprint(
            "secret.openai_key",
            "src/client.rs",
            22,
            "sk-proj-***...2yZ9",
            0,
        );
        let expected_fp1 = gitlab_issue_fingerprint(
            "secret.openai_key",
            "src/client.rs",
            22,
            "sk-proj-***...2yZ9",
            1,
        );
        assert_eq!(arr[0]["fingerprint"], expected_fp0);
        assert_eq!(arr[1]["fingerprint"], expected_fp1);
        assert_ne!(arr[0]["fingerprint"], arr[1]["fingerprint"]);
        Ok(())
    }
}

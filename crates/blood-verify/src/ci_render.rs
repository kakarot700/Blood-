//! CI-native diagnostic renderers for `blood-verify`:
//! - GitHub Actions workflow commands (`::error`, `::warning`, `::notice`) & `$GITHUB_STEP_SUMMARY` Markdown table
//! - GitLab Code Quality (CodeClimate JSON array) with `CI_PROJECT_DIR` path relativization

use crate::analyzer::{Finding, Severity, VerifyReport};
use crate::error::Result;
use crate::sarif::{normalize_posix_path, primary_location_line_hash};
use serde::Serialize;

/// Percent-escapes a GitHub Actions workflow command message (`%`, `\r`, `\n`).
#[must_use]
pub fn escape_github_message(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            other => out.push(other),
        }
    }
    out
}

/// Percent-escapes a GitHub Actions workflow command property value (`%`, `\r`, `\n`, `:`, `,`).
#[must_use]
pub fn escape_github_property(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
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
    let level = severity_to_github_level(finding.severity);
    let posix_file = normalize_posix_path(&finding.file_path);
    let start = finding.start_line.max(1);
    let end = finding.end_line.max(start);

    let esc_rule = escape_github_property(&finding.rule_id);
    let esc_file_prop = escape_github_property(&posix_file);
    let esc_file_msg = escape_github_message(&posix_file);
    let esc_msg = escape_github_message(&finding.rationale);

    let mut props =
        format!("title=blood ({esc_rule}),file={esc_file_prop},line={start},endLine={end}");
    if start == end {
        if let Some(c) = col.filter(|&c| c > 0) {
            props.push_str(&format!(",col={c}"));
            if let Some(ec) = end_col.filter(|&ec| ec >= c) {
                props.push_str(&format!(",endColumn={ec}"));
            }
        }
    }

    format!("::{level} {props}::{esc_file_msg}:{start}: {esc_msg}")
}

/// Renders all `findings` as newline-delimited GitHub Actions workflow commands.
#[must_use]
pub fn render_github_annotations(findings: &[Finding]) -> String {
    let mut out = String::new();
    for finding in findings {
        out.push_str(&render_github_annotation_line(finding, None, None));
        out.push('\n');
    }
    out
}

fn sanitize_markdown_cell(value: &str) -> String {
    value
        .replace(['\r', '\n'], " ")
        .replace('|', "\\|")
        .replace('`', "'")
        .trim()
        .to_owned()
}

/// Renders a compact Markdown table suitable for appending to `$GITHUB_STEP_SUMMARY`.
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
    for finding in &report.findings {
        let file = sanitize_markdown_cell(&normalize_posix_path(&finding.file_path));
        let line = finding.start_line.max(1);
        let rule = sanitize_markdown_cell(&finding.rule_id);
        let severity = finding.severity.as_str();
        let snippet = sanitize_markdown_cell(&finding.snippet);
        out.push_str(&format!(
            "| `{file}` | {line} | `{rule}` | {severity} | `{snippet}` |\n"
        ));
    }
    out
}

/// Relativizes `file_path` against `ci_project_dir` (when set) and normalizes to POSIX format.
#[must_use]
pub fn relativize_to_project_dir(file_path: &str, ci_project_dir: Option<&str>) -> String {
    let norm_path = file_path.replace('\\', "/");
    if let Some(project_dir) = ci_project_dir.filter(|s| !s.trim().is_empty()) {
        let norm_dir = project_dir.replace('\\', "/");
        let trimmed_dir = norm_dir.trim_end_matches('/');
        if let Some(rest) = norm_path.strip_prefix(trimmed_dir) {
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
        .map(|f| {
            let rel_path = relativize_to_project_dir(&f.file_path, ci_project_dir);
            let begin = f.start_line.max(1);
            let fingerprint = primary_location_line_hash(&f.rule_id, &rel_path, begin, &f.snippet);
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
    fn github_escaping_handles_percent_newlines_colons_and_commas() {
        assert_eq!(
            escape_github_message("100% bad\r\nline2"),
            "100%25 bad%0D%0Aline2"
        );
        assert_eq!(
            escape_github_property("a:b,c%d\r\ne"),
            "a%3Ab%2Cc%25d%0D%0Ae"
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
    fn github_step_summary_contains_table_columns_and_redacted_snippet() {
        let report = VerifyReport {
            passed: false,
            strict: false,
            files_analyzed: 1,
            hunks_analyzed: 1,
            findings: vec![Finding {
                rule_id: "secret.github_token".to_owned(),
                severity: Severity::Critical,
                file_path: "src/auth.rs".to_owned(),
                start_line: 12,
                end_line: 12,
                snippet: "ghp_***...7jKl".to_owned(),
                rationale: "Detected potential GitHub token".to_owned(),
            }],
            summary_by_severity: std::collections::BTreeMap::new(),
        };

        let md = render_github_step_summary(&report);
        assert!(md.contains("| File | Line | Rule | Severity | Redacted Snippet |"));
        assert!(md.contains("`src/auth.rs`"));
        assert!(md.contains("`secret.github_token`"));
        assert!(md.contains("`ghp_***...7jKl`"));
    }

    #[test]
    fn gitlab_code_quality_relativizes_ci_project_dir_and_emits_deterministic_fingerprint()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let finding = Finding {
            rule_id: "secret.openai_key".to_owned(),
            severity: Severity::Critical,
            file_path: "/builds/acme/project/src/client.rs".to_owned(),
            start_line: 22,
            end_line: 22,
            snippet: "sk-proj-***...2yZ9".to_owned(),
            rationale: "Detected OpenAI key".to_owned(),
        };

        let rendered = render_gitlab_code_quality(&[finding], Some("/builds/acme/project"))?;
        let val: Value = serde_json::from_str(&rendered)?;
        let arr = val.as_array().ok_or("expected JSON array")?;
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["check_name"], "secret.openai_key");
        assert_eq!(arr[0]["severity"], "critical");
        assert_eq!(arr[0]["location"]["path"], "src/client.rs");
        assert_eq!(arr[0]["location"]["lines"]["begin"], 22);

        let expected_fp = primary_location_line_hash(
            "secret.openai_key",
            "src/client.rs",
            22,
            "sk-proj-***...2yZ9",
        );
        assert_eq!(arr[0]["fingerprint"], expected_fp);
        Ok(())
    }
}

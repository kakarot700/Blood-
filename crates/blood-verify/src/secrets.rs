//! High-precision, pure-Rust, added-lines-only secret scanner with mandatory redaction.
//!
//! Scans only lines added or modified in [`ChangedLines`] so pre-existing lines are never
//! flagged. Token-based rules require BOTH a structural prefix/length match AND Shannon
//! entropy `>= 3.5` bits/char, filtered through a false-positive allowlist. Raw secrets are
//! NEVER emitted in any finding field, JSON, SARIF, or text output.

use crate::analyzer::{Finding, Severity};
use crate::diff::ChangedLines;
use std::collections::HashMap;

/// Minimum Shannon entropy (bits/char) required for token-based secret rules.
pub const MIN_SECRET_ENTROPY: f64 = 3.5;

/// Substrings (lowercased) that indicate documentation placeholders, test fixtures,
/// or Blood synthetic phantom tokens rather than real credentials.
const ALLOWLIST_SUBSTRINGS: &[&str] = &[
    "example",
    "dummy",
    "test_",
    "_test",
    "-test",
    "placeholder",
    "your_",
    "your-",
    "changeme",
    "replace_me",
    "fake",
    "mock",
    "sample",
    "redacted",
    "xxxx",
    "0000",
    "12345678",
    "sk-ant-api03-test",
    "blood_secret_",
    "***",
];

/// Supported PEM private key headers matched structurally without an entropy threshold.
const PEM_PRIVATE_KEY_HEADERS: &[&str] = &[
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
];

fn is_lockfile_path(file_path: &str) -> bool {
    let norm = file_path.replace('\\', "/");
    let file_name = std::path::Path::new(&norm)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&norm);
    matches!(
        file_name.to_ascii_lowercase().as_str(),
        "cargo.lock" | "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock"
    )
}

/// Computes Shannon entropy in bits per character for `input`.
#[must_use]
pub fn shannon_entropy(input: &str) -> f64 {
    let total = input.chars().count();
    if total == 0 {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    for ch in input.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }
    let total_f = total as f64;
    let mut entropy = 0.0_f64;
    for count in counts.into_values() {
        let p = (count as f64) / total_f;
        entropy -= p * p.log2();
    }
    entropy
}

/// Redacts a matched secret token to `<prefix>***...<last4>`.
///
/// The raw secret body is never returned.
#[must_use]
pub fn redact_secret(prefix: &str, token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    let suffix: String = if chars.len() >= 4 {
        chars[chars.len() - 4..].iter().collect()
    } else {
        "****".to_owned()
    };
    format!("{prefix}***...{suffix}")
}

/// Scans only added/modified lines in `content` (per `changed`) for hardcoded secrets.
#[must_use]
pub fn scan_secrets(file_path: &str, content: &str, changed: &ChangedLines) -> Vec<Finding> {
    if changed.lines.is_empty() || is_lockfile_path(file_path) {
        return Vec::new();
    }

    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if !changed.lines.contains(&line_no) {
            continue;
        }
        scan_line(file_path, line_no, line, &mut findings);
    }
    findings
}

fn scan_line(file_path: &str, line_no: usize, line: &str, out: &mut Vec<Finding>) {
    // 1. Structural PEM private key headers (no entropy threshold required).
    for &header in PEM_PRIVATE_KEY_HEADERS {
        if line.contains(header) {
            let redacted = format!("{header} [REDACTED]");
            out.push(Finding {
                rule_id: "secret.private_key".to_owned(),
                severity: Severity::Critical,
                file_path: file_path.to_owned(),
                start_line: line_no,
                end_line: line_no,
                snippet: redacted.clone(),
                rationale: format!(
                    "Detected embedded private key header ({redacted}). Remove private keys from source control and rotate credentials."
                ),
            });
            break;
        }
    }

    // Track byte spans already claimed by a more specific rule on this line so
    // e.g. `sk-ant-...` is never double-reported as `secret.openai_key`.
    let mut claimed: Vec<(usize, usize)> = Vec::new();

    // 2. Anthropic API keys: `sk-ant-...`
    scan_prefix_rule(
        file_path,
        line_no,
        line,
        &["sk-ant-"],
        20,
        None,
        is_token_char_dash_underscore,
        is_boundary_before_dash_token,
        "secret.anthropic_key",
        "Anthropic API key",
        &mut claimed,
        out,
    );

    // 3a. OpenAI project API keys: `sk-proj-...`
    scan_prefix_rule(
        file_path,
        line_no,
        line,
        &["sk-proj-"],
        20,
        None,
        is_token_char_dash_underscore,
        is_boundary_before_dash_token,
        "secret.openai_key",
        "OpenAI API key",
        &mut claimed,
        out,
    );

    // 3b. Legacy OpenAI API keys: `sk-<48+ alphanumeric chars>` (tightened to avoid CSS/UUID false positives)
    scan_prefix_rule(
        file_path,
        line_no,
        line,
        &["sk-"],
        48,
        None,
        is_alnum_ascii,
        is_boundary_before_dash_token,
        "secret.openai_key",
        "OpenAI API key",
        &mut claimed,
        out,
    );

    // 4. GitHub tokens: `github_pat_`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`
    scan_prefix_rule(
        file_path,
        line_no,
        line,
        &["github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
        20,
        None,
        is_token_char_underscore,
        is_boundary_before_ident_token,
        "secret.github_token",
        "GitHub personal access or OAuth token",
        &mut claimed,
        out,
    );

    // 5. AWS access key IDs: `AKIA` or `ASIA` + exactly 16 uppercase alphanumeric chars
    scan_prefix_rule(
        file_path,
        line_no,
        line,
        &["AKIA", "ASIA"],
        16,
        Some(16),
        is_aws_key_char,
        is_boundary_before_ident_token,
        "secret.aws_access_key",
        "AWS access key ID",
        &mut claimed,
        out,
    );

    // 6. Google API keys: `AIza` + 35 `[A-Za-z0-9_-]` chars
    scan_prefix_rule(
        file_path,
        line_no,
        line,
        &["AIza"],
        35,
        Some(35),
        is_token_char_dash_underscore,
        is_boundary_before_dash_token,
        "secret.google_api_key",
        "Google API key",
        &mut claimed,
        out,
    );

    // 7. Slack tokens: `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-`
    scan_prefix_rule(
        file_path,
        line_no,
        line,
        &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"],
        16,
        None,
        is_token_char_dash,
        is_boundary_before_dash_token,
        "secret.slack_token",
        "Slack API token",
        &mut claimed,
        out,
    );

    // 8. Stripe live keys: `sk_live_`, `rk_live_`
    scan_prefix_rule(
        file_path,
        line_no,
        line,
        &["sk_live_", "rk_live_"],
        20,
        None,
        is_alnum_ascii,
        is_boundary_before_ident_token,
        "secret.stripe_live_key",
        "Stripe live API key",
        &mut claimed,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn scan_prefix_rule(
    file_path: &str,
    line_no: usize,
    line: &str,
    prefixes: &[&str],
    min_body_len: usize,
    exact_body_len: Option<usize>,
    is_body_byte: fn(u8) -> bool,
    is_valid_prev_byte: fn(u8) -> bool,
    rule_id: &str,
    label: &str,
    claimed: &mut Vec<(usize, usize)>,
    out: &mut Vec<Finding>,
) {
    let bytes = line.as_bytes();
    for &prefix in prefixes {
        let mut search_from = 0_usize;
        while let Some(rel) = line[search_from..].find(prefix) {
            let start = search_from + rel;
            let after_prefix = start + prefix.len();
            search_from = after_prefix;

            if is_span_claimed(claimed, start) {
                continue;
            }
            if start > 0 && !is_valid_prev_byte(bytes[start - 1]) {
                continue;
            }

            let mut end = after_prefix;
            while end < bytes.len() && is_body_byte(bytes[end]) {
                end += 1;
            }
            let body_len = end - after_prefix;
            if body_len < min_body_len {
                continue;
            }
            if let Some(exact) = exact_body_len {
                if body_len != exact {
                    continue;
                }
                // Ensure the token is not embedded inside a longer identifier.
                if end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    continue;
                }
            }

            let token = &line[start..end];
            if is_allowlisted_token(token, line, start, end) {
                continue;
            }
            if shannon_entropy(token) < MIN_SECRET_ENTROPY {
                continue;
            }

            claimed.push((start, end));
            let redacted = redact_secret(prefix, token);
            out.push(Finding {
                rule_id: rule_id.to_owned(),
                severity: Severity::Critical,
                file_path: file_path.to_owned(),
                start_line: line_no,
                end_line: line_no,
                snippet: redacted.clone(),
                rationale: format!(
                    "Detected potential {label} ({redacted}). Remove the secret from source control and rotate the credential."
                ),
            });
        }
    }
}

fn is_span_claimed(claimed: &[(usize, usize)], pos: usize) -> bool {
    claimed.iter().any(|&(s, e)| pos >= s && pos < e)
}

fn is_allowlisted_token(token: &str, line: &str, start: usize, end: usize) -> bool {
    let lower = token.to_ascii_lowercase();
    if ALLOWLIST_SUBSTRINGS.iter().any(|pat| lower.contains(pat)) {
        return true;
    }
    // Check immediate surrounding context for template placeholders (`${...}`, `{{...}}`, `<...>`)
    // or Blood synthetic phantom tokens (`BLOOD_SECRET_...`).
    let prev = line.get(..start).unwrap_or("");
    let next = line.get(end..).unwrap_or("");
    if prev.ends_with('<') && next.starts_with('>') {
        return true;
    }
    if (prev.ends_with("${") && next.starts_with('}'))
        || (prev.ends_with("{{") && next.starts_with("}}"))
    {
        return true;
    }
    false
}

const fn is_alnum_ascii(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

const fn is_aws_key_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

const fn is_token_char_underscore(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn is_token_char_dash(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

const fn is_token_char_dash_underscore(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

const fn is_boundary_before_ident_token(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || b == b'_')
}

const fn is_boundary_before_dash_token(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::compute_changed_lines;

    fn make_token(prefix: &str, body: &str) -> String {
        format!("{prefix}{body}")
    }

    #[test]
    fn detects_all_eight_secret_rule_families_with_redaction() {
        // Construct synthetic high-entropy test tokens dynamically so static scanners don't flag test literals.
        let anthropic = make_token("sk-ant-", "api03-9zK4mP2qR7vW1xY8nB5cD6fG0hJ3kL9mN2pQ4rS");
        let openai = make_token("sk-proj-", "8aB3cD9eF2gH7iJ4kL1mN6oP5qR0sT8uV3wX2yZ9");
        let github = make_token("ghp_", "9kLm2NpQ4rSt6UvW8xYz0AbC3dEf5GhI7jKl");
        let aws = make_token("AKIA", "7Q2M9X4R8T6V3W5Z");
        let google = make_token("AIza", "SyD9kLm2NpQ4rSt6UvW8xYz0AbC3dEf5GhI");
        let slack = make_token(
            "xoxb-",
            "918273645012-839201948572-aB3cD9eF2gH7iJ4kL1mN6oP5",
        );
        let stripe = make_token("sk_live_", "51K9mN2pQ4rS7tU0vW3xY6zA8bC1dE4fG7hI");
        let pem = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();

        let content = format!(
            "ANTHROPIC={anthropic}\nOPENAI={openai}\nGITHUB={github}\nAWS={aws}\nGOOGLE={google}\nSLACK={slack}\nSTRIPE={stripe}\nPEM={pem}\n"
        );
        let changed = compute_changed_lines(None, &content);
        let findings = scan_secrets(".env", &content, &changed);

        let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            rules,
            vec![
                "secret.anthropic_key",
                "secret.openai_key",
                "secret.github_token",
                "secret.aws_access_key",
                "secret.google_api_key",
                "secret.slack_token",
                "secret.stripe_live_key",
                "secret.private_key",
            ]
        );
        assert!(findings.iter().all(|f| f.severity == Severity::Critical));

        // Mandatory redaction check: raw secret bodies MUST NEVER appear in any finding field.
        let raw_secrets = [&anthropic, &openai, &github, &aws, &google, &slack, &stripe];
        for finding in &findings {
            for raw in raw_secrets {
                assert!(
                    !finding.snippet.contains(raw),
                    "raw secret leaked in snippet: {}",
                    finding.snippet
                );
                assert!(
                    !finding.rationale.contains(raw),
                    "raw secret leaked in rationale: {}",
                    finding.rationale
                );
            }
        }
        assert!(findings[0].snippet.starts_with("sk-ant-***..."));
        assert!(findings[0].snippet.ends_with("Q4rS"));
        assert_eq!(findings[7].snippet, format!("{pem} [REDACTED]"));
    }

    #[test]
    fn enforces_entropy_threshold_and_allowlist() {
        let low_entropy = make_token("sk-proj-", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let aws_example = make_token("AKIA", "IOSFODNN7EXAMPLE");
        let anthropic_test = make_token("sk-ant-", "api03-test-9zK4mP2qR7vW1xY8nB5cD6fG0hJ3kL");
        let placeholder = make_token("ghp_", "YOUR_PLACEHOLDER_TOKEN_9kLm2NpQ4rSt6UvW");
        let phantom_token = make_token(
            "sk-proj-",
            "blood_secret_8aB3cD9eF2gH7iJ4kL1mN6oP5qR0sT8uV3wX2yZ9",
        );

        let content = format!(
            "A={low_entropy}\nB={aws_example}\nC={anthropic_test}\nD={placeholder}\nE={phantom_token}\n"
        );
        let changed = compute_changed_lines(None, &content);
        let findings = scan_secrets("docs/example.md", &content, &changed);
        assert!(
            findings.is_empty(),
            "expected allowlisted/low-entropy tokens to be ignored, got: {findings:?}"
        );
    }

    #[test]
    fn blood_secret_comment_on_same_line_does_not_bypass_scanner() {
        let real_key = make_token("sk-proj-", "8aB3cD9eF2gH7iJ4kL1mN6oP5qR0sT8uV3wX2yZ9");
        let content = format!("let k = \"{real_key}\"; /* blood_secret_ */\n");
        let changed = compute_changed_lines(None, &content);
        let findings = scan_secrets("src/config.rs", &content, &changed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "secret.openai_key");
    }

    #[test]
    fn tightens_bare_sk_detects_pgp_block_and_skips_lockfiles() {
        let css_or_uuid = "class=\"sk-container-header-wrapper-9a8b7c6d\" id=\"sk-12345678-9abc-def0-1234-56789abcdef0\"\n";
        let changed = compute_changed_lines(None, css_or_uuid);
        assert!(scan_secrets("web/app.css", css_or_uuid, &changed).is_empty());

        let legacy_openai = make_token("sk-", "8aB3cD9eF2gH7iJ4kL1mN6oP5qR0sT8uV3wX2yZ9AbCdEf12");
        let pgp = ["-----BEGIN ", "PGP PRIVATE KEY BLOCK-----"].concat();
        let content = format!("KEY={legacy_openai}\n{pgp}\n");
        let changed = compute_changed_lines(None, &content);
        let findings = scan_secrets("src/keys.txt", &content, &changed);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].rule_id, "secret.openai_key");
        assert_eq!(findings[1].rule_id, "secret.private_key");

        // Lockfiles are skipped
        assert!(scan_secrets("Cargo.lock", &content, &changed).is_empty());
        assert!(scan_secrets("web/package-lock.json", &content, &changed).is_empty());
    }

    #[test]
    fn added_lines_only_ignores_preexisting_secrets() {
        let preexisting = make_token("ghp_", "9kLm2NpQ4rSt6UvW8xYz0AbC3dEf5GhI7jKl");
        let base = format!("OLD_TOKEN={preexisting}\nSAFE=1\n");
        let target = format!("OLD_TOKEN={preexisting}\nSAFE=2\n");
        let changed = compute_changed_lines(Some(&base), &target);
        let findings = scan_secrets("config.env", &target, &changed);
        assert!(findings.is_empty());
    }
}

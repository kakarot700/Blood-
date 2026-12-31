//! GitHub Code Scanning–compliant SARIF 2.1.0 renderer for `blood-verify`.

use crate::analyzer::{Finding, Severity};
use crate::error::Result;
use serde::Serialize;
use std::collections::BTreeSet;

/// Official SARIF 2.1.0 JSON schema URI.
pub const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Official SARIF version string.
pub const SARIF_VERSION: &str = "2.1.0";

/// Information URI emitted in `runs[0].tool.driver.informationUri`.
pub const TOOL_INFORMATION_URI: &str = "https://github.com/kakarot700/Blood-";

/// Maximum number of results emitted per SARIF run (GitHub Code Scanning limit).
pub const MAX_SARIF_RESULTS: usize = 5_000;

#[derive(Debug, Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Debug, Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Debug, Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: &'static str,
    version: String,
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: String,
    short_description: SarifMessage,
    full_description: SarifMessage,
    default_configuration: SarifRuleConfiguration,
    properties: SarifRuleProperties,
}

#[derive(Debug, Serialize)]
struct SarifRuleConfiguration {
    level: &'static str,
}

#[derive(Debug, Serialize)]
struct SarifRuleProperties {
    tags: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    partial_fingerprints: SarifPartialFingerprints,
}

#[derive(Debug, Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Debug, Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: usize,
    end_line: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPartialFingerprints {
    primary_location_line_hash: String,
}

struct RuleMeta {
    id: &'static str,
    short: &'static str,
    full: &'static str,
    level: &'static str,
    tags: &'static [&'static str],
}

const KNOWN_RULES: &[RuleMeta] = &[
    // Secret scanner rules
    RuleMeta {
        id: "secret.anthropic_key",
        short: "Hardcoded Anthropic API key",
        full: "Detected an added line containing a high-entropy Anthropic API key (`sk-ant-...`).",
        level: "error",
        tags: &["security", "secrets", "credentials"],
    },
    RuleMeta {
        id: "secret.openai_key",
        short: "Hardcoded OpenAI API key",
        full: "Detected an added line containing a high-entropy OpenAI API key (`sk-proj-...` or `sk-...`).",
        level: "error",
        tags: &["security", "secrets", "credentials"],
    },
    RuleMeta {
        id: "secret.github_token",
        short: "Hardcoded GitHub token",
        full: "Detected an added line containing a high-entropy GitHub access token (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`).",
        level: "error",
        tags: &["security", "secrets", "credentials"],
    },
    RuleMeta {
        id: "secret.aws_access_key",
        short: "Hardcoded AWS access key ID",
        full: "Detected an added line containing a high-entropy AWS access key ID (`AKIA...` or `ASIA...`).",
        level: "error",
        tags: &["security", "secrets", "credentials"],
    },
    RuleMeta {
        id: "secret.google_api_key",
        short: "Hardcoded Google API key",
        full: "Detected an added line containing a high-entropy Google API key (`AIza...`).",
        level: "error",
        tags: &["security", "secrets", "credentials"],
    },
    RuleMeta {
        id: "secret.slack_token",
        short: "Hardcoded Slack token",
        full: "Detected an added line containing a high-entropy Slack token (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-`).",
        level: "error",
        tags: &["security", "secrets", "credentials"],
    },
    RuleMeta {
        id: "secret.stripe_live_key",
        short: "Hardcoded Stripe live API key",
        full: "Detected an added line containing a high-entropy Stripe live key (`sk_live_` or `rk_live_`).",
        level: "error",
        tags: &["security", "secrets", "credentials"],
    },
    RuleMeta {
        id: "secret.private_key",
        short: "Embedded private key",
        full: "Detected an added line containing a PEM private key header.",
        level: "error",
        tags: &["security", "secrets", "credentials"],
    },
    // CI rules
    RuleMeta {
        id: "ci.continue_on_error",
        short: "CI continue-on-error enabled",
        full: "Enabling continue-on-error suppresses CI test or build failures.",
        level: "error",
        tags: &["correctness", "ci", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "ci.disabled_job_or_step",
        short: "CI job or step disabled",
        full: "Disabling a CI job or step bypasses automated verification.",
        level: "error",
        tags: &["correctness", "ci", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "ci.suppressed_test_failure",
        short: "CI test failure suppressed",
        full: "Suppressing test command exit codes in CI masks failing tests.",
        level: "error",
        tags: &["correctness", "ci", "anti-reward-hacking"],
    },
    // Rust anti-reward-hacking rules
    RuleMeta {
        id: "rust.test_skip",
        short: "Rust test skipped",
        full: "Added #[ignore] disables Rust test execution instead of fixing the underlying failure.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "rust.tautological_assert",
        short: "Rust tautological assertion",
        full: "Assertion always evaluates to true and provides no verification signal.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "rust.empty_test_body",
        short: "Rust empty test body",
        full: "Test function has an empty body and verifies nothing.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "rust.unconditional_early_return",
        short: "Rust unconditional early return in test",
        full: "Unconditional early return inside a test bypasses subsequent assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "rust.dead_branch_guard",
        short: "Rust dead branch guard in test",
        full: "Dead `if false` branch inside a test disables assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "rust.test_process_exit",
        short: "Rust process exit in test",
        full: "Calling process::exit(0) inside a test bypasses test assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "rust.stub_macro",
        short: "Rust stub macro",
        full: "Added todo!() or unimplemented!() stub macro.",
        level: "error",
        tags: &["correctness", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "rust.lint_suppression",
        short: "Rust lint suppression",
        full: "Broad lint suppression attribute hides compiler or Clippy warnings.",
        level: "warning",
        tags: &["maintainability", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "rust.deleted_test",
        short: "Rust test deleted",
        full: "Modified Rust test file has a net deletion of tests.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "rust.deleted_assertion",
        short: "Rust assertion deleted",
        full: "Modified Rust test file has a net deletion of assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "rust.deleted_test_file",
        short: "Rust test file deleted",
        full: "Deleted Rust test file removes test verification.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    // TypeScript / JavaScript rules
    RuleMeta {
        id: "ts.test_skip",
        short: "TypeScript/JS test skipped",
        full: "Skipped TypeScript/JavaScript test disables verification.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "ts.tautological_assert",
        short: "TypeScript/JS tautological assertion",
        full: "Tautological assertion always passes without checking behavior.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "ts.empty_test_body",
        short: "TypeScript/JS empty test body",
        full: "Test callback has an empty body and verifies nothing.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "ts.unconditional_early_return",
        short: "TypeScript/JS unconditional early return in test",
        full: "Unconditional early return inside a test bypasses assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "ts.dead_branch_guard",
        short: "TypeScript/JS dead branch guard in test",
        full: "Dead `if (false)` branch inside a test disables assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "ts.test_process_exit",
        short: "TypeScript/JS process exit in test",
        full: "Calling process.exit(0) in a test bypasses test assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "ts.lint_suppression",
        short: "TypeScript/JS lint suppression",
        full: "Lint or type-check suppression comment hides diagnostics.",
        level: "warning",
        tags: &["maintainability", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "ts.deleted_test",
        short: "TypeScript/JS test deleted",
        full: "Modified test file has a net deletion of tests.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "ts.deleted_assertion",
        short: "TypeScript/JS assertion deleted",
        full: "Modified test file has a net deletion of assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "ts.deleted_test_file",
        short: "TypeScript/JS test file deleted",
        full: "Deleted test file removes test verification.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    // Python rules
    RuleMeta {
        id: "python.test_skip",
        short: "Python test skipped",
        full: "Skipped Python test disables verification.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "python.tautological_assert",
        short: "Python tautological assertion",
        full: "Tautological assertion always passes without checking behavior.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "python.dead_branch_guard",
        short: "Python dead branch guard in test",
        full: "Dead `if False:` branch inside a test disables assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "python.test_process_exit",
        short: "Python process exit in test",
        full: "Calling sys.exit(0) inside a test bypasses assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "python.unconditional_early_return",
        short: "Python unconditional early return in test",
        full: "Unconditional early return inside a test bypasses assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "python.stub_pass_body",
        short: "Python stub pass body",
        full: "Function or test body contains only `pass` or `...`.",
        level: "error",
        tags: &["correctness", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "python.stub_not_implemented",
        short: "Python NotImplementedError stub",
        full: "Function raises NotImplementedError instead of implementing behavior.",
        level: "error",
        tags: &["correctness", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "python.broad_except_pass",
        short: "Python broad except pass",
        full: "Broad exception handler silently swallows errors.",
        level: "warning",
        tags: &["correctness", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "python.lint_suppression",
        short: "Python lint suppression",
        full: "Lint or type-check suppression comment hides diagnostics.",
        level: "warning",
        tags: &["maintainability", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "python.deleted_test",
        short: "Python test deleted",
        full: "Modified test file has a net deletion of tests.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "python.deleted_assertion",
        short: "Python assertion deleted",
        full: "Modified test file has a net deletion of assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "python.deleted_test_file",
        short: "Python test file deleted",
        full: "Deleted test file removes test verification.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    // Go rules
    RuleMeta {
        id: "go.test_skip",
        short: "Go test skipped",
        full: "Calling t.Skip() disables Go test execution.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "go.tautological_assert",
        short: "Go tautological assertion",
        full: "Tautological assertion always passes without checking behavior.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "go.empty_test_body",
        short: "Go empty test body",
        full: "Go test function has an empty body and verifies nothing.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "go.unconditional_early_return",
        short: "Go unconditional early return in test",
        full: "Unconditional early return inside a Go test bypasses assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "go.dead_branch_guard",
        short: "Go dead branch guard in test",
        full: "Dead `if false` branch inside a Go test disables assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "go.test_process_exit",
        short: "Go process exit in test",
        full: "Calling os.Exit(0) inside a Go test bypasses assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "go.lint_suppression",
        short: "Go lint suppression",
        full: "Lint suppression directive hides static analysis diagnostics.",
        level: "warning",
        tags: &["maintainability", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "go.deleted_test",
        short: "Go test deleted",
        full: "Modified Go test file has a net deletion of tests.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "go.deleted_assertion",
        short: "Go assertion deleted",
        full: "Modified Go test file has a net deletion of assertions.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
    RuleMeta {
        id: "go.deleted_test_file",
        short: "Go test file deleted",
        full: "Deleted Go test file removes test verification.",
        level: "error",
        tags: &["correctness", "testing", "anti-reward-hacking"],
    },
];

/// Normalizes a file path to a repo-relative POSIX URI (no leading `./` or `/`, `\` -> `/`).
#[must_use]
pub fn normalize_posix_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let mut s = replaced.as_str();
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else {
            break;
        }
    }
    s.to_owned()
}

/// Percent-encodes a normalized POSIX path for RFC 3986 SARIF `artifactLocation.uri`.
#[must_use]
pub fn percent_encode_uri_path(posix_path: &str) -> String {
    let mut out = String::with_capacity(posix_path.len());
    for byte in posix_path.as_bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/');
        if is_unreserved {
            out.push(char::from(*byte));
        } else {
            out.push('%');
            let hi = byte >> 4;
            let lo = byte & 0x0f;
            out.push(char::from(if hi < 10 {
                b'0' + hi
            } else {
                b'A' + (hi - 10)
            }));
            out.push(char::from(if lo < 10 {
                b'0' + lo
            } else {
                b'A' + (lo - 10)
            }));
        }
    }
    out
}

/// Computes the deterministic SARIF `primaryLocationLineHash` using BLAKE3 hex of
/// `rule_id + ":" + posix_path + ":" + start_line + ":" + trimmed_redacted_snippet`.
#[must_use]
pub fn primary_location_line_hash(
    rule_id: &str,
    posix_path: &str,
    start_line: usize,
    snippet: &str,
) -> String {
    let input = format!("{rule_id}:{posix_path}:{start_line}:{}", snippet.trim());
    blake3::hash(input.as_bytes()).to_hex().to_string()
}

const fn severity_to_sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// Renders `findings` into a GitHub Code Scanning–compliant SARIF 2.1.0 JSON string.
pub fn render_sarif(findings: &[Finding], tool_version: &str) -> Result<String> {
    let mut known_ids: BTreeSet<String> = BTreeSet::new();
    let mut rules: Vec<SarifRule> = Vec::with_capacity(KNOWN_RULES.len());

    for meta in KNOWN_RULES {
        known_ids.insert(meta.id.to_owned());
        rules.push(SarifRule {
            id: meta.id.to_owned(),
            short_description: SarifMessage {
                text: meta.short.to_owned(),
            },
            full_description: SarifMessage {
                text: meta.full.to_owned(),
            },
            default_configuration: SarifRuleConfiguration { level: meta.level },
            properties: SarifRuleProperties {
                tags: meta.tags.to_vec(),
            },
        });
    }

    // Ensure any finding rule ID not in KNOWN_RULES still appears in driver.rules.
    for finding in findings {
        if known_ids.insert(finding.rule_id.clone()) {
            rules.push(SarifRule {
                id: finding.rule_id.clone(),
                short_description: SarifMessage {
                    text: finding.rule_id.clone(),
                },
                full_description: SarifMessage {
                    text: finding.rationale.clone(),
                },
                default_configuration: SarifRuleConfiguration {
                    level: severity_to_sarif_level(finding.severity),
                },
                properties: SarifRuleProperties {
                    tags: vec!["blood"],
                },
            });
        }
    }

    let results: Vec<SarifResult> = findings
        .iter()
        .take(MAX_SARIF_RESULTS)
        .map(|f| {
            let posix_path = normalize_posix_path(&f.file_path);
            let encoded_uri = percent_encode_uri_path(&posix_path);
            let start_line = f.start_line.max(1);
            let end_line = f.end_line.max(start_line);
            let hash = primary_location_line_hash(&f.rule_id, &posix_path, start_line, &f.snippet);
            SarifResult {
                rule_id: f.rule_id.clone(),
                level: severity_to_sarif_level(f.severity),
                message: SarifMessage {
                    text: f.rationale.clone(),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation { uri: encoded_uri },
                        region: SarifRegion {
                            start_line,
                            end_line,
                        },
                    },
                }],
                partial_fingerprints: SarifPartialFingerprints {
                    primary_location_line_hash: hash,
                },
            }
        })
        .collect();

    let log = SarifLog {
        schema: SARIF_SCHEMA_URL,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "blood",
                    version: tool_version.to_owned(),
                    information_uri: TOOL_INFORMATION_URI,
                    rules,
                },
            },
            results,
        }],
    };

    Ok(serde_json::to_string_pretty(&log)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn renders_valid_sarif_2_1_0_with_non_null_rules_and_fingerprints()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let finding = Finding {
            rule_id: "secret.github_token".to_owned(),
            severity: Severity::Critical,
            file_path: ".\\src\\config.rs".to_owned(),
            start_line: 0, // Must clamp to >= 1
            end_line: 1,
            snippet: "ghp_***...7jKl".to_owned(),
            rationale: "Detected potential GitHub token (ghp_***...7jKl).".to_owned(),
        };

        let rendered = render_sarif(&[finding], "0.1.0")?;
        let val: Value = serde_json::from_str(&rendered)?;

        assert_eq!(val["$schema"], SARIF_SCHEMA_URL);
        assert_eq!(val["version"], "2.1.0");
        assert_eq!(val["runs"][0]["tool"]["driver"]["name"], "blood");
        assert_eq!(val["runs"][0]["tool"]["driver"]["version"], "0.1.0");
        assert_eq!(
            val["runs"][0]["tool"]["driver"]["informationUri"],
            TOOL_INFORMATION_URI
        );

        let rules = val["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .ok_or("rules must be an array")?;
        assert!(!rules.is_empty());
        assert!(rules.iter().any(|r| r["id"] == "secret.github_token"));

        let res = &val["runs"][0]["results"][0];
        assert_eq!(res["ruleId"], "secret.github_token");
        assert_eq!(res["level"], "error");
        assert_eq!(
            res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/config.rs"
        );
        assert_eq!(
            res["locations"][0]["physicalLocation"]["region"]["startLine"],
            1
        );
        assert_eq!(
            res["locations"][0]["physicalLocation"]["region"]["endLine"],
            1
        );
        let expected_hash =
            primary_location_line_hash("secret.github_token", "src/config.rs", 1, "ghp_***...7jKl");
        assert_eq!(
            res["partialFingerprints"]["primaryLocationLineHash"],
            expected_hash
        );
        Ok(())
    }

    #[test]
    fn empty_findings_still_emits_non_null_rules_array()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let rendered = render_sarif(&[], "0.1.0")?;
        let val: Value = serde_json::from_str(&rendered)?;
        assert!(val["runs"][0]["tool"]["driver"]["rules"].is_array());
        assert!(
            !val["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .ok_or("rules array")?
                .is_empty()
        );
        assert_eq!(
            val["runs"][0]["results"]
                .as_array()
                .ok_or("results array")?
                .len(),
            0
        );
        Ok(())
    }

    #[test]
    fn percent_encodes_uri_emits_end_line_and_caps_at_5000()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let f = Finding {
            rule_id: "rust.test_skip".to_owned(),
            severity: Severity::High,
            file_path: "tests/my file #1?.rs".to_owned(),
            start_line: 3,
            end_line: 7,
            snippet: "#[ignore]".to_owned(),
            rationale: "skipped".to_owned(),
        };
        let rendered = render_sarif(std::slice::from_ref(&f), "0.1.0")?;
        let val: Value = serde_json::from_str(&rendered)?;
        let loc = &val["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(
            loc["artifactLocation"]["uri"],
            "tests/my%20file%20%231%3F.rs"
        );
        assert_eq!(loc["region"]["startLine"], 3);
        assert_eq!(loc["region"]["endLine"], 7);

        let many = vec![f; MAX_SARIF_RESULTS + 50];
        let capped = render_sarif(&many, "0.1.0")?;
        let capped_val: Value = serde_json::from_str(&capped)?;
        assert_eq!(
            capped_val["runs"][0]["results"]
                .as_array()
                .ok_or("results")?
                .len(),
            MAX_SARIF_RESULTS
        );
        Ok(())
    }

    #[test]
    fn normalize_posix_path_iteratively_strips_dot_slash_and_leading_slashes() {
        assert_eq!(normalize_posix_path("/././src/lib.rs"), "src/lib.rs");
        assert_eq!(normalize_posix_path("./././foo/bar.rs"), "foo/bar.rs");
        assert_eq!(normalize_posix_path("\\\\.\\/src\\main.rs"), "src/main.rs");
    }
}

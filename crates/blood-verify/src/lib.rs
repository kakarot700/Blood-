//! `blood-verify`: Diff-hunk scoped 4-language `tree-sitter` anti-reward-hacking analyzer
//! and `blood.proof.v1` canonical JSON + Markdown PR Proof Bundle generator.

pub mod analyzer;
pub mod ci_render;
pub mod diff;
pub mod error;
pub mod git_diff;
pub mod proof;
pub mod sarif;
pub mod secrets;

pub use analyzer::{Analyzer, Finding, Language, Severity, VerifyReport};
pub use ci_render::{
    MAX_GITHUB_ANNOTATIONS_PER_LEVEL, MAX_STEP_SUMMARY_BYTES, MAX_STEP_SUMMARY_ROWS,
    MAX_STEP_SUMMARY_SNIPPET_CHARS, escape_github_message, escape_github_property,
    gitlab_issue_fingerprint, relativize_to_project_dir, render_github_annotation_line,
    render_github_annotation_line_with_workspace, render_github_annotations,
    render_github_annotations_with_workspace, render_github_step_summary,
    render_gitlab_code_quality, strip_bidi_and_ansi,
};
pub use diff::{
    ChangedLines, DiffHunk, FileDiff, collect_step_diffs, compute_changed_lines, resolve_step_range,
};
pub use error::{Result, VerifyError};
pub use git_diff::{
    EMPTY_TREE_HASH, collect_git_diff, resolve_git_root, validate_git_range,
    validate_git_ref_component,
};
pub use proof::{
    AttestationMode, ChangedFileSummary, DEFAULT_SIGNING_KEY_REL_PATH, PROOF_ARTIFACT_KIND,
    PROOF_SCHEMA_VERSION, PROOF_SIGNATURE_ALGORITHM, PolicyDenialRecord, ProofBundle,
    SIGNING_KEY_ENV, generate_signing_key, load_or_create_signing_key,
    load_signing_key_from_env_value, load_signing_key_from_path, parse_signing_key_hex,
    resolve_signing_key,
};
pub use sarif::{
    SARIF_SCHEMA_URL, SARIF_VERSION, TOOL_INFORMATION_URI, normalize_posix_path,
    percent_encode_uri_path, primary_location_line_hash, render_sarif,
};
pub use secrets::{MIN_SECRET_ENTROPY, redact_secret, scan_secrets, shannon_entropy};

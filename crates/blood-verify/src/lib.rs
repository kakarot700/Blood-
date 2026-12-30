//! `blood-verify`: Diff-hunk scoped 4-language `tree-sitter` anti-reward-hacking analyzer
//! and `blood.proof.v1` canonical JSON + Markdown PR Proof Bundle generator.

pub mod analyzer;
pub mod diff;
pub mod error;
pub mod proof;

pub use analyzer::{Analyzer, Finding, Language, Severity, VerifyReport};
pub use diff::{
    ChangedLines, DiffHunk, FileDiff, collect_step_diffs, compute_changed_lines, resolve_step_range,
};
pub use error::{Result, VerifyError};
pub use proof::{
    ChangedFileSummary, PROOF_ARTIFACT_KIND, PROOF_SCHEMA_VERSION, PolicyDenialRecord, ProofBundle,
};

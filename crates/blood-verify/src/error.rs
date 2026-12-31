//! Typed error definitions for `blood-verify`.

use thiserror::Error;

/// Errors returned by `blood-verify` diff scoping, AST analysis, and proof bundle generation.
#[derive(Debug, Error)]
pub enum VerifyError {
    /// Failed to parse source code with `tree-sitter`.
    #[error("parse error for {language} ({path}): {message}")]
    Parse {
        language: &'static str,
        path: String,
        message: String,
    },

    /// Failed to compute or interpret a diff between snapshots.
    #[error("diff error: {0}")]
    Diff(String),

    /// Underlying `blood-core` / `blood-store` error.
    #[error("store error: {0}")]
    Store(#[from] blood_core::BloodError),

    /// Underlying filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Invalid or unresolvable step range for verification.
    #[error("invalid verification range: {0}")]
    InvalidRange(String),

    /// Signing key loading, parsing, or generation error.
    #[error("signing key error: {0}")]
    SigningKey(String),
}

/// Convenience result alias using [`VerifyError`].
pub type Result<T> = std::result::Result<T, VerifyError>;

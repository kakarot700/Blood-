//! Structured errors and deterministic exit codes for `blood`.

use crate::ids::{BlobHash, StepId};
use thiserror::Error;

/// Structured process exit codes returned by the `blood` CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExitCode;

impl ExitCode {
    /// Operation completed successfully.
    pub const OK: i32 = 0;
    /// General runtime or storage error.
    pub const ERROR: i32 = 1;
    /// Invalid CLI usage or arguments.
    pub const USAGE: i32 = 2;
    /// Verification or policy findings detected (e.g., `blood verify` failed).
    pub const VERIFY_FAILED: i32 = 2;
    /// Command or tool call blocked by safety policy.
    pub const POLICY_DENIED: i32 = 3;
    /// Execution halted by a safety circuit breaker (steps, cost, repeats, or wall time).
    pub const CIRCUIT_BREAKER: i32 = 4;
    /// Rewind refused due to uncommitted working-tree conflicts.
    pub const REWIND_CONFLICT: i32 = 5;
}

/// Core error type for `blood-core` and `blood-store`.
#[derive(Debug, Error)]
pub enum BloodError {
    /// A BLAKE3 hex hash failed validation.
    #[error("invalid BLAKE3 hash '{value}': {reason}")]
    InvalidHash { value: String, reason: String },

    /// A domain identifier (session, step, branch) was empty or malformed.
    #[error("invalid {kind} identifier '{value}'")]
    InvalidId { kind: &'static str, value: String },

    /// Unknown step kind string.
    #[error("invalid step kind '{0}'")]
    InvalidStepKind(String),

    /// Workspace has not been initialized with `.blood/`.
    #[error("blood workspace not initialized at '{0}' (run `blood init`)")]
    NotInitialized(String),

    /// Workspace is already initialized.
    #[error("blood workspace already initialized at '{0}'")]
    AlreadyInitialized(String),

    /// Requested entity was not found.
    #[error("{entity} not found: '{id}'")]
    NotFound { entity: &'static str, id: String },

    /// Entity already exists.
    #[error("{entity} already exists: '{id}'")]
    AlreadyExists { entity: &'static str, id: String },

    /// Blob content hash did not match its expected content-addressed hash.
    #[error("corrupt blob {expected}: actual BLAKE3 hash was {actual}")]
    CorruptBlob { expected: BlobHash, actual: String },

    /// Blob file had an unrecognized or missing framing header byte.
    #[error("invalid blob framing header 0x{frame:02x} for blob {hash}")]
    InvalidBlobFrame { hash: BlobHash, frame: u8 },

    /// Rewind detected uncommitted working-tree modifications that conflict with target restoration.
    #[error(
        "rewind to step {target_step} blocked by {} conflicting dirty path(s): {}",
        conflicting_paths.len(),
        conflicting_paths.join(", ")
    )]
    RewindConflict {
        target_step: StepId,
        conflicting_paths: Vec<String>,
    },

    /// Path normalization or traversal safety error.
    #[error("invalid workspace path: {0}")]
    InvalidPath(String),

    /// Underlying storage or SQLite error.
    #[error("storage error: {0}")]
    Storage(String),

    /// Underlying filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

impl BloodError {
    /// Maps this error to its deterministic CLI exit code.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::RewindConflict { .. } => ExitCode::REWIND_CONFLICT,
            Self::InvalidHash { .. }
            | Self::InvalidId { .. }
            | Self::InvalidStepKind(_)
            | Self::InvalidPath(_) => ExitCode::USAGE,
            _ => ExitCode::ERROR,
        }
    }
}

/// Convenience result alias using [`BloodError`].
pub type Result<T> = std::result::Result<T, BloodError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_specification() -> Result<()> {
        assert_eq!(ExitCode::OK, 0);
        assert_eq!(ExitCode::ERROR, 1);
        assert_eq!(ExitCode::USAGE, 2);
        assert_eq!(ExitCode::POLICY_DENIED, 3);
        assert_eq!(ExitCode::CIRCUIT_BREAKER, 4);
        assert_eq!(ExitCode::REWIND_CONFLICT, 5);

        let err = BloodError::RewindConflict {
            target_step: StepId::new("step_1")?,
            conflicting_paths: vec!["src/main.rs".to_owned()],
        };
        assert_eq!(err.exit_code(), ExitCode::REWIND_CONFLICT);
        Ok(())
    }
}

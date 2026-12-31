//! Core domain types, identifiers, causal DAG queries, configuration, and errors
//! for the `blood` causal agent flight recorder.

pub mod dag;
pub mod error;
pub mod ids;
pub mod model;

pub use dag::CausalDag;
pub use error::{BloodError, ExitCode, Result};
pub use ids::{BlobHash, BranchId, SessionId, StepId, generate_prefixed_id, now_ms};
pub use model::{
    BloodConfig, Branch, FileChange, FileChangeKind, FileEntry, LineProvenance, PolicyEffect,
    PolicyRule, Session, Step, StepKind, TreeManifest,
};

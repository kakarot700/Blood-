//! Core domain models for sessions, branches, steps, snapshots, provenance, and policies.

use crate::error::{BloodError, Result};
use crate::ids::{BlobHash, BranchId, SessionId, StepId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

/// A recorded agent session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub id: SessionId,
    pub name: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub active_branch: BranchId,
    pub metadata_json: Option<String>,
}

/// A Copy-on-Write logical branch within a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Branch {
    pub id: BranchId,
    pub session_id: SessionId,
    pub name: String,
    pub head_step_id: Option<StepId>,
    pub base_step_id: Option<StepId>,
    pub created_at_ms: i64,
}

/// Classification of a causal step recorded by `blood`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    LlmRequest,
    LlmResponse,
    ToolCall,
    ToolResult,
    ExecCommand,
    PolicyDenial,
    FsSnapshot,
    McpCall,
    Rewind,
    Checkpoint,
    VerifyResult,
}

impl StepKind {
    /// Returns the canonical snake_case string representation.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::LlmRequest => "llm_request",
            Self::LlmResponse => "llm_response",
            Self::ToolCall => "tool_call",
            Self::ToolResult => "tool_result",
            Self::ExecCommand => "exec_command",
            Self::PolicyDenial => "policy_denial",
            Self::FsSnapshot => "fs_snapshot",
            Self::McpCall => "mcp_call",
            Self::Rewind => "rewind",
            Self::Checkpoint => "checkpoint",
            Self::VerifyResult => "verify_result",
        }
    }
}

impl fmt::Display for StepKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StepKind {
    type Err = BloodError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "llm_request" => Ok(Self::LlmRequest),
            "llm_response" => Ok(Self::LlmResponse),
            "tool_call" => Ok(Self::ToolCall),
            "tool_result" => Ok(Self::ToolResult),
            "exec_command" => Ok(Self::ExecCommand),
            "policy_denial" => Ok(Self::PolicyDenial),
            "fs_snapshot" => Ok(Self::FsSnapshot),
            "mcp_call" => Ok(Self::McpCall),
            "rewind" => Ok(Self::Rewind),
            "checkpoint" => Ok(Self::Checkpoint),
            "verify_result" => Ok(Self::VerifyResult),
            other => Err(BloodError::InvalidStepKind(other.to_owned())),
        }
    }
}

/// A single node in the causal execution DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub id: StepId,
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub parent_step_id: Option<StepId>,
    pub seq: i64,
    pub kind: StepKind,
    pub timestamp_ms: i64,
    pub summary: String,
    pub payload_blob: Option<BlobHash>,
    pub tree_blob: Option<BlobHash>,
    pub metadata_json: Option<String>,
}

/// Metadata for a single tracked file in a filesystem tree manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Relative POSIX-style path (e.g. `src/main.rs`).
    pub path: String,
    /// BLAKE3 hash of the raw file contents stored in CAS.
    pub blob_hash: BlobHash,
    /// Uncompressed file size in bytes.
    pub size: u64,
    /// POSIX permission bits (e.g. `0o644` or `0o755`).
    pub mode: u32,
    /// Whether the file has the executable bit set.
    pub executable: bool,
}

/// Canonical, deterministically ordered snapshot of tracked workspace files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeManifest {
    pub version: u32,
    pub entries: BTreeMap<String, FileEntry>,
}

impl TreeManifest {
    /// Current manifest format version.
    pub const CURRENT_VERSION: u32 = 1;

    /// Creates an empty tree manifest.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            version: Self::CURRENT_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

impl Default for TreeManifest {
    fn default() -> Self {
        Self::empty()
    }
}

/// Kind of filesystem change between two snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChangeKind {
    Added,
    Modified,
    Deleted,
}

impl FileChangeKind {
    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
        }
    }
}

impl fmt::Display for FileChangeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single file delta between two tree manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChange {
    pub path: String,
    pub kind: FileChangeKind,
    pub old_hash: Option<BlobHash>,
    pub new_hash: Option<BlobHash>,
    pub size: u64,
}

/// Causal provenance attribution for a single line in a tracked file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineProvenance {
    pub path: String,
    /// 1-indexed line number.
    pub line_number: u32,
    pub step_id: StepId,
    pub session_id: SessionId,
    pub step_kind: StepKind,
    pub timestamp_ms: i64,
    pub summary: String,
    pub content_preview: String,
}

/// Enforcement action for a policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEffect {
    Allow,
    Deny,
    Warn,
}

/// Anti-reward-hacking / safety policy rule stored in workspace configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    pub description: String,
    pub pattern: String,
    pub effect: PolicyEffect,
    pub enabled: bool,
}

/// Workspace-level configuration persisted in `.blood/config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodConfig {
    pub version: u32,
    pub compression_level: i32,
    pub compression_threshold_bytes: usize,
    pub max_blob_bytes: usize,
    pub ignore_patterns: Vec<String>,
    pub policies: Vec<PolicyRule>,
}

impl Default for BloodConfig {
    fn default() -> Self {
        Self {
            version: 1,
            compression_level: 3,
            compression_threshold_bytes: 512,
            max_blob_bytes: 64 * 1024 * 1024,
            ignore_patterns: vec!["target".to_owned(), "node_modules".to_owned()],
            policies: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_kind_round_trip() -> Result<()> {
        let kinds = [
            StepKind::LlmRequest,
            StepKind::LlmResponse,
            StepKind::ToolCall,
            StepKind::ToolResult,
            StepKind::ExecCommand,
            StepKind::FsSnapshot,
            StepKind::McpCall,
            StepKind::Rewind,
            StepKind::Checkpoint,
            StepKind::VerifyResult,
        ];
        for kind in kinds {
            let parsed = StepKind::from_str(kind.as_str())?;
            assert_eq!(parsed, kind);
            let json = serde_json::to_string(&kind)?;
            let back: StepKind = serde_json::from_str(&json)?;
            assert_eq!(back, kind);
        }
        assert!(StepKind::from_str("unknown_kind").is_err());
        Ok(())
    }

    #[test]
    fn config_default_round_trip() -> Result<()> {
        let cfg = BloodConfig::default();
        let json = serde_json::to_string_pretty(&cfg)?;
        let decoded: BloodConfig = serde_json::from_str(&json)?;
        assert_eq!(decoded, cfg);
        Ok(())
    }
}

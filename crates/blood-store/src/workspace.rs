//! High-level `BloodStore` facade coordinating SQLite metadata, CAS blobs,
//! dirty-path snapshots, conflict-safe rewind, CoW fork, `similar` blame, GC, and doctor.

use crate::blame::compute_line_origins;
use crate::cas::CasStore;
use crate::schema::{configure_connection, run_migrations};
use crate::snapshot::{capture_snapshot, compute_tree_changes, normalize_rel_path, scan_workspace};
use blood_core::{
    BlobHash, BloodConfig, BloodError, Branch, BranchId, FileChange, FileChangeKind, FileEntry,
    LineProvenance, Result, Session, SessionId, Step, StepId, StepKind, TreeManifest,
    generate_prefixed_id, now_ms,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime};

/// Default mtime grace period (in seconds) during garbage collection so concurrently written
/// blobs from other processes are never deleted before their SQLite transaction commits.
pub const DEFAULT_GC_GRACE_SECS: u64 = 60;

const BLOOD_DIR: &str = ".blood";
const DB_FILE: &str = "blood.db";
const OBJECTS_DIR: &str = "objects";
const CONFIG_FILE: &str = "config.json";

/// Policy for handling uncommitted working-tree conflicts during `rewind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewindMode {
    /// Refuse rewind with [`BloodError::RewindConflict`] (CLI exit code 5) if dirty files conflict.
    Safe,
    /// Snapshot current dirty state as a `Checkpoint` step before restoring target.
    Stash,
    /// Overwrite/remove conflicting dirty working-tree files without stashing.
    Force,
}

/// Summary of a completed `rewind` operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewindResult {
    pub rewind_step: Step,
    pub target_step_id: StepId,
    pub mode: RewindMode,
    pub stashed_step_id: Option<StepId>,
    pub restored_files: usize,
    pub removed_files: usize,
}

/// Detailed view of a single causal step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepDetails {
    pub step: Step,
    pub file_changes: Vec<FileChange>,
    pub payload_preview: Option<String>,
}

/// Snapshot of current workspace status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceStatus {
    pub workspace_root: String,
    pub session: Session,
    pub active_branch: Branch,
    pub head_step: Option<Step>,
    pub total_steps: usize,
    pub total_branches: usize,
    pub dirty_changes: Vec<FileChange>,
}

/// Statistics returned by mark-and-sweep garbage collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    pub dry_run: bool,
    pub total_blobs_before: usize,
    pub total_bytes_before: u64,
    pub reachable_blobs: usize,
    pub unreachable_blobs: usize,
    pub deleted_blobs: usize,
    pub reclaimed_bytes: u64,
    #[serde(default)]
    pub corrupt_blobs_pruned: usize,
}

/// Outcome of a single `doctor` health check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub passed: bool,
    pub details: String,
}

/// Full diagnostic report returned by `blood doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
}

/// Stored artifact record linked to CAS and optionally to a causal step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub id: String,
    pub session_id: SessionId,
    pub step_id: Option<StepId>,
    pub kind: String,
    pub name: String,
    pub blob_hash: BlobHash,
    pub size: u64,
    pub created_at_ms: i64,
    pub metadata_json: Option<String>,
}

/// Result of running `PRAGMA wal_checkpoint(TRUNCATE)` on SQLite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalCheckpointReport {
    pub busy: i64,
    pub log_frames: i64,
    pub checkpointed_frames: i64,
}

/// Primary storage handle for a `blood`-tracked workspace.
pub struct BloodStore {
    root: PathBuf,
    conn: Connection,
    cas: CasStore,
    config: BloodConfig,
}

impl BloodStore {
    /// Initializes a new `.blood/` workspace at `root`, creates the default session and `main`
    /// branch, and records an initial checkpoint snapshot.
    pub fn init(root: &Path, session_name: Option<&str>) -> Result<Self> {
        Self::init_with_config(root, session_name, BloodConfig::default())
    }

    /// Initializes a new `.blood/` workspace at `root` using an explicit [`BloodConfig`]
    /// (for example pre-merged from `.blood.toml`).
    pub fn init_with_config(
        root: &Path,
        session_name: Option<&str>,
        config: BloodConfig,
    ) -> Result<Self> {
        let blood_dir = root.join(BLOOD_DIR);
        let db_path = blood_dir.join(DB_FILE);
        if db_path.exists() {
            return Err(BloodError::AlreadyInitialized(root.display().to_string()));
        }

        fs::create_dir_all(blood_dir.join(OBJECTS_DIR))?;

        let config_json = serde_json::to_string_pretty(&config)?;
        fs::write(blood_dir.join(CONFIG_FILE), config_json)?;

        let mut conn = Connection::open(&db_path)
            .map_err(|e| BloodError::Storage(format!("failed to open SQLite database: {e}")))?;
        run_migrations(&conn)?;

        let cas = CasStore::new(
            blood_dir.join(OBJECTS_DIR),
            config.compression_level,
            config.compression_threshold_bytes,
        )
        .with_max_blob_bytes(config.max_blob_bytes as u64);
        cas.ensure_dir()?;

        let ts = now_ms();
        let session_id = SessionId::generate();
        let branch_id = BranchId::generate();

        {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| {
                    BloodError::Storage(format!("failed to begin init transaction: {e}"))
                })?;

            tx.execute(
                "INSERT INTO sessions (id, name, created_at_ms, updated_at_ms, active_branch, metadata_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                params![
                    session_id.as_str(),
                    session_name,
                    ts,
                    ts,
                    branch_id.as_str(),
                ],
            )
            .map_err(|e| BloodError::Storage(format!("failed to insert initial session: {e}")))?;

            tx.execute(
                "INSERT INTO branches (id, session_id, name, head_step_id, base_step_id, created_at_ms)
                 VALUES (?1, ?2, ?3, NULL, NULL, ?4)",
                params![branch_id.as_str(), session_id.as_str(), "main", ts],
            )
            .map_err(|e| BloodError::Storage(format!("failed to insert main branch: {e}")))?;

            tx.commit().map_err(|e| {
                BloodError::Storage(format!("failed to commit init transaction: {e}"))
            })?;
        }

        let mut store = Self {
            root: root.to_path_buf(),
            conn,
            cas,
            config,
        };

        store.snapshot_working_tree("Initial workspace checkpoint", StepKind::Checkpoint, None)?;
        Ok(store)
    }

    /// Opens an existing `.blood/` workspace at `root`.
    pub fn open(root: &Path) -> Result<Self> {
        let blood_dir = root.join(BLOOD_DIR);
        let db_path = blood_dir.join(DB_FILE);
        if !db_path.is_file() {
            return Err(BloodError::NotInitialized(root.display().to_string()));
        }

        let config_path = blood_dir.join(CONFIG_FILE);
        let config: BloodConfig = if config_path.is_file() {
            let raw = fs::read_to_string(&config_path)?;
            serde_json::from_str(&raw)?
        } else {
            BloodConfig::default()
        };

        let conn = Connection::open(&db_path)
            .map_err(|e| BloodError::Storage(format!("failed to open SQLite database: {e}")))?;
        configure_connection(&conn)?;
        run_migrations(&conn)?;

        let cas = CasStore::new(
            blood_dir.join(OBJECTS_DIR),
            config.compression_level,
            config.compression_threshold_bytes,
        )
        .with_max_blob_bytes(config.max_blob_bytes as u64);

        Ok(Self {
            root: root.to_path_buf(),
            conn,
            cas,
            config,
        })
    }

    /// Returns the workspace root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns a reference to the underlying CAS store.
    #[must_use]
    pub fn cas(&self) -> &CasStore {
        &self.cas
    }

    /// Returns a reference to the loaded workspace configuration.
    #[must_use]
    pub fn config(&self) -> &BloodConfig {
        &self.config
    }

    /// Applies an updated runtime [`BloodConfig`] (e.g. merged from `.blood.toml`) to this
    /// open store handle, refreshing CAS compression and max-blob settings.
    pub fn apply_config(&mut self, config: BloodConfig) {
        let objects_dir = self.root.join(BLOOD_DIR).join(OBJECTS_DIR);
        self.cas = CasStore::new(
            objects_dir,
            config.compression_level,
            config.compression_threshold_bytes,
        )
        .with_max_blob_bytes(config.max_blob_bytes as u64);
        self.config = config;
    }

    /// Returns the active session (most recently updated).
    pub fn active_session(&self) -> Result<Session> {
        self.conn
            .query_row(
                "SELECT id, name, created_at_ms, updated_at_ms, active_branch, metadata_json
                 FROM sessions ORDER BY updated_at_ms DESC LIMIT 1",
                [],
                row_to_session,
            )
            .map_err(|e| BloodError::Storage(format!("failed to load active session: {e}")))
    }

    /// Returns the currently active branch.
    pub fn active_branch(&self) -> Result<Branch> {
        let session = self.active_session()?;
        self.get_branch_by_id(&session.active_branch)
    }

    /// Lists all branches in the active session.
    pub fn list_branches(&self) -> Result<Vec<Branch>> {
        let session = self.active_session()?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, session_id, name, head_step_id, base_step_id, created_at_ms
                 FROM branches WHERE session_id = ?1 ORDER BY created_at_ms ASC",
            )
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map(params![session.id.as_str()], row_to_branch)
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        let mut branches = Vec::new();
        for row in rows {
            branches.push(row.map_err(|e| BloodError::Storage(e.to_string()))?);
        }
        Ok(branches)
    }

    /// Looks up a step by ID.
    pub fn get_step(&self, step_id: &StepId) -> Result<Step> {
        self.conn
            .query_row(
                "SELECT id, session_id, branch_id, parent_step_id, seq, kind, timestamp_ms,
                        summary, payload_blob, tree_blob, metadata_json
                 FROM steps WHERE id = ?1",
                params![step_id.as_str()],
                row_to_step,
            )
            .optional()
            .map_err(|e| BloodError::Storage(e.to_string()))?
            .ok_or_else(|| BloodError::NotFound {
                entity: "step",
                id: step_id.to_string(),
            })
    }

    /// Resolves a user-supplied step reference into a concrete [`StepId`].
    ///
    /// Supports:
    /// - 1-based step sequence indices (`2` or `#2`), matching `blood log` numbering on the active
    ///   branch (falling back to the active session if not on the active branch).
    /// - Exact step IDs (`step_...`).
    /// - Unique step ID prefixes (e.g. `step_01abc...`).
    pub fn resolve_step_ref(&self, reference: &str) -> Result<StepId> {
        let trimmed = reference.trim();
        if trimmed.is_empty() {
            return Err(BloodError::InvalidId {
                kind: "step",
                value: String::new(),
            });
        }

        // 1. 1-based step sequence index (`2` or `#2`).
        let num_str = trimmed.strip_prefix('#').unwrap_or(trimmed);
        if !num_str.is_empty() && num_str.bytes().all(|b| b.is_ascii_digit()) {
            let seq: i64 = num_str.parse().map_err(|_| BloodError::InvalidId {
                kind: "step",
                value: trimmed.to_owned(),
            })?;
            if seq <= 0 {
                return Err(BloodError::NotFound {
                    entity: "step",
                    id: trimmed.to_owned(),
                });
            }
            if let Ok(steps) = self.log(None, None)
                && let Some(step) = steps.into_iter().find(|s| s.seq == seq)
            {
                return Ok(step.id);
            }
            let session = self.active_session()?;
            let found: Option<String> = self
                .conn
                .query_row(
                    "SELECT id FROM steps WHERE session_id = ?1 AND seq = ?2 ORDER BY timestamp_ms DESC LIMIT 1",
                    params![session.id.as_str(), seq],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| BloodError::Storage(e.to_string()))?;
            return match found {
                Some(id) => StepId::new(id),
                None => Err(BloodError::NotFound {
                    entity: "step",
                    id: trimmed.to_owned(),
                }),
            };
        }

        // 2. Exact StepId match.
        let exact = StepId::new(trimmed)?;
        if self.get_step(&exact).is_ok() {
            return Ok(exact);
        }

        // 3. Unique StepId prefix match.
        let escaped = trimmed
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let pattern = format!("{escaped}%");
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM steps WHERE id LIKE ?1 ESCAPE '\\' LIMIT 2")
            .map_err(|e| BloodError::Storage(e.to_string()))?;
        let matches: Vec<String> = stmt
            .query_map(params![pattern], |row| row.get(0))
            .map_err(|e| BloodError::Storage(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        match matches.as_slice() {
            [only] => StepId::new(only),
            [_, _, ..] => Err(BloodError::InvalidId {
                kind: "step (ambiguous prefix)",
                value: trimmed.to_owned(),
            }),
            [] => Err(BloodError::NotFound {
                entity: "step",
                id: trimmed.to_owned(),
            }),
        }
    }

    /// Records a causal step (with optional payload blob) without scanning the filesystem,
    /// inheriting the current HEAD's tree manifest hash.
    pub fn record_step(
        &mut self,
        kind: StepKind,
        summary: &str,
        payload: Option<&[u8]>,
        metadata_json: Option<&str>,
    ) -> Result<Step> {
        let payload_blob = match payload {
            Some(bytes) => Some(self.cas.put_bytes(bytes)?.0),
            None => None,
        };

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        let session = active_session_conn(&tx)?;
        let branch = get_branch_by_id_conn(&tx, &session.active_branch)?;
        let parent_step = branch
            .head_step_id
            .as_ref()
            .map(|id| get_step_conn(&tx, id))
            .transpose()?;
        let tree_blob = parent_step.as_ref().and_then(|s| s.tree_blob.clone());
        let seq = next_seq_conn(&tx, &session.id)?;

        let step = Step {
            id: StepId::generate(),
            session_id: session.id.clone(),
            branch_id: branch.id.clone(),
            parent_step_id: branch.head_step_id.clone(),
            seq,
            kind,
            timestamp_ms: now_ms(),
            summary: summary.to_owned(),
            payload_blob,
            tree_blob,
            metadata_json: metadata_json.map(str::to_owned),
        };

        insert_step_tx(&tx, &step)?;
        update_branch_head_tx(&tx, &branch.id, &step.id, &session.id, step.timestamp_ms)?;
        tx.commit()
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        Ok(step)
    }

    /// Captures a working-tree snapshot into CAS, updates `file_snapshots` and `line_provenance`
    /// via `similar`, and advances the active branch HEAD.
    pub fn snapshot_working_tree(
        &mut self,
        summary: &str,
        kind: StepKind,
        dirty_paths: Option<&[PathBuf]>,
    ) -> Result<(Step, Vec<FileChange>)> {
        self.snapshot_working_tree_inner(summary, kind, dirty_paths, false)?
            .ok_or_else(|| BloodError::Storage("unexpected empty snapshot result".to_owned()))
    }

    /// Captures a working-tree snapshot into CAS only if at least one file changed relative to
    /// the active branch HEAD; returns `Ok(None)` without inserting a no-op step otherwise.
    pub fn snapshot_working_tree_if_changed(
        &mut self,
        summary: &str,
        kind: StepKind,
        dirty_paths: Option<&[PathBuf]>,
    ) -> Result<Option<(Step, Vec<FileChange>)>> {
        self.snapshot_working_tree_inner(summary, kind, dirty_paths, true)
    }

    fn snapshot_working_tree_inner(
        &mut self,
        summary: &str,
        kind: StepKind,
        dirty_paths: Option<&[PathBuf]>,
        skip_if_empty: bool,
    ) -> Result<Option<(Step, Vec<FileChange>)>> {
        let pre_branch = self.active_branch()?;
        let prev_manifest = match &pre_branch.head_step_id {
            Some(head_id) => self.load_manifest_for_step(head_id)?,
            None => None,
        };

        let snap = capture_snapshot(
            &self.root,
            &self.cas,
            prev_manifest.as_ref(),
            dirty_paths,
            &self.config,
        )?;

        if skip_if_empty && snap.changes.is_empty() {
            return Ok(None);
        }

        let step_id = StepId::generate();
        let ts = now_ms();

        // Pre-compute line provenance for eligible added/modified UTF-8 files before opening the write tx.
        let mut provenance_batch: Vec<(String, Vec<crate::blame::LineOrigin>)> = Vec::new();
        for change in &snap.changes {
            if change.kind == FileChangeKind::Deleted {
                continue;
            }
            if should_skip_line_provenance_path(&change.path) {
                continue;
            }
            let Some(new_hash) = &change.new_hash else {
                continue;
            };
            if change.size > MAX_LINE_PROVENANCE_BYTES as u64 {
                continue;
            }
            let new_bytes = self.cas.get_bytes(new_hash)?;
            if new_bytes.len() > MAX_LINE_PROVENANCE_BYTES {
                continue;
            }
            let Ok(new_text) = std::str::from_utf8(&new_bytes) else {
                continue;
            };
            if new_text.lines().take(MAX_LINE_PROVENANCE_LINES + 1).count()
                > MAX_LINE_PROVENANCE_LINES
            {
                continue;
            }

            let prev_text_owned = match &change.old_hash {
                Some(old_hash) => {
                    let old_bytes = self.cas.get_bytes(old_hash)?;
                    String::from_utf8(old_bytes).ok()
                }
                None => None,
            };

            let prev_origins = match &pre_branch.head_step_id {
                Some(head_id) if prev_text_owned.is_some() => {
                    self.load_latest_line_origins(&change.path, head_id)?
                }
                _ => HashMap::new(),
            };

            let origins = compute_line_origins(
                prev_text_owned.as_deref(),
                new_text,
                &prev_origins,
                &step_id,
            );
            provenance_batch.push((change.path.clone(), origins));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        let session = active_session_conn(&tx)?;
        let branch = get_branch_by_id_conn(&tx, &session.active_branch)?;
        let seq = next_seq_conn(&tx, &session.id)?;

        let step = Step {
            id: step_id,
            session_id: session.id.clone(),
            branch_id: branch.id.clone(),
            parent_step_id: branch.head_step_id.clone(),
            seq,
            kind,
            timestamp_ms: ts,
            summary: summary.to_owned(),
            payload_blob: None,
            tree_blob: Some(snap.tree_hash),
            metadata_json: None,
        };

        insert_step_tx(&tx, &step)?;

        {
            let mut fs_stmt = tx
                .prepare_cached(
                    "INSERT INTO file_snapshots
                     (step_id, path, blob_hash, size, mode, executable, change_kind)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(|e| {
                    BloodError::Storage(format!("failed to prepare file_snapshot insert: {e}"))
                })?;

            for change in &snap.changes {
                let (blob_hash, mode, executable) = match change.kind {
                    FileChangeKind::Added | FileChangeKind::Modified => {
                        if let Some(entry) = snap.manifest.entries.get(&change.path) {
                            (entry.blob_hash.as_str(), entry.mode, entry.executable)
                        } else {
                            continue;
                        }
                    }
                    FileChangeKind::Deleted => {
                        let hash = change
                            .old_hash
                            .as_ref()
                            .map(BlobHash::as_str)
                            .unwrap_or_default();
                        (hash, 0o644, false)
                    }
                };

                fs_stmt
                    .execute(params![
                        step.id.as_str(),
                        &change.path,
                        blob_hash,
                        i64::try_from(change.size).unwrap_or(i64::MAX),
                        i64::from(mode),
                        i64::from(executable),
                        change.kind.as_str(),
                    ])
                    .map_err(|e| {
                        BloodError::Storage(format!("failed to insert file_snapshot: {e}"))
                    })?;
            }
        }

        {
            let mut lp_stmt = tx
                .prepare_cached(
                    "INSERT INTO line_provenance
                     (step_id, path, line_number, origin_step_id, content_preview)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(|e| {
                    BloodError::Storage(format!("failed to prepare line_provenance insert: {e}"))
                })?;

            for (path, origins) in &provenance_batch {
                for origin in origins {
                    lp_stmt
                        .execute(params![
                            step.id.as_str(),
                            path,
                            i64::from(origin.line_number),
                            origin.origin_step_id.as_str(),
                            &origin.content_preview,
                        ])
                        .map_err(|e| {
                            BloodError::Storage(format!("failed to insert line_provenance: {e}"))
                        })?;
                }
            }
        }

        update_branch_head_tx(&tx, &branch.id, &step.id, &session.id, ts)?;
        tx.commit()
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        Ok(Some((step, snap.changes)))
    }

    /// Computes read-only workspace status including uncommitted working-tree changes.
    pub fn status(&self) -> Result<WorkspaceStatus> {
        let session = self.active_session()?;
        let active_branch = self.get_branch_by_id(&session.active_branch)?;
        let head_step = active_branch
            .head_step_id
            .as_ref()
            .map(|id| self.get_step(id))
            .transpose()?;

        let head_manifest = match &active_branch.head_step_id {
            Some(head_id) => self.load_manifest_for_step(head_id)?,
            None => None,
        };
        let working_manifest = self.scan_working_manifest_readonly()?;
        let dirty_changes = compute_tree_changes(head_manifest.as_ref(), &working_manifest);

        let total_steps: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM steps WHERE session_id = ?1",
                params![session.id.as_str()],
                |r| r.get(0),
            )
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        let total_branches: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM branches WHERE session_id = ?1",
                params![session.id.as_str()],
                |r| r.get(0),
            )
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        Ok(WorkspaceStatus {
            workspace_root: self.root.display().to_string(),
            session,
            active_branch,
            head_step,
            total_steps: usize::try_from(total_steps).unwrap_or(0),
            total_branches: usize::try_from(total_branches).unwrap_or(0),
            dirty_changes,
        })
    }

    /// Returns causal step log walking back from the target branch's HEAD (most recent first).
    pub fn log(&self, branch_name: Option<&str>, limit: Option<usize>) -> Result<Vec<Step>> {
        let branch = match branch_name {
            Some(name) => self.get_branch_by_name(name)?,
            None => self.active_branch()?,
        };

        let mut steps = Vec::new();
        let mut visited = HashSet::new();
        let mut current = branch.head_step_id;

        while let Some(step_id) = current {
            if let Some(max) = limit
                && steps.len() >= max
            {
                break;
            }
            if !visited.insert(step_id.clone()) {
                break;
            }
            let step = self.get_step(&step_id)?;
            current = step.parent_step_id.clone();
            steps.push(step);
        }

        Ok(steps)
    }

    /// Returns detailed information for a single step including file changes and payload preview.
    pub fn show(&self, step_id: &StepId) -> Result<StepDetails> {
        let step = self.get_step(step_id)?;

        let mut stmt = self
            .conn
            .prepare(
                "SELECT path, blob_hash, size, change_kind
                 FROM file_snapshots WHERE step_id = ?1 ORDER BY path ASC",
            )
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map(params![step_id.as_str()], |row| {
                let path: String = row.get(0)?;
                let hash_str: String = row.get(1)?;
                let size: i64 = row.get(2)?;
                let kind_str: String = row.get(3)?;
                Ok((path, hash_str, size, kind_str))
            })
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        let mut file_changes = Vec::new();
        for row in rows {
            let (path, hash_str, size, kind_str) =
                row.map_err(|e| BloodError::Storage(e.to_string()))?;
            let kind = match kind_str.as_str() {
                "added" => FileChangeKind::Added,
                "modified" => FileChangeKind::Modified,
                "deleted" => FileChangeKind::Deleted,
                _ => FileChangeKind::Modified,
            };
            let parsed_hash = BlobHash::parse(hash_str).ok();
            let (old_hash, new_hash) = match kind {
                FileChangeKind::Deleted => (parsed_hash, None),
                FileChangeKind::Added | FileChangeKind::Modified => (None, parsed_hash),
            };
            file_changes.push(FileChange {
                path,
                kind,
                old_hash,
                new_hash,
                size: u64::try_from(size).unwrap_or(0),
            });
        }

        let payload_preview = match &step.payload_blob {
            Some(hash) => {
                let bytes = self.cas.get_bytes(hash)?;
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
            None => None,
        };

        Ok(StepDetails {
            step,
            file_changes,
            payload_preview,
        })
    }

    /// Rewinds the working tree to `target_step_id` with conflict detection.
    ///
    /// In [`RewindMode::Safe`], returns [`BloodError::RewindConflict`] (CLI exit code 5) if any
    /// uncommitted working-tree modifications conflict with restoring the target snapshot.
    pub fn rewind(&mut self, target_step_id: &StepId, mode: RewindMode) -> Result<RewindResult> {
        let target_step = self.get_step(target_step_id)?;
        let Some(target_tree_hash) = self.resolve_tree_blob_for_step(&target_step.id)? else {
            return Err(BloodError::NotFound {
                entity: "tree snapshot for step",
                id: target_step_id.to_string(),
            });
        };
        let target_manifest = self.cas.get_manifest(&target_tree_hash)?;
        validate_manifest_paths(&target_manifest, "manifest")?;

        let active_branch = self.active_branch()?;
        let head_manifest = match &active_branch.head_step_id {
            Some(head_id) => self.load_manifest_for_step(head_id)?,
            None => None,
        };
        if let Some(head_m) = &head_manifest {
            validate_manifest_paths(head_m, "HEAD manifest")?;
        }

        // Compute working manifest and conflicts FIRST so we never decompress unchanged blobs
        // into RAM on large monorepos.
        let working_manifest = self.scan_working_manifest_readonly()?;
        let conflicting_paths = compute_rewind_conflicts(
            &self.root,
            head_manifest.as_ref(),
            &working_manifest,
            &target_manifest,
        );

        let mut stashed_step_id = None;
        if !conflicting_paths.is_empty() {
            match mode {
                RewindMode::Safe => {
                    return Err(BloodError::RewindConflict {
                        target_step: target_step_id.clone(),
                        conflicting_paths,
                    });
                }
                RewindMode::Stash => {
                    let (stash_step, _) = self.snapshot_working_tree(
                        &format!("Auto-stash before rewind to {target_step_id}"),
                        StepKind::Checkpoint,
                        None,
                    )?;
                    stashed_step_id = Some(stash_step.id);
                }
                RewindMode::Force => {}
            }
        }

        // Only pre-verify and load the subset of target blobs that actually need writing.
        let verified_blobs =
            load_blobs_needing_write(&self.root, &self.cas, &working_manifest, &target_manifest)?;

        let (restored_files, removed_files) = sync_working_tree_to_manifest(
            &self.root,
            head_manifest.as_ref(),
            &working_manifest,
            &target_manifest,
            &verified_blobs,
        )?;

        // Record rewind step pointing at target's tree_blob inside an IMMEDIATE transaction.
        let ts = now_ms();
        let meta = serde_json::json!({
            "target_step_id": target_step_id.as_str(),
            "mode": mode,
            "stashed_step_id": stashed_step_id.as_ref().map(StepId::as_str),
        })
        .to_string();

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        let session = active_session_conn(&tx)?;
        let branch = get_branch_by_id_conn(&tx, &session.active_branch)?;
        let seq = next_seq_conn(&tx, &session.id)?;

        let rewind_step = Step {
            id: StepId::generate(),
            session_id: session.id.clone(),
            branch_id: branch.id.clone(),
            parent_step_id: branch.head_step_id.clone(),
            seq,
            kind: StepKind::Rewind,
            timestamp_ms: ts,
            summary: format!("Rewind to {target_step_id}"),
            payload_blob: None,
            tree_blob: Some(target_tree_hash),
            metadata_json: Some(meta),
        };

        insert_step_tx(&tx, &rewind_step)?;
        update_branch_head_tx(&tx, &branch.id, &rewind_step.id, &session.id, ts)?;
        tx.commit()
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        Ok(RewindResult {
            rewind_step,
            target_step_id: target_step_id.clone(),
            mode,
            stashed_step_id,
            restored_files,
            removed_files,
        })
    }

    /// Creates a new logical Copy-on-Write branch pointing at `from_step` (or current HEAD)
    /// in O(1) without duplicating any CAS blobs.
    ///
    /// When `switch` is `true` and `from_step` has a different tree than current HEAD,
    /// the working tree is synced to `from_step` with [`RewindMode::Safe`] conflict detection.
    pub fn fork(
        &mut self,
        new_branch_name: &str,
        from_step: Option<&StepId>,
        switch: bool,
    ) -> Result<Branch> {
        if new_branch_name.trim().is_empty() {
            return Err(BloodError::InvalidId {
                kind: "branch",
                value: new_branch_name.to_owned(),
            });
        }

        // If switching to an explicit historical step whose tree differs from current HEAD,
        // verify conflicts & sync the working tree before mutating SQLite branch pointers.
        if switch && let Some(target_id) = from_step {
            let _ = self.get_step(target_id)?;
            let current_head = self.active_branch()?.head_step_id;
            let current_tree = match &current_head {
                Some(h) => self.resolve_tree_blob_for_step(h)?,
                None => None,
            };
            let target_tree = self.resolve_tree_blob_for_step(target_id)?;
            if target_tree != current_tree
                && let Some(target_tree_hash) = target_tree
            {
                let target_manifest = self.cas.get_manifest(&target_tree_hash)?;
                validate_manifest_paths(&target_manifest, "manifest")?;
                let head_manifest = match &current_head {
                    Some(h) => self.load_manifest_for_step(h)?,
                    None => None,
                };
                if let Some(head_m) = &head_manifest {
                    validate_manifest_paths(head_m, "HEAD manifest")?;
                }
                let working_manifest = self.scan_working_manifest_readonly()?;
                let conflicts = compute_rewind_conflicts(
                    &self.root,
                    head_manifest.as_ref(),
                    &working_manifest,
                    &target_manifest,
                );
                if !conflicts.is_empty() {
                    return Err(BloodError::RewindConflict {
                        target_step: target_id.clone(),
                        conflicting_paths: conflicts,
                    });
                }
                let verified_blobs = load_blobs_needing_write(
                    &self.root,
                    &self.cas,
                    &working_manifest,
                    &target_manifest,
                )?;
                let _ = sync_working_tree_to_manifest(
                    &self.root,
                    head_manifest.as_ref(),
                    &working_manifest,
                    &target_manifest,
                    &verified_blobs,
                )?;
            }
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        let session = active_session_conn(&tx)?;
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM branches WHERE session_id = ?1 AND name = ?2)",
                params![session.id.as_str(), new_branch_name],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| BloodError::Storage(e.to_string()))?
            != 0;
        if exists {
            return Err(BloodError::AlreadyExists {
                entity: "branch",
                id: new_branch_name.to_owned(),
            });
        }

        let base_step_id = match from_step {
            Some(id) => {
                let _ = get_step_conn(&tx, id)?;
                Some(id.clone())
            }
            None => get_branch_by_id_conn(&tx, &session.active_branch)?.head_step_id,
        };

        let ts = now_ms();
        let new_branch = Branch {
            id: BranchId::generate(),
            session_id: session.id.clone(),
            name: new_branch_name.to_owned(),
            head_step_id: base_step_id.clone(),
            base_step_id,
            created_at_ms: ts,
        };

        tx.execute(
            "INSERT INTO branches (id, session_id, name, head_step_id, base_step_id, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                new_branch.id.as_str(),
                new_branch.session_id.as_str(),
                &new_branch.name,
                new_branch.head_step_id.as_ref().map(StepId::as_str),
                new_branch.base_step_id.as_ref().map(StepId::as_str),
                new_branch.created_at_ms,
            ],
        )
        .map_err(|e| BloodError::Storage(format!("failed to create fork branch: {e}")))?;

        if switch {
            tx.execute(
                "UPDATE sessions SET active_branch = ?1, updated_at_ms = ?2 WHERE id = ?3",
                params![new_branch.id.as_str(), ts, session.id.as_str()],
            )
            .map_err(|e| BloodError::Storage(format!("failed to switch active branch: {e}")))?;
        }

        tx.commit()
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        Ok(new_branch)
    }

    /// Resolves per-line causal attribution for `path` at `step_id` (or active branch HEAD).
    pub fn blame(&self, path: &str, step_id: Option<&StepId>) -> Result<Vec<LineProvenance>> {
        let norm_path = normalize_rel_path(Path::new(path))?;
        let start_step = match step_id {
            Some(id) => {
                let _ = self.get_step(id)?;
                id.clone()
            }
            None => self
                .active_branch()?
                .head_step_id
                .ok_or_else(|| BloodError::NotFound {
                    entity: "head step",
                    id: "active branch has no steps".to_owned(),
                })?,
        };

        // Check the TreeManifest at start_step first so deleted, empty, and binary files are
        // handled accurately rather than returning stale historical provenance.
        if let Some(manifest) = self.load_manifest_for_step(&start_step)? {
            let Some(entry) = manifest.entries.get(&norm_path) else {
                return Err(BloodError::NotFound {
                    entity: "file at step",
                    id: norm_path,
                });
            };
            if entry.size == 0 {
                return Ok(Vec::new());
            }
            let bytes = self.cas.get_bytes(&entry.blob_hash)?;
            if std::str::from_utf8(&bytes).is_err() {
                return Ok(Vec::new());
            }
        }

        let Some(prov_step_id) = self.find_latest_provenance_step(&norm_path, &start_step)? else {
            return Err(BloodError::NotFound {
                entity: "line provenance for file",
                id: norm_path,
            });
        };

        let mut stmt = self
            .conn
            .prepare(
                "SELECT lp.line_number, lp.origin_step_id, lp.content_preview,
                        s.session_id, s.kind, s.timestamp_ms, s.summary
                 FROM line_provenance lp
                 JOIN steps s ON s.id = lp.origin_step_id
                 WHERE lp.step_id = ?1 AND lp.path = ?2
                 ORDER BY lp.line_number ASC",
            )
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map(params![prov_step_id.as_str(), &norm_path], |row| {
                let line_number: i64 = row.get(0)?;
                let origin_step: String = row.get(1)?;
                let content_preview: String = row.get(2)?;
                let session_id: String = row.get(3)?;
                let kind_str: String = row.get(4)?;
                let timestamp_ms: i64 = row.get(5)?;
                let summary: String = row.get(6)?;
                Ok((
                    line_number,
                    origin_step,
                    content_preview,
                    session_id,
                    kind_str,
                    timestamp_ms,
                    summary,
                ))
            })
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        let mut result = Vec::new();
        for row in rows {
            let (line_number, origin_step, content_preview, session_id, kind_str, ts, summary) =
                row.map_err(|e| BloodError::Storage(e.to_string()))?;
            result.push(LineProvenance {
                path: norm_path.clone(),
                line_number: u32::try_from(line_number).unwrap_or(0),
                step_id: StepId::new(origin_step)?,
                session_id: SessionId::new(session_id)?,
                step_kind: StepKind::from_str(&kind_str)?,
                timestamp_ms: ts,
                summary,
                content_preview,
            });
        }

        Ok(result)
    }

    /// Runs mark-and-sweep garbage collection over `.blood/objects/`, deleting blobs
    /// not referenced in SQLite or any reachable tree manifest (unless `dry_run` is `true`),
    /// skipping blobs newer than [`DEFAULT_GC_GRACE_SECS`] seconds for multi-process safety.
    pub fn gc(&self, dry_run: bool) -> Result<GcReport> {
        self.gc_with_options(dry_run, DEFAULT_GC_GRACE_SECS, false)
    }

    /// Runs mark-and-sweep garbage collection with an explicit mtime grace period (in seconds).
    /// Pass `grace_secs = 0` to collect freshly written unreferenced blobs immediately.
    pub fn gc_with_grace(&self, dry_run: bool, grace_secs: u64) -> Result<GcReport> {
        self.gc_with_options(dry_run, grace_secs, false)
    }

    /// Runs mark-and-sweep garbage collection with explicit grace period and corrupt-orphan pruning.
    ///
    /// When `prune_corrupt` is `true`, unreferenced blobs that fail CAS framing/BLAKE3 verification
    /// are pruned immediately (bypassing `grace_secs`, while still respecting `dry_run`).
    pub fn gc_with_options(
        &self,
        dry_run: bool,
        grace_secs: u64,
        prune_corrupt: bool,
    ) -> Result<GcReport> {
        // 1. Enumerate on-disk CAS blobs BEFORE opening the SQLite read snapshot so any blob
        // written concurrently by another process after this point will not be falsely swept.
        let on_disk = self.cas.list_all_hashes_with_mtime()?;
        let now = SystemTime::now();
        let grace = Duration::from_secs(grace_secs);

        // 2. Collect reachable blobs inside a single consistent SQLite read transaction.
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| BloodError::Storage(format!("failed to open GC read transaction: {e}")))?;
        let reachable = collect_reachable_blobs_conn(&tx, &self.cas)?;
        let _ = tx.finish();

        let total_blobs_before = on_disk.len();
        let total_bytes_before: u64 = on_disk.iter().map(|(_, sz, _)| *sz).sum();

        let mut unreachable_blobs = 0_usize;
        let mut deleted_blobs = 0_usize;
        let mut reclaimed_bytes = 0_u64;
        let mut corrupt_blobs_pruned = 0_usize;

        for (hash, size, mtime) in &on_disk {
            if !reachable.contains(hash) {
                let is_corrupt_orphan = prune_corrupt && self.cas.get(hash).is_err();
                if !is_corrupt_orphan && grace_secs > 0 {
                    let age = now.duration_since(*mtime).unwrap_or(Duration::ZERO);
                    if age < grace {
                        continue;
                    }
                }
                unreachable_blobs += 1;
                if dry_run {
                    reclaimed_bytes += *size;
                } else {
                    reclaimed_bytes += self.cas.delete(hash)?;
                    deleted_blobs += 1;
                    if is_corrupt_orphan {
                        corrupt_blobs_pruned += 1;
                    }
                }
            }
        }

        Ok(GcReport {
            dry_run,
            total_blobs_before,
            total_bytes_before,
            reachable_blobs: reachable.len(),
            unreachable_blobs,
            deleted_blobs,
            reclaimed_bytes,
            corrupt_blobs_pruned,
        })
    }

    /// Moves unreferenced corrupt orphan blobs out of `.blood/objects/` into `.blood/quarantine/`
    /// so `blood doctor --fix` / `--repair` can remediate unreferenced CAS corruption without
    /// touching any reachable blob.
    pub fn quarantine_corrupt_orphan_blobs(&self) -> Result<usize> {
        let on_disk = self.cas.list_all_hashes_with_mtime()?;
        let tx = self.conn.unchecked_transaction().map_err(|e| {
            BloodError::Storage(format!("failed to open quarantine read transaction: {e}"))
        })?;
        let reachable = collect_reachable_blobs_conn(&tx, &self.cas)?;
        let _ = tx.finish();

        let quarantine_dir = self.root.join(BLOOD_DIR).join("quarantine");
        let mut quarantined = 0_usize;

        for (hash, _, _) in &on_disk {
            if reachable.contains(hash) {
                continue;
            }
            if self.cas.get(hash).is_err() {
                let src = self.cas.object_path(hash);
                if !src.is_file() {
                    continue;
                }
                fs::create_dir_all(&quarantine_dir)?;
                let dst = quarantine_dir.join(hash.as_str());
                if fs::rename(&src, &dst).is_err() {
                    fs::copy(&src, &dst)?;
                    fs::remove_file(&src)?;
                }
                quarantined += 1;
            }
        }

        Ok(quarantined)
    }

    /// Runs diagnostic health checks across config, SQLite WAL/FK/integrity, CAS hashes,
    /// and SQLite-to-CAS referential integrity.
    pub fn doctor(&self) -> Result<DoctorReport> {
        let mut checks = Vec::new();

        // 1. Config check
        let config_path = self.root.join(BLOOD_DIR).join(CONFIG_FILE);
        let config_ok = config_path.is_file()
            && fs::read_to_string(&config_path)
                .ok()
                .and_then(|s| serde_json::from_str::<BloodConfig>(&s).ok())
                .is_some();
        checks.push(DoctorCheck {
            name: "config".to_owned(),
            passed: config_ok,
            details: if config_ok {
                "config.json is valid".to_owned()
            } else {
                "config.json missing or invalid".to_owned()
            },
        });

        // 2. SQLite WAL & foreign keys
        let journal_mode: String = self
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .map_err(|e| BloodError::Storage(e.to_string()))?;
        let fk_enabled: i64 = self
            .conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .map_err(|e| BloodError::Storage(e.to_string()))?;
        let wal_ok = journal_mode.eq_ignore_ascii_case("wal") && fk_enabled == 1;
        checks.push(DoctorCheck {
            name: "sqlite_pragmas".to_owned(),
            passed: wal_ok,
            details: format!("journal_mode={journal_mode}, foreign_keys={fk_enabled}"),
        });

        // 3. SQLite integrity & FK check
        let integrity: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| BloodError::Storage(e.to_string()))?;
        let mut fk_stmt = self
            .conn
            .prepare("PRAGMA foreign_key_check")
            .map_err(|e| BloodError::Storage(e.to_string()))?;
        let fk_violations = fk_stmt
            .query_map([], |_| Ok(()))
            .map_err(|e| BloodError::Storage(e.to_string()))?
            .count();
        let db_ok = integrity == "ok" && fk_violations == 0;
        checks.push(DoctorCheck {
            name: "sqlite_integrity".to_owned(),
            passed: db_ok,
            details: format!("integrity_check={integrity}, fk_violations={fk_violations}"),
        });

        // 4. CAS BLAKE3 & framing verification
        let cas_report = self.cas.verify_all()?;
        let cas_ok = cas_report.corrupt_blobs.is_empty();
        checks.push(DoctorCheck {
            name: "cas_integrity".to_owned(),
            passed: cas_ok,
            details: if cas_ok {
                format!("verified {} blob(s)", cas_report.checked_blobs)
            } else {
                format!(
                    "{} corrupt blob(s): {}",
                    cas_report.corrupt_blobs.len(),
                    cas_report.corrupt_blobs.join("; ")
                )
            },
        });

        // 5. Referential integrity (every SQLite-referenced blob exists in CAS)
        let referenced = self.collect_sqlite_blob_refs()?;
        let missing: Vec<String> = referenced
            .iter()
            .filter(|h| !self.cas.exists(h))
            .map(BlobHash::to_string)
            .collect();
        let ref_ok = missing.is_empty();
        checks.push(DoctorCheck {
            name: "referential_integrity".to_owned(),
            passed: ref_ok,
            details: if ref_ok {
                format!("all {} referenced blob(s) present", referenced.len())
            } else {
                format!("{} missing blob(s): {}", missing.len(), missing.join(", "))
            },
        });

        let healthy = checks.iter().all(|c| c.passed);
        Ok(DoctorReport { healthy, checks })
    }

    /// Runs `PRAGMA wal_checkpoint(TRUNCATE)` to flush and truncate the SQLite WAL file.
    pub fn wal_checkpoint(&self) -> Result<WalCheckpointReport> {
        let (busy, log_frames, checkpointed_frames): (i64, i64, i64) = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(|e| BloodError::Storage(e.to_string()))?;
        Ok(WalCheckpointReport {
            busy,
            log_frames,
            checkpointed_frames,
        })
    }

    /// Stores a binary artifact in CAS and records it in the `artifacts` table.
    pub fn put_artifact(
        &mut self,
        step_id: Option<&StepId>,
        kind: &str,
        name: &str,
        data: &[u8],
        metadata_json: Option<&str>,
    ) -> Result<ArtifactRecord> {
        let session = self.active_session()?;
        let (blob_hash, _) = self.cas.put_bytes(data)?;
        let ts = now_ms();
        let id = generate_prefixed_id("art");
        let size = u64::try_from(data.len()).unwrap_or(u64::MAX);

        self.conn
            .execute(
                "INSERT INTO artifacts
                 (id, session_id, step_id, kind, name, blob_hash, size, created_at_ms, metadata_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    &id,
                    session.id.as_str(),
                    step_id.map(StepId::as_str),
                    kind,
                    name,
                    blob_hash.as_str(),
                    i64::try_from(size).unwrap_or(i64::MAX),
                    ts,
                    metadata_json,
                ],
            )
            .map_err(|e| BloodError::Storage(format!("failed to insert artifact: {e}")))?;

        Ok(ArtifactRecord {
            id,
            session_id: session.id,
            step_id: step_id.cloned(),
            kind: kind.to_owned(),
            name: name.to_owned(),
            blob_hash,
            size,
            created_at_ms: ts,
            metadata_json: metadata_json.map(str::to_owned),
        })
    }

    /// Lists artifacts in the active session, optionally filtered by `kind`.
    pub fn list_artifacts(&self, kind: Option<&str>) -> Result<Vec<ArtifactRecord>> {
        let session = self.active_session()?;
        let mut records = Vec::new();
        if let Some(k) = kind {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT id, session_id, step_id, kind, name, blob_hash, size, created_at_ms, metadata_json
                     FROM artifacts
                     WHERE session_id = ?1 AND kind = ?2
                     ORDER BY created_at_ms ASC, rowid ASC",
                )
                .map_err(|e| BloodError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map(params![session.id.as_str(), k], row_to_artifact)
                .map_err(|e| BloodError::Storage(e.to_string()))?;
            for row in rows {
                records.push(row.map_err(|e| BloodError::Storage(e.to_string()))?);
            }
        } else {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT id, session_id, step_id, kind, name, blob_hash, size, created_at_ms, metadata_json
                     FROM artifacts
                     WHERE session_id = ?1
                     ORDER BY created_at_ms ASC, rowid ASC",
                )
                .map_err(|e| BloodError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map(params![session.id.as_str()], row_to_artifact)
                .map_err(|e| BloodError::Storage(e.to_string()))?;
            for row in rows {
                records.push(row.map_err(|e| BloodError::Storage(e.to_string()))?);
            }
        }
        Ok(records)
    }

    /// Reads raw artifact bytes from CAS by blob hash.
    pub fn get_artifact_bytes(&self, blob_hash: &BlobHash) -> Result<Vec<u8>> {
        self.cas.get_bytes(blob_hash)
    }

    // ---- Internal helpers ----

    fn get_branch_by_id(&self, branch_id: &BranchId) -> Result<Branch> {
        self.conn
            .query_row(
                "SELECT id, session_id, name, head_step_id, base_step_id, created_at_ms
                 FROM branches WHERE id = ?1",
                params![branch_id.as_str()],
                row_to_branch,
            )
            .optional()
            .map_err(|e| BloodError::Storage(e.to_string()))?
            .ok_or_else(|| BloodError::NotFound {
                entity: "branch",
                id: branch_id.to_string(),
            })
    }

    fn get_branch_by_name(&self, name: &str) -> Result<Branch> {
        let session = self.active_session()?;
        self.conn
            .query_row(
                "SELECT id, session_id, name, head_step_id, base_step_id, created_at_ms
                 FROM branches WHERE session_id = ?1 AND name = ?2",
                params![session.id.as_str(), name],
                row_to_branch,
            )
            .optional()
            .map_err(|e| BloodError::Storage(e.to_string()))?
            .ok_or_else(|| BloodError::NotFound {
                entity: "branch",
                id: name.to_owned(),
            })
    }

    /// Resolves the tree manifest [`BlobHash`] associated with `step_id`, walking ancestor steps
    /// if `step_id` itself is a non-snapshot step (e.g., `VerifyResult` or `LlmResponse`).
    pub fn resolve_tree_blob_for_step(&self, step_id: &StepId) -> Result<Option<BlobHash>> {
        let mut visited = HashSet::new();
        let mut current = Some(step_id.clone());
        while let Some(id) = current {
            if !visited.insert(id.clone()) {
                break;
            }
            let step = self.get_step(&id)?;
            if let Some(tree_hash) = step.tree_blob {
                return Ok(Some(tree_hash));
            }
            current = step.parent_step_id;
        }
        Ok(None)
    }

    /// Resolves and loads the `TreeManifest` associated with `step_id` (walking ancestor steps if needed).
    pub fn load_manifest_for_step(&self, step_id: &StepId) -> Result<Option<TreeManifest>> {
        let Some(tree_hash) = self.resolve_tree_blob_for_step(step_id)? else {
            return Ok(None);
        };
        Ok(Some(self.cas.get_manifest(&tree_hash)?))
    }

    fn find_latest_provenance_step(
        &self,
        norm_path: &str,
        start_step: &StepId,
    ) -> Result<Option<StepId>> {
        // Single SQLite recursive CTE that follows `StepKind::Rewind`'s `target_step_id`
        // so `blame()` after a `rewind()` never attributes lines to rewound-away steps.
        let found: Option<String> = self
            .conn
            .query_row(
                "WITH RECURSIVE lineage(step_id, depth) AS (
                     SELECT ?1, 0
                     UNION ALL
                     SELECT
                         CASE
                             WHEN s.kind = 'rewind'
                                  AND json_valid(s.metadata_json)
                                  AND json_extract(s.metadata_json, '$.target_step_id') IS NOT NULL
                             THEN json_extract(s.metadata_json, '$.target_step_id')
                             ELSE s.parent_step_id
                         END,
                         l.depth + 1
                     FROM lineage l
                     JOIN steps s ON s.id = l.step_id
                     WHERE l.depth < 10000
                       AND (
                           (s.kind = 'rewind'
                            AND json_valid(s.metadata_json)
                            AND json_extract(s.metadata_json, '$.target_step_id') IS NOT NULL)
                           OR s.parent_step_id IS NOT NULL
                       )
                 )
                 SELECT l.step_id
                 FROM lineage l
                 WHERE EXISTS (
                     SELECT 1 FROM line_provenance lp
                     WHERE lp.step_id = l.step_id AND lp.path = ?2
                 )
                 ORDER BY l.depth ASC
                 LIMIT 1",
                params![start_step.as_str(), norm_path],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| {
                BloodError::Storage(format!("failed to query line provenance lineage: {e}"))
            })?;

        found.map(StepId::new).transpose()
    }

    fn load_latest_line_origins(
        &self,
        norm_path: &str,
        head_step: &StepId,
    ) -> Result<HashMap<u32, StepId>> {
        let Some(prov_step) = self.find_latest_provenance_step(norm_path, head_step)? else {
            return Ok(HashMap::new());
        };
        let mut stmt = self
            .conn
            .prepare(
                "SELECT line_number, origin_step_id
                 FROM line_provenance WHERE step_id = ?1 AND path = ?2",
            )
            .map_err(|e| BloodError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![prov_step.as_str(), norm_path], |row| {
                let line: i64 = row.get(0)?;
                let origin: String = row.get(1)?;
                Ok((line, origin))
            })
            .map_err(|e| BloodError::Storage(e.to_string()))?;

        let mut map = HashMap::new();
        for row in rows {
            let (line, origin) = row.map_err(|e| BloodError::Storage(e.to_string()))?;
            if let Ok(line_u32) = u32::try_from(line) {
                map.insert(line_u32, StepId::new(origin)?);
            }
        }
        Ok(map)
    }

    fn scan_working_manifest_readonly(&self) -> Result<TreeManifest> {
        let paths = scan_workspace(&self.root, &self.config)?;
        let mut entries = BTreeMap::new();
        for rel_path in paths {
            let norm = normalize_rel_path(&rel_path)?;
            let full = self.root.join(&norm);
            let meta = match fs::symlink_metadata(&full) {
                Ok(m) => m,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(BloodError::Io(e)),
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let size = meta.len();
            if usize::try_from(size).unwrap_or(usize::MAX) > self.config.max_blob_bytes {
                // Skip oversized files consistently with `capture_snapshot`.
                continue;
            }
            let mut file = match File::open(&full) {
                Ok(f) => f,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(BloodError::Io(e)),
            };
            let mut hasher = blake3::Hasher::new();
            hasher.update_reader(&mut file)?;
            let blob_hash = BlobHash::parse(hasher.finalize().to_hex().to_string())?;
            let (mode, executable) = read_permissions(&meta);
            entries.insert(
                norm.clone(),
                FileEntry {
                    path: norm,
                    blob_hash,
                    size,
                    mode,
                    executable,
                },
            );
        }
        Ok(TreeManifest {
            version: TreeManifest::CURRENT_VERSION,
            entries,
        })
    }

    fn collect_sqlite_blob_refs(&self) -> Result<HashSet<BlobHash>> {
        collect_sqlite_blob_refs_conn(&self.conn)
    }
}

fn active_session_conn(conn: &Connection) -> Result<Session> {
    conn.query_row(
        "SELECT id, name, created_at_ms, updated_at_ms, active_branch, metadata_json
         FROM sessions ORDER BY updated_at_ms DESC LIMIT 1",
        [],
        row_to_session,
    )
    .map_err(|e| BloodError::Storage(format!("failed to load active session: {e}")))
}

fn get_branch_by_id_conn(conn: &Connection, branch_id: &BranchId) -> Result<Branch> {
    conn.query_row(
        "SELECT id, session_id, name, head_step_id, base_step_id, created_at_ms
         FROM branches WHERE id = ?1",
        params![branch_id.as_str()],
        row_to_branch,
    )
    .optional()
    .map_err(|e| BloodError::Storage(e.to_string()))?
    .ok_or_else(|| BloodError::NotFound {
        entity: "branch",
        id: branch_id.to_string(),
    })
}

fn get_step_conn(conn: &Connection, step_id: &StepId) -> Result<Step> {
    conn.query_row(
        "SELECT id, session_id, branch_id, parent_step_id, seq, kind, timestamp_ms,
                summary, payload_blob, tree_blob, metadata_json
         FROM steps WHERE id = ?1",
        params![step_id.as_str()],
        row_to_step,
    )
    .optional()
    .map_err(|e| BloodError::Storage(e.to_string()))?
    .ok_or_else(|| BloodError::NotFound {
        entity: "step",
        id: step_id.to_string(),
    })
}

fn next_seq_conn(conn: &Connection, session_id: &SessionId) -> Result<i64> {
    let max_seq: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM steps WHERE session_id = ?1",
            params![session_id.as_str()],
            |r| r.get(0),
        )
        .map_err(|e| BloodError::Storage(e.to_string()))?;
    Ok(max_seq + 1)
}

fn collect_sqlite_blob_refs_conn(conn: &Connection) -> Result<HashSet<BlobHash>> {
    let queries = [
        "SELECT payload_blob FROM steps WHERE payload_blob IS NOT NULL",
        "SELECT tree_blob FROM steps WHERE tree_blob IS NOT NULL",
        "SELECT blob_hash FROM file_snapshots WHERE blob_hash != ''",
        "SELECT blob_hash FROM artifacts WHERE blob_hash != ''",
    ];
    let mut refs = HashSet::new();
    for sql in queries {
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| BloodError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| BloodError::Storage(e.to_string()))?;
        for row in rows {
            let raw = row.map_err(|e| BloodError::Storage(e.to_string()))?;
            if let Ok(hash) = BlobHash::parse(raw) {
                refs.insert(hash);
            }
        }
    }
    Ok(refs)
}

fn collect_reachable_blobs_conn(conn: &Connection, cas: &CasStore) -> Result<HashSet<BlobHash>> {
    let mut reachable = collect_sqlite_blob_refs_conn(conn)?;

    // Mark every file blob referenced inside any reachable TreeManifest, propagating errors
    // instead of silently swallowing corrupt/missing manifests during GC.
    let mut stmt = conn
        .prepare("SELECT DISTINCT tree_blob FROM steps WHERE tree_blob IS NOT NULL")
        .map_err(|e| BloodError::Storage(e.to_string()))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| BloodError::Storage(e.to_string()))?;

    for row in rows {
        let raw = row.map_err(|e| BloodError::Storage(e.to_string()))?;
        let tree_hash = BlobHash::parse(raw)?;
        let manifest = cas.get_manifest(&tree_hash)?;
        for entry in manifest.entries.values() {
            reachable.insert(entry.blob_hash.clone());
        }
    }

    Ok(reachable)
}

const MAX_LINE_PROVENANCE_BYTES: usize = 1024 * 1024;
const MAX_LINE_PROVENANCE_LINES: usize = 20_000;

fn should_skip_line_provenance_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".min.js") || lower.ends_with(".min.css") {
        return true;
    }
    let file_name = Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel_path);
    matches!(
        file_name,
        "Cargo.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "poetry.lock"
            | "go.sum"
    )
}

fn validate_manifest_paths(manifest: &TreeManifest, label: &str) -> Result<()> {
    for rel_path in manifest.entries.keys() {
        let norm = normalize_rel_path(Path::new(rel_path))?;
        if norm != *rel_path {
            return Err(BloodError::InvalidPath(format!(
                "non-canonical path in {label}: '{rel_path}'"
            )));
        }
        if crate::snapshot::is_internal_excluded(Path::new(rel_path)) {
            return Err(BloodError::InvalidPath(format!(
                "forbidden internal path in {label}: '{rel_path}'"
            )));
        }
    }
    Ok(())
}

fn entry_needs_write(
    root: &Path,
    rel_path: &str,
    working_manifest: &TreeManifest,
    target_entry: &FileEntry,
) -> bool {
    let dest = root.join(rel_path);
    let dest_meta = fs::symlink_metadata(&dest).ok();
    let dest_is_symlink_or_dir = dest_meta
        .as_ref()
        .is_some_and(|m| m.file_type().is_symlink() || m.file_type().is_dir());

    dest_is_symlink_or_dir
        || match working_manifest.entries.get(rel_path) {
            Some(work_entry) => {
                work_entry.blob_hash != target_entry.blob_hash
                    || work_entry.mode != target_entry.mode
                    || work_entry.executable != target_entry.executable
            }
            None => true,
        }
}

/// Pre-verifies and loads into memory ONLY the subset of `target_manifest` entries that
/// actually need writing, avoiding OOM on large monorepos.
fn load_blobs_needing_write(
    root: &Path,
    cas: &CasStore,
    working_manifest: &TreeManifest,
    target_manifest: &TreeManifest,
) -> Result<HashMap<String, Vec<u8>>> {
    let mut verified_blobs = HashMap::new();
    for (rel_path, target_entry) in &target_manifest.entries {
        if entry_needs_write(root, rel_path, working_manifest, target_entry) {
            let bytes = cas.get_bytes(&target_entry.blob_hash)?;
            verified_blobs.insert(rel_path.clone(), bytes);
        }
    }
    Ok(verified_blobs)
}

fn has_ancestor_file_in_manifest(path: &str, manifest: &TreeManifest) -> bool {
    let mut pos = 0;
    while let Some(idx) = path[pos..].find('/') {
        let prefix = &path[..pos + idx];
        if manifest.entries.contains_key(prefix) {
            return true;
        }
        pos += idx + 1;
    }
    false
}

fn is_ancestor_dir_in_manifest(path: &str, manifest: &TreeManifest) -> bool {
    let prefix = format!("{path}/");
    manifest
        .entries
        .range(prefix.clone()..)
        .next()
        .is_some_and(|(k, _)| k.starts_with(&prefix))
}

fn compute_rewind_conflicts(
    root: &Path,
    head_manifest: Option<&TreeManifest>,
    working_manifest: &TreeManifest,
    target_manifest: &TreeManifest,
) -> Vec<String> {
    let dirty_changes = compute_tree_changes(head_manifest, working_manifest);
    let mut conflicting_set: HashSet<String> = HashSet::new();
    for change in &dirty_changes {
        let work_state = working_manifest
            .entries
            .get(&change.path)
            .map(|e| (&e.blob_hash, e.mode));
        let target_state = target_manifest
            .entries
            .get(&change.path)
            .map(|e| (&e.blob_hash, e.mode));

        let conflicts = match change.kind {
            FileChangeKind::Modified | FileChangeKind::Deleted => work_state != target_state,
            FileChangeKind::Added => {
                (target_state.is_some() && work_state != target_state)
                    || has_ancestor_file_in_manifest(&change.path, target_manifest)
                    || is_ancestor_dir_in_manifest(&change.path, target_manifest)
            }
        };
        if conflicts {
            conflicting_set.insert(change.path.clone());
        }
    }

    // Also protect untracked / .gitignore'd files and directories on disk that are not in
    // `working_manifest` (because they are ignored or empty directories) from being silently
    // overwritten or deleted by `RewindMode::Safe`.
    for (rel_path, target_entry) in &target_manifest.entries {
        let in_head = head_manifest.is_some_and(|h| h.entries.contains_key(rel_path));
        if !in_head {
            let dest = root.join(rel_path);
            if let Ok(meta) = fs::symlink_metadata(&dest) {
                let ft = meta.file_type();
                if ft.is_dir() {
                    // Only conflict if the directory is untracked or contains untracked/ignored
                    // files not accounted for by `head_manifest` (allowing clean tracked dir->file swaps).
                    if dir_has_untracked_contents(root, rel_path, head_manifest) {
                        conflicting_set.insert(rel_path.clone());
                    }
                } else if ft.is_file() || ft.is_symlink() {
                    let matches_target = working_manifest
                        .entries
                        .get(rel_path)
                        .is_some_and(|w| w.blob_hash == target_entry.blob_hash);
                    if !matches_target {
                        conflicting_set.insert(rel_path.clone());
                    }
                }
            }
        }

        // Check if any ancestor path of `rel_path` is an untracked/ignored file on disk.
        let mut cur = root.to_path_buf();
        let mut anc_rel = String::new();
        let parts: Vec<&str> = rel_path.split('/').collect();
        for part in parts.iter().take(parts.len().saturating_sub(1)) {
            cur.push(part);
            if !anc_rel.is_empty() {
                anc_rel.push('/');
            }
            anc_rel.push_str(part);
            if !head_manifest.is_some_and(|h| h.entries.contains_key(&anc_rel))
                && let Ok(meta) = fs::symlink_metadata(&cur)
                && !meta.file_type().is_dir()
            {
                conflicting_set.insert(anc_rel.clone());
            }
        }
    }

    let mut conflicting_paths: Vec<String> = conflicting_set.into_iter().collect();
    conflicting_paths.sort();
    conflicting_paths
}

/// Returns `true` if `root.join(rel_dir)` is not backed by any tracked entry in `head_manifest`
/// or contains any file/symlink on disk that is not present in `head_manifest` (e.g. ignored or
/// untracked files).
fn dir_has_untracked_contents(
    root: &Path,
    rel_dir: &str,
    head_manifest: Option<&TreeManifest>,
) -> bool {
    let Some(head) = head_manifest else {
        return true;
    };
    if !is_ancestor_dir_in_manifest(rel_dir, head) {
        return true;
    }
    let mut stack = vec![(root.join(rel_dir), rel_dir.to_owned())];
    while let Some((abs, rel)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&abs) else {
            return true;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return true;
            };
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                return true;
            };
            let child_rel = format!("{rel}/{name_str}");
            let child_abs = entry.path();
            let Ok(meta) = fs::symlink_metadata(&child_abs) else {
                return true;
            };
            if meta.file_type().is_dir() {
                if !is_ancestor_dir_in_manifest(&child_rel, head) {
                    return true;
                }
                stack.push((child_abs, child_rel));
            } else if !head.entries.contains_key(&child_rel) {
                return true;
            }
        }
    }
    false
}

/// Walks every ancestor component of `rel_path` inside `root` using `symlink_metadata`,
/// rejecting any symlink ancestor so we never traverse outside `root`.
fn verify_no_symlink_ancestors(root: &Path, rel_path: &str) -> Result<()> {
    let mut cur = root.to_path_buf();
    let parts: Vec<&str> = rel_path.split('/').collect();
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        cur.push(part);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(BloodError::InvalidPath(format!(
                "refusing to traverse symlink ancestor '{}'",
                cur.display()
            )));
        }
    }
    Ok(())
}

/// Ensures parent directories for `rel_path` exist under `root`, rejecting/unlinking symlinks
/// and removing conflicting regular files in place of directories (file->dir swaps).
fn ensure_safe_parent_dirs(root: &Path, rel_path: &str) -> Result<()> {
    let mut cur = root.to_path_buf();
    let parts: Vec<&str> = rel_path.split('/').collect();
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    // Unlink symlink so we never follow it outside workspace root.
                    fs::remove_file(&cur)?;
                    fs::create_dir(&cur)?;
                } else if !ft.is_dir() {
                    // File->dir swap: remove conflicting regular file and create dir.
                    fs::remove_file(&cur)?;
                    fs::create_dir(&cur)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
            }
            Err(e) => return Err(BloodError::Io(e)),
        }
    }
    Ok(())
}

/// Safely synchronizes the working tree under `root` to `target_manifest`.
/// Removes obsolete tracked files/dirs first, handles file<->directory swaps,
/// and never follows symlinks outside `root`.
fn sync_working_tree_to_manifest(
    root: &Path,
    head_manifest: Option<&TreeManifest>,
    working_manifest: &TreeManifest,
    target_manifest: &TreeManifest,
    verified_blobs: &HashMap<String, Vec<u8>>,
) -> Result<(usize, usize)> {
    // 1. Remove obsolete tracked files from HEAD that are absent in target_manifest FIRST,
    // so file<->dir swaps don't collide when creating target files/directories.
    let mut removed_files = 0_usize;
    if let Some(head_m) = head_manifest {
        for rel_path in head_m.entries.keys() {
            if !target_manifest.entries.contains_key(rel_path) {
                verify_no_symlink_ancestors(root, rel_path)?;
                let full = root.join(rel_path);
                if let Ok(meta) = fs::symlink_metadata(&full) {
                    let ft = meta.file_type();
                    if ft.is_file() || ft.is_symlink() {
                        fs::remove_file(&full)?;
                        prune_empty_parents(&full, root);
                        removed_files += 1;
                    }
                }
            }
        }
    }

    // 2. Write target manifest entries, handling symlink targets, read-only files, and dir->file swaps safely.
    let mut restored_files = 0_usize;
    for (rel_path, target_entry) in &target_manifest.entries {
        if entry_needs_write(root, rel_path, working_manifest, target_entry) {
            let dest = root.join(rel_path);
            ensure_safe_parent_dirs(root, rel_path)?;
            if let Ok(meta) = fs::symlink_metadata(&dest) {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    fs::remove_file(&dest)?;
                } else if ft.is_dir() {
                    fs::remove_dir_all(&dest)?;
                } else if ft.is_file() && meta.permissions().readonly() {
                    // Remove read-only (e.g. `0o444`) files before overwriting so rewinding over
                    // read-only fixtures/Go module caches does not fail with `PermissionDenied`.
                    fs::remove_file(&dest)?;
                }
            }
            let bytes = verified_blobs
                .get(rel_path)
                .ok_or_else(|| BloodError::NotFound {
                    entity: "pre-verified blob",
                    id: target_entry.blob_hash.to_string(),
                })?;
            fs::write(&dest, bytes)?;
            apply_file_permissions(&dest, target_entry.mode, target_entry.executable)?;
            restored_files += 1;
        }
    }

    Ok((restored_files, removed_files))
}

fn insert_step_tx(tx: &rusqlite::Transaction<'_>, step: &Step) -> Result<()> {
    tx.execute(
        "INSERT INTO steps
         (id, session_id, branch_id, parent_step_id, seq, kind, timestamp_ms,
          summary, payload_blob, tree_blob, metadata_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            step.id.as_str(),
            step.session_id.as_str(),
            step.branch_id.as_str(),
            step.parent_step_id.as_ref().map(StepId::as_str),
            step.seq,
            step.kind.as_str(),
            step.timestamp_ms,
            &step.summary,
            step.payload_blob.as_ref().map(BlobHash::as_str),
            step.tree_blob.as_ref().map(BlobHash::as_str),
            step.metadata_json.as_deref(),
        ],
    )
    .map_err(|e| BloodError::Storage(format!("failed to insert step: {e}")))?;
    Ok(())
}

fn update_branch_head_tx(
    tx: &rusqlite::Transaction<'_>,
    branch_id: &BranchId,
    head_step_id: &StepId,
    session_id: &SessionId,
    ts: i64,
) -> Result<()> {
    tx.execute(
        "UPDATE branches SET head_step_id = ?1 WHERE id = ?2",
        params![head_step_id.as_str(), branch_id.as_str()],
    )
    .map_err(|e| BloodError::Storage(format!("failed to update branch head: {e}")))?;
    tx.execute(
        "UPDATE sessions SET updated_at_ms = ?1 WHERE id = ?2",
        params![ts, session_id.as_str()],
    )
    .map_err(|e| BloodError::Storage(format!("failed to update session timestamp: {e}")))?;
    Ok(())
}

fn row_to_artifact(row: &rusqlite::Row<'_>) -> rusqlite::Result<ArtifactRecord> {
    let id: String = row.get(0)?;
    let session_str: String = row.get(1)?;
    let step_str: Option<String> = row.get(2)?;
    let kind: String = row.get(3)?;
    let name: String = row.get(4)?;
    let blob_str: String = row.get(5)?;
    let size: i64 = row.get(6)?;
    let created_at_ms: i64 = row.get(7)?;
    let metadata_json: Option<String> = row.get(8)?;

    let session_id = SessionId::new(session_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let step_id = step_str.map(StepId::new).transpose().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let blob_hash = BlobHash::parse(blob_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(ArtifactRecord {
        id,
        session_id,
        step_id,
        kind,
        name,
        blob_hash,
        size: u64::try_from(size).unwrap_or(0),
        created_at_ms,
        metadata_json,
    })
}

fn row_to_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<Session> {
    let id_str: String = row.get(0)?;
    let name: Option<String> = row.get(1)?;
    let created_at_ms: i64 = row.get(2)?;
    let updated_at_ms: i64 = row.get(3)?;
    let branch_str: String = row.get(4)?;
    let metadata_json: Option<String> = row.get(5)?;
    let id = SessionId::new(id_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let active_branch = BranchId::new(branch_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
    })?;
    Ok(Session {
        id,
        name,
        created_at_ms,
        updated_at_ms,
        active_branch,
        metadata_json,
    })
}

fn row_to_branch(row: &rusqlite::Row<'_>) -> rusqlite::Result<Branch> {
    let id_str: String = row.get(0)?;
    let session_str: String = row.get(1)?;
    let name: String = row.get(2)?;
    let head_str: Option<String> = row.get(3)?;
    let base_str: Option<String> = row.get(4)?;
    let created_at_ms: i64 = row.get(5)?;

    let id = BranchId::new(id_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let session_id = SessionId::new(session_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let head_step_id = head_str.map(StepId::new).transpose().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let base_step_id = base_str.map(StepId::new).transpose().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(Branch {
        id,
        session_id,
        name,
        head_step_id,
        base_step_id,
        created_at_ms,
    })
}

fn row_to_step(row: &rusqlite::Row<'_>) -> rusqlite::Result<Step> {
    let id_str: String = row.get(0)?;
    let session_str: String = row.get(1)?;
    let branch_str: String = row.get(2)?;
    let parent_str: Option<String> = row.get(3)?;
    let seq: i64 = row.get(4)?;
    let kind_str: String = row.get(5)?;
    let timestamp_ms: i64 = row.get(6)?;
    let summary: String = row.get(7)?;
    let payload_str: Option<String> = row.get(8)?;
    let tree_str: Option<String> = row.get(9)?;
    let metadata_json: Option<String> = row.get(10)?;

    let id = StepId::new(id_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let session_id = SessionId::new(session_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let branch_id = BranchId::new(branch_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let parent_step_id = parent_str.map(StepId::new).transpose().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let kind = StepKind::from_str(&kind_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let payload_blob = payload_str.map(BlobHash::parse).transpose().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let tree_blob = tree_str.map(BlobHash::parse).transpose().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(9, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(Step {
        id,
        session_id,
        branch_id,
        parent_step_id,
        seq,
        kind,
        timestamp_ms,
        summary,
        payload_blob,
        tree_blob,
        metadata_json,
    })
}

#[cfg(unix)]
fn read_permissions(meta: &fs::Metadata) -> (u32, bool) {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    (mode, (mode & 0o111) != 0)
}

#[cfg(not(unix))]
fn read_permissions(_meta: &fs::Metadata) -> (u32, bool) {
    (0o644, false)
}

#[cfg(unix)]
fn apply_file_permissions(path: &Path, mode: u32, executable: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let effective = if mode == 0 {
        if executable { 0o755 } else { 0o644 }
    } else {
        mode
    } & 0o777;
    fs::set_permissions(path, fs::Permissions::from_mode(effective))?;
    Ok(())
}

#[cfg(not(unix))]
fn apply_file_permissions(_path: &Path, _mode: u32, _executable: bool) -> Result<()> {
    Ok(())
}

fn prune_empty_parents(removed_file: &Path, root: &Path) {
    let mut current = removed_file.parent();
    while let Some(dir) = current {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        current = dir.parent();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blood_core::ExitCode;
    use tempfile::tempdir;

    #[test]
    fn conflict_safe_rewind_stash_and_force() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        fs::write(root.join("app.rs"), "fn main() { println!(\"v1\"); }\n")?;

        let mut store = BloodStore::init(root, Some("rewind-test"))?;
        let step1 = store
            .active_branch()?
            .head_step_id
            .ok_or_else(|| BloodError::Storage("missing initial step".to_owned()))?;

        fs::write(root.join("app.rs"), "fn main() { println!(\"v2\"); }\n")?;
        let (step2, _) = store.snapshot_working_tree("update to v2", StepKind::FsSnapshot, None)?;
        assert_ne!(step1, step2.id);

        // Uncommitted dirty edit conflicting with step1
        fs::write(root.join("app.rs"), "fn main() { println!(\"dirty\"); }\n")?;

        // 1. Safe mode must fail with RewindConflict (exit code 5)
        let err = store.rewind(&step1, RewindMode::Safe);
        match err {
            Err(BloodError::RewindConflict {
                target_step,
                conflicting_paths,
            }) => {
                assert_eq!(target_step, step1);
                assert_eq!(conflicting_paths, vec!["app.rs".to_owned()]);
                assert_eq!(
                    BloodError::RewindConflict {
                        target_step,
                        conflicting_paths,
                    }
                    .exit_code(),
                    ExitCode::REWIND_CONFLICT
                );
            }
            other => {
                return Err(BloodError::Storage(format!(
                    "expected RewindConflict, got {other:?}"
                )));
            }
        }
        assert_eq!(
            fs::read_to_string(root.join("app.rs"))?,
            "fn main() { println!(\"dirty\"); }\n"
        );

        // 2. Stash mode saves dirty state and restores step1
        let stash_res = store.rewind(&step1, RewindMode::Stash)?;
        assert!(stash_res.stashed_step_id.is_some());
        assert_eq!(
            fs::read_to_string(root.join("app.rs"))?,
            "fn main() { println!(\"v1\"); }\n"
        );

        // 3. Force mode overwrites dirty state without stashing
        fs::write(root.join("app.rs"), "fn main() { println!(\"dirty2\"); }\n")?;
        let force_res = store.rewind(&step2.id, RewindMode::Force)?;
        assert!(force_res.stashed_step_id.is_none());
        assert_eq!(
            fs::read_to_string(root.join("app.rs"))?,
            "fn main() { println!(\"v2\"); }\n"
        );
        Ok(())
    }

    #[test]
    fn cow_fork_does_not_duplicate_blobs() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        fs::write(root.join("data.txt"), "immutable content")?;

        let mut store = BloodStore::init(root, Some("fork-test"))?;
        let blobs_before = store.cas().list_all_hashes()?.len();

        let forked = store.fork("experiment", None, true)?;
        assert_eq!(forked.name, "experiment");
        assert_eq!(store.active_branch()?.id, forked.id);

        let blobs_after = store.cas().list_all_hashes()?.len();
        assert_eq!(blobs_before, blobs_after);
        Ok(())
    }

    #[test]
    fn blame_tracks_line_provenance_across_steps() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        fs::write(root.join("lib.rs"), "line1\nline2\nline3\n")?;

        let mut store = BloodStore::init(root, Some("blame-test"))?;
        let step1 = store
            .active_branch()?
            .head_step_id
            .ok_or_else(|| BloodError::Storage("missing step1".to_owned()))?;

        fs::write(root.join("lib.rs"), "line1\nline2_edited\nline3\nline4\n")?;
        let (step2, _) =
            store.snapshot_working_tree("edit line2 and add line4", StepKind::FsSnapshot, None)?;

        let blame = store.blame("lib.rs", None)?;
        assert_eq!(blame.len(), 4);
        assert_eq!(blame[0].step_id, step1);
        assert_eq!(blame[0].content_preview, "line1");
        assert_eq!(blame[1].step_id, step2.id);
        assert_eq!(blame[1].content_preview, "line2_edited");
        assert_eq!(blame[2].step_id, step1);
        assert_eq!(blame[2].content_preview, "line3");
        assert_eq!(blame[3].step_id, step2.id);
        assert_eq!(blame[3].content_preview, "line4");
        Ok(())
    }

    #[test]
    fn gc_and_doctor_verify_reachability_and_corruption() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        fs::write(root.join("hello.txt"), "hello world")?;

        let store = BloodStore::init(root, Some("gc-doctor-test"))?;

        // Inject an unreferenced orphan blob into CAS
        let (orphan_hash, _) = store.cas().put_bytes(b"orphan-blob-data")?;
        assert!(store.cas().exists(&orphan_hash));

        // Dry run with 0s grace detects fresh orphan without deleting it
        let dry = store.gc_with_grace(true, 0)?;
        assert_eq!(dry.unreachable_blobs, 1);
        assert_eq!(dry.deleted_blobs, 0);
        assert!(store.cas().exists(&orphan_hash));

        // Real GC with 0s grace removes orphan
        let real = store.gc_with_grace(false, 0)?;
        assert_eq!(real.unreachable_blobs, 1);
        assert_eq!(real.deleted_blobs, 1);
        assert!(!store.cas().exists(&orphan_hash));

        // Doctor reports healthy workspace
        let report = store.doctor()?;
        assert!(report.healthy);

        // Corrupt a referenced blob and verify doctor catches it
        let all_blobs = store.cas().list_all_hashes()?;
        let (first_hash, _) = all_blobs
            .first()
            .ok_or_else(|| BloodError::Storage("expected at least one blob".to_owned()))?;
        fs::write(store.cas().object_path(first_hash), b"\x00corrupted")?;

        let bad_report = store.doctor()?;
        assert!(!bad_report.healthy);
        Ok(())
    }

    #[test]
    fn rewind_removes_added_files_and_prunes_empty_dirs() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        fs::write(root.join("keep.txt"), "keep")?;

        let mut store = BloodStore::init(root, None)?;
        let step1 = store
            .active_branch()?
            .head_step_id
            .ok_or_else(|| BloodError::Storage("missing step1".to_owned()))?;

        fs::create_dir_all(root.join("nested/sub"))?;
        fs::write(root.join("nested/sub/extra.txt"), "extra")?;
        let _ = store.snapshot_working_tree("add nested file", StepKind::FsSnapshot, None)?;
        assert!(root.join("nested/sub/extra.txt").is_file());

        let res = store.rewind(&step1, RewindMode::Safe)?;
        assert_eq!(res.removed_files, 1);
        assert!(!root.join("nested/sub/extra.txt").exists());
        assert!(!root.join("nested").exists());
        assert!(root.join("keep.txt").is_file());
        Ok(())
    }

    #[test]
    fn record_step_payload_and_branch_divergence() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        fs::write(root.join("f.txt"), "base")?;

        let mut store = BloodStore::init(root, Some("branch-test"))?;
        let base_step = store
            .active_branch()?
            .head_step_id
            .ok_or_else(|| BloodError::Storage("missing base step".to_owned()))?;

        let tool_step = store.record_step(
            StepKind::ToolCall,
            "run cargo check",
            Some(br#"{"cmd":"cargo check"}"#),
            Some(r#"{"tool":"exec"}"#),
        )?;
        let details = store.show(&tool_step.id)?;
        assert_eq!(
            details.payload_preview.as_deref(),
            Some(r#"{"cmd":"cargo check"}"#)
        );

        // Fork from base_step and advance independently
        let _ = store.fork("alt", Some(&base_step), true)?;
        fs::write(root.join("f.txt"), "alt-branch")?;
        let (alt_step, _) = store.snapshot_working_tree("alt edit", StepKind::FsSnapshot, None)?;

        let main_log = store.log(Some("main"), None)?;
        let alt_log = store.log(Some("alt"), None)?;
        assert_eq!(main_log.len(), 2);
        assert_eq!(main_log[0].id, tool_step.id);
        assert_eq!(alt_log.len(), 2);
        assert_eq!(alt_log[0].id, alt_step.id);
        assert_eq!(alt_log[1].id, base_step);

        // GC must keep payload blob of main branch
        let gc = store.gc(false)?;
        assert_eq!(gc.deleted_blobs, 0);
        assert!(store.doctor()?.healthy);
        Ok(())
    }

    #[test]
    fn validate_manifest_paths_rejects_git_and_blood_paths() {
        for forbidden in [".git", ".git/config", ".blood", ".blood/blood.db"] {
            let mut manifest = TreeManifest {
                version: 1,
                entries: BTreeMap::new(),
            };
            manifest.entries.insert(
                forbidden.to_owned(),
                FileEntry {
                    path: forbidden.to_owned(),
                    blob_hash: BlobHash::hash_bytes(b"x"),
                    size: 1,
                    mode: 0o644,
                    executable: false,
                },
            );
            let res = validate_manifest_paths(&manifest, "test");
            assert!(
                res.is_err(),
                "expected validate_manifest_paths to reject {forbidden}"
            );
        }
    }

    #[test]
    fn safe_rewind_preserves_ignored_file_colliding_with_target() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        fs::write(root.join("keep.txt"), "v1")?;
        fs::write(root.join("target.local"), "tracked-at-step1")?;

        let mut store = BloodStore::init(root, None)?;
        let step1 = store
            .active_branch()?
            .head_step_id
            .ok_or_else(|| BloodError::Storage("missing step1".to_owned()))?;

        // Ignore *.local and remove target.local from tracked manifest at step2.
        fs::write(root.join(".gitignore"), "*.local\n")?;
        fs::remove_file(root.join("target.local"))?;
        let _ = store.snapshot_working_tree("ignore local files", StepKind::FsSnapshot, None)?;

        // User creates an ignored local file at the same path.
        fs::write(root.join("target.local"), "user-ignored-data")?;

        let err = store.rewind(&step1, RewindMode::Safe);
        assert!(
            matches!(err, Err(BloodError::RewindConflict { .. })),
            "expected RewindConflict for colliding ignored file, got {err:?}"
        );
        assert_eq!(
            fs::read_to_string(root.join("target.local"))?,
            "user-ignored-data",
            "safe rewind must not overwrite ignored file on disk"
        );
        Ok(())
    }
}

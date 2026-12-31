//! Persistent storage kernel for `blood`:
//! - SQLite WAL `STRICT` 6-table schema + migrations
//! - BLAKE3 + zstd Content-Addressed Store (CAS) with 1-byte framing headers
//! - `ignore` + `notify` dirty-path filesystem snapshotter
//! - Conflict-safe `rewind` (`Safe`, `Stash`, `Force`)
//! - O(1) Copy-on-Write `fork`
//! - `similar`-backed `blame` and `line_provenance`
//! - Mark-and-sweep `gc` and workspace `doctor`

pub mod blame;
pub mod cas;
pub mod schema;
pub mod snapshot;
pub mod workspace;

pub use cas::{BlobFrame, CasStore, CasVerifyReport};
pub use snapshot::{DirtyTracker, SnapshotResult, compute_tree_changes, scan_workspace};
pub use workspace::{
    ArtifactRecord, BloodStore, DEFAULT_GC_GRACE_SECS, DoctorCheck, DoctorReport, GcReport,
    RewindMode, RewindResult, StepDetails, WalCheckpointReport, WorkspaceStatus,
};

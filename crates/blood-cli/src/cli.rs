//! `clap` derive CLI specification for the `blood` binary.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// Causal Agent Flight Recorder, Per-Step Time-Travel & Verification Kernel.
#[derive(Debug, Parser)]
#[command(name = "blood", version, about, long_about = None)]
pub struct Cli {
    /// Emit structured JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    /// Workspace directory (defaults to current working directory).
    #[arg(long, global = true, value_name = "PATH")]
    pub dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands supported by `blood`.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize a `.blood/` workspace in the target directory.
    Init {
        /// Optional human-readable name for the initial session.
        #[arg(long)]
        name: Option<String>,
    },

    /// Capture a working-tree checkpoint snapshot as a new causal step.
    Checkpoint {
        /// Summary message describing the checkpoint.
        #[arg(short, long, default_value = "Manual checkpoint")]
        message: String,
    },

    /// Show causal step history for a branch.
    Log {
        /// Branch name to inspect (defaults to active branch).
        #[arg(long)]
        branch: Option<String>,

        /// Maximum number of steps to return.
        #[arg(short = 'n', long)]
        limit: Option<usize>,
    },

    /// Show detailed metadata and file changes for a specific step.
    Show {
        /// Target step identifier.
        step_id: String,
    },

    /// Show active session, branch, HEAD step, and dirty working-tree changes.
    Status,

    /// Rewind the working tree to a target causal step.
    Rewind {
        /// Target step identifier to restore.
        step_id: String,

        /// Snapshot uncommitted dirty working-tree changes before rewinding.
        #[arg(long, conflicts_with = "force")]
        stash: bool,

        /// Overwrite conflicting uncommitted working-tree changes without stashing.
        #[arg(long, conflicts_with = "stash")]
        force: bool,
    },

    /// Create a new Copy-on-Write logical branch in O(1).
    Fork {
        /// Name of the new branch.
        branch_name: String,

        /// Base step identifier (defaults to active branch HEAD).
        #[arg(long)]
        from: Option<String>,

        /// Keep the current active branch instead of switching to the new branch.
        #[arg(long)]
        no_switch: bool,
    },

    /// Show per-line causal attribution (`similar`-backed provenance) for a file.
    Blame {
        /// Relative path to the tracked file.
        path: String,

        /// Step identifier at which to resolve blame (defaults to active branch HEAD).
        #[arg(long)]
        step: Option<String>,
    },

    /// Garbage-collect unreachable blobs in `.blood/objects/`.
    Gc {
        /// Report unreachable blobs without deleting them.
        #[arg(long)]
        dry_run: bool,
    },

    /// Run integrity diagnostics on SQLite, CAS blobs, and workspace config.
    Doctor,
}

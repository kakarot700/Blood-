//! `clap` derive CLI specification for the `blood` binary.

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// Output format for `blood export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    /// Canonical `blood.proof.v1` JSON with BLAKE3 attestation.
    Json,
    /// Human-readable PR Proof Bundle Markdown summary.
    Markdown,
}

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

    /// Execute a command under the local MITM proxy, AST policy guard, circuit breakers,
    /// and causal step/snapshot flight recorder.
    Run {
        /// Phantom Secret Vault binding in `NAME=VALUE@HOST[,HOST2...]` format.
        #[arg(long = "secret", value_name = "NAME=VALUE@HOST")]
        secrets: Vec<String>,

        /// Record HTTP/LLM exchanges into VCR cassette artifacts in `.blood/`.
        #[arg(long)]
        vcr_record: bool,

        /// Maximum allowed steps before circuit breaker trips.
        #[arg(long)]
        max_steps: Option<u64>,

        /// Maximum allowed cumulative USD cost before circuit breaker trips.
        #[arg(long)]
        max_cost: Option<f64>,

        /// Maximum consecutive identical commands before thrash-loop breaker trips.
        #[arg(long)]
        max_repeats: Option<usize>,

        /// Command execution timeout in seconds.
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,

        /// Run with piped stdio instead of allocating a PTY.
        #[arg(long)]
        piped: bool,

        /// Command and arguments to execute (after `--`).
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Replay a command offline against recorded VCR cassettes in strict hermetic mode.
    Replay {
        /// Target step ID, session ID, or `latest` to load VCR cassettes from.
        target: String,

        /// Command execution timeout in seconds.
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,

        /// Run with piped stdio instead of allocating a PTY.
        #[arg(long)]
        piped: bool,

        /// Command and arguments to execute against the replaying proxy (after `--`).
        #[arg(last = true, required = true)]
        command: Vec<String>,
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

    /// Run 4-language diff-scoped anti-reward-hacking verification across a step range.
    Verify {
        /// Base step identifier (defaults to active branch base or first step).
        #[arg(long)]
        base: Option<String>,

        /// Head step identifier (defaults to active branch HEAD).
        #[arg(long)]
        head: Option<String>,

        /// Fail verification on Medium findings in addition to High findings.
        #[arg(long)]
        strict: bool,
    },

    /// Export a `blood.proof.v1` PR Proof Bundle (canonical JSON or Markdown) with BLAKE3 attestation.
    Export {
        /// Base step identifier (defaults to active branch base or first step).
        #[arg(long)]
        base: Option<String>,

        /// Head step identifier (defaults to active branch HEAD).
        #[arg(long)]
        head: Option<String>,

        /// Output format (`json` or `markdown`).
        #[arg(long, value_enum, default_value_t = ExportFormat::Markdown)]
        format: ExportFormat,

        /// Optional file path to write the exported proof bundle to.
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,

        /// Fail verification in the proof bundle on Medium findings as well as High.
        #[arg(long)]
        strict: bool,

        /// Also persist the proof bundle as a `proof_bundle` artifact in `.blood/`.
        #[arg(long)]
        save_artifact: bool,
    },

    /// Garbage-collect unreachable blobs in `.blood/objects/`.
    Gc {
        /// Report unreachable blobs without deleting them.
        #[arg(long)]
        dry_run: bool,
    },

    /// Run integrity diagnostics on SQLite, CAS blobs, config, MCP, and Linux isolation tiers.
    Doctor,
}

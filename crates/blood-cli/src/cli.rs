//! `clap` derive CLI specification for the `blood` binary.

use crate::activate_cmd::ActivateShell;
use crate::env_detect::ColorChoice;
use clap::{ArgAction, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// Output format for `blood export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    /// Canonical `blood.proof.v1` JSON with BLAKE3 attestation.
    Json,
    /// Human-readable PR Proof Bundle Markdown summary.
    Markdown,
}

/// Full build version string including short git SHA and target triple.
pub const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("BLOOD_BUILD_GIT_HASH"),
    " ",
    env!("BLOOD_BUILD_TARGET"),
    ")"
);

/// Output format for `blood verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum VerifyFormat {
    /// Automatically choose `github` on GitHub Actions, `concise` for AI agents/pipes, or `human` on interactive TTYs.
    Auto,
    /// Base16 colored, grouped human-readable terminal report with OSC-8 hyperlinks when supported.
    Human,
    /// Compact `file:line:col: severity[rule] msg` lines with zero ANSI and zero banners.
    Concise,
    /// Backwards-compatible alias for `human`.
    Text,
    /// Structured JSON report.
    Json,
    /// GitHub Code Scanning–compliant SARIF 2.1.0 JSON.
    Sarif,
    /// GitHub Actions workflow command annotations (`::error`/`::warning`/`::notice`).
    Github,
    /// GitLab Code Quality (CodeClimate) JSON array.
    Gitlab,
}

/// Subcommands under `blood self`.
#[derive(Debug, Subcommand)]
pub enum SelfCommand {
    /// Check for or install the latest SHA256-verified Blood release binary.
    #[command(
        after_help = "Examples:\n  blood self update --check\n  blood self update --version v0.2.0"
    )]
    Update {
        /// Check the latest available release without replacing the current binary.
        #[arg(long)]
        check: bool,

        /// Target a specific release tag (e.g. `v0.2.0`).
        #[arg(long, value_name = "TAG")]
        version: Option<String>,

        /// Reinstall even if already running the target version.
        #[arg(long)]
        force: bool,

        /// Override the GitHub Releases base URL (useful for mirrors or offline tests).
        #[arg(long, value_name = "URL")]
        base_url: Option<String>,
    },
}

/// Subcommands under `blood hook`.
#[derive(Debug, Subcommand)]
pub enum HookCommand {
    /// Install a managed `.git/hooks/pre-commit` script running `blood verify --staged`.
    #[command(after_help = "Examples:\n  blood hook install\n  blood hook install --force")]
    Install {
        /// Overwrite any existing `pre-commit` hook instead of appending the managed block.
        #[arg(long)]
        force: bool,
    },

    /// Remove the Blood-managed block from `.git/hooks/pre-commit` (preserving other hook content).
    #[command(after_help = "Examples:\n  blood hook uninstall\n  blood --json hook uninstall")]
    Uninstall,
}

/// Causal Agent Flight Recorder, Per-Step Time-Travel & Verification Kernel.
#[derive(Debug, Parser)]
#[command(
    name = "blood",
    version = LONG_VERSION,
    long_version = LONG_VERSION,
    about,
    long_about = None,
    after_help = "Examples:\n  blood setup\n  blood verify --git-diff\n  blood run --vcr-record -- cargo test\n  blood rewind <step_id> --stash\n  blood export --format json --output proof.json\n  blood self update --check"
)]
pub struct Cli {
    /// Emit structured JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    /// Workspace directory (defaults to current working directory).
    #[arg(long, global = true, value_name = "PATH")]
    pub dir: Option<PathBuf>,

    /// Reduce output verbosity (repeatable: `-q`, `-qq`).
    #[arg(short, long, global = true, action = ArgAction::Count)]
    pub quiet: u8,

    /// Color output mode (`auto`, `always`, `never`).
    #[arg(long, global = true, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,

    /// Disable ANSI colors (hidden alias for `--color never`).
    #[arg(long = "no-color", global = true, hide = true)]
    pub no_color: bool,

    /// Disable interactive confirmation prompts.
    #[arg(long, global = true)]
    pub no_prompt: bool,

    /// Automatically answer yes to confirmation prompts.
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,

    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands under `blood skill`.
#[derive(Debug, Subcommand)]
pub enum SkillCommand {
    /// Install (or uninstall) the embedded `SKILL.md` for AI coding agents.
    #[command(
        after_help = "Examples:\n  blood skill install --dry-run\n  blood skill install --uninstall"
    )]
    Install {
        /// Preview planned changes without writing to disk.
        #[arg(long)]
        dry_run: bool,

        /// Remove installed Blood `SKILL.md` files.
        #[arg(long)]
        uninstall: bool,
    },
}

/// Subcommands under `blood daemon`.
#[derive(Debug, Subcommand)]
pub enum DaemonCommand {
    /// Start the local background MITM proxy & Phantom Secret Vault daemon.
    #[command(
        after_help = "Examples:\n  blood daemon start --secret-env OPENAI_API_KEY@api.openai.com\n  blood daemon start --listen 127.0.0.1:8899 --foreground"
    )]
    Start {
        /// Local bind address (`HOST:PORT`, defaults to `127.0.0.1:0` for ephemeral port).
        #[arg(long, default_value = "127.0.0.1:0", value_name = "ADDR")]
        listen: String,

        /// Phantom Secret Vault binding in `NAME=VALUE@HOST[,HOST2...]` format.
        #[arg(long = "secret", value_name = "NAME=VALUE@HOST")]
        secrets: Vec<String>,

        /// Phantom Secret Vault binding reading `NAME` from parent env (`NAME@HOST[,HOST2...]`).
        #[arg(long = "secret-env", value_name = "NAME@HOST")]
        secret_envs: Vec<String>,

        /// Run the daemon in the foreground instead of detaching.
        #[arg(long)]
        foreground: bool,
    },

    /// Stop the running background daemon and clean up state & temporary CA files.
    #[command(after_help = "Examples:\n  blood daemon stop\n  blood --json daemon stop")]
    Stop,

    /// Show daemon running status, proxy address, and copy-paste environment snippet.
    #[command(after_help = "Examples:\n  blood daemon status\n  blood --json daemon status")]
    Status,

    /// Internal foreground daemon worker spawned by `blood daemon start`.
    #[command(name = "__serve", hide = true)]
    Serve {
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: String,
        #[arg(long = "secret")]
        secrets: Vec<String>,
        #[arg(long = "secret-env")]
        secret_envs: Vec<String>,
        #[arg(long = "secrets-stdin", default_value_t = false)]
        secrets_stdin: bool,
    },
}

/// Subcommands under `blood bundle`.
#[derive(Debug, Subcommand)]
pub enum BundleCommand {
    /// Export a session's steps and VCR exchanges into a BLAKE3-framed `.blood.zst` bundle.
    #[command(
        after_help = "Examples:\n  blood bundle export --output session.blood.zst\n  blood bundle export --output session.blood.zst --signing-key /path/to/key\n  blood bundle export --output session.blood.zst --no-sign --allow-secrets"
    )]
    Export {
        /// Optional session ID to export (defaults to active session).
        #[arg(long)]
        session: Option<String>,

        /// Output path for the `.blood.zst` archive.
        #[arg(short, long, value_name = "PATH")]
        output: PathBuf,

        /// Allow exporting even if the secret scanner detects potential secrets.
        #[arg(long)]
        allow_secrets: bool,

        /// Path to a 32-byte signing key file for keyed BLAKE3-256 origin signing (defaults to `BLOOD_SIGNING_KEY` or `.blood/signing.key`).
        #[arg(long, value_name = "PATH", conflicts_with = "no_sign")]
        signing_key: Option<PathBuf>,

        /// Export an unsigned bundle (unkeyed BLAKE3 integrity and attestation only).
        #[arg(long, conflicts_with = "signing_key")]
        no_sign: bool,
    },

    /// Verify BLAKE3 integrity and replay/inspect a `.blood.zst` bundle offline ($0 API cost).
    #[command(
        after_help = "Examples:\n  blood bundle replay session.blood.zst\n  blood bundle replay session.blood.zst --verify-signature\n  blood --json bundle replay session.blood.zst --signing-key /path/to/key"
    )]
    Replay {
        /// Path to the `.blood.zst` archive.
        path: PathBuf,

        /// Require and verify a keyed BLAKE3-256 origin signature on the bundle.
        #[arg(long, conflicts_with = "no_verify_signature")]
        verify_signature: bool,

        /// Skip keyed signature verification even when a local signing key is available.
        #[arg(long, conflicts_with = "verify_signature")]
        no_verify_signature: bool,

        /// Path to a 32-byte signing key file (or set `BLOOD_SIGNING_KEY`, or defaults to `.blood/signing.key`).
        #[arg(long, value_name = "PATH")]
        signing_key: Option<PathBuf>,
    },
}

/// Subcommands under `blood mcp`.
#[derive(Debug, Subcommand)]
pub enum McpCommand {
    /// Proxy a stdio MCP server child process (or replay recorded MCP exchanges offline).
    #[command(
        after_help = "Examples:\n  blood mcp stdio --vcr-record -- npx @modelcontextprotocol/server-filesystem .\n  blood mcp stdio --vcr-replay latest"
    )]
    Stdio {
        /// Record MCP JSON-RPC exchanges into `.blood/` artifacts.
        #[arg(long, conflicts_with = "vcr_replay")]
        vcr_record: bool,

        /// Replay recorded MCP exchanges offline from a step ID, session ID, or `latest`.
        #[arg(long, value_name = "TARGET", conflicts_with = "vcr_record")]
        vcr_replay: Option<String>,

        /// Phantom Secret Vault binding in `NAME=VALUE@HOST[,HOST2...]` format.
        #[arg(long = "secret", value_name = "NAME=VALUE@HOST")]
        secrets: Vec<String>,

        /// Phantom Secret Vault binding reading `NAME` from parent env (`NAME@HOST[,HOST2...]`).
        #[arg(long = "secret-env", value_name = "NAME@HOST")]
        secret_envs: Vec<String>,

        /// MCP server command and arguments to spawn (after `--`).
        #[arg(last = true)]
        command: Vec<String>,
    },

    /// Start a local Streamable-HTTP MCP proxy forwarding to an upstream URL or replaying VCR.
    #[command(
        after_help = "Examples:\n  blood mcp http --upstream https://mcp.example.com/mcp --listen 127.0.0.1:8787 --vcr-record\n  blood mcp http --vcr-replay latest --listen 127.0.0.1:8787"
    )]
    Http {
        /// Upstream Streamable-HTTP MCP server URL (required unless `--vcr-replay` is set).
        #[arg(long, value_name = "URL")]
        upstream: Option<String>,

        /// Local bind address (`HOST:PORT`, defaults to `127.0.0.1:0` for ephemeral port).
        #[arg(long, default_value = "127.0.0.1:0", value_name = "ADDR")]
        listen: String,

        /// Record MCP JSON-RPC exchanges into `.blood/` artifacts.
        #[arg(long, conflicts_with = "vcr_replay")]
        vcr_record: bool,

        /// Replay recorded MCP exchanges offline from a step ID, session ID, or `latest`.
        #[arg(long, value_name = "TARGET", conflicts_with = "vcr_record")]
        vcr_replay: Option<String>,

        /// Phantom Secret Vault binding in `NAME=VALUE@HOST[,HOST2...]` format.
        #[arg(long = "secret", value_name = "NAME=VALUE@HOST")]
        secrets: Vec<String>,

        /// Phantom Secret Vault binding reading `NAME` from parent env (`NAME@HOST[,HOST2...]`).
        #[arg(long = "secret-env", value_name = "NAME@HOST")]
        secret_envs: Vec<String>,

        /// Bearer token required in `Authorization: Bearer <token>` (defaults to `BLOOD_MCP_AUTH_TOKEN` or auto-generated).
        #[arg(long, value_name = "TOKEN")]
        auth_token: Option<String>,
    },
}

/// Top-level subcommands supported by `blood`.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize a `.blood/` workspace, default `.blood.toml`, and `.gitignore` entry.
    #[command(after_help = "Examples:\n  blood init\n  blood init --name refactor-auth")]
    Init {
        /// Optional human-readable name for the initial session.
        #[arg(long)]
        name: Option<String>,
    },

    /// Execute a command under the local MITM proxy, AST policy guard, circuit breakers,
    /// and causal step/snapshot flight recorder.
    #[command(
        after_help = "Examples:\n  blood run -- cargo test\n  blood run --vcr-record --secret-env OPENAI_API_KEY@api.openai.com -- python agent.py\n  blood run --max-repeats 3 --max-steps 50 --piped -- bash -c 'echo ok'"
    )]
    Run {
        /// Phantom Secret Vault binding in `NAME=VALUE@HOST[,HOST2...]` format.
        #[arg(long = "secret", value_name = "NAME=VALUE@HOST")]
        secrets: Vec<String>,

        /// Phantom Secret Vault binding reading `NAME` from parent env and scrubbing it from child env (`NAME@HOST[,HOST2...]`).
        #[arg(long = "secret-env", value_name = "NAME@HOST")]
        secret_envs: Vec<String>,

        /// Record HTTP/LLM exchanges into VCR cassette artifacts in `.blood/`.
        #[arg(long)]
        vcr_record: bool,

        /// Maximum allowed steps before circuit breaker trips (overrides `.blood.toml`).
        #[arg(long)]
        max_steps: Option<u64>,

        /// Maximum allowed cumulative USD cost before circuit breaker trips (overrides `.blood.toml`).
        #[arg(long)]
        max_cost: Option<f64>,

        /// Maximum consecutive identical commands allowed before the thrash-loop breaker trips on the (N+1)th repeat (overrides `.blood.toml`).
        #[arg(long)]
        max_repeats: Option<usize>,

        /// Command execution timeout in seconds (overrides `.blood.toml`, defaults to 60).
        #[arg(long)]
        timeout_secs: Option<u64>,

        /// Run with piped stdio instead of allocating a PTY (default when stdin/stdout is not a TTY).
        #[arg(long, conflicts_with = "pty")]
        piped: bool,

        /// Force allocating a pseudo-terminal even when stdin/stdout is not a TTY (disables Linux seccomp-bpf).
        #[arg(long, conflicts_with = "piped")]
        pty: bool,

        /// Skip starting the local MITM proxy (no TLS interception or HTTP VCR).
        #[arg(long)]
        no_proxy: bool,

        /// Disable PATH command shims for policy-checking nested child commands.
        #[arg(long)]
        no_shims: bool,

        /// Command and arguments to execute (after `--`).
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Replay a command offline against recorded VCR cassettes in strict hermetic mode.
    #[command(
        after_help = "Examples:\n  blood replay latest -- python agent.py\n  blood replay step_01abc --piped -- curl -s https://api.example.com/v1"
    )]
    Replay {
        /// Target step ID, session ID, or `latest` to load VCR cassettes from.
        target: String,

        /// Command execution timeout in seconds (overrides `.blood.toml`, defaults to 60).
        #[arg(long)]
        timeout_secs: Option<u64>,

        /// Run with piped stdio instead of allocating a PTY (default when stdin/stdout is not a TTY).
        #[arg(long, conflicts_with = "pty")]
        piped: bool,

        /// Force allocating a pseudo-terminal even when stdin/stdout is not a TTY (disables Linux seccomp-bpf).
        #[arg(long, conflicts_with = "piped")]
        pty: bool,

        /// Command and arguments to execute against the replaying proxy (after `--`).
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Proxy MCP (Model Context Protocol) JSON-RPC 2.0 servers over stdio or Streamable-HTTP.
    #[command(
        after_help = "Examples:\n  blood mcp stdio --vcr-record -- npx @modelcontextprotocol/server-filesystem .\n  blood mcp http --upstream https://mcp.example.com/mcp --listen 127.0.0.1:8787"
    )]
    Mcp {
        #[command(subcommand)]
        action: McpCommand,
    },

    /// Capture a working-tree checkpoint snapshot as a new causal step.
    #[command(
        after_help = "Examples:\n  blood checkpoint -m \"before refactor\"\n  blood --json checkpoint -m \"pre-migration snapshot\""
    )]
    Checkpoint {
        /// Summary message describing the checkpoint.
        #[arg(short, long, default_value = "Manual checkpoint")]
        message: String,
    },

    /// Show causal step history for a branch.
    #[command(after_help = "Examples:\n  blood log -n 10\n  blood log --branch experiment --json")]
    Log {
        /// Branch name to inspect (defaults to active branch).
        #[arg(long)]
        branch: Option<String>,

        /// Maximum number of steps to return.
        #[arg(short = 'n', long)]
        limit: Option<usize>,
    },

    /// Show detailed metadata and file changes for a specific step.
    #[command(
        after_help = "Examples:\n  blood show 2\n  blood show #2\n  blood show step_01abc\n  blood --json show step_01abc"
    )]
    Show {
        /// Target step identifier, unique prefix, or 1-based step index (e.g. `2` or `#2`).
        step_id: String,
    },

    /// Show active session, branch, HEAD step, and dirty working-tree changes.
    #[command(after_help = "Examples:\n  blood status\n  blood --json status")]
    Status,

    /// Rewind the working tree to a target causal step.
    #[command(
        after_help = "Examples:\n  blood rewind 2\n  blood rewind step_01abc --stash\n  blood rewind step_01abc --force"
    )]
    Rewind {
        /// Target step identifier, unique prefix, or 1-based step index (e.g. `2` or `#2`) to restore.
        step_id: String,

        /// Snapshot uncommitted dirty working-tree changes before rewinding.
        #[arg(long, conflicts_with = "force")]
        stash: bool,

        /// Overwrite conflicting uncommitted working-tree changes without stashing.
        #[arg(long, conflicts_with = "stash")]
        force: bool,
    },

    /// Create a new Copy-on-Write logical branch in O(1).
    #[command(
        after_help = "Examples:\n  blood fork experiment\n  blood fork alt-fix --from step_01abc --no-switch"
    )]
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
    #[command(
        after_help = "Examples:\n  blood blame src/main.rs\n  blood blame src/main.rs --step step_01abc"
    )]
    Blame {
        /// Relative path to the tracked file.
        path: String,

        /// Step identifier at which to resolve blame (defaults to active branch HEAD).
        #[arg(long)]
        step: Option<String>,
    },

    /// Run 4-language diff-scoped anti-reward-hacking & secret verification, or verify a `blood.proof.v1` file.
    #[command(
        after_help = "Examples:\n  blood verify\n  blood verify --git-diff\n  blood verify --git-diff origin/main...HEAD --format sarif --output blood.sarif\n  blood verify --staged\n  blood verify --base step_01abc --strict\n  blood verify proof.json\n  blood verify --proof proof.json"
    )]
    Verify {
        /// Optional positional path to a `blood.proof.v1` JSON file (shorthand for `--proof <PATH>`).
        #[arg(
            value_name = "PROOF_FILE",
            group = "proof_input",
            conflicts_with_all = ["git_diff", "staged", "base", "head", "proof"]
        )]
        proof_file: Option<PathBuf>,

        /// Base step identifier (defaults to active branch base or first step).
        #[arg(long, conflicts_with_all = ["git_diff", "staged", "proof", "proof_file"])]
        base: Option<String>,

        /// Head step identifier (defaults to active branch HEAD).
        #[arg(long, conflicts_with_all = ["git_diff", "staged", "proof", "proof_file"])]
        head: Option<String>,

        /// Verify a Git commit diff range without requiring `.blood/` (defaults to `HEAD~1..HEAD`).
        #[arg(
            long,
            value_name = "RANGE",
            num_args = 0..=1,
            default_missing_value = "",
            conflicts_with_all = ["staged", "proof", "proof_file", "base", "head"]
        )]
        git_diff: Option<String>,

        /// Verify staged Git index changes without requiring `.blood/` (ideal for pre-commit hooks).
        #[arg(long, conflicts_with_all = ["git_diff", "proof", "proof_file", "base", "head"])]
        staged: bool,

        /// Output format (`auto`, `human`, `concise`, `text`, `json`, `sarif`, `github`, `gitlab`).
        /// Global `--json` implies `json` unless `--format sarif|gitlab` is explicit.
        #[arg(long, value_enum, default_value_t = VerifyFormat::Auto)]
        format: VerifyFormat,

        /// Write formatted verification output to a file path (creating parent directories if needed).
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,

        /// Fail verification on Medium findings in addition to Critical/High findings.
        #[arg(long)]
        strict: bool,

        /// Verify an exported `blood.proof.v1` JSON file's schema and BLAKE3 attestation hash.
        #[arg(
            long,
            value_name = "PATH",
            group = "proof_input",
            conflicts_with_all = ["git_diff", "staged", "base", "head", "proof_file"]
        )]
        proof: Option<PathBuf>,

        /// Require and verify a keyed BLAKE3-256 MAC signature on the proof bundle.
        #[arg(long, requires = "proof_input", conflicts_with = "no_verify_signature")]
        verify_signature: bool,

        /// Skip keyed signature verification even when a local signing key is available.
        #[arg(long, requires = "proof_input", conflicts_with = "verify_signature")]
        no_verify_signature: bool,

        /// Path to a 32-byte signing key file (or set `BLOOD_SIGNING_KEY`, or defaults to `.blood/signing.key`).
        #[arg(long, value_name = "PATH", requires = "proof_input")]
        signing_key: Option<PathBuf>,
    },

    /// Manage Git hooks (install/uninstall managed `pre-commit` hook running `blood verify --staged`).
    #[command(
        after_help = "Examples:\n  blood hook install\n  blood hook install --force\n  blood hook uninstall"
    )]
    Hook {
        #[command(subcommand)]
        action: HookCommand,
    },

    /// Install or uninstall Blood hooks across all 7 supported AI coding agents (and optional MCP clients).
    #[command(
        name = "install-hooks",
        after_help = "Examples:\n  blood install-hooks --dry-run --mcp\n  blood install-hooks --agents claude,cursor --uninstall"
    )]
    InstallHooks {
        /// Print a unified preview of planned config edits with zero disk writes.
        #[arg(long)]
        dry_run: bool,

        /// Remove Blood hook entries (and MCP entries if `--mcp`) while preserving existing user config.
        #[arg(long)]
        uninstall: bool,

        /// Also register `blood mcp-server` in MCP client configs (`~/.claude.json`, `~/.cursor/mcp.json`).
        #[arg(long)]
        mcp: bool,

        /// Comma-separated list of agents to configure (`claude,cursor,codex,opencode,windsurf,gemini,copilot`).
        #[arg(long, value_name = "LIST")]
        agents: Option<String>,
    },

    /// Fast, fail-open AI agent hook event processor (reads JSON event payload from stdin).
    #[command(
        name = "hook-event",
        after_help = "Examples:\n  echo '{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"ls\"}}' | blood hook-event claude\n  BLOOD_BYPASS=1 blood hook-event cursor < event.json"
    )]
    HookEvent {
        /// Agent slug (`claude`, `cursor`, `codex`, `opencode`, `windsurf`, `gemini`, `copilot`).
        agent: String,
    },

    /// 1-Command setup wiring shell activation, detected AI agent hooks, MCP clients, skill, and git pre-commit hook.
    #[command(after_help = "Examples:\n  blood setup --dry-run\n  blood setup --yes")]
    Setup {
        /// Preview planned setup changes with zero disk writes.
        #[arg(long)]
        dry_run: bool,

        /// Cleanly revert Blood entries from shell rc files, agent configs, MCP configs, skills, and git hooks.
        #[arg(long)]
        uninstall: bool,

        /// Skip shell activation rc updates.
        #[arg(long)]
        no_shell: bool,

        /// Skip MCP client registration.
        #[arg(long)]
        no_mcp: bool,

        /// Skip Git pre-commit hook and `.gitignore` setup.
        #[arg(long)]
        no_git_hook: bool,

        /// Skip embedded agent `SKILL.md` installation.
        #[arg(long)]
        no_skill: bool,
    },

    /// Print zero-latency shell wrapper functions (`claude`, `codex`, `opencode`, `aider`) for `zsh`, `bash`, or `fish`.
    #[command(
        after_help = "Examples:\n  eval \"$(blood activate zsh)\"\n  blood activate fish | source"
    )]
    Activate {
        /// Target shell (`zsh`, `bash`, or `fish`).
        #[arg(value_enum)]
        shell: ActivateShell,
    },

    /// Manage embedded AI agent skill (`SKILL.md`).
    #[command(
        after_help = "Examples:\n  blood skill install --dry-run\n  blood skill install --uninstall"
    )]
    Skill {
        #[command(subcommand)]
        action: SkillCommand,
    },

    /// Run the native stdio JSON-RPC 2.0 MCP server exposing Blood tools (`blood_verify`, `blood_status`, `blood_checkpoint`, `blood_rewind`, `blood_blame`).
    #[command(
        name = "mcp-server",
        after_help = "Examples:\n  blood mcp-server\n  blood --dir /path/to/repo mcp-server"
    )]
    McpServer,

    /// Manage the local background MITM proxy & Phantom Secret Vault daemon.
    #[command(
        after_help = "Examples:\n  blood daemon start --secret-env ANTHROPIC_API_KEY@api.anthropic.com\n  blood daemon status"
    )]
    Daemon {
        #[command(subcommand)]
        action: DaemonCommand,
    },

    /// Export and offline-replay `$0` BLAKE3-verified zstd VCR bundles (`.blood.zst`).
    #[command(
        after_help = "Examples:\n  blood bundle export --output session.blood.zst\n  blood bundle replay session.blood.zst"
    )]
    Bundle {
        #[command(subcommand)]
        action: BundleCommand,
    },

    /// Manage the `blood` binary itself (e.g. SHA256-verified `blood self update`).
    #[command(
        name = "self",
        after_help = "Examples:\n  blood self update --check\n  blood self update"
    )]
    SelfCmd {
        #[command(subcommand)]
        action: SelfCommand,
    },

    /// Export a `blood.proof.v1` PR Proof Bundle (canonical JSON or Markdown) with BLAKE3 attestation.
    #[command(
        after_help = "Examples:\n  blood export --format markdown\n  blood export --format json --output proof.json --strict\n  blood --json export --format json --output proof.json --save-artifact"
    )]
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

        /// Fail verification in the proof bundle on Medium findings as well as High (exits 1 if failed).
        #[arg(long)]
        strict: bool,

        /// Also persist the proof bundle as a `proof_bundle` artifact in `.blood/`.
        #[arg(long)]
        save_artifact: bool,

        /// Path to a 32-byte signing key file for keyed BLAKE3-256 attestation (defaults to `BLOOD_SIGNING_KEY` or `.blood/signing.key`).
        #[arg(long, value_name = "PATH")]
        signing_key: Option<PathBuf>,
    },

    /// Garbage-collect unreachable blobs in `.blood/objects/`.
    #[command(
        after_help = "Examples:\n  blood gc --dry-run\n  blood gc\n  blood gc --prune-corrupt"
    )]
    Gc {
        /// Report unreachable blobs without deleting them.
        #[arg(long)]
        dry_run: bool,

        /// Immediately delete unreferenced corrupt orphan blobs (bypassing the mtime grace window).
        #[arg(long)]
        prune_corrupt: bool,
    },

    /// Run integrity diagnostics on SQLite, CAS blobs, config, MCP, and Linux isolation tiers.
    #[command(
        after_help = "Examples:\n  blood doctor\n  blood doctor --fix\n  blood doctor --repair"
    )]
    Doctor {
        /// Automatically remediate safe workspace issues (init `.blood/`, `.gitignore`, WAL checkpoint, stale temp cleanup, corrupt orphan quarantine).
        #[arg(long, alias = "repair")]
        fix: bool,
    },

    /// Internal PATH command shim entrypoint for policy-checking nested child commands.
    #[command(name = "__shim", hide = true)]
    InternalShim {
        /// Target program name (e.g. `bash`, `rm`, `git`).
        program: String,

        /// Arguments passed to the target program.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

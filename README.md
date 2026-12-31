# Blood

**Causal Agent Flight Recorder, Per-Step Time-Travel, Hermetic VCR Replay & Anti-Reward-Hacking Verification Kernel.**

`blood` is a local-first Rust 2024 workspace that wraps AI coding agents and shell workflows with:
- **Content-addressed per-step snapshots** (BLAKE3 + zstd CAS + SQLite WAL `STRICT` DAG)
- **Conflict-safe time-travel (`rewind`)**, **O(1) Copy-on-Write branching (`fork`)**, and **per-line causal `blame`**
- **HTTP/HTTPS MITM proxy & Phantom Secret Vault** (`ring`-only TLS, zero `aws-lc-rs`/`nasm`, zero-buffer SSE tee, `aho-corasick` streaming redaction, hermetic VCR replay)
- **MCP JSON-RPC 2.0 stdio & Streamable-HTTP proxy (`blood mcp`)** with policy gating and cassette replay
- **AST-based destructive command guard (`tree-sitter-bash`)**, **tiered Linux isolation (`seccompiler` BPF)**, **live cost/step/loop circuit breakers**, and **`portable-pty` + PGID process supervision**
- **4-language diff-scoped anti-reward-hacking verifier** (Rust, TypeScript/TSX/JS, Python, Go) and **`blood.proof.v1` PR Proof Bundles** with deterministic BLAKE3 attestation

---

## Installation

### From Source (Rust 1.85+)

```bash
cargo install --path crates/blood-cli --locked
```

### Prebuilt Release Binaries

Tagged releases (`v*`) publish prebuilt `.tar.gz` archives and `SHA256SUMS.txt` on [GitHub Releases](https://github.com/kakarot700/Blood-/releases) for:
- `x86_64-unknown-linux-gnu`
- `aarch64-apple-darwin`
- `x86_64-apple-darwin`

---

## Architecture (7-Crate Workspace)

```text
                    +---------------------------------------------------+
                    |                    blood-cli                      |
                    |  init | run | replay | mcp | checkpoint | log     |
                    |  show | status | rewind | fork | blame | verify   |
                    |  export | gc | doctor (--json / --dir)            |
                    +----+--------+--------+--------+--------+----------+
                         |        |        |        |        |
            +------------+        |        |        |        +------------+
            v                     v        v        v                     v
     +-------------+      +------------+ +------+ +------------+   +-------------+
     | blood-store |      | blood-proxy| |blood-| | blood-exec |   |blood-verify |
     | SQLite WAL  |      | MITM + CA  | | mcp  | | bash AST   |   | tree-sitter |
     | BLAKE3 CAS  |      | SSE Tee    | |stdio/| | seccomp    |   | 4-lang diff |
     | Rewind/Fork |      | Vault/VCR  | | HTTP | | PTY + PGID |   | proof.v1    |
     +------+------+      +-----+------+ +--+---+ +-----+------+   +------+------+
            |                   |           |           |                 |
            +-------------------+-----------+-----------+-----------------+
                                            v
                                     +------------+
                                     | blood-core |
                                     | IDs, DAG,  |
                                     | ExitCodes  |
                                     +------------+
```

| Crate | Responsibility |
| --- | --- |
| `blood-core` | Strongly-typed IDs (`SessionId`, `StepId`, `BranchId`, 64-char BLAKE3 `BlobHash`), domain models (`StepKind::PolicyDenial`, etc.), `CausalDag`, `ExitCode` (`0`, `1`, `2`, `3`, `4`, `5`), and `BloodError`. |
| `blood-store` | SQLite WAL `STRICT` 6-table schema + migrations, sharded BLAKE3 + zstd framed CAS (`0x00`/`0x01`/`0x02`), `ignore` + `notify` dirty-path snapshotter, conflict-safe `rewind`, O(1) CoW `fork`, `similar`-backed `blame`, mark-and-sweep `gc`, and `doctor`. |
| `blood-proxy` | Ephemeral ECDSA P-256 CA (`rcgen` + `ring`, bounded LRU cache), `hyper` + `tokio-rustls` HTTP/HTTPS MITM proxy, zero-buffer `SseTeeBody` (Anthropic/OpenAI/Gemini), Phantom Secret Vault + `aho-corasick` sliding-window output mask, and hermetic VCR replay. |
| `blood-mcp` | MCP JSON-RPC 2.0 protocol types, policy enforcement, `blood-store` recording, stdio proxy, and Streamable-HTTP proxy with hermetic VCR replay. |
| `blood-exec` | `tree-sitter-bash` AST destructive-command policy guard with `virtual_cwd` tracking, tiered Linux isolation (`seccompiler` BPF filter), deterministic cost/step/loop/wall-time circuit breakers, and `portable-pty` + `PR_SET_PDEATHSIG` + PGID cleanup supervisor. |
| `blood-verify` | `similar`-backed diff-hunk scoping, 4-language `tree-sitter` anti-reward-hacking analyzer (Rust, TypeScript/TSX/JS, Python, Go), and `blood.proof.v1` canonical JSON + Markdown PR Proof Bundle with BLAKE3 attestation. |
| `blood-cli` | Single `blood` binary integrating all crates with `.blood.toml` config, OS signal handling, `blood mcp`, human-readable and `--json` output modes. |

---

## Quickstart

```bash
# 1. Initialize a .blood/ workspace (also generates .blood.toml and adds .blood/ to .gitignore)
blood init --name "feature-auth"

# 2. Run a command under the AST policy guard, MITM proxy, and flight recorder
#    Use --secret-env to keep secrets out of /proc/<pid>/cmdline!
export OPENAI_API_KEY="sk-live-secret"
blood run --vcr-record --secret-env OPENAI_API_KEY@api.openai.com -- bash -c "echo 'hello' > notes.txt"

# 3. Replay recorded HTTP/LLM exchanges offline in strict hermetic mode
blood replay latest -- bash -c "echo offline-check"

# 4. Proxy an MCP server (stdio or Streamable-HTTP) with policy gating & recording
blood mcp stdio --vcr-record -- npx @modelcontextprotocol/server-filesystem .
blood mcp http --upstream https://mcp.example.com/mcp --listen 127.0.0.1:8787 --vcr-record

# 5. Inspect causal history, status, and per-line blame
blood log
blood status
blood blame notes.txt

# 6. Fork an experimental branch in O(1) and time-travel safely
blood fork experiment
blood rewind <STEP_ID> --stash

# 7. Verify diff hunks for anti-reward-hacking patterns
blood verify --strict

# 8. Export and verify a tamper-evident blood.proof.v1 PR Proof Bundle
blood export --format markdown --output PR_PROOF.md --save-artifact
blood export --format json --output proof.json --strict
blood verify --proof proof.json

# 9. Run integrity & Linux isolation diagnostics (works even before `blood init`)
blood doctor
```

---

## Configuration (`.blood.toml`)

`blood init` generates a documented `.blood.toml` in your workspace root (if one does not already exist) and safely ensures `.blood/` is present in `.gitignore` without duplicating existing entries.

Precedence: **CLI flags > `.blood.toml` > `.blood/config.json` > built-in defaults**.

```toml
[workspace]
ignore_patterns = ["target", "node_modules"]
max_blob_bytes = 67108864
zstd_level = 3

[breakers]
max_steps = 200
max_cost_usd = 25.0
max_consecutive_repeats = 5
timeout_secs = 60

[proxy]
no_proxy = ["localhost", "127.0.0.1", "::1"]

[isolation]
apply_seccomp = true

[[policy.rules]]
id = "deny-deploy"
description = "Block production deployment commands"
pattern = "deploy-prod"
effect = "deny"
enabled = true
```

---

## GitHub Actions Integration

Verify agent PRs and attest a `blood.proof.v1` bundle in 3 lines using the root composite action:

```yaml
- uses: kakarot700/Blood-@main
  with:
    strict: 'true'
```

Outputs `passed`, `attestation-hash`, and `proof-path` are exposed for downstream PR comment or status-check steps.

---

## CLI Command Reference

Global flags: `--json` (structured JSON output, including usage errors), `--dir <PATH>` (target workspace directory).

| Command | Description |
| --- | --- |
| `blood init [--name <NAME>]` | Initialize `.blood/` SQLite WAL database, BLAKE3 CAS, `.blood.toml`, `.gitignore` entry, and initial checkpoint. |
| `blood run [OPTIONS] -- <CMD...>` | Run a command under ephemeral MITM proxy (`--secret NAME=VALUE@HOST`, `--secret-env NAME@HOST`, `--vcr-record`), AST policy guard, live circuit breakers (`--max-steps`, `--max-cost`, `--max-repeats`, `--timeout-secs`), `DirtyTracker` snapshotter, and `SIGINT`/`SIGTERM` zero-leak cleanup. |
| `blood replay <TARGET> [--timeout-secs <S>] [--piped] -- <CMD...>` | Replay a command offline against recorded VCR cassettes in strict hermetic mode with policy enforcement and accurate `replayed_exchanges` reporting. |
| `blood mcp stdio [--vcr-record \| --vcr-replay <TARGET>] -- <CMD...>` | Proxy an MCP JSON-RPC 2.0 stdio child server with policy gating, secret masking, and VCR recording/replay. |
| `blood mcp http --upstream <URL> [--listen <ADDR>] [--vcr-record \| --vcr-replay <TARGET>]` | Run a local Streamable-HTTP MCP proxy forwarding to an upstream URL or replaying recorded MCP cassettes. |
| `blood checkpoint [-m <MSG>]` | Capture a working-tree snapshot as a new causal step. |
| `blood log [--branch <NAME>] [-n <N>]` | Display causal step history walking back from branch HEAD. |
| `blood show <STEP_ID>` | Inspect step metadata, file changes, and payload preview. |
| `blood status` | Show active session, branch, HEAD step, stats, and uncommitted dirty working-tree changes. |
| `blood rewind <STEP_ID> [--stash \| --force]` | Restore the working tree to `<STEP_ID>`. Returns exit code `5` on uncommitted conflicts unless `--stash` or `--force` is specified. |
| `blood fork <BRANCH> [--from <STEP_ID>] [--no-switch]` | Create a new Copy-on-Write logical branch in O(1). |
| `blood blame <PATH> [--step <STEP_ID>]` | Show per-line causal attribution back to the exact step that introduced each line. |
| `blood verify [--base <STEP>] [--head <STEP>] [--strict] [--proof <PATH>]` | Run 4-language diff-scoped anti-reward-hacking analysis, or verify an exported `blood.proof.v1` JSON file's schema and BLAKE3 attestation hash (`--proof`). |
| `blood export [--base <STEP>] [--head <STEP>] [--format json\|markdown] [--output <PATH>] [--strict] [--save-artifact]` | Generate and BLAKE3-attest a `blood.proof.v1` PR Proof Bundle. Exits `1` under `--strict` when verification fails; in `--json` mode with `--output`, emits a compact `{output_path, attestation_hash, passed}` summary. |
| `blood gc [--dry-run]` | Mark-and-sweep garbage collection of unreachable CAS blobs in `.blood/objects/`. |
| `blood doctor` | Verify config, SQLite WAL/FK/integrity, CAS BLAKE3 hashes, MCP CLI readiness, and host isolation capabilities (`probed_tier` vs `enforced_tier`). Works even in uninitialized directories. |

### Exit Codes

| Code | Constant | Meaning |
| --- | --- | --- |
| `0` | `ExitCode::OK` | Success |
| `1` | `ExitCode::ERROR` | General runtime, storage, or verification failure (including `--strict` failures and invalid `--proof` files) |
| `2` | `ExitCode::USAGE` | Invalid CLI usage or arguments |
| `3` | `ExitCode::POLICY_DENIED` | Destructive command blocked by AST or `.blood.toml` policy guard |
| `4` | `ExitCode::CIRCUIT_BREAKER` | Execution halted by cost/step/repeat/wall-time circuit breaker |
| `5` | `ExitCode::REWIND_CONFLICT` | `blood rewind` refused due to conflicting uncommitted working-tree changes |
| `130` / `143` | `SIGINT` / `SIGTERM` | Clean signal shutdown after PGID termination, proxy drain, ephemeral CA cleanup, and partial snapshot persistence |

---

## Security & Tiered Linux Isolation Model

1. **Phantom Secret Vault (`blood-proxy`)**: Child processes never receive raw credentials — only deterministic `BLOOD_SECRET_<NAME>_<HEX>` phantom tokens. Prefer `--secret-env NAME@HOST` so real values are read from the parent environment (and scrubbed from the child) without appearing in `/proc/<pid>/cmdline`. Real values are injected exclusively on allowlisted HTTPS hosts by the MITM proxy, while `StreamOutputMask` (`aho-corasick`) redacts any accidental leakage across chunk boundaries.
2. **AST Destructive Command Guard (`blood-exec`)**: Parses shell scripts (preserving `bash` vs `sh`) with `tree-sitter-bash` and tracks `virtual_cwd` across `cd`/`pushd`/`popd`, blocking destructive `rm` escaping `workspace_root`, `curl/wget | sh`, `git push --force` / `reset --hard` / `clean -fdx`, `dd of=/dev/...`, `mkfs*`, `chmod -R 777 /`, fork bombs, out-of-workspace redirections, and custom `.blood.toml` `[policy.rules]`. Denials are recorded as `StepKind::PolicyDenial`.
3. **Tiered Linux Isolation (`blood-exec`)**: `blood doctor` distinguishes between the host's **`probed_tier`** (kernel capabilities) and the actual **`enforced_tier`** applied per execution mode:
   - `probed_tier`: `FullNamespaceSeccomp` (if user/mount namespaces + `seccomp-bpf` are available), `SeccompOnly`, or `ProcessGroupOnly`.
   - `enforced_tier_piped`: `SeccompOnly` on Linux when `seccomp-bpf` is compiled and enabled via `[isolation].apply_seccomp = true` (blocking `ptrace`, `kexec_load`, `mount`, `reboot`, `init_module`, `bpf`, etc. with `EPERM`, plus `PR_SET_PDEATHSIG(SIGKILL)` and PGID cleanup); `ProcessGroupOnly` on non-Linux or when seccomp is disabled.
   - `enforced_tier_pty`: `ProcessGroupOnly` (pseudo-terminal session + RAII `SIGTERM -> grace -> SIGKILL` `killpg` teardown).

---

## `blood.proof.v1` Proof Bundle Format

`blood export --format json` produces a canonical, tamper-evident `blood.proof.v1` JSON document containing:
- `schema_version`: `"blood.proof.v1"`
- `generated_at_ms`, `session_id`, `branch_name`, `base_step_id`, `head_step_id`, `step_count`
- `changed_files`: per-file change kind (`added`/`modified`/`deleted`) and `+lines`/`-lines` counts
- `policy_denials`: any destructive commands blocked by the AST policy guard during the range
- `verify_report`: diff-hunk scoped findings across Rust, TypeScript/TSX/JS, Python, and Go (test skipping, tautological assertions, lint/type suppressions, stubs/hardcoded `exit(0)` bypasses)
- `attestation_hash`: 64-character deterministic BLAKE3 hex digest computed over the canonical payload (verifiable offline via `blood verify --proof <PATH>` or `ProofBundle::verify_attestation()`)

---

## Build, Lint & Test

This workspace enforces strict Rust 2024 guardrails (`unsafe_code = "deny"`, `clippy::all = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`) and uses `ring`-only TLS with zero `aws-lc-rs`/`nasm` dependencies.

```bash
# Verify zero aws-lc-rs / nasm dependencies
cargo tree -e normal | grep -iE 'aws-lc|nasm'

# Format check
cargo fmt --all -- --check

# Strict clippy check across all crates and targets
cargo clippy --workspace --all-targets --locked -- -D warnings

# Documentation build check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# Run full workspace test suite (100% offline, zero external network calls)
cargo test --workspace --locked
```

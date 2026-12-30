# Blood

**Causal Agent Flight Recorder, Per-Step Time-Travel, Hermetic VCR Replay & Anti-Reward-Hacking Verification Kernel.**

`blood` is a local-first Rust 2024 workspace that wraps AI coding agents and shell workflows with:
- **Content-addressed per-step snapshots** (BLAKE3 + zstd CAS + SQLite WAL `STRICT` DAG)
- **Conflict-safe time-travel (`rewind`)**, **O(1) Copy-on-Write branching (`fork`)**, and **per-line causal `blame`**
- **HTTP/HTTPS MITM proxy & Phantom Secret Vault** (`ring`-only TLS, zero `aws-lc-rs`/`nasm`, zero-buffer SSE tee, `aho-corasick` streaming redaction, hermetic VCR replay)
- **MCP JSON-RPC 2.0 stdio & Streamable-HTTP proxy** with policy gating and cassette replay
- **AST-based destructive command guard (`tree-sitter-bash`)**, **tiered Linux isolation (`seccompiler` BPF)**, **cost/loop circuit breakers**, and **`portable-pty` + PGID process supervision**
- **4-language diff-scoped anti-reward-hacking verifier** (Rust, TypeScript/TSX/JS, Python, Go) and **`blood.proof.v1` PR Proof Bundles** with deterministic BLAKE3 attestation

---

## Architecture (7-Crate Workspace)

```text
                    +---------------------------------------------------+
                    |                    blood-cli                      |
                    |  init | run | replay | checkpoint | log | show    |
                    |  status | rewind | fork | blame | verify | export |
                    |  gc | doctor (--json / --dir)                     |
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
| `blood-core` | Strongly-typed IDs (`SessionId`, `StepId`, `BranchId`, 64-char BLAKE3 `BlobHash`), domain models, `CausalDag`, `ExitCode` (`0`, `1`, `2`, `5`), and `BloodError`. |
| `blood-store` | SQLite WAL `STRICT` 6-table schema + migrations, sharded BLAKE3 + zstd framed CAS (`0x00`/`0x01`/`0x02`), `ignore` + `notify` dirty-path snapshotter, conflict-safe `rewind`, O(1) CoW `fork`, `similar`-backed `blame`, mark-and-sweep `gc`, and `doctor`. |
| `blood-proxy` | Ephemeral ECDSA P-256 CA (`rcgen` + `ring`, bounded LRU cache), `hyper` + `tokio-rustls` HTTP/HTTPS MITM proxy, zero-buffer `SseTeeBody` (Anthropic/OpenAI/Gemini), Phantom Secret Vault + `aho-corasick` sliding-window output mask, and hermetic VCR replay. |
| `blood-mcp` | MCP JSON-RPC 2.0 protocol types, policy enforcement, `blood-store` recording, stdio proxy, and Streamable-HTTP proxy with hermetic VCR replay. |
| `blood-exec` | `tree-sitter-bash` AST destructive-command policy guard with `virtual_cwd` tracking, tiered Linux isolation (`seccompiler` BPF filter), deterministic cost/step/loop/wall-time circuit breakers, and `portable-pty` + `PR_SET_PDEATHSIG` + PGID cleanup supervisor. |
| `blood-verify` | `similar`-backed diff-hunk scoping, 4-language `tree-sitter` anti-reward-hacking analyzer (Rust, TypeScript/TSX/JS, Python, Go), and `blood.proof.v1` canonical JSON + Markdown PR Proof Bundle with BLAKE3 attestation. |
| `blood-cli` | Single `blood` binary integrating all crates with human-readable and `--json` output modes. |

---

## Quickstart

```bash
# Build the workspace
cargo build --release

# 1. Initialize a .blood/ workspace
blood init --name "feature-auth"

# 2. Run a command under the AST policy guard, MITM proxy, and flight recorder
blood run --secret API_KEY=sk-live-secret@api.example.com -- sh -c "echo 'hello' > notes.txt"

# 3. Inspect causal history, status, and per-line blame
blood log
blood status
blood blame notes.txt

# 4. Fork an experimental branch in O(1) and time-travel safely
blood fork experiment
blood rewind <STEP_ID> --stash

# 5. Verify diff hunks for anti-reward-hacking patterns
blood verify --strict

# 6. Export a verifiable blood.proof.v1 PR Proof Bundle
blood export --format markdown --output PR_PROOF.md --save-artifact
blood export --format json --output proof.json

# 7. Run integrity & Linux isolation diagnostics
blood doctor
```

---

## CLI Command Reference

Global flags: `--json` (machine-readable JSON output), `--dir <PATH>` (target workspace directory).

| Command | Description |
| --- | --- |
| `blood init [--name <NAME>]` | Initialize `.blood/` SQLite WAL database, BLAKE3 CAS, config, and initial checkpoint. |
| `blood run [OPTIONS] -- <CMD...>` | Run a command under ephemeral MITM proxy (`--secret NAME=VALUE@HOST`, `--vcr-record`), AST policy guard, circuit breakers (`--max-steps`, `--max-cost`, `--max-repeats`, `--timeout-secs`), and automatic post-run snapshot. |
| `blood replay <TARGET> -- <CMD...>` | Replay a command offline against recorded VCR cassettes in strict hermetic mode (zero outbound network calls). |
| `blood checkpoint [-m <MSG>]` | Capture a working-tree snapshot as a new causal step. |
| `blood log [--branch <NAME>] [-n <N>]` | Display causal step history walking back from branch HEAD. |
| `blood show <STEP_ID>` | Inspect step metadata, file changes, and payload preview. |
| `blood status` | Show active session, branch, HEAD step, stats, and uncommitted dirty working-tree changes. |
| `blood rewind <STEP_ID> [--stash \| --force]` | Restore the working tree to `<STEP_ID>`. Returns exit code `5` on uncommitted conflicts unless `--stash` or `--force` is specified. |
| `blood fork <BRANCH> [--from <STEP_ID>] [--no-switch]` | Create a new Copy-on-Write logical branch in O(1). |
| `blood blame <PATH> [--step <STEP_ID>]` | Show per-line causal attribution back to the exact step that introduced each line. |
| `blood verify [--base <STEP>] [--head <STEP>] [--strict]` | Run 4-language diff-scoped anti-reward-hacking analysis and record a `verify_result` step. |
| `blood export [--base <STEP>] [--head <STEP>] [--format json\|markdown] [--output <PATH>] [--save-artifact]` | Generate and BLAKE3-attest a `blood.proof.v1` PR Proof Bundle. |
| `blood gc [--dry-run]` | Mark-and-sweep garbage collection of unreachable CAS blobs in `.blood/objects/`. |
| `blood doctor` | Verify config, SQLite WAL/FK/integrity, CAS BLAKE3 hashes, referential integrity, MCP readiness, and Linux isolation tier capabilities. |

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (`ExitCode::OK`) |
| `1` | General runtime, storage, or verification failure (`ExitCode::ERROR`) |
| `2` | Invalid CLI usage or arguments (`ExitCode::USAGE`) |
| `3` | Destructive command blocked by AST policy guard |
| `4` | Execution halted by cost/step/loop/wall-time circuit breaker |
| `5` | `blood rewind` refused due to conflicting uncommitted working-tree changes (`ExitCode::REWIND_CONFLICT`) |

---

## Security & Tiered Linux Isolation Model

1. **Phantom Secret Vault (`blood-proxy`)**: Child processes never receive raw credentials — only deterministic `BLOOD_SECRET_<NAME>_<HEX>` phantom tokens. Real values are injected exclusively on allowlisted HTTPS hosts by the MITM proxy, while `StreamOutputMask` (`aho-corasick`) redacts any accidental leakage across chunk boundaries in stdout/stderr and HTTP responses.
2. **AST Destructive Command Guard (`blood-exec`)**: Parses shell scripts with `tree-sitter-bash` and tracks `virtual_cwd` across `cd`/`pushd`/`popd`, blocking destructive `rm` escaping `workspace_root`, `curl/wget | sh`, `git push --force` / `reset --hard` / `clean -fdx`, `dd of=/dev/...`, `mkfs*`, `chmod -R 777 /`, fork bombs, and out-of-workspace redirections.
3. **Tiered Linux Isolation (`blood-exec`)**: Non-destructively probes host kernel capabilities (`blood doctor`) and degrades gracefully across:
   - `FullNamespaceSeccomp`: unprivileged user/mount namespaces + `seccompiler` BPF syscall filter + `PR_SET_PDEATHSIG` + PGID teardown
   - `SeccompOnly`: `seccompiler` BPF filter (blocking `ptrace`, `kexec_load`, `mount`, `reboot`, `init_module`, `bpf`, etc.) + `PR_SET_PDEATHSIG` + PGID teardown
   - `ProcessGroupOnly`: `PR_SET_PDEATHSIG(SIGKILL)` + RAII `SIGTERM -> grace -> SIGKILL` process-group cleanup (`killpg`)

---

## `blood.proof.v1` Proof Bundle Format

`blood export --format json` produces a canonical, tamper-evident `blood.proof.v1` JSON document containing:
- `schema_version`: `"blood.proof.v1"`
- `generated_at_ms`, `session_id`, `branch_name`, `base_step_id`, `head_step_id`, `step_count`
- `changed_files`: per-file change kind (`added`/`modified`/`deleted`) and `+lines`/`-lines` counts
- `policy_denials`: any destructive commands blocked by the AST policy guard during the range
- `verify_report`: diff-hunk scoped findings across Rust, TypeScript/TSX/JS, Python, and Go (test skipping, tautological assertions, lint/type suppressions, stubs/hardcoded `exit(0)` bypasses)
- `attestation_hash`: 64-character deterministic BLAKE3 hex digest computed over the canonical payload (verifiable via `ProofBundle::verify_attestation()`)

---

## Build, Lint & Test

This workspace enforces strict Rust 2024 guardrails (`unsafe_code = "deny"`, `clippy::all = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`) and uses `ring`-only TLS with zero `aws-lc-rs`/`nasm` dependencies.

```bash
# Verify zero aws-lc-rs / nasm dependencies
cargo tree -e normal | grep -iE 'aws-lc|nasm'

# Format check
cargo fmt --all -- --check

# Strict clippy check across all crates and targets
cargo clippy --workspace --all-targets -- -D warnings

# Run full workspace test suite (100% offline, zero external network calls)
cargo test --workspace
```

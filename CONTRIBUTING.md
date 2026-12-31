# Contributing to Blood

Thank you for your interest in contributing to **Blood**! This guide covers local setup, mandatory offline quality gates, and how to extend the verifier or agent hook adapters.

---

## Development Setup

- **Rust toolchain**: Rust `1.85+` (Edition 2024) with `rustfmt` and `clippy`.
- **Zero native crypto assemblers**: The workspace uses `ring`-only TLS (`rustls`/`tokio-rustls` with `default-features = false` and `ring`). Never introduce `aws-lc-rs` or `nasm`.
- **Strict workspace lints** (enforced in root `Cargo.toml`):
  - `unsafe_code = "deny"`
  - `clippy::all = "deny"`
  - `clippy::unwrap_used = "deny"`
  - `clippy::expect_used = "deny"`
- **Error conventions**: Use `thiserror` in library crates (`blood-core`, `blood-store`, `blood-proxy`, `blood-mcp`, `blood-exec`, `blood-verify`) and reserve `anyhow` for `blood-cli`.

---

## Mandatory Offline Verification Gates

Every pull request must pass all five gates locally before pushing:

```bash
# 1. Verify zero aws-lc-rs / nasm dependencies
! (cargo tree -e normal | grep -qiE 'aws-lc|nasm')

# 2. Formatting check
cargo fmt --all -- --check

# 3. Strict Clippy check across all crates and targets
cargo clippy --workspace --all-targets --locked -- -D warnings

# 4. Documentation build check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# 5. Full offline test suite (zero external network calls)
cargo test --workspace --locked
```

> **Note**: All integration tests must be 100% offline using local loopback servers (`127.0.0.1:0`) or temporary Git/Blood workspaces (`tempfile::tempdir()`).

---

## Adding a Verifier Rule (`crates/blood-verify`)

1. **Implement the rule** in `crates/blood-verify/src/analyzer.rs` (for AST anti-reward-hacking rules across Rust, TypeScript/TSX/JS, Python, Go, or CI YAML) or `crates/blood-verify/src/secrets.rs` (for secret patterns).
2. **Scope to diff hunks**: Ensure the rule only flags newly added or modified lines/hunks so untouched legacy code does not produce noise.
3. **Register SARIF metadata**: Add a `RuleMeta` entry to `KNOWN_RULES` in `crates/blood-verify/src/sarif.rs` so SARIF 2.1.0, GitHub Actions, and GitLab Code Quality outputs carry accurate rule descriptions and severity levels.
4. **Redact sensitive snippets**: If a rule can match credentials or tokens, always redact via `redact_secret()` before constructing `Finding`.
5. **Add unit & integration tests**: Include both positive detection tests and negative false-positive regression tests in `crates/blood-verify/tests/`.

---

## Adding an AI Agent Hook Adapter (`crates/blood-cli`)

1. **Register the agent** in `crates/blood-cli/src/agent_hooks.rs` (config path, hook schema, and install/uninstall merge logic).
2. **Preserve user config & create `.bak` backups**: Always perform atomic temp-file + rename writes, back up existing files to `<file>.bak` on first edit, and preserve unrelated user hooks.
3. **Support `--dry-run` and `--uninstall`**: Every adapter must cleanly preview edits with zero disk writes under `--dry-run` and revert cleanly under `--uninstall`.
4. **Keep `blood hook-event <agent>` fail-open**: Parse the agent's stdin JSON event payload, run `blood-exec` AST policy checks on pre-tool shell commands, record lazy CAS checkpoints on post-tool/stop events, honor `BLOOD_BYPASS=1`, and log internal errors to `<BLOOD_HOME>/hook-errors.log` while exiting `0`.
5. **Add offline tests** in `crates/blood-cli/tests/` verifying install, idempotency, uninstall, and event handling in an isolated temp `HOME`.

---

## Benchmarking Locally

Run the reproducible synthetic multi-language micro-benchmark script:

```sh
./scripts/bench.sh
```

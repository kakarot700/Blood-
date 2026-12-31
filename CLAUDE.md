# CLAUDE.md

Guidance for Claude Code when working with **Blood** (`kakarot700/Blood-`).

## Quick Commands

- `blood verify` — Diff-scoped anti-reward-hacking & secret verification (auto-falls back to `--git-diff` outside `.blood/`; emits zero-ANSI concise output in agent environments).
- `blood verify --staged` — Verify staged Git index changes.
- `blood verify --git-diff origin/main...HEAD --format sarif --output blood.sarif` — Export SARIF 2.1.0.
- `blood status` — Show workspace session, branch, HEAD step, and dirty files.
- `blood checkpoint -m "before edit"` — Capture a BLAKE3/zstd CAS checkpoint.
- `blood rewind <step_id> --stash` — Rewind safely while stashing uncommitted edits.
- `blood blame <path>` — Per-line causal provenance.
- `blood doctor --fix` — Check and auto-remediate workspace SQLite/CAS/`.gitignore` health.

## Native MCP Integration

Claude Code can connect directly to `blood mcp-server` (configured automatically by `blood setup` or `blood install-hooks --agents claude --mcp`) exposing:
- `blood_verify`
- `blood_status`
- `blood_checkpoint`
- `blood_rewind`
- `blood_blame`

See `skills/blood/SKILL.md` for the embedded agent skill specification.

## Developing in This Repo

- **Rust 2024 (`1.85+`)**, 7 workspace crates under `crates/`.
- Strict lints: `unsafe_code = "deny"`, `clippy::all = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`.
- Library crates use `thiserror`; only `blood-cli` uses `anyhow`.
- Zero `aws-lc-rs` / `nasm` in `cargo tree -e normal` (`ring`-only TLS).
- Always run before committing:
  ```sh
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets --locked -- -D warnings
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
  cargo test --workspace --locked
  ```

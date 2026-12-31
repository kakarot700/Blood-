# AGENTS.md

Instructions for AI coding agents working in the **Blood** repository or using `blood` on any codebase.

## Using `blood` Safely

- **Verify before finishing**: Run `blood verify` (auto-falls back to `blood verify --git-diff` outside `.blood/`). Under AI agent environments or pipes, `--format auto` automatically emits zero-ANSI `concise` lines (`file:line:col: severity[rule] msg`).
- **Pre-commit / staged check**: `blood verify --staged`
- **Checkpoints & time-travel**:
  - `blood status` — inspect active session, branch, HEAD step, and dirty files.
  - `blood checkpoint -m "<summary>"` — snapshot working tree before risky edits.
  - `blood rewind <step_id> --stash` — restore a prior checkpoint while preserving dirty edits.
  - `blood blame <relative/path>` — inspect line-level causal provenance.
- **Native MCP tools (`blood mcp-server`)**: When connected via MCP, prefer `blood_verify`, `blood_status`, `blood_checkpoint`, `blood_rewind`, and `blood_blame` (see `skills/blood/SKILL.md`).
- **Emergency bypass**: `BLOOD_BYPASS=1` bypasses `blood hook-event` and shell wrappers without uninstalling hooks.

## Repository Conventions (When Developing Blood Itself)

1. **Workspace lints (non-negotiable)**:
   - `unsafe_code = "deny"`
   - `clippy::all = "deny"`
   - `clippy::unwrap_used = "deny"`
   - `clippy::expect_used = "deny"`
2. **Error handling**:
   - Use `thiserror` in library crates (`blood-core`, `blood-store`, `blood-proxy`, `blood-mcp`, `blood-exec`, `blood-verify`).
   - Reserve `anyhow` for `crates/blood-cli`.
3. **Zero `aws-lc-rs` / `nasm`**:
   - Keep `rustls` and `tokio-rustls` configured with `default-features = false` and `ring` enabled.
4. **100% offline tests**:
   - All tests must run without external network access (use loopback `127.0.0.1:0` servers and `tempfile::tempdir()`).
5. **Mandatory verification gates**:
   ```sh
   ! (cargo tree -e normal | grep -qiE 'aws-lc|nasm')
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --locked -- -D warnings
   RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
   cargo test --workspace --locked
   ```

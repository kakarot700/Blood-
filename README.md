# Blood

Causal Agent Flight Recorder, Per-Step Time-Travel, Deterministic VCR Replay & Anti-Reward-Hacking Verification Kernel.

## Workspace Layout (Phase 1)

- `crates/blood-core` — Core domain types (`SessionId`, `StepId`, `BranchId`, validated 64-char BLAKE3 `BlobHash`, `Session`, `Branch`, `Step`, `StepKind`, `CausalDag`, `FileEntry`, `TreeManifest`, `FileChange`, `LineProvenance`, `PolicyRule`, `BloodConfig`, structured `ExitCode`, and `BloodError`).
- `crates/blood-store` — Storage kernel:
  - SQLite WAL `STRICT` 6-table schema (`sessions`, `branches`, `steps`, `file_snapshots`, `line_provenance`, `artifacts`) + `schema_migrations`.
  - Sharded BLAKE3 + zstd Content-Addressed Store (`.blood/objects/<2-hex>/<62-hex>`) with 1-byte framing headers (`0x00` raw, `0x01` zstd, `0x02` manifest) and atomic temp-file + rename writes.
  - `ignore` + `notify` dirty-path workspace snapshotter.
  - Conflict-safe `rewind` (returns exit code `5` on uncommitted conflicts unless `--stash` or `--force` is passed).
  - O(1) Copy-on-Write `fork` without duplicating CAS blobs.
  - `similar`-backed per-line `blame` / `line_provenance`.
  - Mark-and-sweep `gc` (`--dry-run`) and workspace `doctor`.
- `crates/blood-cli` — `blood` CLI binary (`init`, `checkpoint`, `log`, `show`, `status`, `rewind`, `fork`, `blame`, `gc`, `doctor`) with global `--json` and `--dir <path>` flags.

Planned Phases 2–4 crates: `blood-proxy`, `blood-mcp`, `blood-exec`, `blood-verify`.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

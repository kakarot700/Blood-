---
name: blood
description: Use Blood to verify diffs for reward-hacking and leaked secrets, inspect workspace status, create CAS checkpoints, rewind safely, and check per-line causal blame.
---

# Blood Agent Skill

Blood is a local-first causal flight recorder, per-step time-travel engine, and diff-scoped verification kernel.

## Core Commands

- **Verify changes before finishing**:
  ```sh
  blood verify
  ```
  Outside a `.blood/` workspace, `blood verify` automatically falls back to `blood verify --git-diff` inside a Git repository. Use `blood verify --staged` to verify staged changes or `--format sarif` for SARIF 2.1.0 output.

- **Check workspace status**:
  ```sh
  blood status
  ```
  Shows the active session, branch, HEAD step, and dirty working-tree files.

- **Record a checkpoint before risky edits**:
  ```sh
  blood checkpoint -m "before refactoring auth"
  ```

- **Rewind to a prior step if an edit breaks tests**:
  ```sh
  blood rewind <step_id> --stash
  ```
  Use `--stash` to preserve uncommitted edits in a checkpoint before restoring, or `--force` to overwrite dirty files.

- **Inspect per-line causal attribution**:
  ```sh
  blood blame <relative/path>
  ```

## Native MCP Tools

When connected to `blood mcp-server`, prefer the structured MCP tools:
- `blood_verify` — diff-scoped verification with redacted secret findings
- `blood_status` — workspace, session, branch, and HEAD status
- `blood_checkpoint` — capture a CAS working-tree checkpoint
- `blood_rewind` — rewind to a target step ID
- `blood_blame` — line-level provenance for a file path

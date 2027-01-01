# Blood

[![CI](https://github.com/kakarot700/Blood-/actions/workflows/ci.yml/badge.svg)](https://github.com/kakarot700/Blood-/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/Rust-2024%20(1.88%2B)-orange.svg)](https://www.rust-lang.org)
[![Latest Release](https://img.shields.io/github/v/release/kakarot700/Blood-?display_name=tag)](https://github.com/kakarot700/Blood-/releases)

**The local-first causal flight recorder, per-step time-travel engine, and diff-scoped verification kernel that stops AI coding agents from skipping tests, leaking secrets, or wrecking your repo.**

```text
$ git diff -U1   # An AI agent "fixed" your failing test and hardcoded an API key
+#[ignore]
 fn test_billing_webhook() { ... }
+const OPENAI_KEY: &str = "sk-proj-9kLm2NpQ4rSt6UvW8xYz0AbC3dEf5GhI7jKl";

$ blood verify --git-diff
Verification FAIL (mode=git_diff, range=HEAD~1..HEAD, files=1, hunks=2, findings=2)

src/billing.rs
  L14      [critical] secret.openai_key          Detected potential OpenAI API key (sk-proj-***...7jKl).
  L42      [high]     rust.test_skip             Added #[ignore] disables Rust test execution.

Hint: fix the reported issue(s) or run `blood rewind <step_id> --stash` to restore a clean checkpoint.

$ blood rewind step_01j9k4m2p8 --stash
Rewound to step_01j9k4m2p8 (step step_01j9k4n0x1, restored 1, removed 0)
Stashed dirty state in checkpoint step_01j9k4n0w9
```

---

## Install in 1 Line

**Linux / macOS (SHA256-verified):**
```sh
curl -fsSL https://raw.githubusercontent.com/kakarot700/Blood-/main/install.sh | sh
```

**Windows (PowerShell, SHA256-verified):**
```powershell
irm https://raw.githubusercontent.com/kakarot700/Blood-/main/install.ps1 | iex
```

**Cargo Binstall / Homebrew / Source:**
```sh
cargo binstall blood-cli                     # Prebuilt binary via [package.metadata.binstall]
brew install kakarot700/tap/blood            # Homebrew (rendered from packaging/homebrew/blood.rb.tmpl as `blood.rb` release asset)
cargo install --path crates/blood-cli --locked
```

### 1-Command Setup (All 7 AI Coding Agents)

```sh
blood setup
```

`blood setup` wires shell activation (`zsh`/`bash`/`fish`), hooks for **Claude Code, Cursor, Codex, OpenCode, Windsurf, Gemini CLI, and GitHub Copilot**, native MCP server (`blood mcp-server`), embedded `SKILL.md`, and the managed Git `pre-commit` hook — with `.bak` backups and clean `blood setup --uninstall`.

### Zero-Init Verification (No `.blood/` Required)

```sh
blood verify --git-diff                      # Verify HEAD~1..HEAD (auto-fallback when running `blood verify` in any git repo)
blood verify --staged                        # Verify staged Git index blobs only (pre-commit hook)
blood verify --git-diff origin/main...HEAD --format sarif --output blood.sarif
```

---

## Who Blood Is For

| AI Agent / Vibe Coder | Senior Engineer & OSS Maintainer | Team / Security / Compliance |
| --- | --- | --- |
| **1-command `blood setup`** across all 7 major coding agents + native `blood mcp-server` tools. | **Zero-init `blood verify --git-diff`** catches `#[ignore]`, `test.skip`, tautological `assert!(true)`, deleted tests, and CI sabotage via sub-second local Rust AST analysis. | **Mandatory secret redaction** across 8 high-entropy credential families (`sk-ant-`, `sk-proj-`, `ghp_`, `AKIA`, `AIza`, `xoxb-`, `sk_live_`, PEM keys) + Phantom Secret Vault (`--secret-env`). |
| **Instant per-step `blood rewind`** with `--stash` when an agent goes off the rails. | **Per-line `blood blame`** and **O(1) `blood fork`** track every agent step in a local BLAKE3 + SQLite WAL DAG. | **Tamper-evident `blood.proof.v1`**, **SARIF 2.1.0**, **GitHub Actions**, **GitLab Code Quality**, and **`$0` offline `.blood.zst` VCR bundles**. |

---

## Honest Comparison

| Capability | `blood` | `git` | `gitleaks` | `pre-commit` | `git-ai` |
| --- | :---: | :---: | :---: | :---: | :---: |
| Per-step CAS time-travel (`rewind` / O(1) `fork`) | Yes | Commits only | No | No | No |
| 4-language AST anti-reward-hacking verifier (diff-hunk scoped) | Yes | No | No | Plugin | No |
| Added-lines secret scanner with mandatory redaction | Yes (8 families) | No | Yes (broad) | Plugin | No |
| Ephemeral MITM proxy, Phantom Secret Vault & `$0` VCR replay | Yes | No | No | No | No |
| 7-agent hook installer + native stdio MCP server | Yes | No | No | No | Partial |
| `blood.proof.v1` BLAKE3 attestation + SARIF + GitHub/GitLab CI | Yes | No | SARIF | No | No |
| Drop-in Git hook ecosystem | `.pre-commit-hooks.yaml` | Native | Yes | Native | No |

> `blood` complements `git`, `gitleaks`, and `pre-commit` rather than replacing them: use `blood` for agent-aware AST anti-reward-hacking, per-step causal time-travel, Phantom Secret Vault isolation, and zero-cost VCR replay.

---

## 3-Line GitHub Action (Non-Spammy)

Add to `.github/workflows/blood.yml`:

```yaml
- uses: kakarot700/Blood-@main
  with:
    strict: 'true'
```

By default, the action:
1. Downloads and **SHA256-verifies** the prebuilt `blood` binary (fail-closed by default; set `version: 'source'` to explicitly build from source).
2. Runs `blood verify --git-diff --format github`, emitting inline PR annotations and a `$GITHUB_STEP_SUMMARY` Markdown table.
3. Uploads **SARIF 2.1.0** to GitHub Code Scanning (`upload-sarif: 'true'`).
4. Keeps PRs quiet on clean runs (`comment-on-pass: 'false'`): only posts a single sticky comment (`<!-- blood-verify-sticky -->`) on findings, and updates it in-place to `✅ Blood Verify passed — all previous findings resolved` once fixed.

**Copy-paste badge for your repo:**
```markdown
[![Verified by blood](https://img.shields.io/badge/verified%20by-blood-dc2626?logo=rust)](https://github.com/kakarot700/Blood-)
```

---

## Adaptive Environment Matrix

`blood verify --format auto` (default) adapts automatically via `EnvContext`:

| Environment | Selected Format | Colors / ANSI | Hyperlinks | `$GITHUB_STEP_SUMMARY` |
| --- | --- | --- | --- | --- |
| GitHub Actions (`GITHUB_ACTIONS=true`) | `github` (`::error`/`::warning`/`::notice`) | Off | Off | Appended (unless `--quiet`/`--json`) |
| AI Agent harness (16+ detected) or piped stdout | `concise` (`file:line:col: severity[rule] msg`) | Off (zero ANSI) | Off | Off |
| Interactive TTY (`stdout.is_terminal()`) | `human` (grouped by file + 1-line fix hint) | Base16 ANSI | OSC-8 (when supported) | Off |
| GitLab CI (`--format gitlab`) | `gitlab` (CodeClimate JSON + `CI_PROJECT_DIR`) | Off | Off | Off |
| Code Scanning (`--format sarif`) | `sarif` (SARIF 2.1.0 + BLAKE3 fingerprints) | Off | Off | Off |
| `--json` global flag | `json` (unless `--format sarif\|gitlab` is explicit) | Off | Off | Off |

---

## Architecture (7-Crate Rust 2024 Workspace)

```text
                    +---------------------------------------------------+
                    |                    blood-cli                      |
                    |  setup | verify | run | replay | rewind | fork    |
                    |  checkpoint | log | show | status | blame | export|
                    |  mcp | mcp-server | daemon | bundle | hook | self |
                    +----+--------+--------+--------+--------+----------+
                         |        |        |        |        |
            +------------+        |        |        |        +------------+
            v                     v        v        v                     v
     +-------------+      +------------+ +------+ +------------+   +-------------+
     | blood-store |      | blood-proxy| |blood-| | blood-exec |   |blood-verify |
     | SQLite WAL  |      | MITM + CA  | | mcp  | | bash AST   |   | tree-sitter |
     | BLAKE3 CAS  |      | SSE Tee    | |stdio/| | seccomp    |   | 4-lang diff |
     | Rewind/Fork |      | Vault/VCR  | | HTTP | | PTY + PGID |   | SARIF/CI/PR |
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

---

## Configuration (`.blood.toml`)

Precedence: **CLI flags > `.blood.toml` > `.blood/config.json` > built-in defaults**.

```toml
[workspace]
ignore_patterns = ["target", "node_modules"]
max_blob_bytes = 67108864
zstd_level = 3

[ui]
color = "auto"      # auto | always | never
ascii = false
hyperlinks = true
quiet = false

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

## CLI Reference

Global flags: `--json`, `--dir <PATH>`, `-q`/`--quiet`, `--color <auto|always|never>`, `--no-prompt`, `-y`/`--yes`.

| Command | Description |
| --- | --- |
| `blood setup [--dry-run] [--uninstall]` | 1-command setup wiring shell activation, 7 AI agent hooks, MCP server, `SKILL.md`, and git pre-commit hook. |
| `blood verify [--git-diff [RANGE] \| --staged \| --proof <PATH>] [--verify-signature] [--signing-key <PATH>] [--format <FMT>] [--strict] [-o <PATH>]` | Sub-second local Rust AST anti-reward-hacking, redacted secret verification, and keyed/unkeyed proof verification (`auto\|human\|concise\|text\|json\|sarif\|github\|gitlab`). |
| `blood init [--name <NAME>]` | Initialize `.blood/` SQLite WAL database, BLAKE3 CAS, `.blood.toml`, and `.gitignore`. |
| `blood run [OPTIONS] -- <CMD...>` | Execute under ephemeral MITM proxy (`--secret-env NAME@HOST`, `--vcr-record`), AST policy guard, circuit breakers, and flight recorder. |
| `blood replay <TARGET> -- <CMD...>` | Offline hermetic VCR replay at `$0` API cost. |
| `blood checkpoint [-m <MSG>]` | Capture a BLAKE3 + zstd CAS working-tree snapshot. |
| `blood rewind <STEP_ID> [--stash \| --force]` | Restore working tree to `<STEP_ID>` (exits `5` on dirty conflict unless `--stash`/`--force`). |
| `blood fork <BRANCH> [--from <STEP>]` | Create an O(1) Copy-on-Write logical branch. |
| `blood blame <PATH> [--step <STEP>]` | Per-line causal provenance back to the exact step. |
| `blood log [-n <N>]` / `blood show <STEP>` / `blood status` | Inspect causal step history, file diffs, and dirty working-tree state. |
| `blood export [--format json\|markdown] [-o <PATH>] [--signing-key <PATH>] [--strict]` | Generate a BLAKE3-attested (optionally keyed-MAC signed) `blood.proof.v1` PR Proof Bundle. |
| `blood mcp-server` / `blood mcp stdio\|http [--auth-token <TOKEN>]` | Run the native stdio MCP server or proxy external MCP servers with bearer-token auth (`BLOOD_MCP_AUTH_TOKEN` / auto-generated 32-byte CSPRNG token), policy gating & VCR. |
| `blood daemon start\|stop\|status` | Manage the local background MITM proxy & Phantom Secret Vault daemon. |
| `blood bundle export\|replay [--signing-key <PATH>] [--no-sign] [--verify-signature \| --no-verify-signature]` | Export (secret-gated, keyed BLAKE3-256 signed by default) and offline-replay `$0` BLAKE3-framed `.blood.zst` VCR bundles. |
| `blood hook install\|uninstall` | Manage `.git/hooks/pre-commit` running `blood verify --staged`. |
| `blood install-hooks` / `blood hook-event <AGENT>` | Manage and process hooks across Claude Code, Cursor, Codex, OpenCode, Windsurf, Gemini CLI, and Copilot. |
| `blood activate zsh\|bash\|fish` / `blood skill install` | Print zero-latency shell wrappers or install embedded `SKILL.md`. |
| `blood self update [--check] [--version <TAG>] [--force]` | SHA256-verified self-updater (`ring::digest::SHA256`, HTTPS-only redirects, atomic binary replacement). |
| `blood doctor [--fix]` / `blood gc [--dry-run]` | Diagnose/repair SQLite WAL, CAS integrity, isolation tiers, and garbage-collect unreachable blobs. |

### Exit Codes (`blood_core::ExitCode`)

| Code | Constant | Meaning |
| --- | --- | --- |
| `0` | `ExitCode::OK` | Success |
| `1` | `ExitCode::ERROR` | General runtime or storage error |
| `2` | `ExitCode::USAGE` / `ExitCode::VERIFY_FAILED` | Invalid CLI usage, `blood verify` / `--proof` verification failure, or `--strict` / secret-gated export failure |
| `3` | `ExitCode::POLICY_DENIED` | Destructive command blocked by AST or `.blood.toml` policy guard |
| `4` | `ExitCode::CIRCUIT_BREAKER` | Halted by step, cost, repeat-loop, or wall-time circuit breaker |
| `5` | `ExitCode::REWIND_CONFLICT` | `blood rewind` refused due to uncommitted conflicting working-tree edits |
| `130` / `143` | `SIGINT` / `SIGTERM` | Clean signal shutdown after PGID teardown, proxy drain, and CA cleanup |

---

## Benchmarks

Blood uses sub-second local Rust AST analysis (`tree-sitter`) and BLAKE3/zstd CAS snapshots. Reproduce locally on your own machine:

```sh
./scripts/bench.sh
```

Measured on `blood 0.2.3` (`x86_64-unknown-linux-gnu` release build, synthetic 4-language fixture across Rust, TypeScript, Python, and Go, 5 runs with tracked file mutations between `checkpoint` and `rewind` iterations):

```text
blood verify --git-diff    5 runs  total=291ms  avg=58ms
blood checkpoint           5 runs  total=172ms  avg=34ms
blood rewind               5 runs  total=168ms  avg=33ms
```

Uses `hyperfine` when installed (with a POSIX `date` / `perl` `Time::HiRes` fallback).

---

## Security & Tiered Linux Isolation

- **Phantom Secret Vault**: `--secret-env NAME@HOST` scrubs real credentials from child environments, injects `BLOOD_SECRET_<NAME>_<HEX>` phantom tokens, swaps real values only on allowlisted HTTPS hosts via `ring`-only TLS, and redacts streaming output across chunk boundaries.
- **AST Shell Policy Guard**: `tree-sitter-bash` with `virtual_cwd` tracking blocks destructive `rm`, `curl|sh`, `git push --force`/`reset --hard`, and custom `.blood.toml` rules.
- **Explicit Linux Isolation**: `blood doctor` and `blood run` separately report `probed_tier` and actual `enforced_tier` (`SeccompOnly` via `seccompiler` BPF + `PR_SET_PDEATHSIG` for piped mode on Linux; `ProcessGroupOnly` with RAII `killpg` for PTY/non-Linux). Seccomp installation errors are never silently discarded — strict isolation fails closed, and non-strict mode explicitly surfaces degraded status.

See [SECURITY.md](SECURITY.md) for the full threat model and private vulnerability reporting via GitHub Security Advisories.

---

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, offline verification gates (`fmt`, `clippy --locked -D warnings`, `cargo doc -D warnings`, `cargo test --locked`, zero `aws-lc-rs`/`nasm`), and guides for adding verifier rules or agent hook adapters.

Licensed under the [Apache License 2.0](LICENSE).

# Changelog

All notable changes to **Blood** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.5] - 2027-01-01

### Fixed
- **Relative `--dir` policy bypass (`blood-exec`, `blood-cli`)**: `blood run --dir .` (and any relative workspace root) made the exec guard's workspace root degenerate to `/`, so symlink-alias writes into `.blood` and cd-outside-taint cases were allowed. `resolve_dir` and `CommandPolicyGuard::new` now absolutize relative roots against the process cwd, and lexical normalization of `.` yields `.` instead of `/`.
- **`blood self update` in custom-CA environments (`blood-cli`)**: downloads now trust the OS native root store in addition to webpki roots, so updates work behind corporate TLS-inspecting proxies and with locally installed CAs. TLS handshake failures and CLI errors now show the underlying cause chain instead of only the top-level context message.

### Added
- **Adaptive CI & Diagnostic Renderers (`blood-verify`, `blood-cli`)**:
  - Extended `blood verify --format` to `auto|human|concise|text|json|sarif|github|gitlab` (default `auto`).
  - GitHub Actions workflow command renderer (`--format github`) with strict percent-escaping, multi-line no-column enforcement, and automatic `$GITHUB_STEP_SUMMARY` Markdown table generation.
  - GitLab Code Quality (CodeClimate JSON) renderer (`--format gitlab`) with `CI_PROJECT_DIR` path relativization and deterministic BLAKE3 fingerprints.
  - Grouped Base16 `human` renderer with OSC-8 hyperlinks and fix hints, plus zero-ANSI `concise` renderer for AI agents and pipes.
- **CLI Polish & Self-Updater (`blood-cli`)**:
  - Embedded short git SHA and target triple via `build.rs` in `blood --version`.
  - Complete `after_help` examples across all CLI subcommands.
  - `blood self update` (`--check`, `--version`, `--base-url`) with `ring::digest::SHA256` verification, pure-Rust `.tar.gz`/`.zip` extraction, and atomic executable replacement.
  - Reproducible local micro-benchmark script (`scripts/bench.sh`).
- **Distribution & GitHub Action**:
  - Upgraded `action.yml` with SHA256-verified binary download, SARIF 2.1.0 upload (`github/codeql-action/upload-sarif@v3`), `$GITHUB_STEP_SUMMARY`, and non-spammy sticky PR comments (`comment-on-pass: 'false'`).
  - 5-target `.github/workflows/release.yml` (`x86_64`/`aarch64` Linux, `x86_64`/`aarch64` macOS, `x86_64` Windows) with `SHA256SUMS.txt`.
  - `install.sh`, `install.ps1`, `[package.metadata.binstall]`, and `packaging/homebrew/blood.rb`.
- **Community Health & OSS Docs**:
  - Added `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `llms.txt`, `AGENTS.md`, `CLAUDE.md`, GitHub issue/PR templates, `dependabot.yml`, and rewritten `README.md`.

## [0.2.1] - 2026-12-31

### Security
- Exec guard: block `rm -rf .git`/`.blood`, recursive `chmod` lockouts (incl. owner read/execute removal and paths outside the workspace), forced `git clean`, destructive git ops (`branch -D`, `push --mirror`, `reset --merge`, `checkout -- .`, `restore .`, `stash clear`/`drop`), redirects into `.git`/`.blood`, pipe-to-runtime (`curl`/`wget` piped into `python`/`node`/etc.) and process substitution into shells; `busybox` unwrapping, `virtual_cwd` tainting on leaving the workspace, and `rm -rf` of the workspace root itself.
- Proof bundles: unconditional signature-schema validation in `blood verify --proof`; keyed BLAKE3 signatures are verified by default when a local key exists, `--no-verify-signature` warns when skipped/unavailable/unsigned, and `--verify-signature` remains fail-closed.
- Verifier recall under `--strict`: Python swallowed exceptions and always-equal mocks, TS/JS empty catch blocks and always-equal mocks, Rust/Go swallowed-error, early-return, stub and tautology patterns, CI test-step deletion, and linter/test suppressions, with safe-code false-positive regressions.

### Fixed
- Shim forwarding: `blood run -- <cmd>` now passes `--` so shimmed commands receive their own flags (e.g. `bash -c`) untouched.
- Isolation: non-TTY `blood run` auto-switches to Piped mode so Linux seccomp is enforced; `--pty` opts back in and PTY mode without seccomp is explicitly reported as degraded.
- Store/CLI edges: `blood gc --prune-corrupt`, `blood doctor --fix` gains `--repair` quarantine for corrupt orphan blobs, breaker `--max-repeats N` off-by-one fixed, positional proof file in `blood verify <PROOF_FILE>`, and 1-based step refs (`2` / `#2`) in `show`/`rewind`.

### Changed
- Packaging: Linux release builds move to ubuntu-22.04 (glibc 2.35; drops the GLIBC_2.39 requirement) and `LICENSE` is the exact SPDX Apache-2.0 text.
- Dependencies: toml 1.2, webpki-roots 1.0, brotli-decompressor 6, crossterm 0.29, getrandom 0.4 (migrated to `getrandom::fill` in `blood-core`); GitHub Actions updated (checkout v7, upload-artifact v7, download-artifact v8, github-script v9, rust-toolchain pin).

## [0.2.0] - 2026-12-31

### Added
- Zero-init Git diff verification (`blood verify --git-diff [RANGE]`, `--staged`, auto-fallback outside `.blood/`).
- High-precision added-lines-only secret scanner across 8 `Severity::Critical` rule families with Shannon entropy filtering and mandatory redaction.
- GitHub Code Scanning–compliant SARIF 2.1.0 output (`--format sarif`).
- Managed Git pre-commit hook (`blood hook install|uninstall`), `.pre-commit-hooks.yaml`, and `blood doctor --fix`.
- Pure, unit-testable `EnvContext` & `RenderContext` adaptive UI layer (`--quiet`, `--color`, `--no-color`, `--no-prompt`, `--yes`, `.blood.toml` `[ui]`).
- Multi-agent hooks (`blood install-hooks`, `blood hook-event`) across 7 AI coding agents (Claude Code, Cursor, Codex, OpenCode, Windsurf, Gemini CLI, GitHub Copilot) and 1-command `blood setup`.
- Zero-latency shell wrappers (`blood activate zsh|bash|fish`) and embedded `SKILL.md` (`blood skill install`).
- Native stdio JSON-RPC 2.0 MCP server (`blood mcp-server`) exposing `blood_verify`, `blood_status`, `blood_checkpoint`, `blood_rewind`, and `blood_blame`.
- Background MITM proxy & Phantom Secret Vault daemon (`blood daemon start|stop|status`).
- `$0` offline BLAKE3-framed zstd VCR bundles (`blood bundle export|replay`).

## [0.1.0] - 2026-12-30

### Added
- Initial 7-crate Rust 2024 workspace (`blood-core`, `blood-store`, `blood-proxy`, `blood-mcp`, `blood-exec`, `blood-verify`, `blood-cli`).
- SQLite WAL `STRICT` causal DAG + BLAKE3/zstd CAS snapshots, conflict-safe `rewind`, O(1) CoW `fork`, `similar`-backed `blame`, `gc`, and `doctor`.
- Ephemeral ECDSA P-256 MITM proxy (`ring`-only TLS), Phantom Secret Vault, zero-buffer SSE tee, and hermetic VCR replay.
- MCP JSON-RPC 2.0 stdio and Streamable-HTTP proxy (`blood mcp stdio|http`).
- `tree-sitter-bash` AST destructive command guard, tiered Linux `seccompiler` isolation, live circuit breakers, and `portable-pty` supervision.
- 4-language diff-scoped anti-reward-hacking verifier (Rust, TypeScript/TSX/JS, Python, Go) and `blood.proof.v1` PR Proof Bundles.

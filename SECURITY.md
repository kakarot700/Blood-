# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately via **GitHub Security Advisories**:

- Navigate to **Security -> Advisories -> Report a vulnerability** at <https://github.com/kakarot700/Blood-/security/advisories/new>.
- **Do not** open public issues or pull requests for undisclosed security vulnerabilities.
- Include a minimal reproduction, affected `blood --version` output, host OS/architecture, and expected vs. actual behavior.

We aim to acknowledge reports within 72 hours and coordinate a fix and advisory before public disclosure.

---

## Threat Model & Scope

`blood` is a local-first flight recorder, proxy, and verification kernel designed to defend developer workstations and CI pipelines against accidental or reward-hacking behavior by AI coding agents. Its security boundaries are explicit:

### 1. Ephemeral ECDSA P-256 MITM Proxy (`blood-proxy`)
- **Design**: Generates a per-session or daemon-scoped ephemeral ECDSA P-256 CA (`rcgen` + `ring`, zero `aws-lc-rs`/`nasm`) stored with `0600` permissions and bound strictly to `127.0.0.1`.
- **Guarantee**: Child processes receive `HTTPS_PROXY`, `SSL_CERT_FILE`, and `NODE_EXTRA_CA_CERTS` scoped to the session; the ephemeral CA is never installed into the OS system trust store and is deleted on clean shutdown (`SIGINT`/`SIGTERM` or `blood daemon stop`).
- **Limits**: Processes that pin upstream TLS certificates or ignore proxy environment variables bypass HTTP/HTTPS interception and VCR recording.

### 2. Phantom Secret Vault & Redaction (`blood-proxy`, `blood-verify`)
- **Design**: `--secret-env NAME@HOST` reads the real secret from the parent environment, scrubs it from the child process environment, and injects a deterministic `BLOOD_SECRET_<NAME>_<HEX>` phantom token. Real values are substituted only on allowlisted HTTPS hosts by `blood-proxy`. `StreamOutputMask` (`aho-corasick`) redacts raw secrets across streaming chunk boundaries. `blood-verify` scans added lines for 8 high-entropy secret families and mandatory-redacts snippets in all renderers (Human, Concise, JSON, SARIF, GitHub, GitLab, and `$GITHUB_STEP_SUMMARY`).
- **Limits**:
  - Prefer `--secret-env` over `--secret NAME=VALUE@HOST` to avoid exposing raw values in `/proc/<pid>/cmdline`.
  - Redaction protects against direct or chunk-split secret leakage, not deliberate encoding/exfiltration (e.g., base64/XOR) by a malicious process that already possesses a secret.
  - `blood bundle export` blocks export by default if secrets are detected (`--allow-secrets` overrides explicitly).

### 3. AST Shell Policy Guard (`blood-exec`)
- **Design**: Parses shell commands with `tree-sitter-bash` (tracking `virtual_cwd` across `cd`/`pushd`/`popd`) to block destructive `rm` escaping `workspace_root`, `curl/wget | sh`, `git push --force` / `reset --hard` / `clean -fdx`, `dd of=/dev/...`, `mkfs*`, `chmod -R 777 /`, fork bombs, out-of-workspace redirections, and custom `.blood.toml` `[policy.rules]`.
- **Limits**: Static AST policy guarding is a defense-in-depth safety rail for coding agents, not a hardened sandbox against adversarial kernel exploits or obfuscated arbitrary code execution in other runtimes (Python/Node/compiled binaries).

### 4. Tiered Linux Isolation (`blood-exec` & `seccompiler`)
- **Design**: `blood doctor` explicitly reports both **`probed_tier`** (host kernel capability) and **`enforced_tier`** (what is actually applied per mode):
  - `probed_tier`: `FullNamespaceSeccomp`, `SeccompOnly`, or `ProcessGroupOnly`.
  - `enforced_tier_piped`: `SeccompOnly` on Linux when `seccomp-bpf` is compiled and `[isolation].apply_seccomp = true` (blocking `ptrace`, `kexec_load`, `mount`, `reboot`, `init_module`, `bpf`, etc. with `EPERM`, plus `PR_SET_PDEATHSIG(SIGKILL)` and PGID cleanup).
  - `enforced_tier_pty`: `ProcessGroupOnly` (PTY session + RAII `SIGTERM -> grace -> SIGKILL` `killpg` teardown).
- **Limits**: `blood` is not a replacement for hardware virtualization (Firecracker/microVMs/containers) when running untrusted third-party malware.

### 5. Supply Chain & Self-Update (`blood self update`, `install.sh`, `install.ps1`)
- All official release artifacts are published with `SHA256SUMS.txt`.
- `blood self update` verifies the archive digest via `ring::digest::SHA256` before extracting or atomically replacing the binary, rejecting tampered archives before touching disk.

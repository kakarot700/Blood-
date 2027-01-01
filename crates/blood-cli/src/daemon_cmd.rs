//! Local background daemon (`blood daemon start|stop|status`) managing the MITM proxy
//! and Phantom Secret Vault with `BLOOD_HOME` support, `/healthz`, stale-PID cleanup,
//! and clean `SIGINT`/`SIGTERM` shutdown.

use crate::agent_hooks::resolve_blood_home;
use crate::exec_cmd::{parse_secret_env_spec, parse_secret_spec};
use anyhow::{Context, Result, bail};
use blood_core::{StepId, now_ms};
#[cfg(unix)]
use blood_exec::process_alive;
use blood_proxy::{EphemeralCa, MitmProxy, PhantomVault, ProxyConfig, VcrCassette, VcrMode};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const DAEMON_STATE_FILE: &str = "daemon.json";

/// Persisted daemon metadata written to `<blood_home>/daemon.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonState {
    pub pid: u32,
    pub proxy_addr: String,
    pub ca_cert_path: String,
    pub started_at: i64,
    #[serde(default)]
    pub instance_nonce: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct DaemonSecretsStdin {
    #[serde(default)]
    secrets: Vec<String>,
    #[serde(default)]
    secret_envs: Vec<String>,
}

/// Structured output emitted by `blood daemon start|status|stop`.
#[derive(Debug, Clone, Serialize)]
pub struct DaemonOutput {
    pub action: &'static str,
    pub running: bool,
    pub stale_cleaned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<DaemonState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_snippet: Option<String>,
    pub details: String,
}

/// Options for `blood daemon start`.
#[derive(Debug, Clone, Default)]
pub struct DaemonStartOptions {
    pub listen: String,
    pub secrets: Vec<String>,
    pub secret_envs: Vec<String>,
    pub foreground: bool,
}

/// Returns the `<blood_home>/daemon.json` path.
#[must_use]
pub fn daemon_state_path(blood_home: &Path) -> PathBuf {
    blood_home.join(DAEMON_STATE_FILE)
}

/// Formats a copy-paste shell export snippet for the running daemon.
#[must_use]
pub fn build_env_snippet(state: &DaemonState) -> String {
    format!(
        "export HTTPS_PROXY=\"http://{addr}\" HTTP_PROXY=\"http://{addr}\" SSL_CERT_FILE=\"{ca}\" NODE_EXTRA_CA_CERTS=\"{ca}\"",
        addr = state.proxy_addr,
        ca = state.ca_cert_path
    )
}

/// Reads `daemon.json`, automatically cleaning up stale state if the recorded PID is dead.
///
/// Returns `(Option<live_state>, stale_cleaned)`.
pub fn inspect_daemon_state(blood_home: &Path) -> Result<(Option<DaemonState>, bool)> {
    let state_path = daemon_state_path(blood_home);
    if !state_path.exists() {
        return Ok((None, false));
    }

    let raw = match fs::read_to_string(&state_path) {
        Ok(s) => s,
        Err(_) => {
            let _ = fs::remove_file(&state_path);
            return Ok((None, true));
        }
    };

    let state: DaemonState = match serde_json::from_str(&raw) {
        Ok(s) => s,
        Err(_) => {
            let _ = fs::remove_file(&state_path);
            return Ok((None, true));
        }
    };

    if daemon_is_alive(&state) {
        Ok((Some(state), false))
    } else {
        cleanup_daemon_files(blood_home, Some(&state));
        Ok((None, true))
    }
}

/// Returns `true` when the recorded daemon is alive and answering `/healthz` with its matching
/// PID and per-instance nonce. On Unix, also short-circuits via `process_alive(pid)` before
/// opening a TCP connection.
fn daemon_is_alive(state: &DaemonState) -> bool {
    #[cfg(unix)]
    {
        process_alive(state.pid) && verify_daemon_healthz(state)
    }
    #[cfg(not(unix))]
    {
        verify_daemon_healthz(state)
    }
}

/// Probes `GET /healthz` on the daemon's recorded proxy address and verifies that the
/// responder reports the exact recorded PID and per-instance nonce. Prevents killing an
/// unrelated process on PID reuse or forged `daemon.json`.
pub fn verify_daemon_healthz(state: &DaemonState) -> bool {
    let Ok(addr) = state.proxy_addr.parse::<SocketAddr>() else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let req = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = Vec::new();
    if stream.take(4096).read_to_end(&mut buf).is_err() {
        return false;
    }
    let resp = String::from_utf8_lossy(&buf);
    let Some((_, body)) = resp.split_once("\r\n\r\n") else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body.trim()) else {
        return false;
    };
    let resp_pid = val
        .get("pid")
        .and_then(serde_json::Value::as_u64)
        .and_then(|p| u32::try_from(p).ok());
    if resp_pid != Some(state.pid) {
        return false;
    }
    if let Some(ref expected_nonce) = state.instance_nonce {
        let resp_nonce = val.get("nonce").and_then(serde_json::Value::as_str);
        if resp_nonce != Some(expected_nonce.as_str()) {
            return false;
        }
    }
    true
}

/// Starts the background daemon (or runs in foreground when `opts.foreground` is true).
pub fn execute_daemon_start(opts: DaemonStartOptions) -> Result<DaemonOutput> {
    let blood_home = resolve_blood_home();
    fs::create_dir_all(&blood_home)
        .with_context(|| format!("failed to create BLOOD_HOME {}", blood_home.display()))?;

    let (existing, stale_cleaned) = inspect_daemon_state(&blood_home)?;
    if let Some(state) = existing {
        let snippet = build_env_snippet(&state);
        return Ok(DaemonOutput {
            action: "start",
            running: true,
            stale_cleaned,
            env_snippet: Some(snippet),
            details: format!(
                "daemon already running (pid={}, proxy={})",
                state.pid, state.proxy_addr
            ),
            state: Some(state),
        });
    }

    if opts.foreground {
        execute_daemon_serve(&opts.listen, &opts.secrets, &opts.secret_envs, false)?;
        return Ok(DaemonOutput {
            action: "start",
            running: false,
            stale_cleaned,
            state: None,
            env_snippet: None,
            details: "foreground daemon stopped".to_owned(),
        });
    }

    let exe = std::env::current_exe().context("failed to locate current `blood` executable")?;
    let has_secrets = !opts.secrets.is_empty() || !opts.secret_envs.is_empty();
    let mut cmd = Command::new(exe);
    cmd.args(["daemon", "__serve", "--listen", &opts.listen]);
    if has_secrets {
        cmd.arg("--secrets-stdin");
    }
    cmd.env("BLOOD_HOME", &blood_home)
        .stdin(if has_secrets {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().context("failed to spawn background daemon")?;
    if has_secrets && let Some(mut stdin) = child.stdin.take() {
        let payload = serde_json::to_vec(&DaemonSecretsStdin {
            secrets: opts.secrets.clone(),
            secret_envs: opts.secret_envs.clone(),
        })?;
        stdin
            .write_all(&payload)
            .context("failed to pass secrets to background daemon over stdin")?;
        drop(stdin);
    }
    let child_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            bail!("background daemon exited prematurely with status {status}");
        }
        if let Ok((Some(state), _)) = inspect_daemon_state(&blood_home)
            && state.pid == child_pid
            && TcpStream::connect(&state.proxy_addr).is_ok()
        {
            let snippet = build_env_snippet(&state);
            return Ok(DaemonOutput {
                action: "start",
                running: true,
                stale_cleaned,
                env_snippet: Some(snippet),
                details: format!(
                    "started background daemon (pid={}, proxy={})",
                    state.pid, state.proxy_addr
                ),
                state: Some(state),
            });
        }
        thread::sleep(Duration::from_millis(50));
    }

    let _ = terminate_pid(child_pid);
    bail!("timed out waiting for background daemon to become ready");
}

/// Checks current daemon status, cleaning up any stale `daemon.json`.
pub fn execute_daemon_status() -> Result<DaemonOutput> {
    let blood_home = resolve_blood_home();
    let (state_opt, stale_cleaned) = inspect_daemon_state(&blood_home)?;
    match state_opt {
        Some(state) => {
            let snippet = build_env_snippet(&state);
            Ok(DaemonOutput {
                action: "status",
                running: true,
                stale_cleaned,
                env_snippet: Some(snippet),
                details: format!(
                    "daemon running (pid={}, proxy={})",
                    state.pid, state.proxy_addr
                ),
                state: Some(state),
            })
        }
        None => Ok(DaemonOutput {
            action: "status",
            running: false,
            stale_cleaned,
            state: None,
            env_snippet: None,
            details: if stale_cleaned {
                "daemon not running (cleaned up stale daemon.json)".to_owned()
            } else {
                "daemon not running".to_owned()
            },
        }),
    }
}

/// Stops the running background daemon and cleans up `daemon.json` and temp CA files.
pub fn execute_daemon_stop() -> Result<DaemonOutput> {
    let blood_home = resolve_blood_home();
    let (state_opt, stale_cleaned) = inspect_daemon_state(&blood_home)?;
    let Some(state) = state_opt else {
        return Ok(DaemonOutput {
            action: "stop",
            running: false,
            stale_cleaned,
            state: None,
            env_snippet: None,
            details: if stale_cleaned {
                "daemon was not running (cleaned up stale daemon.json)".to_owned()
            } else {
                "daemon is not running".to_owned()
            },
        });
    };

    terminate_pid(state.pid)?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && daemon_is_alive(&state) {
        thread::sleep(Duration::from_millis(50));
    }
    if daemon_is_alive(&state) {
        force_kill_pid(state.pid);
    }

    cleanup_daemon_files(&blood_home, Some(&state));

    Ok(DaemonOutput {
        action: "stop",
        running: false,
        stale_cleaned,
        state: Some(state.clone()),
        env_snippet: None,
        details: format!("stopped daemon (pid={})", state.pid),
    })
}

/// Internal foreground worker spawned by `blood daemon start`.
pub fn execute_daemon_serve(
    listen: &str,
    secrets: &[String],
    secret_envs: &[String],
    secrets_stdin: bool,
) -> Result<()> {
    let blood_home = resolve_blood_home();
    fs::create_dir_all(&blood_home)
        .with_context(|| format!("failed to create BLOOD_HOME {}", blood_home.display()))?;

    let listen_addr: SocketAddr = listen
        .parse()
        .with_context(|| format!("invalid listen address '{listen}'"))?;

    let mut all_secrets = secrets.to_vec();
    let mut all_secret_envs = secret_envs.to_vec();
    if secrets_stdin {
        let mut raw_stdin = Vec::new();
        std::io::stdin()
            .take(1024 * 1024)
            .read_to_end(&mut raw_stdin)
            .context("failed to read secrets from stdin")?;
        if !raw_stdin.is_empty() {
            let parsed: DaemonSecretsStdin = serde_json::from_slice(&raw_stdin)
                .context("failed to parse daemon secrets JSON from stdin")?;
            all_secrets.extend(parsed.secrets);
            all_secret_envs.extend(parsed.secret_envs);
        }
    }

    let mut vault = PhantomVault::new();
    for spec in &all_secrets {
        let (name, value, hosts) = parse_secret_spec(spec)?;
        vault.register(&name, &value, hosts)?;
    }
    for spec in &all_secret_envs {
        let (name, value, hosts) = parse_secret_env_spec(spec)?;
        vault.register(&name, &value, hosts)?;
    }

    let instance_nonce = StepId::generate().to_string();
    let cfg = ProxyConfig {
        listen_addr,
        vcr_mode: VcrMode::Passthrough,
        enable_healthz: true,
        healthz_nonce: Some(instance_nonce.clone()),
        ..ProxyConfig::default()
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let pid = std::process::id();
    let ca_cert_path = blood_home.join(format!("daemon-ca-{pid}.pem"));

    rt.block_on(async move {
        let ca = Arc::new(EphemeralCa::generate()?);
        let handle = MitmProxy::start(
            cfg,
            ca,
            Arc::new(Mutex::new(vault)),
            Arc::new(Mutex::new(VcrCassette::new())),
            None,
        )
        .await?;
        let ca_pem = handle.ca().ca_cert_pem();
        fs::write(&ca_cert_path, ca_pem).with_context(|| {
            format!("failed to write daemon CA cert {}", ca_cert_path.display())
        })?;

        let state = DaemonState {
            pid,
            proxy_addr: handle.addr().to_string(),
            ca_cert_path: ca_cert_path.display().to_string(),
            started_at: now_ms(),
            instance_nonce: Some(instance_nonce),
        };
        write_daemon_state_atomic(&blood_home, &state)?;

        wait_for_shutdown_signal().await;

        handle.shutdown().await;
        cleanup_daemon_files(&blood_home, Some(&state));
        Ok::<(), anyhow::Error>(())
    })
}

fn write_daemon_state_atomic(blood_home: &Path, state: &DaemonState) -> Result<()> {
    use std::io::Write;
    let target = daemon_state_path(blood_home);
    let rendered = serde_json::to_string_pretty(state)?;
    let mut staged = tempfile::NamedTempFile::new_in(blood_home)
        .with_context(|| format!("failed to create temp file in {}", blood_home.display()))?;
    staged
        .write_all(rendered.as_bytes())
        .with_context(|| format!("failed to write daemon state for {}", target.display()))?;
    staged
        .as_file()
        .sync_all()
        .with_context(|| format!("failed to sync daemon state for {}", target.display()))?;
    staged
        .persist(&target)
        .map_err(|e| e.error)
        .with_context(|| format!("failed to persist daemon state to {}", target.display()))?;
    Ok(())
}

fn cleanup_daemon_files(blood_home: &Path, state: Option<&DaemonState>) {
    let state_path = daemon_state_path(blood_home);
    let _ = fs::remove_file(state_path);
    if let Some(st) = state {
        let ca = PathBuf::from(&st.ca_cert_path);
        if ca.starts_with(blood_home) {
            let _ = fs::remove_file(ca);
        }
    }
}

#[cfg(unix)]
fn terminate_pid(pid: u32) -> Result<()> {
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("failed to send SIGTERM to daemon")?;
    if !status.success() && process_alive(pid) {
        bail!("failed to terminate daemon pid {pid}");
    }
    Ok(())
}

#[cfg(unix)]
fn force_kill_pid(pid: u32) {
    let _ = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(unix))]
fn terminate_pid(pid: u32) -> Result<()> {
    let _ = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    Ok(())
}

#[cfg(not(unix))]
fn force_kill_pid(pid: u32) {
    let _ = terminate_pid(pid);
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn inspect_daemon_state_rejects_unrelated_live_pid_without_matching_healthz() -> Result<()> {
        let dir = tempdir()?;
        let state = DaemonState {
            // Our own process PID is guaranteed alive, but we are NOT serving /healthz on port 1.
            pid: std::process::id(),
            proxy_addr: "127.0.0.1:1".to_owned(),
            ca_cert_path: dir.path().join("ca.pem").display().to_string(),
            started_at: now_ms(),
            instance_nonce: Some("expected-nonce".to_owned()),
        };
        write_daemon_state_atomic(dir.path(), &state)?;

        let (live, stale_cleaned) = inspect_daemon_state(dir.path())?;
        assert!(live.is_none());
        assert!(stale_cleaned);
        assert!(!daemon_state_path(dir.path()).exists());
        Ok(())
    }
}

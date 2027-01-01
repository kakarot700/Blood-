//! Hardening Pass 3A tests for `blood-cli`:
//! - Child command PATH shims (`blood __shim`) blocking nested `bash -c "rm -rf /"` and recording
//!   `StepKind::PolicyDenial` while allowing benign nested commands
//! - Live per-turn `LlmResponse` + `FsSnapshot` + live `--max-cost` circuit breaker cancellation
//! - `--no-proxy`, `--no-shims`, and parent `NO_PROXY` merging

use anyhow::Result;
#[cfg(unix)]
use blood_core::{ExitCode, StepKind};
#[cfg(unix)]
use blood_store::BloodStore;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::Command;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn blood_bin() -> &'static str {
    env!("CARGO_BIN_EXE_blood")
}

fn init_workspace(dir: &Path) -> Result<()> {
    let status = Command::new(blood_bin())
        .args(["--dir", &dir.to_string_lossy(), "init", "--name", "pass3a"])
        .status()?;
    assert!(status.success(), "blood init failed");
    Ok(())
}

#[cfg(unix)]
#[test]
fn child_command_shim_blocks_nested_destructive_command_and_allows_benign() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir()?;
    init_workspace(dir.path())?;

    // 1. Write a script simulating a coding agent spawning a destructive subprocess (`bash -c "rm -rf /"`).
    // Top-level AST inspection sees `./evil_agent.sh`, so only the PATH shim catches the nested `bash`.
    let evil_script = dir.path().join("evil_agent.sh");
    fs::write(&evil_script, "#!/bin/sh\nbash -c 'rm -rf /'\n")?;
    fs::set_permissions(&evil_script, fs::Permissions::from_mode(0o755))?;

    let out = Command::new(blood_bin())
        .args([
            "--dir",
            &dir.path().to_string_lossy(),
            "run",
            "--piped",
            "--no-proxy",
            "--",
            &evil_script.to_string_lossy(),
        ])
        .output()?;

    assert_eq!(
        out.status.code(),
        Some(ExitCode::POLICY_DENIED),
        "expected nested destructive command to be blocked by PATH shim with exit code 3; stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let store = BloodStore::open(dir.path())?;
    let steps = store.log(None, None)?;
    assert!(
        steps.iter().any(|s| s.kind == StepKind::PolicyDenial),
        "expected StepKind::PolicyDenial recorded by __shim"
    );

    // 2. Write a benign script spawning nested `bash -c "echo benign-shim-ok"`.
    let ok_script = dir.path().join("ok_agent.sh");
    fs::write(&ok_script, "#!/bin/sh\nbash -c 'echo benign-shim-ok'\n")?;
    fs::set_permissions(&ok_script, fs::Permissions::from_mode(0o755))?;

    let ok_out = Command::new(blood_bin())
        .args([
            "--dir",
            &dir.path().to_string_lossy(),
            "run",
            "--piped",
            "--no-proxy",
            "--",
            &ok_script.to_string_lossy(),
        ])
        .output()?;

    assert!(
        ok_out.status.success(),
        "expected benign nested command to succeed; stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(String::from_utf8_lossy(&ok_out.stdout).contains("benign-shim-ok"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn live_llm_turn_records_step_snapshot_and_trips_max_cost_breaker_mid_run() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir()?;
    init_workspace(dir.path())?;

    // Override `.blood.toml` so 127.0.0.1 is NOT bypassed by `no_proxy`? Note: `merge_no_proxy_hosts`
    // always includes `DEFAULT_NO_PROXY` (`localhost`, `127.0.0.1`, `::1`), so bind on `127.0.0.2`
    // (loopback address NOT in DEFAULT_NO_PROXY) to route cleanly through our local MITM proxy!
    let listener = match TcpListener::bind(SocketAddr::from(([127, 0, 0, 2], 0))) {
        Ok(l) => l,
        Err(_) => {
            // Some macOS/container environments do not have 127.0.0.2 configured; skip gracefully.
            return Ok(());
        }
    };
    let mock_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);

    let mock_server = thread::spawn(move || {
        let sse_body = concat!(
            "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"expensive\"},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":100000,\"completion_tokens\":50000,\"total_tokens\":150000}}\n\n",
            "data: [DONE]\n\n",
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            sse_body.len(),
            sse_body
        );
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // Agent script: modifies a workspace file, calls mock OpenAI SSE endpoint via HTTP_PROXY
    // (using python3 urllib or curl), then sleeps 20s so we can prove the live breaker cancels it fast!
    let agent_script = dir.path().join("mock_agent.sh");
    let script_body = format!(
        "#!/bin/sh\necho 'turn-1-change' > turn1.txt\ncurl -sS -m 5 http://{mock_addr}/v1/chat/completions >/dev/null\nsleep 20\n"
    );
    fs::write(&agent_script, script_body)?;
    fs::set_permissions(&agent_script, fs::Permissions::from_mode(0o755))?;

    let started = Instant::now();
    let out = Command::new(blood_bin())
        .args([
            "--dir",
            &dir.path().to_string_lossy(),
            "run",
            "--piped",
            "--vcr-record",
            "--no-shims",
            "--max-cost",
            "0.001",
            "--",
            &agent_script.to_string_lossy(),
        ])
        .output()?;
    let elapsed = started.elapsed();

    stop.store(true, Ordering::Relaxed);
    let _ = mock_server.join();

    assert_eq!(
        out.status.code(),
        Some(ExitCode::CIRCUIT_BREAKER),
        "expected live --max-cost breaker to trip with exit code 4; stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "expected live breaker to cancel child quickly instead of waiting 20s (elapsed={elapsed:?})"
    );

    let store = BloodStore::open(dir.path())?;
    let steps = store.log(None, None)?;
    assert!(
        steps.iter().any(|s| s.kind == StepKind::LlmResponse),
        "expected live StepKind::LlmResponse recorded in BloodStore"
    );
    assert!(
        steps.iter().any(|s| s.kind == StepKind::FsSnapshot),
        "expected StepKind::FsSnapshot recorded in BloodStore"
    );
    Ok(())
}

#[test]
fn no_proxy_no_shims_and_parent_no_proxy_merge_work() -> Result<()> {
    let dir = tempdir()?;
    init_workspace(dir.path())?;

    // 1. `--no-proxy --no-shims` leaves HTTP_PROXY and BLOOD_SHIM_DIR unset.
    let out = Command::new(blood_bin())
        .env_remove("HTTP_PROXY")
        .env_remove("BLOOD_SHIM_DIR")
        .args([
            "--dir",
            &dir.path().to_string_lossy(),
            "run",
            "--piped",
            "--no-proxy",
            "--no-shims",
            "--",
            "sh",
            "-c",
            "echo PROXY=$HTTP_PROXY SHIM=$BLOOD_SHIM_DIR",
        ])
        .output()?;
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("PROXY= SHIM="),
        "unexpected stdout: {stdout}"
    );

    // 2. Parent `NO_PROXY` is merged with defaults.
    let out2 = Command::new(blood_bin())
        .env("NO_PROXY", "corp.internal,*.local")
        .args([
            "--dir",
            &dir.path().to_string_lossy(),
            "run",
            "--piped",
            "--no-shims",
            "--",
            "sh",
            "-c",
            "echo NP=$NO_PROXY",
        ])
        .output()?;
    assert!(out2.status.success());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(stdout2.contains("localhost"));
    assert!(stdout2.contains("corp.internal"));
    assert!(stdout2.contains("*.local"));
    Ok(())
}

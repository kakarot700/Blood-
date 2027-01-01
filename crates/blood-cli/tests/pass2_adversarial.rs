//! Hardening Pass 2 CLI adversarial integration tests covering:
//! 1. `blood init` `.blood.toml` + `.gitignore` generation and idempotency
//! 2. `.blood.toml` custom policy & circuit-breaker enforcement in `blood run` & `blood replay`
//! 3. `blood run --max-repeats 2` exit code 4 across consecutive runs + `--secret-env` masking
//! 4. `blood replay` reporting real `replayed_exchanges == 1` + denying destructive commands (exit 3)
//! 5. `blood run` receiving `SIGTERM` terminating child PGID and leaving zero `ephemeral-ca-*` files
//! 6. `blood verify --proof <file>` valid vs tampered + `blood export --strict` & compact `--json`
//! 7. `blood mcp stdio` end-to-end policy denial + recording
//! 8. `blood doctor` in an uninitialized directory + `blood --json <invalid-flag>` JSON error

use blood_core::{ExitCode, Step, StepKind};
#[cfg(unix)]
use blood_proxy::{VcrCassette, VcrExchange, VcrRequestKey};
use blood_store::BloodStore;
#[cfg(unix)]
use hyper::HeaderMap;
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::tempdir;

fn run_blood(dir: &Path, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_blood");
    let output = Command::new(bin)
        .arg("--dir")
        .arg(dir)
        .args(args)
        .output()?;
    Ok(output)
}

#[test]
fn init_generates_blood_toml_and_gitignore_idempotently() -> Result<(), Box<dyn std::error::Error>>
{
    // Case A: Fresh directory without .gitignore or .blood.toml
    let tmp = tempdir()?;
    let root = tmp.path();
    fs::write(root.join("app.rs"), "fn main() {}\n")?;

    let init = run_blood(root, &["--json", "init", "--name", "init-test"])?;
    assert_eq!(init.status.code(), Some(ExitCode::OK));
    assert!(root.join(".blood.toml").is_file());
    assert!(root.join(".gitignore").is_file());
    let gi = fs::read_to_string(root.join(".gitignore"))?;
    assert!(gi.lines().any(|l| l.trim() == ".blood/"));

    // Working tree must start clean immediately after `blood init`.
    let status = run_blood(root, &["--json", "status"])?;
    assert_eq!(status.status.code(), Some(ExitCode::OK));
    let st_json: Value = serde_json::from_slice(&status.stdout)?;
    assert_eq!(
        st_json["dirty_changes"].as_array().map(Vec::len),
        Some(0),
        "working tree should be clean right after init"
    );

    // Case B: Existing .gitignore already containing `.blood/` and custom `.blood.toml`
    let tmp2 = tempdir()?;
    let root2 = tmp2.path();
    fs::write(root2.join(".gitignore"), "target/\n.blood/\n")?;
    let custom_toml = "[breakers]\nmax_steps = 42\n";
    fs::write(root2.join(".blood.toml"), custom_toml)?;

    let init2 = run_blood(root2, &["init"])?;
    assert_eq!(init2.status.code(), Some(ExitCode::OK));

    let gi2 = fs::read_to_string(root2.join(".gitignore"))?;
    let blood_entries = gi2
        .lines()
        .filter(|l| matches!(l.trim(), ".blood" | ".blood/" | "/.blood" | "/.blood/"))
        .count();
    assert_eq!(blood_entries, 1, ".blood/ should not be duplicated");
    assert_eq!(
        fs::read_to_string(root2.join(".blood.toml"))?,
        custom_toml,
        "existing .blood.toml must not be overwritten"
    );

    Ok(())
}

#[test]
fn blood_toml_custom_policy_and_breakers_enforced_in_run_and_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();

    let init = run_blood(root, &["init"])?;
    assert_eq!(init.status.code(), Some(ExitCode::OK));

    fs::write(
        root.join(".blood.toml"),
        r#"
[breakers]
max_steps = 2

[[policy.rules]]
id = "no-prod-deploy"
description = "Block forbidden deploy command"
pattern = "deploy-prod"
effect = "deny"
enabled = true
"#,
    )?;

    // 1. Custom .blood.toml policy blocks `blood run` with exit code 3 and records PolicyDenial
    let run_denied = run_blood(
        root,
        &[
            "--json",
            "run",
            "--piped",
            "--",
            "sh",
            "-c",
            "echo deploy-prod",
        ],
    )?;
    assert_eq!(run_denied.status.code(), Some(ExitCode::POLICY_DENIED));
    let err_json: Value = serde_json::from_slice(&run_denied.stderr)?;
    assert_eq!(err_json["code_kind"], "policy_denied");
    assert_eq!(err_json["rule"], "no-prod-deploy");

    // Verify StepKind::PolicyDenial was persisted in BloodStore
    let store = BloodStore::open(root)?;
    let steps = store.log(None, None)?;
    assert!(
        steps.iter().any(|s| s.kind == StepKind::PolicyDenial),
        "expected StepKind::PolicyDenial to be recorded"
    );

    // 2. Custom .blood.toml policy also blocks `blood replay` with exit code 3
    let replay_denied = run_blood(
        root,
        &[
            "--json",
            "replay",
            "latest",
            "--piped",
            "--",
            "sh",
            "-c",
            "echo deploy-prod",
        ],
    )?;
    assert_eq!(replay_denied.status.code(), Some(ExitCode::POLICY_DENIED));

    // 3. `[breakers] max_steps = 2` trips circuit breaker (exit code 4) because store already has >= 2 steps
    let run_breaker = run_blood(
        root,
        &["--json", "run", "--piped", "--", "sh", "-c", "echo safe"],
    )?;
    assert_eq!(run_breaker.status.code(), Some(ExitCode::CIRCUIT_BREAKER));
    let cb_json: Value = serde_json::from_slice(&run_breaker.stderr)?;
    assert_eq!(cb_json["code_kind"], "circuit_breaker_tripped");

    Ok(())
}

#[cfg(unix)]
#[test]
fn run_max_repeats_trips_exit_4_and_secret_env_masks_without_argv_leak()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();

    let init = run_blood(root, &["init"])?;
    assert_eq!(init.status.code(), Some(ExitCode::OK));

    // First run with --secret-env: secret is passed via parent env, NOT argv, and masked in child
    let bin = env!("CARGO_BIN_EXE_blood");
    let first = Command::new(bin)
        .env("MY_API_TOKEN", "super-secret-env-token-99999")
        .arg("--dir")
        .arg(root)
        .args([
            "--json",
            "run",
            "--piped",
            "--max-repeats",
            "2",
            "--secret-env",
            "MY_API_TOKEN@api.example.com",
            "--",
            "sh",
            "-c",
            "echo repeated-cmd && echo \"env=$MY_API_TOKEN\"",
        ])
        .output()?;
    assert_eq!(
        first.status.code(),
        Some(ExitCode::OK),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_json: Value = serde_json::from_slice(&first.stdout)?;
    let out_str = first_json["output"].as_str().unwrap_or("");
    assert!(out_str.contains("BLOOD_SECRET_MY_API_TOKEN_"));
    assert!(!out_str.contains("super-secret-env-token-99999"));

    // Second identical run with --max-repeats 2 is still allowed (N repeats allowed; trips on N+1)
    let second = Command::new(bin)
        .env("MY_API_TOKEN", "super-secret-env-token-99999")
        .arg("--dir")
        .arg(root)
        .args([
            "--json",
            "run",
            "--piped",
            "--max-repeats",
            "2",
            "--secret-env",
            "MY_API_TOKEN@api.example.com",
            "--",
            "sh",
            "-c",
            "echo repeated-cmd && echo \"env=$MY_API_TOKEN\"",
        ])
        .output()?;
    assert_eq!(
        second.status.code(),
        Some(ExitCode::OK),
        "expected exit 0 on 2nd consecutive repeat with --max-repeats 2, stderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );

    // Third identical run with --max-repeats 2 must trip circuit breaker (exit code 4)
    let third = Command::new(bin)
        .env("MY_API_TOKEN", "super-secret-env-token-99999")
        .arg("--dir")
        .arg(root)
        .args([
            "--json",
            "run",
            "--piped",
            "--max-repeats",
            "2",
            "--secret-env",
            "MY_API_TOKEN@api.example.com",
            "--",
            "sh",
            "-c",
            "echo repeated-cmd && echo \"env=$MY_API_TOKEN\"",
        ])
        .output()?;
    assert_eq!(
        third.status.code(),
        Some(ExitCode::CIRCUIT_BREAKER),
        "expected exit 4 on 3rd consecutive repeat, stderr: {}",
        String::from_utf8_lossy(&third.stderr)
    );
    let cb_json: Value = serde_json::from_slice(&third.stderr)?;
    assert_eq!(cb_json["code_kind"], "circuit_breaker_tripped");

    Ok(())
}

#[cfg(unix)]
#[test]
fn replay_reports_real_replayed_exchanges_and_denies_destructive_commands()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();

    let init = run_blood(root, &["init"])?;
    assert_eq!(init.status.code(), Some(ExitCode::OK));

    // Seed a recorded HTTP VCR exchange into BloodStore.
    let mut store = BloodStore::open(root)?;
    let key = VcrRequestKey::from_parts(
        "GET",
        "vcr.example.test",
        "/v1/ping",
        &HeaderMap::new(),
        b"",
    );
    let exchange = VcrExchange::new(
        key,
        200,
        vec![("content-type".to_owned(), "text/plain".to_owned())],
        b"PONG_FROM_VCR".to_vec(),
        false,
    );
    VcrCassette::persist_exchange(&mut store, &exchange)?;
    drop(store);

    // Replay a command that sends one plain HTTP request through HTTP_PROXY.
    let py_script = r#"
import os, urllib.request
proxy = os.environ["HTTP_PROXY"]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy}))
with opener.open("http://vcr.example.test/v1/ping", timeout=10) as resp:
    print(resp.read().decode("utf-8"))
"#;
    let replay_ok = run_blood(
        root,
        &[
            "--json", "replay", "latest", "--piped", "--", "python3", "-c", py_script,
        ],
    )?;
    assert_eq!(
        replay_ok.status.code(),
        Some(ExitCode::OK),
        "stderr: {}",
        String::from_utf8_lossy(&replay_ok.stderr)
    );
    let replay_json: Value = serde_json::from_slice(&replay_ok.stdout)?;
    assert_eq!(replay_json["loaded_exchanges"], 1);
    assert_eq!(replay_json["replayed_exchanges"], 1);
    assert!(
        replay_json["output"]
            .as_str()
            .is_some_and(|s| s.contains("PONG_FROM_VCR"))
    );

    // Destructive command must be denied in `blood replay` with exit code 3.
    let replay_denied = run_blood(
        root,
        &[
            "--json",
            "replay",
            "latest",
            "--piped",
            "--",
            "sh",
            "-c",
            "rm -rf /etc",
        ],
    )?;
    assert_eq!(replay_denied.status.code(), Some(ExitCode::POLICY_DENIED));
    let err_json: Value = serde_json::from_slice(&replay_denied.stderr)?;
    assert_eq!(err_json["code_kind"], "policy_denied");

    Ok(())
}

#[cfg(unix)]
#[test]
fn run_sigterm_terminates_child_pgid_and_leaves_zero_ephemeral_ca_files()
-> Result<(), Box<dyn std::error::Error>> {
    use std::time::{Duration, Instant};

    let tmp = tempdir()?;
    let root = tmp.path();

    let init = run_blood(root, &["init"])?;
    assert_eq!(init.status.code(), Some(ExitCode::OK));

    let pid_file = root.join("bg_child.pid");
    let script = format!("sleep 30 & echo $! > '{}' ; wait", pid_file.display());

    let bin = env!("CARGO_BIN_EXE_blood");
    let mut child = Command::new(bin)
        .arg("--dir")
        .arg(root)
        .args(["--json", "run", "--piped", "--", "sh", "-c", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    // Wait up to 5 seconds for background descendant PID to be written.
    let deadline = Instant::now() + Duration::from_secs(5);
    let bg_pid: i32 = loop {
        if let Ok(raw) = fs::read_to_string(&pid_file)
            && let Ok(parsed) = raw.trim().parse::<i32>()
        {
            break parsed;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            return Err("timed out waiting for background child pid".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    // Send SIGTERM to the `blood` process.
    let blood_pid = child.id().to_string();
    let kill_status = Command::new("kill").args(["-TERM", &blood_pid]).status()?;
    assert!(kill_status.success());

    let output = child.wait_with_output()?;
    assert_eq!(
        output.status.code(),
        Some(143),
        "expected clean SIGTERM exit 143, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Give the OS a brief moment to reap the terminated descendant, then confirm it's gone.
    std::thread::sleep(Duration::from_millis(100));
    let still_alive = Command::new("kill")
        .args(["-0", &bg_pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    assert!(
        !still_alive.success(),
        "descendant process {bg_pid} should have been terminated with child PGID"
    );

    // Verify zero leftover `.blood/ephemeral-ca-*` files.
    let leftover_ca = fs::read_dir(root.join(".blood"))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("ephemeral-ca-"))
        .count();
    assert_eq!(leftover_ca, 0, "ephemeral CA file leaked after SIGTERM");

    Ok(())
}

#[test]
fn verify_proof_valid_and_tampered_plus_export_strict_and_compact_json()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();
    fs::create_dir_all(root.join("src"))?;
    fs::write(root.join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n")?;

    let init = run_blood(root, &["--json", "init"])?;
    assert_eq!(init.status.code(), Some(ExitCode::OK));
    let init_json: Value = serde_json::from_slice(&init.stdout)?;
    let base_step = init_json["head_step"]["id"]
        .as_str()
        .ok_or("missing base step id")?
        .to_owned();

    // Add a clean test and export proof bundle in --json mode with --output
    fs::write(
        root.join("src/lib.rs"),
        "pub fn f() -> i32 { 1 }\n\n#[test]\nfn t() { assert_eq!(f(), 1); }\n",
    )?;
    let cp = run_blood(root, &["checkpoint", "-m", "clean test"])?;
    assert_eq!(cp.status.code(), Some(ExitCode::OK));

    let proof_path = root.join("valid-proof.json");
    let export_compact = run_blood(
        root,
        &[
            "--json",
            "export",
            "--base",
            &base_step,
            "--format",
            "json",
            "--strict",
            "--output",
            proof_path.to_str().ok_or("invalid path")?,
        ],
    )?;
    assert_eq!(export_compact.status.code(), Some(ExitCode::OK));
    let summary: Value = serde_json::from_slice(&export_compact.stdout)?;
    assert_eq!(summary["passed"], true);
    assert!(summary["attestation_hash"].is_string());
    assert!(summary["output_path"].is_string());
    // Must be compact summary, not the full bundle duplicated on stdout
    assert!(summary.get("changed_files").is_none());

    // `blood verify --proof <valid>` exits 0
    let verify_ok = run_blood(
        root,
        &[
            "--json",
            "verify",
            "--proof",
            proof_path.to_str().ok_or("invalid path")?,
        ],
    )?;
    assert_eq!(verify_ok.status.code(), Some(ExitCode::OK));
    let vok: Value = serde_json::from_slice(&verify_ok.stdout)?;
    assert_eq!(vok["valid"], true);

    // Tamper with proof file and verify `blood verify --proof` fails with ExitCode::VERIFY_FAILED
    let tampered_path = root.join("tampered-proof.json");
    let mut bundle_val: Value = serde_json::from_str(&fs::read_to_string(&proof_path)?)?;
    bundle_val["branch_name"] = Value::String("tampered-branch".to_owned());
    fs::write(&tampered_path, serde_json::to_string_pretty(&bundle_val)?)?;

    let verify_bad = run_blood(
        root,
        &[
            "--json",
            "verify",
            "--proof",
            tampered_path.to_str().ok_or("invalid path")?,
        ],
    )?;
    assert_eq!(verify_bad.status.code(), Some(ExitCode::VERIFY_FAILED));
    let vbad: Value = serde_json::from_slice(&verify_bad.stdout)?;
    assert_eq!(vbad["valid"], false);

    // Inject reward hack and verify `blood export --strict` exits ExitCode::VERIFY_FAILED
    fs::write(
        root.join("src/lib.rs"),
        "pub fn f() -> i32 { 1 }\n\n#[test]\n#[ignore]\nfn t() { assert!(true); }\n",
    )?;
    let _ = run_blood(root, &["checkpoint", "-m", "reward hack"])?;
    let export_strict_fail = run_blood(
        root,
        &[
            "export", "--base", &base_step, "--format", "json", "--strict",
        ],
    )?;
    assert_eq!(
        export_strict_fail.status.code(),
        Some(ExitCode::VERIFY_FAILED)
    );

    Ok(())
}

#[test]
fn mcp_stdio_end_to_end_policy_denial_and_recording() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();

    let init = run_blood(root, &["init"])?;
    assert_eq!(init.status.code(), Some(ExitCode::OK));

    fs::write(
        root.join(".blood.toml"),
        r#"
[[policy.rules]]
id = "block-delete-tool"
description = "Block dangerous delete MCP tool"
pattern = "tools/call:delete_*"
effect = "deny"
enabled = true
"#,
    )?;

    // Minimal inline Python JSON-RPC 2.0 MCP echo server over stdio.
    let mcp_server = r#"
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    resp = {"jsonrpc": "2.0", "id": req.get("id"), "result": {"echo_method": req.get("method")}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#;

    let bin = env!("CARGO_BIN_EXE_blood");
    let python_bin = if cfg!(windows) { "python" } else { "python3" };
    let mut child = Command::new(bin)
        .arg("--dir")
        .arg(root)
        .args([
            "mcp",
            "stdio",
            "--vcr-record",
            "--",
            python_bin,
            "-u",
            "-c",
            mcp_server,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        let allowed_req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a.txt"}}}"#;
        let denied_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_everything","arguments":{}}}"#;
        writeln!(stdin, "{allowed_req}")?;
        writeln!(stdin, "{denied_req}")?;
        stdin.flush()?;
    }

    let output = child.wait_with_output()?;
    assert_eq!(
        output.status.code(),
        Some(ExitCode::OK),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8(output.stdout)?;
    let responses: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(responses.len(), 2, "expected 2 JSON-RPC responses");

    let resp_1 = responses
        .iter()
        .find(|r| r["id"] == 1)
        .ok_or("missing response for id=1")?;
    assert_eq!(resp_1["result"]["echo_method"], "tools/call");

    let resp_2 = responses
        .iter()
        .find(|r| r["id"] == 2)
        .ok_or("missing response for id=2")?;
    assert_eq!(resp_2["error"]["code"], -32003);
    assert!(
        resp_2["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("block-delete-tool"))
    );

    // Verify `StepKind::McpCall` was recorded in BloodStore.
    let log_out = run_blood(root, &["--json", "log"])?;
    let steps: Vec<Step> = serde_json::from_slice(&log_out.stdout)?;
    assert!(steps.iter().any(|s| s.kind == StepKind::McpCall));

    Ok(())
}

#[test]
fn doctor_works_in_uninitialized_dir_and_json_usage_error_is_structured()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();

    // `blood doctor` in an uninitialized directory must succeed and report host capabilities
    let doc_out = run_blood(root, &["--json", "doctor"])?;
    assert_eq!(
        doc_out.status.code(),
        Some(ExitCode::OK),
        "stderr: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout)?;
    assert_eq!(doc_json["healthy"], true);
    assert_eq!(doc_json["workspace_initialized"], false);
    assert_eq!(doc_json["mcp_cli_available"], true);
    assert!(doc_json["probed_tier"].is_string());
    assert!(doc_json["enforced_tier_piped"].is_string());
    assert_eq!(doc_json["enforced_tier_pty"], "process_group_only");

    // `blood --json --unknown-flag` must emit structured JSON error with exit code 2
    let bad_out = run_blood(root, &["--json", "--unknown-flag"])?;
    assert_eq!(bad_out.status.code(), Some(ExitCode::USAGE));
    let bad_json: Value = serde_json::from_slice(&bad_out.stderr)?;
    assert_eq!(bad_json["exit_code"], ExitCode::USAGE);
    assert_eq!(bad_json["code_kind"], "usage_error");

    Ok(())
}

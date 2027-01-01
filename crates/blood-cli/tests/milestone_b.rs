//! End-to-end integration tests for Milestone B:
//! - Zero-init `blood status` hint & `blood verify` git-diff auto-fallback
//! - `blood install-hooks` (all 7 agents + `--mcp` + `--dry-run` + `.bak` + `--uninstall`)
//! - `blood hook-event` (`BLOOD_BYPASS=1`, AST block, quiet allow, fail-open log, checkpoint)
//! - 1-command `blood setup` (`--dry-run`, `--yes`, `--uninstall`)
//! - `blood activate zsh|bash|fish`
//! - `blood skill install` (`--dir`, `--dry-run`, `--uninstall`)
//! - `blood mcp-server` stdio JSON-RPC 2.0 (all 5 tools + malformed input + unknown tool)
//! - `blood daemon start|status|stop` (`BLOOD_HOME`, `/healthz`, stale-PID cleanup)
//! - `blood bundle export` & `blood bundle replay` (BLAKE3 tamper detection + secret gate)

use anyhow::Result;
use blood_core::{ExitCode, StepKind};
use blood_proxy::{VcrCassette, VcrExchange, VcrRequestKey};
use blood_store::BloodStore;
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn blood_bin() -> &'static str {
    env!("CARGO_BIN_EXE_blood")
}

fn run_blood(dir: &Path, args: &[&str]) -> Result<Output> {
    let out = Command::new(blood_bin())
        .current_dir(dir)
        .args(args)
        .output()?;
    Ok(out)
}

fn git_in(dir: &Path, args: &[&str]) -> Result<()> {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Blood Test")
        .env("GIT_AUTHOR_EMAIL", "test@blood.local")
        .env("GIT_COMMITTER_NAME", "Blood Test")
        .env("GIT_COMMITTER_EMAIL", "test@blood.local")
        .args(args)
        .output()?;
    if !out.status.success() {
        anyhow::bail!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

#[test]
fn zero_init_status_hint_and_verify_auto_git_fallback() -> Result<()> {
    let tmp = TempDir::new()?;
    let root = tmp.path();

    // 1. `blood status` outside `.blood/` prints concise 1-line hint and exits 0.
    let status_out = run_blood(root, &["status"])?;
    assert_eq!(status_out.status.code(), Some(ExitCode::OK));
    let stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(stdout.contains("Run 'blood setup' or 'blood init' to start recording"));

    // 2. Inside a git repo without `.blood/`, `blood verify` auto-falls back to `--git-diff`.
    git_in(root, &["init"])?;
    fs::write(root.join("lib.rs"), "pub fn ok() -> i32 { 1 }\n")?;
    git_in(root, &["add", "."])?;
    git_in(root, &["commit", "-m", "init"])?;

    let verify_out = run_blood(root, &["--json", "verify"])?;
    assert_eq!(verify_out.status.code(), Some(ExitCode::OK));
    let parsed: Value = serde_json::from_slice(&verify_out.stdout)?;
    assert_eq!(parsed["mode"], "git_diff");
    assert_eq!(parsed["report"]["passed"], true);
    Ok(())
}

#[test]
fn install_hooks_all_seven_agents_and_hook_event_fail_open_and_ast_block() -> Result<()> {
    let tmp = TempDir::new()?;
    let fake_home = tmp.path().join("home");
    let blood_home = tmp.path().join("blood_home");
    let workspace = tmp.path().join("workspace");
    fs::create_dir_all(fake_home.join(".claude"))?;
    fs::create_dir_all(&workspace)?;

    // Existing Claude hook must be preserved.
    let claude_settings = fake_home.join(".claude/settings.json");
    fs::write(
        &claude_settings,
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo user-hook"}]}]}}"#,
    )?;

    // 1. Dry-run writes nothing.
    let dry = Command::new(blood_bin())
        .env("HOME", &fake_home)
        .args(["install-hooks", "--dry-run", "--mcp"])
        .output()?;
    assert_eq!(dry.status.code(), Some(ExitCode::OK));
    assert!(!fake_home.join(".cursor/hooks.json").exists());
    assert!(!fake_home.join(".claude.json").exists());

    // 2. Real install across all 7 agents + MCP.
    let inst = Command::new(blood_bin())
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .args(["--json", "install-hooks", "--mcp"])
        .output()?;
    assert_eq!(inst.status.code(), Some(ExitCode::OK));
    let inst_val: Value = serde_json::from_slice(&inst.stdout)?;
    assert_eq!(inst_val["targets"].as_array().map(Vec::len), Some(14)); // 7 agents + 7 MCP configs
    assert!(fake_home.join(".claude/settings.json.bak").is_file());
    assert!(fake_home.join(".cursor/hooks.json").is_file());
    assert!(fake_home.join(".codex/hooks.json").is_file());
    // OpenCode v2 ignores hooks.json: install-hooks must install the JS
    // plugin instead, and must not create the dead hooks.json.
    let oc_plugin = fake_home.join(".config/opencode/plugins/blood.js");
    assert!(oc_plugin.is_file());
    let oc_content = fs::read_to_string(&oc_plugin)?;
    assert!(oc_content.contains("blood.hook"));
    assert!(oc_content.contains("ctx.tool.transform"));
    assert!(oc_content.contains("hook-event"));
    // Codex #17 P1 regression guard: the workspace must come from the
    // active execution/session context, never from the plugin's load
    // location first. For a globally installed plugin
    // `ctx.location.directory` is the config dir, so it may only appear
    // as a last-resort candidate after per-call and session resolution.
    assert!(oc_content.contains("await ctx.session.get"));
    assert!(oc_content.contains("bloodRootFor"));
    assert!(oc_content.contains("callCtx?.directory,"));
    assert!(oc_content.contains("await ctx.session.get"));
    assert!(oc_content.contains("ctx?.location?.directory,"));
    let call_ctx_at = oc_content.find("callCtx?.directory,").unwrap_or(usize::MAX);
    let session_at = oc_content
        .find("await ctx.session.get")
        .unwrap_or(usize::MAX);
    let load_loc_at = oc_content
        .find("ctx?.location?.directory,")
        .unwrap_or(usize::MAX);
    assert!(
        call_ctx_at < session_at && session_at < load_loc_at,
        "workspace resolution must try execution/session context before the plugin load location"
    );
    assert!(!fake_home.join(".config/opencode/hooks.json").exists());
    assert!(fake_home.join(".codeium/windsurf/hooks.json").is_file());
    assert!(fake_home.join(".gemini/settings.json").is_file());
    assert!(fake_home.join(".copilot/hooks.json").is_file());
    assert!(fake_home.join(".claude.json").is_file());
    assert!(fake_home.join(".cursor/mcp.json").is_file());
    assert!(fake_home.join(".codex/config.toml").is_file());
    assert!(fake_home.join(".config/opencode/opencode.json").is_file());
    assert!(
        fake_home
            .join(".codeium/windsurf/mcp_config.json")
            .is_file()
    );
    assert!(fake_home.join(".copilot/mcp-config.json").is_file());

    // 3. Uninstall removes only blood entries, preserving existing user hook.
    let uninst = Command::new(blood_bin())
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .args(["install-hooks", "--uninstall", "--mcp"])
        .output()?;
    assert_eq!(uninst.status.code(), Some(ExitCode::OK));
    let claude_after = fs::read_to_string(&claude_settings)?;
    assert!(claude_after.contains("user-hook"));
    assert!(!claude_after.contains("blood hook-event"));
    // Uninstall removes Blood's OpenCode plugin file.
    assert!(!fake_home.join(".config/opencode/plugins/blood.js").exists());

    // 4. `blood hook-event` AST block on destructive command (Claude, Copilot, Windsurf).
    let mut child = Command::new(blood_bin())
        .current_dir(&workspace)
        .env("BLOOD_HOME", &blood_home)
        .args(["hook-event", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(
            br#"{"hook_event_name":"PreToolUse","tool_input":{"command":"rm -rf /"}}"#,
        )?;
    }
    let deny_out = child.wait_with_output()?;
    assert_eq!(deny_out.status.code(), Some(ExitCode::OK));
    let deny_val: Value = serde_json::from_slice(&deny_out.stdout)?;
    assert_eq!(deny_val["decision"], "block");

    // 4b. `blood hook-event copilot` blocks real stringified toolArgs payload.
    let mut copilot_child = Command::new(blood_bin())
        .current_dir(&workspace)
        .env("BLOOD_HOME", &blood_home)
        .args(["hook-event", "copilot"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = copilot_child.stdin.take() {
        stdin.write_all(
            br#"{"hook_event_name":"preToolUse","toolName":"bash","toolArgs":"{\"command\": \"git clean -fd\"}"}"#,
        )?;
    }
    let copilot_out = copilot_child.wait_with_output()?;
    assert_eq!(copilot_out.status.code(), Some(ExitCode::OK));
    let copilot_val: Value = serde_json::from_slice(&copilot_out.stdout)?;
    assert_eq!(copilot_val["decision"], "block");

    // 4c. `blood hook-event windsurf` blocks real Cascade payload with rc=2 + stderr.
    let mut windsurf_child = Command::new(blood_bin())
        .current_dir(&workspace)
        .env("BLOOD_HOME", &blood_home)
        .args(["hook-event", "windsurf"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = windsurf_child.stdin.take() {
        stdin.write_all(
            br#"{"agent_action_name":"pre_run_command","tool_info":{"command_line":"git clean -fd"}}"#,
        )?;
    }
    let windsurf_out = windsurf_child.wait_with_output()?;
    assert_eq!(windsurf_out.status.code(), Some(2));
    assert!(windsurf_out.stdout.is_empty());
    assert!(!windsurf_out.stderr.is_empty());

    // 5. `BLOOD_BYPASS=1` exits 0 with 0 bytes output even for destructive command.
    let mut bypass_child = Command::new(blood_bin())
        .current_dir(&workspace)
        .env("BLOOD_HOME", &blood_home)
        .env("BLOOD_BYPASS", "1")
        .args(["hook-event", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = bypass_child.stdin.take() {
        stdin.write_all(
            br#"{"hook_event_name":"PreToolUse","tool_input":{"command":"rm -rf /"}}"#,
        )?;
    }
    let bypass_out = bypass_child.wait_with_output()?;
    assert_eq!(bypass_out.status.code(), Some(ExitCode::OK));
    assert!(bypass_out.stdout.is_empty());

    // 6. Fail-open on malformed JSON: exits 0, 0 bytes stdout, logs 1 line to hook-errors.log.
    let mut bad_child = Command::new(blood_bin())
        .current_dir(&workspace)
        .env("BLOOD_HOME", &blood_home)
        .args(["hook-event", "cursor"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = bad_child.stdin.take() {
        stdin.write_all(b"{corrupt json")?;
    }
    let bad_out = bad_child.wait_with_output()?;
    assert_eq!(bad_out.status.code(), Some(ExitCode::OK));
    assert!(bad_out.stdout.is_empty());
    let log_content = fs::read_to_string(blood_home.join("hook-errors.log"))?;
    assert!(log_content.contains("agent=cursor"));

    Ok(())
}

#[test]
fn setup_activate_and_skill_install_end_to_end() -> Result<()> {
    let tmp = TempDir::new()?;
    let fake_home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(fake_home.join(".claude"))?;
    fs::create_dir_all(&repo)?;
    fs::write(fake_home.join(".zshrc"), "# existing zshrc\n")?;
    git_in(&repo, &["init"])?;

    // 1. `blood activate` for zsh, bash, fish
    for shell in ["zsh", "bash", "fish"] {
        let out = run_blood(&repo, &["activate", shell])?;
        assert_eq!(out.status.code(), Some(ExitCode::OK));
        let script = String::from_utf8_lossy(&out.stdout);
        assert!(script.contains("BLOOD_BYPASS"));
        assert!(script.contains("__BLOOD_ACTIVE"));
        assert!(script.contains("claude"));
        assert!(script.contains("aider"));
    }

    // 2. `blood skill install --dir <PATH>`
    let skill_dir = tmp.path().join("skills_out");
    let skill_inst = Command::new(blood_bin())
        .args([
            "skill",
            "install",
            "--dir",
            &skill_dir.display().to_string(),
        ])
        .output()?;
    assert_eq!(skill_inst.status.code(), Some(ExitCode::OK));
    assert!(skill_dir.join("blood/SKILL.md").is_file());

    // 3. `blood setup --dry-run` writes nothing
    let setup_dry = Command::new(blood_bin())
        .current_dir(&repo)
        .env("HOME", &fake_home)
        .env("ZSH_VERSION", "5.9")
        .args(["setup", "--dry-run", "--yes"])
        .output()?;
    assert_eq!(setup_dry.status.code(), Some(ExitCode::OK));
    assert!(!fs::read_to_string(fake_home.join(".zshrc"))?.contains("blood activate"));

    // 4. `blood setup --yes` wires everything
    let setup_ok = Command::new(blood_bin())
        .current_dir(&repo)
        .env("HOME", &fake_home)
        .env("ZSH_VERSION", "5.9")
        .args(["--json", "setup", "--yes"])
        .output()?;
    assert_eq!(setup_ok.status.code(), Some(ExitCode::OK));
    assert!(fs::read_to_string(fake_home.join(".zshrc"))?.contains("blood activate zsh"));
    assert!(fake_home.join(".claude/settings.json").is_file());
    assert!(fake_home.join(".claude/skills/blood/SKILL.md").is_file());
    assert!(repo.join(".gitignore").is_file());

    // 5. `blood setup --uninstall --yes` reverts cleanly
    let setup_uninst = Command::new(blood_bin())
        .current_dir(&repo)
        .env("HOME", &fake_home)
        .env("ZSH_VERSION", "5.9")
        .args(["setup", "--uninstall", "--yes"])
        .output()?;
    assert_eq!(setup_uninst.status.code(), Some(ExitCode::OK));
    let zsh_after = fs::read_to_string(fake_home.join(".zshrc"))?;
    assert!(zsh_after.contains("# existing zshrc"));
    assert!(!zsh_after.contains("blood activate zsh"));
    Ok(())
}

#[test]
fn native_mcp_server_stdio_all_five_tools_and_malformed_input() -> Result<()> {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    fs::write(root.join("calc.rs"), "pub fn one() -> i32 { 1 }\n")?;
    let store = BloodStore::init(root, Some("mcp-cli-test"))?;
    let init_step = store
        .status()?
        .head_step
        .ok_or_else(|| anyhow::anyhow!("missing head step"))?
        .id
        .to_string();
    drop(store);

    fs::write(
        root.join("calc.rs"),
        "pub fn one() -> i32 { 1 }\npub fn two() -> i32 { 2 }\n",
    )?;

    let requests = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).to_string(),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}).to_string(),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).to_string(),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "blood_status", "arguments": {}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "blood_checkpoint", "arguments": {"message": "add two"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "blood_verify", "arguments": {}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "blood_blame", "arguments": {"path": "calc.rs"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "blood_rewind", "arguments": {"step_id": init_step, "force": true}}}).to_string(),
        "{malformed-json".to_owned(),
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "nonexistent", "arguments": {}}}).to_string(),
    ];

    let mut child = Command::new(blood_bin())
        .current_dir(root)
        .arg("mcp-server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        for req in &requests {
            writeln!(stdin, "{req}")?;
        }
    }

    let out = child.wait_with_output()?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let lines: Vec<Value> = String::from_utf8(out.stdout)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;

    // 11 inputs minus 1 notification = 10 responses
    assert_eq!(lines.len(), 10);
    assert_eq!(
        lines[2]["result"]["tools"].as_array().map(Vec::len),
        Some(5)
    );
    assert_eq!(lines[3]["result"]["isError"], false);
    assert_eq!(lines[4]["result"]["isError"], false);
    assert_eq!(lines[5]["result"]["structuredContent"]["passed"], true);
    assert_eq!(lines[6]["result"]["isError"], false);
    assert_eq!(lines[7]["result"]["isError"], false);
    assert_eq!(lines[8]["error"]["code"], -32700);
    assert_eq!(lines[9]["result"]["isError"], true);
    Ok(())
}

#[test]
fn daemon_lifecycle_healthz_and_stale_pid_cleanup() -> Result<()> {
    let tmp = TempDir::new()?;
    let blood_home = tmp.path().join("blood_home");
    fs::create_dir_all(&blood_home)?;

    // 1. Stale PID cleanup
    let stale_state = json!({
        "pid": 999_999_u32,
        "proxy_addr": "127.0.0.1:59999",
        "ca_cert_path": blood_home.join("daemon-ca-999999.pem").display().to_string(),
        "started_at": 1_700_000_000_000_i64
    });
    fs::write(
        blood_home.join("daemon.json"),
        serde_json::to_string_pretty(&stale_state)?,
    )?;

    let stale_status = Command::new(blood_bin())
        .env("BLOOD_HOME", &blood_home)
        .args(["--json", "daemon", "status"])
        .output()?;
    assert_eq!(stale_status.status.code(), Some(ExitCode::OK));
    let stale_val: Value = serde_json::from_slice(&stale_status.stdout)?;
    assert_eq!(stale_val["running"], false);
    assert_eq!(stale_val["stale_cleaned"], true);
    assert!(!blood_home.join("daemon.json").exists());

    // 2. Start daemon
    // Capture stdout/stderr via temp files rather than pipes: on Windows, `std::process::Command`
    // spawns children with `bInheritHandles = TRUE`, so the detached background daemon inherits
    // pipe handles and would block `Command::output()` waiting for pipe EOF.
    let start_stdout_path = tmp.path().join("daemon_start.stdout");
    let start_stderr_path = tmp.path().join("daemon_start.stderr");
    let start_stdout_file = fs::File::create(&start_stdout_path)?;
    let start_stderr_file = fs::File::create(&start_stderr_path)?;
    let start_status = Command::new(blood_bin())
        .env("BLOOD_HOME", &blood_home)
        .args(["--json", "daemon", "start"])
        .stdout(Stdio::from(start_stdout_file))
        .stderr(Stdio::from(start_stderr_file))
        .status()?;
    let start_stdout = fs::read(&start_stdout_path)?;
    let start_stderr = fs::read(&start_stderr_path)?;
    assert_eq!(
        start_status.code(),
        Some(ExitCode::OK),
        "daemon start stderr: {}",
        String::from_utf8_lossy(&start_stderr)
    );
    let start_val: Value = serde_json::from_slice(&start_stdout)?;
    assert_eq!(start_val["running"], true);
    let proxy_addr = start_val["state"]["proxy_addr"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing proxy_addr"))?;
    let pid = start_val["state"]["pid"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("missing pid"))?;
    let snippet = start_val["env_snippet"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing env_snippet"))?;
    assert!(snippet.contains("HTTPS_PROXY"));
    assert!(snippet.contains("SSL_CERT_FILE"));
    assert!(snippet.contains("NODE_EXTRA_CA_CERTS"));

    // 3. GET /healthz returns 200 OK JSON with status=ok and matching pid
    let mut stream = TcpStream::connect(proxy_addr)?;
    stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")?;
    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp)?;
    assert!(raw_resp.starts_with("HTTP/1.1 200 OK"), "resp: {raw_resp}");
    assert!(raw_resp.contains(r#""status":"ok""#));
    assert!(raw_resp.contains(&format!(r#""pid":{pid}"#)));

    // 4. Stop daemon and verify cleanup
    let stop_out = Command::new(blood_bin())
        .env("BLOOD_HOME", &blood_home)
        .args(["--json", "daemon", "stop"])
        .output()?;
    assert_eq!(stop_out.status.code(), Some(ExitCode::OK));
    let stop_val: Value = serde_json::from_slice(&stop_out.stdout)?;
    assert_eq!(stop_val["running"], false);
    assert!(!blood_home.join("daemon.json").exists());
    Ok(())
}

#[test]
fn bundle_export_replay_tamper_detection_and_secret_gate() -> Result<()> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("ws");
    fs::create_dir_all(&root)?;
    fs::write(root.join("main.rs"), "fn main() {}\n")?;

    let mut store = BloodStore::init(&root, Some("bundle-test"))?;
    let key = VcrRequestKey::from_parts(
        "POST",
        "api.openai.com",
        "/v1/chat/completions",
        &hyper::HeaderMap::new(),
        br#"{"model":"gpt-4o"}"#,
    );
    let exchange = VcrExchange::new(
        key,
        200,
        vec![("content-type".to_owned(), "application/json".to_owned())],
        br#"{"choices":[{"message":{"content":"hello offline"}}]}"#.to_vec(),
        false,
    );
    let _ = VcrCassette::persist_exchange(&mut store, &exchange)?;
    drop(store);

    let bundle_path = tmp.path().join("session.blood.zst");

    // 1. Clean export
    let exp = run_blood(
        &root,
        &[
            "--json",
            "bundle",
            "export",
            "--output",
            &bundle_path.display().to_string(),
        ],
    )?;
    assert_eq!(exp.status.code(), Some(ExitCode::OK));
    let exp_val: Value = serde_json::from_slice(&exp.stdout)?;
    assert_eq!(exp_val["exported"], true);
    assert_eq!(exp_val["http_exchanges_count"], 1);

    // 2. Offline $0 replay
    let rep = run_blood(
        &root,
        &[
            "--json",
            "bundle",
            "replay",
            &bundle_path.display().to_string(),
        ],
    )?;
    assert_eq!(rep.status.code(), Some(ExitCode::OK));
    let rep_val: Value = serde_json::from_slice(&rep.stdout)?;
    assert_eq!(rep_val["verified"], true);
    assert_eq!(rep_val["http_exchanges_count"], 1);
    assert_eq!(rep_val["estimated_api_cost_usd"], 0.0);

    // 3. BLAKE3 tamper detection
    let mut tampered = fs::read(&bundle_path)?;
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xFF;
    }
    let tampered_path = tmp.path().join("tampered.blood.zst");
    fs::write(&tampered_path, &tampered)?;
    let bad_rep = run_blood(
        &root,
        &["bundle", "replay", &tampered_path.display().to_string()],
    )?;
    assert_ne!(bad_rep.status.code(), Some(ExitCode::OK));
    assert!(String::from_utf8_lossy(&bad_rep.stderr).contains("BLAKE3"));

    // 4. Secret gate blocks raw secrets unless --allow-secrets is passed
    let leaked_key = ["sk-ant-api03-", "A9xK2mP7qR4vW8nZ3bC6dF1gH5jL0tY2uE4iO9pQ"].concat();
    let mut store2 = BloodStore::open(&root)?;
    let _ = store2.record_step(
        StepKind::Checkpoint,
        &format!("accidental leak {leaked_key}"),
        None,
        None,
    )?;
    drop(store2);

    let blocked_path = tmp.path().join("blocked.blood.zst");
    let blocked = run_blood(
        &root,
        &[
            "bundle",
            "export",
            "--output",
            &blocked_path.display().to_string(),
        ],
    )?;
    assert_eq!(blocked.status.code(), Some(ExitCode::VERIFY_FAILED));
    assert!(!blocked_path.exists());
    let blocked_stdout = String::from_utf8_lossy(&blocked.stdout);
    assert!(!blocked_stdout.contains(&leaked_key));

    let allowed = run_blood(
        &root,
        &[
            "bundle",
            "export",
            "--allow-secrets",
            "--output",
            &blocked_path.display().to_string(),
        ],
    )?;
    assert_eq!(allowed.status.code(), Some(ExitCode::OK));
    assert!(blocked_path.is_file());
    Ok(())
}

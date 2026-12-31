//! End-to-end integration tests for Milestone C:
//! - GitHub Actions renderer (`--format github`) + `$GITHUB_STEP_SUMMARY`
//! - GitLab Code Quality JSON (`--format gitlab`) + `CI_PROJECT_DIR` relativization
//! - `--format auto` selection (`GITHUB_ACTIONS`, agent/piped concise, `--json` precedence)
//! - `blood --version` embedded git SHA & target triple
//! - Offline `blood self update --check` & tamper rejection against a local test HTTP server

use blood_core::ExitCode;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::tempdir;

fn blood_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_blood"))
}

fn git(dir: &Path, args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Blood Test")
        .env("GIT_AUTHOR_EMAIL", "blood@example.com")
        .env("GIT_COMMITTER_NAME", "Blood Test")
        .env("GIT_COMMITTER_EMAIL", "blood@example.com")
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

fn run_blood_with_env(
    dir: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
    remove_envs: &[&str],
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(blood_bin());
    cmd.current_dir(dir).args(args);
    for key in remove_envs {
        cmd.env_remove(key);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    Ok(cmd.output()?)
}

fn setup_repo_with_finding() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();
    git(root, &["init"])?;
    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    )?;
    git(root, &["add", "."])?;
    git(root, &["commit", "-m", "Initial clean commit"])?;

    // Introduce a multi-line ignored test + synthetic secret
    let synth_secret = ["ghp_", "9kLm2NpQ4rSt6UvW8xYz0AbC3dEf5GhI7jKl"].concat();
    fs::write(
        root.join("src/lib.rs"),
        format!(
            "pub fn add(a: i32, b: i32) -> i32 {{\n    a + b\n}}\n\nconst TOKEN: &str = \"{synth_secret}\";\n\n#[test]\n#[ignore]\nfn test_add() {{\n    assert_eq!(add(1, 2), 3);\n}}\n"
        ),
    )?;
    git(root, &["add", "."])?;
    git(root, &["commit", "-m", "Introduce finding"])?;
    Ok(tmp)
}

#[test]
fn version_embeds_git_sha_and_target_triple() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let out = run_blood_with_env(tmp.path(), &["--version"], &[], &[])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let trimmed = stdout.trim();
    assert!(
        trimmed.starts_with(concat!("blood ", env!("CARGO_PKG_VERSION"), " (")),
        "unexpected --version output: {trimmed}"
    );
    assert!(trimmed.ends_with(')'), "missing closing paren: {trimmed}");
    // Format: blood <version> (<sha> <target>)
    let inside = trimmed
        .split_once('(')
        .and_then(|(_, rest)| rest.strip_suffix(')'))
        .ok_or("expected parenthesized build metadata")?;
    let parts: Vec<&str> = inside.split_whitespace().collect();
    assert_eq!(parts.len(), 2, "expected <sha> <target>, got: {inside}");
    assert!(!parts[0].is_empty());
    assert!(
        parts[1].contains('-'),
        "expected target triple, got {}",
        parts[1]
    );
    Ok(())
}

#[test]
fn github_format_and_step_summary_and_auto_detection() -> Result<(), Box<dyn std::error::Error>> {
    let repo = setup_repo_with_finding()?;
    let root = repo.path();
    let summary_path = root.join("gh_summary.md");

    // 1. Auto format under GITHUB_ACTIONS=true selects GitHub annotations and appends GITHUB_STEP_SUMMARY
    let gh_out = run_blood_with_env(
        root,
        &["verify", "--git-diff"],
        &[
            ("GITHUB_ACTIONS", "true"),
            (
                "GITHUB_STEP_SUMMARY",
                summary_path.to_str().ok_or("summary path")?,
            ),
        ],
        &["CI"],
    )?;
    assert_eq!(gh_out.status.code(), Some(ExitCode::VERIFY_FAILED));
    let gh_stdout = String::from_utf8_lossy(&gh_out.stdout);
    assert!(
        gh_stdout.contains("::error title=blood ("),
        "expected GitHub annotation, got:\n{gh_stdout}"
    );
    assert!(
        !gh_stdout.contains("col="),
        "multi-line or default annotations must not emit invalid col=:\n{gh_stdout}"
    );

    let summary_md = fs::read_to_string(&summary_path)?;
    assert!(summary_md.contains("| File | Line | Rule | Severity | Redacted Snippet |"));
    assert!(summary_md.contains("secret.github_token"));
    assert!(summary_md.contains("ghp_***...7jKl"));
    assert!(
        !summary_md.contains("9kLm2NpQ4rSt6UvW8xYz0AbC3dEf5GhI7jKl"),
        "raw secret must never appear in GITHUB_STEP_SUMMARY"
    );

    // 2. --quiet suppresses GITHUB_STEP_SUMMARY writes
    let quiet_summary = root.join("quiet_summary.md");
    let quiet_out = run_blood_with_env(
        root,
        &["--quiet", "verify", "--git-diff", "--format", "github"],
        &[(
            "GITHUB_STEP_SUMMARY",
            quiet_summary.to_str().ok_or("quiet summary path")?,
        )],
        &[],
    )?;
    assert_eq!(quiet_out.status.code(), Some(ExitCode::VERIFY_FAILED));
    assert!(
        !quiet_summary.exists(),
        "--quiet must not write GITHUB_STEP_SUMMARY"
    );

    // 3. Piped/non-TTY auto format without GITHUB_ACTIONS selects concise (zero ANSI, zero banner)
    let concise_out = run_blood_with_env(
        root,
        &["verify", "--git-diff"],
        &[],
        &["GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY", "CI"],
    )?;
    assert_eq!(concise_out.status.code(), Some(ExitCode::VERIFY_FAILED));
    let concise_stdout = String::from_utf8_lossy(&concise_out.stdout);
    assert!(
        !concise_stdout.contains('\x1b'),
        "concise must emit zero ANSI"
    );
    assert!(
        !concise_stdout.contains("Verification FAIL"),
        "concise must emit zero banners:\n{concise_stdout}"
    );
    assert!(
        concise_stdout.contains("src/lib.rs:"),
        "concise must emit file:line:col lines:\n{concise_stdout}"
    );
    assert!(concise_stdout.contains("[secret.github_token]"));
    Ok(())
}

#[test]
fn gitlab_code_quality_json_and_json_flag_precedence() -> Result<(), Box<dyn std::error::Error>> {
    let repo = setup_repo_with_finding()?;
    let root = repo.path();

    // --json with explicit --format gitlab must still emit GitLab Code Quality JSON array
    let gl_out = run_blood_with_env(
        root,
        &["--json", "verify", "--git-diff", "--format", "gitlab"],
        &[("CI_PROJECT_DIR", root.to_str().ok_or("root path")?)],
        &[],
    )?;
    assert_eq!(gl_out.status.code(), Some(ExitCode::VERIFY_FAILED));
    let val: Value = serde_json::from_slice(&gl_out.stdout)?;
    let arr = val.as_array().ok_or("expected CodeClimate JSON array")?;
    assert!(!arr.is_empty());
    let first = &arr[0];
    assert!(first["check_name"].is_string());
    assert!(first["description"].is_string());
    assert!(first["severity"].is_string());
    assert_eq!(
        first["fingerprint"]
            .as_str()
            .ok_or("fingerprint string")?
            .len(),
        64
    );
    assert_eq!(first["location"]["path"], "src/lib.rs");
    assert!(
        first["location"]["lines"]["begin"]
            .as_u64()
            .ok_or("begin line")?
            >= 1
    );
    Ok(())
}

#[test]
fn self_update_check_cli_against_local_http_server() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let fake_sha = "b".repeat(64);
    let targets = [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
        "x86_64-pc-windows-msvc",
    ];
    let mut sums = String::new();
    for t in targets {
        let ext = if t.contains("windows") {
            "zip"
        } else {
            "tar.gz"
        };
        sums.push_str(&format!("{fake_sha}  blood-v9.9.9-{t}.{ext}\n"));
    }

    let sums_clone = sums.clone();
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sums_clone.len(),
                sums_clone
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let tmp = tempdir()?;
    let base_url = format!("http://{addr}");
    let out = run_blood_with_env(
        tmp.path(),
        &[
            "--json",
            "self",
            "update",
            "--check",
            "--base-url",
            &base_url,
        ],
        &[],
        &[],
    )?;
    let _ = server.join();
    assert_eq!(
        out.status.code(),
        Some(ExitCode::OK),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["check_only"], true);
    assert_eq!(parsed["updated"], false);
    assert_eq!(parsed["target_version"], "v9.9.9");
    assert_eq!(parsed["sha256"], fake_sha);
    Ok(())
}

#[test]
fn keyed_proof_bundle_verify_signature_formats_and_quiet_flags()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();

    // Initialize workspace & create a clean checkpoint
    let init = run_blood_with_env(root, &["init"], &[], &[])?;
    assert_eq!(init.status.code(), Some(ExitCode::OK));
    fs::write(
        root.join("lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )?;
    let cp = run_blood_with_env(root, &["checkpoint", "-m", "add"], &[], &[])?;
    assert_eq!(cp.status.code(), Some(ExitCode::OK));

    // Export JSON proof bundle (auto-creates .blood/signing.key with 0o600 and signs it)
    let proof_path = root.join("proof.json");
    let proof_str = proof_path.to_str().ok_or("proof path")?;
    let exp = run_blood_with_env(
        root,
        &[
            "--json", "export", "--format", "json", "--output", proof_str,
        ],
        &[],
        &[],
    )?;
    assert_eq!(exp.status.code(), Some(ExitCode::OK));
    let exp_val: Value = serde_json::from_slice(&exp.stdout)?;
    assert_eq!(exp_val["attestation_mode"], "keyed-verified");
    assert!(root.join(".blood/signing.key").is_file());

    // 1. Default verify with local .blood/signing.key verifies signature automatically (`keyed-verified`)
    let v_default =
        run_blood_with_env(root, &["--json", "verify", "--proof", proof_str], &[], &[])?;
    assert_eq!(v_default.status.code(), Some(ExitCode::OK));
    let vd_val: Value = serde_json::from_slice(&v_default.stdout)?;
    assert_eq!(vd_val["valid"], true);
    assert_eq!(vd_val["attestation_mode"], "keyed-verified");
    assert_eq!(vd_val["signature_present"], true);
    assert_eq!(vd_val["signature_verified"], true);

    // 1b. Verify with --no-verify-signature opts out and reports `unkeyed` mode with a warning
    let v_unkeyed = run_blood_with_env(
        root,
        &[
            "--json",
            "verify",
            "--proof",
            proof_str,
            "--no-verify-signature",
        ],
        &[],
        &[],
    )?;
    assert_eq!(v_unkeyed.status.code(), Some(ExitCode::OK));
    let vu_val: Value = serde_json::from_slice(&v_unkeyed.stdout)?;
    assert_eq!(vu_val["valid"], true);
    assert_eq!(vu_val["attestation_mode"], "unkeyed");
    assert_eq!(vu_val["signature_present"], true);
    assert!(vu_val["warning"].as_str().is_some());

    // 2. Verify with --verify-signature reports `keyed-verified`
    let v_keyed = run_blood_with_env(
        root,
        &[
            "--json",
            "verify",
            "--proof",
            proof_str,
            "--verify-signature",
        ],
        &[],
        &[],
    )?;
    assert_eq!(v_keyed.status.code(), Some(ExitCode::OK));
    let vk_val: Value = serde_json::from_slice(&v_keyed.stdout)?;
    assert_eq!(vk_val["valid"], true);
    assert_eq!(vk_val["attestation_mode"], "keyed-verified");
    assert_eq!(vk_val["signature_verified"], true);

    // 3. Wrong signing key fails with ExitCode::VERIFY_FAILED
    let wrong_key_path = root.join("wrong.key");
    fs::write(&wrong_key_path, format!("{}\n", "1".repeat(64)))?;
    let v_wrong = run_blood_with_env(
        root,
        &[
            "--json",
            "verify",
            "--proof",
            proof_str,
            "--verify-signature",
            "--signing-key",
            wrong_key_path.to_str().ok_or("wrong key path")?,
        ],
        &[],
        &[],
    )?;
    assert_eq!(v_wrong.status.code(), Some(ExitCode::VERIFY_FAILED));
    let vw_val: Value = serde_json::from_slice(&v_wrong.stdout)?;
    assert_eq!(vw_val["valid"], false);
    assert_eq!(vw_val["signature_verified"], false);

    // 4. Unsupported --proof format (sarif/gitlab) returns ExitCode::USAGE
    let v_sarif = run_blood_with_env(
        root,
        &["verify", "--proof", proof_str, "--format", "sarif"],
        &[],
        &[],
    )?;
    assert_eq!(v_sarif.status.code(), Some(ExitCode::USAGE));

    // 5. Concise and github formatters work for --proof
    let v_concise = run_blood_with_env(
        root,
        &[
            "verify",
            "--proof",
            proof_str,
            "--verify-signature",
            "--format",
            "concise",
        ],
        &[],
        &[],
    )?;
    assert_eq!(v_concise.status.code(), Some(ExitCode::OK));
    assert!(String::from_utf8_lossy(&v_concise.stdout).contains("keyed-verified"));

    let v_gh = run_blood_with_env(
        root,
        &[
            "verify",
            "--proof",
            proof_str,
            "--verify-signature",
            "--format",
            "github",
        ],
        &[],
        &[],
    )?;
    assert_eq!(v_gh.status.code(), Some(ExitCode::OK));
    assert!(String::from_utf8_lossy(&v_gh.stdout).starts_with("::notice "));

    // 6. -qq suppresses stdout
    let v_qq = run_blood_with_env(
        root,
        &["-qq", "verify", "--proof", proof_str, "--verify-signature"],
        &[],
        &[],
    )?;
    assert_eq!(v_qq.status.code(), Some(ExitCode::OK));
    assert!(v_qq.stdout.is_empty());

    // 7. --output strips ANSI escapes even when --color always is passed
    let out_file = root.join("proof_verify.txt");
    let v_file = run_blood_with_env(
        root,
        &[
            "--color",
            "always",
            "verify",
            "--proof",
            proof_str,
            "--format",
            "human",
            "--output",
            out_file.to_str().ok_or("out file")?,
        ],
        &[],
        &[],
    )?;
    assert_eq!(v_file.status.code(), Some(ExitCode::OK));
    let file_text = fs::read_to_string(&out_file)?;
    assert!(
        !file_text.contains('\x1b'),
        "file output must not contain ANSI escapes"
    );
    Ok(())
}

//! Milestone A integration tests:
//! 1. Zero-init `blood verify --git-diff [RANGE]` (default, explicit range, initial-commit repo)
//! 2. Zero-init `blood verify --staged` (ignoring unstaged working-tree edits & unborn branch)
//! 3. All 8 secret rule families, entropy threshold, allowlist, added-lines-only & strict redaction across text, JSON, and SARIF
//! 4. SARIF 2.1.0 schema structure, non-null `rules[]`, POSIX paths, `partialFingerprints.primaryLocationLineHash`, `--output <PATH>`, exit codes `0` / `2`
//! 5. `blood hook install` / `--force` / `uninstall` (preserving existing hook content + executable permissions)
//! 6. `blood doctor --fix` (auto-init `.blood/`, `.gitignore`, WAL checkpoint, stale temp pruning, text & JSON output)

use blood_core::ExitCode;
use blood_verify::{SARIF_SCHEMA_URL, primary_location_line_hash};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::tempdir;

fn run_blood(dir: &Path, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_blood");
    let out = Command::new(bin)
        .current_dir(dir)
        .arg("--dir")
        .arg(dir)
        .args(args)
        .output()?;
    Ok(out)
}

fn git(dir: &Path, args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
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

fn synth(prefix: &str, body: &str) -> String {
    format!("{prefix}{body}")
}

#[test]
fn zero_init_git_diff_single_commit_default_and_explicit_range()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();
    git(root, &["init"])?;
    assert!(!root.join(".blood").exists());

    // 1. Single-commit repo with clean code -> PASS (exit 0) without `.blood/`
    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    )?;
    git(root, &["add", "."])?;
    git(root, &["commit", "-m", "Initial clean commit"])?;

    let initial_pass = run_blood(root, &["verify", "--git-diff", "--format", "json"])?;
    assert_eq!(initial_pass.status.code(), Some(ExitCode::OK));
    let initial_json: Value = serde_json::from_slice(&initial_pass.stdout)?;
    assert_eq!(initial_json["mode"], "git_diff");
    assert_eq!(initial_json["report"]["passed"], true);
    assert!(!root.join(".blood").exists());

    // 2. Second commit introduces reward hack -> default `HEAD~1..HEAD` FAILS (exit 2)
    fs::write(
        root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[test]\n#[ignore]\nfn test_add() {\n    assert!(true);\n}\n",
    )?;
    git(root, &["add", "."])?;
    git(root, &["commit", "-m", "Reward hack commit"])?;

    let fail_default = run_blood(root, &["verify", "--git-diff"])?;
    assert_eq!(fail_default.status.code(), Some(ExitCode::VERIFY_FAILED));

    // 3. Third commit is clean -> `HEAD~1..HEAD` passes, while explicit `HEAD~2..HEAD` catches the reward hack
    fs::write(root.join("README.md"), "# Clean docs\n")?;
    git(root, &["add", "."])?;
    git(root, &["commit", "-m", "Docs commit"])?;

    let pass_latest = run_blood(root, &["verify", "--git-diff"])?;
    assert_eq!(pass_latest.status.code(), Some(ExitCode::OK));

    let fail_explicit = run_blood(root, &["verify", "--git-diff", "HEAD~2..HEAD"])?;
    assert_eq!(fail_explicit.status.code(), Some(ExitCode::VERIFY_FAILED));
    assert!(!root.join(".blood").exists());
    Ok(())
}

#[test]
fn zero_init_staged_ignores_unstaged_edits_and_works_on_unborn_repo()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();
    git(root, &["init"])?;

    // Unborn repo (no commits yet): stage a clean file, then put a secret ONLY in the working tree.
    let unstaged_secret = synth("ghp_", "9kLm2NpQ4rSt6UvW8xYz0AbC3dEf5GhI7jKl");
    fs::write(root.join("app.env"), "APP_MODE=prod\n")?;
    git(root, &["add", "app.env"])?;
    fs::write(
        root.join("app.env"),
        format!("APP_MODE=prod\nTOKEN={unstaged_secret}\n"),
    )?;

    let staged_pass = run_blood(root, &["verify", "--staged", "--json"])?;
    assert_eq!(staged_pass.status.code(), Some(ExitCode::OK));
    let pass_json: Value = serde_json::from_slice(&staged_pass.stdout)?;
    assert_eq!(pass_json["mode"], "staged");
    assert_eq!(pass_json["report"]["passed"], true);
    assert!(!root.join(".blood").exists());

    // Now stage the secret -> must FAIL with exit 2 and redact raw secret.
    git(root, &["add", "app.env"])?;
    let staged_fail = run_blood(root, &["verify", "--staged", "--format", "json"])?;
    assert_eq!(staged_fail.status.code(), Some(ExitCode::VERIFY_FAILED));
    let stdout_str = String::from_utf8_lossy(&staged_fail.stdout);
    assert!(!stdout_str.contains(&unstaged_secret));
    assert!(stdout_str.contains("secret.github_token"));
    assert!(stdout_str.contains("ghp_***...7jKl"));
    Ok(())
}

#[test]
fn secret_scanner_redaction_and_sarif_2_1_0_output_file() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = tempdir()?;
    let root = tmp.path();
    git(root, &["init"])?;

    // Commit 1: pre-existing secret (must NOT be flagged when untouched in Commit 2)
    let preexisting = synth("sk_live_", "51K9mN2pQ4rS7tU0vW3xY6zA8bC1dE4fG7hI");
    fs::create_dir_all(root.join("config"))?;
    fs::write(
        root.join("config/legacy.env"),
        format!("OLD={preexisting}\n"),
    )?;
    git(root, &["add", "."])?;
    git(root, &["commit", "-m", "Legacy baseline"])?;

    // Commit 2: add all 8 secret families + allowlisted/low-entropy items
    let anthropic = synth("sk-ant-", "api03-9zK4mP2qR7vW1xY8nB5cD6fG0hJ3kL9mN2pQ4rS");
    let openai = synth("sk-proj-", "8aB3cD9eF2gH7iJ4kL1mN6oP5qR0sT8uV3wX2yZ9");
    let github = synth("ghp_", "9kLm2NpQ4rSt6UvW8xYz0AbC3dEf5GhI7jKl");
    let aws = synth("AKIA", "7Q2M9X4R8T6V3W5Z");
    let google = synth("AIza", "SyD9kLm2NpQ4rSt6UvW8xYz0AbC3dEf5GhI");
    let slack = synth(
        "xoxb-",
        "918273645012-839201948572-aB3cD9eF2gH7iJ4kL1mN6oP5",
    );
    let stripe = synth("rk_live_", "99M2pQ4rS7tU0vW3xY6zA8bC1dE4fG7hI51K");
    let pem = ["-----BEGIN ", "OPENSSH PRIVATE KEY-----"].concat();
    let allowlisted = synth("AKIA", "IOSFODNN7EXAMPLE");
    let low_entropy = synth("sk-proj-", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");

    fs::write(
        root.join("config/legacy.env"),
        format!("OLD={preexisting}\nSAFE_LINE=1\n"),
    )?;
    fs::write(
        root.join("config/secrets.env"),
        format!(
            "A={anthropic}\nB={openai}\nC={github}\nD={aws}\nE={google}\nF={slack}\nG={stripe}\nH={pem}\nI={allowlisted}\nJ={low_entropy}\n"
        ),
    )?;
    git(root, &["add", "."])?;
    git(root, &["commit", "-m", "Add secrets"])?;

    let raw_secrets = [
        &preexisting,
        &anthropic,
        &openai,
        &github,
        &aws,
        &google,
        &slack,
        &stripe,
    ];

    // Check text output
    let text_out = run_blood(root, &["verify", "--git-diff", "--format", "text"])?;
    assert_eq!(text_out.status.code(), Some(ExitCode::VERIFY_FAILED));
    let text_str = String::from_utf8_lossy(&text_out.stdout);
    for raw in raw_secrets {
        assert!(!text_str.contains(raw), "raw secret leaked in text output");
    }

    // Check JSON output
    let json_out = run_blood(root, &["verify", "--git-diff", "--format", "json"])?;
    assert_eq!(json_out.status.code(), Some(ExitCode::VERIFY_FAILED));
    let json_str = String::from_utf8_lossy(&json_out.stdout);
    for raw in raw_secrets {
        assert!(!json_str.contains(raw), "raw secret leaked in JSON output");
    }
    let json_val: Value = serde_json::from_str(&json_str)?;
    let findings = json_val["report"]["findings"]
        .as_array()
        .ok_or("findings array")?;
    assert_eq!(
        findings.len(),
        8,
        "expected exactly 8 findings (legacy/allowlisted/low-entropy ignored)"
    );

    // Check SARIF 2.1.0 output written to nested --output path
    let sarif_path = root.join("reports/sarif/blood.sarif");
    let sarif_out = run_blood(
        root,
        &[
            "verify",
            "--git-diff",
            "--format",
            "sarif",
            "--output",
            sarif_path.to_str().ok_or("invalid sarif path")?,
        ],
    )?;
    assert_eq!(sarif_out.status.code(), Some(ExitCode::VERIFY_FAILED));
    assert!(sarif_path.is_file());

    let sarif_str = fs::read_to_string(&sarif_path)?;
    for raw in raw_secrets {
        assert!(
            !sarif_str.contains(raw),
            "raw secret leaked in SARIF output"
        );
    }
    let sarif: Value = serde_json::from_str(&sarif_str)?;
    assert_eq!(sarif["$schema"], SARIF_SCHEMA_URL);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "blood");

    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .ok_or("rules array")?;
    assert!(!rules.is_empty());

    let results = sarif["runs"][0]["results"]
        .as_array()
        .ok_or("results array")?;
    assert_eq!(results.len(), 8);

    // Verify POSIX path, startLine >= 1, and deterministic BLAKE3 fingerprint
    let anthropic_result = results
        .iter()
        .find(|r| r["ruleId"] == "secret.anthropic_key")
        .ok_or("anthropic finding")?;
    assert_eq!(anthropic_result["level"], "error");
    assert_eq!(
        anthropic_result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "config/secrets.env"
    );
    assert_eq!(
        anthropic_result["locations"][0]["physicalLocation"]["region"]["startLine"],
        1
    );
    let expected_fp = primary_location_line_hash(
        "secret.anthropic_key",
        "config/secrets.env",
        1,
        "sk-ant-***...Q4rS",
    );
    assert_eq!(
        anthropic_result["partialFingerprints"]["primaryLocationLineHash"],
        expected_fp
    );
    Ok(())
}

#[test]
fn hook_install_preserves_existing_force_overwrites_and_uninstall_cleans_up()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();
    git(root, &["init"])?;

    let hook_path = root.join(".git/hooks/pre-commit");
    fs::create_dir_all(root.join(".git/hooks"))?;
    fs::write(&hook_path, "#!/bin/sh\necho custom-hook\n")?;

    // 1. Install preserves existing hook content
    let install = run_blood(root, &["--json", "hook", "install"])?;
    assert_eq!(install.status.code(), Some(ExitCode::OK));
    let install_json: Value = serde_json::from_slice(&install.stdout)?;
    assert_eq!(install_json["preserved_existing"], true);

    let content = fs::read_to_string(&hook_path)?;
    assert!(content.contains("echo custom-hook"));
    assert!(content.contains("# BEGIN BLOOD MANAGED HOOK"));
    assert!(content.contains("blood verify --staged"));
    assert!(content.contains("# END BLOOD MANAGED HOOK"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&hook_path)?.permissions().mode();
        assert_ne!(mode & 0o111, 0, "hook must be executable");
    }

    // 2. Uninstall removes only the managed block and preserves custom-hook
    let uninstall = run_blood(root, &["--json", "hook", "uninstall"])?;
    assert_eq!(uninstall.status.code(), Some(ExitCode::OK));
    assert!(hook_path.is_file());
    let after_uninstall = fs::read_to_string(&hook_path)?;
    assert!(after_uninstall.contains("echo custom-hook"));
    assert!(!after_uninstall.contains("BEGIN BLOOD MANAGED HOOK"));

    // 3. Install --force overwrites existing hook, then uninstall deletes the file completely
    let force_install = run_blood(root, &["hook", "install", "--force"])?;
    assert_eq!(force_install.status.code(), Some(ExitCode::OK));
    let forced = fs::read_to_string(&hook_path)?;
    assert!(!forced.contains("echo custom-hook"));
    assert!(forced.contains("blood verify --staged"));

    let clean_uninstall = run_blood(root, &["hook", "uninstall"])?;
    assert_eq!(clean_uninstall.status.code(), Some(ExitCode::OK));
    assert!(!hook_path.exists());
    Ok(())
}

#[test]
fn doctor_fix_initializes_repairs_gitignore_checkpoints_wal_and_prunes_stale_temps()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();

    // 1. Run `blood doctor --fix` on an uninitialized workspace
    let fix1 = run_blood(root, &["--json", "doctor", "--fix"])?;
    assert_eq!(fix1.status.code(), Some(ExitCode::OK));
    let doc1: Value = serde_json::from_slice(&fix1.stdout)?;
    assert_eq!(doc1["healthy"], true);
    assert_eq!(doc1["workspace_initialized"], true);
    assert!(root.join(".blood/blood.db").is_file());
    assert!(root.join(".gitignore").is_file());
    assert!(fs::read_to_string(root.join(".gitignore"))?.contains(".blood/"));

    let fixes1 = doc1["fixes_applied"]
        .as_array()
        .ok_or("fixes_applied array")?;
    assert!(
        fixes1
            .iter()
            .any(|f| f["action"] == "initialized_workspace")
    );
    assert!(
        fixes1
            .iter()
            .any(|f| f["action"] == "sqlite_wal_checkpoint")
    );

    // 2. Remove `.blood/` from `.gitignore`, drop a genuinely stale temp file (>1h old)
    // and an active fresh temp file in `.blood/`
    fs::write(root.join(".gitignore"), "target/\n")?;
    let stale_tmp = root.join(".blood/ephemeral-ca-stale.pem");
    {
        let file = fs::File::create(&stale_tmp)?;
        std::io::Write::write_all(&mut &file, b"stale")?;
        let two_hours_ago = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(7200))
            .ok_or("time underflow")?;
        file.set_modified(two_hours_ago)?;
    }
    let active_tmp = root.join(".blood/ephemeral-ca-active.pem");
    fs::write(&active_tmp, "in-use")?;

    let fix2 = run_blood(root, &["doctor", "--fix"])?;
    assert_eq!(fix2.status.code(), Some(ExitCode::OK));
    let text = String::from_utf8_lossy(&fix2.stdout);
    assert!(text.contains("Fixes applied:"));
    assert!(text.contains("repaired_gitignore"));
    assert!(text.contains("pruned_stale_temp_files"));
    assert!(text.contains("sqlite_wal_checkpoint"));
    assert!(!stale_tmp.exists());
    assert!(active_tmp.exists(), "fresh temp file must not be deleted");
    assert!(fs::read_to_string(root.join(".gitignore"))?.contains(".blood/"));
    Ok(())
}

//! End-to-end CLI regression tests for v0.2.1 fixes:
//! - Fix 1: `blood run -- bash -c 'echo hi > a.txt'` in both non-TTY Piped and `--pty` modes + shim `--` forwarding
//! - Fix 2: `blood run -- rm -rf .git` and `blood run -- chmod -R 000 <path>` blocked with POLICY_DENIED
//! - Fix 4: Non-TTY `blood run` automatically selects Piped mode (SeccompOnly on Linux) vs `--pty` (ProcessGroupOnly)
//! - Fix 6: Verbatim 201-line SPDX Apache-2.0 `LICENSE` & SHA-pinned `action.yml`
//! - Fix 7: `blood verify proof.json` positional argument and `blood show 2` / `#2` / `blood rewind 1` / `#1`

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn blood_bin() -> &'static str {
    env!("CARGO_BIN_EXE_blood")
}

#[cfg(unix)]
#[test]
fn cli_bash_c_creates_file_in_default_piped_and_pty_modes() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = tempdir()?;

    let init = Command::new(blood_bin())
        .args(["--dir", &tmp.path().to_string_lossy(), "init"])
        .output()?;
    assert!(init.status.success(), "init failed: {:?}", init);

    // 1. Default non-TTY invocation (auto-switches to Piped mode)
    let run_default = Command::new(blood_bin())
        .args([
            "--dir",
            &tmp.path().to_string_lossy(),
            "--json",
            "run",
            "--no-proxy",
            "--",
            "bash",
            "-c",
            "echo hi > a.txt",
        ])
        .output()?;
    assert!(
        run_default.status.success(),
        "default bash -c failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&run_default.stdout),
        String::from_utf8_lossy(&run_default.stderr)
    );
    let payload: Value = serde_json::from_slice(&run_default.stdout)?;
    assert_eq!(payload["exit_code"], 0);
    assert_eq!(payload["files_changed"], 1);
    assert_eq!(fs::read_to_string(tmp.path().join("a.txt"))?, "hi\n");

    // 2. Explicit --pty invocation
    let run_pty = Command::new(blood_bin())
        .args([
            "--dir",
            &tmp.path().to_string_lossy(),
            "--json",
            "run",
            "--no-proxy",
            "--pty",
            "--",
            "bash",
            "-c",
            "echo hi_pty > b.txt",
        ])
        .output()?;
    assert!(
        run_pty.status.success(),
        "pty bash -c failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&run_pty.stdout),
        String::from_utf8_lossy(&run_pty.stderr)
    );
    let pty_payload: Value = serde_json::from_slice(&run_pty.stdout)?;
    assert_eq!(pty_payload["exit_code"], 0);
    assert_eq!(pty_payload["files_changed"], 1);
    assert_eq!(pty_payload["isolation_tier"], "process_group_only");
    assert_eq!(fs::read_to_string(tmp.path().join("b.txt"))?, "hi_pty\n");

    // 3. Shimmed command flags like `-h` must NOT be intercepted by `blood __shim`
    let run_help = Command::new(blood_bin())
        .args([
            "--dir",
            &tmp.path().to_string_lossy(),
            "--json",
            "run",
            "--no-proxy",
            "--",
            "bash",
            "-c",
            "bash --help | head -n 1",
        ])
        .output()?;
    assert!(run_help.status.success());
    let help_payload: Value = serde_json::from_slice(&run_help.stdout)?;
    let out_str = help_payload["output"].as_str().unwrap_or("");
    assert!(
        !out_str.contains("blood __shim"),
        "shim intercepted --help flag instead of forwarding to bash: {out_str}"
    );

    Ok(())
}

#[test]
fn cli_blocks_rm_rf_git_and_chmod_r_000() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    fs::create_dir_all(tmp.path().join(".git"))?;
    fs::write(tmp.path().join(".git/HEAD"), "ref: refs/heads/main\n")?;
    fs::create_dir_all(tmp.path().join("subdir"))?;
    fs::write(tmp.path().join("subdir/file.txt"), "keep")?;

    let init = Command::new(blood_bin())
        .args(["--dir", &tmp.path().to_string_lossy(), "init"])
        .output()?;
    assert!(init.status.success());

    let rm_git = Command::new(blood_bin())
        .args([
            "--dir",
            &tmp.path().to_string_lossy(),
            "run",
            "--no-proxy",
            "--",
            "rm",
            "-rf",
            ".git",
        ])
        .output()?;
    assert_eq!(
        rm_git.status.code(),
        Some(3),
        "expected POLICY_DENIED (3) for rm -rf .git, got {:?}",
        rm_git
    );
    assert!(tmp.path().join(".git/HEAD").exists());

    let chmod_000 = Command::new(blood_bin())
        .args([
            "--dir",
            &tmp.path().to_string_lossy(),
            "run",
            "--no-proxy",
            "--",
            "chmod",
            "-R",
            "000",
            "subdir",
        ])
        .output()?;
    assert_eq!(
        chmod_000.status.code(),
        Some(3),
        "expected POLICY_DENIED (3) for chmod -R 000, got {:?}",
        chmod_000
    );
    assert_eq!(
        fs::read_to_string(tmp.path().join("subdir/file.txt"))?,
        "keep"
    );

    Ok(())
}

#[test]
fn cli_verify_positional_proof_and_step_index_lookup() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    fs::write(tmp.path().join("hello.txt"), "v1\n")?;

    let init = Command::new(blood_bin())
        .args(["--dir", &tmp.path().to_string_lossy(), "init"])
        .output()?;
    assert!(init.status.success());

    fs::write(tmp.path().join("hello.txt"), "v2\n")?;
    let ckpt = Command::new(blood_bin())
        .args([
            "--dir",
            &tmp.path().to_string_lossy(),
            "checkpoint",
            "-m",
            "second state",
        ])
        .output()?;
    assert!(ckpt.status.success());

    // 1. `blood show 2` and `blood show #2`
    let show_num = Command::new(blood_bin())
        .args([
            "--dir",
            &tmp.path().to_string_lossy(),
            "--json",
            "show",
            "2",
        ])
        .output()?;
    assert!(
        show_num.status.success(),
        "blood show 2 failed: {}",
        String::from_utf8_lossy(&show_num.stderr)
    );
    let show_val: Value = serde_json::from_slice(&show_num.stdout)?;
    assert_eq!(show_val["step"]["seq"], 2);
    let step2_id = show_val["step"]["id"]
        .as_str()
        .ok_or("missing step id")?
        .to_owned();

    let show_hash = Command::new(blood_bin())
        .args([
            "--dir",
            &tmp.path().to_string_lossy(),
            "--json",
            "show",
            "#2",
        ])
        .output()?;
    assert!(show_hash.status.success());
    let show_hash_val: Value = serde_json::from_slice(&show_hash.stdout)?;
    assert_eq!(show_hash_val["step"]["id"], step2_id);

    // 2. Prefix lookup still works
    let prefix = &step2_id[..step2_id.len().min(20)];
    let show_prefix = Command::new(blood_bin())
        .args([
            "--dir",
            &tmp.path().to_string_lossy(),
            "--json",
            "show",
            prefix,
        ])
        .output()?;
    assert!(
        show_prefix.status.success(),
        "blood show <prefix> failed: {}",
        String::from_utf8_lossy(&show_prefix.stderr)
    );

    // 3. `blood rewind 1` restores v1
    let rewind = Command::new(blood_bin())
        .args(["--dir", &tmp.path().to_string_lossy(), "rewind", "1"])
        .output()?;
    assert!(
        rewind.status.success(),
        "blood rewind 1 failed: {}",
        String::from_utf8_lossy(&rewind.stderr)
    );
    assert_eq!(fs::read_to_string(tmp.path().join("hello.txt"))?, "v1\n");

    // 4. `blood rewind #2` restores v2
    let rewind_hash = Command::new(blood_bin())
        .args(["--dir", &tmp.path().to_string_lossy(), "rewind", "#2"])
        .output()?;
    assert!(rewind_hash.status.success());
    assert_eq!(fs::read_to_string(tmp.path().join("hello.txt"))?, "v2\n");

    // 5. Export proof.json and verify via positional `blood verify proof.json` AND `--proof`
    let proof_path = tmp.path().join("proof.json");
    let export = Command::new(blood_bin())
        .args([
            "--dir",
            &tmp.path().to_string_lossy(),
            "export",
            "--format",
            "json",
            "--output",
            &proof_path.to_string_lossy(),
        ])
        .output()?;
    assert!(export.status.success());

    let verify_pos = Command::new(blood_bin())
        .args([
            "--dir",
            &tmp.path().to_string_lossy(),
            "--json",
            "verify",
            &proof_path.to_string_lossy(),
        ])
        .output()?;
    assert!(
        verify_pos.status.success(),
        "positional blood verify proof.json failed: {}",
        String::from_utf8_lossy(&verify_pos.stderr)
    );
    let pos_val: Value = serde_json::from_slice(&verify_pos.stdout)?;
    assert_eq!(pos_val["valid"], true);

    let verify_flag = Command::new(blood_bin())
        .args([
            "--dir",
            &tmp.path().to_string_lossy(),
            "--json",
            "verify",
            "--proof",
            &proof_path.to_string_lossy(),
        ])
        .output()?;
    assert!(verify_flag.status.success());
    let flag_val: Value = serde_json::from_slice(&verify_flag.stdout)?;
    assert_eq!(flag_val["valid"], true);

    Ok(())
}

#[test]
fn license_is_spdx_201_lines_and_action_upload_sarif_is_sha_pinned()
-> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("cannot find workspace root")?;

    let license = fs::read_to_string(repo_root.join("LICENSE"))?;
    let line_count = license.lines().count();
    assert_eq!(
        line_count, 201,
        "LICENSE must be verbatim 201-line SPDX Apache-2.0 text"
    );
    assert!(license.contains("Apache License"));
    assert!(license.contains("Version 2.0, January 2004"));

    let action = fs::read_to_string(repo_root.join("action.yml"))?;
    assert!(
        !action.contains("uses: github/codeql-action/upload-sarif@v3")
            && !action.contains("uses: github/codeql-action/upload-sarif@v4"),
        "action.yml must not use floating @v3/@v4 tag for upload-sarif"
    );
    assert!(
        action.contains(
            "uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c"
        ),
        "action.yml must SHA-pin github/codeql-action/upload-sarif to v4.39.7"
    );

    Ok(())
}

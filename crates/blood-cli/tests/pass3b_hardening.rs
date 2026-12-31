//! Hardening Pass 3B tests for `blood-cli`:
//! - Upward `.blood/` workspace discovery from a nested subdirectory
//! - `.blood.toml` applied in `init`, `rewind`, and `doctor`
//! - `blood init && blood verify` returning 0 findings (no empty-tree diff)
//! - `dirty_working_tree` warning/flag in `blood verify --json`

use std::fs;
use std::process::Command;

use anyhow::Result;
use blood_store::BloodStore;
use serde_json::Value;
use tempfile::tempdir;

fn blood_bin() -> &'static str {
    env!("CARGO_BIN_EXE_blood")
}

#[test]
fn upward_blood_discovery_and_blood_toml_applied_in_init_rewind_doctor() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();

    // Pre-create `.blood.toml` before `blood init`.
    fs::write(
        root.join(".blood.toml"),
        "[workspace]\nignore_patterns = [\"*.toml_ignored\"]\nmax_blob_bytes = 2048\n",
    )?;
    fs::write(root.join("keep.txt"), "initial\n")?;
    fs::write(root.join("skip.toml_ignored"), "should-be-ignored\n")?;
    let nested = root.join("packages/app/src");
    fs::create_dir_all(&nested)?;
    fs::write(nested.join("deep.txt"), "deep\n")?;

    // 1. `blood init` respects pre-existing `.blood.toml`.
    let init_out = Command::new(blood_bin())
        .current_dir(root)
        .args(["init", "--name", "monorepo"])
        .output()?;
    assert!(
        init_out.status.success(),
        "blood init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let store = BloodStore::open(root)?;
    let head = store
        .active_branch()?
        .head_step_id
        .ok_or_else(|| anyhow::anyhow!("expected initial head step"))?;
    let tree_hash = store
        .resolve_tree_blob_for_step(&head)?
        .ok_or_else(|| anyhow::anyhow!("expected tree blob for initial head"))?;
    let manifest = store.cas().get_manifest(&tree_hash)?;
    assert!(manifest.entries.contains_key("keep.txt"));
    assert!(
        !manifest.entries.contains_key("skip.toml_ignored"),
        ".blood.toml ignore_patterns must be applied during `blood init`"
    );

    // 2. Running `blood status --json` and `blood doctor --json` from a deeply nested subdir
    // without `--dir` must discover the ancestor `.blood/blood.db`.
    let status_out = Command::new(blood_bin())
        .current_dir(&nested)
        .args(["status", "--json"])
        .output()?;
    assert!(
        status_out.status.success(),
        "blood status from nested dir failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );

    let doctor_out = Command::new(blood_bin())
        .current_dir(&nested)
        .args(["doctor", "--json"])
        .output()?;
    assert!(
        doctor_out.status.success(),
        "blood doctor from nested dir failed: {}",
        String::from_utf8_lossy(&doctor_out.stderr)
    );

    // 3. Modify `keep.txt` and rewind from the nested subdir without `--dir`.
    fs::write(root.join("keep.txt"), "modified\n")?;
    let rewind_out = Command::new(blood_bin())
        .current_dir(&nested)
        .args(["rewind", head.as_str(), "--force"])
        .output()?;
    assert!(
        rewind_out.status.success(),
        "blood rewind from nested dir failed: {}",
        String::from_utf8_lossy(&rewind_out.stderr)
    );
    assert_eq!(fs::read_to_string(root.join("keep.txt"))?, "initial\n");

    Ok(())
}

#[test]
fn blood_init_then_verify_returns_zero_findings_and_reports_dirty_tree() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("src/lib.rs"),
        "pub fn ok() -> i32 { 1 }\n\n#[test]\nfn preexisting_test() { assert!(true); }\n",
    )?;

    let init_out = Command::new(blood_bin())
        .current_dir(root)
        .args(["init", "--name", "verify-clean"])
        .output()?;
    assert!(init_out.status.success());

    // Immediately running `blood verify --json` after `blood init` must return 0 findings
    // and dirty_working_tree == false.
    let verify_clean = Command::new(blood_bin())
        .current_dir(root)
        .args(["verify", "--json"])
        .output()?;
    assert!(
        verify_clean.status.success(),
        "blood verify failed: {}",
        String::from_utf8_lossy(&verify_clean.stderr)
    );
    let clean_json: Value = serde_json::from_slice(&verify_clean.stdout)?;
    assert_eq!(clean_json["report"]["findings"], serde_json::json!([]));
    assert_eq!(clean_json["dirty_working_tree"], serde_json::json!(false));

    // Uncommitted edit on disk sets `dirty_working_tree: true`.
    fs::write(root.join("src/lib.rs"), "pub fn ok() -> i32 { 2 }\n")?;
    let verify_dirty = Command::new(blood_bin())
        .current_dir(root)
        .args(["verify", "--json"])
        .output()?;
    assert!(verify_dirty.status.success());
    let dirty_json: Value = serde_json::from_slice(&verify_dirty.stdout)?;
    assert_eq!(dirty_json["dirty_working_tree"], serde_json::json!(true));

    Ok(())
}

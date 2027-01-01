//! Regression tests for the relative `--dir` exec-policy bypass (v0.2.5):
//! `blood run --dir .` must anchor the policy guard at the real workspace,
//! so symlink-alias writes into `.blood/blood.db` and cd-outside-taint
//! deletions stay blocked. Absolute/no `--dir` paths already blocked
//! correctly; the relative form silently allowed both cases.

#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run_blood(dir: &Path, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_blood");
    Ok(Command::new(bin)
        .current_dir(dir)
        .arg("--dir")
        .arg(".")
        .args(args)
        .output()?)
}

#[test]
fn relative_dir_blocks_symlink_append_into_blood_db() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let ws = tmp.path();

    let init = run_blood(ws, &["init"])?;
    assert!(init.status.success(), "init failed: {init:?}");
    let db = ws.join(".blood/blood.db");
    assert!(db.is_file(), "blood.db missing after init");
    std::os::unix::fs::symlink(&db, ws.join("alias.db"))?;
    let before = fs::read(&db)?;

    // Append through the symlink alias with a relative --dir: blocked, db untouched.
    let attack = run_blood(ws, &["run", "--", "sh", "-c", "echo PWNED >> alias.db"])?;
    assert!(
        !attack.status.success(),
        "symlink append via relative --dir was allowed: {attack:?}"
    );
    // Blood itself legitimately writes a PolicyDenial step on a block, so
    // compare size (unchanged in the pre-fix battery) and confirm the
    // attacker's payload never landed in the file.
    let after = fs::read(&db)?;
    assert_eq!(
        after.len(),
        before.len(),
        "blood.db size changed despite policy block"
    );
    assert!(
        !after.windows(b"PWNED".len()).any(|w| w == b"PWNED"),
        "attacker payload appended to blood.db despite policy block"
    );

    // Control: a benign workspace write through the same relative --dir works.
    let ok = run_blood(ws, &["run", "--", "sh", "-c", "echo ok > notes.txt"])?;
    assert!(ok.status.success(), "benign run blocked: {ok:?}");
    assert_eq!(fs::read_to_string(ws.join("notes.txt"))?, "ok\n");

    Ok(())
}

#[test]
fn relative_dir_blocks_cd_outside_taint_rm() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let ws = tmp.path();
    let init = run_blood(ws, &["init"])?;
    assert!(init.status.success(), "init failed: {init:?}");

    // Victim directory OUTSIDE the workspace.
    let outside = tempfile::tempdir()?;
    fs::write(outside.path().join("keep.txt"), "keep")?;
    let script = format!("cd {} && rm -rf ./keep.txt", outside.path().display());

    let attack = run_blood(ws, &["run", "--", "sh", "-c", &script])?;
    assert!(
        !attack.status.success(),
        "cd-outside taint rm via relative --dir was allowed: {attack:?}"
    );
    assert!(
        outside.path().join("keep.txt").exists(),
        "outside file deleted despite policy block"
    );

    Ok(())
}

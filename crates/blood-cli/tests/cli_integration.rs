//! End-to-end CLI integration tests exercising the compiled `blood` binary.

use blood_core::{ExitCode, LineProvenance, Step};
use blood_store::{DoctorReport, GcReport, RewindResult, StepDetails, WorkspaceStatus};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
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
fn cli_end_to_end_json_roundtrips_and_rewind_exit_code_5() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = tempdir()?;
    let root = tmp.path();
    fs::write(root.join("main.rs"), "line_a\nline_b\n")?;

    // 1. blood init --json
    let out = run_blood(root, &["--json", "init", "--name", "e2e"])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let init_status: WorkspaceStatus = serde_json::from_slice(&out.stdout)?;
    assert_eq!(init_status.active_branch.name, "main");
    let step1_id = init_status.head_step.ok_or("missing initial head step")?.id;

    // 2. Edit file and check blood status --json
    fs::write(root.join("main.rs"), "line_a\nline_b_v2\nline_c\n")?;
    let out = run_blood(root, &["--json", "status"])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let status: WorkspaceStatus = serde_json::from_slice(&out.stdout)?;
    assert_eq!(status.dirty_changes.len(), 1);
    assert_eq!(status.dirty_changes[0].path, "main.rs");

    // 3. blood checkpoint -m "v2" --json
    let out = run_blood(root, &["--json", "checkpoint", "-m", "v2"])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let cp_val: Value = serde_json::from_slice(&out.stdout)?;
    let step2_id = cp_val["step"]["id"]
        .as_str()
        .ok_or("missing checkpoint step id")?
        .to_owned();

    // 4. blood log --json
    let out = run_blood(root, &["--json", "log"])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let log_steps: Vec<Step> = serde_json::from_slice(&out.stdout)?;
    assert_eq!(log_steps.len(), 2);
    assert_eq!(log_steps[0].id.as_str(), step2_id);

    // 5. blood show <step2> --json
    let out = run_blood(root, &["--json", "show", &step2_id])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let details: StepDetails = serde_json::from_slice(&out.stdout)?;
    assert_eq!(details.file_changes.len(), 1);
    assert_eq!(details.file_changes[0].path, "main.rs");

    // 6. blood blame main.rs --json
    let out = run_blood(root, &["--json", "blame", "main.rs"])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let blame: Vec<LineProvenance> = serde_json::from_slice(&out.stdout)?;
    assert_eq!(blame.len(), 3);
    assert_eq!(blame[0].step_id, step1_id);
    assert_eq!(blame[1].step_id.as_str(), step2_id);
    assert_eq!(blame[2].step_id.as_str(), step2_id);

    // 7. Create uncommitted dirty edit and verify rewind returns exit code 5
    fs::write(root.join("main.rs"), "line_a\nUNCOMMITTED_DIRTY\n")?;
    let out = run_blood(root, &["--json", "rewind", step1_id.as_str()])?;
    assert_eq!(out.status.code(), Some(ExitCode::REWIND_CONFLICT));
    let err_json: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(err_json["exit_code"], ExitCode::REWIND_CONFLICT);
    assert_eq!(err_json["conflicting_paths"][0], "main.rs");

    // 8. Rewind with --stash succeeds and preserves dirty state
    let out = run_blood(root, &["--json", "rewind", step1_id.as_str(), "--stash"])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let rewind_res: RewindResult = serde_json::from_slice(&out.stdout)?;
    assert!(rewind_res.stashed_step_id.is_some());
    assert_eq!(
        fs::read_to_string(root.join("main.rs"))?,
        "line_a\nline_b\n"
    );

    // 9. Rewind with --force overwrites dirty state
    fs::write(root.join("main.rs"), "dirty_again\n")?;
    let out = run_blood(root, &["--json", "rewind", &step2_id, "--force"])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    assert_eq!(
        fs::read_to_string(root.join("main.rs"))?,
        "line_a\nline_b_v2\nline_c\n"
    );

    // 10. blood fork alt --json
    let out = run_blood(root, &["--json", "fork", "alt"])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let fork_val: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(fork_val["branch"]["name"], "alt");
    assert_eq!(fork_val["switched"], true);

    // 11. blood gc --dry-run --json and blood gc --json
    let out = run_blood(root, &["--json", "gc", "--dry-run"])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let gc_dry: GcReport = serde_json::from_slice(&out.stdout)?;
    assert!(gc_dry.dry_run);

    let out = run_blood(root, &["--json", "gc"])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let gc_real: GcReport = serde_json::from_slice(&out.stdout)?;
    assert!(!gc_real.dry_run);

    // 12. blood doctor --json
    let out = run_blood(root, &["--json", "doctor"])?;
    assert_eq!(out.status.code(), Some(ExitCode::OK));
    let doctor: DoctorReport = serde_json::from_slice(&out.stdout)?;
    assert!(doctor.healthy);

    Ok(())
}

#[test]
fn cli_human_output_and_usage_exit_code() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();
    fs::write(root.join("hello.txt"), "hello\n")?;

    let init = run_blood(root, &["init"])?;
    assert_eq!(init.status.code(), Some(ExitCode::OK));
    assert!(String::from_utf8_lossy(&init.stdout).contains("Initialized blood workspace"));

    let status = run_blood(root, &["status"])?;
    assert_eq!(status.status.code(), Some(ExitCode::OK));
    assert!(String::from_utf8_lossy(&status.stdout).contains("Working tree clean"));

    let log = run_blood(root, &["log"])?;
    assert_eq!(log.status.code(), Some(ExitCode::OK));
    assert!(String::from_utf8_lossy(&log.stdout).contains("Initial workspace checkpoint"));

    let doctor = run_blood(root, &["doctor"])?;
    assert_eq!(doctor.status.code(), Some(ExitCode::OK));
    assert!(String::from_utf8_lossy(&doctor.stdout).contains("Overall: HEALTHY"));

    // Invalid flag should return clap usage exit code 2
    let bad = run_blood(root, &["--unknown-flag"])?;
    assert_eq!(bad.status.code(), Some(ExitCode::USAGE));
    Ok(())
}

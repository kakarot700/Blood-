//! Full offline end-to-end CLI workflow test exercising the entire `blood` lifecycle:
//! `init` -> `run` (including AST policy denial + secret masking) -> `log` / `show` / `status` /
//! `blame` -> `fork` -> `rewind` (conflict exit code 5, `--stash`, `--force`) -> `verify`
//! (fails on injected reward-hack, passes after fix) -> `export` (`json` & `markdown`,
//! verifying `blood.proof.v1` schema & BLAKE3 attestation) -> `gc` -> `doctor`.

#![cfg(unix)]

use blood_core::{ExitCode, LineProvenance, Step};
use blood_store::{GcReport, RewindResult, StepDetails, WorkspaceStatus};
use blood_verify::{PROOF_SCHEMA_VERSION, ProofBundle};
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
fn full_offline_blood_cli_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();

    // Seed initial Rust file.
    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    )?;

    // 1. blood init
    let init = run_blood(root, &["--json", "init", "--name", "full-e2e"])?;
    assert_eq!(init.status.code(), Some(ExitCode::OK));
    let init_status: WorkspaceStatus = serde_json::from_slice(&init.stdout)?;
    let base_step_id = init_status
        .head_step
        .ok_or("missing initial head step")?
        .id
        .to_string();

    // 2. blood run (safe command mutating src/lib.rs + secret masking check)
    let run_ok = run_blood(
        root,
        &[
            "--json",
            "run",
            "--piped",
            "--secret",
            "API_KEY=super-secret-value-12345@api.example.com",
            "--",
            "sh",
            "-c",
            "printf 'pub fn add(a: i32, b: i32) -> i32 {\\n    a + b\\n}\\n\\n#[test]\\nfn test_add() {\\n    assert_eq!(add(2, 2), 4);\\n}\\n' > src/lib.rs && echo \"token=$API_KEY\"",
        ],
    )?;
    assert_eq!(
        run_ok.status.code(),
        Some(ExitCode::OK),
        "stderr: {}",
        String::from_utf8_lossy(&run_ok.stderr)
    );
    let run_json: Value = serde_json::from_slice(&run_ok.stdout)?;
    assert_eq!(run_json["exit_code"], 0);
    assert_eq!(run_json["files_changed"], 1);
    let run_output = run_json["output"].as_str().unwrap_or("");
    assert!(run_output.contains("BLOOD_SECRET_API_KEY_"));
    assert!(!run_output.contains("super-secret-value-12345"));
    let snap_step_id = run_json["snapshot_step_id"]
        .as_str()
        .ok_or("missing snapshot_step_id")?
        .to_owned();

    // 3. blood run policy denial on destructive command
    let run_denied = run_blood(
        root,
        &[
            "--json",
            "run",
            "--piped",
            "--",
            "sh",
            "-c",
            "cd / && rm -rf etc",
        ],
    )?;
    assert_ne!(run_denied.status.code(), Some(ExitCode::OK));
    let denied_err: Value = serde_json::from_slice(&run_denied.stderr)?;
    assert_eq!(denied_err["code_kind"], "policy_denied");

    // 4. blood log / show / status / blame
    let log_out = run_blood(root, &["--json", "log"])?;
    assert_eq!(log_out.status.code(), Some(ExitCode::OK));
    let log_steps: Vec<Step> = serde_json::from_slice(&log_out.stdout)?;
    assert!(log_steps.len() >= 3);

    let show_out = run_blood(root, &["--json", "show", &snap_step_id])?;
    assert_eq!(show_out.status.code(), Some(ExitCode::OK));
    let details: StepDetails = serde_json::from_slice(&show_out.stdout)?;
    assert_eq!(details.file_changes.len(), 1);
    assert_eq!(details.file_changes[0].path, "src/lib.rs");

    let status_out = run_blood(root, &["--json", "status"])?;
    assert_eq!(status_out.status.code(), Some(ExitCode::OK));
    let status: WorkspaceStatus = serde_json::from_slice(&status_out.stdout)?;
    assert!(status.dirty_changes.is_empty());

    let blame_out = run_blood(root, &["--json", "blame", "src/lib.rs"])?;
    assert_eq!(blame_out.status.code(), Some(ExitCode::OK));
    let blame: Vec<LineProvenance> = serde_json::from_slice(&blame_out.stdout)?;
    assert_eq!(blame.len(), 8);
    assert_eq!(blame[0].step_id.as_str(), base_step_id);
    assert_eq!(blame[6].step_id.as_str(), snap_step_id);

    // 5. blood fork
    let fork_out = run_blood(root, &["--json", "fork", "experiment"])?;
    assert_eq!(fork_out.status.code(), Some(ExitCode::OK));
    let fork_val: Value = serde_json::from_slice(&fork_out.stdout)?;
    assert_eq!(fork_val["branch"]["name"], "experiment");
    assert_eq!(fork_val["switched"], true);

    // 6. blood rewind: conflict exit code 5 -> --stash -> --force
    fs::write(root.join("src/lib.rs"), "// dirty uncommitted edit\n")?;
    let rw_conflict = run_blood(root, &["--json", "rewind", &base_step_id])?;
    assert_eq!(rw_conflict.status.code(), Some(ExitCode::REWIND_CONFLICT));
    let rw_err: Value = serde_json::from_slice(&rw_conflict.stderr)?;
    assert_eq!(rw_err["exit_code"], ExitCode::REWIND_CONFLICT);

    let rw_stash = run_blood(root, &["--json", "rewind", &base_step_id, "--stash"])?;
    assert_eq!(rw_stash.status.code(), Some(ExitCode::OK));
    let rw_res: RewindResult = serde_json::from_slice(&rw_stash.stdout)?;
    assert!(rw_res.stashed_step_id.is_some());

    fs::write(root.join("src/lib.rs"), "// dirty again\n")?;
    let rw_force = run_blood(root, &["--json", "rewind", &snap_step_id, "--force"])?;
    assert_eq!(rw_force.status.code(), Some(ExitCode::OK));

    // 7. blood verify: inject reward-hack -> FAIL, then fix -> PASS
    fs::write(
        root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[test]\n#[ignore]\nfn test_add() {\n    assert!(true);\n}\n",
    )?;
    let cp_bad = run_blood(root, &["--json", "checkpoint", "-m", "Inject reward hack"])?;
    assert_eq!(cp_bad.status.code(), Some(ExitCode::OK));

    let verify_fail = run_blood(root, &["--json", "verify", "--base", &base_step_id])?;
    assert_eq!(verify_fail.status.code(), Some(ExitCode::VERIFY_FAILED));
    let vf_json: Value = serde_json::from_slice(&verify_fail.stdout)?;
    assert_eq!(vf_json["report"]["passed"], false);
    assert!(
        vf_json["report"]["findings"]
            .as_array()
            .is_some_and(|arr| arr.len() >= 2)
    );

    // Fix the reward hack and re-verify
    fs::write(
        root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[test]\nfn test_add() {\n    assert_eq!(add(2, 3), 5);\n}\n",
    )?;
    let cp_good = run_blood(root, &["--json", "checkpoint", "-m", "Fix unit test"])?;
    assert_eq!(cp_good.status.code(), Some(ExitCode::OK));

    let verify_pass = run_blood(root, &["--json", "verify", "--base", &base_step_id])?;
    assert_eq!(verify_pass.status.code(), Some(ExitCode::OK));
    let vp_json: Value = serde_json::from_slice(&verify_pass.stdout)?;
    assert_eq!(vp_json["report"]["passed"], true);

    // 8. blood export --format json & --format markdown
    let json_path = root.join("proof.json");
    let export_json_out = run_blood(
        root,
        &[
            "export",
            "--base",
            &base_step_id,
            "--format",
            "json",
            "--save-artifact",
            "--output",
            json_path.to_str().ok_or("invalid path")?,
        ],
    )?;
    assert_eq!(export_json_out.status.code(), Some(ExitCode::OK));
    let bundle: ProofBundle = serde_json::from_slice(&export_json_out.stdout)?;
    assert_eq!(bundle.schema_version, PROOF_SCHEMA_VERSION);
    assert!(bundle.verify_attestation()?);
    assert!(bundle.verify_report.passed);
    assert!(json_path.is_file());

    let export_md_out = run_blood(
        root,
        &["export", "--base", &base_step_id, "--format", "markdown"],
    )?;
    assert_eq!(export_md_out.status.code(), Some(ExitCode::OK));
    let md = String::from_utf8(export_md_out.stdout)?;
    assert!(md.contains("blood.proof.v1"));
    assert!(md.contains("**Verification Status:** `PASS`"));
    assert!(md.contains("**BLAKE3 Digest:** `"));
    assert!(md.contains("src/lib.rs"));

    // 8b. blood replay latest (strict offline mode)
    let replay_out = run_blood(
        root,
        &[
            "--json",
            "replay",
            "latest",
            "--piped",
            "--",
            "sh",
            "-c",
            "echo offline-replay-ok",
        ],
    )?;
    assert_eq!(replay_out.status.code(), Some(ExitCode::OK));
    let replay_json: Value = serde_json::from_slice(&replay_out.stdout)?;
    assert_eq!(replay_json["exit_code"], 0);
    assert!(
        replay_json["output"]
            .as_str()
            .is_some_and(|o| o.contains("offline-replay-ok"))
    );

    // 9. blood gc --dry-run & blood gc
    let gc_dry = run_blood(root, &["--json", "gc", "--dry-run"])?;
    assert_eq!(gc_dry.status.code(), Some(ExitCode::OK));
    let gc_dry_report: GcReport = serde_json::from_slice(&gc_dry.stdout)?;
    assert!(gc_dry_report.dry_run);

    let gc_real = run_blood(root, &["--json", "gc"])?;
    assert_eq!(gc_real.status.code(), Some(ExitCode::OK));
    let gc_real_report: GcReport = serde_json::from_slice(&gc_real.stdout)?;
    assert!(!gc_real_report.dry_run);

    // 10. blood doctor (includes isolation capabilities)
    let doctor_json = run_blood(root, &["--json", "doctor"])?;
    assert_eq!(doctor_json.status.code(), Some(ExitCode::OK));
    let doc_val: Value = serde_json::from_slice(&doctor_json.stdout)?;
    assert_eq!(doc_val["healthy"], true);
    assert!(doc_val["isolation"]["recommended_tier"].is_string());

    let doctor_human = run_blood(root, &["doctor"])?;
    assert_eq!(doctor_human.status.code(), Some(ExitCode::OK));
    let doc_text = String::from_utf8(doctor_human.stdout)?;
    assert!(doc_text.contains("isolation_tier"));
    assert!(doc_text.contains("Overall: HEALTHY"));

    Ok(())
}

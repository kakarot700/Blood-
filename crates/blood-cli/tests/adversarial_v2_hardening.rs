//! Regression tests for CLI proof signature verification, gc --prune-corrupt, and doctor --repair.

use blood_core::{BlobHash, ExitCode};
use blood_store::BloodStore;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::tempdir;

fn run_blood(dir: &Path, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_blood");
    let out = Command::new(bin)
        .env_remove("BLOOD_SIGNING_KEY")
        .arg("--dir")
        .arg(dir)
        .args(args)
        .output()?;
    Ok(out)
}

#[test]
fn verify_proof_signature_schema_default_verification_and_warnings()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let root = tmp.path();

    assert_eq!(
        run_blood(root, &["init"])?.status.code(),
        Some(ExitCode::OK)
    );
    fs::write(root.join("app.rs"), "pub fn ok() -> i32 { 1 }\n")?;
    assert_eq!(
        run_blood(root, &["checkpoint", "-m", "init"])?
            .status
            .code(),
        Some(ExitCode::OK)
    );

    let proof_path = root.join("proof.json");
    let proof_str = proof_path.to_str().ok_or("proof path")?;
    assert_eq!(
        run_blood(root, &["export", "--format", "json", "--output", proof_str])?
            .status
            .code(),
        Some(ExitCode::OK)
    );

    // 1. Tampered signature with local .blood/signing.key present MUST fail by default
    let raw = fs::read_to_string(&proof_path)?;
    let mut tampered: Value = serde_json::from_str(&raw)?;
    tampered["signature"] = Value::String("0".repeat(64));
    let tampered_path = root.join("tampered_sig.json");
    fs::write(&tampered_path, serde_json::to_string_pretty(&tampered)?)?;
    let tampered_str = tampered_path.to_str().ok_or("tampered path")?;

    let v_tampered = run_blood(root, &["--json", "verify", "--proof", tampered_str])?;
    assert_eq!(v_tampered.status.code(), Some(ExitCode::VERIFY_FAILED));
    let vt_val: Value = serde_json::from_slice(&v_tampered.stdout)?;
    assert_eq!(vt_val["valid"], false);
    assert_eq!(vt_val["signature_verified"], false);

    // 2. Malformed hex signature MUST fail even with --no-verify-signature
    let mut malformed: Value = serde_json::from_str(&raw)?;
    malformed["signature"] = Value::String("not-valid-hex".to_owned());
    let malformed_path = root.join("malformed_sig.json");
    fs::write(&malformed_path, serde_json::to_string_pretty(&malformed)?)?;
    let malformed_str = malformed_path.to_str().ok_or("malformed path")?;

    let v_malformed = run_blood(
        root,
        &[
            "--json",
            "verify",
            "--proof",
            malformed_str,
            "--no-verify-signature",
        ],
    )?;
    assert_eq!(v_malformed.status.code(), Some(ExitCode::VERIFY_FAILED));
    let vm_val: Value = serde_json::from_slice(&v_malformed.stdout)?;
    assert_eq!(vm_val["valid"], false);

    // 3. Mismatched pair (signature without signature_algorithm) MUST fail
    let mut mismatched: Value = serde_json::from_str(&raw)?;
    mismatched
        .as_object_mut()
        .ok_or("object")?
        .remove("signature_algorithm");
    let mismatched_path = root.join("mismatched_sig.json");
    fs::write(&mismatched_path, serde_json::to_string_pretty(&mismatched)?)?;
    let mismatched_str = mismatched_path.to_str().ok_or("mismatched path")?;

    let v_mismatched = run_blood(root, &["--json", "verify", "--proof", mismatched_str])?;
    assert_eq!(v_mismatched.status.code(), Some(ExitCode::VERIFY_FAILED));

    // 4. Valid signed bundle verified from a directory WITHOUT a local signing key emits warning
    let no_key_dir = tempdir()?;
    let v_nokey = run_blood(
        no_key_dir.path(),
        &["--json", "verify", "--proof", proof_str],
    )?;
    assert_eq!(v_nokey.status.code(), Some(ExitCode::OK));
    let vnk_val: Value = serde_json::from_slice(&v_nokey.stdout)?;
    assert_eq!(vnk_val["valid"], true);
    assert_eq!(vnk_val["attestation_mode"], "unkeyed");
    assert!(
        vnk_val["warning"]
            .as_str()
            .is_some_and(|w| w.contains("WARNING")),
        "expected prominent warning when no local signing key is available: {vnk_val}"
    );

    // 5. Same bundle with --verify-signature without local key fails closed
    let v_strict_nokey = run_blood(
        no_key_dir.path(),
        &[
            "--json",
            "verify",
            "--proof",
            proof_str,
            "--verify-signature",
        ],
    )?;
    assert_eq!(v_strict_nokey.status.code(), Some(ExitCode::VERIFY_FAILED));

    Ok(())
}

#[test]
fn gc_prune_corrupt_and_doctor_repair_align_on_corrupt_orphans()
-> Result<(), Box<dyn std::error::Error>> {
    // Workspace A: remediate corrupt orphan blob with `blood gc --prune-corrupt`
    let tmp_a = tempdir()?;
    let root_a = tmp_a.path();
    assert_eq!(
        run_blood(root_a, &["init"])?.status.code(),
        Some(ExitCode::OK)
    );

    let store_a = BloodStore::open(root_a)?;
    let (orphan_hash_a, _) = store_a.cas().put_bytes(b"unreferenced-orphan-a")?;
    let orphan_path_a = store_a.cas().object_path(&orphan_hash_a);
    // Corrupt the orphan blob on disk
    fs::write(&orphan_path_a, b"\x00corrupted-payload-bytes")?;
    drop(store_a);

    // Doctor reports unhealthy because of corrupt orphan
    let doc_before = run_blood(root_a, &["--json", "doctor"])?;
    assert_eq!(doc_before.status.code(), Some(ExitCode::ERROR));

    // `blood gc --prune-corrupt` prunes it immediately (bypassing 60s grace window)
    let gc = run_blood(root_a, &["--json", "gc", "--prune-corrupt"])?;
    assert_eq!(gc.status.code(), Some(ExitCode::OK));
    let gc_val: Value = serde_json::from_slice(&gc.stdout)?;
    assert_eq!(gc_val["corrupt_blobs_pruned"], 1);
    assert_eq!(gc_val["deleted_blobs"], 1);
    assert!(!orphan_path_a.exists());

    // Doctor is now healthy
    let doc_after = run_blood(root_a, &["--json", "doctor"])?;
    assert_eq!(doc_after.status.code(), Some(ExitCode::OK));

    // Workspace B: remediate corrupt orphan blob with `blood doctor --repair`
    let tmp_b = tempdir()?;
    let root_b = tmp_b.path();
    assert_eq!(
        run_blood(root_b, &["init"])?.status.code(),
        Some(ExitCode::OK)
    );

    let store_b = BloodStore::open(root_b)?;
    let orphan_hash_b = BlobHash::hash_bytes(b"unreferenced-orphan-b");
    let orphan_path_b = store_b.cas().object_path(&orphan_hash_b);
    if let Some(parent) = orphan_path_b.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&orphan_path_b, b"\x00corrupted-payload-bytes-b")?;
    drop(store_b);

    let doc_b_before = run_blood(root_b, &["--json", "doctor"])?;
    assert_eq!(doc_b_before.status.code(), Some(ExitCode::ERROR));

    let doc_b_repair = run_blood(root_b, &["--json", "doctor", "--repair"])?;
    assert_eq!(
        doc_b_repair.status.code(),
        Some(ExitCode::OK),
        "stderr: {}",
        String::from_utf8_lossy(&doc_b_repair.stderr)
    );
    let doc_b_val: Value = serde_json::from_slice(&doc_b_repair.stdout)?;
    assert_eq!(doc_b_val["healthy"], true);
    assert!(!orphan_path_b.exists());
    assert!(
        root_b
            .join(".blood/quarantine")
            .join(orphan_hash_b.as_str())
            .is_file(),
        "corrupt orphan should be moved to .blood/quarantine/"
    );

    Ok(())
}

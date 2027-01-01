//! Regression tests for keyed BLAKE3-256 origin signing on `.blood.zst` VCR bundles
//! (`blood bundle export` and `blood bundle replay`).

use blood_core::ExitCode;
use blood_proxy::{VcrCassette, VcrExchange, VcrRequestKey};
use blood_store::BloodStore;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

const BUNDLE_MAGIC: &[u8; 8] = b"BLDBNDL1";
const BUNDLE_HEADER_LEN: usize = 8 + 32;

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

fn run_blood_with_env(
    dir: &Path,
    args: &[&str],
    env_key: &str,
    env_val: &str,
) -> Result<Output, Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_blood");
    let out = Command::new(bin)
        .env_remove("BLOOD_SIGNING_KEY")
        .env(env_key, env_val)
        .arg("--dir")
        .arg(dir)
        .args(args)
        .output()?;
    Ok(out)
}

fn init_workspace_with_vcr(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(root)?;
    fs::write(root.join("lib.rs"), "pub fn ok() -> i32 { 1 }\n")?;
    let mut store = BloodStore::init(root, Some("bundle-sign-test"))?;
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
        br#"{"choices":[{"message":{"content":"signed offline"}}]}"#.to_vec(),
        false,
    );
    let _ = VcrCassette::persist_exchange(&mut store, &exchange)?;
    Ok(())
}

/// Decodes a `.blood.zst` bundle into its JSON value, applies `mutate`, and re-frames it with
/// a valid zstd stream and outer BLAKE3 header digest.
fn rewrite_bundle_json<F>(
    src: &Path,
    dst: &Path,
    mutate: F,
) -> Result<(), Box<dyn std::error::Error>>
where
    F: FnOnce(&mut Value) -> Result<(), Box<dyn std::error::Error>>,
{
    let raw = fs::read(src)?;
    if raw.len() < BUNDLE_HEADER_LEN || &raw[..8] != BUNDLE_MAGIC {
        return Err("invalid source bundle header".into());
    }
    let decompressed = zstd::decode_all(&raw[BUNDLE_HEADER_LEN..])?;
    let mut val: Value = serde_json::from_slice(&decompressed)?;
    mutate(&mut val)?;
    let encoded = serde_json::to_vec(&val)?;
    let compressed = zstd::encode_all(encoded.as_slice(), 3)?;
    let digest = blake3::hash(&compressed);
    let mut framed = Vec::with_capacity(BUNDLE_HEADER_LEN + compressed.len());
    framed.extend_from_slice(BUNDLE_MAGIC);
    framed.extend_from_slice(digest.as_bytes());
    framed.extend_from_slice(&compressed);
    fs::write(dst, framed)?;
    Ok(())
}

#[test]
fn signed_bundle_roundtrip_key_sources_and_missing_key_behavior()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("ws");
    init_workspace_with_vcr(&root)?;

    let bundle_path = tmp.path().join("signed.blood.zst");
    let bundle_str = bundle_path.to_str().ok_or("bundle path")?;

    // 1. Default export auto-creates .blood/signing.key and signs the bundle
    let exp = run_blood(
        &root,
        &["--json", "bundle", "export", "--output", bundle_str],
    )?;
    assert_eq!(exp.status.code(), Some(ExitCode::OK));
    let exp_val: Value = serde_json::from_slice(&exp.stdout)?;
    assert_eq!(exp_val["exported"], true);
    assert_eq!(exp_val["attestation_mode"], "keyed-verified");
    assert_eq!(exp_val["signature_present"], true);
    let default_key_path = root.join(".blood/signing.key");
    assert!(default_key_path.is_file());

    // 2. Default replay in same workspace verifies keyed signature automatically
    let rep_default = run_blood(&root, &["--json", "bundle", "replay", bundle_str])?;
    assert_eq!(rep_default.status.code(), Some(ExitCode::OK));
    let rep_val: Value = serde_json::from_slice(&rep_default.stdout)?;
    assert_eq!(rep_val["verified"], true);
    assert_eq!(rep_val["attestation_mode"], "keyed-verified");
    assert_eq!(rep_val["signature_present"], true);
    assert_eq!(rep_val["signature_verified"], true);
    assert!(rep_val.get("warning").is_none());

    // 3. Replay with --verify-signature in same workspace passes
    let rep_strict = run_blood(
        &root,
        &[
            "--json",
            "bundle",
            "replay",
            bundle_str,
            "--verify-signature",
        ],
    )?;
    assert_eq!(rep_strict.status.code(), Some(ExitCode::OK));
    let rep_strict_val: Value = serde_json::from_slice(&rep_strict.stdout)?;
    assert_eq!(rep_strict_val["attestation_mode"], "keyed-verified");
    assert_eq!(rep_strict_val["signature_verified"], true);

    // 4. Replay from a directory without .blood/signing.key
    let no_key_dir = TempDir::new()?;

    // 4a. Default warns and succeeds in unkeyed mode
    let rep_nokey = run_blood(
        no_key_dir.path(),
        &["--json", "bundle", "replay", bundle_str],
    )?;
    assert_eq!(rep_nokey.status.code(), Some(ExitCode::OK));
    let rep_nokey_val: Value = serde_json::from_slice(&rep_nokey.stdout)?;
    assert_eq!(rep_nokey_val["verified"], true);
    assert_eq!(rep_nokey_val["attestation_mode"], "unkeyed");
    assert_eq!(rep_nokey_val["signature_present"], true);
    assert!(rep_nokey_val["signature_verified"].is_null());
    assert!(
        rep_nokey_val["warning"]
            .as_str()
            .is_some_and(|w| w.contains("WARNING")),
        "expected warning when no signing key is available: {rep_nokey_val}"
    );

    // 4b. --verify-signature without key fails closed
    let rep_nokey_strict = run_blood(
        no_key_dir.path(),
        &["bundle", "replay", bundle_str, "--verify-signature"],
    )?;
    assert_ne!(rep_nokey_strict.status.code(), Some(ExitCode::OK));
    assert!(String::from_utf8_lossy(&rep_nokey_strict.stderr).contains("no signing key found"));

    // 4c. --signing-key <PATH> succeeds and verifies signature
    let key_str = default_key_path.to_str().ok_or("key path")?;
    let rep_flag = run_blood(
        no_key_dir.path(),
        &[
            "--json",
            "bundle",
            "replay",
            bundle_str,
            "--verify-signature",
            "--signing-key",
            key_str,
        ],
    )?;
    assert_eq!(rep_flag.status.code(), Some(ExitCode::OK));
    let rep_flag_val: Value = serde_json::from_slice(&rep_flag.stdout)?;
    assert_eq!(rep_flag_val["attestation_mode"], "keyed-verified");
    assert_eq!(rep_flag_val["signature_verified"], true);

    // 4d. BLOOD_SIGNING_KEY env var (hex) succeeds and verifies signature
    let key_hex = fs::read_to_string(&default_key_path)?;
    let rep_env = run_blood_with_env(
        no_key_dir.path(),
        &[
            "--json",
            "bundle",
            "replay",
            bundle_str,
            "--verify-signature",
        ],
        "BLOOD_SIGNING_KEY",
        key_hex.trim(),
    )?;
    assert_eq!(rep_env.status.code(), Some(ExitCode::OK));
    let rep_env_val: Value = serde_json::from_slice(&rep_env.stdout)?;
    assert_eq!(rep_env_val["attestation_mode"], "keyed-verified");
    assert_eq!(rep_env_val["signature_verified"], true);

    Ok(())
}

#[test]
fn tampered_signed_bundle_wrong_key_and_malformed_schema_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("ws");
    init_workspace_with_vcr(&root)?;

    let key_a_path = tmp.path().join("key_a.hex");
    let key_b_path = tmp.path().join("key_b.hex");
    fs::write(&key_a_path, format!("{}\n", "aa".repeat(32)))?;
    fs::write(&key_b_path, format!("{}\n", "bb".repeat(32)))?;
    let key_a_str = key_a_path.to_str().ok_or("key A path")?;
    let key_b_str = key_b_path.to_str().ok_or("key B path")?;

    let signed_path = tmp.path().join("signed.blood.zst");
    let signed_str = signed_path.to_str().ok_or("signed path")?;

    let exp = run_blood(
        &root,
        &[
            "--json",
            "bundle",
            "export",
            "--output",
            signed_str,
            "--signing-key",
            key_a_str,
        ],
    )?;
    assert_eq!(exp.status.code(), Some(ExitCode::OK));

    // 1. Wrong signing key fails closed (both default and --verify-signature)
    let wrong_default = run_blood(
        &root,
        &["bundle", "replay", signed_str, "--signing-key", key_b_str],
    )?;
    assert_ne!(wrong_default.status.code(), Some(ExitCode::OK));
    assert!(
        String::from_utf8_lossy(&wrong_default.stderr).contains("signature verification failed")
    );

    let wrong_strict = run_blood(
        &root,
        &[
            "bundle",
            "replay",
            signed_str,
            "--verify-signature",
            "--signing-key",
            key_b_str,
        ],
    )?;
    assert_ne!(wrong_strict.status.code(), Some(ExitCode::OK));
    assert!(
        String::from_utf8_lossy(&wrong_strict.stderr).contains("signature verification failed")
    );

    // 2. Tampered signature (valid outer BLAKE3 + valid inner attestation, wrong 64-hex signature)
    let tampered_sig_path = tmp.path().join("tampered_sig.blood.zst");
    rewrite_bundle_json(&signed_path, &tampered_sig_path, |val| {
        val["signature"] = Value::String("0".repeat(64));
        Ok(())
    })?;
    let tampered_sig_str = tampered_sig_path.to_str().ok_or("tampered sig path")?;

    let rep_tsig = run_blood(
        &root,
        &[
            "bundle",
            "replay",
            tampered_sig_str,
            "--signing-key",
            key_a_str,
        ],
    )?;
    assert_ne!(rep_tsig.status.code(), Some(ExitCode::OK));
    assert!(String::from_utf8_lossy(&rep_tsig.stderr).contains("signature verification failed"));

    // 3. Tampered payload (exported_at_ms altered, outer BLAKE3 recomputed, inner attestation unchanged)
    let tampered_payload_path = tmp.path().join("tampered_payload.blood.zst");
    rewrite_bundle_json(&signed_path, &tampered_payload_path, |val| {
        val["exported_at_ms"] = Value::from(123_456_789_i64);
        Ok(())
    })?;
    let tampered_payload_str = tampered_payload_path
        .to_str()
        .ok_or("tampered payload path")?;

    let rep_tpayload = run_blood(
        &root,
        &[
            "bundle",
            "replay",
            tampered_payload_str,
            "--signing-key",
            key_a_str,
        ],
    )?;
    assert_ne!(rep_tpayload.status.code(), Some(ExitCode::OK));
    assert!(
        String::from_utf8_lossy(&rep_tpayload.stderr).contains("signature verification failed")
    );

    // 4. Malformed signature schema MUST fail even with --no-verify-signature and no local key
    let no_key_dir = TempDir::new()?;

    // 4a. Non-hex signature
    let bad_hex_path = tmp.path().join("bad_hex.blood.zst");
    rewrite_bundle_json(&signed_path, &bad_hex_path, |val| {
        val["signature"] = Value::String("not-valid-hex".to_owned());
        Ok(())
    })?;
    let bad_hex_str = bad_hex_path.to_str().ok_or("bad hex path")?;
    let rep_bad_hex = run_blood(
        no_key_dir.path(),
        &["bundle", "replay", bad_hex_str, "--no-verify-signature"],
    )?;
    assert_ne!(rep_bad_hex.status.code(), Some(ExitCode::OK));
    assert!(
        String::from_utf8_lossy(&rep_bad_hex.stderr).contains("invalid bundle signature schema")
    );

    // 4b. Mismatched pair (signature without signature_algorithm)
    let missing_algo_path = tmp.path().join("missing_algo.blood.zst");
    rewrite_bundle_json(&signed_path, &missing_algo_path, |val| {
        val.as_object_mut()
            .ok_or("bundle payload must be JSON object")?
            .remove("signature_algorithm");
        Ok(())
    })?;
    let missing_algo_str = missing_algo_path.to_str().ok_or("missing algo path")?;
    let rep_missing_algo = run_blood(
        no_key_dir.path(),
        &[
            "bundle",
            "replay",
            missing_algo_str,
            "--no-verify-signature",
        ],
    )?;
    assert_ne!(rep_missing_algo.status.code(), Some(ExitCode::OK));
    assert!(
        String::from_utf8_lossy(&rep_missing_algo.stderr)
            .contains("invalid bundle signature schema")
    );

    // 4c. Unsupported signature_algorithm
    let bad_algo_path = tmp.path().join("bad_algo.blood.zst");
    rewrite_bundle_json(&signed_path, &bad_algo_path, |val| {
        val["signature_algorithm"] = Value::String("md5-insecure".to_owned());
        Ok(())
    })?;
    let bad_algo_str = bad_algo_path.to_str().ok_or("bad algo path")?;
    let rep_bad_algo = run_blood(
        no_key_dir.path(),
        &["bundle", "replay", bad_algo_str, "--no-verify-signature"],
    )?;
    assert_ne!(rep_bad_algo.status.code(), Some(ExitCode::OK));
    assert!(
        String::from_utf8_lossy(&rep_bad_algo.stderr).contains("unsupported signature_algorithm")
    );

    Ok(())
}

#[test]
fn unsigned_and_legacy_bundles_warn_by_default_and_fail_closed_with_verify_signature()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("ws");
    init_workspace_with_vcr(&root)?;

    let unsigned_path = tmp.path().join("unsigned.blood.zst");
    let unsigned_str = unsigned_path.to_str().ok_or("unsigned path")?;

    // 1. Export unsigned bundle with --no-sign
    let exp = run_blood(
        &root,
        &[
            "--json",
            "bundle",
            "export",
            "--no-sign",
            "--output",
            unsigned_str,
        ],
    )?;
    assert_eq!(exp.status.code(), Some(ExitCode::OK));
    let exp_val: Value = serde_json::from_slice(&exp.stdout)?;
    assert_eq!(exp_val["exported"], true);
    assert_eq!(exp_val["attestation_mode"], "unkeyed");
    assert_eq!(exp_val["signature_present"], false);
    assert!(!root.join(".blood/signing.key").exists());

    // 2. Default replay preserves backward compatibility, succeeds with warning
    let rep_json = run_blood(&root, &["--json", "bundle", "replay", unsigned_str])?;
    assert_eq!(rep_json.status.code(), Some(ExitCode::OK));
    let rep_val: Value = serde_json::from_slice(&rep_json.stdout)?;
    assert_eq!(rep_val["verified"], true);
    assert_eq!(rep_val["attestation_mode"], "unkeyed");
    assert_eq!(rep_val["signature_present"], false);
    assert!(rep_val["signature_verified"].is_null());
    assert!(
        rep_val["warning"]
            .as_str()
            .is_some_and(|w| w.contains("WARNING") && w.contains("unsigned")),
        "expected unsigned warning: {rep_val}"
    );

    // Human output also displays warning
    let rep_human = run_blood(&root, &["bundle", "replay", unsigned_str])?;
    assert_eq!(rep_human.status.code(), Some(ExitCode::OK));
    let human_stdout = String::from_utf8_lossy(&rep_human.stdout);
    assert!(human_stdout.contains("WARNING"));
    assert!(human_stdout.contains("mode=unkeyed"));

    // 3. --verify-signature fails closed on unsigned bundle
    let rep_strict = run_blood(
        &root,
        &["bundle", "replay", unsigned_str, "--verify-signature"],
    )?;
    assert_ne!(rep_strict.status.code(), Some(ExitCode::OK));
    assert!(String::from_utf8_lossy(&rep_strict.stderr).contains("unsigned"));

    // 4. Legacy unsigned bundle (explicitly stripped of signature fields) behaves identically
    let legacy_path = tmp.path().join("legacy.blood.zst");
    rewrite_bundle_json(&unsigned_path, &legacy_path, |val| {
        let obj = val
            .as_object_mut()
            .ok_or("bundle payload must be JSON object")?;
        obj.remove("signature");
        obj.remove("signature_algorithm");
        Ok(())
    })?;
    let legacy_str = legacy_path.to_str().ok_or("legacy path")?;

    let rep_legacy = run_blood(&root, &["--json", "bundle", "replay", legacy_str])?;
    assert_eq!(rep_legacy.status.code(), Some(ExitCode::OK));
    let legacy_val: Value = serde_json::from_slice(&rep_legacy.stdout)?;
    assert_eq!(legacy_val["verified"], true);
    assert_eq!(legacy_val["signature_present"], false);
    assert!(legacy_val["warning"].is_string());

    let rep_legacy_strict = run_blood(
        &root,
        &["bundle", "replay", legacy_str, "--verify-signature"],
    )?;
    assert_ne!(rep_legacy_strict.status.code(), Some(ExitCode::OK));

    Ok(())
}

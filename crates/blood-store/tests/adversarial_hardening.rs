#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use blood_core::{BloodConfig, BloodError, Result, StepKind, TreeManifest};
use blood_store::snapshot::capture_snapshot;
use blood_store::{BloodStore, CasStore, RewindMode};
use tempfile::tempdir;

#[test]
fn cas_zstd_bomb_rejected_manifest_domain_separated_and_no_shard_prune() -> Result<()> {
    let dir = tempdir()?;
    let objects_dir = dir.path().join("objects");

    // Write a highly compressible 16 KiB payload with a writer that allows it.
    let writer_cas = CasStore::new(objects_dir.clone(), 3, 64).with_max_blob_bytes(64 * 1024);
    let payload = vec![b'A'; 16 * 1024];
    let (hash, _) = writer_cas.put_bytes(&payload)?;

    // Reader with 1 KiB max_blob_bytes must reject zstd decompression bomb!
    let strict_cas = CasStore::new(objects_dir.clone(), 3, 64).with_max_blob_bytes(1024);
    let err = strict_cas.get(&hash);
    assert!(
        matches!(err, Err(BloodError::Storage(ref msg)) if msg.contains("max_blob_bytes")),
        "expected zstd decompression cap error, got {err:?}"
    );

    // Domain separation: raw file whose bytes equal TreeManifest JSON must NOT collide with manifest hash.
    let manifest = TreeManifest::empty();
    let manifest_json = serde_json::to_vec(&manifest)?;
    let (raw_hash, _) = writer_cas.put_bytes(&manifest_json)?;
    let (manifest_hash, _) = writer_cas.put_manifest(&manifest)?;
    assert_ne!(
        raw_hash, manifest_hash,
        "manifest hash must be domain-separated from raw blob hash"
    );
    assert!(writer_cas.get_manifest(&raw_hash).is_err());
    assert_eq!(writer_cas.get_manifest(&manifest_hash)?, manifest);

    // Deleting a blob must not prune its shard directory.
    let shard_dir = objects_dir.join(raw_hash.shard_prefix());
    assert!(shard_dir.is_dir());
    let _ = writer_cas.delete(&raw_hash)?;
    assert!(
        shard_dir.is_dir(),
        "shard dir should not be pruned on delete"
    );

    Ok(())
}

#[test]
fn rewind_blocks_symlink_escape_handles_file_dir_swaps_and_masks_mode() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path().join("ws");
    fs::create_dir_all(&root)?;
    let outside = dir.path().join("outside_secret.txt");
    fs::write(&outside, "DO NOT OVERWRITE")?;

    // Step 1: regular file `node` and `sub/file.txt`
    fs::write(root.join("node"), "i-am-a-file")?;
    fs::create_dir_all(root.join("sub"))?;
    fs::write(root.join("sub/file.txt"), "v1")?;

    let mut store = BloodStore::init(&root, Some("adv-rewind"))?;
    let step1 = store.active_branch()?.head_step_id.unwrap();

    // Step 2: swap `node` from file -> directory containing `node/child.txt`
    fs::remove_file(root.join("node"))?;
    fs::create_dir_all(root.join("node"))?;
    fs::write(root.join("node/child.txt"), "i-am-inside-dir")?;
    let (step2, _) = store.snapshot_working_tree("file to dir swap", StepKind::FsSnapshot, None)?;

    // Rewind back to step1 (dir -> file swap) and forward to step2 (file -> dir swap)
    let _ = store.rewind(&step1, RewindMode::Safe)?;
    assert!(root.join("node").is_file());
    assert_eq!(fs::read_to_string(root.join("node"))?, "i-am-a-file");

    let _ = store.rewind(&step2.id, RewindMode::Safe)?;
    assert!(root.join("node").is_dir());
    assert_eq!(
        fs::read_to_string(root.join("node/child.txt"))?,
        "i-am-inside-dir"
    );

    // Symlink escape test: replace `sub/file.txt` with a symlink pointing to `outside_secret.txt`.
    #[cfg(unix)]
    {
        fs::remove_file(root.join("sub/file.txt"))?;
        std::os::unix::fs::symlink(&outside, root.join("sub/file.txt"))?;
        let _ = store.rewind(&step1, RewindMode::Force)?;
        // Outside file MUST remain untouched!
        assert_eq!(fs::read_to_string(&outside)?, "DO NOT OVERWRITE");
        // And workspace file must now be a regular file, not a symlink.
        let meta = fs::symlink_metadata(root.join("sub/file.txt"))?;
        assert!(!meta.file_type().is_symlink());
        assert_eq!(fs::read_to_string(root.join("sub/file.txt"))?, "v1");
    }

    Ok(())
}

#[test]
fn dirty_path_snapshot_rejects_symlinks_respects_gitignore_and_scans_dirs() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    let cas = CasStore::new(root.join(".blood/objects"), 3, 512);
    let cfg = BloodConfig::default();

    fs::write(root.join(".gitignore"), "*.log\n")?;
    fs::write(root.join("a.txt"), "initial")?;
    let snap1 = capture_snapshot(root, &cas, None, None, &cfg)?;

    // Create ignored file, new directory with nested file, and symlink.
    fs::write(root.join("ignored.log"), "secret log")?;
    fs::create_dir_all(root.join("newdir"))?;
    fs::write(root.join("newdir/nested.txt"), "nested content")?;
    #[cfg(unix)]
    let dirty = {
        std::os::unix::fs::symlink(root.join("a.txt"), root.join("link.txt"))?;
        vec![
            PathBuf::from("ignored.log"),
            PathBuf::from("newdir"),
            PathBuf::from("link.txt"),
        ]
    };
    #[cfg(not(unix))]
    let dirty = vec![PathBuf::from("ignored.log"), PathBuf::from("newdir")];

    let snap2 = capture_snapshot(root, &cas, Some(&snap1.manifest), Some(&dirty), &cfg)?;
    assert!(!snap2.manifest.entries.contains_key("ignored.log"));
    assert!(!snap2.manifest.entries.contains_key("link.txt"));
    assert!(snap2.manifest.entries.contains_key("newdir/nested.txt"));
    Ok(())
}

#[test]
fn blame_after_rewind_and_deleted_empty_binary_files() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    fs::write(root.join("f.txt"), "line1\n")?;
    fs::write(root.join("empty.txt"), "")?;
    fs::write(root.join("bin.dat"), [0u8, 0xff, 0xfe, 0x01])?;

    let mut store = BloodStore::init(root, Some("adv-blame"))?;
    let step1 = store.active_branch()?.head_step_id.unwrap();

    // Empty and binary files return Ok(vec![]).
    assert!(store.blame("empty.txt", None)?.is_empty());
    assert!(store.blame("bin.dat", None)?.is_empty());

    // Step 2 adds bad line and deletes empty.txt.
    fs::write(root.join("f.txt"), "line1\nline2_bad\n")?;
    fs::remove_file(root.join("empty.txt"))?;
    let (step2, _) = store.snapshot_working_tree("bad edit", StepKind::FsSnapshot, None)?;

    // Deleted file returns NotFound.
    assert!(matches!(
        store.blame("empty.txt", Some(&step2.id)),
        Err(BloodError::NotFound { .. })
    ));

    // Rewind to step1: blame on f.txt at HEAD (the rewind step) must follow target_step_id
    // and return ONLY line1 attributed to step1, NOT line2_bad from step2!
    let _ = store.rewind(&step1, RewindMode::Safe)?;
    let blame = store.blame("f.txt", None)?;
    assert_eq!(blame.len(), 1);
    assert_eq!(blame[0].step_id, step1);
    assert_eq!(blame[0].content_preview, "line1");
    Ok(())
}

#[test]
fn fork_from_historical_step_with_switch_syncs_working_tree_and_checks_conflicts() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    fs::write(root.join("app.txt"), "v1")?;

    let mut store = BloodStore::init(root, Some("adv-fork"))?;
    let step1 = store.active_branch()?.head_step_id.unwrap();

    fs::write(root.join("app.txt"), "v2")?;
    let _ = store.snapshot_working_tree("v2", StepKind::FsSnapshot, None)?;

    // Uncommitted conflicting edit blocks fork(..., from_step: Some(step1), switch: true).
    fs::write(root.join("app.txt"), "dirty-uncommitted")?;
    let err = store.fork("alt-blocked", Some(&step1), true);
    assert!(matches!(err, Err(BloodError::RewindConflict { .. })));

    // Restore clean working tree (v2) and fork+switch to step1 -> working tree must sync to v1!
    fs::write(root.join("app.txt"), "v2")?;
    let _ = store.fork("alt-v1", Some(&step1), true)?;
    assert_eq!(fs::read_to_string(root.join("app.txt"))?, "v1");
    Ok(())
}

#[test]
fn gc_respects_grace_period_and_propagates_corrupt_manifest_error() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    fs::write(root.join("keep.txt"), "keep")?;

    let store = BloodStore::init(root, Some("adv-gc"))?;
    let (orphan, _) = store.cas().put_bytes(b"fresh-orphan")?;

    // Default gc(false) has 60s grace period, so freshly written orphan is preserved.
    let report = store.gc(false)?;
    assert_eq!(report.deleted_blobs, 0);
    assert!(store.cas().exists(&orphan));

    // gc_with_grace(false, 0) deletes it immediately.
    let report0 = store.gc_with_grace(false, 0)?;
    assert_eq!(report0.deleted_blobs, 1);
    assert!(!store.cas().exists(&orphan));

    // Corrupting a referenced manifest must cause gc() to return Err rather than silently sweeping live blobs.
    let head_id = store.active_branch()?.head_step_id.unwrap();
    let head_step = store.get_step(&head_id)?;
    let tree_hash = head_step.tree_blob.unwrap();
    fs::write(store.cas().object_path(&tree_hash), b"\x02corrupt-manifest")?;
    assert!(store.gc_with_grace(false, 0).is_err());

    Ok(())
}

//! Hardening Pass 3B tests for `blood-store`:
//! - `RewindMode::Safe` blocking file<->dir and dir<->file swaps + uncommitted `chmod +x` conflicts
//! - Rewinding over `0o444` read-only files
//! - Oversized files (`> max_blob_bytes`) skipped gracefully without bricking init/status/rewind
//! - Nested `.gitignore` + `.git`-as-a-file worktree `gitdir:`/`commondir` + `!negation` in `ignore_patterns`
//! - CAS skipping zstd on already-compressed magic bytes + `snapshot_working_tree_if_changed` no-op skip
//! - `line_provenance` skipping lockfiles & minified assets

use std::fs;
use std::path::PathBuf;

use blood_core::{BloodConfig, BloodError, Result, StepKind};
use blood_store::cas::BlobFrame;
use blood_store::snapshot::capture_snapshot;
use blood_store::{BloodStore, CasStore, RewindMode};
use tempfile::tempdir;

#[test]
fn rewind_safe_blocks_file_dir_and_dir_file_swaps_and_chmod_conflicts() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    fs::write(root.join("foo"), "original-file\n")?;
    fs::create_dir_all(root.join("bar"))?;
    fs::write(root.join("bar/nested.txt"), "original-nested\n")?;
    fs::write(root.join("script.sh"), "#!/bin/sh\necho hi\n")?;

    let mut store = BloodStore::init(root, Some("swaps"))?;
    let step1 = store
        .active_branch()?
        .head_step_id
        .ok_or_else(|| BloodError::Storage("expected initial head step".to_owned()))?;

    // Case 1: file -> directory swap with uncommitted file inside `foo/`.
    fs::remove_file(root.join("foo"))?;
    fs::create_dir_all(root.join("foo"))?;
    fs::write(root.join("foo/important.txt"), "do-not-delete\n")?;

    let err = store.rewind(&step1, RewindMode::Safe);
    assert!(
        matches!(
            err,
            Err(BloodError::RewindConflict { ref conflicting_paths, .. })
                if conflicting_paths.iter().any(|p| p == "foo/important.txt")
        ),
        "RewindMode::Safe must block file->dir swap, got {err:?}"
    );
    assert_eq!(
        fs::read_to_string(root.join("foo/important.txt"))?,
        "do-not-delete\n"
    );

    // Force rewind restores original file `foo`.
    let _ = store.rewind(&step1, RewindMode::Force)?;
    assert!(root.join("foo").is_file());
    assert_eq!(fs::read_to_string(root.join("foo"))?, "original-file\n");

    // Case 2: directory -> file swap where uncommitted file `bar` replaces dir `bar/nested.txt`.
    fs::remove_dir_all(root.join("bar"))?;
    fs::write(root.join("bar"), "uncommitted-file-replacing-dir\n")?;

    let err = store.rewind(&step1, RewindMode::Safe);
    assert!(
        matches!(
            err,
            Err(BloodError::RewindConflict { ref conflicting_paths, .. })
                if conflicting_paths.iter().any(|p| p == "bar")
        ),
        "RewindMode::Safe must block dir->file swap, got {err:?}"
    );
    assert_eq!(
        fs::read_to_string(root.join("bar"))?,
        "uncommitted-file-replacing-dir\n"
    );

    let _ = store.rewind(&step1, RewindMode::Force)?;
    assert!(root.join("bar/nested.txt").is_file());

    // Case 3 (Unix): uncommitted `chmod +x` must be flagged as a conflict in Safe mode.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let orig_mode = fs::metadata(root.join("script.sh"))?.permissions().mode() & 0o777;
        let toggled_mode = if orig_mode & 0o111 != 0 { 0o644 } else { 0o755 };
        fs::set_permissions(
            root.join("script.sh"),
            fs::Permissions::from_mode(toggled_mode),
        )?;

        let err = store.rewind(&step1, RewindMode::Safe);
        assert!(
            matches!(
                err,
                Err(BloodError::RewindConflict { ref conflicting_paths, .. })
                    if conflicting_paths.iter().any(|p| p == "script.sh")
            ),
            "RewindMode::Safe must block uncommitted chmod conflict, got {err:?}"
        );

        let _ = store.rewind(&step1, RewindMode::Force)?;
        let restored_mode = fs::metadata(root.join("script.sh"))?.permissions().mode() & 0o777;
        assert_eq!(restored_mode & 0o111, orig_mode & 0o111);
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn rewind_overwrites_readonly_0o444_files() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir()?;
    let root = dir.path();
    let ro_path = root.join("readonly_fixture.txt");
    fs::write(&ro_path, "version-1\n")?;
    fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o444))?;

    let mut store = BloodStore::init(root, Some("ro"))?;
    let step1 = store
        .active_branch()?
        .head_step_id
        .ok_or_else(|| BloodError::Storage("expected initial head step".to_owned()))?;

    // Replace with version-2 and mark read-only again.
    fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o644))?;
    fs::write(&ro_path, "version-2\n")?;
    fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o444))?;
    let _ = store.snapshot_working_tree("v2", StepKind::Checkpoint, None)?;

    // Rewinding back to step1 over a 0o444 file must succeed without PermissionDenied.
    let _ = store.rewind(&step1, RewindMode::Safe)?;
    assert_eq!(fs::read_to_string(&ro_path)?, "version-1\n");

    Ok(())
}

#[test]
fn oversized_file_skipped_gracefully_in_init_status_and_rewind() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    fs::write(root.join("small.txt"), "hello\n")?;
    fs::write(root.join("huge.bin"), vec![0xABu8; 4096])?;

    let config = BloodConfig {
        max_blob_bytes: 1024,
        ..BloodConfig::default()
    };

    // Init must succeed and skip `huge.bin` instead of failing.
    let mut store = BloodStore::init_with_config(root, Some("oversized"), config.clone())?;
    let step1 = store
        .active_branch()?
        .head_step_id
        .ok_or_else(|| BloodError::Storage("expected initial head step".to_owned()))?;

    // Direct capture_snapshot reports `huge.bin` in `skipped_files` and tracks `small.txt`.
    let snap = capture_snapshot(root, store.cas(), None, None, &config)?;
    assert!(snap.manifest.entries.contains_key("small.txt"));
    assert!(!snap.manifest.entries.contains_key("huge.bin"));
    assert!(
        snap.skipped_files
            .iter()
            .any(|(path, size)| path == "huge.bin" && *size == 4096),
        "expected huge.bin in skipped_files, got {:?}",
        snap.skipped_files
    );

    // Modify small.txt, snapshot, and rewind — `huge.bin` must not brick rewind.
    fs::write(root.join("small.txt"), "changed\n")?;
    let _ = store.snapshot_working_tree("edit", StepKind::Checkpoint, None)?;
    let _ = store.rewind(&step1, RewindMode::Safe)?;
    assert_eq!(fs::read_to_string(root.join("small.txt"))?, "hello\n");
    assert!(root.join("huge.bin").exists());

    Ok(())
}

#[test]
fn nested_gitignore_worktree_gitdir_and_negation_patterns() -> Result<()> {
    let outer = tempdir()?;
    let root = outer.path().join("worktree");
    let real_git_common = outer.path().join("main_repo/.git");
    let wt_gitdir = real_git_common.join("worktrees/wt1");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(real_git_common.join("info"))?;
    fs::create_dir_all(&wt_gitdir)?;

    // Worktree `.git` file pointing to wt_gitdir, with `commondir` pointing to `../..`.
    fs::write(
        root.join(".git"),
        format!("gitdir: {}\n", wt_gitdir.display()),
    )?;
    fs::write(wt_gitdir.join("commondir"), "../..\n")?;
    fs::write(real_git_common.join("info/exclude"), "*.excluded\n")?;

    // Nested `.gitignore` inside `sub/`.
    fs::create_dir_all(root.join("sub"))?;
    fs::write(root.join("sub/.gitignore"), "*.local\n")?;

    // Files to test full scan and incremental dirty-path scan.
    fs::write(root.join("root.excluded"), "skip-by-worktree-exclude\n")?;
    fs::write(root.join("sub/secret.local"), "skip-by-nested-gitignore\n")?;
    fs::write(root.join("sub/keep.txt"), "keep-me\n")?;
    fs::write(root.join("debug.log"), "skip-by-config-pattern\n")?;
    fs::write(root.join("important.log"), "keep-by-negation\n")?;

    let config = BloodConfig {
        ignore_patterns: vec!["*.log".to_owned(), "!important.log".to_owned()],
        ..BloodConfig::default()
    };

    let cas_dir = outer.path().join("objects");
    let cas = CasStore::new(cas_dir, 3, 64);

    // 1. Full scan.
    let full = capture_snapshot(&root, &cas, None, None, &config)?;
    assert!(full.manifest.entries.contains_key("sub/keep.txt"));
    assert!(
        full.manifest.entries.contains_key("important.log"),
        "!important.log negation must keep important.log; entries: {:?}",
        full.manifest.entries.keys().collect::<Vec<_>>()
    );
    assert!(!full.manifest.entries.contains_key("debug.log"));
    assert!(!full.manifest.entries.contains_key("root.excluded"));
    assert!(!full.manifest.entries.contains_key("sub/secret.local"));

    // 2. Dirty-path incremental scan with the exact same paths.
    let dirty = vec![
        PathBuf::from("root.excluded"),
        PathBuf::from("sub/secret.local"),
        PathBuf::from("sub/keep.txt"),
        PathBuf::from("debug.log"),
        PathBuf::from("important.log"),
    ];
    let inc = capture_snapshot(&root, &cas, Some(&full.manifest), Some(&dirty), &config)?;
    assert!(inc.manifest.entries.contains_key("sub/keep.txt"));
    assert!(inc.manifest.entries.contains_key("important.log"));
    assert!(!inc.manifest.entries.contains_key("debug.log"));
    assert!(!inc.manifest.entries.contains_key("root.excluded"));
    assert!(!inc.manifest.entries.contains_key("sub/secret.local"));

    Ok(())
}

#[test]
fn cas_skips_zstd_for_compressed_magic_and_noop_snapshot_returns_none() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    fs::write(root.join("Cargo.lock"), "version = 4\n")?;
    fs::write(root.join("bundle.min.js"), "function a(){return 1}\n")?;
    fs::write(root.join("src.rs"), "pub fn ok() {}\n")?;

    let mut store = BloodStore::init(root, Some("scaling"))?;

    // No working tree edits -> snapshot_working_tree_if_changed returns None (no-op step avoided).
    let noop = store.snapshot_working_tree_if_changed("noop", StepKind::FsSnapshot, None)?;
    assert!(
        noop.is_none(),
        "unchanged tree must not insert a no-op step"
    );

    // Lockfile & minified JS skip line_provenance, while normal source has blame lines.
    assert!(matches!(
        store.blame("Cargo.lock", None),
        Err(BloodError::NotFound { .. })
    ));
    assert!(matches!(
        store.blame("bundle.min.js", None),
        Err(BloodError::NotFound { .. })
    ));
    assert!(!store.blame("src.rs", None)?.is_empty());

    // CAS skips zstd compression for PNG magic bytes (first byte of stored blob is Raw frame 0x00).
    let mut png_payload = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    png_payload.extend(vec![0u8; 2048]);
    let (hash, _) = store.cas().put_bytes(&png_payload)?;
    let (frame, decoded) = store.cas().get(&hash)?;
    assert_eq!(frame, BlobFrame::Raw, "PNG payload must use BlobFrame::Raw");
    assert_eq!(decoded, png_payload);

    Ok(())
}

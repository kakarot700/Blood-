//! Workspace filesystem snapshotter using `ignore` (for `.gitignore`-aware scans)
//! and `notify` (for real-time dirty-path tracking).

use crate::cas::CasStore;
use blood_core::{
    BlobHash, BloodConfig, BloodError, FileChange, FileChangeKind, FileEntry, Result, TreeManifest,
};
use ignore::WalkBuilder;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use ignore::overrides::{Override, OverrideBuilder};
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Result of capturing a filesystem snapshot into CAS.
#[derive(Debug, Clone)]
pub struct SnapshotResult {
    pub tree_hash: BlobHash,
    pub manifest: TreeManifest,
    pub changes: Vec<FileChange>,
    pub blobs_written: usize,
}

/// Real-time dirty-path tracker backed by `notify::RecommendedWatcher`.
pub struct DirtyTracker {
    _watcher: RecommendedWatcher,
    dirty: Arc<Mutex<HashSet<PathBuf>>>,
}

impl DirtyTracker {
    /// Starts watching `root` recursively for filesystem modifications.
    pub fn watch(root: &Path) -> Result<Self> {
        let canonical_root = fs::canonicalize(root)?;
        let dirty = Arc::new(Mutex::new(HashSet::new()));
        let dirty_clone = Arc::clone(&dirty);
        let root_for_cb = canonical_root.clone();

        let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
            if let Ok(event) = res {
                let mut guard = dirty_clone.lock().unwrap_or_else(|e| e.into_inner());
                for path in event.paths {
                    let rel = path
                        .strip_prefix(&root_for_cb)
                        .or_else(|_| path.strip_prefix(Path::new(".")))
                        .ok();
                    if let Some(rel_path) = rel
                        && !is_internal_excluded(rel_path)
                        && !rel_path.as_os_str().is_empty()
                    {
                        guard.insert(rel_path.to_path_buf());
                    }
                }
            }
        })
        .map_err(|e| BloodError::Storage(format!("failed to initialize file watcher: {e}")))?;

        watcher
            .watch(&canonical_root, RecursiveMode::Recursive)
            .map_err(|e| BloodError::Storage(format!("failed to watch workspace: {e}")))?;

        Ok(Self {
            _watcher: watcher,
            dirty,
        })
    }

    /// Manually marks a relative path as dirty.
    pub fn mark_dirty(&self, rel_path: impl Into<PathBuf>) {
        let path = rel_path.into();
        if !is_internal_excluded(&path) {
            let mut guard = self.dirty.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(path);
        }
    }

    /// Drains and returns all currently recorded dirty relative paths.
    #[must_use]
    pub fn take_dirty(&self) -> Vec<PathBuf> {
        let mut guard = self.dirty.lock().unwrap_or_else(|e| e.into_inner());
        let mut paths: Vec<PathBuf> = guard.drain().collect();
        paths.sort();
        paths
    }
}

/// Returns `true` if the path touches `.blood` or `.git` (always excluded).
#[must_use]
pub fn is_internal_excluded(rel_path: &Path) -> bool {
    rel_path.components().any(|c| match c {
        Component::Normal(name) => name == ".blood" || name == ".git",
        _ => false,
    })
}

/// Normalizes a relative path into canonical POSIX forward-slash format, rejecting traversal.
pub fn normalize_rel_path(rel: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => {
                let Some(s_str) = s.to_str() else {
                    return Err(BloodError::InvalidPath(format!(
                        "non-UTF-8 path: {}",
                        rel.display()
                    )));
                };
                parts.push(s_str);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(BloodError::InvalidPath(format!(
                    "path escapes workspace root: {}",
                    rel.display()
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(BloodError::InvalidPath("empty relative path".to_owned()));
    }
    Ok(parts.join("/"))
}

fn build_ignore_overrides(root: &Path, config: &BloodConfig) -> Result<Override> {
    let mut ov = OverrideBuilder::new(root);
    // Always exclude .blood and .git.
    let _ = ov.add("!.blood");
    let _ = ov.add("!.blood/**");
    let _ = ov.add("!.git");
    let _ = ov.add("!.git/**");
    for pat in &config.ignore_patterns {
        let trimmed = pat.trim();
        if trimmed.is_empty() {
            continue;
        }
        let negated = if let Some(stripped) = trimmed.strip_prefix('!') {
            stripped.to_owned()
        } else {
            format!("!{trimmed}")
        };
        ov.add(&negated)
            .map_err(|e| BloodError::Storage(format!("invalid ignore pattern '{trimmed}': {e}")))?;
        // If pattern is a plain directory/name without glob/slash, also ignore descendants.
        if !trimmed.contains('/') && !trimmed.contains('*') && !trimmed.starts_with('!') {
            let _ = ov.add(&format!("!{trimmed}/**"));
        }
    }
    ov.build()
        .map_err(|e| BloodError::Storage(format!("failed to build ignore overrides: {e}")))
}

fn build_root_gitignore(root: &Path) -> Gitignore {
    let mut builder = GitignoreBuilder::new(root);
    let gitignore_path = root.join(".gitignore");
    if gitignore_path.is_file() {
        let _ = builder.add(gitignore_path);
    }
    builder.build().unwrap_or_else(|_| Gitignore::empty())
}

fn is_path_ignored(
    root: &Path,
    rel_path: &Path,
    is_dir: bool,
    overrides: &Override,
    gitignore: &Gitignore,
) -> bool {
    if is_internal_excluded(rel_path) {
        return true;
    }
    if overrides.matched(rel_path, is_dir).is_ignore() {
        return true;
    }
    let full = root.join(rel_path);
    gitignore
        .matched_path_or_any_parents(&full, is_dir)
        .is_ignore()
}

/// Walks `root` respecting `.gitignore`, `config.ignore_patterns` (including globs via
/// `OverrideBuilder`), and always excluding `.blood/`, `.git/`, and symlinks.
pub fn scan_workspace(root: &Path, config: &BloodConfig) -> Result<Vec<PathBuf>> {
    scan_subtree(root, root, config)
}

fn scan_subtree(root: &Path, target: &Path, config: &BloodConfig) -> Result<Vec<PathBuf>> {
    let overrides = build_ignore_overrides(root, config)?;
    let mut builder = WalkBuilder::new(target);
    builder
        .hidden(false)
        .follow_links(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .require_git(false)
        .overrides(overrides)
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != ".blood" && name != ".git"
        });

    let mut files = Vec::new();
    for entry in builder.build() {
        let entry = entry.map_err(|e| BloodError::Storage(format!("walk error: {e}")))?;
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(root)
            .map_err(|e| BloodError::InvalidPath(e.to_string()))?;
        if !is_internal_excluded(rel) {
            files.push(rel.to_path_buf());
        }
    }
    files.sort();
    Ok(files)
}

#[cfg(unix)]
fn file_mode_and_exec(meta: &fs::Metadata) -> (u32, bool) {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    let executable = (mode & 0o111) != 0;
    (mode, executable)
}

#[cfg(not(unix))]
fn file_mode_and_exec(_meta: &fs::Metadata) -> (u32, bool) {
    (0o644, false)
}

/// Computes the file-level delta between `prev` and `next` manifests.
#[must_use]
pub fn compute_tree_changes(prev: Option<&TreeManifest>, next: &TreeManifest) -> Vec<FileChange> {
    let empty = BTreeMap::new();
    let prev_entries = prev.map(|m| &m.entries).unwrap_or(&empty);
    let mut changes = Vec::new();

    for (path, next_entry) in &next.entries {
        match prev_entries.get(path) {
            None => changes.push(FileChange {
                path: path.clone(),
                kind: FileChangeKind::Added,
                old_hash: None,
                new_hash: Some(next_entry.blob_hash.clone()),
                size: next_entry.size,
            }),
            Some(prev_entry)
                if prev_entry.blob_hash != next_entry.blob_hash
                    || prev_entry.executable != next_entry.executable =>
            {
                changes.push(FileChange {
                    path: path.clone(),
                    kind: FileChangeKind::Modified,
                    old_hash: Some(prev_entry.blob_hash.clone()),
                    new_hash: Some(next_entry.blob_hash.clone()),
                    size: next_entry.size,
                });
            }
            Some(_) => {}
        }
    }

    for (path, prev_entry) in prev_entries {
        if !next.entries.contains_key(path) {
            changes.push(FileChange {
                path: path.clone(),
                kind: FileChangeKind::Deleted,
                old_hash: Some(prev_entry.blob_hash.clone()),
                new_hash: None,
                size: 0,
            });
        }
    }

    changes.sort_by(|a, b| a.path.cmp(&b.path));
    changes
}

/// Captures a workspace snapshot, hashing only dirty paths when provided alongside a previous
/// manifest, or scanning the full workspace otherwise.
pub fn capture_snapshot(
    root: &Path,
    cas: &CasStore,
    previous_manifest: Option<&TreeManifest>,
    dirty_paths: Option<&[PathBuf]>,
    config: &BloodConfig,
) -> Result<SnapshotResult> {
    let mut blobs_written = 0_usize;

    let manifest = match (previous_manifest, dirty_paths) {
        (Some(prev), Some(dirty)) => {
            let overrides = build_ignore_overrides(root, config)?;
            let gitignore = build_root_gitignore(root);
            let mut entries = prev.entries.clone();
            for rel_path in dirty {
                if is_internal_excluded(rel_path) {
                    continue;
                }
                let Ok(norm) = normalize_rel_path(rel_path) else {
                    continue;
                };
                let full_path = root.join(&norm);
                match fs::symlink_metadata(&full_path) {
                    Ok(meta) => {
                        let ft = meta.file_type();
                        if ft.is_symlink() {
                            // Never follow or archive symlinks; remove any prior entry at this path.
                            entries.remove(&norm);
                            continue;
                        }
                        if ft.is_dir() {
                            let dir_prefix = format!("{norm}/");
                            entries.retain(|k, _| !k.starts_with(&dir_prefix) && k != &norm);
                            if is_path_ignored(root, Path::new(&norm), true, &overrides, &gitignore)
                            {
                                continue;
                            }
                            let sub_files = scan_subtree(root, &full_path, config)?;
                            for sub_rel in sub_files {
                                let sub_norm = normalize_rel_path(&sub_rel)?;
                                let sub_full = root.join(&sub_norm);
                                let (entry, wrote) =
                                    hash_and_store_file(&sub_full, &sub_norm, cas, config)?;
                                if wrote {
                                    blobs_written += 1;
                                }
                                entries.insert(sub_norm, entry);
                            }
                        } else if ft.is_file() {
                            if is_path_ignored(
                                root,
                                Path::new(&norm),
                                false,
                                &overrides,
                                &gitignore,
                            ) {
                                entries.remove(&norm);
                                continue;
                            }
                            let (entry, wrote) =
                                hash_and_store_file(&full_path, &norm, cas, config)?;
                            if wrote {
                                blobs_written += 1;
                            }
                            entries.insert(norm, entry);
                        } else {
                            entries.remove(&norm);
                        }
                    }
                    Err(_) => {
                        // Path no longer exists: remove exact file or any descendants if it was a dir.
                        let dir_prefix = format!("{norm}/");
                        entries.retain(|k, _| k != &norm && !k.starts_with(&dir_prefix));
                    }
                }
            }
            TreeManifest {
                version: TreeManifest::CURRENT_VERSION,
                entries,
            }
        }
        _ => {
            let paths = scan_workspace(root, config)?;
            let mut entries = BTreeMap::new();
            for rel_path in paths {
                let norm = normalize_rel_path(&rel_path)?;
                let full_path = root.join(&norm);
                let (entry, wrote) = hash_and_store_file(&full_path, &norm, cas, config)?;
                if wrote {
                    blobs_written += 1;
                }
                entries.insert(norm, entry);
            }
            TreeManifest {
                version: TreeManifest::CURRENT_VERSION,
                entries,
            }
        }
    };

    let changes = compute_tree_changes(previous_manifest, &manifest);
    let (tree_hash, wrote_manifest) = cas.put_manifest(&manifest)?;
    if wrote_manifest {
        blobs_written += 1;
    }

    Ok(SnapshotResult {
        tree_hash,
        manifest,
        changes,
        blobs_written,
    })
}

fn hash_and_store_file(
    full_path: &Path,
    norm_path: &str,
    cas: &CasStore,
    config: &BloodConfig,
) -> Result<(FileEntry, bool)> {
    let meta = fs::symlink_metadata(full_path)?;
    if meta.file_type().is_symlink() {
        return Err(BloodError::InvalidPath(format!(
            "refusing to archive symlink '{norm_path}'"
        )));
    }
    let size = meta.len();
    if usize::try_from(size).unwrap_or(usize::MAX) > config.max_blob_bytes {
        return Err(BloodError::Storage(format!(
            "file '{norm_path}' ({size} bytes) exceeds max_blob_bytes ({})",
            config.max_blob_bytes
        )));
    }
    let bytes = fs::read(full_path)?;
    let (blob_hash, wrote) = cas.put_bytes(&bytes)?;
    let (mode, executable) = file_mode_and_exec(&meta);
    Ok((
        FileEntry {
            path: norm_path.to_owned(),
            blob_hash,
            size,
            mode,
            executable,
        },
        wrote,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn scanner_respects_gitignore_and_excludes_internal_dirs() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path();

        fs::write(root.join(".gitignore"), "*.log\nignored_dir/\n")?;
        fs::write(root.join("keep.txt"), "hello")?;
        fs::write(root.join("debug.log"), "ignored")?;
        fs::create_dir_all(root.join("ignored_dir"))?;
        fs::write(root.join("ignored_dir/secret.txt"), "ignored")?;
        fs::create_dir_all(root.join(".blood/objects"))?;
        fs::write(root.join(".blood/blood.db"), "internal")?;
        fs::create_dir_all(root.join(".git/objects"))?;
        fs::write(root.join(".git/HEAD"), "ref: refs/heads/main")?;

        let cfg = BloodConfig::default();
        let files = scan_workspace(root, &cfg)?;
        let names: Vec<String> = files
            .iter()
            .map(|p| normalize_rel_path(p))
            .collect::<Result<Vec<_>>>()?;

        assert!(names.contains(&"keep.txt".to_owned()));
        assert!(names.contains(&".gitignore".to_owned()));
        assert!(!names.iter().any(|n| n.ends_with(".log")));
        assert!(!names.iter().any(|n| n.starts_with("ignored_dir")));
        assert!(
            !names
                .iter()
                .any(|n| n == ".blood" || n.starts_with(".blood/"))
        );
        assert!(!names.iter().any(|n| n == ".git" || n.starts_with(".git/")));
        Ok(())
    }

    #[test]
    fn dirty_path_snapshot_updates_only_changed_paths() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        let cas = CasStore::new(root.join(".blood/objects"), 3, 512);
        let cfg = BloodConfig::default();

        fs::write(root.join("a.txt"), "v1")?;
        fs::write(root.join("b.txt"), "unchanged")?;

        let snap1 = capture_snapshot(root, &cas, None, None, &cfg)?;
        assert_eq!(snap1.changes.len(), 2);

        fs::write(root.join("a.txt"), "v2")?;
        let tracker = DirtyTracker::watch(root)?;
        tracker.mark_dirty("a.txt");
        let dirty = tracker.take_dirty();

        let snap2 = capture_snapshot(root, &cas, Some(&snap1.manifest), Some(&dirty), &cfg)?;
        assert_eq!(snap2.changes.len(), 1);
        assert_eq!(snap2.changes[0].path, "a.txt");
        assert_eq!(snap2.changes[0].kind, FileChangeKind::Modified);
        assert_eq!(
            snap2.manifest.entries.get("b.txt"),
            snap1.manifest.entries.get("b.txt")
        );
        Ok(())
    }
}

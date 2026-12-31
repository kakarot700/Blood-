//! Workspace filesystem snapshotter using `ignore` (for `.gitignore`-aware scans)
//! and `notify` (for real-time dirty-path tracking).

use crate::cas::CasStore;
use blood_core::{
    BlobHash, BloodConfig, BloodError, FileChange, FileChangeKind, FileEntry, Result, TreeManifest,
};
use ignore::WalkBuilder;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Result of capturing a filesystem snapshot into CAS.
#[derive(Debug, Clone)]
pub struct SnapshotResult {
    pub tree_hash: BlobHash,
    pub manifest: TreeManifest,
    pub changes: Vec<FileChange>,
    pub blobs_written: usize,
    /// Files skipped because they exceeded `config.max_blob_bytes`: `(relative_path, size_bytes)`.
    pub skipped_files: Vec<(String, u64)>,
}

/// Real-time dirty-path tracker backed by `notify::RecommendedWatcher`.
pub struct DirtyTracker {
    _watcher: RecommendedWatcher,
    dirty: Arc<Mutex<HashSet<PathBuf>>>,
}

impl DirtyTracker {
    /// Starts watching `root` selectively for filesystem modifications, skipping ignored
    /// directories (`.git/`, `.blood/`, `node_modules/`, `target/`, and `.gitignore` matches)
    /// so monorepos do not exhaust OS `inotify` watch limits.
    pub fn watch(root: &Path) -> Result<Self> {
        Self::watch_with_config(root, &BloodConfig::default())
    }

    /// Starts watching `root` selectively using `config.ignore_patterns` in addition to `.gitignore`.
    pub fn watch_with_config(root: &Path, config: &BloodConfig) -> Result<Self> {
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

        // Always watch the workspace root itself first.
        watcher
            .watch(&canonical_root, RecursiveMode::NonRecursive)
            .map_err(|e| BloodError::Storage(format!("failed to watch workspace: {e}")))?;

        // Register non-recursive watches selectively on non-ignored subdirectories.
        let config_ignore = build_config_gitignore(&canonical_root, config)?;
        let mut builder = WalkBuilder::new(&canonical_root);
        builder
            .hidden(false)
            .follow_links(false)
            .git_ignore(true)
            .git_global(true)
            .git_exclude(true)
            .require_git(false)
            .filter_entry(move |entry| {
                if entry.depth() == 0 {
                    return true;
                }
                let name = entry.file_name().to_string_lossy();
                if matches!(name.as_ref(), ".blood" | ".git" | "node_modules" | "target") {
                    return false;
                }
                let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
                !config_ignore
                    .matched_path_or_any_parents(entry.path(), is_dir)
                    .is_ignore()
            });

        for entry in builder.build().flatten() {
            if entry.depth() == 0 {
                continue;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                let _ = watcher.watch(entry.path(), RecursiveMode::NonRecursive);
            }
        }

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

/// Compiles `config.ignore_patterns` using `GitignoreBuilder` so `!negation` patterns follow
/// standard `.gitignore` semantics instead of switching `Override` into whitelist mode.
fn build_config_gitignore(root: &Path, config: &BloodConfig) -> Result<Gitignore> {
    let mut builder = GitignoreBuilder::new(root);
    for pat in &config.ignore_patterns {
        let trimmed = pat.trim();
        if trimmed.is_empty() {
            continue;
        }
        builder
            .add_line(None, trimmed)
            .map_err(|e| BloodError::Storage(format!("invalid ignore pattern '{trimmed}': {e}")))?;
    }
    builder
        .build()
        .map_err(|e| BloodError::Storage(format!("failed to build ignore matcher: {e}")))
}

/// Resolves the `.git` directory for `root`, including worktrees and submodules where `.git`
/// is a regular file containing `gitdir: <path>`. Returns all candidate `info/exclude` files
/// (worktree gitdir and shared `commondir` if present).
fn resolve_git_exclude_files(root: &Path) -> Vec<PathBuf> {
    let dot_git = root.join(".git");
    let git_dir = if dot_git.is_dir() {
        Some(dot_git)
    } else if dot_git.is_file() {
        fs::read_to_string(&dot_git).ok().and_then(|content| {
            content.lines().find_map(|line| {
                let raw = line.trim().strip_prefix("gitdir:")?.trim();
                if raw.is_empty() {
                    return None;
                }
                let p = PathBuf::from(raw);
                Some(if p.is_relative() { root.join(p) } else { p })
            })
        })
    } else {
        None
    };

    let Some(git_dir) = git_dir else {
        return Vec::new();
    };

    let mut excludes = Vec::new();
    // If this is a linked worktree, `commondir` points to the main `.git` directory
    // containing the shared `info/exclude`.
    let commondir_file = git_dir.join("commondir");
    if commondir_file.is_file()
        && let Ok(raw_common) = fs::read_to_string(&commondir_file)
    {
        let trimmed = raw_common.trim();
        if !trimmed.is_empty() {
            let common_path = PathBuf::from(trimmed);
            let resolved_common = if common_path.is_relative() {
                git_dir.join(common_path)
            } else {
                common_path
            };
            let common_exclude = resolved_common.join("info").join("exclude");
            if common_exclude.is_file() {
                excludes.push(common_exclude);
            }
        }
    }

    let direct_exclude = git_dir.join("info").join("exclude");
    if direct_exclude.is_file() && !excludes.contains(&direct_exclude) {
        excludes.push(direct_exclude);
    }

    excludes
}

/// Builds an ancestor-chain [`Gitignore`] matcher for `rel_path` under `root`, loading:
/// 1. `.git/info/exclude` (including worktree/submodule `gitdir:` + `commondir`)
/// 2. Every `.gitignore` file along the ancestor chain from `root` down to `rel_path.parent()`.
fn build_ancestor_gitignore(root: &Path, rel_path: &Path) -> Gitignore {
    let mut builder = GitignoreBuilder::new(root);

    // 1. Load `.git/info/exclude` rules rooted at `root`.
    for exclude_file in resolve_git_exclude_files(root) {
        if let Ok(content) = fs::read_to_string(&exclude_file) {
            for line in content.lines() {
                let _ = builder.add_line(None, line);
            }
        }
    }

    // 2. Walk ancestors from `root` down to `rel_path.parent()` so deeper `.gitignore`
    // files take precedence over shallower ones.
    let mut current = root.to_path_buf();
    let root_gi = current.join(".gitignore");
    if root_gi.is_file() {
        let _ = builder.add(root_gi);
    }
    if let Some(parent) = rel_path.parent() {
        for comp in parent.components() {
            if let Component::Normal(part) = comp {
                current.push(part);
                let gi = current.join(".gitignore");
                if gi.is_file() {
                    let _ = builder.add(gi);
                }
            }
        }
    }

    builder.build().unwrap_or_else(|_| Gitignore::empty())
}

fn is_path_ignored(
    root: &Path,
    rel_path: &Path,
    is_dir: bool,
    config_ignore: &Gitignore,
    global_gitignore: &Gitignore,
) -> bool {
    if is_internal_excluded(rel_path) {
        return true;
    }
    let full = root.join(rel_path);
    match config_ignore.matched_path_or_any_parents(&full, is_dir) {
        ignore::Match::Ignore(_) => return true,
        ignore::Match::Whitelist(_) => return false,
        ignore::Match::None => {}
    }

    let ancestor_gi = build_ancestor_gitignore(root, rel_path);
    match ancestor_gi.matched_path_or_any_parents(&full, is_dir) {
        ignore::Match::Ignore(_) => true,
        ignore::Match::Whitelist(_) => false,
        ignore::Match::None => global_gitignore
            .matched_path_or_any_parents(&full, is_dir)
            .is_ignore(),
    }
}

/// Walks `root` respecting `.gitignore`, `config.ignore_patterns` (via `GitignoreBuilder`),
/// and always excluding `.blood/`, `.git/`, and symlinks.
pub fn scan_workspace(root: &Path, config: &BloodConfig) -> Result<Vec<PathBuf>> {
    scan_subtree(root, root, config)
}

fn scan_subtree(root: &Path, target: &Path, config: &BloodConfig) -> Result<Vec<PathBuf>> {
    let config_ignore = build_config_gitignore(root, config)?;
    let mut builder = WalkBuilder::new(target);
    builder
        .hidden(false)
        .follow_links(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .require_git(false)
        .filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            if name == ".blood" || name == ".git" {
                return false;
            }
            let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
            !config_ignore
                .matched_path_or_any_parents(entry.path(), is_dir)
                .is_ignore()
        });

    let mut files = Vec::new();
    for entry in builder.build() {
        // Gracefully skip unreadable entries (e.g. `chmod 000` dirs/files) instead of
        // aborting the entire workspace scan.
        let Ok(entry) = entry else {
            continue;
        };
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
                    || prev_entry.mode != next_entry.mode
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

#[derive(Debug)]
enum HashFileOutcome {
    Stored(FileEntry, bool),
    SkippedOversized(u64),
    SkippedUnreadable,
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
    let mut skipped_files: Vec<(String, u64)> = Vec::new();

    let manifest = match (previous_manifest, dirty_paths) {
        (Some(prev), Some(dirty)) => {
            let config_ignore = build_config_gitignore(root, config)?;
            let (global_gitignore, _) = Gitignore::global();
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
                            if is_path_ignored(
                                root,
                                Path::new(&norm),
                                true,
                                &config_ignore,
                                &global_gitignore,
                            ) {
                                continue;
                            }
                            let sub_files = scan_subtree(root, &full_path, config)?;
                            for sub_rel in sub_files {
                                let sub_norm = normalize_rel_path(&sub_rel)?;
                                let sub_full = root.join(&sub_norm);
                                match hash_and_store_file(&sub_full, &sub_norm, cas, config)? {
                                    HashFileOutcome::Stored(entry, wrote) => {
                                        if wrote {
                                            blobs_written += 1;
                                        }
                                        entries.insert(sub_norm, entry);
                                    }
                                    HashFileOutcome::SkippedOversized(size) => {
                                        entries.remove(&sub_norm);
                                        skipped_files.push((sub_norm, size));
                                    }
                                    HashFileOutcome::SkippedUnreadable => {}
                                }
                            }
                        } else if ft.is_file() {
                            if is_path_ignored(
                                root,
                                Path::new(&norm),
                                false,
                                &config_ignore,
                                &global_gitignore,
                            ) {
                                entries.remove(&norm);
                                continue;
                            }
                            match hash_and_store_file(&full_path, &norm, cas, config)? {
                                HashFileOutcome::Stored(entry, wrote) => {
                                    if wrote {
                                        blobs_written += 1;
                                    }
                                    entries.insert(norm, entry);
                                }
                                HashFileOutcome::SkippedOversized(size) => {
                                    entries.remove(&norm);
                                    skipped_files.push((norm, size));
                                }
                                HashFileOutcome::SkippedUnreadable => {}
                            }
                        } else {
                            entries.remove(&norm);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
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
                match hash_and_store_file(&full_path, &norm, cas, config)? {
                    HashFileOutcome::Stored(entry, wrote) => {
                        if wrote {
                            blobs_written += 1;
                        }
                        entries.insert(norm, entry);
                    }
                    HashFileOutcome::SkippedOversized(size) => {
                        skipped_files.push((norm, size));
                    }
                    HashFileOutcome::SkippedUnreadable => {}
                }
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
        skipped_files,
    })
}

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_OPEN_NOFOLLOW_NONBLOCK: i32 = 0o100_000 | 0o4_000;

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_OPEN_NOFOLLOW_NONBLOCK: i32 = 0o400_000 | 0o4_000;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_OPEN_NOFOLLOW_NONBLOCK: i32 = 0x0100 | 0x0004;

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
const UNIX_OPEN_NOFOLLOW_NONBLOCK: i32 = 0;

fn hash_and_store_file(
    full_path: &Path,
    norm_path: &str,
    cas: &CasStore,
    config: &BloodConfig,
) -> Result<HashFileOutcome> {
    let lmeta = match fs::symlink_metadata(full_path) {
        Ok(m) => m,
        Err(e) if matches!(e.kind(), ErrorKind::PermissionDenied | ErrorKind::NotFound) => {
            return Ok(HashFileOutcome::SkippedUnreadable);
        }
        Err(e) => return Err(BloodError::Io(e)),
    };
    if lmeta.file_type().is_symlink() {
        return Err(BloodError::InvalidPath(format!(
            "refusing to archive symlink '{norm_path}'"
        )));
    }
    if !lmeta.file_type().is_file() {
        return Ok(HashFileOutcome::SkippedUnreadable);
    }

    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if UNIX_OPEN_NOFOLLOW_NONBLOCK != 0 {
            open_opts.custom_flags(UNIX_OPEN_NOFOLLOW_NONBLOCK);
        }
    }

    let file = match open_opts.open(full_path) {
        Ok(f) => f,
        Err(e) if matches!(e.kind(), ErrorKind::PermissionDenied | ErrorKind::NotFound) => {
            return Ok(HashFileOutcome::SkippedUnreadable);
        }
        Err(e) if matches!(e.raw_os_error(), Some(40 | 62)) => {
            // ELOOP from O_NOFOLLOW when a regular file was swapped for a symlink (TOCTOU).
            return Err(BloodError::InvalidPath(format!(
                "refusing to archive symlink '{norm_path}'"
            )));
        }
        Err(e) => return Err(BloodError::Io(e)),
    };

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Ok(HashFileOutcome::SkippedUnreadable);
    }
    let size = meta.len();
    if usize::try_from(size).unwrap_or(usize::MAX) > config.max_blob_bytes {
        return Ok(HashFileOutcome::SkippedOversized(size));
    }

    let max_bytes = u64::try_from(config.max_blob_bytes).unwrap_or(u64::MAX);
    let mut bytes = Vec::with_capacity(
        usize::try_from(size)
            .unwrap_or(0)
            .min(config.max_blob_bytes),
    );
    match file
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
    {
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::PermissionDenied | ErrorKind::NotFound | ErrorKind::WouldBlock
            ) =>
        {
            return Ok(HashFileOutcome::SkippedUnreadable);
        }
        Err(e) => return Err(BloodError::Io(e)),
    }
    if bytes.len() > config.max_blob_bytes {
        return Ok(HashFileOutcome::SkippedOversized(bytes.len() as u64));
    }

    let actual_size = bytes.len() as u64;
    let (blob_hash, wrote) = cas.put_bytes(&bytes)?;
    let (mode, executable) = file_mode_and_exec(&meta);
    Ok(HashFileOutcome::Stored(
        FileEntry {
            path: norm_path.to_owned(),
            blob_hash,
            size: actual_size,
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

    #[cfg(unix)]
    #[test]
    fn hash_and_store_file_skips_symlinks_and_fifos_without_blocking() -> Result<()> {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let dir = tempdir()?;
        let root = dir.path();
        let cas = CasStore::new(root.join(".blood/objects"), 3, 512);
        let cfg = BloodConfig::default();

        // Symlink to a real file must not be followed.
        let real_file = root.join("real.txt");
        fs::write(&real_file, "secret")?;
        let link_file = root.join("link.txt");
        symlink(&real_file, &link_file)?;
        let link_out = hash_and_store_file(&link_file, "link.txt", &cas, &cfg);
        assert!(
            matches!(link_out, Err(BloodError::InvalidPath(_))),
            "expected InvalidPath for symlink, got {link_out:?}"
        );

        // FIFO must not block when opened with O_NONBLOCK and must be skipped.
        let fifo_path = root.join("pipe.fifo");
        let status = Command::new("mkfifo").arg(&fifo_path).status()?;
        assert!(status.success(), "mkfifo failed");
        let fifo_out = hash_and_store_file(&fifo_path, "pipe.fifo", &cas, &cfg)?;
        assert!(matches!(fifo_out, HashFileOutcome::SkippedUnreadable));
        Ok(())
    }
}

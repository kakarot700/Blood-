//! Zero-init Git diff collector using the `git` CLI (`std::process::Command`).
//!
//! Collects [`FileDiff`] entries directly from Git commits or the Git staging index
//! without requiring `.blood/` to be initialized in the repository.

use crate::diff::{FileDiff, compute_changed_lines};
use crate::error::{Result, VerifyError};
use blood_core::FileChangeKind;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Git's well-known empty tree object SHA-1, used when diffing initial/single-commit repositories.
pub const EMPTY_TREE_HASH: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// Maximum byte prefix inspected for NUL bytes when classifying binary files (matches Git's 8000-byte heuristic).
const BINARY_SNIFF_BYTES: usize = 8000;

/// Validates a single Git ref component (no empty string, leading `-`, NUL byte, or whitespace).
pub fn validate_git_ref_component(component: &str) -> Result<()> {
    if component.is_empty() {
        return Err(VerifyError::InvalidRange(
            "git ref component must not be empty".to_owned(),
        ));
    }
    if component.starts_with('-') {
        return Err(VerifyError::InvalidRange(format!(
            "git ref component must not start with '-': {component}"
        )));
    }
    if component.contains('\0') || component.chars().any(char::is_whitespace) {
        return Err(VerifyError::InvalidRange(format!(
            "git ref component contains forbidden whitespace or NUL byte: {component}"
        )));
    }
    if component.contains("..") {
        return Err(VerifyError::InvalidRange(format!(
            "git ref component must not contain '..': {component}"
        )));
    }
    Ok(())
}

/// Validates a Git range string (e.g. `HEAD~1..HEAD`, `main...HEAD`, or a single ref).
pub fn validate_git_range(range: &str) -> Result<()> {
    let trimmed = range.trim();
    if trimmed.is_empty() {
        return Err(VerifyError::InvalidRange(
            "git range must not be empty".to_owned(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(VerifyError::InvalidRange(format!(
            "git range must not start with '-': {trimmed}"
        )));
    }
    if trimmed.contains('\0') || trimmed.chars().any(char::is_whitespace) {
        return Err(VerifyError::InvalidRange(format!(
            "git range contains forbidden whitespace or NUL byte: {trimmed}"
        )));
    }
    if let Some((left, right)) = trimmed.split_once("...") {
        if !left.is_empty() {
            validate_git_ref_component(left)?;
        }
        if !right.is_empty() {
            validate_git_ref_component(right)?;
        }
    } else if let Some((left, right)) = trimmed.split_once("..") {
        if !left.is_empty() {
            validate_git_ref_component(left)?;
        }
        if !right.is_empty() {
            validate_git_ref_component(right)?;
        }
    } else {
        validate_git_ref_component(trimmed)?;
    }
    Ok(())
}

/// Resolves the top-level Git repository root containing `dir`.
pub fn resolve_git_root(dir: &Path) -> Result<PathBuf> {
    let output = run_git(dir, &["rev-parse", "--show-toplevel"])?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(VerifyError::Diff(format!(
            "not a git repository (or git failed) at {}: {stderr}",
            dir.display()
        )));
    }
    let root_str = String::from_utf8(output.stdout)
        .map_err(|e| VerifyError::Diff(format!("git root path is not valid UTF-8: {e}")))?;
    Ok(PathBuf::from(root_str.trim()))
}

/// Collects UTF-8 [`FileDiff`] entries from a Git repository without requiring `.blood/`.
///
/// - When `staged` is `true`, compares `HEAD` (or [`EMPTY_TREE_HASH`] on an unborn branch)
///   against the Git index (`:0:<path>`) so unstaged working-tree edits never leak into
///   pre-commit verification.
/// - When `staged` is `false`, diffs `range` (defaulting to `HEAD~1..HEAD`, falling back to
///   `4b825dc642cb6eb9a060e54bf8d69288fbee4904..HEAD` on single-commit repositories).
/// - Binary files are safely skipped; deleted UTF-8 files are emitted with [`FileChangeKind::Deleted`].
pub fn collect_git_diff(
    repo_root: &Path,
    range: Option<&str>,
    staged: bool,
) -> Result<Vec<FileDiff>> {
    if staged {
        collect_staged_diff(repo_root)
    } else {
        collect_range_diff(repo_root, range)
    }
}

fn collect_staged_diff(repo_root: &Path) -> Result<Vec<FileDiff>> {
    let has_head = git_ref_exists(repo_root, "HEAD")?;
    let output = run_git(repo_root, &["diff", "--cached", "--name-status", "-z"])?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(VerifyError::Diff(format!(
            "git diff --cached failed: {stderr}"
        )));
    }

    let entries = parse_name_status_z(&output.stdout)?;
    let mut diffs = Vec::new();

    for entry in entries {
        if entry.status == EntryStatus::Deleted {
            if !has_head {
                continue;
            }
            let base_spec = format!("HEAD:{}", entry.old_path);
            let Some(base_content) = read_git_blob_utf8(repo_root, &base_spec)? else {
                continue;
            };
            diffs.push(build_deleted_file_diff(entry.old_path, base_content));
            continue;
        }
        let target_spec = format!(":0:{}", entry.new_path);
        let Some(target_content) = read_git_blob_utf8(repo_root, &target_spec)? else {
            continue;
        };

        let base_content = if has_head && matches!(entry.status, EntryStatus::Modified) {
            let base_spec = format!("HEAD:{}", entry.old_path);
            read_git_blob_utf8(repo_root, &base_spec)?
        } else {
            None
        };

        let kind = entry.kind();
        diffs.push(build_file_diff(
            entry.new_path,
            kind,
            base_content,
            target_content,
        ));
    }

    Ok(diffs)
}

fn collect_range_diff(repo_root: &Path, range: Option<&str>) -> Result<Vec<FileDiff>> {
    let (base_ref, head_ref) = resolve_range_refs(repo_root, range)?;
    let output = run_git(
        repo_root,
        &["diff", "--name-status", "-z", &base_ref, &head_ref, "--"],
    )?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(VerifyError::InvalidRange(format!(
            "git diff {base_ref}..{head_ref} failed: {stderr}"
        )));
    }

    let entries = parse_name_status_z(&output.stdout)?;
    let mut diffs = Vec::new();

    for entry in entries {
        if entry.status == EntryStatus::Deleted {
            if base_ref == EMPTY_TREE_HASH {
                continue;
            }
            let base_spec = format!("{base_ref}:{}", entry.old_path);
            let Some(base_content) = read_git_blob_utf8(repo_root, &base_spec)? else {
                continue;
            };
            diffs.push(build_deleted_file_diff(entry.old_path, base_content));
            continue;
        }
        let target_spec = format!("{head_ref}:{}", entry.new_path);
        let Some(target_content) = read_git_blob_utf8(repo_root, &target_spec)? else {
            continue;
        };

        let base_content =
            if base_ref != EMPTY_TREE_HASH && matches!(entry.status, EntryStatus::Modified) {
                let base_spec = format!("{base_ref}:{}", entry.old_path);
                read_git_blob_utf8(repo_root, &base_spec)?
            } else {
                None
            };

        let kind = entry.kind();
        diffs.push(build_file_diff(
            entry.new_path,
            kind,
            base_content,
            target_content,
        ));
    }

    Ok(diffs)
}

fn resolve_range_refs(repo_root: &Path, range: Option<&str>) -> Result<(String, String)> {
    let trimmed = range.map(str::trim).filter(|s| !s.is_empty());
    match trimmed {
        None | Some("HEAD~1..HEAD") => {
            let head_sha = resolve_git_rev(repo_root, "HEAD").map_err(|_| {
                VerifyError::InvalidRange(
                    "HEAD does not exist (repository has no commits)".to_owned(),
                )
            })?;
            if let Ok(parent_sha) = resolve_git_rev(repo_root, "HEAD~1") {
                Ok((parent_sha, head_sha))
            } else {
                Ok((EMPTY_TREE_HASH.to_owned(), head_sha))
            }
        }
        Some(spec) => {
            validate_git_range(spec)?;
            if let Some((left, right)) = spec.split_once("...") {
                let left_ref = if left.is_empty() { "HEAD" } else { left };
                let right_ref = if right.is_empty() { "HEAD" } else { right };
                let left_sha = resolve_git_rev(repo_root, left_ref)?;
                let right_sha = resolve_git_rev(repo_root, right_ref)?;
                let mb_out = run_git(repo_root, &["merge-base", &left_sha, &right_sha])?;
                if !mb_out.status.success() {
                    let stderr = String::from_utf8_lossy(&mb_out.stderr).trim().to_owned();
                    return Err(VerifyError::InvalidRange(format!(
                        "git merge-base {left_ref} {right_ref} failed: {stderr}"
                    )));
                }
                let merge_base = String::from_utf8_lossy(&mb_out.stdout).trim().to_owned();
                Ok((merge_base, right_sha))
            } else if let Some((left, right)) = spec.split_once("..") {
                let left_ref = if left.is_empty() { "HEAD" } else { left };
                let right_ref = if right.is_empty() { "HEAD" } else { right };
                let left_sha = resolve_git_rev(repo_root, left_ref)?;
                let right_sha = resolve_git_rev(repo_root, right_ref)?;
                Ok((left_sha, right_sha))
            } else {
                let base_sha = resolve_git_rev(repo_root, spec)?;
                let head_sha = resolve_git_rev(repo_root, "HEAD")?;
                Ok((base_sha, head_sha))
            }
        }
    }
}

fn build_deleted_file_diff(raw_path: String, base_content: String) -> FileDiff {
    let path = normalize_posix_path(&raw_path);
    let old_hash = Some(blake3::hash(base_content.as_bytes()).to_hex().to_string());
    let changed = compute_changed_lines(Some(&base_content), "");
    FileDiff {
        path,
        kind: FileChangeKind::Deleted,
        old_hash,
        new_hash: None,
        base_content: Some(base_content),
        target_content: String::new(),
        changed,
    }
}

fn build_file_diff(
    raw_path: String,
    kind: FileChangeKind,
    base_content: Option<String>,
    target_content: String,
) -> FileDiff {
    let path = normalize_posix_path(&raw_path);
    let old_hash = base_content
        .as_deref()
        .map(|b| blake3::hash(b.as_bytes()).to_hex().to_string());
    let new_hash = Some(blake3::hash(target_content.as_bytes()).to_hex().to_string());
    let changed = compute_changed_lines(base_content.as_deref(), &target_content);

    FileDiff {
        path,
        kind,
        old_hash,
        new_hash,
        base_content,
        target_content,
        changed,
    }
}

fn normalize_posix_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut s = replaced.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    while let Some(rest) = s.strip_prefix('/') {
        s = rest;
    }
    s.to_owned()
}

fn is_likely_binary(bytes: &[u8]) -> bool {
    let limit = bytes.len().min(BINARY_SNIFF_BYTES);
    bytes.get(..limit).is_some_and(|slice| slice.contains(&0))
}

fn read_git_blob_utf8(repo_root: &Path, spec: &str) -> Result<Option<String>> {
    let output = run_git(repo_root, &["show", "--end-of-options", spec])?;
    if !output.status.success() {
        // Missing object (e.g. submodule or deleted entry) is skipped safely.
        return Ok(None);
    }
    if is_likely_binary(&output.stdout) {
        return Ok(None);
    }
    Ok(String::from_utf8(output.stdout).ok())
}

fn resolve_git_rev(repo_root: &Path, rev: &str) -> Result<String> {
    validate_git_ref_component(rev)?;
    let output = run_git(
        repo_root,
        &["rev-parse", "--verify", "--quiet", "--end-of-options", rev],
    )?;
    if !output.status.success() {
        return Err(VerifyError::InvalidRange(format!(
            "invalid git ref '{rev}'"
        )));
    }
    let resolved = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if resolved.is_empty() || resolved.starts_with('-') {
        return Err(VerifyError::InvalidRange(format!(
            "git rev-parse returned invalid object id for '{rev}'"
        )));
    }
    Ok(resolved)
}

fn git_ref_exists(repo_root: &Path, rev: &str) -> Result<bool> {
    Ok(resolve_git_rev(repo_root, rev).is_ok())
}

fn run_git(repo_root: &Path, args: &[&str]) -> Result<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .output()
        .map_err(|e| VerifyError::Diff(format!("failed to execute git {}: {e}", args.join(" "))))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryStatus {
    Added,
    Modified,
    Deleted,
}

#[derive(Debug, Clone)]
struct NameStatusEntry {
    status: EntryStatus,
    old_path: String,
    new_path: String,
}

impl NameStatusEntry {
    const fn kind(&self) -> FileChangeKind {
        match self.status {
            EntryStatus::Added => FileChangeKind::Added,
            EntryStatus::Modified => FileChangeKind::Modified,
            EntryStatus::Deleted => FileChangeKind::Deleted,
        }
    }
}

fn parse_name_status_z(raw: &[u8]) -> Result<Vec<NameStatusEntry>> {
    let mut parts: Vec<&[u8]> = raw.split(|&b| b == 0).collect();
    if parts.last().is_some_and(|p| p.is_empty()) {
        let _ = parts.pop();
    }

    let mut entries = Vec::new();
    let mut idx = 0;
    while idx < parts.len() {
        let status_bytes = parts[idx];
        idx += 1;
        let status_str = std::str::from_utf8(status_bytes)
            .map_err(|e| VerifyError::Diff(format!("non-UTF-8 git status token: {e}")))?;
        let Some(first) = status_str.chars().next() else {
            continue;
        };

        match first {
            'A' => {
                let Some(path_bytes) = parts.get(idx) else {
                    break;
                };
                idx += 1;
                if let Ok(path) = std::str::from_utf8(path_bytes) {
                    entries.push(NameStatusEntry {
                        status: EntryStatus::Added,
                        old_path: path.to_owned(),
                        new_path: path.to_owned(),
                    });
                }
            }
            'M' | 'T' => {
                let Some(path_bytes) = parts.get(idx) else {
                    break;
                };
                idx += 1;
                if let Ok(path) = std::str::from_utf8(path_bytes) {
                    entries.push(NameStatusEntry {
                        status: EntryStatus::Modified,
                        old_path: path.to_owned(),
                        new_path: path.to_owned(),
                    });
                }
            }
            'D' => {
                let Some(path_bytes) = parts.get(idx) else {
                    break;
                };
                idx += 1;
                if let Ok(path) = std::str::from_utf8(path_bytes) {
                    entries.push(NameStatusEntry {
                        status: EntryStatus::Deleted,
                        old_path: path.to_owned(),
                        new_path: path.to_owned(),
                    });
                }
            }
            'R' | 'C' => {
                let (Some(old_bytes), Some(new_bytes)) = (parts.get(idx), parts.get(idx + 1))
                else {
                    break;
                };
                idx += 2;
                if let (Ok(old_path), Ok(new_path)) = (
                    std::str::from_utf8(old_bytes),
                    std::str::from_utf8(new_bytes),
                ) {
                    entries.push(NameStatusEntry {
                        status: if first == 'C' {
                            EntryStatus::Added
                        } else {
                            EntryStatus::Modified
                        },
                        old_path: old_path.to_owned(),
                        new_path: new_path.to_owned(),
                    });
                }
            }
            _ => {
                // Skip unknown status and its path token if present.
                if idx < parts.len() {
                    idx += 1;
                }
            }
        }
    }

    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn git(dir: &Path, args: &[&str]) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Blood Test")
            .env("GIT_AUTHOR_EMAIL", "blood@example.com")
            .env("GIT_COMMITTER_NAME", "Blood Test")
            .env("GIT_COMMITTER_EMAIL", "blood@example.com")
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(())
    }

    #[test]
    fn single_commit_repo_falls_back_to_empty_tree()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = tempdir()?;
        let root = tmp.path();
        git(root, &["init"])?;
        fs::write(root.join("hello.rs"), "pub fn hi() -> i32 { 1 }\n")?;
        git(root, &["add", "hello.rs"])?;
        git(root, &["commit", "-m", "Initial commit"])?;

        let diffs = collect_git_diff(root, None, false)?;
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].path, "hello.rs");
        assert_eq!(diffs[0].kind, FileChangeKind::Added);
        assert!(diffs[0].base_content.is_none());
        assert_eq!(diffs[0].target_content, "pub fn hi() -> i32 { 1 }\n");
        Ok(())
    }

    #[test]
    fn staged_diff_reads_index_blob_and_ignores_unstaged_edits()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = tempdir()?;
        let root = tmp.path();
        git(root, &["init"])?;
        fs::write(root.join("lib.rs"), "pub fn a() -> i32 { 1 }\n")?;
        git(root, &["add", "lib.rs"])?;
        git(root, &["commit", "-m", "Base"])?;

        // Stage clean change
        fs::write(
            root.join("lib.rs"),
            "pub fn a() -> i32 { 1 }\npub fn b() -> i32 { 2 }\n",
        )?;
        git(root, &["add", "lib.rs"])?;

        // Now add unstaged working-tree noise that must NOT appear in staged diff
        fs::write(
            root.join("lib.rs"),
            "pub fn a() -> i32 { 1 }\npub fn b() -> i32 { 2 }\n// UNSTAGED_NOISE\n",
        )?;

        let diffs = collect_git_diff(root, None, true)?;
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].path, "lib.rs");
        assert!(!diffs[0].target_content.contains("UNSTAGED_NOISE"));
        assert!(diffs[0].target_content.contains("pub fn b()"));
        assert!(diffs[0].changed.lines.contains(&2));
        assert!(!diffs[0].changed.lines.contains(&1));
        Ok(())
    }

    #[test]
    fn skips_binary_and_emits_deleted_files() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempdir()?;
        let root = tmp.path();
        git(root, &["init"])?;
        fs::write(root.join("keep.txt"), "one\n")?;
        fs::write(root.join("drop.txt"), "bye\n")?;
        git(root, &["add", "."])?;
        git(root, &["commit", "-m", "First"])?;

        fs::remove_file(root.join("drop.txt"))?;
        fs::write(root.join("keep.txt"), "one\ntwo\n")?;
        fs::write(root.join("image.bin"), [0x89, 0x50, 0x4e, 0x47, 0x00, 0x01])?;
        git(root, &["add", "-A"])?;
        git(root, &["commit", "-m", "Second"])?;

        let diffs = collect_git_diff(root, None, false)?;
        assert_eq!(diffs.len(), 2);
        let kept = diffs
            .iter()
            .find(|d| d.path == "keep.txt")
            .ok_or("keep.txt")?;
        assert_eq!(kept.kind, FileChangeKind::Modified);
        let dropped = diffs
            .iter()
            .find(|d| d.path == "drop.txt")
            .ok_or("drop.txt")?;
        assert_eq!(dropped.kind, FileChangeKind::Deleted);
        assert_eq!(dropped.base_content.as_deref(), Some("bye\n"));
        assert!(dropped.target_content.is_empty());
        Ok(())
    }

    #[test]
    fn rejects_git_flag_injection_and_never_overwrites_files()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = tempdir()?;
        let root = tmp.path();
        git(root, &["init"])?;
        fs::write(root.join("a.rs"), "pub fn a() {}\n")?;
        git(root, &["add", "."])?;
        git(root, &["commit", "-m", "Init"])?;

        let target = tmp.path().join("pwned.txt");
        let injected = format!("--output={}", target.display());
        let err = collect_git_diff(root, Some(&injected), false);
        assert!(err.is_err(), "flag-injected range must be rejected");
        assert!(!target.exists(), "injected --output must not create file");

        assert!(collect_git_diff(root, Some("HEAD..--output=/tmp/x"), false).is_err());
        assert!(collect_git_diff(root, Some("HEAD --stat"), false).is_err());
        Ok(())
    }

    #[test]
    fn detects_deleted_test_file_in_staged_and_range_modes()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let tmp = tempdir()?;
        let root = tmp.path();
        git(root, &["init"])?;
        fs::create_dir_all(root.join("tests"))?;
        fs::write(
            root.join("tests/auth_test.rs"),
            "#[test]\nfn test_auth() { assert_eq!(1 + 1, 2); }\n",
        )?;
        git(root, &["add", "."])?;
        git(root, &["commit", "-m", "Add auth test"])?;

        fs::remove_file(root.join("tests/auth_test.rs"))?;
        git(root, &["add", "-A"])?;

        // Staged mode
        let staged_diffs = collect_git_diff(root, None, true)?;
        let report_staged = crate::Analyzer::new().analyze_diffs(&staged_diffs, false)?;
        assert!(!report_staged.passed);
        assert!(
            report_staged
                .findings
                .iter()
                .any(|f| f.rule_id == "rust.deleted_test_file")
        );

        // Committed range mode
        git(root, &["commit", "-m", "Delete auth test"])?;
        let range_diffs = collect_git_diff(root, None, false)?;
        let report_range = crate::Analyzer::new().analyze_diffs(&range_diffs, false)?;
        assert!(!report_range.passed);
        assert!(
            report_range
                .findings
                .iter()
                .any(|f| f.rule_id == "rust.deleted_test_file")
        );
        Ok(())
    }
}

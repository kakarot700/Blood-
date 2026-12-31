//! Diff-hunk scoping using `similar::TextDiff::from_lines`.
//!
//! Ensures anti-reward-hacking findings are reported ONLY when their AST node
//! spans overlap lines added or modified in the target diff hunks.

use crate::error::{Result, VerifyError};
use blood_core::{FileChangeKind, StepId, TreeManifest};
use blood_store::{BloodStore, compute_tree_changes};
use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use std::collections::BTreeSet;

/// A contiguous 1-indexed inclusive line range in the target file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub start_line: usize,
    pub end_line: usize,
}

impl DiffHunk {
    /// Returns `true` if `[start_line..=end_line]` overlaps this hunk.
    #[must_use]
    pub const fn overlaps(&self, start_line: usize, end_line: usize) -> bool {
        self.start_line <= end_line && start_line <= self.end_line
    }
}

/// Set of added/modified target line numbers and merged contiguous hunks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedLines {
    pub hunks: Vec<DiffHunk>,
    pub lines: BTreeSet<usize>,
    pub lines_added: usize,
    pub lines_removed: usize,
}

impl ChangedLines {
    /// Returns `true` if no target lines were added or modified.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hunks.is_empty()
    }

    /// Returns `true` if any hunk overlaps the 1-indexed inclusive range `[start_line..=end_line]`.
    #[must_use]
    pub fn overlaps(&self, start_line: usize, end_line: usize) -> bool {
        self.hunks.iter().any(|h| h.overlaps(start_line, end_line))
    }

    /// Returns the number of contiguous diff hunks.
    #[must_use]
    pub fn hunk_count(&self) -> usize {
        self.hunks.len()
    }
}

/// Diffed file content and changed target line ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDiff {
    pub path: String,
    pub kind: FileChangeKind,
    pub old_hash: Option<String>,
    pub new_hash: Option<String>,
    pub base_content: Option<String>,
    pub target_content: String,
    pub changed: ChangedLines,
}

/// Computes added/modified 1-indexed target line ranges between `base` and `target`.
#[must_use]
pub fn compute_changed_lines(base: Option<&str>, target: &str) -> ChangedLines {
    let old = base.unwrap_or("");
    let diff = TextDiff::from_lines(old, target);

    let mut lines = BTreeSet::new();
    let mut lines_added = 0_usize;
    let mut lines_removed = 0_usize;

    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Insert => {
                lines_added += 1;
                if let Some(new_idx) = change.new_index() {
                    lines.insert(new_idx + 1);
                }
            }
            ChangeTag::Delete => {
                lines_removed += 1;
            }
            ChangeTag::Equal => {}
        }
    }

    let hunks = coalesce_hunks(&lines);
    ChangedLines {
        hunks,
        lines,
        lines_added,
        lines_removed,
    }
}

fn coalesce_hunks(lines: &BTreeSet<usize>) -> Vec<DiffHunk> {
    let mut hunks: Vec<DiffHunk> = Vec::new();
    for &line in lines {
        if let Some(last) = hunks.last_mut()
            && line <= last.end_line + 1
        {
            last.end_line = line;
            continue;
        }
        hunks.push(DiffHunk {
            start_line: line,
            end_line: line,
        });
    }
    hunks
}

/// Resolves `(base_step_id, head_step_id)` for the active branch in `store`.
///
/// Defaults:
/// - `head`: active branch `head_step_id`
/// - `base`: active branch `base_step_id`, or the earliest ancestor step on the branch if `None`
pub fn resolve_step_range(
    store: &BloodStore,
    base: Option<&StepId>,
    head: Option<&StepId>,
) -> Result<(Option<StepId>, StepId)> {
    let branch = store.active_branch()?;
    let head_id = match head {
        Some(id) => {
            let _ = store.get_step(id)?;
            id.clone()
        }
        None => branch.head_step_id.clone().ok_or_else(|| {
            VerifyError::InvalidRange(format!("active branch '{}' has no HEAD step", branch.name))
        })?,
    };

    let base_id = match base {
        Some(id) => {
            let _ = store.get_step(id)?;
            Some(id.clone())
        }
        None => {
            if let Some(b) = branch.base_step_id {
                if b == head_id { None } else { Some(b) }
            } else {
                let history = store.log(Some(&branch.name), None)?;
                history
                    .last()
                    .map(|s| s.id.clone())
                    .filter(|earliest| earliest != &head_id)
            }
        }
    };

    Ok((base_id, head_id))
}

/// Collects per-file UTF-8 text diffs (including deleted files) between `base_step` and `head_step` in `store`.
pub fn collect_step_diffs(
    store: &BloodStore,
    base_step: Option<&StepId>,
    head_step: &StepId,
) -> Result<Vec<FileDiff>> {
    let base_manifest: Option<TreeManifest> = match base_step {
        Some(id) => store.load_manifest_for_step(id)?,
        None => None,
    };
    let head_manifest = store
        .load_manifest_for_step(head_step)?
        .unwrap_or_else(TreeManifest::empty);

    let changes = compute_tree_changes(base_manifest.as_ref(), &head_manifest);
    let mut diffs = Vec::new();

    for change in changes {
        if change.kind == FileChangeKind::Deleted {
            let base_content = match &change.old_hash {
                Some(old_hash) => {
                    let old_bytes = store.cas().get_bytes(old_hash)?;
                    String::from_utf8(old_bytes).ok()
                }
                None => None,
            };
            let changed = compute_changed_lines(base_content.as_deref(), "");
            diffs.push(FileDiff {
                path: change.path,
                kind: change.kind,
                old_hash: change.old_hash.as_ref().map(ToString::to_string),
                new_hash: None,
                base_content,
                target_content: String::new(),
                changed,
            });
            continue;
        }
        let Some(new_hash) = &change.new_hash else {
            continue;
        };
        let target_bytes = store.cas().get_bytes(new_hash)?;
        let Ok(target_content) = String::from_utf8(target_bytes) else {
            continue;
        };

        let base_content = match &change.old_hash {
            Some(old_hash) => {
                let old_bytes = store.cas().get_bytes(old_hash)?;
                String::from_utf8(old_bytes).ok()
            }
            None => None,
        };

        let changed = compute_changed_lines(base_content.as_deref(), &target_content);
        diffs.push(FileDiff {
            path: change.path,
            kind: change.kind,
            old_hash: change.old_hash.as_ref().map(ToString::to_string),
            new_hash: change.new_hash.as_ref().map(ToString::to_string),
            base_content,
            target_content,
            changed,
        });
    }

    Ok(diffs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_adjacent_lines_into_hunks() {
        let base = "line1\nline2\nline3\nline4\nline5\n";
        let target = "line1\nchanged2\nadded2b\nline3\nline4\nchanged5\n";
        let changed = compute_changed_lines(Some(base), target);
        assert_eq!(
            changed.hunks,
            vec![
                DiffHunk {
                    start_line: 2,
                    end_line: 3
                },
                DiffHunk {
                    start_line: 6,
                    end_line: 6
                },
            ]
        );
        assert!(changed.overlaps(2, 2));
        assert!(!changed.overlaps(4, 5));
        assert!(changed.overlaps(5, 6));
    }
}

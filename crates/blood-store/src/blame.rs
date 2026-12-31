//! `similar`-backed line-level diff and causal line provenance attribution.

use blood_core::StepId;
use similar::{ChangeTag, TextDiff};
use std::collections::HashMap;

/// Maximum length of a stored single-line preview in `line_provenance`.
const MAX_PREVIEW_CHARS: usize = 160;

/// Single line's provenance record ready for persistence in `line_provenance`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineOrigin {
    /// 1-indexed line number in the new file.
    pub line_number: u32,
    /// Step ID that originally introduced or last modified this line.
    pub origin_step_id: StepId,
    /// Trimmed content preview of the line.
    pub content_preview: String,
}

fn format_preview(line: &str) -> String {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.chars().count() <= MAX_PREVIEW_CHARS {
        trimmed.to_owned()
    } else {
        trimmed.chars().take(MAX_PREVIEW_CHARS).collect()
    }
}

/// Computes 1-indexed line origins for `new_content` by diffing against `prev_content`
/// using [`similar::TextDiff::from_lines`].
///
/// Unchanged lines inherit their origin [`StepId`] from `prev_origins`; newly inserted
/// or replaced lines are attributed to `current_step_id`.
#[must_use]
pub fn compute_line_origins(
    prev_content: Option<&str>,
    new_content: &str,
    prev_origins: &HashMap<u32, StepId>,
    current_step_id: &StepId,
) -> Vec<LineOrigin> {
    let Some(old_text) = prev_content else {
        return new_content
            .lines()
            .enumerate()
            .filter_map(|(idx, line)| {
                let line_number = u32::try_from(idx + 1).ok()?;
                Some(LineOrigin {
                    line_number,
                    origin_step_id: current_step_id.clone(),
                    content_preview: format_preview(line),
                })
            })
            .collect();
    };

    let diff = TextDiff::from_lines(old_text, new_content);
    let mut origins = Vec::new();

    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Equal => {
                if let (Some(old_idx), Some(new_idx)) = (change.old_index(), change.new_index())
                    && let (Ok(old_line), Ok(new_line)) =
                        (u32::try_from(old_idx + 1), u32::try_from(new_idx + 1))
                {
                    let origin = prev_origins
                        .get(&old_line)
                        .cloned()
                        .unwrap_or_else(|| current_step_id.clone());
                    origins.push(LineOrigin {
                        line_number: new_line,
                        origin_step_id: origin,
                        content_preview: format_preview(change.value()),
                    });
                }
            }
            ChangeTag::Insert => {
                if let Some(new_idx) = change.new_index()
                    && let Ok(new_line) = u32::try_from(new_idx + 1)
                {
                    origins.push(LineOrigin {
                        line_number: new_line,
                        origin_step_id: current_step_id.clone(),
                        content_preview: format_preview(change.value()),
                    });
                }
            }
            ChangeTag::Delete => {}
        }
    }

    origins
}

#[cfg(test)]
mod tests {
    use super::*;
    use blood_core::Result;

    #[test]
    fn similar_preserves_unchanged_and_attributes_inserted_lines() -> Result<()> {
        let s1 = StepId::new("step_1")?;
        let s2 = StepId::new("step_2")?;

        let v1 = "alpha\nbeta\ngamma\n";
        let o1 = compute_line_origins(None, v1, &HashMap::new(), &s1);
        assert_eq!(o1.len(), 3);
        assert!(o1.iter().all(|l| l.origin_step_id == s1));

        let prev_map: HashMap<u32, StepId> = o1
            .iter()
            .map(|l| (l.line_number, l.origin_step_id.clone()))
            .collect();

        // Replace beta with beta_modified and append delta
        let v2 = "alpha\nbeta_modified\ngamma\ndelta\n";
        let o2 = compute_line_origins(Some(v1), v2, &prev_map, &s2);
        assert_eq!(o2.len(), 4);
        assert_eq!(o2[0].origin_step_id, s1);
        assert_eq!(o2[0].content_preview, "alpha");
        assert_eq!(o2[1].origin_step_id, s2);
        assert_eq!(o2[1].content_preview, "beta_modified");
        assert_eq!(o2[2].origin_step_id, s1);
        assert_eq!(o2[2].content_preview, "gamma");
        assert_eq!(o2[3].origin_step_id, s2);
        assert_eq!(o2[3].content_preview, "delta");
        Ok(())
    }
}

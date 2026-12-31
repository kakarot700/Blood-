//! In-memory causal DAG for parent/child, ancestry, LCA, and branch lineage queries.

use crate::ids::{BranchId, StepId};
use crate::model::Step;
use std::collections::{HashMap, HashSet, VecDeque};

/// Causal directed acyclic graph of recorded [`Step`]s.
#[derive(Debug, Default, Clone)]
pub struct CausalDag {
    steps: HashMap<StepId, Step>,
    children: HashMap<StepId, Vec<StepId>>,
    roots: Vec<StepId>,
}

impl CausalDag {
    /// Creates an empty causal DAG.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a [`CausalDag`] from an iterator of steps.
    #[must_use]
    pub fn from_steps(steps: impl IntoIterator<Item = Step>) -> Self {
        let mut dag = Self::new();
        for step in steps {
            dag.insert(step);
        }
        dag
    }

    /// Inserts a step into the DAG, indexing its parent-child relationship.
    /// Re-inserting an existing step ID deduplicates its parent-child and root entries.
    pub fn insert(&mut self, step: Step) {
        let id = step.id.clone();

        // If re-inserting an existing step, detach it from any previous parent/roots list first.
        if let Some(prev) = self.steps.get(&id) {
            match &prev.parent_step_id {
                Some(old_parent) => {
                    if let Some(siblings) = self.children.get_mut(old_parent) {
                        siblings.retain(|c| c != &id);
                    }
                }
                None => {
                    self.roots.retain(|r| r != &id);
                }
            }
        }

        match &step.parent_step_id {
            Some(parent_id) => {
                let entry = self.children.entry(parent_id.clone()).or_default();
                if !entry.contains(&id) {
                    entry.push(id.clone());
                }
            }
            None => {
                if !self.roots.contains(&id) {
                    self.roots.push(id.clone());
                }
            }
        }
        self.steps.insert(id, step);
    }

    /// Returns the number of steps in the DAG.
    #[must_use]
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    /// Returns `true` if the DAG contains no steps.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Looks up a step by ID.
    #[must_use]
    pub fn get(&self, id: &StepId) -> Option<&Step> {
        self.steps.get(id)
    }

    /// Returns the direct parent of `step_id`, if any.
    #[must_use]
    pub fn parent(&self, step_id: &StepId) -> Option<&Step> {
        let step = self.steps.get(step_id)?;
        let parent_id = step.parent_step_id.as_ref()?;
        self.steps.get(parent_id)
    }

    /// Returns direct children of `step_id`, sorted by sequence number.
    #[must_use]
    pub fn children(&self, step_id: &StepId) -> Vec<&Step> {
        let mut out: Vec<&Step> = self
            .children
            .get(step_id)
            .map(|ids| ids.iter().filter_map(|id| self.steps.get(id)).collect())
            .unwrap_or_default();
        out.sort_by_key(|s| (s.seq, s.id.as_str()));
        out
    }

    /// Returns all ancestors of `step_id` starting with `step_id` itself and walking back to root.
    ///
    /// Cycle-safe against malformed graphs.
    #[must_use]
    pub fn ancestors(&self, step_id: &StepId) -> Vec<&Step> {
        let mut result = Vec::new();
        let mut visited = HashSet::new();
        let mut current = Some(step_id);
        while let Some(id) = current {
            if !visited.insert(id) {
                break;
            }
            let Some(step) = self.steps.get(id) else {
                break;
            };
            result.push(step);
            current = step.parent_step_id.as_ref();
        }
        result
    }

    /// Returns the full lineage from root to `head` in chronological order.
    #[must_use]
    pub fn branch_lineage(&self, head: &StepId) -> Vec<&Step> {
        let mut lineage = self.ancestors(head);
        lineage.reverse();
        lineage
    }

    /// Returns all descendants of `step_id` (excluding `step_id` itself) in BFS order.
    #[must_use]
    pub fn descendants(&self, step_id: &StepId) -> Vec<&Step> {
        let mut result = Vec::new();
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        visited.insert(step_id);
        queue.push_back(step_id);

        while let Some(curr) = queue.pop_front() {
            if let Some(child_ids) = self.children.get(curr) {
                for child_id in child_ids {
                    if visited.insert(child_id)
                        && let Some(step) = self.steps.get(child_id)
                    {
                        result.push(step);
                        queue.push_back(child_id);
                    }
                }
            }
        }
        result
    }

    /// Returns `true` if `ancestor` is an ancestor of (or equal to) `descendant`.
    #[must_use]
    pub fn is_ancestor(&self, ancestor: &StepId, descendant: &StepId) -> bool {
        self.ancestors(descendant)
            .iter()
            .any(|step| &step.id == ancestor)
    }

    /// Finds the lowest common ancestor of steps `a` and `b`, if one exists.
    #[must_use]
    pub fn lowest_common_ancestor(&self, a: &StepId, b: &StepId) -> Option<&Step> {
        let ancestors_a: HashSet<&StepId> = self.ancestors(a).into_iter().map(|s| &s.id).collect();
        self.ancestors(b)
            .into_iter()
            .find(|step| ancestors_a.contains(&step.id))
    }

    /// Returns all steps recorded directly on `branch_id`, ordered by sequence number.
    #[must_use]
    pub fn steps_on_branch(&self, branch_id: &BranchId) -> Vec<&Step> {
        let mut out: Vec<&Step> = self
            .steps
            .values()
            .filter(|s| &s.branch_id == branch_id)
            .collect();
        out.sort_by_key(|s| (s.seq, s.id.as_str()));
        out
    }

    /// Returns all root steps (steps with no parent).
    #[must_use]
    pub fn roots(&self) -> Vec<&Step> {
        let mut out: Vec<&Step> = self
            .roots
            .iter()
            .filter_map(|id| self.steps.get(id))
            .collect();
        out.sort_by_key(|s| (s.seq, s.id.as_str()));
        out
    }

    /// Returns all leaf steps (steps with no children).
    #[must_use]
    pub fn heads(&self) -> Vec<&Step> {
        let mut out: Vec<&Step> = self
            .steps
            .values()
            .filter(|s| {
                self.children
                    .get(&s.id)
                    .map(|c| c.is_empty())
                    .unwrap_or(true)
            })
            .collect();
        out.sort_by_key(|s| (s.seq, s.id.as_str()));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Result;
    use crate::ids::SessionId;
    use crate::model::StepKind;

    fn make_step(id: &str, branch: &str, parent: Option<&str>, seq: i64) -> Result<Step> {
        Ok(Step {
            id: StepId::new(id)?,
            session_id: SessionId::new("sess_1")?,
            branch_id: BranchId::new(branch)?,
            parent_step_id: parent.map(StepId::new).transpose()?,
            seq,
            kind: StepKind::FsSnapshot,
            timestamp_ms: seq * 1000,
            summary: format!("step {id}"),
            payload_blob: None,
            tree_blob: None,
            metadata_json: None,
        })
    }

    #[test]
    fn dag_ancestry_lca_and_branching() -> Result<()> {
        // s1 -> s2 -> s3 (main)
        //         \-> s4 -> s5 (exp)
        let dag = CausalDag::from_steps([
            make_step("s1", "main", None, 1)?,
            make_step("s2", "main", Some("s1"), 2)?,
            make_step("s3", "main", Some("s2"), 3)?,
            make_step("s4", "exp", Some("s2"), 4)?,
            make_step("s5", "exp", Some("s4"), 5)?,
        ]);

        let s1 = StepId::new("s1")?;
        let s2 = StepId::new("s2")?;
        let s3 = StepId::new("s3")?;
        let s5 = StepId::new("s5")?;

        assert_eq!(dag.len(), 5);
        assert!(dag.is_ancestor(&s1, &s5));
        assert!(dag.is_ancestor(&s2, &s3));
        assert!(!dag.is_ancestor(&s3, &s5));

        let lca = dag.lowest_common_ancestor(&s3, &s5);
        assert_eq!(lca.map(|s| &s.id), Some(&s2));

        let lineage: Vec<&str> = dag
            .branch_lineage(&s5)
            .into_iter()
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(lineage, vec!["s1", "s2", "s4", "s5"]);

        let heads: Vec<&str> = dag.heads().into_iter().map(|s| s.id.as_str()).collect();
        assert_eq!(heads, vec!["s3", "s5"]);

        let exp_steps: Vec<&str> = dag
            .steps_on_branch(&BranchId::new("exp")?)
            .into_iter()
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(exp_steps, vec!["s4", "s5"]);

        assert_eq!(dag.descendants(&s2).len(), 3);
        Ok(())
    }
}

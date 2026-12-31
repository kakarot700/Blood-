#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;

use blood_core::{
    BranchId, CausalDag, Result, SessionId, Step, StepId, StepKind, generate_prefixed_id,
};

#[test]
fn prefixed_ids_include_pid_and_entropy_without_collisions() {
    let mut seen = HashSet::new();
    for _ in 0..500 {
        let id = generate_prefixed_id("art");
        assert!(id.starts_with("art_"));
        // Format: prefix_ts_pid_seq_rand -> 5 underscore-separated segments.
        assert_eq!(id.split('_').count(), 5, "unexpected id format: {id}");
        assert!(seen.insert(id), "collision detected in generated IDs");
    }
}

#[test]
fn causal_dag_insert_deduplicates_children_on_reinsert() -> Result<()> {
    let mut dag = CausalDag::new();
    let s1 = Step {
        id: StepId::new("s1")?,
        session_id: SessionId::new("sess_1")?,
        branch_id: BranchId::new("main")?,
        parent_step_id: None,
        seq: 1,
        kind: StepKind::Checkpoint,
        timestamp_ms: 100,
        summary: "root".to_owned(),
        payload_blob: None,
        tree_blob: None,
        metadata_json: None,
    };
    let s2 = Step {
        id: StepId::new("s2")?,
        session_id: SessionId::new("sess_1")?,
        branch_id: BranchId::new("main")?,
        parent_step_id: Some(StepId::new("s1")?),
        seq: 2,
        kind: StepKind::FsSnapshot,
        timestamp_ms: 200,
        summary: "child".to_owned(),
        payload_blob: None,
        tree_blob: None,
        metadata_json: None,
    };

    dag.insert(s1.clone());
    dag.insert(s2.clone());
    // Re-insert both steps multiple times.
    dag.insert(s1);
    dag.insert(s2.clone());
    dag.insert(s2);

    assert_eq!(dag.len(), 2);
    assert_eq!(dag.roots().len(), 1);
    assert_eq!(dag.children(&StepId::new("s1")?).len(), 1);
    Ok(())
}

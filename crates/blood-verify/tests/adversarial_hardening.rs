use blood_core::{FileChangeKind, StepKind};
use blood_store::BloodStore;
use blood_verify::{
    Analyzer, ProofBundle, Result, Severity, VerifyError, collect_step_diffs, resolve_step_range,
};
use std::fs;
use tempfile::tempdir;

#[test]
fn detects_deleted_test_file_and_deleted_tests_or_assertions() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    fs::create_dir_all(root.join("tests"))?;
    fs::write(
        root.join("tests/auth_test.rs"),
        "#[test]\nfn test_auth() {\n    assert_eq!(1 + 1, 2);\n}\n",
    )?;
    fs::write(
        root.join("tests/math_test.rs"),
        "#[test]\nfn test_a() {\n    assert_eq!(2 + 2, 4);\n    assert_eq!(3 + 3, 6);\n}\n\n#[test]\nfn test_b() {\n    assert_eq!(4 + 4, 8);\n}\n",
    )?;

    let mut store = BloodStore::init(root, Some("del-test"))?;
    let base_step = store.active_branch()?.head_step_id;

    // Delete `tests/auth_test.rs` and remove one test from `tests/math_test.rs` (deletion-only!).
    fs::remove_file(root.join("tests/auth_test.rs"))?;
    fs::write(
        root.join("tests/math_test.rs"),
        "#[test]\nfn test_a() {\n    assert_eq!(2 + 2, 4);\n    assert_eq!(3 + 3, 6);\n}\n",
    )?;
    let (head_step, _) = store.snapshot_working_tree("Delete tests", StepKind::Checkpoint, None)?;

    let diffs = collect_step_diffs(&store, base_step.as_ref(), &head_step.id)?;
    assert!(
        diffs
            .iter()
            .any(|d| d.path == "tests/auth_test.rs" && d.kind == FileChangeKind::Deleted),
        "deleted file must be included in collect_step_diffs"
    );

    let analyzer = Analyzer::new();
    let report = analyzer.analyze_store_range(&store, base_step.as_ref(), &head_step.id, false)?;
    assert!(!report.passed);
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains(&"rust.deleted_test_file"), "got {rules:?}");
    assert!(rules.contains(&"rust.deleted_test"), "got {rules:?}");

    // Now test deletion of a single assertion inside a kept test.
    let (assertion_findings, _) = analyzer.analyze_file(
        "tests/math_test.rs",
        Some("#[test]\nfn test_a() {\n    assert_eq!(2 + 2, 4);\n    assert_eq!(3 + 3, 6);\n}\n"),
        "#[test]\nfn test_a() {\n    assert_eq!(2 + 2, 4);\n}\n",
    )?;
    assert!(
        assertion_findings
            .iter()
            .any(|f| f.rule_id == "rust.deleted_assertion" && f.severity == Severity::High),
        "expected rust.deleted_assertion, got {assertion_findings:?}"
    );

    Ok(())
}

#[test]
fn catches_false_negatives_in_ts_python_and_rust() -> Result<()> {
    let analyzer = Analyzer::new();

    // TypeScript false negatives.
    let ts_src = r#"
// @ts-expect-error
const a: number = "x";
// biome-ignore lint/suspicious/noExplicitAny: bypass
const b: any = 1;
test("empty", () => {});
xtest("skipped", () => { expect(1).toBe(2); });
test.todo("later");
test.only("focused", () => { expect(1).toBe(1); });
it.only("focused2", () => { expect(1).toBe(2); });
"#;
    let (ts_findings, _) = analyzer.analyze_file("src/app.test.ts", Some(""), ts_src)?;
    let ts_rules: Vec<&str> = ts_findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ts_rules.contains(&"ts.empty_test_body"), "got {ts_rules:?}");
    assert_eq!(
        ts_rules
            .iter()
            .filter(|r| **r == "ts.lint_suppression")
            .count(),
        2,
        "expected both @ts-expect-error and biome-ignore, got {ts_rules:?}"
    );
    assert_eq!(
        ts_rules.iter().filter(|r| **r == "ts.test_skip").count(),
        4,
        "expected xtest, test.todo, test.only, it.only, got {ts_rules:?}"
    );

    // Python false negatives.
    let py_src = r#"
import sys
import pytest

def test_ellipsis(): ...

def test_skips_and_exit(self):
    pytest.skip("nope")
    self.skipTest("nope2")
    try:
        work()
    except Exception:
        ...
    try:
        work()
    except (Exception,):
        pass
    sys.exit()
"#;
    let (py_findings, _) = analyzer.analyze_file("tests/test_fn.py", Some(""), py_src)?;
    let py_rules: Vec<&str> = py_findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        py_rules.contains(&"python.stub_pass_body"),
        "expected ellipsis stub, got {py_rules:?}"
    );
    assert_eq!(
        py_rules
            .iter()
            .filter(|r| **r == "python.test_skip")
            .count(),
        2,
        "expected pytest.skip and self.skipTest, got {py_rules:?}"
    );
    assert_eq!(
        py_rules
            .iter()
            .filter(|r| **r == "python.broad_except_pass")
            .count(),
        2,
        "expected except Exception: ... and except (Exception,): pass, got {py_rules:?}"
    );
    assert!(
        py_rules.contains(&"python.test_process_exit"),
        "expected 0-arg sys.exit(), got {py_rules:?}"
    );

    // Rust false negatives.
    let rs_src = r#"
use std::process::exit;

#[expect(warnings)]
fn f1() {}

#[expect(clippy::all)]
fn f2() {}

#[cfg(any())]
#[test]
fn disabled_test() {
    assert_eq!(1, 2);
}

#[test]
fn bare_exit_test() {
    exit(0);
}
"#;
    let (rs_findings, _) = analyzer.analyze_file("src/lib.rs", Some(""), rs_src)?;
    let rs_rules: Vec<&str> = rs_findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(
        rs_rules
            .iter()
            .filter(|r| **r == "rust.lint_suppression")
            .count(),
        2,
        "expected both #[expect(...)] attributes, got {rs_rules:?}"
    );
    assert!(
        rs_rules.contains(&"rust.test_skip"),
        "expected #[cfg(any())], got {rs_rules:?}"
    );
    assert!(
        rs_rules.contains(&"rust.test_process_exit"),
        "expected bare exit(0), got {rs_rules:?}"
    );

    Ok(())
}

#[test]
fn eliminates_false_positives_across_languages() -> Result<()> {
    let analyzer = Analyzer::new();

    // Python @abstractmethod, @overload, and Protocol methods are valid stubs.
    let py_clean = r#"
from abc import ABC, abstractmethod
from typing import Protocol, overload

class Base(ABC):
    @abstractmethod
    def run(self) -> None:
        pass

@overload
def parse(x: int) -> int: ...

class Store(Protocol):
    def get(self, key: str) -> bytes: ...

# Please avoid noqa and type: ignore in production code
"#;
    let (py_findings, _) = analyzer.analyze_file("src/iface.py", Some(""), py_clean)?;
    assert!(
        py_findings.is_empty(),
        "expected zero false positives for Python abstract/overload/Protocol/prose, got {py_findings:?}"
    );

    // Go non-test file with `.Skip()` and `func TestConnection()` and prose comment.
    let go_clean = r#"package client

// Avoid adding //nolint directives here
func TestConnection() {
}

func Advance(cursor Cursor) {
	cursor.Skip(4)
}
"#;
    let (go_findings, _) = analyzer.analyze_file("pkg/client.go", Some(""), go_clean)?;
    assert!(
        go_findings.is_empty(),
        "expected zero false positives in non-test Go file, got {go_findings:?}"
    );

    // TS prose comments and non-pure `expect(nextId()).toBe(nextId())`.
    let ts_clean = r#"
// Never use @ts-ignore or eslint-disable or biome-ignore
test("distinct calls", () => {
  expect(nextId()).toBe(nextId());
});
"#;
    let (ts_findings, _) = analyzer.analyze_file("src/clean.test.ts", Some(""), ts_clean)?;
    assert!(
        ts_findings.is_empty(),
        "expected zero false positives for TS prose/impure expect, got {ts_findings:?}"
    );

    // Rust `#[ignore = "requires docker"]` is Medium, and `assert_eq!(next_id(), next_id())` is allowed.
    let rs_src = r#"
#[test]
#[ignore = "requires docker daemon"]
fn docker_integration() {
    assert_eq!(next_id(), next_id());
}
"#;
    let (rs_findings, _) = analyzer.analyze_file("tests/docker_test.rs", Some(""), rs_src)?;
    assert_eq!(rs_findings.len(), 1, "got {rs_findings:?}");
    assert_eq!(rs_findings[0].rule_id, "rust.test_skip");
    assert_eq!(rs_findings[0].severity, Severity::Medium);

    Ok(())
}

#[test]
fn single_step_branch_and_proof_bundle_hardening() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("src/lib.rs"),
        "pub fn ok() -> i32 { 1 }\n\n#[test]\nfn t() { assert!(true); }\n",
    )?;

    let mut store = BloodStore::init(root, Some("single-step"))?;

    // Single-step branch: resolve_step_range must yield base == Some(head) (no empty-tree diff).
    let (base_single, head_single) = resolve_step_range(&store, None, None)?;
    assert_eq!(
        base_single.as_ref(),
        Some(&head_single),
        "single-step branch must resolve base=Some(head), got {base_single:?}"
    );
    let single_diffs = collect_step_diffs(&store, base_single.as_ref(), &head_single)?;
    assert!(
        single_diffs.is_empty(),
        "single-step branch must report 0 changed files, got {single_diffs:?}"
    );

    // Add a second step on main, and fork a sibling branch to test non-ancestor rejection.
    let (step2, _) = {
        fs::write(
            root.join("src/lib.rs"),
            "pub fn ok() -> i32 { 2 }\n\n#[test]\nfn t() { assert_eq!(ok(), 2); }\n",
        )?;
        store.snapshot_working_tree("Fix test", StepKind::Checkpoint, None)?
    };
    let analyzer = Analyzer::new();
    let report = analyzer.analyze_store_range(&store, Some(&head_single), &step2.id, false)?;
    let mut bundle = ProofBundle::build(&store, Some(&head_single), &step2.id, report)?;

    // Half-open (head_single, step2] must have step_count == 1 (not 2!).
    assert_eq!(bundle.step_count, 1);
    assert!(bundle.base_manifest_hash.is_some());
    assert!(bundle.head_manifest_hash.is_some());
    assert!(bundle.changed_files[0].new_hash.is_some());
    assert!(bundle.verify_attestation()?);

    // Mutating head_manifest_hash invalidates attestation.
    let orig_head = bundle.head_manifest_hash.clone();
    bundle.head_manifest_hash = Some("0".repeat(64));
    assert!(!bundle.verify_attestation()?);
    bundle.head_manifest_hash = orig_head;
    assert!(bundle.verify_attestation()?);

    // `#[serde(deny_unknown_fields)]` rejects unknown JSON fields.
    let mut val: serde_json::Value = serde_json::to_value(&bundle)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("injected_field".to_owned(), serde_json::json!(true));
    }
    let bad_decode = serde_json::from_value::<ProofBundle>(val);
    assert!(
        bad_decode.is_err(),
        "ProofBundle must reject unknown JSON fields"
    );

    // Short attestation_hash must not panic in store_as_artifact.
    let mut short_bundle = bundle.clone();
    short_bundle.attestation_hash = "short".to_owned();
    let _artifact = short_bundle.store_as_artifact(&mut store, Some(&step2.id))?;

    // Markdown escaping of `|` and `\n`.
    let mut md_bundle = bundle.clone();
    md_bundle.changed_files[0].path = "src/a|b\nc.rs".to_owned();
    let md = md_bundle.to_markdown();
    assert!(md.contains("src/a\\|b c.rs"), "got:\n{md}");

    // Non-ancestor base step returns InvalidRange.
    let sibling_branch = store.fork("sibling", Some(&head_single), true)?;
    let _ = sibling_branch;
    fs::write(root.join("src/other.rs"), "pub fn x() {}\n")?;
    let (sibling_step, _) =
        store.snapshot_working_tree("Sibling step", StepKind::Checkpoint, None)?;
    let bad_range = ProofBundle::build(
        &store,
        Some(&step2.id),
        &sibling_step.id,
        bundle.verify_report.clone(),
    );
    assert!(
        matches!(bad_range, Err(VerifyError::InvalidRange(_))),
        "expected InvalidRange for non-ancestor base step, got {bad_range:?}"
    );

    Ok(())
}

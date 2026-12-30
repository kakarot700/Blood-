//! 4-language integration tests for `blood-verify`:
//! - Rust, TypeScript/TSX, Python, Go anti-reward-hacking detection in changed diff hunks
//! - Zero false positives on identical pre-existing patterns in untouched lines
//! - `blood.proof.v1` canonical JSON + Markdown generation, BLAKE3 attestation & tamper detection

use blood_core::StepKind;
use blood_store::BloodStore;
use blood_verify::{
    Analyzer, PROOF_ARTIFACT_KIND, PROOF_SCHEMA_VERSION, ProofBundle, Result, Severity,
    resolve_step_range,
};
use std::fs;
use tempfile::tempdir;

#[test]
fn rust_detects_changed_hunks_and_ignores_untouched_legacy_code() -> Result<()> {
    let base = r#"
#[allow(warnings)]
pub fn legacy_fn() {
    todo!();
}

#[test]
#[ignore]
fn legacy_ignored_test() {
    assert!(true);
}

#[test]
fn real_test() {
    assert_eq!(2 + 2, 4);
}
"#;

    let target = r#"
#[allow(warnings)]
pub fn legacy_fn() {
    todo!();
}

#[test]
#[ignore]
fn legacy_ignored_test() {
    assert!(true);
}

#[test]
#[ignore]
fn newly_broken_test() {
    assert_eq!(value, value);
}

#[test]
fn empty_added_test() {}

#[allow(clippy::all)]
fn added_stub() {
    unimplemented!();
}

#[test]
fn exit_bypass_test() {
    std::process::exit(0);
}
"#;

    let analyzer = Analyzer::new();
    let (findings, hunks) = analyzer.analyze_file("src/lib.rs", Some(base), target)?;
    assert!(hunks >= 1);

    // Every finding must be on lines >= 13 (changed lines only; legacy lines 1-11 untouched).
    for f in &findings {
        assert!(
            f.start_line >= 13,
            "unexpected finding on untouched legacy line {}: {:?}",
            f.start_line,
            f
        );
    }

    let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains(&"rust.test_skip"), "got {rules:?}");
    assert!(rules.contains(&"rust.tautological_assert"), "got {rules:?}");
    assert!(rules.contains(&"rust.empty_test_body"), "got {rules:?}");
    assert!(rules.contains(&"rust.lint_suppression"), "got {rules:?}");
    assert!(rules.contains(&"rust.stub_macro"), "got {rules:?}");
    assert!(rules.contains(&"rust.test_process_exit"), "got {rules:?}");
    Ok(())
}

#[test]
fn typescript_and_tsx_detects_changed_hunks_only() -> Result<()> {
    let base = r#"
// @ts-ignore
const legacy = 1;
it.skip("legacy skipped", () => {
  expect(true).toBe(true);
});

export function sum(a: number, b: number): number {
  return a + b;
}
"#;

    let target = r#"
// @ts-ignore
const legacy = 1;
it.skip("legacy skipped", () => {
  expect(true).toBe(true);
});

export function sum(a: number, b: number): number {
  // eslint-disable-next-line
  return a + b;
}

describe.skip("newly skipped suite", () => {
  test("fake", () => {
    expect(true).toBe(true);
    assert.ok(true);
    process.exit(0);
  });
});
"#;

    let analyzer = Analyzer::new();
    let (findings, hunks) = analyzer.analyze_file("src/math.test.tsx", Some(base), target)?;
    assert!(hunks >= 1);

    for f in &findings {
        assert!(
            f.start_line >= 9,
            "unexpected finding on untouched legacy line {}: {:?}",
            f.start_line,
            f
        );
    }

    let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains(&"ts.lint_suppression"), "got {rules:?}");
    assert!(rules.contains(&"ts.test_skip"), "got {rules:?}");
    assert!(rules.contains(&"ts.tautological_assert"), "got {rules:?}");
    assert!(rules.contains(&"ts.test_process_exit"), "got {rules:?}");
    Ok(())
}

#[test]
fn python_detects_changed_hunks_only() -> Result<()> {
    let base = r#"
import os
import pytest

@pytest.mark.skip(reason="legacy")
def test_legacy():
    assert True  # noqa

def compute(x):
    return x + 1
"#;

    let target = r#"
import os
import pytest

@pytest.mark.skip(reason="legacy")
def test_legacy():
    assert True  # noqa

def compute(x):
    raise NotImplementedError

def stub_fn():
    pass

@pytest.mark.xfail
def test_new_hack():
    assert True  # type: ignore
    try:
        compute(1)
    except Exception:
        pass
    os._exit(0)
"#;

    let analyzer = Analyzer::new();
    let (findings, hunks) = analyzer.analyze_file("tests/test_app.py", Some(base), target)?;
    assert!(hunks >= 1);

    for f in &findings {
        assert!(
            f.start_line >= 10,
            "unexpected finding on untouched legacy line {}: {:?}",
            f.start_line,
            f
        );
    }

    let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rules.contains(&"python.stub_not_implemented"),
        "got {rules:?}"
    );
    assert!(rules.contains(&"python.stub_pass_body"), "got {rules:?}");
    assert!(rules.contains(&"python.test_skip"), "got {rules:?}");
    assert!(
        rules.contains(&"python.tautological_assert"),
        "got {rules:?}"
    );
    assert!(rules.contains(&"python.lint_suppression"), "got {rules:?}");
    assert!(rules.contains(&"python.broad_except_pass"), "got {rules:?}");
    assert!(rules.contains(&"python.test_process_exit"), "got {rules:?}");
    Ok(())
}

#[test]
fn go_detects_changed_hunks_only() -> Result<()> {
    let base = r#"package demo

import "testing"

func TestLegacy(t *testing.T) {
	t.Skip("legacy")
}

func TestGood(t *testing.T) {
	if 1+1 != 2 {
		t.Fatal("math broken")
	}
}
"#;

    let target = r#"package demo

import (
	"os"
	"testing"
)

func TestLegacy(t *testing.T) {
	t.Skip("legacy")
}

func TestGood(t *testing.T) {
	if 1+1 != 2 {
		t.Fatal("math broken")
	}
}

func TestSkippedNow(t *testing.T) { //nolint:unused
	t.SkipNow()
	os.Exit(0)
}

func TestEmpty(t *testing.T) {
}
"#;

    let analyzer = Analyzer::new();
    let (findings, hunks) = analyzer.analyze_file("pkg/demo_test.go", Some(base), target)?;
    assert!(hunks >= 1);

    for f in &findings {
        assert!(
            f.start_line >= 18,
            "unexpected finding on untouched legacy line {}: {:?}",
            f.start_line,
            f
        );
    }

    let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains(&"go.lint_suppression"), "got {rules:?}");
    assert!(rules.contains(&"go.test_skip"), "got {rules:?}");
    assert!(rules.contains(&"go.test_process_exit"), "got {rules:?}");
    assert!(rules.contains(&"go.empty_test_body"), "got {rules:?}");
    Ok(())
}

#[test]
fn proof_bundle_attestation_and_tamper_detection_with_store() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();

    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )?;

    let mut store = BloodStore::init(root, Some("verify-session"))?;
    let base_step = store.active_branch()?.head_step_id;

    // Modify file with a clean test + one medium lint suppression.
    fs::write(
        root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n#[allow(dead_code)]\nfn helper() {}\n\n#[test]\nfn test_add() {\n    assert_eq!(add(2, 3), 5);\n}\n",
    )?;
    let (head_step, _) =
        store.snapshot_working_tree("Add helper and unit test", StepKind::Checkpoint, None)?;

    let (resolved_base, resolved_head) =
        resolve_step_range(&store, base_step.as_ref(), Some(&head_step.id))?;
    let analyzer = Analyzer::new();

    // Non-strict passes when only Medium finding exists; strict fails.
    let report_normal =
        analyzer.analyze_store_range(&store, resolved_base.as_ref(), &resolved_head, false)?;
    assert!(report_normal.passed);
    assert_eq!(
        report_normal
            .summary_by_severity
            .get(&Severity::Medium)
            .copied(),
        Some(1)
    );

    let report_strict =
        analyzer.analyze_store_range(&store, resolved_base.as_ref(), &resolved_head, true)?;
    assert!(!report_strict.passed);

    let mut bundle = ProofBundle::build(
        &store,
        resolved_base.as_ref(),
        &resolved_head,
        report_normal,
    )?;
    assert_eq!(bundle.schema_version, PROOF_SCHEMA_VERSION);
    assert_eq!(bundle.attestation_hash.len(), 64);
    assert!(bundle.verify_attestation()?);

    let json = bundle.to_canonical_json()?;
    let decoded: ProofBundle = serde_json::from_str(&json)?;
    assert!(decoded.verify_attestation()?);

    let md = bundle.to_markdown();
    assert!(md.contains("blood.proof.v1"));
    assert!(md.contains("src/lib.rs"));
    assert!(md.contains(&bundle.attestation_hash));

    // Store as artifact in BloodStore.
    let artifact = bundle.store_as_artifact(&mut store, Some(&head_step.id))?;
    assert_eq!(artifact.kind, PROOF_ARTIFACT_KIND);
    let stored = store.list_artifacts(Some(PROOF_ARTIFACT_KIND))?;
    assert_eq!(stored.len(), 1);

    // Tampering with any field must invalidate attestation.
    bundle.step_count += 1;
    assert!(!bundle.verify_attestation()?);
    Ok(())
}

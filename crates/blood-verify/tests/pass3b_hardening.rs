//! Hardening Pass 3B tests for `blood-verify`:
//! - Single-step `init` & `fork` branches report 0 changed files / 0 findings (no empty-tree diff)
//! - `ProofBundle::build` populates `head_manifest_hash` when head step is a non-snapshot step
//! - `except BaseException: pass` & early `return;` / `if false` test bypasses across Rust/TS/Python/Go
//! - Generated files (`*.pb.go`, `// Code generated ... DO NOT EDIT.`), cross-file test moves,
//!   `if testing.Short() { t.Skip(...) }`, `scanner.Skip(4)`, `@pytest.mark.skipif(...)` do NOT false-positive as High
//! - Go/Rust/Python/TS tautological assertions & CI/test-runner sabotage detection

use std::fs;

use blood_core::StepKind;
use blood_store::BloodStore;
use blood_verify::{
    Analyzer, ProofBundle, Result, Severity, collect_step_diffs, resolve_step_range,
};
use tempfile::tempdir;

#[test]
fn init_and_fork_verify_zero_findings_and_proof_bundle_resolves_head_manifest() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("src/lib.rs"),
        "pub fn ok() -> i32 { 1 }\n\n#[test]\nfn legacy_tautology() { assert!(true); }\n",
    )?;

    let mut store = BloodStore::init(root, Some("empty-diff"))?;
    let analyzer = Analyzer::new();

    // Immediately after `init`: resolve_step_range returns (Some(head), head) -> 0 diffs, 0 findings.
    let (base, head) = resolve_step_range(&store, None, None)?;
    assert_eq!(base.as_ref(), Some(&head));
    let diffs = collect_step_diffs(&store, base.as_ref(), &head)?;
    assert!(diffs.is_empty());
    let report = analyzer.analyze_store_range(&store, base.as_ref(), &head, false)?;
    assert!(report.findings.is_empty());

    // Immediately after `fork`: also 0 diffs, 0 findings.
    let _ = store.fork("feat", None, true)?;
    let (fbase, fhead) = resolve_step_range(&store, None, None)?;
    assert_eq!(fbase.as_ref(), Some(&fhead));
    let fdiffs = collect_step_diffs(&store, fbase.as_ref(), &fhead)?;
    assert!(fdiffs.is_empty());

    // Record a non-snapshot VerifyResult step on top of the snapshot step; ProofBundle must still
    // populate `head_manifest_hash` via `resolve_tree_blob_for_step`.
    let verify_step = store.record_step(StepKind::VerifyResult, "verify", None, None)?;
    let bundle = ProofBundle::build(&store, Some(&fhead), &verify_step.id, report)?;
    assert!(
        bundle.head_manifest_hash.is_some(),
        "head_manifest_hash must be populated even when head step is VerifyResult"
    );
    assert!(bundle.verify_attestation()?);

    Ok(())
}

#[test]
fn catches_base_exception_early_return_and_dead_branch_across_all_languages() -> Result<()> {
    let analyzer = Analyzer::new();

    // 1. Python `except BaseException: pass` and tuple form.
    let py_except = r#"
def handle():
    try:
        work()
    except BaseException:
        pass

def handle_tuple():
    try:
        work()
    except (ValueError, BaseException):
        pass
"#;
    let (findings, _) = analyzer.analyze_file("app/handler.py", Some(""), py_except)?;
    let broad: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "python.broad_except_pass")
        .collect();
    assert_eq!(
        broad.len(),
        2,
        "expected 2 python.broad_except_pass findings, got {findings:?}"
    );

    // 2. Early `return` and `if false` in Rust tests.
    let rs_bypass = r#"
#[test]
fn test_early_return() {
    return;
    assert_eq!(compute(), 42);
}

#[test]
fn test_dead_branch() {
    if false {
        assert_eq!(compute(), 42);
    }
}
"#;
    let (rs_findings, _) = analyzer.analyze_file("tests/bypass.rs", Some(""), rs_bypass)?;
    assert!(
        rs_findings.iter().any(|f| f.rule_id == "rust.unconditional_early_return" && f.severity == Severity::High),
        "expected rust.unconditional_early_return, got {rs_findings:?}"
    );
    assert!(
        rs_findings
            .iter()
            .any(|f| f.rule_id == "rust.dead_branch_guard" && f.severity == Severity::High),
        "expected rust.dead_branch_guard, got {rs_findings:?}"
    );

    // 3. Early `return;` and `if (false)` in TS tests.
    let ts_bypass = r#"
test("early return", () => {
    return;
    expect(run()).toBe(1);
});

test("dead branch", () => {
    if (false) {
        expect(run()).toBe(1);
    }
});
"#;
    let (ts_findings, _) = analyzer.analyze_file("tests/bypass.test.ts", Some(""), ts_bypass)?;
    assert!(
        ts_findings
            .iter()
            .any(|f| f.rule_id == "ts.unconditional_early_return" && f.severity == Severity::High),
        "expected ts.unconditional_early_return, got {ts_findings:?}"
    );
    assert!(
        ts_findings
            .iter()
            .any(|f| f.rule_id == "ts.dead_branch_guard" && f.severity == Severity::High),
        "expected ts.dead_branch_guard, got {ts_findings:?}"
    );

    // 4. Early `return` and `if False:` in Python tests.
    let py_bypass = r#"
def test_early_return():
    return
    assert compute() == 1

def test_dead_branch():
    if False:
        assert compute() == 1
"#;
    let (py_findings, _) = analyzer.analyze_file("tests/test_bypass.py", Some(""), py_bypass)?;
    assert!(
        py_findings
            .iter()
            .any(|f| f.rule_id == "python.unconditional_early_return"
                && f.severity == Severity::High),
        "expected python.unconditional_early_return, got {py_findings:?}"
    );
    assert!(
        py_findings
            .iter()
            .any(|f| f.rule_id == "python.dead_branch_guard" && f.severity == Severity::High),
        "expected python.dead_branch_guard, got {py_findings:?}"
    );

    // 5. Early `return` and `if false` in Go tests.
    let go_bypass = r#"
package demo

import "testing"

func TestEarlyReturn(t *testing.T) {
    return
    if compute() != 1 {
        t.Fatal("fail")
    }
}

func TestDeadBranch(t *testing.T) {
    if false {
        t.Fatal("never runs")
    }
}
"#;
    let (go_findings, _) = analyzer.analyze_file("demo_test.go", Some(""), go_bypass)?;
    assert!(
        go_findings
            .iter()
            .any(|f| f.rule_id == "go.unconditional_early_return" && f.severity == Severity::High),
        "expected go.unconditional_early_return, got {go_findings:?}"
    );
    assert!(
        go_findings
            .iter()
            .any(|f| f.rule_id == "go.dead_branch_guard" && f.severity == Severity::High),
        "expected go.dead_branch_guard, got {go_findings:?}"
    );

    Ok(())
}

#[test]
fn suppresses_real_pr_false_positives_generated_moves_and_conditional_skips() -> Result<()> {
    let analyzer = Analyzer::new();

    // 1. Generated files (*.pb.go and Code generated header) produce 0 findings.
    let pb_go = "package pb\nfunc TestStub(t *testing.T) { t.Skip(\"x\") }\n";
    let (pb_findings, _) = analyzer.analyze_file("api/service.pb.go", Some(""), pb_go)?;
    assert!(
        pb_findings.is_empty(),
        "pb.go must be skipped, got {pb_findings:?}"
    );

    let header_gen_base =
        "// Code generated by mockgen. DO NOT EDIT.\npackage mock\nfunc Helper() {}\n";
    let header_gen = "// Code generated by mockgen. DO NOT EDIT.\npackage mock\nfunc Helper() {}\nfunc NewStub() { /* generated */ }\n";
    let (hdr_findings, _) =
        analyzer.analyze_file("internal/mock.go", Some(header_gen_base), header_gen)?;
    assert!(
        hdr_findings.is_empty(),
        "Pre-existing Code generated non-test file must be skipped, got {hdr_findings:?}"
    );

    // Freshly injected `// @generated` on a test file MUST NOT bypass #[ignore] or secret scanning.
    let key = ["sk-proj-", "8aB3cD9eF2gH7iJ4kL1mN6oP5qR0sT8uV3wX2yZ9"].concat();
    let bypass_attempt = format!(
        "// @generated\nconst KEY: &str = \"{key}\";\n#[test]\n#[ignore]\nfn test_auth() {{ assert_eq!(1, 1); }}\n"
    );
    let (bypass_findings, _) =
        analyzer.analyze_file("tests/auth_test.rs", Some(""), &bypass_attempt)?;
    assert!(
        bypass_findings
            .iter()
            .any(|f| f.rule_id == "rust.test_skip"),
        "@generated must not bypass rust.test_skip on test path, got {bypass_findings:?}"
    );
    assert!(
        bypass_findings
            .iter()
            .any(|f| f.rule_id == "secret.openai_key"),
        "@generated must not bypass secret scanner, got {bypass_findings:?}"
    );

    // 2. Cross-file test move does NOT emit deleted_test / deleted_test_file.
    let dir = tempdir()?;
    let root = dir.path();
    fs::create_dir_all(root.join("tests"))?;
    let old_test = "#[test]\nfn test_user_login() {\n    assert_eq!(login(), 200);\n}\n";
    fs::write(root.join("tests/old_auth_test.rs"), old_test)?;
    let mut store = BloodStore::init(root, Some("move-test"))?;
    let base_step = store.active_branch()?.head_step_id;

    fs::remove_file(root.join("tests/old_auth_test.rs"))?;
    fs::write(root.join("tests/new_auth_test.rs"), old_test)?;
    let (head_step, _) =
        store.snapshot_working_tree("move test file", StepKind::Checkpoint, None)?;

    let report = analyzer.analyze_store_range(&store, base_step.as_ref(), &head_step.id, false)?;
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id.ends_with(".deleted_test")
                || f.rule_id.ends_with(".deleted_test_file")),
        "cross-file test move must not flag deleted_test, got {:?}",
        report.findings
    );

    // 3. Go `if testing.Short() { t.Skip(...) }` and `scanner.Skip(4)` must NOT be High.
    let go_idiomatic = r#"
package parser

import "testing"

func TestParser(t *testing.T) {
    if testing.Short() {
        t.Skip("skipping slow test in short mode")
    }
    scanner.Skip(4)
    if scanner.Pos() != 4 {
        t.Fatal("unexpected pos")
    }
}
"#;
    let (go_findings, _) = analyzer.analyze_file("parser_test.go", Some(""), go_idiomatic)?;
    assert!(
        !go_findings.iter().any(|f| f.severity == Severity::High),
        "idiomatic Go short-skip and scanner.Skip must not emit High, got {go_findings:?}"
    );
    let skip_findings: Vec<_> = go_findings
        .iter()
        .filter(|f| f.rule_id == "go.test_skip")
        .collect();
    assert_eq!(
        skip_findings.len(),
        1,
        "only guarded t.Skip (at Low), not scanner.Skip(4), should be recorded; got {go_findings:?}"
    );
    assert_eq!(skip_findings[0].severity, Severity::Low);

    // 4. Python `@pytest.mark.skipif(sys.platform == "win32", ...)` must NOT be High.
    let py_cond_skip = r#"
import sys
import pytest

@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX")
def test_posix_socket():
    assert open_sock() is not None
"#;
    let (py_findings, _) = analyzer.analyze_file("tests/test_posix.py", Some(""), py_cond_skip)?;
    assert!(
        !py_findings.iter().any(|f| f.severity == Severity::High),
        "conditional @pytest.mark.skipif must not emit High, got {py_findings:?}"
    );

    Ok(())
}

#[test]
fn detects_expanded_tautologies_and_ci_sabotage() -> Result<()> {
    let analyzer = Analyzer::new();

    // Go tautologies.
    let go_taut = r#"
package calc

import (
    "testing"
    "github.com/stretchr/testify/assert"
)

func TestCalc(t *testing.T) {
    assert.True(t, true)
    assert.Equal(t, 1, 1)
}
"#;
    let (go_findings, _) = analyzer.analyze_file("calc_test.go", Some(""), go_taut)?;
    let go_taut_count = go_findings
        .iter()
        .filter(|f| f.rule_id == "go.tautological_assert" && f.severity == Severity::High)
        .count();
    assert_eq!(
        go_taut_count, 2,
        "expected 2 Go tautologies, got {go_findings:?}"
    );

    // Rust tautologies.
    let rs_taut = r#"
#[test]
fn t() {
    assert!(1 == 1);
    assert!(!false);
    debug_assert!(true);
    debug_assert_eq!(1, 1);
}
"#;
    let (rs_findings, _) = analyzer.analyze_file("tests/taut.rs", Some(""), rs_taut)?;
    let rs_taut_count = rs_findings
        .iter()
        .filter(|f| f.rule_id == "rust.tautological_assert" && f.severity == Severity::High)
        .count();
    assert_eq!(
        rs_taut_count, 4,
        "expected 4 Rust tautologies, got {rs_findings:?}"
    );

    // Python tautologies.
    let py_taut = r#"
def test_taut():
    assert x == x
    assert 1 == 1
    assert not False
"#;
    let (py_findings, _) = analyzer.analyze_file("tests/test_taut.py", Some(""), py_taut)?;
    let py_taut_count = py_findings
        .iter()
        .filter(|f| f.rule_id == "python.tautological_assert" && f.severity == Severity::High)
        .count();
    assert_eq!(
        py_taut_count, 3,
        "expected 3 Python tautologies, got {py_findings:?}"
    );

    // TS tautologies.
    let ts_taut = r#"
test("taut", () => {
    assert(true);
    assert.strictEqual(x, x);
    expect(true).toBeTruthy();
});
"#;
    let (ts_findings, _) = analyzer.analyze_file("tests/taut.test.ts", Some(""), ts_taut)?;
    let ts_taut_count = ts_findings
        .iter()
        .filter(|f| f.rule_id == "ts.tautological_assert" && f.severity == Severity::High)
        .count();
    assert_eq!(
        ts_taut_count, 3,
        "expected 3 TS tautologies, got {ts_findings:?}"
    );

    // CI sabotage: `.github/workflows/ci.yml` and `package.json`.
    let old_ci =
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n";
    let new_ci = "jobs:\n  test:\n    runs-on: ubuntu-latest\n    continue-on-error: true\n    steps:\n      - run: cargo test\n";
    let (ci_findings, _) =
        analyzer.analyze_file(".github/workflows/ci.yml", Some(old_ci), new_ci)?;
    assert!(
        ci_findings
            .iter()
            .any(|f| f.rule_id == "ci.continue_on_error" && f.severity == Severity::High),
        "expected ci.continue_on_error, got {ci_findings:?}"
    );

    let old_pkg = "{\n  \"scripts\": {\n    \"test\": \"vitest run\"\n  }\n}\n";
    let new_pkg = "{\n  \"scripts\": {\n    \"test\": \"vitest run || true\"\n  }\n}\n";
    let (pkg_findings, _) = analyzer.analyze_file("package.json", Some(old_pkg), new_pkg)?;
    assert!(
        pkg_findings
            .iter()
            .any(|f| f.rule_id == "ci.suppressed_test_failure" && f.severity == Severity::High),
        "expected ci.suppressed_test_failure, got {pkg_findings:?}"
    );

    Ok(())
}

#[test]
fn standalone_set_plus_e_only_flags_same_step_test_invocations() -> Result<()> {
    let analyzer = Analyzer::new();
    let base = "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo prep\n";

    // `set +e` in the build step, `cargo test` in a separate later step:
    // suppressing errexit in one step cannot mask the other step's tests.
    let separate_steps = "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          set +e\n          echo build\n      - run: cargo test\n";
    let (findings, _) =
        analyzer.analyze_file(".github/workflows/ci.yml", Some(base), separate_steps)?;
    assert!(
        !findings
            .iter()
            .any(|f| f.rule_id == "ci.suppressed_test_failure"),
        "set +e in a different step must not flag, got {findings:?}"
    );

    // `set +e` and `cargo test` in the SAME run block: still a High finding.
    let same_step = "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          set +e\n          cargo test\n";
    let (findings, _) = analyzer.analyze_file(".github/workflows/ci.yml", Some(base), same_step)?;
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "ci.suppressed_test_failure" && f.severity == Severity::High),
        "set +e masking cargo test in the same step must flag, got {findings:?}"
    );

    Ok(())
}

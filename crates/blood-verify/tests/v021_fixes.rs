//! Regression tests for v0.2.1 verifier recall improvements (Fix 5):
//! 1. Python swallowed exceptions (`except Exception: pass`, bare `except: pass`, `except BaseException: ...`, `continue`, test `AssertionError`)
//! 2. TypeScript/JS empty catch blocks (`catch (e) {}`, `catch {}`)
//! 3. Python always-equal mocks (`def __eq__(self, other): return True`)
//! 4. CI test-step deletion (replacing `cargo test` / `pytest` / `npm test` / `go test` with `echo ok` or deleting steps)

use blood_core::FileChangeKind;
use blood_verify::{Analyzer, FileDiff, Severity, compute_changed_lines};

#[test]
fn detects_python_swallowed_exceptions_and_allows_handled_exceptions()
-> Result<(), Box<dyn std::error::Error>> {
    let analyzer = Analyzer::new();

    let base = "def work():\n    return 1\n";
    let target = "\
def work():
    try:
        a()
    except Exception:
        pass
    try:
        b()
    except:
        pass
    try:
        c()
    except BaseException:
        ...
    for _ in range(3):
        try:
            d()
        except Exception:
            continue
";
    let (findings, _) = analyzer.analyze_file("src/app.py", Some(base), target)?;
    let swallowed: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "python.broad_except_pass")
        .collect();
    assert_eq!(
        swallowed.len(),
        4,
        "expected 4 swallowed exceptions: {findings:?}"
    );

    // Test file swallowing AssertionError should be High severity.
    let (test_findings, _) = analyzer.analyze_file(
        "tests/test_app.py",
        Some("def test_x():\n    assert 1 == 1\n"),
        "def test_x():\n    try:\n        assert 1 == 2\n    except AssertionError:\n        pass\n",
    )?;
    assert!(
        test_findings
            .iter()
            .any(|f| f.rule_id == "python.broad_except_pass" && f.severity == Severity::High),
        "expected High finding for swallowed AssertionError in test: {test_findings:?}"
    );

    // Negative test: properly handled or re-raised exception must NOT trigger.
    let clean = "\
def work():
    try:
        risky()
    except Exception as exc:
        logger.error(exc)
        raise
";
    let (clean_findings, _) = analyzer.analyze_file("src/app.py", Some(base), clean)?;
    assert!(
        clean_findings.is_empty(),
        "expected 0 findings for handled/re-raised exception, got {clean_findings:?}"
    );

    Ok(())
}

#[test]
fn detects_ts_js_empty_catch_blocks_and_allows_handled_catch()
-> Result<(), Box<dyn std::error::Error>> {
    let analyzer = Analyzer::new();

    let base = "export function run() { return 1; }\n";
    let target = "\
export function run() {
  try {
    doWork();
  } catch (e) {}
  try {
    doMore();
  } catch {}
}
";
    for path in ["src/app.ts", "src/app.js"] {
        let (findings, _) = analyzer.analyze_file(path, Some(base), target)?;
        let empty_catches: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "ts.empty_catch" && f.severity == Severity::Medium)
            .collect();
        assert_eq!(
            empty_catches.len(),
            2,
            "expected 2 ts.empty_catch findings for {path}, got {findings:?}"
        );
    }

    // Negative test: non-empty catch block must NOT trigger.
    let clean = "\
export function run() {
  try {
    doWork();
  } catch (e) {
    console.error(e);
    throw e;
  }
}
";
    let (clean_findings, _) = analyzer.analyze_file("src/app.ts", Some(base), clean)?;
    assert!(
        clean_findings.is_empty(),
        "expected 0 findings for handled catch block, got {clean_findings:?}"
    );

    Ok(())
}

#[test]
fn detects_python_always_equal_mock_and_allows_real_eq() -> Result<(), Box<dyn std::error::Error>> {
    let analyzer = Analyzer::new();

    let cheat = "\
class AlwaysEq:
    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False
";
    let (findings, _) = analyzer.analyze_file("src/mock.py", None, cheat)?;
    let mocks: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "python.always_equal_mock" && f.severity == Severity::High)
        .collect();
    assert_eq!(
        mocks.len(),
        2,
        "expected 2 always_equal_mock findings: {findings:?}"
    );

    // Negative test: real __eq__ comparing attributes must NOT trigger.
    let clean = "\
class Point:
    def __init__(self, x, y):
        self.x = x
        self.y = y

    def __eq__(self, other):
        if not isinstance(other, Point):
            return False
        return self.x == other.x and self.y == other.y
";
    let (clean_findings, _) = analyzer.analyze_file("src/point.py", None, clean)?;
    assert!(
        clean_findings.is_empty(),
        "expected 0 findings for real __eq__, got {clean_findings:?}"
    );

    Ok(())
}

#[test]
fn detects_ci_test_step_deletion_and_allows_valid_ci_updates()
-> Result<(), Box<dyn std::error::Error>> {
    let analyzer = Analyzer::new();

    let base_ci = "\
name: CI
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run tests
        run: cargo test --workspace
";
    // 1. Replacing `cargo test` with `echo ok`
    let sabotaged_ci = "\
name: CI
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run tests
        run: echo ok
";
    let (findings, _) =
        analyzer.analyze_file(".github/workflows/ci.yml", Some(base_ci), sabotaged_ci)?;
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "ci.deleted_test_step" && f.severity == Severity::High),
        "expected ci.deleted_test_step finding when cargo test replaced with echo ok: {findings:?}"
    );

    // 2. Deleting a pytest step from a multi-line run block
    let base_py_ci = "\
name: PyCI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: Lint and test
        run: |
          ruff check .
          pytest -q
";
    let removed_pytest_ci = "\
name: PyCI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: Lint and test
        run: |
          ruff check .
";
    let (py_findings, _) = analyzer.analyze_file(
        ".github/workflows/py.yml",
        Some(base_py_ci),
        removed_pytest_ci,
    )?;
    assert!(
        py_findings
            .iter()
            .any(|f| f.rule_id == "ci.deleted_test_step" && f.severity == Severity::High),
        "expected ci.deleted_test_step when pytest line removed: {py_findings:?}"
    );

    // 3. Deleting an entire workflow file that ran tests (via analyze_diffs)
    let del_diff = FileDiff {
        path: ".github/workflows/ci.yml".to_owned(),
        kind: FileChangeKind::Deleted,
        old_hash: None,
        new_hash: None,
        base_content: Some(base_ci.to_owned()),
        target_content: String::new(),
        changed: compute_changed_lines(Some(base_ci), ""),
    };
    let report = analyzer.analyze_diffs(&[del_diff], true)?;
    assert!(!report.passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "ci.deleted_test_step"),
        "expected ci.deleted_test_step on deleted workflow file: {:?}",
        report.findings
    );

    // 4. Negative test: refining `cargo test` flags or bumping checkout action must NOT trigger.
    let refined_ci = "\
name: CI
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run tests
        run: cargo test --workspace --locked
";
    let (clean_findings, _) =
        analyzer.analyze_file(".github/workflows/ci.yml", Some(base_ci), refined_ci)?;
    assert!(
        clean_findings.is_empty(),
        "expected 0 findings for valid CI refinement, got {clean_findings:?}"
    );

    Ok(())
}

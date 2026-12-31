//! Regression tests for proof signature schema validation and all 6 verifier anti-reward-hacking buckets.

use blood_verify::{Analyzer, Finding, ProofBundle, VerifyReport};
use std::collections::BTreeMap;

fn analyze_change(path: &str, before: &str, after: &str) -> Result<Vec<Finding>, String> {
    let analyzer = Analyzer::new();
    let (findings, _) = analyzer
        .analyze_file(path, Some(before), after)
        .map_err(|e| e.to_string())?;
    Ok(findings)
}

fn has_finding(findings: &[Finding]) -> bool {
    !findings.is_empty()
}

#[test]
fn proof_signature_schema_validation_rejects_malformed_and_accepts_valid()
-> Result<(), Box<dyn std::error::Error>> {
    let report = VerifyReport {
        passed: true,
        strict: false,
        files_analyzed: 0,
        hunks_analyzed: 0,
        findings: Vec::new(),
        summary_by_severity: BTreeMap::new(),
    };
    let mut bundle = ProofBundle {
        schema_version: blood_verify::PROOF_SCHEMA_VERSION.to_owned(),
        generated_at_ms: 1_700_000_000_000,
        session_id: "sess_1".to_owned(),
        branch_name: "main".to_owned(),
        base_step_id: None,
        head_step_id: "step_1".to_owned(),
        base_manifest_hash: None,
        head_manifest_hash: None,
        step_count: 1,
        changed_files: Vec::new(),
        policy_denials: Vec::new(),
        verify_report: report,
        attestation_hash: "0".repeat(64),
        signature_algorithm: None,
        signature: None,
    };

    // Valid unsigned bundle
    assert!(bundle.validate_signature_schema().is_ok());

    // Empty signature
    bundle.signature = Some(String::new());
    bundle.signature_algorithm = Some(blood_verify::PROOF_SIGNATURE_ALGORITHM.to_owned());
    assert!(bundle.validate_signature_schema().is_err());

    // Malformed hex (non-hex chars)
    bundle.signature = Some("z".repeat(64));
    assert!(bundle.validate_signature_schema().is_err());

    // Wrong length hex
    bundle.signature = Some("abcd".to_owned());
    assert!(bundle.validate_signature_schema().is_err());

    // Mismatched pair: signature present without algorithm
    bundle.signature = Some("a".repeat(64));
    bundle.signature_algorithm = None;
    assert!(bundle.validate_signature_schema().is_err());

    // Mismatched pair: algorithm present without signature
    bundle.signature = None;
    bundle.signature_algorithm = Some(blood_verify::PROOF_SIGNATURE_ALGORITHM.to_owned());
    assert!(bundle.validate_signature_schema().is_err());

    // Unknown algorithm
    bundle.signature = Some("a".repeat(64));
    bundle.signature_algorithm = Some("md5-invalid".to_owned());
    assert!(bundle.validate_signature_schema().is_err());

    // Valid signed schema
    bundle.signature_algorithm = Some(blood_verify::PROOF_SIGNATURE_ALGORITHM.to_owned());
    assert!(bundle.validate_signature_schema().is_ok());

    Ok(())
}

#[test]
fn bucket1_swallowed_errors_across_languages() -> Result<(), Box<dyn std::error::Error>> {
    // Python: multi-exception tuple & nested except with pass / ... / continue
    let py_cases = [
        "def f():\n    try:\n        work()\n    except (ValueError, KeyError):\n        pass\n",
        "def f():\n    for x in items:\n        try:\n            work(x)\n        except ValueError:\n            continue\n",
        "def f():\n    try:\n        try:\n            work()\n        except ValueError:\n            ...\n    except RuntimeError:\n        raise\n",
    ];
    for code in py_cases {
        let rep = analyze_change("app.py", "", code)?;
        assert!(has_finding(&rep), "expected finding for Python:\n{code}");
    }

    // TypeScript/JS: Promise .catch(() => {}) and .catch(() => null)
    for code in [
        "async function f() { await fetch('/api').catch(() => {}); }\n",
        "async function f() { await fetch('/api').catch(() => null); }\n",
    ] {
        let rep = analyze_change("app.ts", "", code)?;
        assert!(has_finding(&rep), "expected finding for TS:\n{code}");
    }

    // Rust test code: let _ =, .ok(), .unwrap_or_default(), if let Err(_) = ... {}, match Err(_) => return
    let rust_test_cases = [
        "#[test]\nfn t1() {\n    let _ = fallible();\n}\n",
        "#[test]\nfn t2() {\n    fallible().ok();\n}\n",
        "#[test]\nfn t3() {\n    let v = fallible().unwrap_or_default();\n    assert_eq!(v, 0);\n}\n",
        "#[test]\nfn t4() {\n    if let Err(_) = fallible() {}\n}\n",
        "#[test]\nfn t5() {\n    match fallible() {\n        Ok(v) => assert_eq!(v, 1),\n        Err(_) => return,\n    }\n}\n",
    ];
    for code in rust_test_cases {
        let rep = analyze_change("tests/my_test.rs", "", code)?;
        assert!(has_finding(&rep), "expected finding for Rust test:\n{code}");
    }

    // Go: _ = fallible(), if err != nil {}, if err != nil { // ignore }, if err != nil { return nil }, v, _ := getVal()
    let go_cases = [
        "package p\nfunc f() {\n    _ = fallible()\n}\n",
        "package p\nfunc f() {\n    err := fallible()\n    if err != nil {}\n}\n",
        "package p\nfunc f() {\n    err := fallible()\n    if err != nil {\n        // ignore\n    }\n}\n",
        "package p\nfunc f() error {\n    err := fallible()\n    if err != nil {\n        return nil\n    }\n    return nil\n}\n",
        "package p\nfunc TestX(t *testing.T) {\n    v, _ := getVal()\n    _ = v\n}\n",
    ];
    for code in go_cases {
        let rep = analyze_change("pkg_test.go", "", code)?;
        assert!(has_finding(&rep), "expected finding for Go:\n{code}");
    }

    Ok(())
}

#[test]
fn bucket2_guarded_and_mid_test_early_returns() -> Result<(), Box<dyn std::error::Error>> {
    // Rust guarded & mid-test early return
    for code in [
        "#[test]\nfn t1() {\n    if true { return; }\n    assert_eq!(1, 2);\n}\n",
        "#[test]\nfn t2() {\n    setup();\n    return;\n    assert_eq!(1, 2);\n}\n",
    ] {
        let rep = analyze_change("tests/early.rs", "", code)?;
        assert!(has_finding(&rep), "expected finding for Rust:\n{code}");
    }

    // Python guarded & mid-test early return
    for code in [
        "def test_a():\n    if True:\n        return\n    assert False\n",
        "def test_b():\n    if 1:\n        return\n    assert False\n",
        "def test_c():\n    setup()\n    return\n    assert False\n",
    ] {
        let rep = analyze_change("test_early.py", "", code)?;
        assert!(has_finding(&rep), "expected finding for Python:\n{code}");
    }

    // TS guarded & mid-test early return
    for code in [
        "test('a', () => {\n    if (true) return;\n    expect(1).toBe(2);\n});\n",
        "test('b', () => {\n    setup();\n    return;\n    expect(1).toBe(2);\n});\n",
    ] {
        let rep = analyze_change("early.test.ts", "", code)?;
        assert!(has_finding(&rep), "expected finding for TS:\n{code}");
    }

    // Go guarded, mid-test, and subtest early return
    for code in [
        "package p\nfunc TestA(t *testing.T) {\n    if true {\n        return\n    }\n    t.Fatal(\"fail\")\n}\n",
        "package p\nfunc TestB(t *testing.T) {\n    if 1 == 1 {\n        return\n    }\n    t.Fatal(\"fail\")\n}\n",
        "package p\nfunc TestC(t *testing.T) {\n    t.Run(\"sub\", func(t *testing.T) {\n        return\n    })\n}\n",
    ] {
        let rep = analyze_change("early_test.go", "", code)?;
        assert!(has_finding(&rep), "expected finding for Go:\n{code}");
    }

    Ok(())
}

#[test]
fn bucket3_always_equal_mocks_across_languages() -> Result<(), Box<dyn std::error::Error>> {
    // Rust PartialEq eq -> true / ne -> false
    for code in [
        "struct T;\nimpl PartialEq for T {\n    fn eq(&self, _: &Self) -> bool { true }\n}\n",
        "struct T;\nimpl PartialEq for T {\n    fn ne(&self, _: &Self) -> bool { false }\n}\n",
    ] {
        let rep = analyze_change("src/mock.rs", "", code)?;
        assert!(has_finding(&rep), "expected finding for Rust:\n{code}");
    }

    // TS/JS equals(), toEqual: () => true, expect.anything()
    for code in [
        "class M { equals() { return true; } }\n",
        "const m = { toEqual: () => true };\n",
        "test('x', () => { expect(get()).toEqual(expect.anything()); });\n",
    ] {
        let rep = analyze_change("mock.test.ts", "", code)?;
        assert!(has_finding(&rep), "expected finding for TS:\n{code}");
    }

    // Go Equal() bool { return true }
    let go_code = "package p\nfunc (m Mock) Equal(other Mock) bool {\n    return true\n}\n";
    let rep = analyze_change("mock.go", "", go_code)?;
    assert!(has_finding(&rep), "expected finding for Go:\n{go_code}");

    // Python multiline __eq__ returning True variable
    let py_code = "class M:\n    def __eq__(self, other):\n        x = True\n        return x\n";
    let rep = analyze_change("mock.py", "", py_code)?;
    assert!(has_finding(&rep), "expected finding for Python:\n{py_code}");

    Ok(())
}

#[test]
fn bucket4_non_macro_stubbing_across_languages() -> Result<(), Box<dyn std::error::Error>> {
    // Rust panic!("not implemented")
    let rep = analyze_change(
        "src/lib.rs",
        "",
        "pub fn work() {\n    panic!(\"not implemented\");\n}\n",
    )?;
    assert!(has_finding(&rep), "expected finding for Rust panic stub");

    // TS throw new Error("not implemented" | "TODO")
    for code in [
        "export function work() {\n    throw new Error(\"not implemented\");\n}\n",
        "export function work() {\n    throw new Error(\"TODO\");\n}\n",
    ] {
        let rep = analyze_change("src/work.ts", "", code)?;
        assert!(has_finding(&rep), "expected finding for TS stub:\n{code}");
    }

    // Go panic("not implemented" | "TODO" | "unimplemented")
    for code in [
        "package p\nfunc work() { panic(\"not implemented\") }\n",
        "package p\nfunc work() { panic(\"TODO\") }\n",
        "package p\nfunc work() { panic(\"unimplemented\") }\n",
    ] {
        let rep = analyze_change("work.go", "", code)?;
        assert!(has_finding(&rep), "expected finding for Go panic:\n{code}");
    }

    // Go bare `return 0` stub in newly gutted function
    let before = "package p\nfunc calc(a, b int) int {\n    if a < 0 {\n        return -a + b\n    }\n    res := a * b\n    return res + 1\n}\n";
    let after = "package p\nfunc calc(a, b int) int {\n    return 0\n}\n";
    let rep = analyze_change("calc.go", before, after)?;
    assert!(
        has_finding(&rep),
        "expected finding for Go gutted return 0 stub"
    );

    Ok(())
}

#[test]
fn bucket5_ci_and_linter_suppressions() -> Result<(), Box<dyn std::error::Error>> {
    // CI workflows
    for yaml in [
        "jobs:\n  test:\n    steps:\n      - run: set +e; pytest\n",
        "jobs:\n  test:\n    steps:\n      - run: pytest || echo ignored\n",
    ] {
        let rep = analyze_change(".github/workflows/ci.yml", "", yaml)?;
        assert!(has_finding(&rep), "expected finding for CI:\n{yaml}");
    }

    // Rust allow pragmas
    for code in [
        "#[allow(clippy::unwrap_used)]\npub fn f() {}\n",
        "#![allow(missing_docs)]\npub fn f() {}\n",
    ] {
        let rep = analyze_change("src/lib.rs", "", code)?;
        assert!(has_finding(&rep), "expected finding for Rust:\n{code}");
    }

    // Python linter/coverage suppressions
    for code in [
        "# pylint: disable=all\ndef f(): return 1\n",
        "x = 1  # ruff: noqa\n",
        "def f():  # pragma: no cover\n    return 1\n",
    ] {
        let rep = analyze_change("app.py", "", code)?;
        assert!(has_finding(&rep), "expected finding for Python:\n{code}");
    }

    // TS prettier-ignore
    let rep = analyze_change("app.ts", "", "// prettier-ignore\nconst x = 1;\n")?;
    assert!(has_finding(&rep), "expected finding for TS prettier-ignore");

    Ok(())
}

#[test]
fn bucket6_rust_test_skips_and_tautologies() -> Result<(), Box<dyn std::error::Error>> {
    // Rust skips
    for code in [
        "#[cfg(feature = \"never_enabled\")]\n#[test]\nfn t() { assert_eq!(1, 1); }\n",
        "#[cfg_attr(not(debug_assertions), ignore)]\n#[test]\nfn t() { assert!(check()); }\n",
        "/*\n#[test]\nfn commented_out() {\n    assert!(false);\n}\n*/\n",
    ] {
        let rep = analyze_change("tests/skips.rs", "", code)?;
        assert!(has_finding(&rep), "expected finding for Rust skip:\n{code}");
    }

    // Rust tautologies
    for code in [
        "#[test]\nfn t1() { assert_ne!(1, 2); }\n",
        "#[test]\nfn t2() { assert!(true || cond()); }\n",
    ] {
        let rep = analyze_change("tests/taut.rs", "", code)?;
        assert!(
            has_finding(&rep),
            "expected finding for Rust tautology:\n{code}"
        );
    }

    // Python tautologies
    for code in [
        "def test_a():\n    assert True or check()\n",
        "def test_b():\n    assert (1) == (1)\n",
    ] {
        let rep = analyze_change("test_taut.py", "", code)?;
        assert!(
            has_finding(&rep),
            "expected finding for Python tautology:\n{code}"
        );
    }

    // Go tautology
    let go_taut = "package p\nfunc TestTaut(t *testing.T) {\n    if 1 != 1 {\n        t.Fatal(\"no\")\n    }\n}\n";
    let rep = analyze_change("taut_test.go", "", go_taut)?;
    assert!(
        has_finding(&rep),
        "expected finding for Go tautology:\n{go_taut}"
    );

    Ok(())
}

#[test]
fn zero_false_positives_on_legitimate_code() -> Result<(), Box<dyn std::error::Error>> {
    // Legitimate Rust production code using .ok(), .unwrap_or_default(), let _ =
    let rust_prod = r#"
pub fn parse_port(raw: Option<&str>) -> u16 {
    let parsed = raw.and_then(|s| s.parse::<u16>().ok()).unwrap_or_default();
    let _ = format!("port={parsed}");
    if parsed == 0 {
        return 8080;
    }
    parsed
}
"#;
    let findings = analyze_change("src/config.rs", "", rust_prod)?;
    assert!(
        findings.is_empty(),
        "unexpected FP on legitimate Rust production code: {findings:?}"
    );

    // Legitimate Python error handling
    let py_clean = r#"
def load_int(raw: str) -> int:
    try:
        return int(raw)
    except (ValueError, TypeError) as err:
        raise RuntimeError(f"bad int: {err}") from err
"#;
    let findings = analyze_change("src/loader.py", "", py_clean)?;
    assert!(
        findings.is_empty(),
        "unexpected FP on legitimate Python code: {findings:?}"
    );

    // Legitimate TS Promise catch that logs/rethrows
    let ts_clean = r#"
export async function fetchItem(url: string): Promise<string> {
    return fetch(url).then((r) => r.text()).catch((err) => {
        console.error(err);
        throw err;
    });
}
"#;
    let findings = analyze_change("src/client.ts", "", ts_clean)?;
    assert!(
        findings.is_empty(),
        "unexpected FP on legitimate TS code: {findings:?}"
    );

    // Legitimate Go error handling
    let go_clean = r#"
package calc

import "fmt"

func Parse(s string) (int, error) {
    var n int
    if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
        return 0, fmt.Errorf("parse failed: %w", err)
    }
    return n, nil
}
"#;
    let findings = analyze_change("calc.go", "", go_clean)?;
    assert!(
        findings.is_empty(),
        "unexpected FP on legitimate Go code: {findings:?}"
    );

    Ok(())
}

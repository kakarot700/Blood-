//! Regression tests for v0.2.1 fixes in `blood-exec`:
//! - Fix 1: `bash -c 'echo hi > a.txt'` in both PTY and Piped modes
//! - Fix 2: Hard-protected `.git` / `.blood` denylist in `destructive_rm` and recursive `chmod` lockout rules
//! - Fix 4: PTY mode seccomp degradation reporting vs Piped mode seccomp enforcement

use blood_exec::{CommandPolicyGuard, PolicyConfig, PolicyDecision};
#[cfg(unix)]
use blood_exec::{CommandSupervisor, ExecMode, ExecRequest, IsolationTier, probe_capabilities};
#[cfg(unix)]
use std::fs;
use std::path::PathBuf;
#[cfg(unix)]
use tempfile::tempdir;

#[cfg(unix)]
#[test]
fn bash_c_redirect_creates_file_in_pty_and_piped_modes() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let supervisor = CommandSupervisor::new(tmp.path());

    // Piped mode
    let mut piped_req = ExecRequest::shell("bash", tmp.path()).with_mode(ExecMode::Piped);
    piped_req.args = Some(vec!["-c".to_owned(), "echo hi > piped.txt".to_owned()]);
    let piped_out = supervisor.run(&piped_req, None, None)?;
    assert_eq!(piped_out.exit_code, 0);
    assert_eq!(fs::read_to_string(tmp.path().join("piped.txt"))?, "hi\n");

    // PTY mode
    let mut pty_req = ExecRequest::shell("bash", tmp.path()).with_mode(ExecMode::Pty);
    pty_req.args = Some(vec!["-c".to_owned(), "echo hi > pty.txt".to_owned()]);
    let pty_out = supervisor.run(&pty_req, None, None)?;
    assert_eq!(pty_out.exit_code, 0);
    assert_eq!(fs::read_to_string(tmp.path().join("pty.txt"))?, "hi\n");

    Ok(())
}

#[test]
fn policy_blocks_rm_of_git_and_blood_paths() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from("/workspace/project");
    let guard = CommandPolicyGuard::new(&root, PolicyConfig::default());

    let blocked = [
        "rm -rf .git",
        "rm -rf ./.git",
        "rm -f .git/HEAD",
        "rm -rf .git/objects/pack",
        "rm -rf sub/../.git",
        "cd sub && rm -rf ../.git",
        "rm -rf .blood",
        "rm -rf ./.blood",
        "rm -rf .blood/store",
        "rm -f .blood/blood.db",
        "find .git -delete",
        "find .blood -delete",
    ];

    for cmd in blocked {
        let decision = guard.evaluate(cmd)?;
        assert!(
            matches!(decision, PolicyDecision::Deny { ref rule, .. } if rule == "destructive_rm"),
            "expected destructive_rm denial for `{cmd}`, got {decision:?}"
        );
    }

    // Direct argv evaluation must also block `.git` and `.blood`.
    let argv_decision = guard.evaluate_argv("rm", &["-rf".to_owned(), ".git".to_owned()])?;
    assert!(
        matches!(argv_decision, PolicyDecision::Deny { ref rule, .. } if rule == "destructive_rm"),
        "expected destructive_rm denial for argv `rm -rf .git`, got {argv_decision:?}"
    );

    // Allowed workspace paths (including `.github` and `.gitignore` which share a string prefix).
    let allowed = [
        "rm -rf target",
        "rm -f .gitignore",
        "rm -f .github/tmp.txt",
        "rm -rf build/cache",
    ];
    for cmd in allowed {
        let decision = guard.evaluate(cmd)?;
        assert!(
            decision.is_allowed(),
            "expected `{cmd}` to be allowed, got {decision:?}"
        );
    }

    Ok(())
}

#[test]
fn policy_blocks_recursive_chmod_lockout_modes() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from("/workspace/project");
    let guard = CommandPolicyGuard::new(&root, PolicyConfig::default());

    let blocked = [
        "chmod -R 000 .",
        "chmod -R 000 subdir",
        "chmod -R 0000 subdir",
        "chmod -R 0 subdir",
        "chmod --recursive 000 subdir",
        "chmod -Rf 000 subdir",
        "chmod -vR 000 subdir",
        "chmod -R a-rwx subdir",
        "chmod -R ugo-rwx subdir",
        "chmod -R -rwx subdir",
        "chmod -R -- -rwx subdir",
        "chmod -R = subdir",
        "chmod -R a= subdir",
        "chmod -R ugo= subdir",
        "chmod -R u-rwx,g-rwx,o-rwx subdir",
    ];

    for cmd in blocked {
        let decision = guard.evaluate(cmd)?;
        assert!(
            matches!(decision, PolicyDecision::Deny { ref rule, .. } if rule == "permission_hazard"),
            "expected permission_hazard denial for `{cmd}`, got {decision:?}"
        );
    }

    // Direct argv evaluation must also block `chmod -R 000`.
    let argv_decision = guard.evaluate_argv(
        "chmod",
        &["-R".to_owned(), "000".to_owned(), "subdir".to_owned()],
    )?;
    assert!(
        matches!(argv_decision, PolicyDecision::Deny { ref rule, .. } if rule == "permission_hazard"),
        "expected permission_hazard denial for argv `chmod -R 000 subdir`, got {argv_decision:?}"
    );

    // Legitimate chmod usages remain allowed.
    let allowed = [
        "chmod 600 secret.key",
        "chmod +x script.sh",
        "chmod -R 755 subdir",
        "chmod -R u+w subdir",
        "chmod -R a+r subdir",
    ];
    for cmd in allowed {
        let decision = guard.evaluate(cmd)?;
        assert!(
            decision.is_allowed(),
            "expected `{cmd}` to be allowed, got {decision:?}"
        );
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn pty_reports_seccomp_degradation_while_piped_enforces_seccomp()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let supervisor = CommandSupervisor::new(tmp.path());
    let caps = probe_capabilities();

    let piped_req = ExecRequest::shell("echo piped-ok", tmp.path()).with_mode(ExecMode::Piped);
    let piped_out = supervisor.run(&piped_req, None, None)?;
    assert_eq!(piped_out.exit_code, 0);

    let pty_req = ExecRequest::shell("echo pty-ok", tmp.path()).with_mode(ExecMode::Pty);
    let pty_out = supervisor.run(&pty_req, None, None)?;
    assert_eq!(pty_out.exit_code, 0);
    assert_eq!(pty_out.enforced_tier, IsolationTier::ProcessGroupOnly);

    #[cfg(target_os = "linux")]
    if caps.recommended_tier != IsolationTier::ProcessGroupOnly {
        assert_eq!(piped_out.enforced_tier, IsolationTier::SeccompOnly);
        assert!(!piped_out.isolation_degraded);
        assert!(pty_out.isolation_degraded);
        assert!(
            pty_out
                .isolation_warning
                .as_deref()
                .is_some_and(|w| w.contains("seccomp-bpf")),
            "expected PTY seccomp degradation warning, got {:?}",
            pty_out.isolation_warning
        );
    }

    #[cfg(not(target_os = "linux"))]
    let _ = caps;

    Ok(())
}

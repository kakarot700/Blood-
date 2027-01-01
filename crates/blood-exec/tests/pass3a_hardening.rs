//! Hardening Pass 3A tests for `blood-exec`:
//! - `SeccompProfile` (`Agent`, `Strict`, `Off`) BPF compilation including `ENOSYS` for `io_uring_setup`
//! - Interactive PTY stdin forwarding and dynamic resize channel
//! - Partial captured output preservation on cancellation (`ExecError::Cancelled`)

#![cfg(unix)]

#[cfg(target_os = "linux")]
use blood_exec::SeccompProfile;
use blood_exec::{CommandSupervisor, ExecError, ExecMode, ExecRequest, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;
use tempfile::tempdir;

#[cfg(target_os = "linux")]
#[test]
fn seccomp_profiles_compile_expected_filter_counts() -> Result<()> {
    let off = blood_exec::build_seccomp_filters(SeccompProfile::Off)?;
    assert!(off.is_empty());

    let agent = blood_exec::build_seccomp_filters(SeccompProfile::Agent)?;
    assert_eq!(
        agent.len(),
        2,
        "Agent profile should compile EPERM + ENOSYS(io_uring) filters"
    );

    let strict = blood_exec::build_seccomp_filters(SeccompProfile::Strict)?;
    assert_eq!(
        strict.len(),
        2,
        "Strict profile should compile EPERM + ENOSYS(io_uring) filters"
    );
    Ok(())
}

#[test]
fn pty_forwards_stdin_and_handles_dynamic_resize() -> Result<()> {
    let dir = tempdir()?;
    let supervisor = CommandSupervisor::new(dir.path()).with_policy_guard(None);

    let (stdin_tx, stdin_rx) = mpsc::channel::<Vec<u8>>();
    let (resize_tx, resize_rx) = mpsc::channel::<(u16, u16)>();

    let mut req = ExecRequest::shell("read line; echo \"GOT:$line\"", dir.path())
        .with_mode(ExecMode::Pty)
        .with_timeout_ms(5_000);
    req.stdin_rx = Some(Arc::new(Mutex::new(Some(stdin_rx))));
    req.pty_resize_rx = Some(Arc::new(Mutex::new(Some(resize_rx))));

    let feeder = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        let _ = resize_tx.send((40, 140));
        let _ = stdin_tx.send(b"hello-pty-input\n".to_vec());
    });

    let outcome = supervisor.run(&req, None, None)?;
    let _ = feeder.join();

    assert_eq!(outcome.exit_code, 0);
    assert!(
        outcome.output.contains("GOT:hello-pty-input"),
        "expected forwarded stdin in PTY output, got: {:?}",
        outcome.output
    );
    Ok(())
}

#[test]
fn cancellation_preserves_partial_captured_output() -> Result<()> {
    let dir = tempdir()?;
    let supervisor = CommandSupervisor::new(dir.path()).with_policy_guard(None);

    let cancel = Arc::new(AtomicBool::new(false));
    let partial = Arc::new(Mutex::new(Vec::<u8>::new()));

    let mut req = ExecRequest::shell("echo PARTIAL_BEFORE_CANCEL; sleep 10", dir.path())
        .with_mode(ExecMode::Piped)
        .with_timeout_ms(10_000);
    req.cancel_flag = Some(Arc::clone(&cancel));
    req.partial_output = Some(Arc::clone(&partial));

    let cancel_clone = Arc::clone(&cancel);
    let trigger = thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        cancel_clone.store(true, Ordering::SeqCst);
    });

    let res = supervisor.run(&req, None, None);
    let _ = trigger.join();

    assert!(
        matches!(res, Err(ExecError::Cancelled)),
        "expected Err(ExecError::Cancelled), got: {res:?}"
    );
    let captured = partial
        .lock()
        .map(|g| String::from_utf8_lossy(&g).into_owned())
        .unwrap_or_default();
    assert!(
        captured.contains("PARTIAL_BEFORE_CANCEL"),
        "expected partial output to be preserved on cancellation, got: {captured:?}"
    );
    Ok(())
}

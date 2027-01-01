//! `portable-pty` and piped process execution supervisor with policy pre-check,
//! Phantom Secret `StreamOutputMask` redaction, `PR_SET_PDEATHSIG`, and guaranteed
//! process-group (`PGID`) `SIGTERM` -> grace -> `SIGKILL` cleanup.

use crate::breaker::{CircuitBreakerState, current_time_ms};
use crate::error::{ExecError, Result};
use crate::isolation::{IsolationTier, SeccompProfile, probe_capabilities};
use crate::policy::{CommandPolicyGuard, PolicyConfig};
use blood_core::{Step, StepKind};
use blood_proxy::{PhantomVault, StreamOutputMask};
use blood_store::BloodStore;
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use nix::sys::signal::{Signal, killpg};
#[cfg(unix)]
use nix::sys::wait::{WaitPidFlag, waitpid};
#[cfg(unix)]
use nix::unistd::Pid;

/// Maximum captured stdout/stderr bytes per command (10 MiB) to bound memory usage.
pub const MAX_CAPTURED_OUTPUT_BYTES: usize = 10 * 1024 * 1024;

/// Shared one-shot takeable stdin receiver for PTY input forwarding.
pub type PtyStdinReceiver = Arc<Mutex<Option<mpsc::Receiver<Vec<u8>>>>>;

/// Shared one-shot takeable `(rows, cols)` resize receiver for PTY window updates.
pub type PtyResizeReceiver = Arc<Mutex<Option<mpsc::Receiver<(u16, u16)>>>>;

/// Execution transport mode for the supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecMode {
    /// Allocate a real pseudo-terminal via `portable-pty`.
    #[default]
    Pty,
    /// Use piped stdout/stderr with `setpgid` + `PR_SET_PDEATHSIG` pre-exec hooks.
    Piped,
}

/// Specification for a single supervised command execution.
#[derive(Debug, Clone)]
pub struct ExecRequest {
    /// Shell command string (executed via `sh -c <command>`) or program name if `args` is `Some`.
    pub command: String,
    /// If `Some`, executes `command` directly with these arguments instead of invoking `sh -c`.
    pub args: Option<Vec<String>>,
    /// Working directory for the child process.
    pub cwd: PathBuf,
    /// Execution mode (`Pty` or `Piped`).
    pub mode: ExecMode,
    /// Optional timeout in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Grace period between `SIGTERM` and `SIGKILL` during process-group teardown.
    pub kill_grace_ms: u64,
    /// Environment variables to inject into the child process (e.g. proxy + Phantom Vault tokens).
    pub env: BTreeMap<String, String>,
    /// Environment variable keys to scrub from the inherited environment before injection.
    pub scrub_env_keys: Vec<String>,
    /// Whether to clear the entire inherited environment except safe defaults (`PATH`, `HOME`, `TERM`).
    pub clear_inherited_env: bool,
    /// PTY terminal dimensions (used in `ExecMode::Pty`).
    pub pty_rows: u16,
    pub pty_cols: u16,
    /// Whether to apply `seccomp-bpf` filter in `ExecMode::Piped` on Linux.
    pub apply_seccomp: bool,
    /// Configurable seccomp-bpf syscall filtering profile (`Agent` default, `Strict`, or `Off`).
    pub seccomp_profile: SeccompProfile,
    /// When `true` (or when `seccomp_profile == SeccompProfile::Strict`), fail closed with
    /// [`ExecError::Isolation`] if `seccomp-bpf` cannot be enforced instead of degrading.
    pub strict_isolation: bool,
    /// When `true`, writes masked output chunks live to `stdout` as they arrive.
    pub stream_stdout: bool,
    /// When `true` in `ExecMode::Pty`, forwards parent `stdin` (or `stdin_rx`) to the PTY master.
    pub forward_stdin: bool,
    /// Optional programmatic stdin channel for PTY input forwarding (primarily for testing or
    /// embedded harnesses). When `Some`, takes precedence over reading `std::io::stdin()`.
    pub stdin_rx: Option<PtyStdinReceiver>,
    /// Optional PTY resize channel receiving `(rows, cols)` updates (e.g. from `SIGWINCH`).
    pub pty_resize_rx: Option<PtyResizeReceiver>,
    /// Optional cancellation signal that triggers immediate process-group teardown.
    pub cancel_flag: Option<Arc<AtomicBool>>,
    /// Optional sink populated with partial masked output if execution is cancelled or times out.
    pub partial_output: Option<Arc<Mutex<Vec<u8>>>>,
}

impl ExecRequest {
    /// Creates a shell command request (`sh -c <script>`) rooted at `cwd` in PTY mode.
    #[must_use]
    pub fn shell(script: impl Into<String>, cwd: impl Into<PathBuf>) -> Self {
        Self {
            command: script.into(),
            args: None,
            cwd: cwd.into(),
            mode: ExecMode::Pty,
            timeout_ms: Some(60_000),
            kill_grace_ms: 250,
            env: BTreeMap::new(),
            scrub_env_keys: Vec::new(),
            clear_inherited_env: false,
            pty_rows: 24,
            pty_cols: 120,
            apply_seccomp: cfg!(target_os = "linux"),
            seccomp_profile: SeccompProfile::Agent,
            strict_isolation: false,
            stream_stdout: false,
            forward_stdin: false,
            stdin_rx: None,
            pty_resize_rx: None,
            cancel_flag: None,
            partial_output: None,
        }
    }

    /// Injects proxy environment variables and Phantom Vault tokens into this request,
    /// while scrubbing the corresponding real secret env keys if present.
    #[must_use]
    pub fn with_vault(mut self, vault: &PhantomVault) -> Self {
        for (key, phantom_token) in vault.phantom_env_vars() {
            self.scrub_env_keys.push(key.clone());
            self.env.insert(key, phantom_token);
        }
        self
    }

    /// Inserts an environment variable for the child process.
    #[must_use]
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Sets the timeout in milliseconds.
    #[must_use]
    pub const fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }

    /// Sets the execution mode (`Pty` or `Piped`).
    #[must_use]
    pub const fn with_mode(mut self, mode: ExecMode) -> Self {
        self.mode = mode;
        self
    }

    /// Enables or disables strict fail-closed isolation enforcement.
    #[must_use]
    pub const fn with_strict_isolation(mut self, strict: bool) -> Self {
        self.strict_isolation = strict;
        self
    }
}

/// Outcome of evaluating seccomp-bpf installation against host probed capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeccompEnforcementOutcome {
    pub probed_tier: IsolationTier,
    pub enforced_tier: IsolationTier,
    pub degraded: bool,
    pub warning: Option<String>,
}

/// Evaluates whether seccomp-bpf installation succeeded, degraded gracefully, or must fail closed.
///
/// Never reports `SeccompOnly` when filter installation failed. When `strict` is `true`, any
/// installation failure returns `Err(ExecError::Isolation(...))`.
pub fn evaluate_seccomp_install_result(
    probed_tier: IsolationTier,
    requested_tier: IsolationTier,
    strict: bool,
    install_error: Option<&str>,
) -> Result<SeccompEnforcementOutcome> {
    match install_error {
        None => Ok(SeccompEnforcementOutcome {
            probed_tier,
            enforced_tier: requested_tier,
            degraded: false,
            warning: None,
        }),
        Some(reason) => {
            if strict {
                Err(ExecError::Isolation(format!(
                    "strict isolation requested but seccomp-bpf filter installation failed: {reason}"
                )))
            } else {
                Ok(SeccompEnforcementOutcome {
                    probed_tier,
                    enforced_tier: IsolationTier::ProcessGroupOnly,
                    degraded: true,
                    warning: Some(format!(
                        "seccomp-bpf filter installation failed ({reason}); degraded from {requested_tier} to {}",
                        IsolationTier::ProcessGroupOnly
                    )),
                })
            }
        }
    }
}

/// Captured outcome of a supervised command execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecOutcome {
    pub command: String,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub output: String,
    /// Actual enforced isolation tier (alias of `enforced_tier` for compatibility).
    pub isolation_tier: IsolationTier,
    /// Host kernel capability tier reported by [`probe_capabilities`].
    pub probed_tier: IsolationTier,
    /// Actual isolation tier enforced for this child execution.
    pub enforced_tier: IsolationTier,
    /// `true` when isolation degraded below the requested tier (e.g. seccomp install failed).
    pub isolation_degraded: bool,
    /// Diagnostic warning when isolation degraded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolation_warning: Option<String>,
    pub pgid: Option<u32>,
    pub step_id: Option<String>,
}

/// Supervised command runner combining AST policy guard, circuit breakers,
/// streaming secret redaction, PGID teardown, and optional `BloodStore` recording.
pub struct CommandSupervisor {
    policy_guard: Option<CommandPolicyGuard>,
    output_mask: Option<StreamOutputMask>,
    isolation_tier: IsolationTier,
}

impl CommandSupervisor {
    /// Creates a new supervisor with default AST policy rooted at `workspace_root`.
    #[must_use]
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        let caps = probe_capabilities();
        Self {
            policy_guard: Some(CommandPolicyGuard::new(
                workspace_root,
                PolicyConfig::default(),
            )),
            output_mask: None,
            isolation_tier: caps.recommended_tier,
        }
    }

    /// Replaces the AST command policy guard (`None` disables policy pre-check).
    #[must_use]
    pub fn with_policy_guard(mut self, guard: Option<CommandPolicyGuard>) -> Self {
        self.policy_guard = guard;
        self
    }

    /// Attaches a streaming `StreamOutputMask` so real secrets never appear in captured output
    /// or recorded `blood-store` steps.
    #[must_use]
    pub fn with_output_mask(mut self, mask: StreamOutputMask) -> Self {
        self.output_mask = Some(mask);
        self
    }

    /// Builds and attaches a `StreamOutputMask` from a `PhantomVault`.
    pub fn with_vault_mask(mut self, vault: &PhantomVault) -> Result<Self> {
        self.output_mask = Some(vault.build_output_mask()?);
        Ok(self)
    }

    /// Returns the detected host isolation tier.
    #[must_use]
    pub const fn isolation_tier(&self) -> IsolationTier {
        self.isolation_tier
    }

    /// Runs `request` with optional circuit-breaker tracking and optional `BloodStore` step recording.
    pub fn run(
        &self,
        request: &ExecRequest,
        breaker: Option<&mut CircuitBreakerState>,
        store: Option<&mut BloodStore>,
    ) -> Result<ExecOutcome> {
        let display_cmd = format_display_command(request);

        // 1. Policy pre-check before spawn (both shell commands and direct argv).
        if let Some(guard) = &self.policy_guard {
            let decision = match &request.args {
                None => guard.evaluate(&request.command)?,
                Some(args) => guard.evaluate_argv(&request.command, args)?,
            };
            if let Err(err) = decision.into_result() {
                if let (
                    Some(s),
                    ExecError::PolicyDenied {
                        rule,
                        command,
                        reason,
                    },
                ) = (store, &err)
                {
                    let meta = serde_json::json!({
                        "policy_denied": true,
                        "rule": rule,
                        "command": command,
                        "reason": reason,
                    })
                    .to_string();
                    let _ = s.record_step(
                        StepKind::PolicyDenial,
                        &format!("DENIED [{rule}]: {command}"),
                        None,
                        Some(&meta),
                    );
                }
                return Err(err);
            }
        }

        // 2. Circuit-breaker pre-check before spawn (check monotonic wall-time too).
        if let Some(cb) = breaker {
            cb.check_wall_time_monotonic()?;
            cb.record_command(&display_cmd, current_time_ms())?;
        }

        // 3. Execute in PTY or Piped mode with guaranteed PGID teardown.
        let started = Instant::now();
        let probed_tier = self.isolation_tier;
        let (exit_code, raw_masked_output, pgid, enforcement) = match request.mode {
            ExecMode::Pty => {
                if request.strict_isolation {
                    return Err(ExecError::Isolation(
                        "strict isolation requested but PTY mode cannot enforce seccomp-bpf; use piped mode"
                            .to_owned(),
                    ));
                }
                let (code, out, pgid) = self.run_pty(request, started)?;
                // PTY mode does not install seccomp-bpf or namespaces.
                let dropped_seccomp = cfg!(target_os = "linux")
                    && request.apply_seccomp
                    && request.seccomp_profile != SeccompProfile::Off
                    && probed_tier != IsolationTier::ProcessGroupOnly;
                let outcome = SeccompEnforcementOutcome {
                    probed_tier,
                    enforced_tier: IsolationTier::ProcessGroupOnly,
                    degraded: dropped_seccomp,
                    warning: dropped_seccomp.then(|| {
                        format!(
                            "PTY mode does not enforce seccomp-bpf; degraded from {probed_tier} to {} (use piped mode for seccomp enforcement)",
                            IsolationTier::ProcessGroupOnly
                        )
                    }),
                };
                (code, out, pgid, outcome)
            }
            ExecMode::Piped => self.run_piped(request, started, probed_tier)?,
        };
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        // 4. Optional `StepKind::ExecCommand` recording in `blood-store`.
        let step_id = match store {
            Some(s) => {
                let step =
                    record_exec_step(s, &display_cmd, exit_code, duration_ms, &raw_masked_output)?;
                Some(step.id.to_string())
            }
            None => None,
        };

        Ok(ExecOutcome {
            command: display_cmd,
            exit_code,
            duration_ms,
            output: raw_masked_output,
            isolation_tier: enforcement.enforced_tier,
            probed_tier: enforcement.probed_tier,
            enforced_tier: enforcement.enforced_tier,
            isolation_degraded: enforcement.degraded,
            isolation_warning: enforcement.warning,
            pgid,
            step_id,
        })
    }

    fn run_pty(
        &self,
        request: &ExecRequest,
        started: Instant,
    ) -> Result<(i32, String, Option<u32>)> {
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: request.pty_rows,
                cols: request.pty_cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| ExecError::Pty(format!("failed to open pty: {e}")))?;

        let mut cmd = build_pty_command(request);
        cmd.cwd(&request.cwd);

        let mut child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| ExecError::Pty(format!("failed to spawn command in pty: {e}")))?;
        // Drop slave in parent immediately so master receives EOF/EIO when child group exits.
        drop(pair.slave);

        let child_pid = child.process_id();
        let mut pgid_guard =
            ProcessGroupGuard::new(child_pid, Duration::from_millis(request.kill_grace_ms));

        let reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| ExecError::Pty(format!("failed to clone pty reader: {e}")))?;
        let mask_clone = self.output_mask.clone();
        let stream_stdout = request.stream_stdout;
        let reader_handle =
            thread::spawn(move || read_all_masked(reader, mask_clone, stream_stdout));

        // Optional stdin forwarding into the PTY master (interactive mode or test channel).
        let stop_stdin = Arc::new(AtomicBool::new(false));
        let mut custom_stdin_handle: Option<thread::JoinHandle<()>> = None;
        if (request.forward_stdin || request.stdin_rx.is_some())
            && let Ok(mut writer) = pair.master.take_writer()
        {
            let custom_rx = request
                .stdin_rx
                .as_ref()
                .and_then(|arc| arc.lock().ok().and_then(|mut g| g.take()));
            let stop_flag = Arc::clone(&stop_stdin);
            if let Some(rx) = custom_rx {
                custom_stdin_handle = Some(thread::spawn(move || {
                    while !stop_flag.load(Ordering::Relaxed) {
                        match rx.recv_timeout(Duration::from_millis(25)) {
                            Ok(bytes) => {
                                if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                                    break;
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                }));
            } else {
                thread::spawn(move || {
                    let mut stdin = std::io::stdin();
                    let mut buf = [0u8; 1024];
                    while !stop_flag.load(Ordering::Relaxed) {
                        match stdin.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if writer.write_all(&buf[..n]).is_err() || writer.flush().is_err() {
                                    break;
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                });
            }
        }

        let resize_rx = request
            .pty_resize_rx
            .as_ref()
            .and_then(|arc| arc.lock().ok().and_then(|mut g| g.take()));

        let timeout = request.timeout_ms.map(Duration::from_millis);
        let grace = Duration::from_millis(request.kill_grace_ms);

        let wait_result = loop {
            if let Some(ref rx) = resize_rx {
                while let Ok((rows, cols)) = rx.try_recv() {
                    let _ = pair.master.resize(PtySize {
                        rows,
                        cols,
                        pixel_width: 0,
                        pixel_height: 0,
                    });
                }
            }

            if let Some(status) = child
                .try_wait()
                .map_err(|e| ExecError::Pty(format!("failed to poll pty child: {e}")))?
            {
                break Ok(status);
            }

            if request
                .cancel_flag
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Relaxed))
            {
                terminate_process_group(child_pid, grace);
                let _ = child.kill();
                let _ = child.wait();
                break Err(ExecError::Cancelled);
            }

            if let Some(limit) = timeout
                && started.elapsed() >= limit
            {
                let timeout_ms = request.timeout_ms.unwrap_or(0);
                terminate_process_group(child_pid, grace);
                let _ = child.kill();
                let _ = child.wait();
                break Err(ExecError::Timeout(timeout_ms));
            }

            thread::sleep(Duration::from_millis(15));
        };

        // Clean up any stray background descendants left in the PTY process group.
        stop_stdin.store(true, Ordering::Relaxed);
        if wait_result.is_ok() {
            terminate_process_group(child_pid, grace);
        }
        pgid_guard.disarm();
        drop(pair.master);
        if let Some(handle) = custom_stdin_handle {
            let _ = handle.join();
        }

        let exit_status = match wait_result {
            Ok(status) => status,
            Err(err) => {
                if let Ok(bytes) = reader_handle.join()
                    && let Some(sink) = &request.partial_output
                    && let Ok(mut guard) = sink.lock()
                {
                    guard.extend_from_slice(&bytes);
                }
                return Err(err);
            }
        };

        let output_bytes = reader_handle
            .join()
            .map_err(|_| ExecError::Pty("pty output reader thread panicked".to_owned()))?;
        let output = String::from_utf8_lossy(&output_bytes).into_owned();
        let exit_code = i32::try_from(exit_status.exit_code()).unwrap_or(1);

        Ok((exit_code, output, child_pid))
    }

    fn run_piped(
        &self,
        request: &ExecRequest,
        started: Instant,
        probed_tier: IsolationTier,
    ) -> Result<(i32, String, Option<u32>, SeccompEnforcementOutcome)> {
        let mut cmd = build_std_command(request);
        cmd.current_dir(&request.cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let strict_mode =
            request.strict_isolation || request.seccomp_profile == SeccompProfile::Strict;

        #[cfg(unix)]
        let (requested_tier, mut seccomp_status_rx) = configure_unix_child_hooks(
            &mut cmd,
            request.apply_seccomp,
            request.seccomp_profile,
            strict_mode,
        )?;
        #[cfg(not(unix))]
        let (requested_tier, mut seccomp_status_rx): (
            IsolationTier,
            Option<std::io::PipeReader>,
        ) = {
            if strict_mode {
                return Err(ExecError::Isolation(
                    "strict isolation requested but seccomp-bpf is only supported on Linux"
                        .to_owned(),
                ));
            }
            (IsolationTier::ProcessGroupOnly, None)
        };

        let spawn_result = cmd.spawn();
        // Drop `cmd` immediately so the parent's copy of the status pipe write-end (owned by the
        // `pre_exec` closure) is closed before we read from `seccomp_status_rx`.
        drop(cmd);

        let mut seccomp_err_code = Vec::new();
        if let Some(ref mut rx) = seccomp_status_rx {
            let _ = rx.read_to_end(&mut seccomp_err_code);
        }

        let seccomp_failure_reason: Option<&str> = match seccomp_err_code.first().copied() {
            Some(b'S') => Some("seccomp-bpf apply_filter failed in child (strict fail-closed)"),
            Some(b'E') => Some("seccomp-bpf apply_filter failed in child"),
            _ => None,
        };

        let mut child = match spawn_result {
            Ok(c) => c,
            Err(io_err) => {
                if let Some(reason) = seccomp_failure_reason {
                    return Err(ExecError::Isolation(format!(
                        "strict isolation requested but seccomp-bpf filter installation failed: {reason} ({io_err})"
                    )));
                }
                return Err(ExecError::Io(io_err));
            }
        };

        let enforcement = evaluate_seccomp_install_result(
            probed_tier,
            requested_tier,
            strict_mode,
            seccomp_failure_reason,
        )?;
        let child_pid = Some(child.id());
        let mut pgid_guard =
            ProcessGroupGuard::new(child_pid, Duration::from_millis(request.kill_grace_ms));

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let mask_out = self.output_mask.clone();
        let mask_err = self.output_mask.clone();
        let stream_stdout = request.stream_stdout;

        let out_handle =
            stdout.map(|r| thread::spawn(move || read_all_masked(r, mask_out, stream_stdout)));
        let err_handle = stderr.map(|r| thread::spawn(move || read_all_masked(r, mask_err, false)));

        let timeout = request.timeout_ms.map(Duration::from_millis);
        let grace = Duration::from_millis(request.kill_grace_ms);

        let wait_result = loop {
            if let Some(status) = child.try_wait()? {
                break Ok(status);
            }

            if request
                .cancel_flag
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Relaxed))
            {
                terminate_process_group(child_pid, grace);
                let _ = child.kill();
                let _ = child.wait();
                pgid_guard.disarm();
                break Err(ExecError::Cancelled);
            }

            if let Some(limit) = timeout
                && started.elapsed() >= limit
            {
                let timeout_ms = request.timeout_ms.unwrap_or(0);
                terminate_process_group(child_pid, grace);
                let _ = child.kill();
                let _ = child.wait();
                pgid_guard.disarm();
                break Err(ExecError::Timeout(timeout_ms));
            }

            thread::sleep(Duration::from_millis(15));
        };

        if wait_result.is_ok() {
            terminate_process_group(child_pid, grace);
        }
        pgid_guard.disarm();

        let mut combined = Vec::new();
        if let Some(h) = out_handle
            && let Ok(bytes) = h.join()
        {
            combined.extend_from_slice(&bytes);
        }
        if let Some(h) = err_handle
            && let Ok(bytes) = h.join()
        {
            combined.extend_from_slice(&bytes);
        }

        let exit_status = match wait_result {
            Ok(status) => status,
            Err(err) => {
                if let Some(sink) = &request.partial_output
                    && let Ok(mut guard) = sink.lock()
                {
                    guard.extend_from_slice(&combined);
                }
                return Err(err);
            }
        };

        let output = String::from_utf8_lossy(&combined).into_owned();
        let exit_code = exit_status.code().unwrap_or(1);

        Ok((exit_code, output, child_pid, enforcement))
    }
}

fn is_safe_inherited_env_key(key: &str) -> bool {
    #[cfg(windows)]
    {
        let upper = key.to_ascii_uppercase();
        matches!(
            upper.as_str(),
            "PATH"
                | "HOME"
                | "USERPROFILE"
                | "TERM"
                | "COLORTERM"
                | "LANG"
                | "TMPDIR"
                | "TEMP"
                | "TMP"
                | "SHELL"
                | "SYSTEMROOT"
                | "COMSPEC"
                | "WINDIR"
                | "PATHEXT"
                | "SYSTEMDRIVE"
        ) || upper.starts_with("LC_")
            || upper.starts_with("XDG_")
    }
    #[cfg(not(windows))]
    {
        matches!(
            key,
            "PATH" | "HOME" | "TERM" | "COLORTERM" | "LANG" | "TMPDIR" | "SHELL"
        ) || key.starts_with("LC_")
            || key.starts_with("XDG_")
    }
}

fn build_pty_command(request: &ExecRequest) -> CommandBuilder {
    let mut cmd = match &request.args {
        Some(args) => {
            let mut b = CommandBuilder::new(&request.command);
            b.args(args);
            b
        }
        None => {
            let mut b = CommandBuilder::new("sh");
            b.args(["-c", &request.command]);
            b
        }
    };

    let mut has_term = false;
    if request.clear_inherited_env {
        cmd.env_clear();
        for (k, v) in std::env::vars() {
            if is_safe_inherited_env_key(&k) {
                if k == "TERM" && !v.is_empty() {
                    has_term = true;
                }
                cmd.env(k, v);
            }
        }
    } else if std::env::var("TERM").is_ok_and(|v| !v.is_empty()) {
        has_term = true;
    }

    for key in &request.scrub_env_keys {
        if key == "TERM" {
            has_term = false;
        }
        cmd.env_remove(key);
    }
    if !has_term && !request.env.contains_key("TERM") {
        cmd.env("TERM", "xterm-256color");
    }
    for (k, v) in &request.env {
        cmd.env(k, v);
    }
    cmd
}

fn build_std_command(request: &ExecRequest) -> Command {
    let mut cmd = match &request.args {
        Some(args) => {
            let mut c = Command::new(&request.command);
            c.args(args);
            c
        }
        None => {
            let mut c = Command::new("sh");
            c.args(["-c", &request.command]);
            c
        }
    };

    if request.clear_inherited_env {
        cmd.env_clear();
        for (k, v) in std::env::vars() {
            if is_safe_inherited_env_key(&k) {
                cmd.env(k, v);
            }
        }
    }
    for key in &request.scrub_env_keys {
        cmd.env_remove(key);
    }
    for (k, v) in &request.env {
        cmd.env(k, v);
    }
    cmd
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn configure_unix_child_hooks(
    cmd: &mut Command,
    apply_seccomp: bool,
    seccomp_profile: SeccompProfile,
    strict_mode: bool,
) -> Result<(IsolationTier, Option<std::io::PipeReader>)> {
    use std::os::unix::process::CommandExt;

    #[cfg(target_os = "linux")]
    let (bpf_programs, requested_tier, status_rx, status_tx) =
        if apply_seccomp && seccomp_profile != SeccompProfile::Off {
            let progs = crate::isolation::build_seccomp_filters(seccomp_profile)?;
            if progs.is_empty() {
                if strict_mode {
                    return Err(ExecError::Isolation(
                        "strict isolation requested but no seccomp-bpf filters were compiled"
                            .to_owned(),
                    ));
                }
                (Vec::new(), IsolationTier::ProcessGroupOnly, None, None)
            } else {
                let (rx, tx) = std::io::pipe()?;
                (progs, IsolationTier::SeccompOnly, Some(rx), Some(tx))
            }
        } else {
            if strict_mode {
                return Err(ExecError::Isolation(
                    "strict isolation requested but seccomp-bpf is disabled".to_owned(),
                ));
            }
            (Vec::new(), IsolationTier::ProcessGroupOnly, None, None)
        };

    #[cfg(not(target_os = "linux"))]
    let (requested_tier, status_rx): (IsolationTier, Option<std::io::PipeReader>) = {
        let _ = (apply_seccomp, seccomp_profile);
        if strict_mode {
            return Err(ExecError::Isolation(
                "strict isolation requested but seccomp-bpf is only supported on Linux".to_owned(),
            ));
        }
        (IsolationTier::ProcessGroupOnly, None)
    };

    #[cfg(target_os = "linux")]
    let parent_pid = nix::unistd::getpid();

    // SAFETY: `pre_exec` runs in the forked child before `exec`. Only async-signal-safe
    // syscalls (`setpgid`, Linux `prctl(PR_SET_PDEATHSIG)`, `getppid`, `seccomp` BPF install,
    // and single-byte `write` to an `O_CLOEXEC` status pipe) are invoked; no heap allocations,
    // formatting, or locks occur in the closure.
    unsafe {
        cmd.pre_exec(move || {
            nix::unistd::setpgid(Pid::from_raw(0), Pid::from_raw(0))
                .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;

            #[cfg(target_os = "linux")]
            {
                nix::sys::prctl::set_pdeathsig(Signal::SIGKILL)
                    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;

                // Guard against the race where parent exited between fork() and prctl(PR_SET_PDEATHSIG).
                if nix::unistd::getppid() != parent_pid {
                    return Err(std::io::Error::from_raw_os_error(
                        nix::errno::Errno::EPIPE as i32,
                    ));
                }

                // Apply seccomp filters and report any failure over the O_CLOEXEC status pipe.
                // Never silently discard install errors while reporting SeccompOnly.
                for program in &bpf_programs {
                    if seccompiler::apply_filter(program).is_err() {
                        if let Some(ref tx) = status_tx {
                            let marker: &[u8] = if strict_mode { b"S" } else { b"E" };
                            let _ = nix::unistd::write(tx, marker);
                        }
                        if strict_mode {
                            return Err(std::io::Error::from_raw_os_error(
                                nix::errno::Errno::EPERM as i32,
                            ));
                        }
                        break;
                    }
                }
            }

            Ok(())
        });
    }

    Ok((requested_tier, status_rx))
}

fn read_all_masked<R: Read>(
    mut reader: R,
    mut mask: Option<StreamOutputMask>,
    stream_stdout: bool,
) -> Vec<u8> {
    let mut output = Vec::new();
    let mut buf = [0u8; 4096];
    let mut truncated = false;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                let masked_bytes = match mask.as_mut() {
                    Some(m) => m.push_chunk(chunk),
                    None => chunk.to_vec(),
                };
                if stream_stdout && !masked_bytes.is_empty() {
                    let mut out = std::io::stdout().lock();
                    let _ = out.write_all(&masked_bytes);
                    let _ = out.flush();
                }
                if truncated {
                    // Drain pipe without buffering so the child never deadlocks on a full pipe.
                    continue;
                }
                if output.len().saturating_add(masked_bytes.len()) <= MAX_CAPTURED_OUTPUT_BYTES {
                    output.extend_from_slice(&masked_bytes);
                } else {
                    let remaining = MAX_CAPTURED_OUTPUT_BYTES.saturating_sub(output.len());
                    output.extend_from_slice(&masked_bytes[..remaining]);
                    truncated = true;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            // Linux PTY masters commonly return EIO (errno 5) when the slave side closes.
            Err(err) if err.raw_os_error() == Some(5) => break,
            Err(_) => break,
        }
    }
    if let Some(mut m) = mask {
        let tail = m.finish();
        if stream_stdout && !tail.is_empty() {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(&tail);
            let _ = out.flush();
        }
        if !truncated {
            let remaining = MAX_CAPTURED_OUTPUT_BYTES.saturating_sub(output.len());
            let take = tail.len().min(remaining);
            output.extend_from_slice(&tail[..take]);
        }
    }
    output
}

/// Terminates an entire Unix process group (`PGID`) using `SIGTERM`, waiting up to
/// `grace_period` for processes to exit (reaping any exited zombies), and escalating to `SIGKILL`.
pub fn terminate_process_group(pgid: Option<u32>, grace_period: Duration) {
    #[cfg(unix)]
    {
        let Some(raw_pgid) = pgid else {
            return;
        };
        let Ok(pgid_i32) = i32::try_from(raw_pgid) else {
            return;
        };
        if pgid_i32 <= 1 {
            return;
        }
        let target = Pid::from_raw(pgid_i32);
        // Never signal our own process group.
        if target == nix::unistd::getpgrp() {
            return;
        }

        // Send SIGTERM to the entire process group.
        if killpg(target, Signal::SIGTERM).is_err() {
            return;
        }

        let deadline = Instant::now() + grace_period;
        while Instant::now() < deadline {
            // Reap any direct zombie child in this process group so killpg(pgid, 0) doesn't
            // report a zombie as still alive for the entire grace period.
            let _ = waitpid(Pid::from_raw(-pgid_i32), Some(WaitPidFlag::WNOHANG));
            if !process_group_alive(raw_pgid) {
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }

        // Escalate to SIGKILL for any surviving processes in the group.
        let _ = killpg(target, Signal::SIGKILL);
        let _ = waitpid(Pid::from_raw(-pgid_i32), Some(WaitPidFlag::WNOHANG));
    }

    #[cfg(not(unix))]
    {
        let _ = (pgid, grace_period);
    }
}

/// Returns `true` if at least one process in `pgid` is still alive.
#[must_use]
pub fn process_group_alive(pgid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(pgid_i32) = i32::try_from(pgid) else {
            return false;
        };
        if pgid_i32 <= 1 {
            return false;
        }
        // `killpg(pgid, None)` sends signal 0 to probe process-group existence.
        killpg(Pid::from_raw(pgid_i32), None).is_ok()
    }

    #[cfg(not(unix))]
    {
        let _ = pgid;
        false
    }
}

/// Returns `true` if a specific PID is still alive (and not a zombie on Linux).
#[must_use]
pub fn process_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let stat_path = format!("/proc/{pid}/stat");
        match std::fs::read_to_string(stat_path) {
            Ok(stat) => {
                // Format: `pid (comm) state ...` — state 'Z' is zombie.
                if let Some(after_comm) = stat.rsplit_once(')') {
                    let state = after_comm.1.trim_start().chars().next().unwrap_or('Z');
                    state != 'Z' && state != 'X'
                } else {
                    false
                }
            }
            Err(_) => false,
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let Ok(pid_i32) = i32::try_from(pid) else {
            return false;
        };
        if pid_i32 <= 1 {
            return false;
        }
        nix::sys::signal::kill(Pid::from_raw(pid_i32), None).is_ok()
    }

    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// RAII guard ensuring the child's process group is torn down even on panic or early drop.
struct ProcessGroupGuard {
    pgid: Option<u32>,
    grace_period: Duration,
    disarmed: bool,
}

impl ProcessGroupGuard {
    const fn new(pgid: Option<u32>, grace_period: Duration) -> Self {
        Self {
            pgid,
            grace_period,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            terminate_process_group(self.pgid, self.grace_period);
        }
    }
}

fn shell_escape_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_owned();
    }
    if arg.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'=' | b'@')
    }) {
        return arg.to_owned();
    }
    format!("'{}'", arg.replace('\'', "'\\''"))
}

fn format_display_command(request: &ExecRequest) -> String {
    match &request.args {
        Some(args) if !args.is_empty() => {
            let escaped: Vec<String> = args.iter().map(|a| shell_escape_arg(a)).collect();
            format!(
                "{} {}",
                shell_escape_arg(&request.command),
                escaped.join(" ")
            )
        }
        _ => request.command.clone(),
    }
}

fn record_exec_step(
    store: &mut BloodStore,
    command: &str,
    exit_code: i32,
    duration_ms: u64,
    masked_output: &str,
) -> Result<Step> {
    let summary = format!("exec (exit {exit_code}, {duration_ms}ms): {command}");
    let metadata = serde_json::json!({
        "command": command,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
    })
    .to_string();

    let step = store.record_step(
        StepKind::ExecCommand,
        &summary,
        Some(masked_output.as_bytes()),
        Some(&metadata),
    )?;
    Ok(step)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_seccomp_reports_enforced_tier_on_success() -> Result<()> {
        let outcome = evaluate_seccomp_install_result(
            IsolationTier::FullNamespaceSeccomp,
            IsolationTier::SeccompOnly,
            false,
            None,
        )?;
        assert_eq!(outcome.probed_tier, IsolationTier::FullNamespaceSeccomp);
        assert_eq!(outcome.enforced_tier, IsolationTier::SeccompOnly);
        assert!(!outcome.degraded);
        assert!(outcome.warning.is_none());
        Ok(())
    }

    #[test]
    fn evaluate_seccomp_degrades_accurately_when_non_strict_install_fails() -> Result<()> {
        let outcome = evaluate_seccomp_install_result(
            IsolationTier::SeccompOnly,
            IsolationTier::SeccompOnly,
            false,
            Some("EPERM from nested container"),
        )?;
        assert_eq!(outcome.probed_tier, IsolationTier::SeccompOnly);
        assert_eq!(outcome.enforced_tier, IsolationTier::ProcessGroupOnly);
        assert!(outcome.degraded);
        let warn = outcome.warning.as_deref().unwrap_or("");
        assert!(warn.contains("EPERM from nested container"));
        assert!(warn.contains("degraded"));
        Ok(())
    }

    #[test]
    fn evaluate_seccomp_fails_closed_when_strict_install_fails() {
        let res = evaluate_seccomp_install_result(
            IsolationTier::SeccompOnly,
            IsolationTier::SeccompOnly,
            true,
            Some("ENOSYS"),
        );
        assert!(matches!(res, Err(ExecError::Isolation(_))));
    }

    #[test]
    fn strict_isolation_fails_closed_in_pty_mode_and_when_seccomp_off() {
        let dir = tempfile::tempdir().ok();
        let cwd = dir
            .as_ref()
            .map(|d| d.path().to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let sup = CommandSupervisor::new(&cwd).with_policy_guard(None);

        let pty_req = ExecRequest::shell("echo hi", &cwd)
            .with_mode(ExecMode::Pty)
            .with_strict_isolation(true);
        let pty_res = sup.run(&pty_req, None, None);
        assert!(matches!(pty_res, Err(ExecError::Isolation(_))));

        let mut off_req = ExecRequest::shell("echo hi", &cwd)
            .with_mode(ExecMode::Piped)
            .with_strict_isolation(true);
        off_req.seccomp_profile = SeccompProfile::Off;
        let off_res = sup.run(&off_req, None, None);
        assert!(matches!(off_res, Err(ExecError::Isolation(_))));
    }
}

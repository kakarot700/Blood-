//! `portable-pty` and piped process execution supervisor with policy pre-check,
//! Phantom Secret `StreamOutputMask` redaction, `PR_SET_PDEATHSIG`, and guaranteed
//! process-group (`PGID`) `SIGTERM` -> grace -> `SIGKILL` cleanup.

use crate::breaker::{CircuitBreakerState, current_time_ms};
use crate::error::{ExecError, Result};
use crate::isolation::{IsolationTier, probe_capabilities};
use crate::policy::{CommandPolicyGuard, PolicyConfig};
use blood_core::{Step, StepKind};
use blood_proxy::{PhantomVault, StreamOutputMask};
use blood_store::BloodStore;
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use nix::sys::signal::{Signal, killpg};
#[cfg(unix)]
use nix::unistd::Pid;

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
    /// Optional cancellation signal that triggers immediate process-group teardown.
    pub cancel_flag: Option<Arc<AtomicBool>>,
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
            apply_seccomp: false,
            cancel_flag: None,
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
}

/// Captured outcome of a supervised command execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecOutcome {
    pub command: String,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub output: String,
    pub isolation_tier: IsolationTier,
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

        // 1. Policy pre-check before spawn (shell commands).
        if request.args.is_none()
            && let Some(guard) = &self.policy_guard
        {
            guard.evaluate(&request.command)?.into_result()?;
        }

        // 2. Circuit-breaker pre-check before spawn.
        if let Some(cb) = breaker {
            cb.record_command(&display_cmd, current_time_ms())?;
        }

        // 3. Execute in PTY or Piped mode with guaranteed PGID teardown.
        let started = Instant::now();
        let (exit_code, raw_masked_output, pgid) = match request.mode {
            ExecMode::Pty => self.run_pty(request, started)?,
            ExecMode::Piped => self.run_piped(request, started)?,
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
            isolation_tier: self.isolation_tier,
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
        let reader_handle = thread::spawn(move || read_all_masked(reader, mask_clone));

        let timeout = request.timeout_ms.map(Duration::from_millis);
        let grace = Duration::from_millis(request.kill_grace_ms);

        let wait_result = loop {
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
                break Err(ExecError::CircuitBreakerTripped {
                    kind: "cancelled".to_owned(),
                    reason: "execution cancelled via cancel_flag".to_owned(),
                });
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
        terminate_process_group(child_pid, grace);
        pgid_guard.disarm();
        drop(pair.master);

        let exit_status = match wait_result {
            Ok(status) => status,
            Err(err) => {
                let _ = reader_handle.join();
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
    ) -> Result<(i32, String, Option<u32>)> {
        let mut cmd = build_std_command(request);
        cmd.current_dir(&request.cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        configure_unix_child_hooks(&mut cmd, request.apply_seccomp)?;

        let mut child = cmd.spawn()?;
        let child_pid = Some(child.id());
        let mut pgid_guard =
            ProcessGroupGuard::new(child_pid, Duration::from_millis(request.kill_grace_ms));

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let mask_out = self.output_mask.clone();
        let mask_err = self.output_mask.clone();

        let out_handle = stdout.map(|r| thread::spawn(move || read_all_masked(r, mask_out)));
        let err_handle = stderr.map(|r| thread::spawn(move || read_all_masked(r, mask_err)));

        let timeout = request.timeout_ms.map(Duration::from_millis);
        let grace = Duration::from_millis(request.kill_grace_ms);

        let exit_status = loop {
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
                break Err(ExecError::CircuitBreakerTripped {
                    kind: "cancelled".to_owned(),
                    reason: "execution cancelled via cancel_flag".to_owned(),
                });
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
        }?;

        terminate_process_group(child_pid, grace);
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

        let output = String::from_utf8_lossy(&combined).into_owned();
        let exit_code = exit_status.code().unwrap_or(1);

        Ok((exit_code, output, child_pid))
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

    if request.clear_inherited_env {
        cmd.env_clear();
        for safe_key in ["PATH", "HOME", "TERM", "LANG"] {
            if let Ok(val) = std::env::var(safe_key) {
                cmd.env(safe_key, val);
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
        for safe_key in ["PATH", "HOME", "TERM", "LANG"] {
            if let Ok(val) = std::env::var(safe_key) {
                cmd.env(safe_key, val);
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
fn configure_unix_child_hooks(cmd: &mut Command, apply_seccomp: bool) -> Result<()> {
    use std::os::unix::process::CommandExt;

    #[cfg(target_os = "linux")]
    let bpf_program = if apply_seccomp {
        Some(crate::isolation::build_default_seccomp_filter()?)
    } else {
        None
    };

    #[cfg(not(target_os = "linux"))]
    let _ = apply_seccomp;

    // SAFETY: `pre_exec` runs in the forked child before `exec`. Only async-signal-safe
    // syscalls (`setpgid`, Linux `prctl(PR_SET_PDEATHSIG)`, and `seccomp` BPF install)
    // are invoked; no heap allocations or locks are acquired in the closure.
    unsafe {
        cmd.pre_exec(move || {
            nix::unistd::setpgid(Pid::from_raw(0), Pid::from_raw(0))
                .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;

            #[cfg(target_os = "linux")]
            {
                nix::sys::prctl::set_pdeathsig(Signal::SIGKILL)
                    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;

                if let Some(ref program) = bpf_program {
                    seccompiler::apply_filter(program).map_err(|e| {
                        std::io::Error::other(format!("seccomp apply_filter failed: {e}"))
                    })?;
                }
            }

            Ok(())
        });
    }

    Ok(())
}

fn read_all_masked<R: Read>(mut reader: R, mut mask: Option<StreamOutputMask>) -> Vec<u8> {
    let mut output = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                match mask.as_mut() {
                    Some(m) => output.extend_from_slice(&m.push_chunk(chunk)),
                    None => output.extend_from_slice(chunk),
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            // Linux PTY masters commonly return EIO (errno 5) when the slave side closes.
            Err(err) if err.raw_os_error() == Some(5) => break,
            Err(_) => break,
        }
    }
    if let Some(mut m) = mask {
        output.extend_from_slice(&m.finish());
    }
    output
}

/// Terminates an entire Unix process group (`PGID`) using `SIGTERM`, waiting up to
/// `grace_period` for processes to exit, and escalating to `SIGKILL`.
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

        // Send SIGTERM to the entire process group.
        if killpg(target, Signal::SIGTERM).is_err() {
            return;
        }

        let deadline = Instant::now() + grace_period;
        while Instant::now() < deadline {
            if !process_group_alive(raw_pgid) {
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }

        // Escalate to SIGKILL for any surviving processes in the group.
        let _ = killpg(target, Signal::SIGKILL);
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

fn format_display_command(request: &ExecRequest) -> String {
    match &request.args {
        Some(args) if !args.is_empty() => format!("{} {}", request.command, args.join(" ")),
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

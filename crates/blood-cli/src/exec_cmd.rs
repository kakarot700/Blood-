//! Execution (`blood run`), hermetic offline VCR replay (`blood replay`), and internal
//! PATH command shim (`blood __shim`) handlers.

use crate::config::load_and_apply_config;
use anyhow::{Result, bail};
use blood_core::{ExitCode, StepId, StepKind, now_ms};
use blood_exec::{
    CircuitBreakerConfig, CircuitBreakerState, CommandPolicyGuard, CommandSupervisor, ExecError,
    ExecMode, ExecRequest, IsolationTier, PolicyConfig, PolicyDecision, SeccompProfile,
};
use blood_proxy::{
    DEFAULT_NO_PROXY, EphemeralCa, MitmProxy, PhantomVault, ProxyConfig, VCR_ARTIFACT_KIND,
    VcrCassette, VcrExchange, VcrMode,
};
use blood_store::{BloodStore, DirtyTracker};
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
#[cfg(unix)]
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use tempfile::{NamedTempFile, TempDir};

/// Environment variable storing the active `blood` PATH shim directory.
const BLOOD_SHIM_DIR_ENV: &str = "BLOOD_SHIM_DIR";

/// Environment variable tracking nested shim invocation depth to prevent fork-bomb recursion.
const BLOOD_SHIM_DEPTH_ENV: &str = "BLOOD_SHIM_DEPTH";

/// Maximum nested shim invocations permitted before aborting.
const MAX_SHIM_DEPTH: u32 = 8;

/// Marker line embedded in every generated `blood` PATH shim script.
const BLOOD_SHIM_MARKER: &str = "# blood-shim-v1";

/// Commands shimmed in `PATH` when `shim_child_commands` is enabled.
#[cfg(unix)]
const SHIMMED_COMMANDS: &[&str] = &["sh", "bash", "rm", "git", "curl", "wget", "dd", "chmod"];

/// Options for `blood run`.
pub struct RunOptions {
    pub secrets: Vec<String>,
    pub secret_envs: Vec<String>,
    pub vcr_record: bool,
    pub max_steps: Option<u64>,
    pub max_cost: Option<f64>,
    pub max_repeats: Option<usize>,
    pub timeout_secs: Option<u64>,
    pub piped: bool,
    pub pty: bool,
    pub no_proxy: bool,
    pub no_shims: bool,
    pub json_output: bool,
    pub command: Vec<String>,
}

/// Options for `blood replay`.
pub struct ReplayOptions {
    pub target: String,
    pub timeout_secs: Option<u64>,
    pub piped: bool,
    pub pty: bool,
    pub command: Vec<String>,
}

/// Structured output emitted by `blood run`.
#[derive(Debug, Serialize)]
pub struct RunOutput {
    pub command: String,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub isolation_tier: IsolationTier,
    pub proxy_url: String,
    pub step_id: Option<String>,
    pub snapshot_step_id: Option<String>,
    pub files_changed: usize,
    pub vcr_exchanges_recorded: usize,
    pub output: String,
    #[serde(skip)]
    pub streamed_live: bool,
}

/// Structured output emitted by `blood replay`.
#[derive(Debug, Serialize)]
pub struct ReplayOutput {
    pub target: String,
    pub command: String,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub loaded_exchanges: usize,
    pub replayed_exchanges: usize,
    pub output: String,
}

/// Pair of RAII `0o600` temporary CA files stored inside `.blood/`:
/// - `ephemeral_ca_file`: ephemeral CA + any pre-existing `NODE_EXTRA_CA_CERTS` (for Node.js).
/// - `ca_bundle_file`: ephemeral CA + system root CAs (for `SSL_CERT_FILE`, Python, curl, git, etc.).
struct TempCaFiles {
    ephemeral_ca_file: NamedTempFile,
    ca_bundle_file: NamedTempFile,
}

impl TempCaFiles {
    fn write(root: &Path, ca: &EphemeralCa) -> Result<Self> {
        let dir = root.join(".blood");
        fs::create_dir_all(&dir)?;

        // Node.js `NODE_EXTRA_CA_CERTS` appends to its built-in roots; preserve any user-configured
        // `NODE_EXTRA_CA_CERTS` file if already present in the parent environment.
        let mut node_extra_pem = ca.ca_cert_pem().to_owned();
        if let Ok(existing_path) = std::env::var("NODE_EXTRA_CA_CERTS")
            && !existing_path.is_empty()
            && let Ok(existing_pem) = fs::read_to_string(&existing_path)
        {
            if !node_extra_pem.ends_with('\n') {
                node_extra_pem.push('\n');
            }
            node_extra_pem.push_str(&existing_pem);
        }

        let mut ephemeral_ca_file = tempfile::Builder::new()
            .prefix("ephemeral-ca-")
            .suffix(".pem")
            .tempfile_in(&dir)?;
        ephemeral_ca_file.write_all(node_extra_pem.as_bytes())?;
        ephemeral_ca_file.flush()?;

        let bundle_pem = ca.ca_bundle_pem();
        let mut ca_bundle_file = tempfile::Builder::new()
            .prefix("ca-bundle-")
            .suffix(".pem")
            .tempfile_in(&dir)?;
        ca_bundle_file.write_all(bundle_pem.as_bytes())?;
        ca_bundle_file.flush()?;

        Ok(Self {
            ephemeral_ca_file,
            ca_bundle_file,
        })
    }

    fn ephemeral_path(&self) -> &Path {
        self.ephemeral_ca_file.path()
    }

    fn bundle_path(&self) -> &Path {
        self.ca_bundle_file.path()
    }
}

/// RAII temporary directory containing executable `PATH` shims for policy-checking child commands.
struct TempShimDir {
    dir: TempDir,
}

impl TempShimDir {
    #[cfg(unix)]
    fn create(root: &Path) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;

        let tmp_parent = root.join(".blood").join("tmp");
        fs::create_dir_all(&tmp_parent)?;
        let dir = tempfile::Builder::new()
            .prefix("shims-")
            .tempdir_in(&tmp_parent)?;

        let blood_exe = std::env::current_exe()?;
        let exe_escaped = shell_escape_single(&blood_exe.to_string_lossy());
        let root_escaped = shell_escape_single(&root.to_string_lossy());

        for &prog in SHIMMED_COMMANDS {
            let script_path = dir.path().join(prog);
            let script = format!(
                "#!/bin/sh\n{BLOOD_SHIM_MARKER}\nexec {exe_escaped} --dir {root_escaped} __shim {prog} -- \"$@\"\n"
            );
            fs::write(&script_path, script)?;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))?;
        }

        Ok(Self { dir })
    }

    #[cfg(not(unix))]
    fn create(root: &Path) -> Result<Self> {
        let tmp_parent = root.join(".blood").join("tmp");
        fs::create_dir_all(&tmp_parent)?;
        let dir = tempfile::Builder::new()
            .prefix("shims-")
            .tempdir_in(&tmp_parent)?;
        Ok(Self { dir })
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }
}

/// RAII guard restoring terminal mode when exiting interactive PTY execution.
struct RawModeGuard {
    active: bool,
}

impl RawModeGuard {
    fn enter() -> Self {
        let active = crossterm::terminal::enable_raw_mode().is_ok();
        Self { active }
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
}

struct SignalWatcher {
    cancel_flag: Arc<AtomicBool>,
    signal_exit_code: Arc<AtomicI32>,
    task: tokio::task::JoinHandle<()>,
}

impl SignalWatcher {
    fn install(rt: &tokio::runtime::Runtime, interactive: bool) -> Self {
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let signal_exit_code = Arc::new(AtomicI32::new(130));
        let flag_clone = Arc::clone(&cancel_flag);
        let code_clone = Arc::clone(&signal_exit_code);

        let task = rt.spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut sigterm = signal(SignalKind::terminate()).ok();
                let mut sighup = signal(SignalKind::hangup()).ok();
                if interactive {
                    // In interactive raw-mode PTY sessions, Ctrl-C flows to the child PTY;
                    // only cancel on SIGTERM or SIGHUP.
                    tokio::select! {
                        _ = async {
                            if let Some(ref mut s) = sigterm {
                                s.recv().await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => {
                            code_clone.store(143, Ordering::SeqCst);
                            flag_clone.store(true, Ordering::SeqCst);
                        }
                        _ = async {
                            if let Some(ref mut s) = sighup {
                                s.recv().await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => {
                            code_clone.store(129, Ordering::SeqCst);
                            flag_clone.store(true, Ordering::SeqCst);
                        }
                    }
                } else {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {
                            code_clone.store(130, Ordering::SeqCst);
                            flag_clone.store(true, Ordering::SeqCst);
                        }
                        _ = async {
                            if let Some(ref mut s) = sigterm {
                                s.recv().await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => {
                            code_clone.store(143, Ordering::SeqCst);
                            flag_clone.store(true, Ordering::SeqCst);
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            {
                if interactive {
                    std::future::pending::<()>().await;
                } else {
                    let _ = tokio::signal::ctrl_c().await;
                    code_clone.store(130, Ordering::SeqCst);
                    flag_clone.store(true, Ordering::SeqCst);
                }
            }
        });

        Self {
            cancel_flag,
            signal_exit_code,
            task,
        }
    }

    fn exit_code(&self) -> i32 {
        self.signal_exit_code.load(Ordering::SeqCst)
    }

    fn stop(self) {
        self.task.abort();
    }
}

/// Resolves the execution transport mode (`Pty` vs `Piped`) and interactive flag.
///
/// Automatically switches to `ExecMode::Piped` (enforcing Linux `seccomp-bpf`) whenever stdin or
/// stdout is not a TTY or `--json` is enabled, unless `--pty` is explicitly requested.
#[must_use]
pub const fn resolve_exec_mode(
    piped: bool,
    pty: bool,
    json_output: bool,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
) -> (ExecMode, bool) {
    if piped {
        return (ExecMode::Piped, false);
    }
    let is_tty = !json_output && stdin_is_tty && stdout_is_tty;
    if pty {
        return (ExecMode::Pty, is_tty);
    }
    if is_tty {
        (ExecMode::Pty, true)
    } else {
        (ExecMode::Piped, false)
    }
}

/// Executes `blood run`.
pub fn execute_run(root: &Path, opts: RunOptions) -> Result<RunOutput> {
    let mut store = BloodStore::open(root)?;
    let effective = load_and_apply_config(root, &mut store)?;

    let mut vault = PhantomVault::new();
    for spec in &opts.secrets {
        let (name, value, hosts) = parse_secret_spec(spec)?;
        vault.register(&name, &value, hosts)?;
    }
    for spec in &opts.secret_envs {
        let (name, value, hosts) = parse_secret_env_spec(spec)?;
        vault.register(&name, &value, hosts)?;
    }

    let policy_cfg = PolicyConfig {
        custom_rules: effective.blood_config.policies.clone(),
        ..PolicyConfig::default()
    };
    let policy_guard = CommandPolicyGuard::new(root, policy_cfg);

    let (mode, interactive) = resolve_exec_mode(
        opts.piped,
        opts.pty,
        opts.json_output,
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    );

    if mode == ExecMode::Pty
        && !opts.pty
        && !opts.json_output
        && cfg!(target_os = "linux")
        && effective.apply_seccomp
        && effective.seccomp_profile != SeccompProfile::Off
    {
        eprintln!(
            "warning: interactive PTY mode does not enforce Linux seccomp-bpf (tier=ProcessGroupOnly); pass --piped for seccomp isolation or --pty to silence this warning."
        );
    }

    let timeout_secs_opt = if interactive {
        // Interactive coding-agent sessions have no artificial 60s timeout unless explicitly set.
        opts.timeout_secs
    } else {
        Some(opts.timeout_secs.unwrap_or(effective.timeout_secs))
    };

    let mut request = build_exec_request(&opts.command, root, mode, timeout_secs_opt)?;
    request.apply_seccomp = effective.apply_seccomp;
    request.seccomp_profile = effective.seccomp_profile;
    request = request.with_vault(&vault);
    // Scrub ALL_PROXY so tools do not bypass our HTTP/HTTPS MITM proxy via inherited SOCKS proxies.
    request.scrub_env_keys.push("ALL_PROXY".to_owned());
    request.scrub_env_keys.push("all_proxy".to_owned());

    let partial_output_sink = Arc::new(Mutex::new(Vec::<u8>::new()));
    request.partial_output = Some(Arc::clone(&partial_output_sink));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let sig_watcher = SignalWatcher::install(&rt, interactive);
    request.cancel_flag = Some(Arc::clone(&sig_watcher.cancel_flag));

    // Set up interactive PTY forwarding, live stdout, raw mode, and SIGWINCH resize listener.
    let mut _raw_mode_guard: Option<RawModeGuard> = None;
    #[cfg(unix)]
    let mut sigwinch_task: Option<tokio::task::JoinHandle<()>> = None;
    if interactive {
        request.forward_stdin = true;
        request.stream_stdout = true;
        if let Ok((cols, rows)) = crossterm::terminal::size() {
            request.pty_cols = cols;
            request.pty_rows = rows;
        }
        _raw_mode_guard = Some(RawModeGuard::enter());

        #[cfg(unix)]
        {
            let (resize_tx, resize_rx) = mpsc::channel::<(u16, u16)>();
            request.pty_resize_rx = Some(Arc::new(Mutex::new(Some(resize_rx))));
            sigwinch_task = Some(rt.spawn(async move {
                use tokio::signal::unix::{SignalKind, signal};
                if let Ok(mut sigwinch) = signal(SignalKind::window_change()) {
                    while sigwinch.recv().await.is_some() {
                        if let Ok((cols, rows)) = crossterm::terminal::size()
                            && resize_tx.send((rows, cols)).is_err()
                        {
                            break;
                        }
                    }
                }
            }));
        }
    }

    // Install PATH command shims if enabled (Unix).
    let _shim_dir = if !opts.no_shims && effective.shim_child_commands && cfg!(unix) {
        let dir = TempShimDir::create(root)?;
        let shim_path_str = dir.path().to_string_lossy().into_owned();
        let existing_path = request
            .env
            .get("PATH")
            .cloned()
            .or_else(|| std::env::var("PATH").ok())
            .unwrap_or_default();
        let new_path = if existing_path.is_empty() {
            shim_path_str.clone()
        } else {
            format!("{shim_path_str}:{existing_path}")
        };
        request.env.insert("PATH".to_owned(), new_path);
        request
            .env
            .insert(BLOOD_SHIM_DIR_ENV.to_owned(), shim_path_str);
        Some(dir)
    } else {
        None
    };

    // Precedence: CLI flags > .blood.toml > defaults.
    let mut breaker_cfg = CircuitBreakerConfig::default();
    if let Some(ms) = opts.max_steps.or(effective.max_steps) {
        breaker_cfg.max_steps = Some(ms);
    }
    if let Some(mc) = opts.max_cost.or(effective.max_cost_usd) {
        breaker_cfg.max_cost_usd = Some(mc);
    }
    if let Some(mr) = opts.max_repeats.or(effective.max_consecutive_repeats) {
        breaker_cfg.max_consecutive_repeats = Some(mr);
    }
    let started_ms = u64::try_from(now_ms()).unwrap_or(0);
    let mut breaker = CircuitBreakerState::new(breaker_cfg, started_ms);
    hydrate_breaker_from_store(&store, &mut breaker);

    let store_arc = Arc::new(Mutex::new(store));
    let breaker_arc = Arc::new(Mutex::new(breaker));
    let breaker_tripped_err: Arc<Mutex<Option<ExecError>>> = Arc::new(Mutex::new(None));
    let dirty_tracker = DirtyTracker::watch_with_config(root, &effective.blood_config)
        .ok()
        .map(Arc::new);

    // Optionally start local MITM proxy with live store recording, per-turn snapshots & cost breakers.
    let cassette_arc = Arc::new(Mutex::new(VcrCassette::new()));
    let (proxy_handle, ca_files, proxy_url) = if opts.no_proxy {
        (None, None, String::new())
    } else {
        let ca = Arc::new(EphemeralCa::generate()?);
        let ca_files = TempCaFiles::write(root, &ca)?;
        let vault_arc = Arc::new(Mutex::new(vault.clone()));

        let merged_no_proxy = merge_no_proxy_hosts(&effective.no_proxy);

        let cb_store = Arc::clone(&store_arc);
        let cb_breaker = Arc::clone(&breaker_arc);
        let cb_tripped = Arc::clone(&breaker_tripped_err);
        let cb_cancel = Arc::clone(&sig_watcher.cancel_flag);
        let cb_dirty = dirty_tracker.clone();

        let proxy_cfg = ProxyConfig {
            no_proxy: merged_no_proxy,
            vcr_mode: if opts.vcr_record {
                VcrMode::Record
            } else {
                VcrMode::Passthrough
            },
            on_llm_turn: Some(Arc::new(move |summary, cost_usd| {
                // 1. Capture incremental filesystem snapshot for dirty paths changed during this turn.
                if let Some(ref tracker) = cb_dirty {
                    let paths = tracker.take_dirty();
                    if !paths.is_empty()
                        && let Ok(mut st) = cb_store.lock()
                    {
                        let model_label = summary.model.as_deref().unwrap_or("llm");
                        let _ = st.snapshot_working_tree_if_changed(
                            &format!("Per-turn snapshot ({model_label})"),
                            StepKind::FsSnapshot,
                            Some(paths.as_slice()),
                        );
                    }
                }
                // 2. Enforce live step/cost circuit breakers immediately on each LLM turn.
                let ts_ms = u64::try_from(now_ms()).unwrap_or(0);
                if let Ok(mut brk) = cb_breaker.lock()
                    && let Err(err) = brk.record_step(None, cost_usd.unwrap_or(0.0), ts_ms)
                {
                    if let Ok(mut tripped) = cb_tripped.lock()
                        && tripped.is_none()
                    {
                        *tripped = Some(err);
                    }
                    cb_cancel.store(true, Ordering::SeqCst);
                }
            })),
            ..ProxyConfig::default()
        };

        let handle = rt.block_on(MitmProxy::start(
            proxy_cfg,
            Arc::clone(&ca),
            Arc::clone(&vault_arc),
            Arc::clone(&cassette_arc),
            Some(Arc::clone(&store_arc)),
        ))?;

        let url = handle.proxy_url();
        let proxy_env =
            handle.child_env_vars_with_bundle(ca_files.ephemeral_path(), ca_files.bundle_path())?;
        for (k, v) in proxy_env {
            request.env.insert(k, v);
        }
        (Some(handle), Some(ca_files), url)
    };

    let display_cmd = format_command_summary(&opts.command);

    // Pre-check circuit breaker before spawning (without holding any lock during child execution).
    {
        let mut brk = breaker_arc
            .lock()
            .map_err(|_| anyhow::anyhow!("breaker lock poisoned"))?;
        brk.check_wall_time_monotonic()?;
        brk.record_command(&display_cmd, u64::try_from(now_ms()).unwrap_or(0))?;
    }

    let supervisor = CommandSupervisor::new(root)
        .with_policy_guard(Some(policy_guard))
        .with_vault_mask(&vault)?;

    let started_exec_ms = now_ms();
    // Pass `None` for breaker/store so locks are never held while the child runs and proxy
    // callbacks record live per-turn steps/snapshots.
    let exec_result = supervisor.run(&request, None, None);

    // Restore terminal mode and stop resize listener before printing summary.
    drop(_raw_mode_guard);
    #[cfg(unix)]
    if let Some(task) = sigwinch_task {
        task.abort();
    }

    // Always drain & shut down proxy and drop ephemeral CA files before persisting or returning.
    if let Some(handle) = proxy_handle {
        rt.block_on(handle.shutdown());
    }
    drop(ca_files);

    let vcr_exchanges_recorded = if opts.vcr_record {
        cassette_arc
            .lock()
            .map(|guard| guard.exchanges().len())
            .unwrap_or(0)
    } else {
        0
    };

    let signal_code = sig_watcher.exit_code();
    sig_watcher.stop();

    let mut store = store_arc
        .lock()
        .map_err(|_| anyhow::anyhow!("store lock poisoned"))?;

    // Check if a live per-turn circuit breaker tripped and cancelled the child.
    let live_breaker_err = breaker_tripped_err.lock().ok().and_then(|mut g| g.take());

    match exec_result {
        Ok(outcome) => {
            if let Some(breaker_err) = live_breaker_err {
                let _ = capture_post_run_snapshot(
                    &mut store,
                    dirty_tracker.as_deref(),
                    &format!("Partial snapshot on live breaker ({display_cmd})"),
                );
                return Err(breaker_err.into());
            }

            let step_meta = serde_json::json!({
                "command": outcome.command,
                "exit_code": outcome.exit_code,
                "duration_ms": outcome.duration_ms,
            })
            .to_string();
            let exec_step = store.record_step(
                StepKind::ExecCommand,
                &format!(
                    "exec (exit {}, {}ms): {}",
                    outcome.exit_code, outcome.duration_ms, outcome.command
                ),
                Some(outcome.output.as_bytes()),
                Some(&step_meta),
            )?;

            let (snapshot_step_id, files_changed) = capture_post_run_snapshot(
                &mut store,
                dirty_tracker.as_deref(),
                &format!("Post-run snapshot: {}", outcome.command),
            )?;

            Ok(RunOutput {
                command: outcome.command,
                exit_code: outcome.exit_code,
                duration_ms: outcome.duration_ms,
                isolation_tier: outcome.isolation_tier,
                proxy_url,
                step_id: Some(exec_step.id.to_string()),
                snapshot_step_id,
                files_changed,
                vcr_exchanges_recorded,
                output: outcome.output,
                streamed_live: interactive,
            })
        }
        Err(ExecError::Cancelled) => {
            let partial_bytes = partial_output_sink
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let partial_str = String::from_utf8_lossy(&partial_bytes).into_owned();

            if let Some(breaker_err) = live_breaker_err {
                let _ = capture_post_run_snapshot(
                    &mut store,
                    dirty_tracker.as_deref(),
                    &format!("Partial snapshot on live breaker ({display_cmd})"),
                );
                return Err(breaker_err.into());
            }

            let duration_ms = u64::try_from((now_ms() - started_exec_ms).max(0)).unwrap_or(0);
            let meta = serde_json::json!({
                "command": display_cmd,
                "aborted": true,
                "signal_exit_code": signal_code,
                "duration_ms": duration_ms,
            })
            .to_string();
            let aborted_step = store
                .record_step(
                    StepKind::ExecCommand,
                    &format!("Aborted (signal {signal_code}): {display_cmd}"),
                    if partial_bytes.is_empty() {
                        None
                    } else {
                        Some(partial_bytes.as_slice())
                    },
                    Some(&meta),
                )
                .ok();
            let (snapshot_step_id, files_changed) = capture_post_run_snapshot(
                &mut store,
                dirty_tracker.as_deref(),
                &format!("Partial post-signal snapshot: {display_cmd}"),
            )?;

            Ok(RunOutput {
                command: display_cmd,
                exit_code: signal_code,
                duration_ms,
                isolation_tier: if mode == ExecMode::Piped
                    && effective.apply_seccomp
                    && cfg!(target_os = "linux")
                {
                    IsolationTier::SeccompOnly
                } else {
                    IsolationTier::ProcessGroupOnly
                },
                proxy_url,
                step_id: aborted_step.map(|s| s.id.to_string()),
                snapshot_step_id,
                files_changed,
                vcr_exchanges_recorded,
                output: partial_str,
                streamed_live: interactive,
            })
        }
        Err(ExecError::PolicyDenied {
            rule,
            command,
            reason,
        }) => {
            let meta = serde_json::json!({
                "policy_denied": true,
                "rule": rule,
                "command": command,
                "reason": reason,
            })
            .to_string();
            let _ = store.record_step(
                StepKind::PolicyDenial,
                &format!("DENIED [{rule}]: {command}"),
                None,
                Some(&meta),
            );
            Err(ExecError::PolicyDenied {
                rule,
                command,
                reason,
            }
            .into())
        }
        Err(err) => {
            // Persist any partial working-tree modifications before propagating timeout/breaker/policy error.
            let _ = capture_post_run_snapshot(
                &mut store,
                dirty_tracker.as_deref(),
                &format!("Partial snapshot on error ({display_cmd})"),
            );
            Err(err.into())
        }
    }
}

/// Executes `blood __shim <program> [args...]` to policy-check nested child commands before
/// delegating to the real binary on `PATH`.
pub fn execute_internal_shim(root: &Path, program: &str, args: &[String]) -> Result<i32> {
    let depth: u32 = std::env::var(BLOOD_SHIM_DEPTH_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if depth >= MAX_SHIM_DEPTH {
        anyhow::bail!(
            "blood shim recursion depth limit ({MAX_SHIM_DEPTH}) exceeded while resolving '{program}'"
        );
    }

    let custom_rules = if let Ok(mut store) = BloodStore::open(root)
        && let Ok(eff) = load_and_apply_config(root, &mut store)
    {
        eff.blood_config.policies
    } else {
        Vec::new()
    };

    let policy_cfg = PolicyConfig {
        custom_rules,
        ..PolicyConfig::default()
    };
    let guard = CommandPolicyGuard::new(root, policy_cfg);
    match guard.evaluate_argv(program, args)? {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny {
            rule,
            command,
            reason,
            ..
        } => {
            if let Ok(mut store) = BloodStore::open(root) {
                let meta = serde_json::json!({
                    "policy_denied": true,
                    "via_shim": true,
                    "rule": rule,
                    "command": command,
                    "reason": reason,
                })
                .to_string();
                let _ = store.record_step(
                    StepKind::PolicyDenial,
                    &format!("DENIED [{rule}] (shim): {command}"),
                    None,
                    Some(&meta),
                );
            }
            eprintln!("blood policy denied [{rule}]: {reason} (command: {command})");
            return Ok(ExitCode::POLICY_DENIED);
        }
    }

    let shim_dir = std::env::var_os(BLOOD_SHIM_DIR_ENV).map(PathBuf::from);
    let real_bin = resolve_real_executable(program, shim_dir.as_deref())
        .ok_or_else(|| anyhow::anyhow!("command not found in PATH: {program}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new(&real_bin)
            .args(args)
            .env(BLOOD_SHIM_DEPTH_ENV, (depth + 1).to_string())
            .exec();
        Err(anyhow::anyhow!(
            "failed to exec {}: {err}",
            real_bin.display()
        ))
    }

    #[cfg(not(unix))]
    {
        let status = std::process::Command::new(&real_bin)
            .args(args)
            .env(BLOOD_SHIM_DEPTH_ENV, (depth + 1).to_string())
            .status()?;
        Ok(status.code().unwrap_or(1))
    }
}

/// Returns `true` if `path` is a Blood-generated PATH shim script tagged with `BLOOD_SHIM_MARKER`.
fn is_blood_shim_script(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 256];
    let Ok(n) = file.read(&mut buf) else {
        return false;
    };
    std::str::from_utf8(&buf[..n]).is_ok_and(|head| head.contains(BLOOD_SHIM_MARKER))
}

/// Resolves `program` on `PATH` while skipping `shim_dir` and any tagged Blood shim scripts so
/// shims never recurse infinitely even if `BLOOD_SHIM_DIR` was unset.
fn resolve_real_executable(program: &str, shim_dir: Option<&Path>) -> Option<PathBuf> {
    let prog_path = Path::new(program);
    if prog_path.components().count() > 1 {
        return (prog_path.is_file() && !is_blood_shim_script(prog_path))
            .then(|| prog_path.to_path_buf());
    }

    let shim_canon = shim_dir.and_then(|d| fs::canonicalize(d).ok().or(Some(d.to_path_buf())));
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if let Some(ref sc) = shim_canon {
            let dir_canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if &dir_canon == sc {
                continue;
            }
        }
        let candidate = dir.join(program);
        if is_executable_file(&candidate) && !is_blood_shim_script(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// Executes `blood replay`.
pub fn execute_replay(root: &Path, opts: ReplayOptions) -> Result<ReplayOutput> {
    let mut store = BloodStore::open(root)?;
    let effective = load_and_apply_config(root, &mut store)?;
    let cassette = load_vcr_cassette_for_target(&store, &opts.target)?;
    let loaded_exchanges = cassette.len();

    let policy_cfg = PolicyConfig {
        custom_rules: effective.blood_config.policies.clone(),
        ..PolicyConfig::default()
    };
    let policy_guard = CommandPolicyGuard::new(root, policy_cfg);

    let (mode, _) = resolve_exec_mode(
        opts.piped,
        opts.pty,
        false,
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    );
    let timeout_secs = opts.timeout_secs.unwrap_or(effective.timeout_secs);
    let mut request = build_exec_request(&opts.command, root, mode, Some(timeout_secs))?;
    request.apply_seccomp = effective.apply_seccomp;
    request.seccomp_profile = effective.seccomp_profile;
    request.scrub_env_keys.push("ALL_PROXY".to_owned());
    request.scrub_env_keys.push("all_proxy".to_owned());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let sig_watcher = SignalWatcher::install(&rt, false);
    request.cancel_flag = Some(Arc::clone(&sig_watcher.cancel_flag));

    let ca = Arc::new(EphemeralCa::generate()?);
    let ca_files = TempCaFiles::write(root, &ca)?;
    let vault_arc = Arc::new(Mutex::new(PhantomVault::new()));
    let cassette_arc = Arc::new(Mutex::new(cassette));

    let proxy_cfg = ProxyConfig {
        no_proxy: merge_no_proxy_hosts(&effective.no_proxy),
        vcr_mode: VcrMode::ReplayStrict,
        ..ProxyConfig::default()
    };

    let proxy_handle = rt.block_on(MitmProxy::start(
        proxy_cfg,
        Arc::clone(&ca),
        Arc::clone(&vault_arc),
        Arc::clone(&cassette_arc),
        None,
    ))?;

    let proxy_env = proxy_handle
        .child_env_vars_with_bundle(ca_files.ephemeral_path(), ca_files.bundle_path())?;
    for (k, v) in proxy_env {
        request.env.insert(k, v);
    }

    let display_cmd = format_command_summary(&opts.command);
    let started_exec_ms = now_ms();
    let supervisor = CommandSupervisor::new(root).with_policy_guard(Some(policy_guard));
    let exec_result = supervisor.run(&request, None, None);

    // Shut down proxy first so all in-flight VCR replay accounting finishes cleanly.
    rt.block_on(proxy_handle.shutdown());
    let replayed_exchanges = cassette_arc
        .lock()
        .map(|guard| guard.replayed_count())
        .unwrap_or(0);
    drop(ca_files);

    let signal_code = sig_watcher.exit_code();
    sig_watcher.stop();

    match exec_result {
        Ok(outcome) => Ok(ReplayOutput {
            target: opts.target,
            command: outcome.command,
            exit_code: outcome.exit_code,
            duration_ms: outcome.duration_ms,
            loaded_exchanges,
            replayed_exchanges,
            output: outcome.output,
        }),
        Err(ExecError::Cancelled) => {
            let duration_ms = u64::try_from((now_ms() - started_exec_ms).max(0)).unwrap_or(0);
            Ok(ReplayOutput {
                target: opts.target,
                command: display_cmd,
                exit_code: signal_code,
                duration_ms,
                loaded_exchanges,
                replayed_exchanges,
                output: String::new(),
            })
        }
        Err(err) => Err(err.into()),
    }
}

/// Merges `DEFAULT_NO_PROXY`, `.blood.toml` `proxy.no_proxy`, and parent `NO_PROXY`/`no_proxy`
/// environment variables, deduplicating case-insensitively while preserving order.
pub fn merge_no_proxy_hosts(config_no_proxy: &[String]) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut merged: Vec<String> = Vec::new();

    let mut push_entry = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let lower = trimmed.to_ascii_lowercase();
        if seen.insert(lower) {
            merged.push(trimmed.to_owned());
        }
    };

    for &entry in DEFAULT_NO_PROXY {
        push_entry(entry);
    }
    for entry in config_no_proxy {
        for part in entry.split(',') {
            push_entry(part);
        }
    }
    for env_key in ["NO_PROXY", "no_proxy"] {
        if let Ok(val) = std::env::var(env_key) {
            for part in val.split(',') {
                push_entry(part);
            }
        }
    }

    merged
}

fn capture_post_run_snapshot(
    store: &mut BloodStore,
    dirty_tracker: Option<&DirtyTracker>,
    summary: &str,
) -> Result<(Option<String>, usize)> {
    let dirty_paths = dirty_tracker.map(DirtyTracker::take_dirty);
    if let Some(ref paths) = dirty_paths
        && !paths.is_empty()
        && let Some((snap_step, changes)) = store.snapshot_working_tree_if_changed(
            summary,
            StepKind::FsSnapshot,
            Some(paths.as_slice()),
        )?
    {
        return Ok((Some(snap_step.id.to_string()), changes.len()));
    }

    // Single full-scan fallback if watcher was unavailable or missed fast writes.
    // `snapshot_working_tree_if_changed` avoids inserting a no-op FsSnapshot step when unchanged.
    if let Some((snap_step, changes)) =
        store.snapshot_working_tree_if_changed(summary, StepKind::FsSnapshot, None)?
    {
        return Ok((Some(snap_step.id.to_string()), changes.len()));
    }

    Ok((None, 0))
}

fn hydrate_breaker_from_store(store: &BloodStore, breaker: &mut CircuitBreakerState) {
    let Ok(mut steps) = store.log(None, None) else {
        return;
    };
    // `store.log` returns newest-first; hydrate in chronological order.
    steps.reverse();
    for step in steps {
        let meta = step
            .metadata_json
            .as_deref()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
        let cost_usd = meta
            .as_ref()
            .and_then(|m| m.get("cost_usd"))
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0);

        let cmd = if step.kind == StepKind::ExecCommand {
            meta.as_ref()
                .and_then(|m| m.get("command"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .or_else(|| step.summary.strip_prefix("Exec: ").map(str::to_owned))
        } else {
            None
        };

        breaker.hydrate_step(cmd.as_deref(), cost_usd);
    }
}

fn load_vcr_cassette_for_target(store: &BloodStore, target: &str) -> Result<VcrCassette> {
    let session = store.active_session()?;
    let artifacts = store.list_artifacts(Some(VCR_ARTIFACT_KIND))?;

    let is_session_match = target == "latest" || target == session.id.as_str();
    let step_filter = if is_session_match {
        None
    } else {
        let step_id = StepId::new(target)?;
        // Validate step exists in store.
        let _ = store.get_step(&step_id)?;
        Some(step_id)
    };

    let mut cassette = VcrCassette::new();
    for art in &artifacts {
        if let Some(ref target_step) = step_filter
            && art.step_id.as_ref() != Some(target_step)
        {
            continue;
        }
        let bytes = store.get_artifact_bytes(&art.blob_hash)?;
        let exchange: VcrExchange = serde_json::from_slice(&bytes)?;
        cassette.record(exchange);
    }

    if cassette.is_empty() && step_filter.is_some() && !artifacts.is_empty() {
        // Fallback: if the referenced step itself wasn't an LlmResponse step (e.g. a checkpoint),
        // load all recorded session VCR artifacts.
        return Ok(VcrCassette::load_from_store(store)?);
    }

    Ok(cassette)
}

/// Parses `--secret NAME=VALUE@HOST[,HOST2...]`.
pub fn parse_secret_spec(spec: &str) -> Result<(String, String, Vec<String>)> {
    let Some((lhs, hosts_part)) = spec.rsplit_once('@') else {
        bail!("invalid --secret '{spec}': expected NAME=VALUE@HOST[,HOST2...]");
    };
    let Some((name, value)) = lhs.split_once('=') else {
        bail!("invalid --secret '{spec}': expected NAME=VALUE@HOST[,HOST2...]");
    };
    let name = name.trim();
    let hosts: Vec<String> = hosts_part
        .split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_owned)
        .collect();
    if name.is_empty() || value.is_empty() || hosts.is_empty() {
        bail!("invalid --secret '{spec}': NAME, VALUE, and at least one HOST must be non-empty");
    }
    Ok((name.to_owned(), value.to_owned(), hosts))
}

/// Parses `--secret-env NAME@HOST[,HOST2...]`, reading `NAME` from the parent process environment.
pub fn parse_secret_env_spec(spec: &str) -> Result<(String, String, Vec<String>)> {
    let Some((name_part, hosts_part)) = spec.rsplit_once('@') else {
        bail!("invalid --secret-env '{spec}': expected NAME@HOST[,HOST2...]");
    };
    let name = name_part.trim();
    let hosts: Vec<String> = hosts_part
        .split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_owned)
        .collect();
    if name.is_empty() || hosts.is_empty() {
        bail!("invalid --secret-env '{spec}': NAME and at least one HOST must be non-empty");
    }
    let value = std::env::var(name).map_err(|_| {
        anyhow::anyhow!("environment variable '{name}' referenced by --secret-env is not set")
    })?;
    if value.is_empty() {
        bail!("environment variable '{name}' referenced by --secret-env is empty");
    }
    Ok((name.to_owned(), value, hosts))
}

fn build_exec_request(
    command: &[String],
    root: &Path,
    mode: ExecMode,
    timeout_secs: Option<u64>,
) -> Result<ExecRequest> {
    let Some((program, rest)) = command.split_first() else {
        bail!("missing command after `--`");
    };

    // Always preserve the exact requested binary (e.g. `bash` vs `sh`) and arguments;
    // `CommandSupervisor::run` uses `CommandPolicyGuard::evaluate_argv` which recursively
    // inspects `sh -c` / `bash -c` scripts via `tree-sitter-bash`.
    let mut req = ExecRequest::shell(program.clone(), root).with_mode(mode);
    req.timeout_ms = timeout_secs.map(|s| s.saturating_mul(1_000));
    req.args = Some(rest.to_vec());
    Ok(req)
}

fn shell_escape_single(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

fn shell_escape_display(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_owned();
    }
    if arg.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'=' | b'@')
    }) {
        return arg.to_owned();
    }
    shell_escape_single(arg)
}

fn format_command_summary(command: &[String]) -> String {
    command
        .iter()
        .map(|a| shell_escape_display(a))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::resolve_exec_mode;
    use blood_exec::ExecMode;

    #[test]
    fn resolve_exec_mode_switches_to_piped_when_not_tty() {
        assert_eq!(
            resolve_exec_mode(false, false, false, false, false),
            (ExecMode::Piped, false)
        );
        assert_eq!(
            resolve_exec_mode(false, false, false, true, false),
            (ExecMode::Piped, false)
        );
        assert_eq!(
            resolve_exec_mode(false, false, false, false, true),
            (ExecMode::Piped, false)
        );
        assert_eq!(
            resolve_exec_mode(false, false, true, true, true),
            (ExecMode::Piped, false)
        );
    }

    #[test]
    fn resolve_exec_mode_uses_pty_on_interactive_tty_or_explicit_pty_flag() {
        assert_eq!(
            resolve_exec_mode(false, false, false, true, true),
            (ExecMode::Pty, true)
        );
        assert_eq!(
            resolve_exec_mode(false, true, false, false, false),
            (ExecMode::Pty, false)
        );
        assert_eq!(
            resolve_exec_mode(true, false, false, true, true),
            (ExecMode::Piped, false)
        );
    }
}

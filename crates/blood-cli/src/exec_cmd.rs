//! Execution (`blood run`) and hermetic offline VCR replay (`blood replay`) command handlers.

use crate::config::load_and_apply_config;
use anyhow::{Result, bail};
use blood_core::{StepId, StepKind, now_ms};
use blood_exec::{
    CircuitBreakerConfig, CircuitBreakerState, CommandPolicyGuard, CommandSupervisor, ExecError,
    ExecMode, ExecRequest, IsolationTier, PolicyConfig,
};
use blood_proxy::{
    EphemeralCa, MitmProxy, PhantomVault, ProxyConfig, VCR_ARTIFACT_KIND, VcrCassette, VcrExchange,
    VcrMode,
};
use blood_store::{BloodStore, DirtyTracker};
use serde::Serialize;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::NamedTempFile;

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
    pub command: Vec<String>,
}

/// Options for `blood replay`.
pub struct ReplayOptions {
    pub target: String,
    pub timeout_secs: Option<u64>,
    pub piped: bool,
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

/// RAII temporary CA certificate file stored inside `.blood/` with unique random name
/// and `0o600` permissions via `tempfile::NamedTempFile::new_in`.
struct TempCaFile {
    file: NamedTempFile,
}

impl TempCaFile {
    fn write(root: &Path, pem: &str) -> Result<Self> {
        let dir = root.join(".blood");
        fs::create_dir_all(&dir)?;
        let mut file = tempfile::Builder::new()
            .prefix("ephemeral-ca-")
            .suffix(".pem")
            .tempfile_in(&dir)?;
        file.write_all(pem.as_bytes())?;
        file.flush()?;
        Ok(Self { file })
    }

    fn path(&self) -> &Path {
        self.file.path()
    }
}

struct SignalWatcher {
    cancel_flag: Arc<AtomicBool>,
    signal_exit_code: Arc<AtomicI32>,
    task: tokio::task::JoinHandle<()>,
}

impl SignalWatcher {
    fn install(rt: &tokio::runtime::Runtime) -> Self {
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let signal_exit_code = Arc::new(AtomicI32::new(130));
        let flag_clone = Arc::clone(&cancel_flag);
        let code_clone = Arc::clone(&signal_exit_code);

        let task = rt.spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut sigterm = signal(SignalKind::terminate()).ok();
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
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
                code_clone.store(130, Ordering::SeqCst);
                flag_clone.store(true, Ordering::SeqCst);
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

    let timeout_secs = opts.timeout_secs.unwrap_or(effective.timeout_secs);
    let mut request = build_exec_request(&opts.command, root, opts.piped, timeout_secs)?;
    request.apply_seccomp = effective.apply_seccomp;
    request = request.with_vault(&vault);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let sig_watcher = SignalWatcher::install(&rt);
    request.cancel_flag = Some(Arc::clone(&sig_watcher.cancel_flag));

    let ca = Arc::new(EphemeralCa::generate()?);
    let ca_file = TempCaFile::write(root, ca.ca_cert_pem())?;
    let vault_arc = Arc::new(Mutex::new(vault.clone()));
    let cassette_arc = Arc::new(Mutex::new(VcrCassette::new()));

    let proxy_cfg = ProxyConfig {
        no_proxy: effective.no_proxy.clone(),
        vcr_mode: if opts.vcr_record {
            VcrMode::Record
        } else {
            VcrMode::Passthrough
        },
        ..ProxyConfig::default()
    };

    let proxy_handle = rt.block_on(MitmProxy::start(
        proxy_cfg,
        Arc::clone(&ca),
        Arc::clone(&vault_arc),
        Arc::clone(&cassette_arc),
        None,
    ))?;

    let proxy_url = proxy_handle.proxy_url();
    let proxy_env = proxy_handle.child_env_vars(ca_file.path())?;
    for (k, v) in proxy_env {
        request.env.insert(k, v);
    }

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

    let dirty_tracker = DirtyTracker::watch(root).ok();

    let supervisor = CommandSupervisor::new(root)
        .with_policy_guard(Some(policy_guard))
        .with_vault_mask(&vault)?;

    let display_cmd = format_command_summary(&opts.command);
    let started_exec_ms = now_ms();
    let exec_result = supervisor.run(&request, Some(&mut breaker), Some(&mut store));

    // Always drain & shut down proxy and drop ephemeral CA file before persisting or returning.
    rt.block_on(proxy_handle.shutdown());
    let recorded_exchanges: Vec<VcrExchange> = cassette_arc
        .lock()
        .map(|guard| guard.exchanges().to_vec())
        .unwrap_or_default();
    drop(ca_file);

    let signal_code = sig_watcher.exit_code();
    sig_watcher.stop();

    // Persist recorded VCR exchanges even if the command timed out, was cancelled, or tripped a breaker.
    let mut vcr_exchanges_recorded = 0_usize;
    if opts.vcr_record {
        for exchange in &recorded_exchanges {
            let _ = VcrCassette::persist_exchange(&mut store, exchange)?;
            vcr_exchanges_recorded += 1;
        }
    }

    match exec_result {
        Ok(outcome) => {
            let (snapshot_step_id, files_changed) = capture_post_run_snapshot(
                &mut store,
                dirty_tracker.as_ref(),
                &format!("Post-run snapshot: {}", outcome.command),
            )?;

            Ok(RunOutput {
                command: outcome.command,
                exit_code: outcome.exit_code,
                duration_ms: outcome.duration_ms,
                isolation_tier: outcome.isolation_tier,
                proxy_url,
                step_id: outcome.step_id,
                snapshot_step_id,
                files_changed,
                vcr_exchanges_recorded,
                output: outcome.output,
            })
        }
        Err(ExecError::Cancelled) => {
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
                    None,
                    Some(&meta),
                )
                .ok();
            let (snapshot_step_id, files_changed) = capture_post_run_snapshot(
                &mut store,
                dirty_tracker.as_ref(),
                &format!("Partial post-signal snapshot: {display_cmd}"),
            )?;

            Ok(RunOutput {
                command: display_cmd,
                exit_code: signal_code,
                duration_ms,
                isolation_tier: if opts.piped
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
                output: String::new(),
            })
        }
        Err(err) => {
            // Persist any partial working-tree modifications before propagating timeout/breaker/policy error.
            let _ = capture_post_run_snapshot(
                &mut store,
                dirty_tracker.as_ref(),
                &format!("Partial snapshot on error ({display_cmd})"),
            );
            Err(err.into())
        }
    }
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

    let timeout_secs = opts.timeout_secs.unwrap_or(effective.timeout_secs);
    let mut request = build_exec_request(&opts.command, root, opts.piped, timeout_secs)?;
    request.apply_seccomp = effective.apply_seccomp;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let sig_watcher = SignalWatcher::install(&rt);
    request.cancel_flag = Some(Arc::clone(&sig_watcher.cancel_flag));

    let ca = Arc::new(EphemeralCa::generate()?);
    let ca_file = TempCaFile::write(root, ca.ca_cert_pem())?;
    let vault_arc = Arc::new(Mutex::new(PhantomVault::new()));
    let cassette_arc = Arc::new(Mutex::new(cassette));

    let proxy_cfg = ProxyConfig {
        no_proxy: effective.no_proxy.clone(),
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

    let proxy_env = proxy_handle.child_env_vars(ca_file.path())?;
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
    drop(ca_file);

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

fn capture_post_run_snapshot(
    store: &mut BloodStore,
    dirty_tracker: Option<&DirtyTracker>,
    summary: &str,
) -> Result<(Option<String>, usize)> {
    let dirty_paths = dirty_tracker.map(DirtyTracker::take_dirty);
    if let Some(ref paths) = dirty_paths
        && !paths.is_empty()
    {
        let (snap_step, changes) =
            store.snapshot_working_tree(summary, StepKind::FsSnapshot, Some(paths.as_slice()))?;
        if !changes.is_empty() {
            return Ok((Some(snap_step.id.to_string()), changes.len()));
        }
    }

    // Fallback to full scan if watcher was unavailable or missed fast writes.
    let status_after = store.status()?;
    if !status_after.dirty_changes.is_empty() {
        let (snap_step, changes) =
            store.snapshot_working_tree(summary, StepKind::FsSnapshot, None)?;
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
    piped: bool,
    timeout_secs: u64,
) -> Result<ExecRequest> {
    let Some((program, rest)) = command.split_first() else {
        bail!("missing command after `--`");
    };
    let mode = if piped {
        ExecMode::Piped
    } else {
        ExecMode::Pty
    };
    let timeout_ms = timeout_secs.saturating_mul(1_000);

    // Always preserve the exact requested binary (e.g. `bash` vs `sh`) and arguments;
    // `CommandSupervisor::run` uses `CommandPolicyGuard::evaluate_argv` which recursively
    // inspects `sh -c` / `bash -c` scripts via `tree-sitter-bash`.
    let mut req = ExecRequest::shell(program.clone(), root)
        .with_mode(mode)
        .with_timeout_ms(timeout_ms);
    req.args = Some(rest.to_vec());
    Ok(req)
}

fn format_command_summary(command: &[String]) -> String {
    command.join(" ")
}

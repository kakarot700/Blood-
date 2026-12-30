//! Execution (`blood run`) and hermetic offline VCR replay (`blood replay`) command handlers.

use anyhow::{Result, bail};
use blood_core::{BloodError, StepId, StepKind, now_ms};
use blood_exec::{
    CircuitBreakerConfig, CircuitBreakerState, CommandPolicyGuard, CommandSupervisor, ExecError,
    ExecMode, ExecRequest, IsolationTier, PolicyConfig,
};
use blood_proxy::{
    EphemeralCa, MitmProxy, PhantomVault, ProxyConfig, VCR_ARTIFACT_KIND, VcrCassette, VcrExchange,
    VcrMode,
};
use blood_store::BloodStore;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Options for `blood run`.
pub struct RunOptions {
    pub secrets: Vec<String>,
    pub vcr_record: bool,
    pub max_steps: Option<u64>,
    pub max_cost: Option<f64>,
    pub max_repeats: Option<usize>,
    pub timeout_secs: u64,
    pub piped: bool,
    pub command: Vec<String>,
}

/// Options for `blood replay`.
pub struct ReplayOptions {
    pub target: String,
    pub timeout_secs: u64,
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

struct TempCaFile {
    path: PathBuf,
}

impl TempCaFile {
    fn write(root: &Path, pem: &str) -> Result<Self> {
        let dir = root.join(".blood");
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!(
            "ephemeral-ca-{}-{}.pem",
            std::process::id(),
            now_ms()
        ));
        fs::write(&path, pem)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempCaFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Executes `blood run`.
pub fn execute_run(root: &Path, opts: RunOptions) -> Result<RunOutput> {
    let mut store = BloodStore::open(root)?;
    let mut vault = PhantomVault::new();
    for spec in &opts.secrets {
        let (name, value, hosts) = parse_secret_spec(spec)?;
        vault.register(&name, &value, hosts)?;
    }

    let policy_cfg = PolicyConfig {
        custom_rules: store.config().policies.clone(),
        ..PolicyConfig::default()
    };
    let policy_guard = CommandPolicyGuard::new(root, policy_cfg);

    let (mut request, shell_script_for_policy) =
        build_exec_request(&opts.command, root, opts.piped, opts.timeout_secs)?;
    request = request.with_vault(&vault);

    // Pre-check AST policy before starting proxy/command so policy denials are recorded cleanly.
    if let Err(err) = policy_guard
        .evaluate(&shell_script_for_policy)?
        .into_result()
    {
        if let ExecError::PolicyDenied {
            ref rule,
            ref command,
            ref reason,
        } = err
        {
            let meta = serde_json::json!({
                "policy_denied": true,
                "rule": rule,
                "command": command,
                "reason": reason,
            })
            .to_string();
            let _ = store.record_step(
                StepKind::ExecCommand,
                &format!("DENIED [{rule}]: {command}"),
                None,
                Some(&meta),
            );
        }
        return Err(err.into());
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let ca = Arc::new(EphemeralCa::generate()?);
    let ca_file = TempCaFile::write(root, ca.ca_cert_pem())?;
    let vault_arc = Arc::new(Mutex::new(vault.clone()));
    let cassette_arc = Arc::new(Mutex::new(VcrCassette::new()));

    let proxy_cfg = ProxyConfig {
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

    let mut breaker_cfg = CircuitBreakerConfig::default();
    if let Some(ms) = opts.max_steps {
        breaker_cfg.max_steps = Some(ms);
    }
    if let Some(mc) = opts.max_cost {
        breaker_cfg.max_cost_usd = Some(mc);
    }
    if let Some(mr) = opts.max_repeats {
        breaker_cfg.max_consecutive_repeats = Some(mr);
    }
    let started_ms = u64::try_from(now_ms()).unwrap_or(0);
    let mut breaker = CircuitBreakerState::new(breaker_cfg, started_ms);

    let supervisor = CommandSupervisor::new(root)
        .with_policy_guard(Some(policy_guard))
        .with_vault_mask(&vault)?;

    let exec_result = supervisor.run(&request, Some(&mut breaker), Some(&mut store));

    // Always shut down the proxy cleanly before returning.
    let recorded_exchanges: Vec<VcrExchange> = cassette_arc
        .lock()
        .map(|guard| guard.exchanges().to_vec())
        .unwrap_or_default();
    rt.block_on(proxy_handle.shutdown());

    let outcome = exec_result?;

    let mut vcr_exchanges_recorded = 0_usize;
    if opts.vcr_record {
        for exchange in &recorded_exchanges {
            let _ = VcrCassette::persist_exchange(&mut store, exchange)?;
            vcr_exchanges_recorded += 1;
        }
    }

    // Capture post-run working-tree snapshot if the command modified tracked/new files.
    let status_after = store.status()?;
    let (snapshot_step_id, files_changed) = if !status_after.dirty_changes.is_empty() {
        let (snap_step, changes) = store.snapshot_working_tree(
            &format!("Post-run snapshot: {}", outcome.command),
            StepKind::FsSnapshot,
            None,
        )?;
        (Some(snap_step.id.to_string()), changes.len())
    } else {
        (None, 0)
    };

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

/// Executes `blood replay`.
pub fn execute_replay(root: &Path, opts: ReplayOptions) -> Result<ReplayOutput> {
    let store = BloodStore::open(root)?;
    let cassette = load_vcr_cassette_for_target(&store, &opts.target)?;
    let loaded_exchanges = cassette.len();

    let (mut request, _) = build_exec_request(&opts.command, root, opts.piped, opts.timeout_secs)?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let ca = Arc::new(EphemeralCa::generate()?);
    let ca_file = TempCaFile::write(root, ca.ca_cert_pem())?;
    let vault_arc = Arc::new(Mutex::new(PhantomVault::new()));
    let cassette_arc = Arc::new(Mutex::new(cassette));

    let proxy_cfg = ProxyConfig {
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

    let supervisor = CommandSupervisor::new(root);
    let outcome = supervisor.run(&request, None, None);

    let remaining_exchanges = cassette_arc
        .lock()
        .map(|guard| {
            // Count remaining exchanges by checking total minus consumed.
            // VcrCassette::ordered retains original count; we approximate replayed via loaded.
            guard.len()
        })
        .unwrap_or(loaded_exchanges);
    rt.block_on(proxy_handle.shutdown());

    let outcome = outcome?;
    let replayed_exchanges = loaded_exchanges.saturating_sub(remaining_exchanges);

    Ok(ReplayOutput {
        target: opts.target,
        command: outcome.command,
        exit_code: outcome.exit_code,
        duration_ms: outcome.duration_ms,
        loaded_exchanges,
        replayed_exchanges,
        output: outcome.output,
    })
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

    if cassette.is_empty() && !is_session_match && step_filter.is_none() {
        return Err(BloodError::NotFound {
            entity: "vcr target",
            id: target.to_owned(),
        }
        .into());
    }

    Ok(cassette)
}

fn parse_secret_spec(spec: &str) -> Result<(String, String, Vec<String>)> {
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

fn build_exec_request(
    command: &[String],
    root: &Path,
    piped: bool,
    timeout_secs: u64,
) -> Result<(ExecRequest, String)> {
    let Some((program, rest)) = command.split_first() else {
        bail!("missing command after `--`");
    };
    let mode = if piped {
        ExecMode::Piped
    } else {
        ExecMode::Pty
    };
    let timeout_ms = timeout_secs.saturating_mul(1_000);

    // If invoked as `sh -c <script>` or `bash -c <script>`, unwrap the shell script so
    // `CommandPolicyGuard` evaluates the full bash AST directly.
    if matches!(program.as_str(), "sh" | "bash" | "/bin/sh" | "/bin/bash")
        && rest.len() == 2
        && rest[0] == "-c"
    {
        let script = rest[1].clone();
        let req = ExecRequest::shell(script.clone(), root)
            .with_mode(mode)
            .with_timeout_ms(timeout_ms);
        return Ok((req, script));
    }

    let joined_for_policy = command
        .iter()
        .map(|arg| shell_quote_for_policy(arg))
        .collect::<Vec<_>>()
        .join(" ");

    let mut req = ExecRequest::shell(program.clone(), root)
        .with_mode(mode)
        .with_timeout_ms(timeout_ms);
    req.args = Some(rest.to_vec());
    Ok((req, joined_for_policy))
}

fn shell_quote_for_policy(arg: &str) -> String {
    if arg.is_empty()
        || arg
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '$' | '`' | '\\'))
    {
        format!("'{}'", arg.replace('\'', "'\\''"))
    } else {
        arg.to_owned()
    }
}

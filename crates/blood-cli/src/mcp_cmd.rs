//! `blood mcp` subcommand handlers (`blood mcp stdio` and `blood mcp http`).

use crate::config::load_and_apply_config;
use crate::exec_cmd::{parse_secret_env_spec, parse_secret_spec};
use anyhow::{Result, bail};
use blood_core::{StepId, now_ms};
use blood_mcp::{
    HttpMcpProxy, HttpMcpProxyConfig, MCP_ARTIFACT_KIND, McpCassette, McpExchange,
    StdioProxyConfig, proxy_stdio_streams, run_stdio_child_proxy,
};
use blood_proxy::{PhantomVault, VcrMode};
use blood_store::BloodStore;
use serde::Serialize;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::io::{BufReader, stdin, stdout};

/// Options for `blood mcp stdio`.
pub struct McpStdioOptions {
    pub vcr_record: bool,
    pub vcr_replay: Option<String>,
    pub secrets: Vec<String>,
    pub secret_envs: Vec<String>,
    pub command: Vec<String>,
}

/// Options for `blood mcp http`.
pub struct McpHttpOptions {
    pub upstream: Option<String>,
    pub listen: String,
    pub vcr_record: bool,
    pub vcr_replay: Option<String>,
    pub secrets: Vec<String>,
    pub secret_envs: Vec<String>,
    pub auth_token: Option<String>,
}

/// Structured output emitted by `blood mcp http` on startup / shutdown.
#[derive(Debug, Serialize)]
pub struct McpHttpSummary {
    pub endpoint_url: String,
    pub vcr_mode: VcrMode,
    pub recorded_exchanges: usize,
    pub started_at_ms: i64,
}

/// Executes `blood mcp stdio`.
///
/// Note: stdout is strictly reserved for the MCP JSON-RPC 2.0 stream, so no banner or
/// summary is printed to stdout.
pub fn execute_mcp_stdio(root: &Path, opts: McpStdioOptions) -> Result<i32> {
    let mut store = BloodStore::open(root)?;
    let effective = load_and_apply_config(root, &mut store)?;
    let vault = build_vault(&opts.secrets, &opts.secret_envs)?;

    let (vcr_mode, cassette) = match opts.vcr_replay.as_deref() {
        Some(target) => (
            VcrMode::ReplayStrict,
            load_mcp_cassette_for_target(&store, target)?,
        ),
        None if opts.vcr_record => (VcrMode::Record, McpCassette::new()),
        None => (VcrMode::Passthrough, McpCassette::new()),
    };

    let cassette_arc = Arc::new(Mutex::new(cassette));
    let store_arc = Arc::new(Mutex::new(store));
    let vault_arc = Arc::new(Mutex::new(vault));

    let cfg = StdioProxyConfig {
        vcr_mode,
        policies: effective.blood_config.policies,
        cassette: Arc::clone(&cassette_arc),
        store: Some(Arc::clone(&store_arc)),
        vault: Some(Arc::clone(&vault_arc)),
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let run_res: Result<()> = rt.block_on(async move {
        let client_in = BufReader::new(stdin());
        let client_out = stdout();
        if vcr_mode == VcrMode::ReplayStrict && opts.command.is_empty() {
            let _ = proxy_stdio_streams::<_, _, BufReader<tokio::io::Empty>, tokio::io::Sink>(
                client_in, client_out, None, cfg,
            )
            .await?;
        } else {
            let Some((program, args)) = opts.command.split_first() else {
                bail!(
                    "missing MCP server command after `--` (required unless --vcr-replay is set)"
                );
            };
            let _ = run_stdio_child_proxy(program, args, client_in, client_out, cfg).await?;
        }
        Ok(())
    });

    run_res?;
    Ok(0)
}

/// Executes `blood mcp http`.
pub fn execute_mcp_http(root: &Path, opts: McpHttpOptions, json: bool) -> Result<McpHttpSummary> {
    let mut store = BloodStore::open(root)?;
    let effective = load_and_apply_config(root, &mut store)?;
    let vault = build_vault(&opts.secrets, &opts.secret_envs)?;

    let listen_addr: SocketAddr = opts.listen.parse()?;
    let (vcr_mode, cassette) = match opts.vcr_replay.as_deref() {
        Some(target) => (
            VcrMode::ReplayStrict,
            load_mcp_cassette_for_target(&store, target)?,
        ),
        None if opts.vcr_record => (VcrMode::Record, McpCassette::new()),
        None => (VcrMode::Passthrough, McpCassette::new()),
    };

    if vcr_mode != VcrMode::ReplayStrict && opts.upstream.is_none() {
        bail!("--upstream <URL> is required unless --vcr-replay is specified");
    }

    let cassette_arc = Arc::new(Mutex::new(cassette));
    let store_arc = Arc::new(Mutex::new(store));
    let vault_arc = Arc::new(Mutex::new(vault));

    let auth_token = opts.auth_token.or_else(|| {
        std::env::var("BLOOD_MCP_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
    });

    let cfg = HttpMcpProxyConfig {
        listen_addr,
        upstream_url: opts.upstream,
        vcr_mode,
        policies: effective.blood_config.policies,
        cassette: Arc::clone(&cassette_arc),
        store: Some(Arc::clone(&store_arc)),
        vault: Some(Arc::clone(&vault_arc)),
        upstream_tls_roots: None,
        auth_token,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let started_at_ms = now_ms();
    let endpoint_url = rt.block_on(async move {
        let handle = HttpMcpProxy::start(cfg).await?;
        let url = handle.endpoint_url();
        if !json {
            eprintln!("blood mcp http listening on {url} (Ctrl-C to stop)");
            eprintln!("Authorization: Bearer {}", handle.auth_token());
        }
        wait_for_shutdown_signal().await;
        handle.shutdown().await;
        Ok::<String, anyhow::Error>(url)
    })?;

    let recorded_exchanges = cassette_arc.lock().map(|g| g.len()).unwrap_or(0);

    Ok(McpHttpSummary {
        endpoint_url,
        vcr_mode,
        recorded_exchanges,
        started_at_ms,
    })
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn build_vault(secrets: &[String], secret_envs: &[String]) -> Result<PhantomVault> {
    let mut vault = PhantomVault::new();
    for spec in secrets {
        let (name, value, hosts) = parse_secret_spec(spec)?;
        vault.register(&name, &value, hosts)?;
    }
    for spec in secret_envs {
        let (name, value, hosts) = parse_secret_env_spec(spec)?;
        vault.register(&name, &value, hosts)?;
    }
    Ok(vault)
}

fn load_mcp_cassette_for_target(store: &BloodStore, target: &str) -> Result<McpCassette> {
    let session = store.active_session()?;
    let is_session_match = target == "latest" || target == session.id.as_str();
    if is_session_match {
        return Ok(McpCassette::load_from_store(store)?);
    }

    let step_id = StepId::new(target)?;
    let _ = store.get_step(&step_id)?;
    let artifacts = store.list_artifacts(Some(MCP_ARTIFACT_KIND))?;
    let mut cassette = McpCassette::new();
    for art in &artifacts {
        if art.step_id.as_ref() != Some(&step_id) {
            continue;
        }
        let bytes = store.get_artifact_bytes(&art.blob_hash)?;
        let ex: McpExchange = serde_json::from_slice(&bytes)?;
        cassette.record(ex.request, ex.response);
    }
    if cassette.is_empty() && !artifacts.is_empty() {
        return Ok(McpCassette::load_from_store(store)?);
    }
    Ok(cassette)
}

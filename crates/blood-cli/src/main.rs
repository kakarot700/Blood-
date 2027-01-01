//! Entrypoint for the `blood` CLI binary.

mod activate_cmd;
mod agent_hooks;
mod bundle_cmd;
mod cli;
mod config;
mod daemon_cmd;
mod env_detect;
mod exec_cmd;
mod hook_cmd;
mod mcp_cmd;
mod output;
mod self_update_cmd;
mod setup_cmd;
mod skill_cmd;
mod verify_cmd;

use agent_hooks::{
    InstallHooksOptions, execute_hook_event, execute_install_hooks, parse_agent_list,
};
use anyhow::Result;
use blood_core::{BloodError, ExitCode, FileChange, Step, StepId, StepKind};
use blood_exec::{ExecError, IsolationTier, probe_capabilities};
use blood_mcp::run_native_mcp_server;
use blood_store::{BloodStore, DoctorCheck, DoctorReport, RewindMode};
use blood_verify::{
    render_github_annotations_with_workspace, render_gitlab_code_quality, render_sarif,
    resolve_git_root,
};
use clap::{Parser, error::ErrorKind};
use cli::{
    BundleCommand, Cli, Command, DaemonCommand, HookCommand, McpCommand, SelfCommand, SkillCommand,
    VerifyFormat,
};
use config::{ensure_gitignore_has_blood, load_blood_toml, write_default_blood_toml_if_missing};
use daemon_cmd::{
    DaemonStartOptions, execute_daemon_serve, execute_daemon_start, execute_daemon_status,
    execute_daemon_stop,
};
use env_detect::{ColorChoice, EnvContext};
use exec_cmd::{ReplayOptions, RunOptions};
use mcp_cmd::{McpHttpOptions, McpStdioOptions};
use output::{DoctorFix, DoctorOutput, RenderContext, UninitializedStatusOutput};
use self_update_cmd::{SelfUpdateOptions, execute_self_update};
use serde::Serialize;
use setup_cmd::{SetupOptions, execute_setup};
use skill_cmd::{execute_skill_install, resolve_home_dir};
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use verify_cmd::ExportSummaryOutput;

#[derive(Serialize)]
struct CheckpointOutput {
    step: Step,
    changes: Vec<FileChange>,
}

#[derive(Serialize)]
struct ForkOutput {
    branch: blood_core::Branch,
    switched: bool,
}

#[derive(Serialize)]
struct ErrorOutput {
    error: String,
    exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conflicting_paths: Option<Vec<String>>,
}

fn main() {
    let raw_json_flag = std::env::args_os().any(|a| a == "--json");

    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                process::exit(ExitCode::OK);
            }
            if raw_json_flag {
                let payload = ErrorOutput {
                    error: err.to_string().trim().to_owned(),
                    exit_code: ExitCode::USAGE,
                    code_kind: Some("usage_error"),
                    rule: None,
                    conflicting_paths: None,
                };
                if let Ok(serialized) = serde_json::to_string_pretty(&payload) {
                    eprintln!("{serialized}");
                } else {
                    let _ = err.print();
                }
            } else {
                let _ = err.print();
            }
            process::exit(ExitCode::USAGE);
        }
    };

    let json = cli.json;

    match run(cli) {
        Ok(code) => process::exit(code),
        Err(err) => {
            let payload = classify_error(&err);
            let exit_code = payload.exit_code;

            if json {
                if let Ok(serialized) = serde_json::to_string_pretty(&payload) {
                    eprintln!("{serialized}");
                } else {
                    eprintln!("error: {err:#}");
                }
            } else {
                eprintln!("error: {err:#}");
            }
            process::exit(exit_code);
        }
    }
}

fn classify_error(err: &anyhow::Error) -> ErrorOutput {
    if let Some(blood_err) = err.downcast_ref::<BloodError>() {
        let conflicting_paths = match blood_err {
            BloodError::RewindConflict {
                conflicting_paths, ..
            } => Some(conflicting_paths.clone()),
            _ => None,
        };
        return ErrorOutput {
            error: format!("{err:#}"),
            exit_code: blood_err.exit_code(),
            code_kind: Some("blood_error"),
            rule: None,
            conflicting_paths,
        };
    }

    if let Some(exec_err) = err.downcast_ref::<ExecError>() {
        return match exec_err {
            ExecError::PolicyDenied { rule, .. } => ErrorOutput {
                error: format!("{err:#}"),
                exit_code: ExitCode::POLICY_DENIED,
                code_kind: Some("policy_denied"),
                rule: Some(rule.clone()),
                conflicting_paths: None,
            },
            ExecError::CircuitBreakerTripped { .. } => ErrorOutput {
                error: format!("{err:#}"),
                exit_code: ExitCode::CIRCUIT_BREAKER,
                code_kind: Some("circuit_breaker_tripped"),
                rule: None,
                conflicting_paths: None,
            },
            _ => ErrorOutput {
                error: format!("{err:#}"),
                exit_code: ExitCode::ERROR,
                code_kind: Some("exec_error"),
                rule: None,
                conflicting_paths: None,
            },
        };
    }

    ErrorOutput {
        error: format!("{err:#}"),
        exit_code: ExitCode::ERROR,
        code_kind: None,
        rule: None,
        conflicting_paths: None,
    }
}

fn resolve_dir(dir: Option<PathBuf>, walk_up_for_blood: bool) -> Result<PathBuf> {
    if let Some(path) = dir {
        // Anchor a relative `--dir` (e.g. `--dir .`) at the process cwd.
        // Returning it verbatim let the policy guard's workspace root
        // degenerate to `/`, disabling symlink/taint checks for that run.
        if path.is_absolute() {
            return Ok(path);
        }
        return Ok(std::env::current_dir()?.join(path));
    }
    let cwd = std::env::current_dir()?;
    if !walk_up_for_blood {
        return Ok(cwd);
    }
    for ancestor in cwd.ancestors() {
        if ancestor.join(".blood").join("blood.db").is_file() {
            return Ok(ancestor.to_path_buf());
        }
    }
    Ok(cwd)
}

fn parse_cfg_color(raw: Option<&str>) -> Option<ColorChoice> {
    let val = raw?.trim().to_ascii_lowercase();
    match val.as_str() {
        "auto" => Some(ColorChoice::Auto),
        "always" | "1" | "true" => Some(ColorChoice::Always),
        "never" | "0" | "false" => Some(ColorChoice::Never),
        _ => None,
    }
}

fn build_render_context(root: &Path, cli: &Cli) -> RenderContext {
    let detected = EnvContext::detect();
    let ui_cfg = load_blood_toml(root).ok().flatten().map(|t| t.ui);
    let cfg_color = ui_cfg
        .as_ref()
        .and_then(|u| parse_cfg_color(u.color.as_deref()));
    let cfg_ascii = ui_cfg.as_ref().and_then(|u| u.ascii);
    let cfg_hyperlinks = ui_cfg.as_ref().and_then(|u| u.hyperlinks);
    let cfg_quiet = ui_cfg.as_ref().and_then(|u| u.quiet).unwrap_or(false);

    let env = detected.with_overrides(
        cli.color,
        cli.no_color,
        cfg_color,
        cfg_ascii,
        cfg_hyperlinks,
    );
    let quiet = if cli.quiet > 0 {
        cli.quiet
    } else if env.quiet_env || cfg_quiet {
        1
    } else {
        0
    };
    RenderContext::new(env, quiet, cli.json)
}

fn run(cli: Cli) -> Result<i32> {
    // Fast-path hook-event before any extra filesystem/config work (<10ms, fail-open).
    if let Command::HookEvent { ref agent } = cli.command {
        let cwd = cli
            .dir
            .clone()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        return Ok(execute_hook_event(agent, &cwd));
    }

    let walk_up_for_blood = !matches!(
        cli.command,
        Command::Init { .. }
            | Command::Hook { .. }
            | Command::InstallHooks { .. }
            | Command::Setup { .. }
            | Command::Activate { .. }
            | Command::Skill { .. }
            | Command::Daemon { .. }
            | Command::SelfCmd { .. }
            | Command::Verify {
                git_diff: Some(_),
                ..
            }
            | Command::Verify { staged: true, .. }
    );
    let explicit_dir = cli.dir.clone();
    let root = resolve_dir(cli.dir.clone(), walk_up_for_blood)?;
    let rctx = build_render_context(&root, &cli);
    let json = cli.json;

    match cli.command {
        Command::HookEvent { .. } => Ok(ExitCode::OK),
        Command::Init { name } => {
            if !root.join(".blood").join("blood.db").exists() {
                let _ = write_default_blood_toml_if_missing(&root)?;
                let _ = ensure_gitignore_has_blood(&root)?;
            }
            let init_cfg = config::load_initial_blood_config(&root)?;
            let store = BloodStore::init_with_config(&root, name.as_deref(), init_cfg)?;
            let status = store.status()?;
            output::emit(&rctx, &status, output::format_init)?;
            Ok(ExitCode::OK)
        }
        Command::Run {
            secrets,
            secret_envs,
            vcr_record,
            max_steps,
            max_cost,
            max_repeats,
            timeout_secs,
            piped,
            pty,
            no_proxy,
            no_shims,
            command,
        } => {
            let res = exec_cmd::execute_run(
                &root,
                RunOptions {
                    secrets,
                    secret_envs,
                    vcr_record,
                    max_steps,
                    max_cost,
                    max_repeats,
                    timeout_secs,
                    piped,
                    pty,
                    no_proxy,
                    no_shims,
                    json_output: json,
                    command,
                },
            )?;
            let code = res.exit_code;
            output::emit(&rctx, &res, output::format_run)?;
            Ok(code)
        }
        Command::InternalShim { program, args } => {
            exec_cmd::execute_internal_shim(&root, &program, &args)
        }
        Command::Replay {
            target,
            timeout_secs,
            piped,
            pty,
            command,
        } => {
            let res = exec_cmd::execute_replay(
                &root,
                ReplayOptions {
                    target,
                    timeout_secs,
                    piped,
                    pty,
                    command,
                },
            )?;
            let code = res.exit_code;
            output::emit(&rctx, &res, output::format_replay)?;
            Ok(code)
        }
        Command::Mcp { action } => match action {
            McpCommand::Stdio {
                vcr_record,
                vcr_replay,
                secrets,
                secret_envs,
                command,
            } => mcp_cmd::execute_mcp_stdio(
                &root,
                McpStdioOptions {
                    vcr_record,
                    vcr_replay,
                    secrets,
                    secret_envs,
                    command,
                },
            ),
            McpCommand::Http {
                upstream,
                listen,
                vcr_record,
                vcr_replay,
                secrets,
                secret_envs,
                auth_token,
            } => {
                let summary = mcp_cmd::execute_mcp_http(
                    &root,
                    McpHttpOptions {
                        upstream,
                        listen,
                        vcr_record,
                        vcr_replay,
                        secrets,
                        secret_envs,
                        auth_token,
                    },
                    json,
                )?;
                output::emit(&rctx, &summary, output::format_mcp_http)?;
                Ok(ExitCode::OK)
            }
        },
        Command::McpServer => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(async move {
                let reader = tokio::io::BufReader::new(tokio::io::stdin());
                let writer = tokio::io::stdout();
                run_native_mcp_server(&root, reader, writer).await
            })?;
            Ok(ExitCode::OK)
        }
        Command::Checkpoint { message } => {
            let mut store = BloodStore::open(&root)?;
            let _ = config::load_and_apply_config(&root, &mut store)?;
            let (step, changes) =
                store.snapshot_working_tree(&message, StepKind::Checkpoint, None)?;
            let payload = CheckpointOutput { step, changes };
            output::emit(&rctx, &payload, |p, ctx| {
                output::format_checkpoint(&p.step, &p.changes, ctx)
            })?;
            Ok(ExitCode::OK)
        }
        Command::Log { branch, limit } => {
            let store = BloodStore::open(&root)?;
            let steps = store.log(branch.as_deref(), limit)?;
            output::emit(&rctx, &steps, |s, ctx| output::format_log(s, ctx))?;
            Ok(ExitCode::OK)
        }
        Command::Show { step_id } => {
            let store = BloodStore::open(&root)?;
            let id = store.resolve_step_ref(&step_id)?;
            let details = store.show(&id)?;
            output::emit(&rctx, &details, output::format_show)?;
            Ok(ExitCode::OK)
        }
        Command::Status => match BloodStore::open(&root) {
            Ok(mut store) => {
                let _ = config::load_and_apply_config(&root, &mut store)?;
                let status = store.status()?;
                output::emit(&rctx, &status, output::format_status)?;
                Ok(ExitCode::OK)
            }
            Err(BloodError::NotInitialized(_)) => {
                let hint = UninitializedStatusOutput {
                    initialized: false,
                    workspace_root: root.display().to_string(),
                    hint: "Run 'blood setup' or 'blood init' to start recording",
                };
                output::emit(&rctx, &hint, output::format_status_uninitialized)?;
                Ok(ExitCode::OK)
            }
            Err(err) => Err(err.into()),
        },
        Command::Rewind {
            step_id,
            stash,
            force,
        } => {
            let mut store = BloodStore::open(&root)?;
            let _ = config::load_and_apply_config(&root, &mut store)?;
            let id = store.resolve_step_ref(&step_id)?;
            let mode = if stash {
                RewindMode::Stash
            } else if force {
                RewindMode::Force
            } else {
                RewindMode::Safe
            };
            let res = store.rewind(&id, mode)?;
            output::emit(&rctx, &res, output::format_rewind)?;
            Ok(ExitCode::OK)
        }
        Command::Fork {
            branch_name,
            from,
            no_switch,
        } => {
            let mut store = BloodStore::open(&root)?;
            let _ = config::load_and_apply_config(&root, &mut store)?;
            let from_id = from.map(StepId::new).transpose()?;
            let switched = !no_switch;
            let branch = store.fork(&branch_name, from_id.as_ref(), switched)?;
            let payload = ForkOutput { branch, switched };
            output::emit(&rctx, &payload, |p, ctx| {
                output::format_fork(&p.branch, p.switched, ctx)
            })?;
            Ok(ExitCode::OK)
        }
        Command::Blame { path, step } => {
            let store = BloodStore::open(&root)?;
            let step_id = step.map(StepId::new).transpose()?;
            let lines = store.blame(&path, step_id.as_ref())?;
            output::emit(&rctx, &lines, |l, ctx| output::format_blame(l, ctx))?;
            Ok(ExitCode::OK)
        }
        Command::Verify {
            proof_file,
            base,
            head,
            git_diff,
            staged,
            format,
            output: output_path,
            strict,
            proof,
            verify_signature,
            no_verify_signature,
            signing_key,
        } => {
            let proof = proof.or(proof_file);
            let effective = verify_cmd::effective_verify_format(format, json, &rctx.env);
            let render_ctx = if output_path.is_some() {
                rctx.without_tty_escapes()
            } else {
                rctx.clone()
            };

            if let Some(proof_path) = proof {
                if matches!(effective, VerifyFormat::Sarif | VerifyFormat::Gitlab) {
                    eprintln!(
                        "blood: error: --format {:?} is not supported with --proof (use human, concise, json, or github)",
                        effective
                    );
                    return Ok(ExitCode::USAGE);
                }
                let res = verify_cmd::execute_verify_proof(
                    &proof_path,
                    verify_signature,
                    no_verify_signature,
                    signing_key.as_deref(),
                    Some(&root),
                )?;
                let code = if res.valid {
                    ExitCode::OK
                } else {
                    ExitCode::VERIFY_FAILED
                };
                if let Some(ref warning) = res.warning
                    && effective == VerifyFormat::Concise
                    && rctx.quiet == 0
                {
                    eprintln!("{warning}");
                }
                let rendered = match effective {
                    VerifyFormat::Json => serde_json::to_string_pretty(&res)?,
                    VerifyFormat::Concise => output::format_verify_proof_concise(&res),
                    VerifyFormat::Github => output::format_verify_proof_github(&res),
                    _ => output::format_verify_proof(&res, &render_ctx),
                };
                verify_cmd::emit_verify_output(&rendered, output_path.as_deref(), rctx.quiet)?;
                return Ok(code);
            }

            let tool_version = env!("CARGO_PKG_VERSION");
            let ci_project_dir = std::env::var("CI_PROJECT_DIR").ok();
            let github_workspace = std::env::var("GITHUB_WORKSPACE").ok();

            // Zero-init ergonomic fallback: `blood verify` outside `.blood/` auto-falls back
            // to `--git-diff` if inside a git repository.
            let auto_git_fallback = !staged
                && git_diff.is_none()
                && base.is_none()
                && head.is_none()
                && !root.join(".blood").join("blood.db").is_file()
                && resolve_git_root(&root).is_ok();

            if staged || git_diff.is_some() || auto_git_fallback {
                let range_opt = git_diff.as_deref().filter(|s| !s.is_empty());
                let res = verify_cmd::execute_verify_git(&root, range_opt, staged, strict)?;
                let code = if res.report.passed {
                    ExitCode::OK
                } else {
                    ExitCode::VERIFY_FAILED
                };
                let rendered = match effective {
                    VerifyFormat::Human | VerifyFormat::Text | VerifyFormat::Auto => {
                        output::format_verify_git(&res, &render_ctx)
                    }
                    VerifyFormat::Concise => output::format_verify_concise(&res.report),
                    VerifyFormat::Json => serde_json::to_string_pretty(&res)?,
                    VerifyFormat::Sarif => render_sarif(&res.report.findings, tool_version)?,
                    VerifyFormat::Github => render_github_annotations_with_workspace(
                        &res.report.findings,
                        github_workspace.as_deref(),
                    ),
                    VerifyFormat::Gitlab => {
                        render_gitlab_code_quality(&res.report.findings, ci_project_dir.as_deref())?
                    }
                };
                verify_cmd::emit_verify_output(&rendered, output_path.as_deref(), rctx.quiet)?;
                verify_cmd::maybe_append_github_step_summary(&res.report, rctx.quiet, json);
                return Ok(code);
            }

            let res = verify_cmd::execute_verify(&root, base, head, strict)?;
            let code = if res.report.passed {
                ExitCode::OK
            } else {
                ExitCode::VERIFY_FAILED
            };
            let rendered = match effective {
                VerifyFormat::Human | VerifyFormat::Text | VerifyFormat::Auto => {
                    output::format_verify(&res, &render_ctx)
                }
                VerifyFormat::Concise => output::format_verify_concise(&res.report),
                VerifyFormat::Json => serde_json::to_string_pretty(&res)?,
                VerifyFormat::Sarif => render_sarif(&res.report.findings, tool_version)?,
                VerifyFormat::Github => render_github_annotations_with_workspace(
                    &res.report.findings,
                    github_workspace.as_deref(),
                ),
                VerifyFormat::Gitlab => {
                    render_gitlab_code_quality(&res.report.findings, ci_project_dir.as_deref())?
                }
            };
            verify_cmd::emit_verify_output(&rendered, output_path.as_deref(), rctx.quiet)?;
            verify_cmd::maybe_append_github_step_summary(&res.report, rctx.quiet, json);
            Ok(code)
        }
        Command::Hook { action } => {
            let res = match action {
                HookCommand::Install { force } => hook_cmd::execute_hook_install(&root, force)?,
                HookCommand::Uninstall => hook_cmd::execute_hook_uninstall(&root)?,
            };
            output::emit(&rctx, &res, output::format_hook)?;
            Ok(ExitCode::OK)
        }
        Command::InstallHooks {
            dry_run,
            uninstall,
            mcp,
            agents,
        } => {
            let home = resolve_home_dir();
            let parsed_agents = agents.as_deref().map(parse_agent_list).transpose()?;
            let res = execute_install_hooks(
                &home,
                &InstallHooksOptions {
                    dry_run,
                    uninstall,
                    mcp,
                    agents: parsed_agents,
                    only_detected: false,
                },
            )?;
            output::emit(&rctx, &res, output::format_install_hooks)?;
            Ok(ExitCode::OK)
        }
        Command::Setup {
            dry_run,
            uninstall,
            no_shell,
            no_mcp,
            no_git_hook,
            no_skill,
        } => {
            if !dry_run && !cli.yes && !cli.no_prompt && rctx.env.is_interactive() {
                let mut stdin_lock = std::io::stdin().lock();
                let mut stderr_lock = std::io::stderr().lock();
                let prompt = if uninstall {
                    "Revert Blood setup from shell, agent hooks, MCP, skill, and git hooks?"
                } else {
                    "Configure shell activation, AI agent hooks, MCP, skill, and git pre-commit hook?"
                };
                match env_detect::prompt_confirm(
                    prompt,
                    &rctx.env,
                    cli.yes,
                    cli.no_prompt,
                    &mut stdin_lock,
                    &mut stderr_lock,
                ) {
                    env_detect::Confirmation::Yes | env_detect::Confirmation::Unavailable => {}
                    env_detect::Confirmation::No | env_detect::Confirmation::Unanswered => {
                        return Ok(ExitCode::OK);
                    }
                }
            }
            let home = resolve_home_dir();
            let res = execute_setup(
                &root,
                &home,
                &rctx.env,
                &SetupOptions {
                    dry_run,
                    uninstall,
                    no_shell,
                    no_mcp,
                    no_git_hook,
                    no_skill,
                },
            )?;
            output::emit(&rctx, &res, output::format_setup)?;
            Ok(ExitCode::OK)
        }
        Command::Activate { shell } => {
            let script = activate_cmd::render_activate_script(shell);
            output::write_stdout_checked(&script)?;
            Ok(ExitCode::OK)
        }
        Command::Skill { action } => match action {
            SkillCommand::Install { dry_run, uninstall } => {
                let home = resolve_home_dir();
                let res =
                    execute_skill_install(&home, explicit_dir.as_deref(), dry_run, uninstall)?;
                output::emit(&rctx, &res, output::format_skill_install)?;
                Ok(ExitCode::OK)
            }
        },
        Command::Daemon { action } => match action {
            DaemonCommand::Start {
                listen,
                secrets,
                secret_envs,
                foreground,
            } => {
                let res = execute_daemon_start(DaemonStartOptions {
                    listen,
                    secrets,
                    secret_envs,
                    foreground,
                })?;
                output::emit(&rctx, &res, output::format_daemon)?;
                Ok(ExitCode::OK)
            }
            DaemonCommand::Stop => {
                let res = execute_daemon_stop()?;
                output::emit(&rctx, &res, output::format_daemon)?;
                Ok(ExitCode::OK)
            }
            DaemonCommand::Status => {
                let res = execute_daemon_status()?;
                output::emit(&rctx, &res, output::format_daemon)?;
                Ok(ExitCode::OK)
            }
            DaemonCommand::Serve {
                listen,
                secrets,
                secret_envs,
                secrets_stdin,
            } => {
                execute_daemon_serve(&listen, &secrets, &secret_envs, secrets_stdin)?;
                Ok(ExitCode::OK)
            }
        },
        Command::Bundle { action } => match action {
            BundleCommand::Export {
                session,
                output: output_path,
                allow_secrets,
                signing_key,
                no_sign,
            } => {
                let res = bundle_cmd::execute_bundle_export(
                    &root,
                    &output_path,
                    bundle_cmd::BundleExportOptions {
                        session_filter: session.as_deref(),
                        allow_secrets,
                        signing_key: signing_key.as_deref(),
                        no_sign,
                    },
                )?;
                let code = if res.exported {
                    ExitCode::OK
                } else {
                    ExitCode::VERIFY_FAILED
                };
                output::emit(&rctx, &res, output::format_bundle_export)?;
                Ok(code)
            }
            BundleCommand::Replay {
                path,
                verify_signature,
                no_verify_signature,
                signing_key,
            } => {
                let res = bundle_cmd::execute_bundle_replay(
                    &path,
                    bundle_cmd::BundleReplayOptions {
                        verify_signature,
                        no_verify_signature,
                        signing_key: signing_key.as_deref(),
                        project_root: Some(&root),
                    },
                )?;
                output::emit(&rctx, &res, output::format_bundle_replay)?;
                Ok(ExitCode::OK)
            }
        },
        Command::SelfCmd { action } => match action {
            SelfCommand::Update {
                check,
                version,
                force,
                base_url,
            } => {
                let res = execute_self_update(&SelfUpdateOptions {
                    check,
                    version,
                    force,
                    base_url,
                })?;
                output::emit(&rctx, &res, output::format_self_update)?;
                Ok(ExitCode::OK)
            }
        },
        Command::Export {
            base,
            head,
            format,
            output: output_path,
            strict,
            save_artifact,
            signing_key,
        } => {
            let outcome = verify_cmd::execute_export(
                &root,
                verify_cmd::ExportOptions {
                    base,
                    head,
                    format,
                    output_path,
                    strict,
                    save_artifact,
                    force_json: json,
                    signing_key,
                },
            )?;
            if let Some(ref path) = outcome.output_path
                && json
            {
                let summary = ExportSummaryOutput {
                    output_path: path.display().to_string(),
                    attestation_hash: outcome.attestation_hash,
                    attestation_mode: outcome.attestation_mode,
                    passed: outcome.passed,
                };
                let mut s = serde_json::to_string_pretty(&summary)?;
                s.push('\n');
                output::write_stdout_checked(&s)?;
            } else {
                let mut text = outcome.rendered;
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                output::write_stdout_checked(&text)?;
            }
            if strict && !outcome.passed {
                Ok(ExitCode::VERIFY_FAILED)
            } else {
                Ok(ExitCode::OK)
            }
        }
        Command::Gc {
            dry_run,
            prune_corrupt,
        } => {
            let mut store = BloodStore::open(&root)?;
            let _ = config::load_and_apply_config(&root, &mut store)?;
            let report = store.gc_with_options(
                dry_run,
                blood_store::DEFAULT_GC_GRACE_SECS,
                prune_corrupt,
            )?;
            output::emit(&rctx, &report, output::format_gc)?;
            Ok(ExitCode::OK)
        }
        Command::Doctor { fix } => {
            let mut fixes_applied = Vec::new();
            let (workspace_initialized, mut report) = match BloodStore::open(&root) {
                Ok(mut store) => {
                    let _ = config::load_and_apply_config(&root, &mut store)?;
                    if fix {
                        apply_doctor_fixes(&root, &store, &mut fixes_applied)?;
                    }
                    (true, store.doctor()?)
                }
                Err(BloodError::NotInitialized(_)) if fix => {
                    if write_default_blood_toml_if_missing(&root)? {
                        fixes_applied.push(DoctorFix {
                            action: "created_blood_toml".to_owned(),
                            details: "created default .blood.toml".to_owned(),
                        });
                    }
                    if ensure_gitignore_has_blood(&root)? {
                        fixes_applied.push(DoctorFix {
                            action: "repaired_gitignore".to_owned(),
                            details: "added `.blood/` entry to .gitignore".to_owned(),
                        });
                    }
                    let init_cfg = config::load_initial_blood_config(&root)?;
                    let mut store = BloodStore::init_with_config(&root, None, init_cfg)?;
                    fixes_applied.push(DoctorFix {
                        action: "initialized_workspace".to_owned(),
                        details: format!("initialized .blood/ workspace at {}", root.display()),
                    });
                    let _ = config::load_and_apply_config(&root, &mut store)?;
                    apply_doctor_fixes(&root, &store, &mut fixes_applied)?;
                    (true, store.doctor()?)
                }
                Err(BloodError::NotInitialized(_)) => (
                    false,
                    DoctorReport {
                        healthy: true,
                        checks: vec![DoctorCheck {
                            name: "workspace_status".to_owned(),
                            passed: true,
                            details: format!(
                                "uninitialized at {} (run `blood init` or `blood doctor --fix` to create .blood/)",
                                root.display()
                            ),
                        }],
                    },
                ),
                Err(err) => return Err(err.into()),
            };

            let isolation = probe_capabilities();
            let probed_tier = isolation.recommended_tier;
            let enforced_tier_piped = if cfg!(target_os = "linux")
                && isolation.seccomp_available
                && isolation.seccomp_bpf_compiled
            {
                IsolationTier::SeccompOnly
            } else {
                IsolationTier::ProcessGroupOnly
            };
            let enforced_tier_pty = IsolationTier::ProcessGroupOnly;

            report.checks.push(DoctorCheck {
                name: "isolation_tier".to_owned(),
                passed: true,
                details: format!(
                    "probed={probed_tier}, enforced_piped={enforced_tier_piped}, enforced_pty={enforced_tier_pty}, seccomp={}, bpf={}, userns={}, mountns={}, pdeathsig={}",
                    isolation.seccomp_available,
                    isolation.seccomp_bpf_compiled,
                    isolation.user_namespaces_available,
                    isolation.mount_namespaces_available,
                    isolation.pdeathsig_available
                ),
            });
            report.checks.push(DoctorCheck {
                name: "mcp_cli".to_owned(),
                passed: true,
                details: format!(
                    "blood mcp stdio|http & mcp-server available (jsonrpc={})",
                    blood_mcp::JSONRPC_VERSION
                ),
            });
            let code = if report.healthy {
                ExitCode::OK
            } else {
                ExitCode::ERROR
            };
            let payload = DoctorOutput {
                report,
                workspace_initialized,
                probed_tier,
                enforced_tier_piped,
                enforced_tier_pty,
                isolation,
                mcp_cli_available: true,
                mcp_jsonrpc_version: blood_mcp::JSONRPC_VERSION,
                fixes_applied,
            };
            output::emit(&rctx, &payload, output::format_doctor)?;
            Ok(code)
        }
    }
}

fn apply_doctor_fixes(
    root: &Path,
    store: &BloodStore,
    fixes_applied: &mut Vec<DoctorFix>,
) -> Result<()> {
    if ensure_gitignore_has_blood(root)? {
        fixes_applied.push(DoctorFix {
            action: "repaired_gitignore".to_owned(),
            details: "added `.blood/` entry to .gitignore".to_owned(),
        });
    }

    let wal = store.wal_checkpoint()?;
    fixes_applied.push(DoctorFix {
        action: "sqlite_wal_checkpoint".to_owned(),
        details: format!(
            "PRAGMA wal_checkpoint(TRUNCATE) completed (busy={}, log_frames={}, checkpointed={})",
            wal.busy, wal.log_frames, wal.checkpointed_frames
        ),
    });

    let pruned = prune_stale_temp_files(&root.join(".blood"))?;
    if pruned > 0 {
        fixes_applied.push(DoctorFix {
            action: "pruned_stale_temp_files".to_owned(),
            details: format!("removed {pruned} stale temporary file(s) in .blood/"),
        });
    }

    let quarantined = store.quarantine_corrupt_orphan_blobs()?;
    if quarantined > 0 {
        fixes_applied.push(DoctorFix {
            action: "quarantined_corrupt_blobs".to_owned(),
            details: format!(
                "moved {quarantined} unreferenced corrupt blob(s) to .blood/quarantine/"
            ),
        });
    }

    Ok(())
}

/// Minimum age (1 hour) before `blood doctor --fix` considers a temporary file stale.
const STALE_TEMP_AGE: std::time::Duration = std::time::Duration::from_secs(3600);

fn is_older_than_stale_age(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|mtime| mtime.elapsed().ok())
        .is_some_and(|age| age >= STALE_TEMP_AGE)
}

fn prune_stale_temp_files(blood_dir: &Path) -> Result<usize> {
    let mut removed = 0_usize;
    if !blood_dir.is_dir() {
        return Ok(0);
    }

    for entry in fs::read_dir(blood_dir)? {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let is_temp_candidate = name.starts_with("ephemeral-ca-")
            || name.ends_with(".tmp")
            || (name.starts_with("ca-bundle-") && name.ends_with(".pem"));
        if path.is_file() && is_temp_candidate && is_older_than_stale_age(&path) {
            fs::remove_file(&path)?;
            removed += 1;
        }
    }

    // Prune stale shims-* directories inside `.blood/tmp` only when older than 1 hour.
    let tmp_dir = blood_dir.join("tmp");
    if tmp_dir.is_dir() {
        for entry in fs::read_dir(&tmp_dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if path.is_dir() && name.starts_with("shims-") && is_older_than_stale_age(&path) {
                fs::remove_dir_all(&path)?;
                removed += 1;
            }
        }
    }

    // Prune stale temp files in `.blood/objects` and sharded `.blood/objects/<xx>/.tmp.*`.
    let objects_dir = blood_dir.join("objects");
    if objects_dir.is_dir() {
        for entry in fs::read_dir(&objects_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| ext == "tmp")
                && is_older_than_stale_age(&path)
            {
                fs::remove_file(&path)?;
                removed += 1;
            } else if path.is_dir() {
                for shard_entry in fs::read_dir(&path)? {
                    let shard_entry = shard_entry?;
                    let shard_path = shard_entry.path();
                    let Some(name) = shard_entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if shard_path.is_file()
                        && (name.starts_with(".tmp.") || name.ends_with(".tmp"))
                        && is_older_than_stale_age(&shard_path)
                    {
                        fs::remove_file(&shard_path)?;
                        removed += 1;
                    }
                }
            }
        }
    }

    Ok(removed)
}

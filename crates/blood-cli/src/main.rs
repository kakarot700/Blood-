//! Entrypoint for the `blood` CLI binary.

mod cli;
mod config;
mod exec_cmd;
mod hook_cmd;
mod mcp_cmd;
mod output;
mod verify_cmd;

use anyhow::Result;
use blood_core::{BloodError, ExitCode, FileChange, Step, StepId, StepKind};
use blood_exec::{ExecError, IsolationTier, probe_capabilities};
use blood_store::{BloodStore, DoctorCheck, DoctorReport, RewindMode};
use blood_verify::render_sarif;
use clap::{Parser, error::ErrorKind};
use cli::{Cli, Command, HookCommand, McpCommand, VerifyFormat};
use config::{ensure_gitignore_has_blood, write_default_blood_toml_if_missing};
use exec_cmd::{ReplayOptions, RunOptions};
use mcp_cmd::{McpHttpOptions, McpStdioOptions};
use output::{DoctorFix, DoctorOutput};
use serde::Serialize;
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
                    eprintln!("error: {err}");
                }
            } else {
                eprintln!("error: {err}");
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
            error: err.to_string(),
            exit_code: blood_err.exit_code(),
            code_kind: Some("blood_error"),
            rule: None,
            conflicting_paths,
        };
    }

    if let Some(exec_err) = err.downcast_ref::<ExecError>() {
        return match exec_err {
            ExecError::PolicyDenied { rule, .. } => ErrorOutput {
                error: err.to_string(),
                exit_code: ExitCode::POLICY_DENIED,
                code_kind: Some("policy_denied"),
                rule: Some(rule.clone()),
                conflicting_paths: None,
            },
            ExecError::CircuitBreakerTripped { .. } => ErrorOutput {
                error: err.to_string(),
                exit_code: ExitCode::CIRCUIT_BREAKER,
                code_kind: Some("circuit_breaker_tripped"),
                rule: None,
                conflicting_paths: None,
            },
            _ => ErrorOutput {
                error: err.to_string(),
                exit_code: ExitCode::ERROR,
                code_kind: Some("exec_error"),
                rule: None,
                conflicting_paths: None,
            },
        };
    }

    ErrorOutput {
        error: err.to_string(),
        exit_code: ExitCode::ERROR,
        code_kind: None,
        rule: None,
        conflicting_paths: None,
    }
}

fn resolve_dir(dir: Option<PathBuf>, walk_up_for_blood: bool) -> Result<PathBuf> {
    if let Some(path) = dir {
        return Ok(path);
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

fn run(cli: Cli) -> Result<i32> {
    let walk_up_for_blood = !matches!(
        cli.command,
        Command::Init { .. }
            | Command::Hook { .. }
            | Command::Verify {
                git_diff: Some(_),
                ..
            }
            | Command::Verify { staged: true, .. }
    );
    let root = resolve_dir(cli.dir, walk_up_for_blood)?;
    let json = cli.json;

    match cli.command {
        Command::Init { name } => {
            // Prepare `.blood.toml` and `.gitignore` before initial snapshot so working tree starts clean.
            if !root.join(".blood").join("blood.db").exists() {
                let _ = write_default_blood_toml_if_missing(&root)?;
                let _ = ensure_gitignore_has_blood(&root)?;
            }
            let init_cfg = config::load_initial_blood_config(&root)?;
            let store = BloodStore::init_with_config(&root, name.as_deref(), init_cfg)?;
            let status = store.status()?;
            output::emit(json, &status, output::format_init)?;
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
                    no_proxy,
                    no_shims,
                    json_output: json,
                    command,
                },
            )?;
            let code = res.exit_code;
            output::emit(json, &res, output::format_run)?;
            Ok(code)
        }
        Command::InternalShim { program, args } => {
            exec_cmd::execute_internal_shim(&root, &program, &args)
        }
        Command::Replay {
            target,
            timeout_secs,
            piped,
            command,
        } => {
            let res = exec_cmd::execute_replay(
                &root,
                ReplayOptions {
                    target,
                    timeout_secs,
                    piped,
                    command,
                },
            )?;
            let code = res.exit_code;
            output::emit(json, &res, output::format_replay)?;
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
                    },
                    json,
                )?;
                output::emit(json, &summary, output::format_mcp_http)?;
                Ok(ExitCode::OK)
            }
        },
        Command::Checkpoint { message } => {
            let mut store = BloodStore::open(&root)?;
            let _ = config::load_and_apply_config(&root, &mut store)?;
            let (step, changes) =
                store.snapshot_working_tree(&message, StepKind::Checkpoint, None)?;
            let payload = CheckpointOutput { step, changes };
            output::emit(json, &payload, |p| {
                output::format_checkpoint(&p.step, &p.changes)
            })?;
            Ok(ExitCode::OK)
        }
        Command::Log { branch, limit } => {
            let store = BloodStore::open(&root)?;
            let steps = store.log(branch.as_deref(), limit)?;
            output::emit(json, &steps, |s| output::format_log(s))?;
            Ok(ExitCode::OK)
        }
        Command::Show { step_id } => {
            let store = BloodStore::open(&root)?;
            let id = StepId::new(step_id)?;
            let details = store.show(&id)?;
            output::emit(json, &details, output::format_show)?;
            Ok(ExitCode::OK)
        }
        Command::Status => {
            let mut store = BloodStore::open(&root)?;
            let _ = config::load_and_apply_config(&root, &mut store)?;
            let status = store.status()?;
            output::emit(json, &status, output::format_status)?;
            Ok(ExitCode::OK)
        }
        Command::Rewind {
            step_id,
            stash,
            force,
        } => {
            let mut store = BloodStore::open(&root)?;
            let _ = config::load_and_apply_config(&root, &mut store)?;
            let id = StepId::new(step_id)?;
            let mode = if stash {
                RewindMode::Stash
            } else if force {
                RewindMode::Force
            } else {
                RewindMode::Safe
            };
            let res = store.rewind(&id, mode)?;
            output::emit(json, &res, output::format_rewind)?;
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
            output::emit(json, &payload, |p| {
                output::format_fork(&p.branch, p.switched)
            })?;
            Ok(ExitCode::OK)
        }
        Command::Blame { path, step } => {
            let store = BloodStore::open(&root)?;
            let step_id = step.map(StepId::new).transpose()?;
            let lines = store.blame(&path, step_id.as_ref())?;
            output::emit(json, &lines, |l| output::format_blame(l))?;
            Ok(ExitCode::OK)
        }
        Command::Verify {
            base,
            head,
            git_diff,
            staged,
            format,
            output: output_path,
            strict,
            proof,
        } => {
            if let Some(proof_path) = proof {
                let res = verify_cmd::execute_verify_proof(&proof_path)?;
                let code = if res.valid {
                    ExitCode::OK
                } else {
                    ExitCode::ERROR
                };
                let effective = verify_cmd::effective_verify_format(format, json);
                let rendered = match effective {
                    VerifyFormat::Json => serde_json::to_string_pretty(&res)?,
                    VerifyFormat::Text | VerifyFormat::Sarif => output::format_verify_proof(&res),
                };
                verify_cmd::emit_verify_output(&rendered, output_path.as_deref())?;
                return Ok(code);
            }

            let effective = verify_cmd::effective_verify_format(format, json);
            let tool_version = env!("CARGO_PKG_VERSION");

            if staged || git_diff.is_some() {
                let range_opt = git_diff.as_deref().filter(|s| !s.is_empty());
                let res = verify_cmd::execute_verify_git(&root, range_opt, staged, strict)?;
                let code = if res.report.passed {
                    ExitCode::OK
                } else {
                    ExitCode::VERIFY_FAILED
                };
                let rendered = match effective {
                    VerifyFormat::Text => output::format_verify_git(&res),
                    VerifyFormat::Json => serde_json::to_string_pretty(&res)?,
                    VerifyFormat::Sarif => render_sarif(&res.report.findings, tool_version)?,
                };
                verify_cmd::emit_verify_output(&rendered, output_path.as_deref())?;
                return Ok(code);
            }

            let res = verify_cmd::execute_verify(&root, base, head, strict)?;
            let code = if res.report.passed {
                ExitCode::OK
            } else {
                ExitCode::VERIFY_FAILED
            };
            let rendered = match effective {
                VerifyFormat::Text => output::format_verify(&res),
                VerifyFormat::Json => serde_json::to_string_pretty(&res)?,
                VerifyFormat::Sarif => render_sarif(&res.report.findings, tool_version)?,
            };
            verify_cmd::emit_verify_output(&rendered, output_path.as_deref())?;
            Ok(code)
        }
        Command::Hook { action } => {
            let res = match action {
                HookCommand::Install { force } => hook_cmd::execute_hook_install(&root, force)?,
                HookCommand::Uninstall => hook_cmd::execute_hook_uninstall(&root)?,
            };
            output::emit(json, &res, output::format_hook)?;
            Ok(ExitCode::OK)
        }
        Command::Export {
            base,
            head,
            format,
            output: output_path,
            strict,
            save_artifact,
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
                },
            )?;
            if let Some(ref path) = outcome.output_path
                && json
            {
                let summary = ExportSummaryOutput {
                    output_path: path.display().to_string(),
                    attestation_hash: outcome.attestation_hash,
                    passed: outcome.passed,
                };
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                print!("{}", outcome.rendered);
                if !outcome.rendered.ends_with('\n') {
                    println!();
                }
            }
            if strict && !outcome.passed {
                Ok(ExitCode::ERROR)
            } else {
                Ok(ExitCode::OK)
            }
        }
        Command::Gc { dry_run } => {
            let mut store = BloodStore::open(&root)?;
            let _ = config::load_and_apply_config(&root, &mut store)?;
            let report = store.gc(dry_run)?;
            output::emit(json, &report, output::format_gc)?;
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
                    "blood mcp stdio|http available (jsonrpc={})",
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
            output::emit(json, &payload, output::format_doctor)?;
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

    Ok(())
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
        if path.is_file() && (name.starts_with("ephemeral-ca-") || name.ends_with(".tmp")) {
            fs::remove_file(&path)?;
            removed += 1;
        }
    }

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
            {
                fs::remove_file(&path)?;
                removed += 1;
            }
        }
    }

    Ok(removed)
}

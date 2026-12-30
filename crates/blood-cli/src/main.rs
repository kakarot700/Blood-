//! Entrypoint for the `blood` CLI binary.

mod cli;
mod exec_cmd;
mod output;
mod verify_cmd;

use anyhow::Result;
use blood_core::{BloodError, ExitCode, FileChange, Step, StepId, StepKind};
use blood_exec::{ExecError, probe_capabilities};
use blood_store::{BloodStore, DoctorCheck, RewindMode};
use clap::Parser;
use cli::{Cli, Command};
use exec_cmd::{ReplayOptions, RunOptions};
use output::DoctorOutput;
use serde::Serialize;
use std::path::PathBuf;
use std::process;

const EXIT_POLICY_DENIED: i32 = 3;
const EXIT_CIRCUIT_BREAKER: i32 = 4;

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
    let cli = Cli::parse();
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
                exit_code: EXIT_POLICY_DENIED,
                code_kind: Some("policy_denied"),
                rule: Some(rule.clone()),
                conflicting_paths: None,
            },
            ExecError::CircuitBreakerTripped { .. } => ErrorOutput {
                error: err.to_string(),
                exit_code: EXIT_CIRCUIT_BREAKER,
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

fn resolve_dir(dir: Option<PathBuf>) -> Result<PathBuf> {
    match dir {
        Some(path) => Ok(path),
        None => Ok(std::env::current_dir()?),
    }
}

fn run(cli: Cli) -> Result<i32> {
    let root = resolve_dir(cli.dir)?;
    let json = cli.json;

    match cli.command {
        Command::Init { name } => {
            let store = BloodStore::init(&root, name.as_deref())?;
            let status = store.status()?;
            output::emit(json, &status, output::format_init)?;
            Ok(ExitCode::OK)
        }
        Command::Run {
            secrets,
            vcr_record,
            max_steps,
            max_cost,
            max_repeats,
            timeout_secs,
            piped,
            command,
        } => {
            let res = exec_cmd::execute_run(
                &root,
                RunOptions {
                    secrets,
                    vcr_record,
                    max_steps,
                    max_cost,
                    max_repeats,
                    timeout_secs,
                    piped,
                    command,
                },
            )?;
            let code = res.exit_code;
            output::emit(json, &res, output::format_run)?;
            Ok(code)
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
        Command::Checkpoint { message } => {
            let mut store = BloodStore::open(&root)?;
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
            let store = BloodStore::open(&root)?;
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
        Command::Verify { base, head, strict } => {
            let res = verify_cmd::execute_verify(&root, base, head, strict)?;
            let code = if res.report.passed {
                ExitCode::OK
            } else {
                ExitCode::ERROR
            };
            output::emit(json, &res, output::format_verify)?;
            Ok(code)
        }
        Command::Export {
            base,
            head,
            format,
            output: output_path,
            strict,
            save_artifact,
        } => {
            let rendered = verify_cmd::execute_export(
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
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }
            Ok(ExitCode::OK)
        }
        Command::Gc { dry_run } => {
            let store = BloodStore::open(&root)?;
            let report = store.gc(dry_run)?;
            output::emit(json, &report, output::format_gc)?;
            Ok(ExitCode::OK)
        }
        Command::Doctor => {
            let store = BloodStore::open(&root)?;
            let mut report = store.doctor()?;
            let isolation = probe_capabilities();
            report.checks.push(DoctorCheck {
                name: "isolation_tier".to_owned(),
                passed: true,
                details: format!(
                    "tier={}, seccomp={}, bpf={}, userns={}, mountns={}, pdeathsig={}",
                    isolation.recommended_tier,
                    isolation.seccomp_available,
                    isolation.seccomp_bpf_compiled,
                    isolation.user_namespaces_available,
                    isolation.mount_namespaces_available,
                    isolation.pdeathsig_available
                ),
            });
            report.checks.push(DoctorCheck {
                name: "mcp_protocol".to_owned(),
                passed: true,
                details: format!("jsonrpc={}", blood_mcp::JSONRPC_VERSION),
            });
            let code = if report.healthy {
                ExitCode::OK
            } else {
                ExitCode::ERROR
            };
            let payload = DoctorOutput {
                report,
                isolation,
                mcp_jsonrpc_version: blood_mcp::JSONRPC_VERSION,
            };
            output::emit(json, &payload, output::format_doctor)?;
            Ok(code)
        }
    }
}

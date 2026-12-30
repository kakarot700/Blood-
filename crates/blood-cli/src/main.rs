//! Entrypoint for the `blood` CLI binary.

mod cli;
mod output;

use anyhow::Result;
use blood_core::{BloodError, ExitCode, FileChange, Step, StepId, StepKind};
use blood_store::{BloodStore, RewindMode};
use clap::Parser;
use cli::{Cli, Command};
use serde::Serialize;
use std::path::PathBuf;
use std::process;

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
    conflicting_paths: Option<Vec<String>>,
}

fn main() {
    let cli = Cli::parse();
    let json = cli.json;

    match run(cli) {
        Ok(code) => process::exit(code),
        Err(err) => {
            let (exit_code, conflicting_paths) = match err.downcast_ref::<BloodError>() {
                Some(blood_err) => {
                    let paths = match blood_err {
                        BloodError::RewindConflict {
                            conflicting_paths, ..
                        } => Some(conflicting_paths.clone()),
                        _ => None,
                    };
                    (blood_err.exit_code(), paths)
                }
                None => (ExitCode::ERROR, None),
            };

            if json {
                let payload = ErrorOutput {
                    error: err.to_string(),
                    exit_code,
                    conflicting_paths,
                };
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
        Command::Gc { dry_run } => {
            let store = BloodStore::open(&root)?;
            let report = store.gc(dry_run)?;
            output::emit(json, &report, output::format_gc)?;
            Ok(ExitCode::OK)
        }
        Command::Doctor => {
            let store = BloodStore::open(&root)?;
            let report = store.doctor()?;
            let code = if report.healthy {
                ExitCode::OK
            } else {
                ExitCode::ERROR
            };
            output::emit(json, &report, output::format_doctor)?;
            Ok(code)
        }
    }
}

//! Build script embedding short git commit SHA (`BLOOD_BUILD_GIT_HASH`) and
//! target triple (`BLOOD_BUILD_TARGET`) with clean fallback for tarball/crates.io builds.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=BLOOD_BUILD_GIT_HASH");

    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned());
    println!("cargo:rustc-env=BLOOD_BUILD_TARGET={target}");

    if let Some(git_dir) = resolve_git_dir() {
        let head_path = git_dir.join("HEAD");
        if head_path.is_file() {
            println!("cargo:rerun-if-changed={}", head_path.display());
            if let Ok(head_contents) = std::fs::read_to_string(&head_path)
                && let Some(ref_rel) = head_contents.trim().strip_prefix("ref: ")
            {
                let ref_path = git_dir.join(ref_rel);
                if ref_path.is_file() {
                    println!("cargo:rerun-if-changed={}", ref_path.display());
                }
            }
        }
        let packed_refs = git_dir.join("packed-refs");
        if packed_refs.is_file() {
            println!("cargo:rerun-if-changed={}", packed_refs.display());
        }
        // In linked git worktrees, `commondir` points to the main `.git` directory containing `packed-refs`.
        let commondir_file = git_dir.join("commondir");
        if let Ok(rel) = std::fs::read_to_string(&commondir_file) {
            let common = git_dir.join(rel.trim());
            let common_packed = common.join("packed-refs");
            if common_packed.is_file() {
                println!("cargo:rerun-if-changed={}", common_packed.display());
            }
        }
    }

    let git_hash = resolve_git_hash().unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=BLOOD_BUILD_GIT_HASH={git_hash}");
}

fn resolve_git_dir() -> Option<PathBuf> {
    if let Ok(output) = Command::new("git")
        .args(["rev-parse", "--git-dir"])
        .output()
        && output.status.success()
        && let Ok(raw) = String::from_utf8(output.stdout)
    {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            if path.is_dir() {
                return Some(path);
            }
        }
    }

    let fallback = Path::new("../../.git");
    if fallback.is_dir() {
        return Some(fallback.to_path_buf());
    }
    if fallback.is_file()
        && let Ok(content) = std::fs::read_to_string(fallback)
        && let Some(raw_dir) = content.trim().strip_prefix("gitdir:")
    {
        let target = raw_dir.trim();
        let resolved = if Path::new(target).is_absolute() {
            PathBuf::from(target)
        } else {
            Path::new("../..").join(target)
        };
        if resolved.is_dir() {
            return Some(resolved);
        }
    }
    None
}

fn resolve_git_hash() -> Option<String> {
    if let Ok(override_hash) = std::env::var("BLOOD_BUILD_GIT_HASH") {
        let trimmed = override_hash.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }

    let output = Command::new("git")
        .args(["rev-parse", "--short=8", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8(output.stdout).ok()?;
    let trimmed = sha.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

//! Build script embedding short git commit SHA (`BLOOD_BUILD_GIT_HASH`) and
//! target triple (`BLOOD_BUILD_TARGET`) with clean fallback for tarball/crates.io builds.

use std::path::Path;
use std::process::Command;

fn main() {
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned());
    println!("cargo:rustc-env=BLOOD_BUILD_TARGET={target}");

    let git_dir = Path::new("../../.git");
    if git_dir.exists() {
        let head_path = git_dir.join("HEAD");
        if head_path.is_file() {
            println!("cargo:rerun-if-changed=../../.git/HEAD");
            if let Ok(head_contents) = std::fs::read_to_string(&head_path) {
                if let Some(ref_rel) = head_contents.trim().strip_prefix("ref: ") {
                    let ref_path = git_dir.join(ref_rel);
                    if ref_path.is_file() {
                        println!("cargo:rerun-if-changed=../../.git/{ref_rel}");
                    }
                }
            }
        }
    }

    let git_hash = resolve_git_hash().unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=BLOOD_BUILD_GIT_HASH={git_hash}");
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

//! Tiered Linux isolation capability probing and `seccompiler` BPF filter compilation.
//!
//! Probes host kernel capabilities at runtime without ever failing hard on missing
//! Landlock or unprivileged overlayfs (which commonly return `ENOSYS`/`EPERM` on
//! container kernels).

#[cfg(target_os = "linux")]
use crate::error::{ExecError, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

#[cfg(target_os = "linux")]
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch};
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;

/// Configurable seccomp-bpf syscall filtering profile for supervised child processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompProfile {
    /// Coding-agent-friendly default: blocks kernel takeover/ptrace/BPF/module syscalls with
    /// `EPERM` and `io_uring_setup` with `ENOSYS` (so Node.js/libuv falls back to `epoll`),
    /// while permitting `unshare`, `setns`, `mount`, `umount2`, and `keyctl`.
    #[default]
    Agent,
    /// Strict sandbox: blocks all administrative/namespace/keyring syscalls with `EPERM` and
    /// `io_uring_setup` with `ENOSYS`.
    Strict,
    /// Disables seccomp-bpf installation entirely.
    Off,
}

impl SeccompProfile {
    /// Canonical snake_case identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Strict => "strict",
            Self::Off => "off",
        }
    }
}

impl fmt::Display for SeccompProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Active or recommended host isolation tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationTier {
    /// User + mount namespaces combined with a `seccomp-bpf` syscall filter.
    FullNamespaceSeccomp,
    /// `seccomp-bpf` syscall filter (`seccompiler 0.5.0`) + process-group + `PR_SET_PDEATHSIG`.
    SeccompOnly,
    /// Portable fallback: process-group isolation (`PGID`), `PR_SET_PDEATHSIG`, and env scrubbing.
    ProcessGroupOnly,
}

impl IsolationTier {
    /// Canonical snake_case identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::FullNamespaceSeccomp => "full_namespace_seccomp",
            Self::SeccompOnly => "seccomp_only",
            Self::ProcessGroupOnly => "process_group_only",
        }
    }
}

impl fmt::Display for IsolationTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Snapshot of runtime kernel isolation capabilities for `blood doctor` and `blood run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationCapabilities {
    pub os: String,
    pub arch: String,
    pub user_namespaces_available: bool,
    pub mount_namespaces_available: bool,
    pub seccomp_available: bool,
    pub seccomp_bpf_compiled: bool,
    pub pdeathsig_available: bool,
    pub recommended_tier: IsolationTier,
    pub blocked_syscalls: Vec<String>,
    pub notes: Vec<String>,
}

/// Canonical list of dangerous Linux syscalls blocked by the default `seccomp-bpf` policy.
pub const BLOCKED_SYSCALL_NAMES: &[&str] = &[
    "ptrace",
    "kexec_load",
    "kexec_file_load",
    "mount",
    "umount2",
    "reboot",
    "init_module",
    "finit_module",
    "delete_module",
    "bpf",
    "swapon",
    "swapoff",
    "pivot_root",
    "settimeofday",
    "clock_settime",
    "unshare",
    "setns",
    "chroot",
    "process_vm_readv",
    "process_vm_writev",
    "open_by_handle_at",
    "userfaultfd",
    "io_uring_setup",
    "keyctl",
];

/// Safely probes host kernel capabilities without mutating process namespaces or requiring
/// Landlock / unprivileged overlayfs.
#[must_use]
pub fn probe_capabilities() -> IsolationCapabilities {
    let os = std::env::consts::OS.to_owned();
    let arch = std::env::consts::ARCH.to_owned();
    let blocked_syscalls = BLOCKED_SYSCALL_NAMES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();

    #[cfg(target_os = "linux")]
    {
        probe_linux_capabilities(os, arch, blocked_syscalls)
    }

    #[cfg(not(target_os = "linux"))]
    {
        IsolationCapabilities {
            os,
            arch,
            user_namespaces_available: false,
            mount_namespaces_available: false,
            seccomp_available: false,
            seccomp_bpf_compiled: false,
            pdeathsig_available: false,
            recommended_tier: IsolationTier::ProcessGroupOnly,
            blocked_syscalls,
            notes: vec![
                "Non-Linux host detected; using portable ProcessGroupOnly isolation tier."
                    .to_owned(),
            ],
        }
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_capabilities(
    os: String,
    arch: String,
    blocked_syscalls: Vec<String>,
) -> IsolationCapabilities {
    let mut notes = Vec::new();
    let seccomp_available = proc_status_has_seccomp();
    if !seccomp_available {
        notes.push("Kernel /proc/self/status does not advertise Seccomp support.".to_owned());
    }

    let seccomp_bpf_compiled = match build_default_seccomp_filter() {
        Ok(program) => {
            notes.push(format!(
                "Compiled seccomp-bpf program ({} BPF instructions) for {arch}.",
                program.len()
            ));
            true
        }
        Err(err) => {
            notes.push(format!("seccomp-bpf compilation unavailable: {err}"));
            false
        }
    };

    let (user_namespaces_available, userns_note) = probe_user_namespaces();
    if let Some(note) = userns_note {
        notes.push(note);
    }

    let mount_namespaces_available = user_namespaces_available || proc_status_is_root();
    let pdeathsig_available = true;

    let recommended_tier = if user_namespaces_available
        && mount_namespaces_available
        && seccomp_available
        && seccomp_bpf_compiled
    {
        IsolationTier::FullNamespaceSeccomp
    } else if seccomp_available && seccomp_bpf_compiled {
        IsolationTier::SeccompOnly
    } else {
        IsolationTier::ProcessGroupOnly
    };

    IsolationCapabilities {
        os,
        arch,
        user_namespaces_available,
        mount_namespaces_available,
        seccomp_available,
        seccomp_bpf_compiled,
        pdeathsig_available,
        recommended_tier,
        blocked_syscalls,
        notes,
    }
}

#[cfg(target_os = "linux")]
fn proc_status_has_seccomp() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|content| content.lines().any(|line| line.starts_with("Seccomp:")))
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn proc_status_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|content| {
            content.lines().find_map(|line| {
                line.strip_prefix("Uid:")
                    .and_then(|rest| rest.split_whitespace().nth(1))
                    .map(|euid| euid == "0")
            })
        })
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn probe_user_namespaces() -> (bool, Option<String>) {
    if let Ok(val) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
        && val.trim() == "0"
    {
        return (
            false,
            Some(
                "Unprivileged user namespaces disabled via unprivileged_userns_clone=0.".to_owned(),
            ),
        );
    }

    if let Ok(val) = std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
        && val.trim() == "0"
    {
        return (
            false,
            Some("User namespaces disabled via max_user_namespaces=0.".to_owned()),
        );
    }

    if let Ok(val) =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        && val.trim() == "1"
    {
        return (
            false,
            Some(
                "AppArmor restricts unprivileged user namespaces; degrading gracefully.".to_owned(),
            ),
        );
    }

    (true, None)
}

/// Builds the default `seccompiler::BpfProgram` blocking dangerous administrative/escape
/// syscalls (`ptrace`, `kexec_load`, `mount`, `reboot`, `init_module`, `bpf`, etc.) with `EPERM`.
#[cfg(target_os = "linux")]
pub fn build_default_seccomp_filter() -> Result<BpfProgram> {
    let (target_arch, denied_syscalls) = arch_denied_syscalls(SeccompProfile::Strict)?;
    compile_errno_filter(target_arch, denied_syscalls, 1)
}

/// Builds the list of `seccompiler::BpfProgram` filters for the requested [`SeccompProfile`].
///
/// Returns an empty vector for [`SeccompProfile::Off`]. For [`SeccompProfile::Agent`] and
/// [`SeccompProfile::Strict`], returns two filters:
/// 1. `EPERM` (1) for blocked administrative/escape syscalls.
/// 2. `ENOSYS` (38) for `io_uring_setup` so libuv / Node.js / Bun cleanly fall back to `epoll`.
#[cfg(target_os = "linux")]
pub fn build_seccomp_filters(profile: SeccompProfile) -> Result<Vec<BpfProgram>> {
    if profile == SeccompProfile::Off {
        return Ok(Vec::new());
    }
    let (target_arch, eperm_syscalls) = arch_denied_syscalls(profile)?;
    let enosys_syscalls = arch_enosys_syscalls()?;

    let mut programs = Vec::with_capacity(2);
    if !eperm_syscalls.is_empty() {
        programs.push(compile_errno_filter(target_arch, eperm_syscalls, 1)?);
    }
    if !enosys_syscalls.is_empty() {
        programs.push(compile_errno_filter(target_arch, enosys_syscalls, 38)?);
    }
    Ok(programs)
}

#[cfg(target_os = "linux")]
fn compile_errno_filter(
    target_arch: TargetArch,
    syscalls: &[i64],
    errno_val: u32,
) -> Result<BpfProgram> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for &syscall_nr in syscalls {
        // Empty rule vector means unconditionally match this syscall number.
        rules.insert(syscall_nr, Vec::new());
    }

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(errno_val),
        target_arch,
    )
    .map_err(|e| ExecError::Isolation(format!("failed to construct seccomp filter: {e}")))?;

    let program: BpfProgram = filter
        .try_into()
        .map_err(|e| ExecError::Isolation(format!("failed to compile seccomp BPF program: {e}")))?;

    Ok(program)
}

/// Installs a compiled `seccompiler::BpfProgram` on the current thread (intended for use in a
/// child process before `exec`).
#[cfg(target_os = "linux")]
pub fn apply_seccomp_program(program: &BpfProgram) -> Result<()> {
    seccompiler::apply_filter(program)
        .map_err(|e| ExecError::Isolation(format!("failed to apply seccomp BPF filter: {e}")))
}

#[cfg(target_os = "linux")]
fn arch_enosys_syscalls() -> Result<&'static [i64]> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        // io_uring_setup is syscall 425 on both x86_64 and aarch64.
        const IO_URING_ENOSYS: &[i64] = &[425];
        Ok(IO_URING_ENOSYS)
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Err(ExecError::Isolation(format!(
            "unsupported Linux architecture '{}' for seccomp-bpf filter",
            std::env::consts::ARCH
        )))
    }
}

#[cfg(target_os = "linux")]
fn arch_denied_syscalls(profile: SeccompProfile) -> Result<(TargetArch, &'static [i64])> {
    #[cfg(target_arch = "x86_64")]
    {
        // Linux x86_64 syscall numbers (asm/unistd_64.h):
        // ptrace=101, pivot_root=155, chroot=161, settimeofday=164, mount=165, umount2=166,
        // swapon=167, swapoff=168, reboot=169, init_module=175, delete_module=176,
        // clock_settime=227, kexec_load=246, keyctl=250, unshare=272, open_by_handle_at=304,
        // setns=308, process_vm_readv=310, process_vm_writev=311, finit_module=313,
        // kexec_file_load=320, bpf=321, userfaultfd=323
        const X86_64_STRICT: &[i64] = &[
            101, 155, 161, 164, 165, 166, 167, 168, 169, 175, 176, 227, 246, 250, 272, 304, 308,
            310, 311, 313, 320, 321, 323,
        ];
        // Agent profile permits unshare(272), setns(308), mount(165), umount2(166), keyctl(250).
        const X86_64_AGENT: &[i64] = &[
            101, 155, 161, 164, 167, 168, 169, 175, 176, 227, 246, 304, 310, 311, 313, 320, 321,
            323,
        ];
        let list = match profile {
            SeccompProfile::Strict => X86_64_STRICT,
            SeccompProfile::Agent => X86_64_AGENT,
            SeccompProfile::Off => &[],
        };
        Ok((TargetArch::x86_64, list))
    }

    #[cfg(target_arch = "aarch64")]
    {
        // Linux aarch64 syscall numbers (asm-generic/unistd.h):
        // umount2=39, mount=40, pivot_root=41, chroot=51, unshare=97, kexec_load=104,
        // init_module=105, delete_module=106, clock_settime=112, ptrace=117, reboot=142,
        // settimeofday=170, keyctl=219, swapon=224, swapoff=225, open_by_handle_at=265,
        // setns=268, process_vm_readv=270, process_vm_writev=271, finit_module=273, bpf=280,
        // userfaultfd=282, kexec_file_load=294
        const AARCH64_STRICT: &[i64] = &[
            39, 40, 41, 51, 97, 104, 105, 106, 112, 117, 142, 170, 219, 224, 225, 265, 268, 270,
            271, 273, 280, 282, 294,
        ];
        // Agent profile permits umount2(39), mount(40), unshare(97), keyctl(219), setns(268).
        const AARCH64_AGENT: &[i64] = &[
            41, 51, 104, 105, 106, 112, 117, 142, 170, 224, 225, 265, 270, 271, 273, 280, 282, 294,
        ];
        let list = match profile {
            SeccompProfile::Strict => AARCH64_STRICT,
            SeccompProfile::Agent => AARCH64_AGENT,
            SeccompProfile::Off => &[],
        };
        Ok((TargetArch::aarch64, list))
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = profile;
        Err(ExecError::Isolation(format!(
            "unsupported Linux architecture '{}' for seccomp-bpf filter",
            std::env::consts::ARCH
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_never_panics_and_returns_valid_tier() {
        let caps = probe_capabilities();
        assert!(!caps.os.is_empty());
        assert!(!caps.arch.is_empty());
        assert!(!caps.blocked_syscalls.is_empty());
        assert!(matches!(
            caps.recommended_tier,
            IsolationTier::FullNamespaceSeccomp
                | IsolationTier::SeccompOnly
                | IsolationTier::ProcessGroupOnly
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn builds_real_seccomp_bpf_program_on_linux() -> Result<()> {
        let program = build_default_seccomp_filter()?;
        assert!(!program.is_empty());
        Ok(())
    }
}

//! Command execution safety & supervision for `blood`:
//! - `tree-sitter-bash` AST destructive-command policy guard with `virtual_cwd` tracking
//! - Tiered Linux isolation capability probing and `seccompiler` BPF filter compilation
//! - Pure deterministic cost, step, wall-time, and thrash-loop circuit breakers
//! - `portable-pty` & piped process supervisor with `StreamOutputMask` redaction,
//!   `PR_SET_PDEATHSIG`, and guaranteed process-group (`PGID`) cleanup

pub mod breaker;
pub mod error;
pub mod isolation;
pub mod policy;
pub mod supervisor;

pub use breaker::{BreakerKind, CircuitBreakerConfig, CircuitBreakerState, normalize_command};
pub use error::{ExecError, Result};
pub use isolation::{
    BLOCKED_SYSCALL_NAMES, IsolationCapabilities, IsolationTier, SeccompProfile, probe_capabilities,
};
#[cfg(target_os = "linux")]
pub use isolation::{apply_seccomp_program, build_default_seccomp_filter, build_seccomp_filters};
pub use policy::{CommandPolicyGuard, PolicyConfig, PolicyDecision};
pub use supervisor::{
    CommandSupervisor, ExecMode, ExecOutcome, ExecRequest, SeccompEnforcementOutcome,
    evaluate_seccomp_install_result, process_alive, process_group_alive, terminate_process_group,
};

//! Typed error definitions for `blood-exec`.

use thiserror::Error;

/// Errors produced by command policy evaluation, isolation setup, circuit breakers,
/// and PTY/process supervision.
#[derive(Debug, Error)]
pub enum ExecError {
    /// A shell command was blocked by the AST destructive-command policy guard.
    #[error("policy denied command (rule '{rule}'): {reason} [command: {command}]")]
    PolicyDenied {
        rule: String,
        command: String,
        reason: String,
    },

    /// A cost, step, wall-time, or thrash-loop circuit breaker tripped.
    #[error("circuit breaker tripped ({kind}): {reason}")]
    CircuitBreakerTripped { kind: String, reason: String },

    /// Sandbox / isolation setup or probe failure.
    #[error("isolation error: {0}")]
    Isolation(String),

    /// PTY allocation, spawning, or I/O failure.
    #[error("pty error: {0}")]
    Pty(String),

    /// Standard filesystem or process I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Command exceeded its configured timeout in milliseconds.
    #[error("command timed out after {0} ms")]
    Timeout(u64),

    /// Command execution was cancelled via its cancellation flag.
    #[error("command execution cancelled")]
    Cancelled,

    /// AST parser initialization or execution error.
    #[error("shell parse error: {0}")]
    Parse(String),

    /// Underlying `blood-core` / `blood-store` error.
    #[error("store error: {0}")]
    Store(#[from] blood_core::BloodError),

    /// Underlying `blood-proxy` masking/vault error.
    #[error("proxy error: {0}")]
    Proxy(#[from] blood_proxy::ProxyError),
}

/// Convenience result alias for `blood-exec`.
pub type Result<T> = std::result::Result<T, ExecError>;

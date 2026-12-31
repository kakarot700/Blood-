//! Structured error types for `blood-mcp`.

use thiserror::Error;

/// Error type for all `blood-mcp` operations.
#[derive(Debug, Error)]
pub enum McpError {
    /// Malformed or unsupported JSON-RPC 2.0 message.
    #[error("invalid JSON-RPC 2.0 message: {0}")]
    Protocol(String),

    /// MCP call blocked by a configured policy rule.
    #[error("MCP call '{target}' blocked by policy '{rule_id}': {reason}")]
    PolicyDenied {
        target: String,
        rule_id: String,
        reason: String,
    },

    /// Hermetic VCR replay encountered an unrecorded MCP call.
    #[error("hermetic MCP VCR miss for method '{method}' (fingerprint {fingerprint})")]
    VcrMiss { method: String, fingerprint: String },

    /// HTTP transport or upstream proxy error.
    #[error("MCP HTTP proxy error: {0}")]
    Http(String),

    /// Child process or stdio proxy error.
    #[error("MCP stdio proxy error: {0}")]
    Stdio(String),

    /// Underlying proxy/vault error.
    #[error("proxy error: {0}")]
    Proxy(#[from] blood_proxy::ProxyError),

    /// Underlying `blood-core` / `blood-store` error.
    #[error("store error: {0}")]
    Store(#[from] blood_core::BloodError),

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Convenience result alias for `blood-mcp`.
pub type Result<T> = std::result::Result<T, McpError>;

//! Structured error types for `blood-proxy`.

use thiserror::Error;

/// Error type for all `blood-proxy` operations.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// Ephemeral CA or leaf certificate generation error.
    #[error("certificate authority error: {0}")]
    Ca(String),

    /// TLS configuration or handshake error.
    #[error("TLS error: {0}")]
    Tls(String),

    /// HTTP / Hyper protocol or request-building error.
    #[error("HTTP proxy error: {0}")]
    Http(String),

    /// Phantom Secret Vault or output masking error.
    #[error("secret vault error: {0}")]
    Vault(String),

    /// Hermetic VCR replay encountered an unrecorded request.
    #[error("hermetic VCR miss for {method} {host}{path} (fingerprint {fingerprint})")]
    VcrMiss {
        method: String,
        host: String,
        path: String,
        fingerprint: String,
    },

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

/// Convenience result alias for `blood-proxy`.
pub type Result<T> = std::result::Result<T, ProxyError>;

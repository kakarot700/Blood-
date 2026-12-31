//! `blood-proxy`: HTTP/HTTPS MITM proxy, ephemeral ECDSA P-256 CA with bounded LRU cache,
//! zero-buffer SSE tee (`Anthropic`, `OpenAI`, `Gemini`), Phantom Secret Vault with
//! `aho-corasick` sliding-window output masking, and hermetic VCR replay.

pub mod ca;
pub mod error;
pub mod proxy;
pub mod sse;
pub mod vault;
pub mod vcr;

pub use ca::{
    DEFAULT_CERT_CACHE_CAPACITY, EphemeralCa, ensure_ring_provider, normalize_host,
    ring_crypto_provider,
};
pub use error::{ProxyError, Result};
pub use proxy::{
    DEFAULT_NO_PROXY, MitmProxy, ProxyConfig, ProxyHandle, ProxyState, build_child_proxy_env,
    should_bypass_proxy, should_bypass_proxy_for_port,
};
pub use sse::{
    CapturedToolCall, LlmProvider, ResponseEncoding, SseParser, SseSummary, SseTeeBody, TokenUsage,
    decompress_body,
};
pub use vault::{
    InjectedText, InjectionReport, PhantomVault, SecretEntry, StreamOutputMask,
    deterministic_phantom_token, host_matches_allowlist,
};
pub use vcr::{VCR_ARTIFACT_KIND, VcrCassette, VcrExchange, VcrMode, VcrRequestKey};

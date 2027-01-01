//! Ephemeral ECDSA P-256 Certificate Authority with a zero-unsafe bounded LRU
//! leaf-certificate cache returning `Arc<rustls::ServerConfig>`.

use crate::error::{ProxyError, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Default bounded LRU cache capacity for per-host TLS `ServerConfig`s.
pub const DEFAULT_CERT_CACHE_CAPACITY: usize = 512;

/// Returns the `ring` rustls `CryptoProvider` (explicitly avoiding `aws-lc-rs`/`nasm`).
#[must_use]
#[allow(deprecated)]
pub fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Installs the `ring` rustls crypto provider as process default if not already installed.
pub fn ensure_ring_provider() {
    let _ = ring_crypto_provider().install_default();
}

/// Simple zero-unsafe bounded LRU cache optimized for fast hit paths (`<5 µs`).
#[derive(Debug)]
struct BoundedLru<V> {
    capacity: usize,
    entries: HashMap<String, V>,
    order: VecDeque<String>,
}

impl<V: Clone> BoundedLru<V> {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            entries: HashMap::with_capacity(cap),
            order: VecDeque::with_capacity(cap),
        }
    }

    fn get(&mut self, key: &str) -> Option<V> {
        let val = self.entries.get(key)?.clone();
        // Move to back only if not already MRU to keep hot hits minimal.
        if self.order.back().map(String::as_str) != Some(key)
            && let Some(pos) = self.order.iter().position(|k| k == key)
        {
            self.order.remove(pos);
            self.order.push_back(key.to_owned());
        }
        Some(val)
    }

    fn insert(&mut self, key: String, value: V) {
        if self.entries.contains_key(&key) {
            self.entries.insert(key.clone(), value);
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
            }
            self.order.push_back(key);
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.entries.insert(key.clone(), value);
        self.order.push_back(key);
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Ephemeral ECDSA P-256 root CA that mints and caches per-host leaf certificates on demand.
pub struct EphemeralCa {
    ca_cert_pem: String,
    ca_cert_der: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
    cache: Mutex<BoundedLru<Arc<ServerConfig>>>,
}

impl EphemeralCa {
    /// Generates a fresh ephemeral ECDSA P-256 root CA with default LRU capacity.
    pub fn generate() -> Result<Self> {
        Self::generate_with_capacity(DEFAULT_CERT_CACHE_CAPACITY)
    }

    /// Generates a fresh ephemeral ECDSA P-256 root CA with a custom bounded LRU capacity.
    pub fn generate_with_capacity(cache_capacity: usize) -> Result<Self> {
        ensure_ring_provider();

        let mut ca_params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Blood Ephemeral MITM Root CA");
        dn.push(DnType::OrganizationName, "Blood Flight Recorder");
        ca_params.distinguished_name = dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];

        let now = time::OffsetDateTime::now_utc();
        ca_params.not_before = now - time::Duration::hours(1);
        ca_params.not_after = now + time::Duration::days(30);

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| ProxyError::Ca(format!("failed to generate ECDSA P-256 CA key: {e}")))?;
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| ProxyError::Ca(format!("failed to self-sign CA cert: {e}")))?;

        let ca_cert_pem = ca_cert.pem();
        let ca_cert_der = ca_cert.der().to_vec();
        let issuer = Issuer::new(ca_params, ca_key);

        Ok(Self {
            ca_cert_pem,
            ca_cert_der,
            issuer,
            cache: Mutex::new(BoundedLru::new(cache_capacity)),
        })
    }

    /// Returns the root CA certificate in PEM format for `NODE_EXTRA_CA_CERTS`.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Returns a combined PEM trust bundle containing the host's system root CAs (or a
    /// fallback derived from `webpki_root_certs::TLS_SERVER_ROOT_CERTS`) concatenated with this
    /// ephemeral MITM root CA.
    ///
    /// Use this bundle for environment variables that *replace* the default OS trust store
    /// (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`,
    /// `AWS_CA_BUNDLE`, `DENO_CERT`, `CARGO_HTTP_CAINFO`, `PIP_CERT`) so that `NO_PROXY`
    /// hosts and non-proxied HTTPS connections continue to verify against public CAs.
    #[must_use]
    pub fn ca_bundle_pem(&self) -> String {
        let system_pem = load_system_root_cas_pem();
        let mut bundle = String::with_capacity(system_pem.len() + self.ca_cert_pem.len() + 2);
        bundle.push_str(system_pem.trim_end());
        if !bundle.is_empty() {
            bundle.push('\n');
        }
        bundle.push_str(&self.ca_cert_pem);
        bundle
    }

    /// Returns the root CA certificate in DER format.
    #[must_use]
    pub fn ca_cert_der(&self) -> &[u8] {
        &self.ca_cert_der
    }

    /// Writes the root CA PEM certificate to `path`.
    pub fn write_ca_pem(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.ca_cert_pem.as_bytes())?;
        Ok(())
    }

    /// Builds a `rustls::RootCertStore` trusting this ephemeral root CA.
    pub fn client_root_store(&self) -> Result<RootCertStore> {
        let mut store = RootCertStore::empty();
        store
            .add(CertificateDer::from(self.ca_cert_der.clone()))
            .map_err(|e| {
                ProxyError::Tls(format!("failed to add ephemeral CA to root store: {e}"))
            })?;
        Ok(store)
    }

    /// Returns the number of cached per-host TLS configurations.
    pub fn cached_host_count(&self) -> Result<usize> {
        let guard = self
            .cache
            .lock()
            .map_err(|_| ProxyError::Ca("cert cache lock poisoned".to_owned()))?;
        Ok(guard.len())
    }

    /// Returns a cached (or freshly minted) `Arc<rustls::ServerConfig>` for `host`.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return Err(ProxyError::Ca(
                "cannot mint certificate for empty host".to_owned(),
            ));
        }

        // Fast LRU hit path.
        {
            let mut guard = self
                .cache
                .lock()
                .map_err(|_| ProxyError::Ca("cert cache lock poisoned".to_owned()))?;
            if let Some(cfg) = guard.get(&normalized) {
                return Ok(cfg);
            }
        }

        // Cache miss: mint an ECDSA P-256 leaf certificate signed by our ephemeral CA.
        let cfg = Arc::new(self.mint_server_config(&normalized)?);

        {
            let mut guard = self
                .cache
                .lock()
                .map_err(|_| ProxyError::Ca("cert cache lock poisoned".to_owned()))?;
            guard.insert(normalized, Arc::clone(&cfg));
        }

        Ok(cfg)
    }

    /// Mints a standalone leaf `(CertificateDer, PrivateKeyDer)` pair for `host` (useful for tests
    /// and local TLS endpoints).
    pub fn mint_leaf_cert(
        &self,
        host: &str,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let normalized = normalize_host(host);
        let mut leaf_params = CertificateParams::new(vec![normalized.clone()])
            .map_err(|e| ProxyError::Ca(format!("invalid SAN '{normalized}': {e}")))?;

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, normalized);
        leaf_params.distinguished_name = dn;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = time::OffsetDateTime::now_utc();
        leaf_params.not_before = now - time::Duration::hours(1);
        leaf_params.not_after = now + time::Duration::days(7);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| ProxyError::Ca(format!("failed to generate leaf key: {e}")))?;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &self.issuer)
            .map_err(|e| ProxyError::Ca(format!("failed to sign leaf cert: {e}")))?;

        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(self.ca_cert_der.clone()),
        ];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        Ok((cert_chain, key_der))
    }

    fn mint_server_config(&self, host: &str) -> Result<ServerConfig> {
        let (cert_chain, key_der) = self.mint_leaf_cert(host)?;
        let provider = Arc::new(ring_crypto_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ProxyError::Tls(format!("failed to select TLS versions: {e}")))?
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .map_err(|e| ProxyError::Tls(format!("failed to build server config: {e}")))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

/// Standard OS root CA bundle locations checked when building a combined trust bundle.
const SYSTEM_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
    "/etc/ssl/ca-bundle.pem",
    "/usr/local/share/certs/ca-root-nss.crt",
];

fn load_system_root_cas_pem() -> String {
    if let Ok(env_path) = std::env::var("SSL_CERT_FILE") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty()
            && let Ok(contents) = std::fs::read_to_string(trimmed)
            && contents.contains("BEGIN CERTIFICATE")
        {
            return contents;
        }
    }

    for path in SYSTEM_CA_BUNDLE_PATHS {
        if let Ok(contents) = std::fs::read_to_string(path)
            && contents.contains("BEGIN CERTIFICATE")
        {
            return contents;
        }
    }

    // Fallback for Windows and minimal containers where no Unix PEM bundle file exists:
    // PEM-encode Mozilla's trusted X.509 root CA certificates from `webpki-root-certs`.
    encode_webpki_root_certs_pem()
}

fn encode_webpki_root_certs_pem() -> String {
    use base64::Engine as _;

    let certs = webpki_root_certs::TLS_SERVER_ROOT_CERTS;
    let mut out = String::with_capacity(certs.len() * 1400);
    for cert in certs {
        let b64 = base64::engine::general_purpose::STANDARD.encode(cert.as_ref());
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    out
}

/// Normalizes a hostname or authority string by strictly parsing as an IP address or RFC 3986
/// `Authority` (rejecting userinfo `@`, paths `/`, and invalid characters), stripping port,
/// IPv6 brackets, trailing FQDN dot, and lowercasing. Returns an empty string for malformed
/// or spoofed authorities.
#[must_use]
pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.bytes().any(|b| {
        matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#')
            || b.is_ascii_whitespace()
            || b.is_ascii_control()
    }) {
        return String::new();
    }
    // Accept bare IPv4/IPv6 literals directly (e.g. `::1` without brackets).
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return trimmed.to_ascii_lowercase();
    }
    let Ok(authority) = trimmed.parse::<hyper::http::uri::Authority>() else {
        return String::new();
    };
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    host.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_mints_and_caches_host_certs_with_bounded_lru() -> Result<()> {
        let ca = EphemeralCa::generate_with_capacity(2)?;
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));

        let cfg1 = ca.server_config_for_host("api.anthropic.com:443")?;
        assert_eq!(ca.cached_host_count()?, 1);

        // Normalized cache hit must return the exact same Arc<ServerConfig> without growing cache.
        let cfg1_hit = ca.server_config_for_host("API.ANTHROPIC.COM")?;
        assert!(Arc::ptr_eq(&cfg1, &cfg1_hit));
        assert_eq!(ca.cached_host_count()?, 1);

        let cfg2 = ca.server_config_for_host("127.0.0.1")?;
        assert_eq!(ca.cached_host_count()?, 2);

        // Touch api.anthropic.com so 127.0.0.1 becomes LRU, then insert a third host.
        let cfg1_touch = ca.server_config_for_host("api.anthropic.com")?;
        assert!(Arc::ptr_eq(&cfg1, &cfg1_touch));
        let cfg3 = ca.server_config_for_host("api.openai.com")?;
        assert_eq!(ca.cached_host_count()?, 2);

        // api.anthropic.com and api.openai.com remain cached.
        let cfg1_still = ca.server_config_for_host("api.anthropic.com")?;
        assert!(Arc::ptr_eq(&cfg1, &cfg1_still));
        let cfg3_hit = ca.server_config_for_host("api.openai.com:443")?;
        assert!(Arc::ptr_eq(&cfg3, &cfg3_hit));

        // 127.0.0.1 was evicted, so requesting it again mints a fresh ServerConfig.
        let cfg2_reminted = ca.server_config_for_host("127.0.0.1")?;
        assert!(!Arc::ptr_eq(&cfg2, &cfg2_reminted));
        assert_eq!(ca.cached_host_count()?, 2);
        Ok(())
    }

    #[test]
    fn normalize_host_rejects_authority_spoofing_and_ca_bundle_has_no_public_key_blocks()
    -> Result<()> {
        assert_eq!(normalize_host("api.openai.com:x@evil.com"), "");
        assert_eq!(normalize_host("[api.openai.com]@evil.com"), "");
        assert_eq!(normalize_host("api.openai.com/evil"), "");
        assert_eq!(normalize_host("API.OpenAI.COM.:443"), "api.openai.com");
        assert_eq!(normalize_host("[::1]:443"), "::1");
        assert_eq!(normalize_host("::1"), "::1");

        let ca = EphemeralCa::generate()?;
        let bundle = ca.ca_bundle_pem();
        assert!(bundle.contains("BEGIN CERTIFICATE"));
        assert!(!bundle.contains("BEGIN PUBLIC KEY"));
        Ok(())
    }

    #[test]
    fn webpki_root_certs_fallback_emits_valid_x509_certificates() -> Result<()> {
        use base64::Engine as _;

        let pem = encode_webpki_root_certs_pem();
        let begin_count = pem.matches("-----BEGIN CERTIFICATE-----").count();
        let end_count = pem.matches("-----END CERTIFICATE-----").count();
        assert_eq!(begin_count, webpki_root_certs::TLS_SERVER_ROOT_CERTS.len());
        assert_eq!(begin_count, end_count);
        assert!(
            begin_count >= 100,
            "expected Mozilla root CA set, got {begin_count} certs"
        );
        assert!(!pem.contains("BEGIN PUBLIC KEY"));

        // Verify the first PEM block decodes back to a valid X.509 DER cert accepted by rustls.
        let first_block = pem
            .split("-----BEGIN CERTIFICATE-----\n")
            .nth(1)
            .and_then(|rest| rest.split("-----END CERTIFICATE-----").next())
            .ok_or_else(|| ProxyError::Ca("missing PEM block".to_owned()))?;
        let compact: String = first_block
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(compact)
            .map_err(|e| ProxyError::Ca(format!("invalid base64 in PEM fallback: {e}")))?;
        let mut store = RootCertStore::empty();
        store
            .add(CertificateDer::from(der))
            .map_err(|e| ProxyError::Tls(format!("fallback root cert rejected by rustls: {e}")))?;
        assert_eq!(store.len(), 1);
        Ok(())
    }
}

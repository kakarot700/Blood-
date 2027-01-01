//! `blood self update`: SHA256-verified self-updater using workspace `ring` + `flate2` + `hyper`.
//!
//! Supports `--check`, `--version <TAG>`, `--force`, and `--base-url <URL>` (loopback-only for
//! `http://` offline testing; HTTPS required for non-loopback hosts). Zero `aws-lc-rs` / `nasm`.

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::Request;
use hyper::header::LOCATION;
use hyper_util::rt::TokioIo;
use ring::digest;
use serde::Serialize;
use std::cmp::Ordering;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Default GitHub Releases base URL.
pub const DEFAULT_RELEASES_BASE_URL: &str = "https://github.com/kakarot700/Blood-/releases";

const MAX_REDIRECTS: usize = 5;
const MAX_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;
const MAX_EXTRACTED_TAR_BYTES: u64 = 256 * 1024 * 1024;
const MAX_EXTRACTED_BIN_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ARCHIVE_MEMBER_DEPTH: usize = 2;
const CONNECT_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const TOTAL_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

/// Options for `blood self update`.
#[derive(Debug, Clone)]
pub struct SelfUpdateOptions {
    pub check: bool,
    pub version: Option<String>,
    pub force: bool,
    pub base_url: Option<String>,
}

/// Structured output emitted by `blood self update`.
#[derive(Debug, Clone, Serialize)]
pub struct SelfUpdateOutput {
    pub current_version: String,
    pub target_version: String,
    pub target_triple: String,
    pub asset_name: String,
    pub sha256: String,
    pub updated: bool,
    pub check_only: bool,
    pub executable_path: String,
    pub message: String,
}

/// Parsed SemVer version (`MAJOR.MINOR.PATCH[-PRERELEASE]`) for safe upgrade/downgrade checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<String>,
}

impl SemVer {
    /// Parses a version tag with optional leading `v` (e.g. `v0.2.0`, `0.2.0-rc.1`).
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.strip_prefix('v').unwrap_or(raw);
        let (core, pre) = match trimmed.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (trimmed, None),
        };
        let mut parts = core.split('.');
        let major: u64 = parts
            .next()
            .ok_or_else(|| anyhow!("invalid semver '{raw}'"))?
            .parse()
            .with_context(|| format!("invalid semver major in '{raw}'"))?;
        let minor: u64 = parts
            .next()
            .ok_or_else(|| anyhow!("invalid semver '{raw}'"))?
            .parse()
            .with_context(|| format!("invalid semver minor in '{raw}'"))?;
        let patch: u64 = parts
            .next()
            .ok_or_else(|| anyhow!("invalid semver '{raw}'"))?
            .parse()
            .with_context(|| format!("invalid semver patch in '{raw}'"))?;
        if parts.next().is_some() {
            bail!("invalid semver '{raw}': unexpected extra components");
        }
        let prerelease = match pre {
            Some(p) => {
                if p.is_empty()
                    || !p
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                {
                    bail!("invalid semver prerelease in '{raw}'");
                }
                p.split('.').map(ToOwned::to_owned).collect()
            }
            None => Vec::new(),
        };
        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => {
                        for (a, b) in self.prerelease.iter().zip(other.prerelease.iter()) {
                            let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                                (Ok(na), Ok(nb)) => na.cmp(&nb),
                                (Ok(_), Err(_)) => Ordering::Less,
                                (Err(_), Ok(_)) => Ordering::Greater,
                                (Err(_), Err(_)) => a.cmp(b),
                            };
                            if ord != Ordering::Equal {
                                return ord;
                            }
                        }
                        self.prerelease.len().cmp(&other.prerelease.len())
                    }
                },
            )
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Validates a release version tag (e.g. `v0.2.0` or `v0.2.0-rc.1`).
/// Rejects path traversal, whitespace, query/fragment characters, and malformed semver.
pub fn validate_version_tag(tag: &str) -> Result<SemVer> {
    if !tag.starts_with('v') {
        bail!("invalid version tag '{tag}': must start with 'v' (e.g. v0.2.0)");
    }
    if tag.contains('/')
        || tag.contains('\\')
        || tag.contains("..")
        || tag.contains('?')
        || tag.contains('#')
        || tag.chars().any(char::is_whitespace)
    {
        bail!("invalid version tag '{tag}': contains forbidden characters");
    }
    SemVer::parse(tag)
}

/// Validates a release asset filename from `SHA256SUMS.txt`.
/// Rejects any path separators, traversal sequences, query/fragment characters, or whitespace.
pub fn validate_asset_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('?')
        || name.contains('#')
        || name.chars().any(char::is_whitespace)
    {
        bail!("unsafe release asset filename '{name}'");
    }
    Ok(())
}

/// Returns `true` if `host` is a loopback address (`127.0.0.1`, `localhost`, `::1`).
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let normalized = host.trim_matches(|c| c == '[' || c == ']');
    normalized.eq_ignore_ascii_case("localhost") || normalized == "127.0.0.1" || normalized == "::1"
}

/// Validates a URL's scheme and host policy:
/// - Explicit `https://` or `http://` required (never defaults schemeless URLs to `http`).
/// - Plaintext `http://` is permitted ONLY for loopback hosts (`127.0.0.1`, `localhost`, `::1`).
pub fn validate_request_url(raw_url: &str) -> Result<hyper::Uri> {
    let uri: hyper::Uri = raw_url
        .parse()
        .with_context(|| format!("invalid URL '{raw_url}'"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("URL '{raw_url}' is missing an explicit scheme (https://)"))?;
    let host = uri
        .host()
        .ok_or_else(|| anyhow!("URL missing host: '{raw_url}'"))?;
    match scheme {
        "https" => Ok(uri),
        "http" => {
            if !is_loopback_host(host) {
                bail!(
                    "refusing plaintext http:// URL for non-loopback host '{host}'; use https://"
                );
            }
            Ok(uri)
        }
        other => bail!("unsupported URL scheme '{other}' in '{raw_url}'"),
    }
}

/// Executes `blood self update` against the currently running executable.
pub fn execute_self_update(opts: &SelfUpdateOptions) -> Result<SelfUpdateOutput> {
    let current_exe =
        std::env::current_exe().context("failed to determine current executable path")?;
    let target_triple = env!("BLOOD_BUILD_TARGET");
    execute_self_update_for_target(opts, &current_exe, target_triple)
}

/// Executes `blood self update` against an explicit executable path and target triple.
///
/// Exposed for deterministic offline integration testing with a local HTTP server.
pub fn execute_self_update_for_target(
    opts: &SelfUpdateOptions,
    target_exe: &Path,
    target_triple: &str,
) -> Result<SelfUpdateOutput> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to build async runtime for self update")?;

    rt.block_on(execute_self_update_async(opts, target_exe, target_triple))
}

async fn execute_self_update_async(
    opts: &SelfUpdateOptions,
    target_exe: &Path,
    target_triple: &str,
) -> Result<SelfUpdateOutput> {
    let base_url = opts
        .base_url
        .as_deref()
        .unwrap_or(DEFAULT_RELEASES_BASE_URL)
        .trim_end_matches('/');
    validate_request_url(base_url)?;

    if let Some(tag) = opts.version.as_deref() {
        validate_version_tag(tag)?;
    }

    let current_version = format!("v{}", env!("CARGO_PKG_VERSION"));
    let current_semver = SemVer::parse(&current_version)?;

    let sums_url = match opts.version.as_deref() {
        Some(tag) => format!("{base_url}/download/{tag}/SHA256SUMS.txt"),
        None => format!("{base_url}/latest/download/SHA256SUMS.txt"),
    };

    let sums_bytes = http_get_bytes(&sums_url)
        .await
        .with_context(|| format!("failed to download SHA256SUMS.txt from {sums_url}"))?;
    let sums_text = String::from_utf8(sums_bytes).context("SHA256SUMS.txt is not valid UTF-8")?;

    let is_windows = target_triple.contains("windows");
    let expected_ext = if is_windows { ".zip" } else { ".tar.gz" };
    let (expected_sha, asset_name) = find_checksum_entry(
        &sums_text,
        target_triple,
        expected_ext,
        opts.version.as_deref(),
    )?;

    let target_version = opts
        .version
        .clone()
        .or_else(|| parse_version_from_asset(&asset_name, target_triple))
        .ok_or_else(|| anyhow!("unable to determine target version from asset '{asset_name}'"))?;
    let target_semver = validate_version_tag(&target_version)?;

    let cmp = target_semver.cmp(&current_semver);

    if opts.check {
        let message = match cmp {
            Ordering::Equal => {
                format!("blood {current_version} is already up to date ({target_triple})")
            }
            Ordering::Greater => {
                format!("update available: {current_version} -> {target_version} ({asset_name})")
            }
            Ordering::Less => {
                format!(
                    "target {target_version} is older than current {current_version} ({asset_name})"
                )
            }
        };
        return Ok(SelfUpdateOutput {
            current_version,
            target_version,
            target_triple: target_triple.to_owned(),
            asset_name,
            sha256: expected_sha,
            updated: false,
            check_only: true,
            executable_path: target_exe.display().to_string(),
            message,
        });
    }

    if cmp == Ordering::Equal && !opts.force {
        return Ok(SelfUpdateOutput {
            current_version: current_version.clone(),
            target_version,
            target_triple: target_triple.to_owned(),
            asset_name,
            sha256: expected_sha,
            updated: false,
            check_only: false,
            executable_path: target_exe.display().to_string(),
            message: format!(
                "blood {current_version} is already up to date ({target_triple}); pass --force to reinstall"
            ),
        });
    }

    if cmp == Ordering::Less && opts.version.is_none() {
        bail!(
            "refusing automatic downgrade from {current_version} to {target_version}; pass --version {target_version} explicitly to downgrade"
        );
    }

    let asset_url = match opts.version.as_deref() {
        Some(tag) => format!("{base_url}/download/{tag}/{asset_name}"),
        None => format!("{base_url}/latest/download/{asset_name}"),
    };

    let archive_bytes = http_get_bytes(&asset_url)
        .await
        .with_context(|| format!("failed to download release archive from {asset_url}"))?;

    let actual_sha = sha256_hex(&archive_bytes);
    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        bail!(
            "SHA256 verification failed for {asset_name}: expected {expected_sha}, got {actual_sha}"
        );
    }

    let expected_bin = if is_windows { "blood.exe" } else { "blood" };
    let binary_bytes = if is_windows {
        extract_binary_from_zip(&archive_bytes, expected_bin)?
    } else {
        extract_binary_from_tar_gz(&archive_bytes, expected_bin)?
    };
    if binary_bytes.is_empty() {
        bail!("extracted binary '{expected_bin}' from {asset_name} is empty (0 bytes)");
    }

    let canonical_exe = atomic_replace_executable(target_exe, &binary_bytes, is_windows)?;

    Ok(SelfUpdateOutput {
        current_version: current_version.clone(),
        target_version: target_version.clone(),
        target_triple: target_triple.to_owned(),
        asset_name,
        sha256: actual_sha,
        updated: true,
        check_only: false,
        executable_path: canonical_exe.display().to_string(),
        message: format!(
            "updated blood from {current_version} to {target_version} at {}",
            canonical_exe.display()
        ),
    })
}

/// Computes the lowercase hex SHA256 digest of `data` using `ring::digest::SHA256`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = digest::digest(&digest::SHA256, data);
    let mut hex = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Finds the `(sha256, asset_name)` line in `SHA256SUMS.txt` matching `target_triple` and `ext`
/// using strict anchored matching, 64-hex SHA256 validation, and path-traversal rejection.
pub fn find_checksum_entry(
    sums_text: &str,
    target_triple: &str,
    ext: &str,
    requested_version: Option<&str>,
) -> Result<(String, String)> {
    let expected_suffix = format!("-{target_triple}{ext}");
    for raw_line in sums_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(raw_name) = parts.next() else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        let name = raw_name.trim_start_matches('*');
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if validate_asset_name(name).is_err() {
            continue;
        }
        if let Some(tag) = requested_version {
            let exact = format!("blood-{tag}-{target_triple}{ext}");
            if name != exact {
                continue;
            }
        } else {
            if !name.starts_with("blood-") || !name.ends_with(&expected_suffix) {
                continue;
            }
            let Some(tag) = parse_version_from_asset(name, target_triple) else {
                continue;
            };
            if validate_version_tag(&tag).is_err() {
                continue;
            }
        }
        return Ok((hash.to_ascii_lowercase(), name.to_owned()));
    }
    bail!("no SHA256SUMS.txt entry found for target '{target_triple}' ({ext})")
}

fn parse_version_from_asset(asset_name: &str, target_triple: &str) -> Option<String> {
    let rest = asset_name.strip_prefix("blood-")?;
    let suffix_tar = format!("-{target_triple}.tar.gz");
    let suffix_zip = format!("-{target_triple}.zip");
    let tag = rest
        .strip_suffix(&suffix_tar)
        .or_else(|| rest.strip_suffix(&suffix_zip))?;
    if tag.is_empty() {
        None
    } else {
        Some(tag.to_owned())
    }
}

async fn http_get_bytes(initial_url: &str) -> Result<Vec<u8>> {
    tokio::time::timeout(TOTAL_DOWNLOAD_TIMEOUT, http_get_bytes_inner(initial_url))
        .await
        .map_err(|_| {
            anyhow!(
                "HTTP download timed out after {}s for {initial_url}",
                TOTAL_DOWNLOAD_TIMEOUT.as_secs()
            )
        })?
}

async fn http_get_bytes_inner(initial_url: &str) -> Result<Vec<u8>> {
    let mut current_url = initial_url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let uri = validate_request_url(&current_url)?;
        let scheme = uri
            .scheme_str()
            .ok_or_else(|| anyhow!("URL missing scheme: '{current_url}'"))?;
        let host = uri
            .host()
            .ok_or_else(|| anyhow!("URL missing host: '{current_url}'"))?
            .to_owned();
        let port = uri
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/")
            .to_owned();

        let host_header = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
        {
            host.clone()
        } else {
            format!("{host}:{port}")
        };

        let req = Request::builder()
            .method("GET")
            .uri(&path_and_query)
            .header("Host", &host_header)
            .header("User-Agent", concat!("blood/", env!("CARGO_PKG_VERSION")))
            .header("Accept", "*/*")
            .body(Empty::<Bytes>::new())
            .context("failed to build HTTP request")?;

        let response = tokio::time::timeout(CONNECT_HEADER_TIMEOUT, async {
            match scheme {
                "http" => send_http_request(&host, port, req).await,
                "https" => send_https_request(&host, port, req).await,
                other => bail!("unsupported URL scheme '{other}'"),
            }
        })
        .await
        .map_err(|_| {
            anyhow!(
                "HTTP connect/header timed out after {}s for {current_url}",
                CONNECT_HEADER_TIMEOUT.as_secs()
            )
        })??;

        let status = response.status();
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            let loc = response
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow!("redirect response missing Location header"))?;
            let next_url = resolve_redirect_url(&current_url, loc)?;
            let next_uri = validate_request_url(&next_url)?;
            if scheme == "https" && next_uri.scheme_str() != Some("https") {
                bail!(
                    "refusing insecure HTTPS-to-non-HTTPS redirect from '{current_url}' to '{next_url}'"
                );
            }
            current_url = next_url;
            continue;
        }

        if !status.is_success() {
            bail!("HTTP GET {current_url} failed with status {status}");
        }

        let limited_body = Limited::new(response.into_body(), MAX_DOWNLOAD_BYTES);
        let collected = limited_body.collect().await.map_err(|err| {
            anyhow!("failed to read HTTP response body (limit {MAX_DOWNLOAD_BYTES} bytes): {err}")
        })?;
        return Ok(collected.to_bytes().to_vec());
    }

    bail!("too many HTTP redirects while fetching {initial_url}")
}

/// Resolves a redirect `Location` header against `current`, enforcing HTTPS-no-downgrade.
pub fn resolve_redirect_url(current: &str, location: &str) -> Result<String> {
    let current_uri = validate_request_url(current)?;
    let current_scheme = current_uri
        .scheme_str()
        .ok_or_else(|| anyhow!("current URL missing scheme"))?;
    let resolved = if location.contains("://") {
        location.to_owned()
    } else if location.starts_with("//") {
        format!("{current_scheme}:{location}")
    } else {
        let authority = current_uri
            .authority()
            .ok_or_else(|| anyhow!("cannot resolve relative redirect without authority"))?;
        if location.starts_with('/') {
            format!("{current_scheme}://{authority}{location}")
        } else {
            format!("{current_scheme}://{authority}/{location}")
        }
    };
    let next_uri = validate_request_url(&resolved)?;
    if current_scheme == "https" && next_uri.scheme_str() != Some("https") {
        bail!("refusing insecure HTTPS-to-non-HTTPS redirect from '{current}' to '{resolved}'");
    }
    Ok(resolved)
}

async fn send_http_request(
    host: &str,
    port: u16,
    req: Request<Empty<Bytes>>,
) -> Result<hyper::Response<hyper::body::Incoming>> {
    let stream = TcpStream::connect((host, port))
        .await
        .with_context(|| format!("failed to connect to {host}:{port}"))?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .context("HTTP/1.1 handshake failed")?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .context("HTTP request failed")
}

/// Builds the TLS root store for self-update downloads: Mozilla webpki roots
/// plus the operating system's native trust store.
///
/// webpki-only roots fail closed behind corporate TLS-inspecting proxies and
/// in any environment with a locally installed CA (the native store covers
/// those); the native load is best-effort so a platform without an accessible
/// store still gets the webpki baseline.
fn build_root_store() -> rustls::RootCertStore {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    if let Some(err) = native.errors.first() {
        eprintln!(
            "warning: failed to load some native TLS roots ({err}); falling back to webpki roots for the rest"
        );
    }
    let _ = root_store.add_parsable_certificates(native.certs);
    root_store
}

async fn send_https_request(
    host: &str,
    port: u16,
    req: Request<Empty<Bytes>>,
) -> Result<hyper::Response<hyper::body::Incoming>> {
    let root_store = build_root_store();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        blood_proxy::ca::ring_crypto_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("failed to configure TLS protocol versions")?
    .with_root_certificates(root_store)
    .with_no_client_auth();

    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| anyhow!("invalid TLS server name '{host}'"))?;
    let tcp = TcpStream::connect((host, port))
        .await
        .with_context(|| format!("failed to connect to {host}:{port}"))?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
        .map_err(|err| anyhow!("TLS handshake failed with {host}:{port}: {err}"))?;

    let io = TokioIo::new(tls);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .context("HTTPS HTTP/1.1 handshake failed")?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .context("HTTPS request failed")
}

/// Validates an archive member path: rejects absolute paths, `..` traversal, directory markers,
/// and excessive nesting depth (`> MAX_ARCHIVE_MEMBER_DEPTH`). Returns the leaf filename if valid.
fn validate_archive_member_path(raw_path: &str) -> Option<&str> {
    if raw_path.is_empty() || raw_path.ends_with('/') || raw_path.ends_with('\\') {
        return None;
    }
    if raw_path.starts_with('/') || raw_path.starts_with('\\') {
        return None;
    }
    let mut depth = 0usize;
    let mut leaf = "";
    for segment in raw_path.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." || segment.contains(':') {
            return None;
        }
        depth += 1;
        if depth > MAX_ARCHIVE_MEMBER_DEPTH {
            return None;
        }
        leaf = segment;
    }
    if leaf.is_empty() { None } else { Some(leaf) }
}

/// Parses a PAX (`typeflag == b'x'`) extended header payload and returns the `path` attribute if present.
fn parse_pax_path(data: &[u8]) -> Option<String> {
    let mut cursor = data;
    while !cursor.is_empty() {
        let space_pos = cursor.iter().position(|&b| b == b' ')?;
        let len_str = std::str::from_utf8(&cursor[..space_pos]).ok()?;
        let record_len: usize = len_str.parse().ok()?;
        if record_len == 0 || record_len > cursor.len() || record_len <= space_pos + 1 {
            break;
        }
        let record = &cursor[space_pos + 1..record_len];
        let trimmed = record.strip_suffix(b"\n").unwrap_or(record);
        if let Some(val) = trimmed.strip_prefix(b"path=") {
            return Some(String::from_utf8_lossy(val).into_owned());
        }
        cursor = &cursor[record_len..];
    }
    None
}

/// Extracts `expected_bin` (e.g. `blood`) from a `.tar.gz` archive in memory.
///
/// Enforces bounded decompression (`MAX_EXTRACTED_TAR_BYTES`), rejects symlinks/hardlinks,
/// restricts member path depth, rejects 0-byte binaries, and supports GNU `'L'` and PAX `'x'`
/// long filenames.
pub fn extract_binary_from_tar_gz(archive: &[u8], expected_bin: &str) -> Result<Vec<u8>> {
    let gz = GzDecoder::new(archive);
    let mut tar_bytes = Vec::new();
    gz.take(MAX_EXTRACTED_TAR_BYTES + 1)
        .read_to_end(&mut tar_bytes)
        .context("failed to decompress .tar.gz archive")?;
    if (tar_bytes.len() as u64) > MAX_EXTRACTED_TAR_BYTES {
        bail!(
            "decompressed .tar.gz archive exceeds safety limit ({MAX_EXTRACTED_TAR_BYTES} bytes)"
        );
    }

    let mut offset = 0_usize;
    let mut pending_long_name: Option<String> = None;

    while offset + 512 <= tar_bytes.len() {
        let header = &tar_bytes[offset..offset + 512];
        offset += 512;

        // Two consecutive zero blocks mark end-of-archive.
        if header.iter().all(|&b| b == 0) {
            break;
        }

        let name = parse_tar_cstr(&header[0..100]);
        let prefix = parse_tar_cstr(&header[345..500]);
        let header_name = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let size = parse_tar_octal(&header[124..136])?;
        let typeflag = header[156];

        let end = offset
            .checked_add(size)
            .ok_or_else(|| anyhow!("tar entry size overflow"))?;
        if end > tar_bytes.len() {
            bail!("truncated tar entry '{header_name}'");
        }
        let data = &tar_bytes[offset..end];

        let padded = size
            .checked_add(511)
            .ok_or_else(|| anyhow!("tar entry padding overflow"))?
            & !511;
        offset = offset
            .checked_add(padded)
            .ok_or_else(|| anyhow!("tar offset overflow"))?;

        // GNU long filename ('L')
        if typeflag == b'L' {
            let long_name = parse_tar_cstr(data);
            pending_long_name = Some(long_name);
            continue;
        }
        // PAX extended header ('x')
        if typeflag == b'x' {
            if let Some(pax_path) = parse_pax_path(data) {
                pending_long_name = Some(pax_path);
            }
            continue;
        }
        // Ignore PAX global extended headers ('g')
        if typeflag == b'g' {
            continue;
        }

        let full_name = pending_long_name.take().unwrap_or(header_name);

        // Explicitly reject symlinks ('2') and hardlinks ('1') and non-regular files.
        let is_regular_file = typeflag == 0 || typeflag == b'0';
        if !is_regular_file {
            continue;
        }

        let Some(leaf) = validate_archive_member_path(&full_name) else {
            continue;
        };
        if leaf == expected_bin {
            if data.is_empty() {
                bail!("binary '{expected_bin}' in .tar.gz archive is empty (0 bytes)");
            }
            if (data.len() as u64) > MAX_EXTRACTED_BIN_BYTES {
                bail!("extracted binary '{expected_bin}' exceeds safety limit");
            }
            return Ok(data.to_vec());
        }
    }

    bail!("binary '{expected_bin}' not found in .tar.gz archive")
}

fn parse_tar_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_tar_octal(bytes: &[u8]) -> Result<usize> {
    let raw = parse_tar_cstr(bytes);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(trimmed, 8).with_context(|| format!("invalid octal tar size '{trimmed}'"))
}

/// Extracts `expected_bin` (e.g. `blood.exe`) from a `.zip` archive in memory
/// (supports Stored method 0 and Deflate method 8).
///
/// Enforces checked arithmetic on all offsets/lengths, rejects directory entries and symlinks,
/// restricts member path depth, and bounds inflated output to `MAX_EXTRACTED_BIN_BYTES`.
pub fn extract_binary_from_zip(archive: &[u8], expected_bin: &str) -> Result<Vec<u8>> {
    // Locate End of Central Directory (EOCD) record (0x06054b50).
    if archive.len() < 22 {
        bail!("invalid zip archive (too short)");
    }
    let search_start = archive.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for i in (search_start..=archive.len() - 22).rev() {
        if &archive[i..i + 4] == b"PK\x05\x06" {
            eocd_pos = Some(i);
            break;
        }
    }
    let eocd = eocd_pos.ok_or_else(|| anyhow!("invalid zip archive: missing EOCD"))?;
    let total_entries = read_u16_le(archive, eocd + 10)? as usize;
    let cd_offset = read_u32_le(archive, eocd + 16)? as usize;

    let mut pos = cd_offset;
    for _ in 0..total_entries {
        let header_end = pos
            .checked_add(46)
            .ok_or_else(|| anyhow!("zip central directory offset overflow"))?;
        if header_end > archive.len() || &archive[pos..pos + 4] != b"PK\x01\x02" {
            bail!("invalid zip central directory header");
        }
        let method = read_u16_le(archive, pos + 10)?;
        let comp_size = read_u32_le(archive, pos + 20)? as usize;
        let name_len = read_u16_le(archive, pos + 28)? as usize;
        let extra_len = read_u16_le(archive, pos + 30)? as usize;
        let comment_len = read_u16_le(archive, pos + 32)? as usize;
        let external_attrs = read_u32_le(archive, pos + 38)?;
        let local_offset = read_u32_le(archive, pos + 42)? as usize;

        let name_start = header_end;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| anyhow!("zip entry name length overflow"))?;
        if name_end > archive.len() {
            bail!("truncated zip entry name");
        }
        let entry_name = String::from_utf8_lossy(&archive[name_start..name_end]).into_owned();
        pos = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| anyhow!("zip central directory advance overflow"))?;

        // Reject Unix symlinks (0o120000) and Unix/DOS directories.
        let unix_mode = (external_attrs >> 16) & 0o170000;
        let is_unix_symlink = unix_mode == 0o120000;
        let is_unix_dir = unix_mode == 0o040000;
        let is_dos_dir = (external_attrs & 0x10) != 0;
        if is_unix_symlink || is_unix_dir || is_dos_dir {
            continue;
        }

        let Some(leaf) = validate_archive_member_path(&entry_name) else {
            continue;
        };
        if leaf != expected_bin {
            continue;
        }

        let local_header_end = local_offset
            .checked_add(30)
            .ok_or_else(|| anyhow!("zip local header offset overflow"))?;
        if local_header_end > archive.len()
            || &archive[local_offset..local_offset + 4] != b"PK\x03\x04"
        {
            bail!("invalid zip local file header for '{entry_name}'");
        }
        let l_name_len = read_u16_le(archive, local_offset + 26)? as usize;
        let l_extra_len = read_u16_le(archive, local_offset + 28)? as usize;
        let data_start = local_header_end
            .checked_add(l_name_len)
            .and_then(|v| v.checked_add(l_extra_len))
            .ok_or_else(|| anyhow!("zip data start offset overflow"))?;
        let data_end = data_start
            .checked_add(comp_size)
            .ok_or_else(|| anyhow!("zip entry size overflow"))?;
        if data_end > archive.len() {
            bail!("truncated zip entry data for '{entry_name}'");
        }
        let comp_data = &archive[data_start..data_end];
        let out = match method {
            0 => {
                if (comp_data.len() as u64) > MAX_EXTRACTED_BIN_BYTES {
                    bail!("zip entry '{entry_name}' exceeds safety limit");
                }
                comp_data.to_vec()
            }
            8 => {
                let decoder = DeflateDecoder::new(comp_data);
                let mut out = Vec::new();
                decoder
                    .take(MAX_EXTRACTED_BIN_BYTES + 1)
                    .read_to_end(&mut out)
                    .context("failed to inflate zip entry")?;
                if (out.len() as u64) > MAX_EXTRACTED_BIN_BYTES {
                    bail!(
                        "inflated zip entry '{entry_name}' exceeds safety limit ({MAX_EXTRACTED_BIN_BYTES} bytes)"
                    );
                }
                out
            }
            other => bail!("unsupported zip compression method {other} for '{entry_name}'"),
        };
        if out.is_empty() {
            bail!("binary '{expected_bin}' in .zip archive is empty (0 bytes)");
        }
        return Ok(out);
    }

    bail!("binary '{expected_bin}' not found in .zip archive")
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| anyhow!("u16 read offset overflow"))?;
    let slice = buf
        .get(offset..end)
        .ok_or_else(|| anyhow!("unexpected EOF reading u16"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| anyhow!("u32 read offset overflow"))?;
    let slice = buf
        .get(offset..end)
        .ok_or_else(|| anyhow!("unexpected EOF reading u32"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn atomic_replace_executable(
    target_exe: &Path,
    new_bytes: &[u8],
    is_windows: bool,
) -> Result<PathBuf> {
    if new_bytes.is_empty() {
        bail!("refusing to write 0-byte executable");
    }

    let resolved_target = if target_exe.exists() {
        fs::canonicalize(target_exe).unwrap_or_else(|_| target_exe.to_path_buf())
    } else {
        target_exe.to_path_buf()
    };

    let parent = resolved_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create directory {}", parent.display()))?;

    let mut staged = NamedTempFile::new_in(parent)
        .with_context(|| format!("failed to create temporary file in {}", parent.display()))?;
    staged
        .write_all(new_bytes)
        .context("failed to write staged updated binary")?;
    staged
        .as_file()
        .sync_all()
        .context("failed to fsync staged updated binary")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(staged.path(), perms).with_context(|| {
            format!(
                "failed to mark staged binary executable at {}",
                staged.path().display()
            )
        })?;
    }

    if is_windows {
        let mut old_name = resolved_target.as_os_str().to_os_string();
        old_name.push(format!(".old.{}", std::process::id()));
        let old_path = PathBuf::from(old_name);
        if old_path.exists() {
            let _ = fs::remove_file(&old_path);
        }
        if resolved_target.exists() {
            fs::rename(&resolved_target, &old_path).with_context(|| {
                format!(
                    "failed to move running Windows binary {} to {}",
                    resolved_target.display(),
                    old_path.display()
                )
            })?;
        }
        if let Err(err) = staged.persist(&resolved_target) {
            let _ = fs::rename(&old_path, &resolved_target);
            return Err(err.error).with_context(|| {
                format!(
                    "failed to replace executable {} with staged binary",
                    resolved_target.display()
                )
            });
        }
    } else {
        staged.persist(&resolved_target).map_err(|err| {
            anyhow!(
                "failed to atomically replace executable {}: {}",
                resolved_target.display(),
                err.error
            )
        })?;
    }

    Ok(resolved_target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn tar_header(name: &str, size: usize, typeflag: u8) -> [u8; 512] {
        let mut header = [0_u8; 512];
        let name_bytes = name.as_bytes();
        let copy_len = name_bytes.len().min(100);
        header[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
        header[100..107].copy_from_slice(b"0000755");
        let size_oct = format!("{size:011o}");
        header[124..135].copy_from_slice(size_oct.as_bytes());
        header[136..147].copy_from_slice(b"00000000000");
        header[148..156].copy_from_slice(b"        ");
        header[156] = typeflag;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let chk_str = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(chk_str.as_bytes());
        header
    }

    fn append_tar_entry(tar: &mut Vec<u8>, name: &str, content: &[u8], typeflag: u8) {
        tar.extend_from_slice(&tar_header(name, content.len(), typeflag));
        tar.extend_from_slice(content);
        let pad = (512 - (content.len() % 512)) % 512;
        tar.extend(std::iter::repeat_n(0_u8, pad));
    }

    #[test]
    fn root_store_includes_webpki_and_native_roots() {
        let store = build_root_store();
        let webpki_count = webpki_roots::TLS_SERVER_ROOTS.len();
        // Native roots are merged on top of the webpki baseline; the store
        // must never end up smaller than webpki alone (which would mean the
        // merge silently dropped the baseline).
        assert!(
            store.roots.len() >= webpki_count,
            "root store has {} roots, webpki baseline is {webpki_count}",
            store.roots.len()
        );
    }

    fn gzip_bytes(raw: &[u8]) -> Result<Vec<u8>> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(raw)?;
        Ok(encoder.finish()?)
    }

    /// Builds a valid POSIX ustar `.tar.gz` archive containing a single file.
    pub fn build_test_tar_gz(entry_path: &str, content: &[u8]) -> Result<Vec<u8>> {
        let mut tar = Vec::new();
        append_tar_entry(&mut tar, entry_path, content, b'0');
        tar.extend(std::iter::repeat_n(0_u8, 1024));
        gzip_bytes(&tar)
    }

    fn build_test_zip(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data, external_attrs) in entries {
            let local_offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let name_len = name_bytes.len() as u16;
            let size = data.len() as u32;

            // Local file header (Stored method 0)
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // method 0
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            // Central directory header
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // version made by Unix
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // method 0
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&name_len.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&external_attrs.to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // EOCD
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn url_validation_rejects_schemeless_non_loopback_http_and_https_downgrade() {
        assert!(validate_request_url("github.com/kakarot700/Blood-").is_err());
        assert!(validate_request_url("http://example.com/releases").is_err());
        assert!(validate_request_url("http://127.0.0.1:8080/releases").is_ok());
        assert!(validate_request_url("http://localhost:8080/releases").is_ok());
        assert!(validate_request_url("http://[::1]:8080/releases").is_ok());
        assert!(validate_request_url("https://github.com/kakarot700/Blood-").is_ok());

        // HTTPS -> HTTP redirect MUST fail closed (even to loopback!)
        assert!(
            resolve_redirect_url("https://github.com/a", "http://127.0.0.1/b").is_err(),
            "HTTPS -> HTTP redirect must be rejected"
        );
        assert!(
            resolve_redirect_url(
                "https://github.com/a",
                "https://objects.githubusercontent.com/b"
            )
            .is_ok()
        );
    }

    #[test]
    fn checksum_lookup_enforces_anchored_match_and_rejects_path_traversal() -> Result<()> {
        let hash = "a".repeat(64);
        let sums = format!(
            "{hash}  ../evil-x86_64-unknown-linux-gnu.tar.gz\n\
             {hash}  blood-v0.2.0-x86_64-unknown-linux-gnu.tar.gz?foo=1\n\
             not_64_hex  blood-v0.2.0-x86_64-unknown-linux-gnu.tar.gz\n\
             {hash}  blood-v0.2.0-x86_64-unknown-linux-gnu.tar.gz\n\
             {hash}  blood-v0.2.0-x86_64-pc-windows-msvc.zip\n"
        );
        let (found_hash, found_name) =
            find_checksum_entry(&sums, "x86_64-unknown-linux-gnu", ".tar.gz", None)?;
        assert_eq!(found_hash, hash);
        assert_eq!(found_name, "blood-v0.2.0-x86_64-unknown-linux-gnu.tar.gz");
        assert!(validate_asset_name("../blood.tar.gz").is_err());
        assert!(validate_asset_name("dir/blood.tar.gz").is_err());
        assert!(validate_asset_name("blood.tar.gz#frag").is_err());
        Ok(())
    }

    #[test]
    fn semver_ordering_and_tag_validation() -> Result<()> {
        assert!(SemVer::parse("v0.2.0")? > SemVer::parse("v0.1.0")?);
        assert!(SemVer::parse("v0.2.0")? > SemVer::parse("v0.2.0-rc.1")?);
        assert!(SemVer::parse("v0.2.0-rc.10")? > SemVer::parse("v0.2.0-rc.2")?);
        assert!(validate_version_tag("v0.2.0").is_ok());
        assert!(validate_version_tag("v0.2.0/../evil").is_err());
        assert!(validate_version_tag("0.2.0").is_err());
        Ok(())
    }

    #[test]
    fn tar_gz_supports_gnu_long_and_pax_names_and_rejects_symlinks_and_deep_paths() -> Result<()> {
        let payload = b"#!/bin/sh\necho blood-v9.9.9\n";

        // 1. GNU 'L' long name
        let mut tar_gnu = Vec::new();
        let long_dir = format!("blood-v9.9.9-{}", "a".repeat(110));
        let long_path = format!("{long_dir}/blood");
        append_tar_entry(&mut tar_gnu, "././@LongLink", long_path.as_bytes(), b'L');
        append_tar_entry(&mut tar_gnu, "truncated", payload, b'0');
        tar_gnu.extend(std::iter::repeat_n(0_u8, 1024));
        let gz_gnu = gzip_bytes(&tar_gnu)?;
        assert_eq!(extract_binary_from_tar_gz(&gz_gnu, "blood")?, payload);

        // 2. PAX 'x' extended header
        let mut tar_pax = Vec::new();
        let pax_body = format!("path={long_path}\n");
        let rec_len = pax_body.len() + 3; // rough; compute exact
        let mut pax_rec = format!("{rec_len} {pax_body}");
        if pax_rec.len() != rec_len {
            let exact = pax_body.len() + 1 + pax_rec.len().to_string().len();
            pax_rec = format!("{exact} {pax_body}");
        }
        append_tar_entry(&mut tar_pax, "PaxHeader", pax_rec.as_bytes(), b'x');
        append_tar_entry(&mut tar_pax, "short", payload, b'0');
        tar_pax.extend(std::iter::repeat_n(0_u8, 1024));
        let gz_pax = gzip_bytes(&tar_pax)?;
        assert_eq!(extract_binary_from_tar_gz(&gz_pax, "blood")?, payload);

        // 3. Symlink entry named "blood" must be ignored
        let mut tar_sym = Vec::new();
        append_tar_entry(&mut tar_sym, "blood", b"/etc/passwd", b'2');
        tar_sym.extend(std::iter::repeat_n(0_u8, 1024));
        let gz_sym = gzip_bytes(&tar_sym)?;
        assert!(extract_binary_from_tar_gz(&gz_sym, "blood").is_err());

        // 4. Deep nested path (>2) must be rejected
        let gz_deep = build_test_tar_gz("a/b/c/blood", payload)?;
        assert!(extract_binary_from_tar_gz(&gz_deep, "blood").is_err());
        Ok(())
    }

    #[test]
    fn zip_rejects_directory_entries_and_symlinks_and_extracts_valid_exe() -> Result<()> {
        let payload = b"MZ-fake-blood-exe";
        let symlink_attr: u32 = 0o120777 << 16;
        let regular_attr: u32 = 0o100755 << 16;

        // Directory entry named "blood.exe/" + symlink named "blood.exe" must be skipped;
        // real file in subdir succeeds.
        let zip = build_test_zip(&[
            ("blood.exe/", b"", 0x10),
            ("blood.exe", b"symlink-target", symlink_attr),
            (
                "blood-v9.9.9-x86_64-pc-windows-msvc/blood.exe",
                payload,
                regular_attr,
            ),
        ]);
        let extracted = extract_binary_from_zip(&zip, "blood.exe")?;
        assert_eq!(extracted, payload);

        // Archive with ONLY directory entry fails.
        let dir_only = build_test_zip(&[("blood.exe/", b"", 0x10)]);
        assert!(extract_binary_from_zip(&dir_only, "blood.exe").is_err());
        Ok(())
    }

    async fn spawn_mock_release_server(
        routes: std::collections::HashMap<String, Vec<u8>>,
    ) -> Result<(String, tokio::task::JoinHandle<()>)> {
        use http_body_util::Full;
        use hyper::service::service_fn;
        use hyper::{Response, StatusCode};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let routes = Arc::new(routes);

        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let routes = Arc::clone(&routes);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let routes = Arc::clone(&routes);
                        async move {
                            let path = req.uri().path().to_owned();
                            match routes.get(&path) {
                                Some(body) => Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(body.clone()))),
                                None => Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::from_static(b"not found"))),
                            }
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        Ok((format!("http://{addr}"), handle))
    }

    #[test]
    fn offline_self_update_verifies_sha256_replaces_binary_and_enforces_version_policy()
    -> Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        let target = "x86_64-unknown-linux-gnu";
        let current_tag = format!("v{}", env!("CARGO_PKG_VERSION"));
        let asset_name = format!("blood-v9.9.9-{target}.tar.gz");
        let new_binary = b"#!/bin/sh\necho blood-9.9.9\n";
        let archive = build_test_tar_gz(&format!("blood-v9.9.9-{target}/blood"), new_binary)?;
        let good_sha = sha256_hex(&archive);
        let sums = format!("{good_sha}  {asset_name}\n");

        let mut routes = std::collections::HashMap::new();
        routes.insert(
            "/latest/download/SHA256SUMS.txt".to_owned(),
            sums.as_bytes().to_vec(),
        );
        routes.insert(format!("/latest/download/{asset_name}"), archive.clone());

        // Same-version route for up-to-date short-circuit test
        let same_asset = format!("blood-{current_tag}-{target}.tar.gz");
        routes.insert(
            format!("/download/{current_tag}/SHA256SUMS.txt"),
            format!("{good_sha}  {same_asset}\n").into_bytes(),
        );
        routes.insert(
            format!("/download/{current_tag}/{same_asset}"),
            archive.clone(),
        );

        // Tampered archive route
        let mut tampered_archive = archive;
        if let Some(last) = tampered_archive.last_mut() {
            *last ^= 0xFF;
        }
        routes.insert(
            "/download/v9.9.9-bad/SHA256SUMS.txt".to_owned(),
            format!("{good_sha}  blood-v9.9.9-bad-{target}.tar.gz\n").into_bytes(),
        );
        routes.insert(
            format!("/download/v9.9.9-bad/blood-v9.9.9-bad-{target}.tar.gz"),
            tampered_archive,
        );

        let (base_url, server_handle) = rt.block_on(spawn_mock_release_server(routes))?;

        let tmp = tempfile::tempdir()?;
        let fake_exe = tmp.path().join("blood");
        fs::write(&fake_exe, b"#!/bin/sh\necho old-binary\n")?;

        // 1. --check does not modify binary
        let check_res = rt.block_on(execute_self_update_async(
            &SelfUpdateOptions {
                check: true,
                version: None,
                force: false,
                base_url: Some(base_url.clone()),
            },
            &fake_exe,
            target,
        ))?;
        assert!(check_res.check_only);
        assert!(!check_res.updated);
        assert_eq!(check_res.target_version, "v9.9.9");
        assert_eq!(fs::read(&fake_exe)?, b"#!/bin/sh\necho old-binary\n");

        // 2. Same version without --force short-circuits without replacing binary
        let same_res = rt.block_on(execute_self_update_async(
            &SelfUpdateOptions {
                check: false,
                version: Some(current_tag.clone()),
                force: false,
                base_url: Some(base_url.clone()),
            },
            &fake_exe,
            target,
        ))?;
        assert!(!same_res.updated);
        assert!(same_res.message.contains("already up to date"));
        assert_eq!(fs::read(&fake_exe)?, b"#!/bin/sh\necho old-binary\n");

        // 3. Tampered archive is rejected BEFORE touching binary
        let tamper_err = rt.block_on(execute_self_update_async(
            &SelfUpdateOptions {
                check: false,
                version: Some("v9.9.9-bad".to_owned()),
                force: false,
                base_url: Some(base_url.clone()),
            },
            &fake_exe,
            target,
        ));
        assert!(tamper_err.is_err());
        let err_msg = format!("{}", tamper_err.err().unwrap_or_else(|| anyhow!("")));
        assert!(err_msg.contains("SHA256 verification failed"));
        assert_eq!(fs::read(&fake_exe)?, b"#!/bin/sh\necho old-binary\n");

        // 4. Valid archive passes SHA256 verification and atomically replaces binary
        let update_res = rt.block_on(execute_self_update_async(
            &SelfUpdateOptions {
                check: false,
                version: None,
                force: false,
                base_url: Some(base_url),
            },
            &fake_exe,
            target,
        ))?;
        assert!(update_res.updated);
        assert_eq!(update_res.sha256, good_sha);
        assert_eq!(fs::read(&fake_exe)?, new_binary);

        server_handle.abort();
        Ok(())
    }
}

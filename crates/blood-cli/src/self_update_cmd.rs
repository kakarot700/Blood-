//! `blood self update`: SHA256-verified self-updater using workspace `ring` + `flate2` + `hyper`.
//!
//! Supports `--check`, `--version <TAG>`, and `--base-url <URL>` (for offline testing
//! against a local HTTP server). Zero `aws-lc-rs` / `nasm` dependencies.

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder};
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper::header::LOCATION;
use hyper_util::rt::TokioIo;
use ring::digest;
use serde::Serialize;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Default GitHub Releases base URL.
pub const DEFAULT_RELEASES_BASE_URL: &str = "https://github.com/kakarot700/Blood-/releases";

const MAX_REDIRECTS: usize = 5;
const MAX_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;

/// Options for `blood self update`.
#[derive(Debug, Clone)]
pub struct SelfUpdateOptions {
    pub check: bool,
    pub version: Option<String>,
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

    let current_version = format!("v{}", env!("CARGO_PKG_VERSION"));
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
        .unwrap_or_else(|| "unknown".to_owned());

    if opts.check {
        let up_to_date = target_version == current_version;
        let message = if up_to_date {
            format!("blood {current_version} is already up to date ({target_triple})")
        } else {
            format!("update available: {current_version} -> {target_version} ({asset_name})")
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

    atomic_replace_executable(target_exe, &binary_bytes, is_windows)?;

    Ok(SelfUpdateOutput {
        current_version: current_version.clone(),
        target_version: target_version.clone(),
        target_triple: target_triple.to_owned(),
        asset_name,
        sha256: actual_sha,
        updated: true,
        check_only: false,
        executable_path: target_exe.display().to_string(),
        message: format!(
            "updated blood from {current_version} to {target_version} at {}",
            target_exe.display()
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

/// Finds the `(sha256, asset_name)` line in `SHA256SUMS.txt` matching `target_triple` and `ext`.
pub fn find_checksum_entry(
    sums_text: &str,
    target_triple: &str,
    ext: &str,
    requested_version: Option<&str>,
) -> Result<(String, String)> {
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
        let name = raw_name.trim_start_matches('*');
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if !name.contains(target_triple) || !name.ends_with(ext) {
            continue;
        }
        if let Some(tag) = requested_version {
            let expected_prefix = format!("blood-{tag}-");
            if !name.starts_with(&expected_prefix) && name != format!("blood-{target_triple}{ext}")
            {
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
    let mut current_url = initial_url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let uri: hyper::Uri = current_url
            .parse()
            .with_context(|| format!("invalid URL '{current_url}'"))?;
        let scheme = uri.scheme_str().unwrap_or("http");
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

        let response = match scheme {
            "http" => send_http_request(&host, port, req).await?,
            "https" => send_https_request(&host, port, req).await?,
            other => bail!("unsupported URL scheme '{other}'"),
        };

        let status = response.status();
        if status.is_redirection() {
            let loc = response
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow!("redirect response missing Location header"))?;
            current_url = resolve_redirect_url(&current_url, loc)?;
            continue;
        }

        if !status.is_success() {
            bail!("HTTP GET {current_url} failed with status {status}");
        }

        let collected = response
            .into_body()
            .collect()
            .await
            .context("failed to read HTTP response body")?;
        let bytes = collected.to_bytes();
        if bytes.len() > MAX_DOWNLOAD_BYTES {
            bail!("downloaded artifact exceeds maximum size ({MAX_DOWNLOAD_BYTES} bytes)");
        }
        return Ok(bytes.to_vec());
    }

    bail!("too many HTTP redirects while fetching {initial_url}")
}

fn resolve_redirect_url(current: &str, location: &str) -> Result<String> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_owned());
    }
    let uri: hyper::Uri = current.parse()?;
    let scheme = uri.scheme_str().unwrap_or("https");
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow!("cannot resolve relative redirect without authority"))?;
    if location.starts_with('/') {
        Ok(format!("{scheme}://{authority}{location}"))
    } else {
        Ok(format!("{scheme}://{authority}/{location}"))
    }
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

async fn send_https_request(
    host: &str,
    port: u16,
    req: Request<Empty<Bytes>>,
) -> Result<hyper::Response<hyper::body::Incoming>> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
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
        .with_context(|| format!("TLS handshake failed with {host}:{port}"))?;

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

/// Extracts `expected_bin` (e.g. `blood`) from a `.tar.gz` archive in memory.
pub fn extract_binary_from_tar_gz(archive: &[u8], expected_bin: &str) -> Result<Vec<u8>> {
    let mut gz = GzDecoder::new(archive);
    let mut tar_bytes = Vec::new();
    gz.read_to_end(&mut tar_bytes)
        .context("failed to decompress .tar.gz archive")?;

    let mut offset = 0_usize;
    while offset + 512 <= tar_bytes.len() {
        let header = &tar_bytes[offset..offset + 512];
        offset += 512;

        // Two consecutive zero blocks mark end-of-archive.
        if header.iter().all(|&b| b == 0) {
            break;
        }

        let name = parse_tar_cstr(&header[0..100]);
        let prefix = parse_tar_cstr(&header[345..500]);
        let full_name = if prefix.is_empty() {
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
            bail!("truncated tar entry '{full_name}'");
        }
        let data = &tar_bytes[offset..end];

        let is_regular_file = typeflag == 0 || typeflag == b'0';
        let file_name = Path::new(&full_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if is_regular_file && file_name == expected_bin {
            return Ok(data.to_vec());
        }

        let padded = (size + 511) & !511;
        offset = offset
            .checked_add(padded)
            .ok_or_else(|| anyhow!("tar offset overflow"))?;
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
        if pos + 46 > archive.len() || &archive[pos..pos + 4] != b"PK\x01\x02" {
            bail!("invalid zip central directory header");
        }
        let method = read_u16_le(archive, pos + 10)?;
        let comp_size = read_u32_le(archive, pos + 20)? as usize;
        let name_len = read_u16_le(archive, pos + 28)? as usize;
        let extra_len = read_u16_le(archive, pos + 30)? as usize;
        let comment_len = read_u16_le(archive, pos + 32)? as usize;
        let local_offset = read_u32_le(archive, pos + 42)? as usize;

        let name_start = pos + 46;
        let name_end = name_start + name_len;
        if name_end > archive.len() {
            bail!("truncated zip entry name");
        }
        let entry_name = String::from_utf8_lossy(&archive[name_start..name_end]).into_owned();
        pos = name_end + extra_len + comment_len;

        let file_name = Path::new(&entry_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if file_name != expected_bin {
            continue;
        }

        if local_offset + 30 > archive.len()
            || &archive[local_offset..local_offset + 4] != b"PK\x03\x04"
        {
            bail!("invalid zip local file header for '{entry_name}'");
        }
        let l_name_len = read_u16_le(archive, local_offset + 26)? as usize;
        let l_extra_len = read_u16_le(archive, local_offset + 28)? as usize;
        let data_start = local_offset + 30 + l_name_len + l_extra_len;
        let data_end = data_start
            .checked_add(comp_size)
            .ok_or_else(|| anyhow!("zip entry size overflow"))?;
        if data_end > archive.len() {
            bail!("truncated zip entry data for '{entry_name}'");
        }
        let comp_data = &archive[data_start..data_end];
        return match method {
            0 => Ok(comp_data.to_vec()),
            8 => {
                let mut decoder = DeflateDecoder::new(comp_data);
                let mut out = Vec::new();
                decoder
                    .read_to_end(&mut out)
                    .context("failed to inflate zip entry")?;
                Ok(out)
            }
            other => bail!("unsupported zip compression method {other} for '{entry_name}'"),
        };
    }

    bail!("binary '{expected_bin}' not found in .zip archive")
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16> {
    let slice = buf
        .get(offset..offset + 2)
        .ok_or_else(|| anyhow!("unexpected EOF reading u16"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32> {
    let slice = buf
        .get(offset..offset + 4)
        .ok_or_else(|| anyhow!("unexpected EOF reading u32"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn atomic_replace_executable(target_exe: &Path, new_bytes: &[u8], is_windows: bool) -> Result<()> {
    let parent = target_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create directory {}", parent.display()))?;

    let tmp_name = format!(
        ".blood-update-{}-{}.tmp",
        std::process::id(),
        sha256_hex(&new_bytes[..new_bytes.len().min(64)])
            .get(..8)
            .unwrap_or("tmp")
    );
    let tmp_path: PathBuf = parent.join(tmp_name);
    fs::write(&tmp_path, new_bytes)
        .with_context(|| format!("failed to stage updated binary at {}", tmp_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(&tmp_path, perms).with_context(|| {
            format!(
                "failed to mark staged binary executable at {}",
                tmp_path.display()
            )
        })?;
    }

    if is_windows {
        let mut old_name = target_exe.as_os_str().to_os_string();
        old_name.push(".old");
        let old_path = PathBuf::from(old_name);
        if old_path.exists() {
            let _ = fs::remove_file(&old_path);
        }
        if target_exe.exists() {
            fs::rename(target_exe, &old_path).with_context(|| {
                format!(
                    "failed to move running Windows binary {} to {}",
                    target_exe.display(),
                    old_path.display()
                )
            })?;
        }
        if let Err(err) = fs::rename(&tmp_path, target_exe) {
            let _ = fs::rename(&old_path, target_exe);
            let _ = fs::remove_file(&tmp_path);
            return Err(err).with_context(|| {
                format!(
                    "failed to replace executable {} with staged binary",
                    target_exe.display()
                )
            });
        }
    } else if let Err(err) = fs::rename(&tmp_path, target_exe) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to atomically replace executable {}",
                target_exe.display()
            )
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    /// Builds a valid POSIX ustar `.tar.gz` archive containing a single file.
    pub fn build_test_tar_gz(entry_path: &str, content: &[u8]) -> Result<Vec<u8>> {
        let mut header = [0_u8; 512];
        let name_bytes = entry_path.as_bytes();
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..107].copy_from_slice(b"0000755");
        let size_oct = format!("{:011o}", content.len());
        header[124..135].copy_from_slice(size_oct.as_bytes());
        header[136..147].copy_from_slice(b"00000000000");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let chk_str = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(chk_str.as_bytes());

        let mut tar = Vec::new();
        tar.extend_from_slice(&header);
        tar.extend_from_slice(content);
        let pad = (512 - (content.len() % 512)) % 512;
        tar.extend(std::iter::repeat_n(0_u8, pad));
        tar.extend(std::iter::repeat_n(0_u8, 1024));

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar)?;
        Ok(encoder.finish()?)
    }

    #[test]
    fn tar_gz_extraction_and_sha256_verification_round_trip() -> Result<()> {
        let payload = b"#!/bin/sh\necho blood-v9.9.9\n";
        let archive = build_test_tar_gz("blood-v9.9.9-x86_64-unknown-linux-gnu/blood", payload)?;
        let digest = sha256_hex(&archive);
        assert_eq!(digest.len(), 64);

        let extracted = extract_binary_from_tar_gz(&archive, "blood")?;
        assert_eq!(extracted, payload);
        Ok(())
    }

    #[test]
    fn checksum_lookup_matches_target_and_extension() -> Result<()> {
        let hash = "a".repeat(64);
        let sums = format!(
            "{hash}  blood-v0.2.0-x86_64-unknown-linux-gnu.tar.gz\n{hash}  blood-v0.2.0-x86_64-pc-windows-msvc.zip\n"
        );
        let (found_hash, found_name) =
            find_checksum_entry(&sums, "x86_64-unknown-linux-gnu", ".tar.gz", None)?;
        assert_eq!(found_hash, hash);
        assert_eq!(found_name, "blood-v0.2.0-x86_64-unknown-linux-gnu.tar.gz");
        assert_eq!(
            parse_version_from_asset(&found_name, "x86_64-unknown-linux-gnu").as_deref(),
            Some("v0.2.0")
        );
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
    fn offline_self_update_verifies_sha256_replaces_binary_and_rejects_tamper() -> Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        let target = "x86_64-unknown-linux-gnu";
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
                base_url: Some(base_url.clone()),
            },
            &fake_exe,
            target,
        ))?;
        assert!(check_res.check_only);
        assert!(!check_res.updated);
        assert_eq!(check_res.target_version, "v9.9.9");
        assert_eq!(fs::read(&fake_exe)?, b"#!/bin/sh\necho old-binary\n");

        // 2. Tampered archive is rejected BEFORE touching binary
        let tamper_err = rt.block_on(execute_self_update_async(
            &SelfUpdateOptions {
                check: false,
                version: Some("v9.9.9-bad".to_owned()),
                base_url: Some(base_url.clone()),
            },
            &fake_exe,
            target,
        ));
        assert!(tamper_err.is_err());
        let err_msg = format!("{}", tamper_err.err().unwrap_or_else(|| anyhow!("")));
        assert!(err_msg.contains("SHA256 verification failed"));
        assert_eq!(fs::read(&fake_exe)?, b"#!/bin/sh\necho old-binary\n");

        // 3. Valid archive passes SHA256 verification and atomically replaces binary
        let update_res = rt.block_on(execute_self_update_async(
            &SelfUpdateOptions {
                check: false,
                version: None,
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

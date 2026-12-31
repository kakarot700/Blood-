//! Phantom Secret Vault (host-scoped outbound injection) and `aho-corasick`
//! sliding-window streaming output mask.

use crate::ca::normalize_host;
use crate::error::{ProxyError, Result};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::Engine as _;
use hyper::HeaderMap;
use hyper::header::HeaderValue;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// A single registered secret with its deterministic phantom token and allowed destination hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretEntry {
    pub name: String,
    pub real_value: String,
    pub phantom_token: String,
    pub allowed_hosts: Vec<String>,
}

/// Summary of phantom-to-real secret injection attempted for a single outbound request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InjectionReport {
    /// Names of secrets injected because destination host was allowed.
    pub injected: Vec<String>,
    /// Names of secrets whose phantom tokens appeared but were blocked for this host.
    pub blocked: Vec<String>,
}

/// Result of applying [`PhantomVault::inject_for_host`] to a string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectedText {
    pub text: String,
    pub report: InjectionReport,
}

/// Stores real secret values mapped to deterministic phantom tokens (`BLOOD_SECRET_<NAME>_<HEX>`).
///
/// Child processes only ever receive phantom tokens; real values are injected exclusively when
/// outbound requests target a host matching the secret's `allowed_hosts` allowlist.
#[derive(Debug, Clone, Default)]
pub struct PhantomVault {
    entries: Vec<SecretEntry>,
}

impl PhantomVault {
    /// Creates an empty vault.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a secret with its allowed destination hosts (exact host or `*.suffix`).
    /// Returns the deterministic phantom token assigned to this secret.
    pub fn register(
        &mut self,
        name: &str,
        real_value: &str,
        allowed_hosts: Vec<String>,
    ) -> Result<String> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(ProxyError::Vault(
                "secret name must not be empty".to_owned(),
            ));
        }
        if real_value.is_empty() {
            return Err(ProxyError::Vault(format!(
                "secret '{trimmed_name}' value must not be empty"
            )));
        }

        let normalized_hosts: Vec<String> = allowed_hosts
            .into_iter()
            .map(|h| normalize_host(&h))
            .filter(|h| !h.is_empty())
            .collect();
        let phantom_token = deterministic_phantom_token(trimmed_name, real_value);

        self.entries.retain(|e| e.name != trimmed_name);
        self.entries.push(SecretEntry {
            name: trimmed_name.to_owned(),
            real_value: real_value.to_owned(),
            phantom_token: phantom_token.clone(),
            allowed_hosts: normalized_hosts,
        });
        Ok(phantom_token)
    }

    /// Returns true if no secrets are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns all registered secret entries.
    #[must_use]
    pub fn entries(&self) -> &[SecretEntry] {
        &self.entries
    }

    /// Builds environment variables mapping each secret name to its phantom token.
    #[must_use]
    pub fn phantom_env_vars(&self) -> BTreeMap<String, String> {
        self.entries
            .iter()
            .map(|e| (e.name.clone(), e.phantom_token.clone()))
            .collect()
    }

    /// Replaces phantom tokens with real secrets in `input` ONLY when `host` matches that
    /// secret's `allowed_hosts`. Disallowed hosts are recorded in `report.blocked` and the
    /// phantom token is left untouched.
    #[must_use]
    pub fn inject_for_host(&self, host: &str, input: &str) -> InjectedText {
        self.inject_for_host_with(host, input, |real| real.to_owned())
    }

    /// Replaces phantom tokens in a URL `path_and_query`, percent-encoding real secret values
    /// so reserved characters (`&`, `=`, `?`, `#`, `%`, space, etc.) do not corrupt the URI.
    #[must_use]
    pub fn inject_url_for_host(&self, host: &str, path_and_query: &str) -> InjectedText {
        self.inject_for_host_with(host, path_and_query, percent_encode_secret)
    }

    /// Replaces phantom tokens in a JSON request body, JSON-escaping substituted real secret
    /// values so `"`, `\`, and control characters / newlines do not break JSON syntax.
    #[must_use]
    pub fn inject_json_for_host(&self, host: &str, json_body: &str) -> InjectedText {
        self.inject_for_host_with(host, json_body, json_escape_string_contents)
    }

    fn inject_for_host_with<F>(&self, host: &str, input: &str, transform: F) -> InjectedText
    where
        F: Fn(&str) -> String,
    {
        let normalized_host = normalize_host(host);
        let mut output = input.to_owned();
        let mut report = InjectionReport::default();

        for entry in &self.entries {
            if !output.contains(&entry.phantom_token) {
                continue;
            }
            if host_matches_allowlist(&normalized_host, &entry.allowed_hosts) {
                let replacement = transform(&entry.real_value);
                output = output.replace(&entry.phantom_token, &replacement);
                if !report.injected.contains(&entry.name) {
                    report.injected.push(entry.name.clone());
                }
            } else if !report.blocked.contains(&entry.name) {
                report.blocked.push(entry.name.clone());
            }
        }

        InjectedText {
            text: output,
            report,
        }
    }

    /// Injects allowed secrets into HTTP header values for `host` in place.
    pub fn inject_headers_for_host(
        &self,
        host: &str,
        headers: &mut HeaderMap,
    ) -> Result<InjectionReport> {
        let mut combined = InjectionReport::default();
        if self.entries.is_empty() {
            return Ok(combined);
        }

        let keys: Vec<_> = headers.keys().cloned().collect();
        for name in keys {
            let mut updated_values = Vec::new();
            let mut changed = false;
            for val in headers.get_all(&name) {
                if let Ok(s) = val.to_str() {
                    let res = self.inject_for_host(host, s);
                    if !res.report.injected.is_empty() {
                        changed = true;
                    }
                    merge_reports(&mut combined, &res.report);
                    let hv = HeaderValue::from_str(&res.text).map_err(|e| {
                        ProxyError::Vault(format!(
                            "injected secret produced invalid header value for '{name}': {e}"
                        ))
                    })?;
                    updated_values.push(hv);
                } else {
                    updated_values.push(val.clone());
                }
            }
            if changed {
                headers.remove(&name);
                for hv in updated_values {
                    headers.append(&name, hv);
                }
            }
        }
        Ok(combined)
    }

    /// Builds a streaming `aho-corasick` output mask that redacts all registered real secret
    /// values (plus JSON-escaped, URL-encoded, and Base64 variants for secrets >= 6 bytes)
    /// back to their deterministic phantom tokens across arbitrary chunk boundaries.
    pub fn build_output_mask(&self) -> Result<StreamOutputMask> {
        let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();

        for entry in &self.entries {
            let repl = entry.phantom_token.as_bytes().to_vec();
            let raw = entry.real_value.as_bytes().to_vec();
            if seen.insert(raw.clone()) {
                pairs.push((raw, repl.clone()));
            }

            if entry.real_value.len() >= 6 {
                let json_esc = json_escape_string_contents(&entry.real_value).into_bytes();
                if seen.insert(json_esc.clone()) {
                    pairs.push((json_esc, repl.clone()));
                }

                let url_enc = percent_encode_secret(&entry.real_value).into_bytes();
                if seen.insert(url_enc.clone()) {
                    pairs.push((url_enc, repl.clone()));
                }

                let b64_std = base64::engine::general_purpose::STANDARD
                    .encode(entry.real_value.as_bytes())
                    .into_bytes();
                if seen.insert(b64_std.clone()) {
                    pairs.push((b64_std, repl.clone()));
                }

                let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(entry.real_value.as_bytes())
                    .into_bytes();
                if seen.insert(b64_url.clone()) {
                    pairs.push((b64_url, repl));
                }
            }
        }

        StreamOutputMask::new(pairs)
    }
}

/// Percent-encodes all bytes except RFC 3986 unreserved characters (`A-Za-z0-9-._~`).
#[must_use]
pub fn percent_encode_secret(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0f) as usize]));
        }
    }
    out
}

/// JSON-escapes string contents without surrounding quotes.
#[must_use]
pub fn json_escape_string_contents(input: &str) -> String {
    match serde_json::to_string(input) {
        Ok(quoted) if quoted.len() >= 2 => quoted[1..quoted.len() - 1].to_owned(),
        _ => input.to_owned(),
    }
}

/// Streaming secret redactor backed by `aho-corasick` (`MatchKind::LeftmostLongest`) with a
/// sliding tail buffer of `max_secret_len - 1` bytes so secrets split across chunk boundaries
/// are never leaked.
#[derive(Debug, Clone)]
pub struct StreamOutputMask {
    automaton: Option<AhoCorasick>,
    replacements: Vec<Vec<u8>>,
    max_secret_len: usize,
    tail_keep: usize,
    buffer: Vec<u8>,
}

impl StreamOutputMask {
    /// Constructs a new `StreamOutputMask` from `(real_secret, replacement)` byte pairs.
    pub fn new(pairs: Vec<(Vec<u8>, Vec<u8>)>) -> Result<Self> {
        let filtered: Vec<(Vec<u8>, Vec<u8>)> = pairs
            .into_iter()
            .filter(|(pat, _)| !pat.is_empty())
            .collect();

        if filtered.is_empty() {
            return Ok(Self {
                automaton: None,
                replacements: Vec::new(),
                max_secret_len: 0,
                tail_keep: 0,
                buffer: Vec::new(),
            });
        }

        let max_secret_len = filtered.iter().map(|(pat, _)| pat.len()).max().unwrap_or(0);
        let tail_keep = max_secret_len.saturating_sub(1);
        let patterns: Vec<&[u8]> = filtered.iter().map(|(p, _)| p.as_slice()).collect();
        let automaton = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&patterns)
            .map_err(|e| ProxyError::Vault(format!("failed to build aho-corasick mask: {e}")))?;
        let replacements: Vec<Vec<u8>> = filtered.into_iter().map(|(_, r)| r).collect();

        Ok(Self {
            automaton: Some(automaton),
            replacements,
            max_secret_len,
            tail_keep,
            buffer: Vec::new(),
        })
    }

    /// Feeds the next chunk of bytes and returns all safely maskable output bytes while retaining
    /// up to `max_secret_len - 1` trailing bytes for boundary-spanning secret detection.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        let Some(ac) = &self.automaton else {
            return chunk.to_vec();
        };
        if chunk.is_empty() {
            return Vec::new();
        }

        self.buffer.extend_from_slice(chunk);
        if self.buffer.len() <= self.tail_keep {
            return Vec::new();
        }

        let safe_end = self.buffer.len().saturating_sub(self.tail_keep);
        let final_start_limit = self.buffer.len().saturating_sub(self.max_secret_len);

        let mut out = Vec::with_capacity(safe_end);
        let mut cursor = 0usize;

        for mat in ac.find_iter(&self.buffer) {
            if mat.start() > final_start_limit {
                // A longer overlapping secret could still begin at `mat.start()` once more
                // bytes arrive; pause here and keep the remaining tail buffered.
                break;
            }
            out.extend_from_slice(&self.buffer[cursor..mat.start()]);
            if let Some(repl) = self.replacements.get(mat.pattern().as_usize()) {
                out.extend_from_slice(repl);
            }
            cursor = mat.end();
        }

        let emit_up_to = cursor.max(safe_end);
        if emit_up_to > cursor {
            out.extend_from_slice(&self.buffer[cursor..emit_up_to]);
        }
        self.buffer.drain(..emit_up_to);
        out
    }

    /// Flushes and masks all remaining buffered tail bytes at end-of-stream.
    pub fn finish(&mut self) -> Vec<u8> {
        let remaining = std::mem::take(&mut self.buffer);
        if remaining.is_empty() {
            return Vec::new();
        }
        let Some(ac) = &self.automaton else {
            return remaining;
        };
        let mut out = Vec::with_capacity(remaining.len());
        let mut cursor = 0usize;
        for mat in ac.find_iter(&remaining) {
            out.extend_from_slice(&remaining[cursor..mat.start()]);
            if let Some(repl) = self.replacements.get(mat.pattern().as_usize()) {
                out.extend_from_slice(repl);
            }
            cursor = mat.end();
        }
        out.extend_from_slice(&remaining[cursor..]);
        out
    }

    /// Convenience one-shot helper for masking a complete byte slice.
    pub fn mask_all(&self, input: &[u8]) -> Vec<u8> {
        let mut clone = self.clone();
        clone.buffer.clear();
        let mut out = clone.push_chunk(input);
        out.extend_from_slice(&clone.finish());
        out
    }
}

/// Computes a deterministic phantom token `BLOOD_SECRET_<UPPER_NAME>_<16-HEX>`.
#[must_use]
pub fn deterministic_phantom_token(name: &str, real_value: &str) -> String {
    let sanitized: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"blood-phantom-secret-v1:");
    hasher.update(name.as_bytes());
    hasher.update(b":");
    hasher.update(real_value.as_bytes());
    let hex = hasher.finalize().to_hex();
    format!("BLOOD_SECRET_{sanitized}_{}", &hex[..16])
}

/// Checks whether `normalized_host` matches any entry in `allowed_hosts` (exact or `*.suffix`).
#[must_use]
pub fn host_matches_allowlist(normalized_host: &str, allowed_hosts: &[String]) -> bool {
    allowed_hosts.iter().any(|pattern| {
        if pattern == "*" {
            true
        } else if let Some(suffix) = pattern.strip_prefix("*.") {
            normalized_host == suffix
                || (normalized_host.len() > suffix.len()
                    && normalized_host.ends_with(suffix)
                    && normalized_host.as_bytes()[normalized_host.len() - suffix.len() - 1] == b'.')
        } else {
            normalized_host == pattern
        }
    })
}

fn merge_reports(dst: &mut InjectionReport, src: &InjectionReport) {
    for name in &src.injected {
        if !dst.injected.contains(name) {
            dst.injected.push(name.clone());
        }
    }
    for name in &src.blocked {
        if !dst.blocked.contains(name) {
            dst.blocked.push(name.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_injects_for_allowed_host_and_blocks_disallowed() -> Result<()> {
        let mut vault = PhantomVault::new();
        let token = vault.register(
            "ANTHROPIC_API_KEY",
            "sk-ant-real-secret-999",
            vec!["api.anthropic.com".to_owned(), "*.internal.dev".to_owned()],
        )?;
        assert!(token.starts_with("BLOOD_SECRET_ANTHROPIC_API_KEY_"));

        let allowed = vault.inject_for_host("api.anthropic.com:443", &format!("Bearer {token}"));
        assert_eq!(allowed.text, "Bearer sk-ant-real-secret-999");
        assert_eq!(allowed.report.injected, vec!["ANTHROPIC_API_KEY"]);
        assert!(allowed.report.blocked.is_empty());

        let wildcard = vault.inject_for_host("llm.internal.dev", &token);
        assert_eq!(wildcard.text, "sk-ant-real-secret-999");

        let blocked = vault.inject_for_host("evil.example.com", &format!("Bearer {token}"));
        assert_eq!(blocked.text, format!("Bearer {token}"));
        assert!(blocked.report.injected.is_empty());
        assert_eq!(blocked.report.blocked, vec!["ANTHROPIC_API_KEY"]);
        Ok(())
    }

    #[test]
    fn stream_mask_redacts_secrets_split_across_1_byte_and_multi_byte_chunks() -> Result<()> {
        let mut vault = PhantomVault::new();
        let tok_a = vault.register("API_KEY", "sk-live-SUPERSECRET-1234", vec![])?;
        let tok_b = vault.register("SHORT_KEY", "sk-live", vec![])?;

        let payload = "prefix sk-live-SUPERSECRET-1234 middle sk-live suffix";
        let expected = format!("prefix {tok_a} middle {tok_b} suffix");

        // 1-byte chunks
        let mut mask_1 = vault.build_output_mask()?;
        let mut out_1 = Vec::new();
        for b in payload.as_bytes() {
            out_1.extend_from_slice(&mask_1.push_chunk(&[*b]));
        }
        out_1.extend_from_slice(&mask_1.finish());
        assert_eq!(String::from_utf8_lossy(&out_1), expected);

        // 3-byte chunks
        let mut mask_3 = vault.build_output_mask()?;
        let mut out_3 = Vec::new();
        for chunk in payload.as_bytes().chunks(3) {
            out_3.extend_from_slice(&mask_3.push_chunk(chunk));
        }
        out_3.extend_from_slice(&mask_3.finish());
        assert_eq!(String::from_utf8_lossy(&out_3), expected);
        Ok(())
    }
}

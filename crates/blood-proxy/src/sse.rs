//! Zero-buffer `SseTeeBody` (`hyper::body::Body`) and incremental SSE parser supporting
//! Anthropic, OpenAI, and Gemini streaming payloads.

use crate::vault::StreamOutputMask;
use brotli_decompressor::DecompressorWriter as BrotliWriter;
use bytes::Bytes;
use flate2::write::{DeflateDecoder, GzDecoder, ZlibDecoder};
use hyper::body::{Body, Frame, SizeHint};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::sync::mpsc;

/// Supported upstream `Content-Encoding` schemes that must be decompressed before
/// `SseParser` or `StreamOutputMask` inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseEncoding {
    Identity,
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

impl ResponseEncoding {
    /// Parses an HTTP `Content-Encoding` header value, scanning tokens right-to-left
    /// (outermost encoding first) and skipping `identity`.
    #[must_use]
    pub fn from_header_value(raw: Option<&str>) -> Self {
        let Some(val) = raw else {
            return Self::Identity;
        };
        for token in val.split(',').rev() {
            let lower = token.trim().to_ascii_lowercase();
            match lower.as_str() {
                "" | "identity" => continue,
                "gzip" | "x-gzip" => return Self::Gzip,
                "deflate" => return Self::Deflate,
                "br" | "brotli" => return Self::Brotli,
                "zstd" => return Self::Zstd,
                _ => return Self::Identity,
            }
        }
        Self::Identity
    }
}

/// Default maximum decompressed response body size (64 MiB) to guard against decompression bombs.
pub const MAX_DECOMPRESSED_BODY_BYTES: usize = 64 * 1024 * 1024;

fn read_bounded<R: Read>(reader: R, max_bytes: usize) -> std::io::Result<Option<Vec<u8>>> {
    let limit = (max_bytes as u64).saturating_add(1);
    let mut limited = reader.take(limit);
    let mut out = Vec::new();
    limited.read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Ok(None);
    }
    Ok(Some(out))
}

/// Decompresses a complete response body according to `encoding`, capping decompressed output
/// at `max_bytes`. Returns `None` if the decompressed payload exceeds `max_bytes`.
/// Falls back to raw bytes if decoding fails on malformed payloads.
#[must_use]
pub fn decompress_body_bounded(
    encoding: ResponseEncoding,
    raw: &[u8],
    max_bytes: usize,
) -> Option<Vec<u8>> {
    match encoding {
        ResponseEncoding::Identity => {
            if raw.len() > max_bytes {
                None
            } else {
                Some(raw.to_vec())
            }
        }
        ResponseEncoding::Gzip => {
            let dec = flate2::read::MultiGzDecoder::new(raw);
            match read_bounded(dec, max_bytes) {
                Ok(res) => res,
                Err(_) => Some(raw.to_vec()),
            }
        }
        ResponseEncoding::Deflate => {
            // Try zlib-wrapped deflate first (RFC 1950), then raw deflate (RFC 1951).
            let zdec = flate2::read::ZlibDecoder::new(raw);
            if let Ok(res) = read_bounded(zdec, max_bytes) {
                return res;
            }
            let ddec = flate2::read::DeflateDecoder::new(raw);
            match read_bounded(ddec, max_bytes) {
                Ok(res) => res,
                Err(_) => Some(raw.to_vec()),
            }
        }
        ResponseEncoding::Brotli => {
            let dec = brotli_decompressor::Decompressor::new(raw, 4096);
            match read_bounded(dec, max_bytes) {
                Ok(res) => res,
                Err(_) => Some(raw.to_vec()),
            }
        }
        ResponseEncoding::Zstd => {
            let Ok(dec) = zstd::stream::read::Decoder::new(raw) else {
                return Some(raw.to_vec());
            };
            match read_bounded(dec, max_bytes) {
                Ok(res) => res,
                Err(_) => Some(raw.to_vec()),
            }
        }
    }
}

/// Decompresses a complete response body according to `encoding`, capped at
/// [`MAX_DECOMPRESSED_BODY_BYTES`].
/// Uses `MultiGzDecoder` for multi-member gzip streams and pure-Rust `brotli-decompressor`
/// for Brotli. Falls back gracefully to raw bytes if decoding fails on malformed payloads,
/// or returns an empty buffer if the payload exceeds [`MAX_DECOMPRESSED_BODY_BYTES`].
pub fn decompress_body(encoding: ResponseEncoding, raw: &[u8]) -> Vec<u8> {
    decompress_body_bounded(encoding, raw, MAX_DECOMPRESSED_BODY_BYTES).unwrap_or_default()
}

struct BoundedVecWriter {
    buf: Vec<u8>,
    total_written: usize,
    max_bytes: usize,
    overflowed: bool,
}

impl BoundedVecWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            total_written: 0,
            max_bytes,
            overflowed: false,
        }
    }

    fn take_buf(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    fn into_buf(self) -> Vec<u8> {
        self.buf
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.overflowed {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "decompressed stream exceeded maximum allowed size",
            ));
        }
        let remaining = self.max_bytes.saturating_sub(self.total_written);
        if data.len() > remaining {
            self.buf.extend_from_slice(&data[..remaining]);
            self.total_written = self.max_bytes;
            self.overflowed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "decompressed stream exceeded maximum allowed size",
            ));
        }
        self.buf.extend_from_slice(data);
        self.total_written += data.len();
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum StreamDecompressor {
    Gzip(Box<GzDecoder<BoundedVecWriter>>),
    ZlibDeflate(Box<ZlibDecoder<BoundedVecWriter>>),
    RawDeflate(Box<DeflateDecoder<BoundedVecWriter>>),
    Brotli(Box<BrotliWriter<BoundedVecWriter>>),
    Zstd(Box<zstd::stream::write::Decoder<'static, BoundedVecWriter>>),
}

impl StreamDecompressor {
    fn new(encoding: ResponseEncoding) -> Option<Self> {
        let cap = MAX_DECOMPRESSED_BODY_BYTES;
        match encoding {
            ResponseEncoding::Identity => None,
            ResponseEncoding::Gzip => Some(Self::Gzip(Box::new(GzDecoder::new(
                BoundedVecWriter::new(cap),
            )))),
            ResponseEncoding::Deflate => Some(Self::ZlibDeflate(Box::new(ZlibDecoder::new(
                BoundedVecWriter::new(cap),
            )))),
            ResponseEncoding::Brotli => Some(Self::Brotli(Box::new(BrotliWriter::new(
                BoundedVecWriter::new(cap),
                4096,
            )))),
            ResponseEncoding::Zstd => zstd::stream::write::Decoder::new(BoundedVecWriter::new(cap))
                .ok()
                .map(|d| Self::Zstd(Box::new(d))),
        }
    }

    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        match self {
            Self::Gzip(dec) => {
                if dec.get_ref().overflowed {
                    return Vec::new();
                }
                if dec.write_all(chunk).is_ok() {
                    let _ = dec.flush();
                    dec.get_mut().take_buf()
                } else if dec.get_ref().overflowed {
                    dec.get_mut().take_buf()
                } else {
                    chunk.to_vec()
                }
            }
            Self::ZlibDeflate(dec) => {
                if dec.get_ref().overflowed {
                    return Vec::new();
                }
                if dec.write_all(chunk).is_ok() {
                    let _ = dec.flush();
                    dec.get_mut().take_buf()
                } else if dec.get_ref().overflowed {
                    dec.get_mut().take_buf()
                } else {
                    // Fallback to raw deflate if zlib header was absent.
                    let mut raw_dec =
                        DeflateDecoder::new(BoundedVecWriter::new(MAX_DECOMPRESSED_BODY_BYTES));
                    let out = if raw_dec.write_all(chunk).is_ok() {
                        let _ = raw_dec.flush();
                        raw_dec.get_mut().take_buf()
                    } else if raw_dec.get_ref().overflowed {
                        raw_dec.get_mut().take_buf()
                    } else {
                        chunk.to_vec()
                    };
                    *self = Self::RawDeflate(Box::new(raw_dec));
                    out
                }
            }
            Self::RawDeflate(dec) => {
                if dec.get_ref().overflowed {
                    return Vec::new();
                }
                if dec.write_all(chunk).is_ok() {
                    let _ = dec.flush();
                    dec.get_mut().take_buf()
                } else if dec.get_ref().overflowed {
                    dec.get_mut().take_buf()
                } else {
                    chunk.to_vec()
                }
            }
            Self::Brotli(dec) => {
                if dec.get_ref().overflowed {
                    return Vec::new();
                }
                if dec.write_all(chunk).is_ok() {
                    let _ = dec.flush();
                    dec.get_mut().take_buf()
                } else if dec.get_ref().overflowed {
                    dec.get_mut().take_buf()
                } else {
                    chunk.to_vec()
                }
            }
            Self::Zstd(dec) => {
                if dec.get_ref().overflowed {
                    return Vec::new();
                }
                if dec.write_all(chunk).is_ok() {
                    let _ = dec.flush();
                    dec.get_mut().take_buf()
                } else if dec.get_ref().overflowed {
                    dec.get_mut().take_buf()
                } else {
                    chunk.to_vec()
                }
            }
        }
    }

    fn finish(self) -> Vec<u8> {
        match self {
            Self::Gzip(dec) => dec
                .finish()
                .map(BoundedVecWriter::into_buf)
                .unwrap_or_default(),
            Self::ZlibDeflate(dec) => dec
                .finish()
                .map(BoundedVecWriter::into_buf)
                .unwrap_or_default(),
            Self::RawDeflate(dec) => dec
                .finish()
                .map(BoundedVecWriter::into_buf)
                .unwrap_or_default(),
            Self::Brotli(mut dec) => {
                let _ = dec.flush();
                dec.into_inner()
                    .map(BoundedVecWriter::into_buf)
                    .unwrap_or_default()
            }
            Self::Zstd(mut dec) => {
                let _ = dec.flush();
                dec.into_inner().into_buf()
            }
        }
    }
}

/// Detected LLM provider format for an SSE/NDJSON stream or JSON response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProvider {
    Anthropic,
    OpenAi,
    Gemini,
    Ollama,
    Unknown,
}

/// Token accounting extracted from streaming or JSON LLM events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    #[serde(default)]
    pub cache_creation_input_tokens: Option<u64>,
    #[serde(default)]
    pub cache_read_input_tokens: Option<u64>,
    #[serde(default)]
    pub reasoning_tokens: Option<u64>,
}

/// Tool/function call reconstructed from streaming deltas or JSON responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedToolCall {
    pub id: Option<String>,
    pub name: String,
    pub arguments_json: String,
}

/// Structured summary of a completed SSE/NDJSON stream or JSON LLM response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseSummary {
    pub provider: LlmProvider,
    pub model: Option<String>,
    pub text: String,
    #[serde(default)]
    pub thinking: String,
    pub tool_calls: Vec<CapturedToolCall>,
    pub usage: TokenUsage,
    pub event_count: usize,
    pub completed: bool,
}

#[derive(Debug, Default)]
struct PartialToolCall {
    id: Option<String>,
    name: String,
    arguments_json: String,
}

/// Incremental SSE & NDJSON parser consuming arbitrary byte chunks without requiring
/// full-body buffering.
#[derive(Debug)]
pub struct SseParser {
    line_buf: Vec<u8>,
    current_event: Option<String>,
    current_data: Vec<String>,
    provider: LlmProvider,
    model: Option<String>,
    text: String,
    thinking: String,
    tool_calls: BTreeMap<usize, PartialToolCall>,
    usage: TokenUsage,
    event_count: usize,
    completed: bool,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseParser {
    /// Creates a new incremental SSE/NDJSON parser.
    #[must_use]
    pub fn new() -> Self {
        Self {
            line_buf: Vec::new(),
            current_event: None,
            current_data: Vec::new(),
            provider: LlmProvider::Unknown,
            model: None,
            text: String::new(),
            thinking: String::new(),
            tool_calls: BTreeMap::new(),
            usage: TokenUsage::default(),
            event_count: 0,
            completed: false,
        }
    }

    /// Feeds a chunk of raw SSE or NDJSON bytes into the parser.
    pub fn feed(&mut self, chunk: &[u8]) {
        self.line_buf.extend_from_slice(chunk);
        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = self.line_buf.drain(..=pos).collect();
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let text_line = String::from_utf8_lossy(&line).into_owned();
            self.process_line(&text_line);
        }
    }

    /// Finalizes parsing (flushing any trailing unterminated event) and returns the [`SseSummary`].
    #[must_use]
    pub fn finish(mut self) -> SseSummary {
        if !self.line_buf.is_empty() {
            let mut line = std::mem::take(&mut self.line_buf);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let text_line = String::from_utf8_lossy(&line).into_owned();
            self.process_line(&text_line);
        }
        self.flush_event();

        let tool_calls = self
            .tool_calls
            .into_values()
            .map(|tc| CapturedToolCall {
                id: tc.id,
                name: tc.name,
                arguments_json: tc.arguments_json,
            })
            .collect();

        SseSummary {
            provider: self.provider,
            model: self.model,
            text: self.text,
            thinking: self.thinking,
            tool_calls,
            usage: self.usage,
            event_count: self.event_count,
            completed: self.completed,
        }
    }

    fn process_line(&mut self, line: &str) {
        if line.is_empty() {
            self.flush_event();
            return;
        }
        if line.starts_with(':') {
            // SSE comment / keep-alive.
            return;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            self.current_event = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("data:") {
            let data = rest.strip_prefix(' ').unwrap_or(rest);
            self.current_data.push(data.to_owned());
        } else if self.current_data.is_empty() {
            let trimmed = line.trim();
            if trimmed.starts_with('{')
                && trimmed.ends_with('}')
                && let Ok(json) = serde_json::from_str::<Value>(trimmed)
            {
                self.event_count += 1;
                if self.try_parse_ollama(&json) {
                    return;
                }
                if self.try_parse_openai_responses(None, &json) {
                    return;
                }
                if self.try_parse_openai(&json) {
                    return;
                }
                let _ = self.try_parse_gemini(&json);
            }
        }
    }

    fn flush_event(&mut self) {
        if self.current_data.is_empty() {
            self.current_event = None;
            return;
        }

        let event_name = self.current_event.take();
        let data_joined = self.current_data.join("\n");
        self.current_data.clear();
        self.event_count += 1;

        let trimmed = data_joined.trim();
        if trimmed == "[DONE]" {
            if self.provider == LlmProvider::Unknown {
                self.provider = LlmProvider::OpenAi;
            }
            self.completed = true;
            return;
        }

        let Ok(json) = serde_json::from_str::<Value>(trimmed) else {
            return;
        };

        if self.try_parse_anthropic(event_name.as_deref(), &json) {
            return;
        }
        if self.try_parse_openai_responses(event_name.as_deref(), &json) {
            return;
        }
        if self.try_parse_openai(&json) {
            return;
        }
        if self.try_parse_gemini(&json) {
            return;
        }
        let _ = self.try_parse_ollama(&json);
    }

    fn recompute_anthropic_total(&mut self) {
        if self.usage.input_tokens.is_some()
            || self.usage.output_tokens.is_some()
            || self.usage.cache_creation_input_tokens.is_some()
            || self.usage.cache_read_input_tokens.is_some()
        {
            let total = self
                .usage
                .input_tokens
                .unwrap_or(0)
                .saturating_add(self.usage.cache_creation_input_tokens.unwrap_or(0))
                .saturating_add(self.usage.cache_read_input_tokens.unwrap_or(0))
                .saturating_add(self.usage.output_tokens.unwrap_or(0));
            self.usage.total_tokens = Some(total);
        }
    }

    fn extract_anthropic_usage(&mut self, usage: &Value) {
        if let Some(inp) = usage.get("input_tokens").and_then(Value::as_u64) {
            self.usage.input_tokens = Some(inp);
        }
        if let Some(out) = usage.get("output_tokens").and_then(Value::as_u64) {
            self.usage.output_tokens = Some(out);
        }
        if let Some(cc) = usage
            .get("cache_creation_input_tokens")
            .and_then(Value::as_u64)
        {
            self.usage.cache_creation_input_tokens = Some(cc);
        }
        if let Some(cr) = usage.get("cache_read_input_tokens").and_then(Value::as_u64) {
            self.usage.cache_read_input_tokens = Some(cr);
        }
        self.recompute_anthropic_total();
    }

    fn try_parse_anthropic(&mut self, event_name: Option<&str>, json: &Value) -> bool {
        let kind = event_name.or_else(|| json.get("type").and_then(Value::as_str));
        let Some(kind) = kind else {
            return false;
        };

        match kind {
            "message_start" => {
                self.provider = LlmProvider::Anthropic;
                if let Some(msg) = json.get("message") {
                    if let Some(m) = msg.get("model").and_then(Value::as_str) {
                        self.model = Some(m.to_owned());
                    }
                    if let Some(u) = msg.get("usage") {
                        self.extract_anthropic_usage(u);
                    }
                }
                true
            }
            "content_block_start" => {
                self.provider = LlmProvider::Anthropic;
                let idx = json
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                if let Some(block) = json.get("content_block")
                    && matches!(
                        block.get("type").and_then(Value::as_str),
                        Some("tool_use" | "server_tool_use")
                    )
                {
                    let entry = self.tool_calls.entry(idx).or_default();
                    entry.id = block.get("id").and_then(Value::as_str).map(str::to_owned);
                    if let Some(name) = block.get("name").and_then(Value::as_str) {
                        entry.name = name.to_owned();
                    }
                }
                true
            }
            "content_block_delta" => {
                self.provider = LlmProvider::Anthropic;
                let idx = json
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                if let Some(delta) = json.get("delta") {
                    match delta.get("type").and_then(Value::as_str) {
                        Some("text_delta") => {
                            if let Some(t) = delta.get("text").and_then(Value::as_str) {
                                self.text.push_str(t);
                            }
                        }
                        Some("thinking_delta") => {
                            if let Some(t) = delta.get("thinking").and_then(Value::as_str) {
                                self.thinking.push_str(t);
                            }
                        }
                        Some("input_json_delta") => {
                            if let Some(pj) = delta.get("partial_json").and_then(Value::as_str) {
                                let entry = self.tool_calls.entry(idx).or_default();
                                entry.arguments_json.push_str(pj);
                            }
                        }
                        _ => {}
                    }
                }
                true
            }
            "message_delta" => {
                self.provider = LlmProvider::Anthropic;
                if let Some(u) = json.get("usage") {
                    self.extract_anthropic_usage(u);
                }
                true
            }
            "message_stop" => {
                self.provider = LlmProvider::Anthropic;
                self.completed = true;
                true
            }
            "content_block_stop" | "ping" | "error" => {
                if self.provider == LlmProvider::Unknown
                    || kind != "error"
                    || json.get("error").is_some()
                {
                    self.provider = LlmProvider::Anthropic;
                }
                true
            }
            _ => false,
        }
    }

    fn try_parse_openai_responses(&mut self, event_name: Option<&str>, json: &Value) -> bool {
        let kind = event_name.or_else(|| json.get("type").and_then(Value::as_str));
        let Some(kind) = kind else {
            return false;
        };
        if !kind.starts_with("response.") {
            return false;
        }
        self.provider = LlmProvider::OpenAi;

        match kind {
            "response.created" | "response.in_progress" => {
                if let Some(resp) = json.get("response")
                    && let Some(m) = resp.get("model").and_then(Value::as_str)
                {
                    self.model = Some(m.to_owned());
                }
            }
            "response.output_text.delta" => {
                if let Some(delta) = json.get("delta").and_then(Value::as_str) {
                    self.text.push_str(delta);
                }
            }
            "response.reasoning_summary_text.delta" => {
                if let Some(delta) = json.get("delta").and_then(Value::as_str) {
                    self.thinking.push_str(delta);
                }
            }
            "response.output_item.added" => {
                let idx = json
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(self.tool_calls.len());
                if let Some(item) = json.get("item")
                    && item.get("type").and_then(Value::as_str) == Some("function_call")
                {
                    let entry = self.tool_calls.entry(idx).or_default();
                    entry.id = item
                        .get("call_id")
                        .or_else(|| item.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    if let Some(name) = item.get("name").and_then(Value::as_str) {
                        entry.name = name.to_owned();
                    }
                    if let Some(args) = item.get("arguments").and_then(Value::as_str)
                        && !args.is_empty()
                    {
                        entry.arguments_json.push_str(args);
                    }
                }
            }
            "response.function_call_arguments.delta" => {
                let idx = json
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                if let Some(delta) = json.get("delta").and_then(Value::as_str) {
                    let entry = self.tool_calls.entry(idx).or_default();
                    entry.arguments_json.push_str(delta);
                }
            }
            "response.completed" | "response.done" | "response.incomplete" | "response.failed" => {
                self.completed = true;
                if let Some(resp) = json.get("response") {
                    if let Some(m) = resp.get("model").and_then(Value::as_str) {
                        self.model = Some(m.to_owned());
                    }
                    if let Some(usage) = resp.get("usage") {
                        extract_openai_responses_usage(usage, &mut self.usage);
                    }
                }
            }
            _ => {}
        }

        true
    }

    fn try_parse_openai(&mut self, json: &Value) -> bool {
        let choices_opt = json.get("choices").and_then(Value::as_array);
        let is_chat_chunk = json
            .get("object")
            .and_then(Value::as_str)
            .is_some_and(|o| o.starts_with("chat.completion"));
        let is_usage_only_chunk = choices_opt.is_none()
            && json.get("usage").is_some()
            && (is_chat_chunk
                || self.provider == LlmProvider::OpenAi
                || json
                    .get("usage")
                    .and_then(|u| u.get("prompt_tokens"))
                    .is_some());

        if choices_opt.is_none() && !is_usage_only_chunk {
            return false;
        }
        self.provider = LlmProvider::OpenAi;

        if let Some(m) = json.get("model").and_then(Value::as_str) {
            self.model = Some(m.to_owned());
        }

        if let Some(choices) = choices_opt {
            for choice in choices {
                if let Some(delta) = choice.get("delta") {
                    if let Some(content) = delta.get("content").and_then(Value::as_str) {
                        self.text.push_str(content);
                    }
                    if let Some(reasoning) = delta
                        .get("reasoning_content")
                        .or_else(|| delta.get("reasoning"))
                        .and_then(Value::as_str)
                    {
                        self.thinking.push_str(reasoning);
                    }
                    if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                        for tc in tcs {
                            let idx = tc
                                .get("index")
                                .and_then(Value::as_u64)
                                .and_then(|v| usize::try_from(v).ok())
                                .unwrap_or(0);
                            let entry = self.tool_calls.entry(idx).or_default();
                            if let Some(id) = tc.get("id").and_then(Value::as_str) {
                                entry.id = Some(id.to_owned());
                            }
                            if let Some(func) = tc.get("function") {
                                if let Some(name) = func.get("name").and_then(Value::as_str) {
                                    entry.name.push_str(name);
                                }
                                if let Some(args) = func.get("arguments").and_then(Value::as_str) {
                                    entry.arguments_json.push_str(args);
                                }
                            }
                        }
                    }
                }
                if choice
                    .get("finish_reason")
                    .and_then(Value::as_str)
                    .is_some()
                {
                    self.completed = true;
                }
            }
        }

        if let Some(usage) = json.get("usage") {
            extract_openai_chat_usage(usage, &mut self.usage);
        }

        true
    }

    fn try_parse_gemini(&mut self, json: &Value) -> bool {
        let Some(candidates) = json.get("candidates").and_then(Value::as_array) else {
            return false;
        };
        self.provider = LlmProvider::Gemini;

        if let Some(m) = json.get("modelVersion").and_then(Value::as_str) {
            self.model = Some(m.to_owned());
        }

        for cand in candidates {
            if let Some(parts) = cand
                .get("content")
                .and_then(|c| c.get("parts"))
                .and_then(Value::as_array)
            {
                for part in parts {
                    let is_thought = part.get("thought").and_then(Value::as_bool) == Some(true);
                    if let Some(text) = part.get("text").and_then(Value::as_str) {
                        if is_thought {
                            self.thinking.push_str(text);
                        } else {
                            self.text.push_str(text);
                        }
                    }
                    if let Some(fc) = part.get("functionCall")
                        && let Some(name) = fc.get("name").and_then(Value::as_str)
                    {
                        let next_idx = self.tool_calls.len();
                        let args_json = fc
                            .get("args")
                            .map(|v| serde_json::to_string(v).unwrap_or_default())
                            .unwrap_or_else(|| "{}".to_owned());
                        self.tool_calls.insert(
                            next_idx,
                            PartialToolCall {
                                id: None,
                                name: name.to_owned(),
                                arguments_json: args_json,
                            },
                        );
                    }
                }
            }
            if cand.get("finishReason").and_then(Value::as_str).is_some() {
                self.completed = true;
            }
        }

        if let Some(usage) = json.get("usageMetadata") {
            extract_gemini_usage(usage, &mut self.usage);
        }

        true
    }

    fn try_parse_ollama(&mut self, json: &Value) -> bool {
        let Some(model) = json.get("model").and_then(Value::as_str) else {
            return false;
        };
        let has_ollama_shape = json.get("done").is_some()
            && (json.get("message").is_some() || json.get("response").is_some());
        if !has_ollama_shape {
            return false;
        }
        self.provider = LlmProvider::Ollama;
        self.model = Some(model.to_owned());

        if let Some(msg) = json.get("message") {
            if let Some(content) = msg.get("content").and_then(Value::as_str) {
                self.text.push_str(content);
            }
            if let Some(thinking) = msg.get("thinking").and_then(Value::as_str) {
                self.thinking.push_str(thinking);
            }
            if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
                for tc in tcs {
                    if let Some(func) = tc.get("function")
                        && let Some(name) = func.get("name").and_then(Value::as_str)
                    {
                        let next_idx = self.tool_calls.len();
                        let args_json = func
                            .get("arguments")
                            .map(|v| {
                                if let Some(s) = v.as_str() {
                                    s.to_owned()
                                } else {
                                    serde_json::to_string(v).unwrap_or_default()
                                }
                            })
                            .unwrap_or_else(|| "{}".to_owned());
                        self.tool_calls.insert(
                            next_idx,
                            PartialToolCall {
                                id: None,
                                name: name.to_owned(),
                                arguments_json: args_json,
                            },
                        );
                    }
                }
            }
        } else if let Some(resp_text) = json.get("response").and_then(Value::as_str) {
            self.text.push_str(resp_text);
        }

        if json.get("done").and_then(Value::as_bool) == Some(true) {
            self.completed = true;
        }
        if let Some(inp) = json.get("prompt_eval_count").and_then(Value::as_u64) {
            self.usage.input_tokens = Some(inp);
        }
        if let Some(out) = json.get("eval_count").and_then(Value::as_u64) {
            self.usage.output_tokens = Some(out);
        }
        if self.usage.input_tokens.is_some() || self.usage.output_tokens.is_some() {
            self.usage.total_tokens = Some(
                self.usage
                    .input_tokens
                    .unwrap_or(0)
                    .saturating_add(self.usage.output_tokens.unwrap_or(0)),
            );
        }

        true
    }
}

fn extract_openai_responses_usage(usage: &Value, dst: &mut TokenUsage) {
    if let Some(inp) = usage.get("input_tokens").and_then(Value::as_u64) {
        dst.input_tokens = Some(inp);
    }
    if let Some(out) = usage.get("output_tokens").and_then(Value::as_u64) {
        dst.output_tokens = Some(out);
    }
    if let Some(tot) = usage.get("total_tokens").and_then(Value::as_u64) {
        dst.total_tokens = Some(tot);
    }
    if let Some(cached) = usage
        .get("input_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_u64)
    {
        dst.cache_read_input_tokens = Some(cached);
    }
    if let Some(reasoning) = usage
        .get("output_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"))
        .and_then(Value::as_u64)
    {
        dst.reasoning_tokens = Some(reasoning);
    }
}

fn extract_openai_chat_usage(usage: &Value, dst: &mut TokenUsage) {
    if let Some(p) = usage.get("prompt_tokens").and_then(Value::as_u64) {
        dst.input_tokens = Some(p);
    }
    if let Some(c) = usage.get("completion_tokens").and_then(Value::as_u64) {
        dst.output_tokens = Some(c);
    }
    if let Some(t) = usage.get("total_tokens").and_then(Value::as_u64) {
        dst.total_tokens = Some(t);
    }
    if let Some(cached) = usage
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_u64)
    {
        dst.cache_read_input_tokens = Some(cached);
    }
    if let Some(reasoning) = usage
        .get("completion_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"))
        .and_then(Value::as_u64)
    {
        dst.reasoning_tokens = Some(reasoning);
    }
}

fn extract_gemini_usage(usage: &Value, dst: &mut TokenUsage) {
    if let Some(p) = usage.get("promptTokenCount").and_then(Value::as_u64) {
        dst.input_tokens = Some(p);
    }
    if let Some(c) = usage.get("candidatesTokenCount").and_then(Value::as_u64) {
        dst.output_tokens = Some(c);
    }
    if let Some(t) = usage.get("totalTokenCount").and_then(Value::as_u64) {
        dst.total_tokens = Some(t);
    }
    if let Some(thoughts) = usage.get("thoughtsTokenCount").and_then(Value::as_u64) {
        dst.reasoning_tokens = Some(thoughts);
    }
    if let Some(cached) = usage.get("cachedContentTokenCount").and_then(Value::as_u64) {
        dst.cache_read_input_tokens = Some(cached);
    }
}

/// Parses a non-streaming `application/json` LLM response body into an [`SseSummary`].
///
/// Supports Anthropic Messages JSON, OpenAI Chat Completions JSON, OpenAI Responses JSON
/// (`object == "response"`), Gemini `generateContent` JSON, and Ollama `/api/chat` /
/// `/api/generate` JSON. Returns `None` for non-LLM JSON payloads.
#[must_use]
pub fn parse_json_llm_response(bytes: &[u8]) -> Option<SseSummary> {
    let json: Value = serde_json::from_slice(bytes).ok()?;
    let obj = json.as_object()?;

    // 1. Anthropic Messages JSON: `type == "message"` and `content` array.
    if obj.get("type").and_then(Value::as_str) == Some("message")
        && let Some(content) = obj.get("content").and_then(Value::as_array)
    {
        let mut text = String::new();
        let mut thinking = String::new();
        let mut tool_calls = Vec::new();
        for block in content {
            match block.get("type").and_then(Value::as_str) {
                Some("text") => {
                    if let Some(t) = block.get("text").and_then(Value::as_str) {
                        text.push_str(t);
                    }
                }
                Some("thinking") => {
                    if let Some(t) = block.get("thinking").and_then(Value::as_str) {
                        thinking.push_str(t);
                    }
                }
                Some("tool_use" | "server_tool_use") => {
                    if let Some(name) = block.get("name").and_then(Value::as_str) {
                        let args_json = block
                            .get("input")
                            .map(|v| serde_json::to_string(v).unwrap_or_default())
                            .unwrap_or_else(|| "{}".to_owned());
                        tool_calls.push(CapturedToolCall {
                            id: block.get("id").and_then(Value::as_str).map(str::to_owned),
                            name: name.to_owned(),
                            arguments_json: args_json,
                        });
                    }
                }
                _ => {}
            }
        }
        let mut usage = TokenUsage::default();
        if let Some(u) = obj.get("usage") {
            if let Some(inp) = u.get("input_tokens").and_then(Value::as_u64) {
                usage.input_tokens = Some(inp);
            }
            if let Some(out) = u.get("output_tokens").and_then(Value::as_u64) {
                usage.output_tokens = Some(out);
            }
            if let Some(cc) = u.get("cache_creation_input_tokens").and_then(Value::as_u64) {
                usage.cache_creation_input_tokens = Some(cc);
            }
            if let Some(cr) = u.get("cache_read_input_tokens").and_then(Value::as_u64) {
                usage.cache_read_input_tokens = Some(cr);
            }
            let total = usage
                .input_tokens
                .unwrap_or(0)
                .saturating_add(usage.cache_creation_input_tokens.unwrap_or(0))
                .saturating_add(usage.cache_read_input_tokens.unwrap_or(0))
                .saturating_add(usage.output_tokens.unwrap_or(0));
            if total > 0 {
                usage.total_tokens = Some(total);
            }
        }
        return Some(SseSummary {
            provider: LlmProvider::Anthropic,
            model: obj.get("model").and_then(Value::as_str).map(str::to_owned),
            text,
            thinking,
            tool_calls,
            usage,
            event_count: 1,
            completed: true,
        });
    }

    // 2. OpenAI Responses JSON: `object == "response"` and `output` array.
    if obj.get("object").and_then(Value::as_str) == Some("response")
        && let Some(output) = obj.get("output").and_then(Value::as_array)
    {
        let mut text = String::new();
        let mut thinking = String::new();
        let mut tool_calls = Vec::new();
        for item in output {
            match item.get("type").and_then(Value::as_str) {
                Some("message") => {
                    if let Some(content) = item.get("content").and_then(Value::as_array) {
                        for part in content {
                            if let Some(t) = part.get("text").and_then(Value::as_str) {
                                text.push_str(t);
                            }
                        }
                    }
                }
                Some("reasoning") => {
                    if let Some(summaries) = item.get("summary").and_then(Value::as_array) {
                        for s in summaries {
                            if let Some(t) = s.get("text").and_then(Value::as_str) {
                                thinking.push_str(t);
                            }
                        }
                    }
                }
                Some("function_call") => {
                    if let Some(name) = item.get("name").and_then(Value::as_str) {
                        let args_json = item
                            .get("arguments")
                            .and_then(Value::as_str)
                            .unwrap_or("{}")
                            .to_owned();
                        tool_calls.push(CapturedToolCall {
                            id: item
                                .get("call_id")
                                .or_else(|| item.get("id"))
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            name: name.to_owned(),
                            arguments_json: args_json,
                        });
                    }
                }
                _ => {}
            }
        }
        let mut usage = TokenUsage::default();
        if let Some(u) = obj.get("usage") {
            extract_openai_responses_usage(u, &mut usage);
        }
        return Some(SseSummary {
            provider: LlmProvider::OpenAi,
            model: obj.get("model").and_then(Value::as_str).map(str::to_owned),
            text,
            thinking,
            tool_calls,
            usage,
            event_count: 1,
            completed: true,
        });
    }

    // 3. OpenAI Chat Completions JSON: `choices` array.
    if let Some(choices) = obj.get("choices").and_then(Value::as_array) {
        let mut text = String::new();
        let mut thinking = String::new();
        let mut tool_calls = Vec::new();
        for choice in choices {
            if let Some(msg) = choice.get("message") {
                if let Some(c) = msg.get("content").and_then(Value::as_str) {
                    text.push_str(c);
                }
                if let Some(r) = msg
                    .get("reasoning_content")
                    .or_else(|| msg.get("reasoning"))
                    .and_then(Value::as_str)
                {
                    thinking.push_str(r);
                }
                if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
                    for tc in tcs {
                        if let Some(func) = tc.get("function")
                            && let Some(name) = func.get("name").and_then(Value::as_str)
                        {
                            tool_calls.push(CapturedToolCall {
                                id: tc.get("id").and_then(Value::as_str).map(str::to_owned),
                                name: name.to_owned(),
                                arguments_json: func
                                    .get("arguments")
                                    .and_then(Value::as_str)
                                    .unwrap_or("{}")
                                    .to_owned(),
                            });
                        }
                    }
                }
            }
        }
        let mut usage = TokenUsage::default();
        if let Some(u) = obj.get("usage") {
            extract_openai_chat_usage(u, &mut usage);
        }
        return Some(SseSummary {
            provider: LlmProvider::OpenAi,
            model: obj.get("model").and_then(Value::as_str).map(str::to_owned),
            text,
            thinking,
            tool_calls,
            usage,
            event_count: 1,
            completed: true,
        });
    }

    // 4. Gemini JSON: `candidates` array.
    if obj.get("candidates").and_then(Value::as_array).is_some() {
        let mut parser = SseParser::new();
        parser.event_count = 1;
        if parser.try_parse_gemini(&json) {
            let mut summary = parser.finish();
            summary.completed = true;
            return Some(summary);
        }
    }

    // 5. Ollama JSON: `model` + `done` + (`message` or `response`).
    if obj.get("model").is_some()
        && obj.get("done").is_some()
        && (obj.get("message").is_some() || obj.get("response").is_some())
    {
        let mut parser = SseParser::new();
        parser.event_count = 1;
        if parser.try_parse_ollama(&json) {
            return Some(parser.finish());
        }
    }

    None
}

/// Zero-buffer `hyper::body::Body` wrapper that forwards every upstream SSE frame immediately
/// via `poll_frame` while teeing an `O(1)` cloned `Bytes` chunk to a side-channel receiver for
/// asynchronous SSE parsing, step recording, and VCR persistence.
///
/// When upstream sends compressed SSE (`gzip`, `deflate`, `zstd`) despite `Accept-Encoding: identity`,
/// `SseTeeBody::new_with_encoding` incrementally decompresses each frame before `StreamOutputMask`
/// and `SseParser` inspection.
pub struct SseTeeBody<B> {
    inner: B,
    tee_tx: Option<mpsc::UnboundedSender<Bytes>>,
    decompressor: Option<StreamDecompressor>,
    mask: Option<StreamOutputMask>,
    flushed_end: bool,
}

impl<B> SseTeeBody<B> {
    /// Creates a new `SseTeeBody` wrapping `inner` and teeing chunks to `tee_tx`.
    /// When `mask` is `None`, every upstream frame is forwarded untouched with zero buffering.
    #[must_use]
    pub fn new(
        inner: B,
        tee_tx: mpsc::UnboundedSender<Bytes>,
        mask: Option<StreamOutputMask>,
    ) -> Self {
        Self::new_with_encoding(inner, tee_tx, mask, ResponseEncoding::Identity)
    }

    /// Creates a new `SseTeeBody` with optional streaming decompression before masking/teeing.
    #[must_use]
    pub fn new_with_encoding(
        inner: B,
        tee_tx: mpsc::UnboundedSender<Bytes>,
        mask: Option<StreamOutputMask>,
        encoding: ResponseEncoding,
    ) -> Self {
        Self {
            inner,
            tee_tx: Some(tee_tx),
            decompressor: StreamDecompressor::new(encoding),
            mask,
            flushed_end: false,
        }
    }
}

impl<B> Body for SseTeeBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        if let Some(dec) = this.decompressor.as_mut() {
                            let plain = dec.push(data);
                            if plain.is_empty() {
                                continue;
                            }
                            let final_bytes = if let Some(mask) = this.mask.as_mut() {
                                mask.push_chunk(&plain)
                            } else {
                                plain
                            };
                            if final_bytes.is_empty() {
                                continue;
                            }
                            let out = Bytes::from(final_bytes);
                            if let Some(tx) = &this.tee_tx {
                                let _ = tx.send(out.clone());
                            }
                            return Poll::Ready(Some(Ok(Frame::data(out))));
                        }

                        if let Some(mask) = this.mask.as_mut() {
                            let masked = mask.push_chunk(data);
                            if !masked.is_empty() {
                                let out = Bytes::from(masked);
                                if let Some(tx) = &this.tee_tx {
                                    let _ = tx.send(out.clone());
                                }
                                return Poll::Ready(Some(Ok(Frame::data(out))));
                            }
                            // Tail is still holding bytes (< max_secret_len); poll next upstream frame.
                            continue;
                        }
                        if let Some(tx) = &this.tee_tx {
                            let _ = tx.send(data.clone());
                        }
                    }
                    return Poll::Ready(Some(Ok(frame)));
                }
                Poll::Ready(Some(Err(err))) => {
                    this.tee_tx = None;
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(None) => {
                    if !this.flushed_end {
                        this.flushed_end = true;
                        let mut tail = Vec::new();
                        if let Some(dec) = this.decompressor.take() {
                            let plain_tail = dec.finish();
                            if !plain_tail.is_empty() {
                                if let Some(mask) = this.mask.as_mut() {
                                    tail.extend_from_slice(&mask.push_chunk(&plain_tail));
                                } else {
                                    tail.extend_from_slice(&plain_tail);
                                }
                            }
                        }
                        if let Some(mask) = this.mask.as_mut() {
                            tail.extend_from_slice(&mask.finish());
                        }
                        if !tail.is_empty() {
                            let out = Bytes::from(tail);
                            if let Some(tx) = &this.tee_tx {
                                let _ = tx.send(out.clone());
                            }
                            return Poll::Ready(Some(Ok(Frame::data(out))));
                        }
                    }
                    // Drop side-channel sender so background consumer finalizes summary.
                    this.tee_tx = None;
                    return Poll::Ready(None);
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
            && ((self.mask.is_none() && self.decompressor.is_none()) || self.flushed_end)
    }

    fn size_hint(&self) -> SizeHint {
        if self.mask.is_some() || self.decompressor.is_some() {
            SizeHint::default()
        } else {
            self.inner.size_hint()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_anthropic_sse_stream() {
        let payload = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":42}}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello \"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"world!\"}}\n\n",
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"read_file\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"a.rs\\\"}\"}}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":18}}\n\n",
            "event: message_stop\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        );

        let mut parser = SseParser::new();
        for chunk in payload.as_bytes().chunks(17) {
            parser.feed(chunk);
        }
        let summary = parser.finish();
        assert_eq!(summary.provider, LlmProvider::Anthropic);
        assert_eq!(summary.model.as_deref(), Some("claude-sonnet-4-5"));
        assert_eq!(summary.text, "Hello world!");
        assert_eq!(summary.usage.input_tokens, Some(42));
        assert_eq!(summary.usage.output_tokens, Some(18));
        assert_eq!(summary.usage.total_tokens, Some(60));
        assert!(summary.completed);
        assert_eq!(summary.tool_calls.len(), 1);
        assert_eq!(summary.tool_calls[0].name, "read_file");
        assert_eq!(summary.tool_calls[0].arguments_json, "{\"path\":\"a.rs\"}");
    }

    #[test]
    fn parses_openai_sse_stream() {
        let payload = concat!(
            "data: {\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hi \"}}]}\n\n",
            "data: {\"model\":\"gpt-4.1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"there\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"search\",\"arguments\":\"{\\\"q\\\":\\\"rust\\\"}\"}}]}}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\n",
            "data: [DONE]\n\n",
        );

        let mut parser = SseParser::new();
        parser.feed(payload.as_bytes());
        let summary = parser.finish();
        assert_eq!(summary.provider, LlmProvider::OpenAi);
        assert_eq!(summary.model.as_deref(), Some("gpt-4.1"));
        assert_eq!(summary.text, "Hi there");
        assert_eq!(summary.usage.total_tokens, Some(15));
        assert_eq!(summary.tool_calls.len(), 1);
        assert_eq!(summary.tool_calls[0].name, "search");
        assert!(summary.completed);
    }

    #[test]
    fn parses_gemini_sse_stream() {
        let payload = concat!(
            "data: {\"modelVersion\":\"gemini-2.5-pro\",\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Gemini \"}]}}]}\n\n",
            "data: {\"modelVersion\":\"gemini-2.5-pro\",\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"works\"},{\"functionCall\":{\"name\":\"get_weather\",\"args\":{\"city\":\"SF\"}}}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":20,\"candidatesTokenCount\":7,\"totalTokenCount\":27}}\n\n",
        );

        let mut parser = SseParser::new();
        parser.feed(payload.as_bytes());
        let summary = parser.finish();
        assert_eq!(summary.provider, LlmProvider::Gemini);
        assert_eq!(summary.model.as_deref(), Some("gemini-2.5-pro"));
        assert_eq!(summary.text, "Gemini works");
        assert_eq!(summary.usage.total_tokens, Some(27));
        assert_eq!(summary.tool_calls.len(), 1);
        assert_eq!(summary.tool_calls[0].name, "get_weather");
        assert!(summary.completed);
    }

    #[test]
    fn decompress_body_bounded_rejects_gzip_and_zstd_bombs() {
        let payload = vec![b'A'; 128 * 1024];

        let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        assert!(gz_enc.write_all(&payload).is_ok());
        let gz_bytes = gz_enc.finish().unwrap_or_default();
        assert!(gz_bytes.len() < 4096);
        assert!(decompress_body_bounded(ResponseEncoding::Gzip, &gz_bytes, 4096).is_none());
        assert_eq!(
            decompress_body_bounded(ResponseEncoding::Gzip, &gz_bytes, 256 * 1024).map(|v| v.len()),
            Some(payload.len())
        );

        let zstd_bytes = zstd::stream::encode_all(payload.as_slice(), 3).unwrap_or_default();
        assert!(zstd_bytes.len() < 4096);
        assert!(decompress_body_bounded(ResponseEncoding::Zstd, &zstd_bytes, 4096).is_none());
    }
}

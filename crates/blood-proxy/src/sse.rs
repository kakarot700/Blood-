//! Zero-buffer `SseTeeBody` (`hyper::body::Body`) and incremental SSE parser supporting
//! Anthropic, OpenAI, and Gemini streaming payloads.

use crate::vault::StreamOutputMask;
use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::sync::mpsc;

/// Detected LLM provider format for an SSE stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProvider {
    Anthropic,
    OpenAi,
    Gemini,
    Unknown,
}

/// Token accounting extracted from streaming LLM events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
}

/// Tool/function call reconstructed from streaming deltas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedToolCall {
    pub id: Option<String>,
    pub name: String,
    pub arguments_json: String,
}

/// Structured summary of a completed SSE stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseSummary {
    pub provider: LlmProvider,
    pub model: Option<String>,
    pub text: String,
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

/// Incremental SSE parser consuming arbitrary byte chunks without requiring full-body buffering.
#[derive(Debug)]
pub struct SseParser {
    line_buf: Vec<u8>,
    current_event: Option<String>,
    current_data: Vec<String>,
    provider: LlmProvider,
    model: Option<String>,
    text: String,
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
    /// Creates a new incremental SSE parser.
    #[must_use]
    pub fn new() -> Self {
        Self {
            line_buf: Vec::new(),
            current_event: None,
            current_data: Vec::new(),
            provider: LlmProvider::Unknown,
            model: None,
            text: String::new(),
            tool_calls: BTreeMap::new(),
            usage: TokenUsage::default(),
            event_count: 0,
            completed: false,
        }
    }

    /// Feeds a chunk of raw SSE bytes into the parser.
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
        if self.try_parse_openai(&json) {
            return;
        }
        let _ = self.try_parse_gemini(&json);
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
                    if let Some(inp) = msg
                        .get("usage")
                        .and_then(|u| u.get("input_tokens"))
                        .and_then(Value::as_u64)
                    {
                        self.usage.input_tokens = Some(inp);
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
                    && block.get("type").and_then(Value::as_str) == Some("tool_use")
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
                if let Some(out) = json
                    .get("usage")
                    .and_then(|u| u.get("output_tokens"))
                    .and_then(Value::as_u64)
                {
                    self.usage.output_tokens = Some(out);
                    if let Some(inp) = self.usage.input_tokens {
                        self.usage.total_tokens = Some(inp.saturating_add(out));
                    }
                }
                true
            }
            "message_stop" => {
                self.provider = LlmProvider::Anthropic;
                self.completed = true;
                true
            }
            "content_block_stop" | "ping" => {
                self.provider = LlmProvider::Anthropic;
                true
            }
            _ => false,
        }
    }

    fn try_parse_openai(&mut self, json: &Value) -> bool {
        let Some(choices) = json.get("choices").and_then(Value::as_array) else {
            return false;
        };
        self.provider = LlmProvider::OpenAi;

        if let Some(m) = json.get("model").and_then(Value::as_str) {
            self.model = Some(m.to_owned());
        }

        for choice in choices {
            if let Some(delta) = choice.get("delta") {
                if let Some(content) = delta.get("content").and_then(Value::as_str) {
                    self.text.push_str(content);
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

        if let Some(usage) = json.get("usage") {
            if let Some(p) = usage.get("prompt_tokens").and_then(Value::as_u64) {
                self.usage.input_tokens = Some(p);
            }
            if let Some(c) = usage.get("completion_tokens").and_then(Value::as_u64) {
                self.usage.output_tokens = Some(c);
            }
            if let Some(t) = usage.get("total_tokens").and_then(Value::as_u64) {
                self.usage.total_tokens = Some(t);
            }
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
                    if let Some(text) = part.get("text").and_then(Value::as_str) {
                        self.text.push_str(text);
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
            if let Some(p) = usage.get("promptTokenCount").and_then(Value::as_u64) {
                self.usage.input_tokens = Some(p);
            }
            if let Some(c) = usage.get("candidatesTokenCount").and_then(Value::as_u64) {
                self.usage.output_tokens = Some(c);
            }
            if let Some(t) = usage.get("totalTokenCount").and_then(Value::as_u64) {
                self.usage.total_tokens = Some(t);
            }
        }

        true
    }
}

/// Zero-buffer `hyper::body::Body` wrapper that forwards every upstream SSE frame immediately
/// via `poll_frame` while teeing an `O(1)` cloned `Bytes` chunk to a side-channel receiver for
/// asynchronous SSE parsing, step recording, and VCR persistence.
pub struct SseTeeBody<B> {
    inner: B,
    tee_tx: Option<mpsc::UnboundedSender<Bytes>>,
    mask: Option<StreamOutputMask>,
    flushed_mask: bool,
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
        Self {
            inner,
            tee_tx: Some(tee_tx),
            mask,
            flushed_mask: false,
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
                    if !this.flushed_mask {
                        this.flushed_mask = true;
                        if let Some(mask) = this.mask.as_mut() {
                            let tail = mask.finish();
                            if !tail.is_empty() {
                                let out = Bytes::from(tail);
                                if let Some(tx) = &this.tee_tx {
                                    let _ = tx.send(out.clone());
                                }
                                return Poll::Ready(Some(Ok(Frame::data(out))));
                            }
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
        self.inner.is_end_stream() && (self.mask.is_none() || self.flushed_mask)
    }

    fn size_hint(&self) -> SizeHint {
        if self.mask.is_some() {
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
}

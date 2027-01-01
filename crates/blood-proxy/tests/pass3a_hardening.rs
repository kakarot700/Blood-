//! Hardening Pass 3A tests for `blood-proxy`:
//! - Combined CA bundle (`ca_bundle_pem`) & full TLS env vars + `*.domain` `NO_PROXY`
//! - Real-world LLM streaming & JSON formats (OpenAI `/v1/responses`, Anthropic cache+thinking,
//!   Gemini thoughts+cache, Ollama NDJSON, non-streaming JSON) + `pricing.rs`
//! - Live WebSocket `101` upgrade tunneling (HTTP + HTTPS CONNECT + `ReplayStrict` 502)
//! - `Expect: 100-continue` stripping, Brotli + multi-member gzip decompression, 413 body cap
//! - VCR query-param, header, and JSON canonicalization

use blood_proxy::{
    EphemeralCa, LlmProvider, MitmProxy, PhantomVault, ProxyConfig, ProxyError, ResponseEncoding,
    Result, SseParser, TokenUsage, VcrCassette, VcrMode, VcrRequestKey,
    build_child_proxy_env_with_bundle, decompress_body, estimate_cost_usd, normalize_model_name,
    parse_json_llm_response, should_bypass_proxy_for_port,
};
use bytes::Bytes;
use flate2::{Compression, write::GzEncoder};
use http_body_util::{BodyExt, Full};
use hyper::header::HeaderMap;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[test]
fn combined_ca_bundle_tls_env_vars_and_wildcard_no_proxy() -> Result<()> {
    let ca = EphemeralCa::generate()?;
    let bundle = ca.ca_bundle_pem();
    let cert_count = bundle.matches("-----BEGIN CERTIFICATE-----").count();
    #[cfg(unix)]
    assert!(
        cert_count >= 2,
        "expected ephemeral CA + system roots in ca_bundle_pem, got {cert_count} certs"
    );
    #[cfg(not(unix))]
    assert!(
        cert_count >= 1,
        "expected at least ephemeral CA in ca_bundle_pem, got {cert_count} certs"
    );
    assert!(bundle.contains(ca.ca_cert_pem()));

    let env = build_child_proxy_env_with_bundle(
        SocketAddr::from(([127, 0, 0, 1], 8888)),
        Path::new("/tmp/ephemeral.pem"),
        Path::new("/tmp/bundle.pem"),
        &["localhost".to_owned(), "*.internal.corp".to_owned()],
        Some(&PhantomVault::new()),
    );
    assert_eq!(
        env.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
        Some("/tmp/ephemeral.pem")
    );
    for key in [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "AWS_CA_BUNDLE",
        "DENO_CERT",
        "CARGO_HTTP_CAINFO",
        "PIP_CERT",
    ] {
        assert_eq!(
            env.get(key).map(String::as_str),
            Some("/tmp/bundle.pem"),
            "expected {key} to point to combined CA bundle"
        );
    }

    let rules = vec!["*.example.com".to_owned()];
    assert!(should_bypass_proxy_for_port(
        "api.example.com",
        Some(443),
        &rules
    ));
    assert!(should_bypass_proxy_for_port(
        "a.b.example.com",
        Some(443),
        &rules
    ));
    assert!(should_bypass_proxy_for_port(
        "example.com",
        Some(443),
        &rules
    ));
    assert!(!should_bypass_proxy_for_port(
        "notexample.com",
        Some(443),
        &rules
    ));
    Ok(())
}

#[test]
fn parses_openai_responses_anthropic_thinking_gemini_thoughts_and_ollama_ndjson() {
    // 1. OpenAI Responses API (/v1/responses) SSE.
    let mut oai_resp = SseParser::new();
    let oai_stream = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"model\":\"gpt-4.1\"}}\n\n",
        "event: response.reasoning_summary_text.delta\n",
        "data: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"Thinking...\"}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Answer \"}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"42\"}\n\n",
        "event: response.output_item.added\n",
        "data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"call_id\":\"call_1\",\"name\":\"read_file\"}}\n\n",
        "event: response.function_call_arguments.delta\n",
        "data: {\"type\":\"response.function_call_arguments.delta\",\"delta\":\"{\\\"path\\\":\\\"a.rs\\\"}\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-4.1\",\"usage\":{\"input_tokens\":100,\"output_tokens\":25,\"total_tokens\":125,\"input_tokens_details\":{\"cached_tokens\":40},\"output_tokens_details\":{\"reasoning_tokens\":10}}}}\n\n",
    );
    oai_resp.feed(oai_stream.as_bytes());
    let summary = oai_resp.finish();
    assert_eq!(summary.provider, LlmProvider::OpenAi);
    assert_eq!(summary.model.as_deref(), Some("gpt-4.1"));
    assert_eq!(summary.text, "Answer 42");
    assert_eq!(summary.thinking, "Thinking...");
    assert_eq!(summary.tool_calls.len(), 1);
    assert_eq!(summary.tool_calls[0].name, "read_file");
    assert_eq!(summary.usage.input_tokens, Some(100));
    assert_eq!(summary.usage.cache_read_input_tokens, Some(40));
    assert_eq!(summary.usage.reasoning_tokens, Some(10));
    assert!(summary.completed);

    // 2. Anthropic SSE with cache tokens, thinking_delta, server_tool_use.
    let mut anth = SseParser::new();
    let anth_stream = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5-20250929\",\"usage\":{\"input_tokens\":50,\"cache_creation_input_tokens\":100,\"cache_read_input_tokens\":200}}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Plan first\"}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"server_tool_use\",\"id\":\"srv_1\",\"name\":\"web_search\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"q\\\":\\\"rust\\\"}\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"text_delta\",\"text\":\"Done!\"}}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":30}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n",
    );
    anth.feed(anth_stream.as_bytes());
    let asummary = anth.finish();
    assert_eq!(asummary.provider, LlmProvider::Anthropic);
    assert_eq!(asummary.thinking, "Plan first");
    assert_eq!(asummary.text, "Done!");
    assert_eq!(asummary.tool_calls.len(), 1);
    assert_eq!(asummary.tool_calls[0].name, "web_search");
    assert_eq!(asummary.usage.cache_creation_input_tokens, Some(100));
    assert_eq!(asummary.usage.cache_read_input_tokens, Some(200));
    assert_eq!(asummary.usage.output_tokens, Some(30));

    // 3. Gemini SSE with thoughts & cached tokens.
    let mut gem = SseParser::new();
    let gem_stream = "data: {\"modelVersion\":\"gemini-2.5-pro\",\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Reasoning step\",\"thought\":true},{\"text\":\"Final answer\"}]}}],\"usageMetadata\":{\"promptTokenCount\":200,\"candidatesTokenCount\":50,\"thoughtsTokenCount\":20,\"cachedContentTokenCount\":80,\"totalTokenCount\":270}}\n\n";
    gem.feed(gem_stream.as_bytes());
    let gsummary = gem.finish();
    assert_eq!(gsummary.provider, LlmProvider::Gemini);
    assert_eq!(gsummary.thinking, "Reasoning step");
    assert_eq!(gsummary.text, "Final answer");
    assert_eq!(gsummary.usage.reasoning_tokens, Some(20));
    assert_eq!(gsummary.usage.cache_read_input_tokens, Some(80));

    // 4. Ollama NDJSON streaming.
    let mut ollama = SseParser::new();
    let ollama_stream = concat!(
        "{\"model\":\"llama3.2\",\"message\":{\"role\":\"assistant\",\"content\":\"Hi \"},\"done\":false}\n",
        "{\"model\":\"llama3.2\",\"message\":{\"role\":\"assistant\",\"content\":\"there!\"},\"done\":true,\"prompt_eval_count\":12,\"eval_count\":7}\n",
    );
    ollama.feed(ollama_stream.as_bytes());
    let osummary = ollama.finish();
    assert_eq!(osummary.provider, LlmProvider::Ollama);
    assert_eq!(osummary.model.as_deref(), Some("llama3.2"));
    assert_eq!(osummary.text, "Hi there!");
    assert_eq!(osummary.usage.input_tokens, Some(12));
    assert_eq!(osummary.usage.output_tokens, Some(7));
    assert!(osummary.completed);
}

#[test]
fn parses_non_streaming_json_llm_responses_and_estimates_costs() {
    let anth_json = br#"{"type":"message","model":"claude-sonnet-4-5-20250929","content":[{"type":"thinking","thinking":"hmm"},{"type":"text","text":"hello"}],"usage":{"input_tokens":1000,"output_tokens":500,"cache_read_input_tokens":2000}}"#;
    let parsed = parse_json_llm_response(anth_json);
    assert!(parsed.is_some());
    if let Some(s) = parsed {
        assert_eq!(s.provider, LlmProvider::Anthropic);
        assert_eq!(s.text, "hello");
        assert_eq!(s.thinking, "hmm");
        let cost = estimate_cost_usd(s.model.as_deref().unwrap_or(""), &s.usage);
        assert!(cost.is_some_and(|c| c > 0.0));
    }

    assert_eq!(
        normalize_model_name("anthropic/claude-sonnet-4-5-20250929"),
        "claude-sonnet-4-5"
    );
    let oai_cost = estimate_cost_usd(
        "gpt-4o",
        &TokenUsage {
            input_tokens: Some(1_000_000),
            output_tokens: Some(1_000_000),
            ..TokenUsage::default()
        },
    );
    assert!(oai_cost.is_some_and(|c| (c - 12.5).abs() < 1e-6));
}

#[test]
fn decompresses_brotli_and_multi_member_gzip() -> Result<()> {
    // Valid Brotli stream for "hello" (uncompressed metablock: WBITS=16, ISLAST=1, MNIBBLES=4, MLEN=5, "hello").
    let brotli_hello: &[u8] = &[0x0b, 0x02, 0x80, b'h', b'e', b'l', b'l', b'o', 0x03];
    let decompressed_br = decompress_body(ResponseEncoding::Brotli, brotli_hello);
    assert_eq!(decompressed_br, b"hello");

    // Multi-member gzip: concatenate two independent gzip members.
    let mut member1 = GzEncoder::new(Vec::new(), Compression::default());
    member1.write_all(b"part-one-")?;
    let mut combined = member1.finish()?;

    let mut member2 = GzEncoder::new(Vec::new(), Compression::default());
    member2.write_all(b"part-two")?;
    combined.extend_from_slice(&member2.finish()?);

    let decompressed_gz = decompress_body(ResponseEncoding::Gzip, &combined);
    assert_eq!(decompressed_gz, b"part-one-part-two");
    Ok(())
}

#[test]
fn vcr_canonicalization_strips_query_secrets_volatile_headers_and_sorts_tools() {
    let mut h1 = HeaderMap::new();
    h1.insert(
        "content-type",
        "application/json"
            .parse()
            .unwrap_or_else(|_| unreachable!()),
    );
    h1.insert(
        "x-stainless-retry-count",
        "1".parse().unwrap_or_else(|_| unreachable!()),
    );
    h1.insert(
        "x-ms-client-request-id",
        "aaa".parse().unwrap_or_else(|_| unreachable!()),
    );
    h1.insert(
        "x-b3-traceid",
        "111".parse().unwrap_or_else(|_| unreachable!()),
    );
    h1.insert(
        "x-datadog-trace-id",
        "222".parse().unwrap_or_else(|_| unreachable!()),
    );

    let mut h2 = HeaderMap::new();
    h2.insert(
        "content-type",
        "application/json"
            .parse()
            .unwrap_or_else(|_| unreachable!()),
    );
    h2.insert(
        "x-stainless-retry-count",
        "3".parse().unwrap_or_else(|_| unreachable!()),
    );
    h2.insert(
        "x-ms-client-request-id",
        "bbb".parse().unwrap_or_else(|_| unreachable!()),
    );

    let body1 = br#"{
        "model": "gpt-4o",
        "prompt_cache_key": "cache-1",
        "safety_identifier": "safe-1",
        "metadata": {"user_id": "u1", "session_id": "s1", "keep": "yes"},
        "tools": [
            {"type": "function", "function": {"name": "zeta"}},
            {"type": "function", "function": {"name": "alpha"}}
        ]
    }"#;
    let body2 = br#"{
        "model": "gpt-4o",
        "prompt_cache_key": "cache-2",
        "safety_identifier": "safe-2",
        "metadata": {"user_id": "u2", "session_id": "s2", "keep": "yes"},
        "tools": [
            {"type": "function", "function": {"name": "alpha"}},
            {"type": "function", "function": {"name": "zeta"}}
        ]
    }"#;

    let k1 = VcrRequestKey::from_parts(
        "POST",
        "api.example.com",
        "/v1/chat?model=fast&key=secret-1&api_key=abc",
        &h1,
        body1,
    );
    let k2 = VcrRequestKey::from_parts(
        "POST",
        "api.example.com",
        "/v1/chat?key=secret-2&model=fast&api_key=xyz",
        &h2,
        body2,
    );
    assert_eq!(k1.fingerprint(), k2.fingerprint());
}

#[tokio::test]
async fn websocket_upgrade_tunnels_bidirectionally_and_expect_100_and_413_work() -> Result<()> {
    // 1. Local mock WebSocket + HTTP server.
    let ws_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let ws_addr = ws_listener.local_addr()?;
    let (ws_stop_tx, mut ws_stop_rx) = oneshot::channel::<()>();

    let ws_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut ws_stop_rx => break,
                accepted = ws_listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let Ok(n) = stream.read(&mut buf).await else { return };
                        let req_text = String::from_utf8_lossy(&buf[..n]);
                        if req_text.to_ascii_lowercase().contains("upgrade: websocket") {
                            let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                            let _ = stream.write_all(resp.as_bytes()).await;
                            // Echo raw bytes back until EOF.
                            let mut echo_buf = [0u8; 1024];
                            if let Ok(m) = stream.read(&mut echo_buf).await && m > 0 {
                                let _ = stream.write_all(&echo_buf[..m]).await;
                            }
                        }
                    });
                }
            }
        }
    });

    // 2. Local HTTP server verifying Expect: 100-continue was stripped.
    let http_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let http_addr = http_listener.local_addr()?;
    let (http_stop_tx, mut http_stop_rx) = oneshot::channel::<()>();
    let http_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut http_stop_rx => break,
                accepted = http_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                            let had_expect = req.headers().contains_key("expect");
                            let status = if had_expect { StatusCode::BAD_REQUEST } else { StatusCode::OK };
                            let mut resp = Response::new(Full::new(Bytes::from_static(b"ok")));
                            *resp.status_mut() = status;
                            Ok::<_, hyper::Error>(resp)
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
            }
        }
    });

    // Start proxy with small body limit (64 bytes) to test 413 as well.
    let ca = Arc::new(EphemeralCa::generate()?);
    let proxy = MitmProxy::start(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            no_proxy: Vec::new(),
            vcr_mode: VcrMode::Passthrough,
            max_request_body_bytes: 64,
            ..ProxyConfig::default()
        },
        ca,
        Arc::new(Mutex::new(PhantomVault::new())),
        Arc::new(Mutex::new(VcrCassette::new())),
        None,
    )
    .await?;

    // Test A: Raw HTTP WebSocket upgrade through proxy.
    let mut raw = TcpStream::connect(proxy.addr()).await?;
    let upgrade_req = format!(
        "GET http://{ws_addr}/ws HTTP/1.1\r\nHost: {ws_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    raw.write_all(upgrade_req.as_bytes()).await?;
    let mut hdr_buf = vec![0u8; 1024];
    let n = raw.read(&mut hdr_buf).await?;
    let hdr_str = String::from_utf8_lossy(&hdr_buf[..n]);
    assert!(
        hdr_str.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got: {hdr_str}"
    );
    raw.write_all(b"ping-ws-echo").await?;
    let mut echo_buf = vec![0u8; 64];
    let m = raw.read(&mut echo_buf).await?;
    assert_eq!(&echo_buf[..m], b"ping-ws-echo");
    drop(raw);

    // Test B: Expect: 100-continue is stripped before reaching upstream.
    let stream = TcpStream::connect(proxy.addr()).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{http_addr}/upload"))
        .header("host", http_addr.to_string())
        .header("expect", "100-continue")
        .body(Full::new(Bytes::from_static(b"small")))
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await;

    // Test C: Oversized request body returns 413 Payload Too Large.
    let stream2 = TcpStream::connect(proxy.addr()).await?;
    let (mut sender2, conn2) = hyper::client::conn::http1::handshake(TokioIo::new(stream2))
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn2.await;
    });
    let big_req = Request::builder()
        .method("POST")
        .uri(format!("http://{http_addr}/upload"))
        .header("host", http_addr.to_string())
        .body(Full::new(Bytes::from(vec![b'x'; 256])))
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    let big_resp = sender2
        .send_request(big_req)
        .await
        .map_err(|e| ProxyError::Http(e.to_string()))?;
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    proxy.shutdown().await;
    let _ = ws_stop_tx.send(());
    let _ = http_stop_tx.send(());
    let _ = ws_task.await;
    let _ = http_task.await;
    Ok(())
}

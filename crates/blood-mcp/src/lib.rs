//! `blood-mcp`: MCP JSON-RPC 2.0 protocol types, policy enforcement, `blood-store` recording,
//! stdio proxy, and Streamable-HTTP proxy with hermetic VCR replay.

pub mod error;
pub mod http;
pub mod protocol;
pub mod server;
pub mod stdio;

pub use error::{McpError, Result};
pub use http::{
    HttpMcpProxy, HttpMcpProxyConfig, HttpMcpProxyHandle, MCP_SESSION_ID_HEADER,
    generate_bearer_token, verify_bearer_token,
};
pub use protocol::{
    JSONRPC_VERSION, JsonRpcErrorObject, JsonRpcId, JsonRpcMessage, JsonRpcRequest,
    JsonRpcResponse, MCP_ARTIFACT_KIND, McpCassette, McpExchange, McpMethod, PolicyDecision,
    evaluate_policy, mask_json_value, mask_request_secrets, mask_response_secrets,
    record_mcp_call_step, record_mcp_call_step_masked, record_mcp_result_step,
};
pub use server::{
    BloodMcpServer, BloodMcpServerConfig, MCP_PROTOCOL_VERSION, run_native_mcp_server,
    tool_definitions,
};
pub use stdio::{StdioProxyConfig, StdioProxyStats, proxy_stdio_streams, run_stdio_child_proxy};

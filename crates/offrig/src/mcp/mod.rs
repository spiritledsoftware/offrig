//! Built-in stdio MCP server (`offrig mcp`) over newline-delimited JSON-RPC 2.0 (`ADR-0021`).

pub mod output;
pub mod protocol;
pub mod server;
pub mod tools;

pub use output::{
    BoundedOutputBuffer, BoundedOutputResult, DEFAULT_MCP_MAX_OUTPUT_BYTES,
    DEFAULT_MCP_MAX_OUTPUT_CEILING, ENV_MCP_MAX_OUTPUT_BYTES, McpRunEnvelope, OutputByteLimits,
    RedactingOutputBuffer,
};
pub use protocol::{
    DEFAULT_MCP_MAX_FRAME_BYTES, ENV_MCP_MAX_FRAME_BYTES, JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR,
    JsonRpcId, OutboundFrame,
};
pub use server::{
    McpServerConfig, PREFERRED_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS, run_mcp, serve_mcp,
};
pub use tools::{
    ToolHints, ToolSpec, all_tool_specs, build_call_tool_result, is_read_only_tool,
    list_tools_payload,
};

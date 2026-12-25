use anyhow::Result;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

use crate::audit::read_recent;
use crate::ca::is_ca_trusted;
use crate::daemon;
use crate::protect::detect_installed_agents;
use crate::sandbox::probe_capabilities;
use crate::vault;

/// Read-only Model Context Protocol (MCP) stdio server.
/// Exposes zero secret values — only protection status, blocked audit events, and vault key names.
pub fn run_stdio_server() -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_rpc_line(trimmed) {
            writeln!(stdout, "{reply}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

pub fn handle_rpc_line(line: &str) -> Option<String> {
    let req: Value = serde_json::from_str(line).ok()?;
    // Notifications have no `id` and expect no reply.
    let id = req.get("id").cloned()?;
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "veil",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "tools/list" => Ok(json!({
            "tools": [
                {
                    "name": "veil_status",
                    "description": "Report veil OS sandbox capabilities, persistent CA trust status, proxy daemon status, and detected agents. Never returns secrets.",
                    "inputSchema": { "type": "object", "properties": {} }
                },
                {
                    "name": "veil_audit",
                    "description": "Read recent veil audit events (blocked hosts, exfiltration attempts, scrubbed echoes). Never returns secret values.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "tail": { "type": "integer", "minimum": 1, "maximum": 200 },
                            "blocked_only": { "type": "boolean" }
                        }
                    }
                },
                {
                    "name": "veil_list_secret_names",
                    "description": "List secret KEY names stored in the OS vault (values are never returned).",
                    "inputSchema": { "type": "object", "properties": {} }
                }
            ]
        })),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(json!({}));
            let tool = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            call_tool(tool, &args)
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    };

    let resp = match result {
        Ok(val) => json!({ "jsonrpc": "2.0", "id": id, "result": val }),
        Err((code, msg)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": msg }
        }),
    };
    Some(resp.to_string())
}

fn call_tool(tool: &str, args: &Value) -> std::result::Result<Value, (i32, String)> {
    match tool {
        "veil_status" => {
            let caps = probe_capabilities();
            let d = daemon::status();
            let payload = json!({
                "os": caps.os_name,
                "job_objects": caps.job_objects,
                "low_il": caps.low_il,
                "appcontainer": caps.appcontainer,
                "ca_trusted": is_ca_trusted(),
                "proxy_running": d.is_some(),
                "proxy_url": d.map(|s| s.url()),
                "detected_agents": detect_installed_agents(),
            });
            Ok(tool_text_result(&payload))
        }
        "veil_audit" => {
            let tail = args.get("tail").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
            let blocked_only = args
                .get("blocked_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let events = read_recent(None, tail.min(200), blocked_only)
                .map_err(|e| (-32000, e.to_string()))?;
            Ok(tool_text_result(&json!({ "events": events })))
        }
        "veil_list_secret_names" => {
            let keys = vault::list().map_err(|e| (-32000, e.to_string()))?;
            Ok(tool_text_result(&json!({ "keys": keys })))
        }
        _ => Err((-32602, format!("unknown tool: {tool}"))),
    }
}

fn tool_text_result(val: &Value) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string())
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_initialize_and_tools_list_return_valid_jsonrpc() {
        let init_reply = handle_rpc_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#)
            .expect("should reply");
        let v: Value = serde_json::from_str(&init_reply).unwrap();
        assert_eq!(v["result"]["serverInfo"]["name"], "veil");

        let list_reply = handle_rpc_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .expect("should reply");
        let lv: Value = serde_json::from_str(&list_reply).unwrap();
        let tools = lv["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);

        // Notifications must produce no reply.
        assert!(handle_rpc_line(r#"{"jsonrpc":"2.0","method":"initialized"}"#).is_none());
    }
}

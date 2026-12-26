use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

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
            let audit_path = crate::config::default_veil_home().join("veil.toml");
            let cfg = if audit_path.is_file() {
                crate::config::VeilConfig::load_file(&audit_path)
                    .map_err(|_| (-32000, "invalid user configuration".to_owned()))?
            } else {
                Default::default()
            };
            let events = read_recent(cfg.audit.path.as_deref(), tail.clamp(1, 200), blocked_only)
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

pub fn client_config_paths() -> Vec<(&'static str, PathBuf)> {
    let mut out = Vec::new();
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    if let Some(h) = home {
        out.push(("cursor", h.join(".cursor").join("mcp.json")));
        out.push(("claude-code", h.join(".claude.json")));
    }
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
        out.push((
            "claude-desktop",
            appdata.join("Claude").join("claude_desktop_config.json"),
        ));
    }
    #[cfg(target_os = "macos")]
    if let Some(h) = std::env::var_os("HOME").map(PathBuf::from) {
        out.push((
            "claude-desktop",
            h.join("Library")
                .join("Application Support")
                .join("Claude")
                .join("claude_desktop_config.json"),
        ));
    }
    #[cfg(target_os = "linux")]
    if let Some(h) = std::env::var_os("HOME").map(PathBuf::from) {
        out.push((
            "claude-desktop",
            h.join(".config")
                .join("Claude")
                .join("claude_desktop_config.json"),
        ));
    }
    out
}

pub fn upsert_mcp_entry(raw: &str, exe_path: &str) -> Result<String> {
    let value = json!({"command":exe_path,"args":["mcp"]});
    if let Some(old) = crate::jsonc::object(raw)?
        .get("mcpServers")
        .and_then(|v| v.get("veil"))
    {
        anyhow::ensure!(
            old == &value,
            "existing veil MCP entry differs. It was left untouched"
        );
        return Ok(raw.to_owned());
    }
    crate::jsonc::server(raw, Some(&value))
}

fn remove_mcp_entry(raw: &str, exe: &str) -> Result<(String, bool)> {
    let obj = crate::jsonc::object(raw)?;
    if obj.get("mcpServers").and_then(|v| v.get("veil"))
        != Some(&json!({"command":exe,"args":["mcp"]}))
    {
        return Ok((raw.to_owned(), false));
    }
    Ok((crate::jsonc::server(raw, None)?, true))
}

pub fn install_mcp_clients() -> Result<Vec<(&'static str, PathBuf)>> {
    let exe = std::env::current_exe()
        .context("failed to resolve veil binary path")?
        .to_string_lossy()
        .into_owned();
    let _tx = crate::storage::lock("mcp.lock")?;
    let mut updates = Vec::new();
    for (name, path) in client_config_paths() {
        // Update existing client config files, or create Cursor's mcp.json if ~/.cursor exists.
        let should_write =
            path.is_file() || (name == "cursor" && path.parent().is_some_and(|p| p.is_dir()));
        if !should_write {
            continue;
        }
        let raw = if path.is_file() {
            fs::read_to_string(&path)?
        } else {
            "{}\n".to_string()
        };
        let patched = upsert_mcp_entry(&raw, &exe)
            .with_context(|| format!("failed to update {} ({})", name, path.display()))?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        updates.push((name, path, patched));
    }
    let mut updated = Vec::new();
    for (name, path, patched) in updates {
        crate::storage::replace(&path, patched.as_bytes())?;
        updated.push((name, path));
    }
    Ok(updated)
}

pub fn uninstall_mcp_clients() -> Result<Vec<(&'static str, PathBuf)>> {
    let _tx = crate::storage::lock("mcp.lock")?;
    let mut removed = Vec::new();
    for (name, path) in client_config_paths() {
        if !path.is_file() {
            continue;
        }
        let raw = fs::read_to_string(&path)?;
        if let (cleaned, true) =
            remove_mcp_entry(&raw, &std::env::current_exe()?.to_string_lossy())?
        {
            crate::storage::replace(&path, cleaned.as_bytes())?;
            removed.push((name, path));
        }
    }
    Ok(removed)
}

pub fn mcp_clients_status() -> Vec<(&'static str, PathBuf, bool)> {
    let mut out = Vec::new();
    for (name, path) in client_config_paths() {
        if !path.is_file() {
            continue;
        }
        let configured = fs::read_to_string(&path)
            .ok()
            .and_then(|r| serde_json::from_str::<Value>(&crate::gui::strip_jsonc(&r)).ok())
            .and_then(|v| {
                v.get("mcpServers")
                    .and_then(|s| s.get("veil"))
                    .map(|_| true)
            })
            .unwrap_or(false);
        out.push((name, path, configured));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_upsert_and_remove_preserves_other_servers() {
        let orig = r#"{"theme":"dark","mcpServers":{"github":{"command":"gh","args":[]}}}"#;
        let patched = upsert_mcp_entry(orig, "C:\\veil\\veil.exe").unwrap();
        let v: Value = serde_json::from_str(&patched).unwrap();
        assert_eq!(v["theme"], "dark");
        assert!(v["mcpServers"]["github"].is_object());
        assert_eq!(v["mcpServers"]["veil"]["args"], json!(["mcp"]));

        let (cleaned, changed) = remove_mcp_entry(&patched, "C:\\veil\\veil.exe").unwrap();
        assert!(changed);
        let v2: Value = serde_json::from_str(&cleaned).unwrap();
        assert!(v2["mcpServers"]["github"].is_object());
        assert!(v2["mcpServers"].get("veil").is_none());
    }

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

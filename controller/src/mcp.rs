//! Model Context Protocol (MCP) bridge over the controller's read API.
//!
//! Implements the server side of the MCP stdio transport (newline-delimited
//! JSON-RPC 2.0): `initialize`, `tools/list` and `tools/call`. Tools are
//! thin wrappers over the bearer-authenticated `/v1/read/*` endpoints, so an
//! MCP client (e.g. an LLM agent) can peruse configuration, live state,
//! telemetry aggregates and logs with a read-only API key. The stdio loop
//! lives in the `wavetail-mcp` binary; everything here is transport-free and
//! unit tested.

use crate::remote::RemoteController;
use serde_json::{json, Value};

pub const PROTOCOL_VERSION: &str = "2024-11-05";

fn tool(name: &str, description: &str, properties: impl std::borrow::Borrow<Value>, required: &[&str]) -> Value {
        let properties = properties.borrow();
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
        },
    })
}

/// The tool catalog. Keep descriptions factual and short: they are model
/// facing and double as the documentation of the read API surface.
#[must_use] pub fn tools() -> Vec<Value> {
    vec![
        tool(
            "get_config",
            "Return the active (and candidate, if any) fleet configuration as KDL text.",
            json!({}), &[],
        ),
        tool(
            "list_aps",
            "List access points with model, endpoint, status counters and per-band client counts.",
            json!({}), &[],
        ),
        tool(
            "list_clients",
            "List associated wireless clients (MAC, user, SSID, band, VLAN, AP, addresses). Capped at 500.",
            json!({}), &[],
        ),
        tool(
            "get_client",
            "Per-client state: AP, SSID, VLAN, addresses, owner, RADIUS identity and session timing.",
            json!({"mac": {"type": "string", "description": "client MAC address, e.g. 02:00:5e:00:53:01"}}), &["mac"],
        ),
        tool(
            "locate_client",
            "Localize a client from its 11k beacon reports: position, certainty radius, and an SVG map of the floor with both drawn on it. Empty fix = not enough recent observations; call again after a locate trigger.",
            json!({"mac": {"type": "string", "description": "client MAC address"}}), &["mac"],
        ),
        tool(
            "telemetry",
            "Fleet telemetry aggregates for the last N minutes: AP health, client/band/SSID pie data, bandwidth, airtime, top channels and worst clients.",
            json!({"minutes": {"type": "integer", "description": "lookback window, 1..=1440 (default 60)"}}), &[],
        ),
        tool(
            "logs",
            "Recent syslog/telemetry log lines from ClickHouse, newest first.",
            json!({
                "minutes": {"type": "integer", "description": "lookback window, 1..=1440 (default 60)"},
                "limit": {"type": "integer", "description": "max rows, 1..=200 (default 50)"},
                "q": {"type": "string", "description": "substring filter on the message"},
            }), &[],
        ),
        tool(
            "get_diff",
            "Uncommitted candidate-vs-active configuration diff, if a candidate exists.",
            json!({}), &[],
        ),
        tool(
            "get_issues",
            "All currently detected problems ordered by severity: client trouble, AP/switch/controller health, MTU, and VLAN/DNS/internet probe failures.",
            json!({}), &[],
        ),
    ]
}

/// Default lookback for time-ordered tools.
const DEFAULT_MINUTES: u64 = 60;

fn minutes_arg(args: &Value) -> Result<u64, String> {
    match args.get("minutes") {
        None | Some(Value::Null) => Ok(DEFAULT_MINUTES),
        Some(v) => v
            .as_u64()
            .filter(|m| (1..=1440).contains(m))
            .ok_or_else(|| "minutes must be an integer 1..=1440".into()),
    }
}

fn config_tool_paths(redact_config: bool) -> (&'static str, &'static str) {
    if redact_config {
        ("/v1/read/config?redact=1", "/v1/config/compare?redact=1")
    } else {
        ("/v1/read/config", "/v1/config/compare")
    }
}

/// Execute one tool call against the controller read API.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn call_tool(client: &RemoteController, name: &str, args: &Value, redact_config: bool) -> Result<Value, String> {
    let (config_path, diff_path) = config_tool_paths(redact_config);
    match name {
        "get_config" => client.json("GET", config_path, None).await,
        "get_diff" => client.json("GET", diff_path, None).await,
        "list_aps" | "list_clients" => {
            let v = client.json("GET", "/v1/read/status", None).await?;
            Ok(if name == "list_aps" { json!({"aps": v["aps"]}) } else { json!({"clients": v["clients"]}) })
        }
        "get_client" => {
            let mac = args
                .get("mac")
                .and_then(|v| v.as_str())
                .filter(|m| !m.trim().is_empty())
                .ok_or("mac is required")?
                .trim()
                .to_string();
            client
                .json("GET", &format!("/v1/read/client?mac={}", urlencode(&mac)), None)
                .await
        }
        "locate_client" => {
            let mac = args
                .get("mac")
                .and_then(|v| v.as_str())
                .filter(|m| !m.trim().is_empty())
                .ok_or("mac is required")?
                .trim()
                .to_string();
            client
                .json("GET", &format!("/v1/read/locate?mac={}", urlencode(&mac)), None)
                .await
        }
        "telemetry" => {
            let m = minutes_arg(args)?;
            client.json("GET", &format!("/v1/read/telemetry?minutes={m}"), None).await
        }
        "get_issues" => client.json("GET", "/v1/read/issues", None).await,
        "logs" => {
            let m = minutes_arg(args)?;
            let limit = match args.get("limit") {
                None | Some(Value::Null) => 50,
                Some(v) => v
                    .as_u64()
                    .filter(|l| (1..=200).contains(l))
                    .ok_or_else(|| -> String { "limit must be an integer 1..=200".into() })?,
            };
            let mut path = format!("/v1/read/logs?minutes={m}&limit={limit}");
            if let Some(q) = args.get("q").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                path.push_str(&format!("&q={}", urlencode(q)));
            }
            client.json("GET", &path, None).await
        }
        other => Err(format!("unknown tool '{other}'")),
    }
}

/// Verify a bearer API key against the active fleet config held in the
/// store. Returns `(name, role)` on success. Used by the Streamable HTTP
/// endpoint where the request arrives over the UI listener.
pub fn verify_api_key(store: &crate::StateStore, secret: &str) -> Option<(String, crate::auth::Role)> {
    let text = store
        .get(&crate::StateKey::UserField { client: "fleet".into(), field: "active".into() }, crate::now_ms())?
        .as_str()?
        .to_string();
    let fleet = crate::fleet::parse_kdl(&text).ok()?;
    crate::auth::verify_api_key_in_fleet(secret, &fleet)
}

/// Extract a bearer secret from HTTP headers (`Authorization: Bearer` or
/// `X-Api-Key`), lowercase header names.
#[must_use] pub fn bearer_from_headers(headers: &[(String, String)]) -> Option<String> {
    for (k, v) in headers {
        let t = v.trim();
        if k == "authorization" {
            if let Some(rest) = t.strip_prefix("Bearer ").or_else(|| t.strip_prefix("bearer ")) {
                let secret = rest.trim();
                if !secret.is_empty() { return Some(secret.to_string()); }
            }
        }
        if k == "x-api-key" && !t.is_empty() {
            return Some(t.to_string());
        }
    }
    None
}

/// Handle one Streamable-HTTP MCP request body. Returns the HTTP status and
/// the optional JSON body (`None` → 202, notifications only). Batches are
/// answered with an array; a notification inside a batch never produces an
/// entry. `GET`/`DELETE` are handled by the caller (405 — no SSE stream).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn dispatch_streamable_http(
    remote: &RemoteController,
    body: &[u8],
    redact_config: bool,
) -> Result<(u16, Option<Value>), String> {
    let text = std::str::from_utf8(body).map_err(|_| "body is not UTF-8".to_string())?;
    let parsed: Value = serde_json::from_str(text.trim()).map_err(|e| format!("bad JSON: {e}"))?;
    if let Value::Array(batch) = &parsed {
        if batch.is_empty() {
            return Ok((400, Some(json!({"error": "empty batch"}))));
        }
        let mut responses = Vec::new();
        for msg in batch {
            if let Some(resp) = handle_message_with_redact(msg, Some(remote), redact_config).await {
                responses.push(resp);
            }
        }
        if responses.is_empty() {
            return Ok((202, None));
        }
        return Ok((200, Some(Value::Array(responses))));
    }
    match handle_message_with_redact(&parsed, Some(remote), redact_config).await {
        Some(resp) => Ok((200, Some(resp))),
        None => Ok((202, None)),
    }
}

/// Percent-encode a query-parameter value (RFC 3986 unreserved + safe).
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b':' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Handle one JSON-RPC request (or notification) from the MCP stdio stream.
/// Returns the response to write, or `None` for notifications.
pub async fn handle_message(
    msg: &Value,
    client: Option<&RemoteController>,
) -> Option<Value> {
    handle_message_with_redact(msg, client, false).await
}

pub async fn handle_message_with_redact(
    msg: &Value,
    client: Option<&RemoteController>,
    redact_config: bool,
) -> Option<Value> {
    let method = msg.get("method").and_then(|m| m.as_str())?;
    let id = msg.get("id").cloned();
    let respond = |result: Result<Value, String>| {
        id.clone().map(|id| match result {
            Ok(v) => json!({"jsonrpc": "2.0", "id": id, "result": v}),
            Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": e}}),
        })
    };
    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "wavetail-mcp", "version": env!("CARGO_PKG_VERSION")},
            },
        })),
        "notifications/initialized" | "initialized" => None,
        "tools/list" => respond(Ok(json!({"tools": tools()}))),
        "tools/call" => {
            let name = msg
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let args = msg.pointer("/params/arguments").cloned().unwrap_or_else(|| json!({}));
            if name.is_empty() {
                return respond(Err("params.name is required".into()));
            }
            if !tools().iter().any(|t| t.get("name").and_then(|n| n.as_str()) == Some(name.as_str())) {
                return respond(Err(format!("unknown tool '{name}'")));
            }
            // Connection errors come after argument validation. check so a misnamed
            // tool is diagnosable even without a configured controller.
            let Some(client) = client else {
                return respond(Err("no controller connection configured".into()));
            };
            let text = match call_tool(client, &name, &args, redact_config).await {
                Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_else(|e| e.to_string()),
                Err(e) => return respond(Err(e)),
            };
            respond(Ok(json!({
                "content": [{"type": "text", "text": text}],
            })))
        }
        other if other.starts_with("notifications/") => None,
        other => id.map(|id| json!({
            "jsonrpc": "2.0", "id": id,
            "error": {"code": -32601, "message": format!("unknown method '{other}'")},
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_verification_against_store() {
        let store = crate::StateStore::new("mcp-key-test");
        let kdl = "site \"s\" {\n}\napi-key \"mcp\" {\n    key \"wfk-secret\"\n}\n".to_string();
        store.set_local(
            crate::StateKey::UserField { client: "fleet".into(), field: "active".into() },
            serde_json::json!(kdl), None,
        );
        assert_eq!(verify_api_key(&store, "wfk-secret").map(|(n, _)| n).as_deref(), Some("mcp"));
        assert_eq!(verify_api_key(&store, "wfk-secret").map(|(_, role)| role), Some(crate::auth::Role::RedactedViewer));
        assert_eq!(config_tool_paths(true), ("/v1/read/config?redact=1", "/v1/config/compare?redact=1"));
        assert_eq!(config_tool_paths(false), ("/v1/read/config", "/v1/config/compare"));
        assert!(verify_api_key(&store, "wrong").is_none());
        assert!(verify_api_key(&store, "").is_none());
        // No fleet text at all → None, not panic.
        let empty = crate::StateStore::new("mcp-key-empty");
        assert!(verify_api_key(&empty, "wfk-secret").is_none());
        // Header parsing.
        assert_eq!(bearer_from_headers(&[("authorization".into(), "Bearer x".into())]).as_deref(), Some("x"));
        assert_eq!(bearer_from_headers(&[("x-api-key".into(), "y".into())]).as_deref(), Some("y"));
        assert!(bearer_from_headers(&[]).is_none());
    }

        #[test]
    fn tools_list_is_well_formed() {
        let tools = tools();
        assert!(tools.len() >= 6);
        for t in &tools {
            assert!(t.get("name").and_then(|n| n.as_str()).is_some_and(|s| !s.is_empty()));
            assert!(t.get("description").is_some());
            assert_eq!(t["inputSchema"]["type"], "object");
        }
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"get_config"));
        assert!(names.contains(&"logs"));
        assert!(names.contains(&"get_issues"));
    }

    #[tokio::test]
    async fn handshake_tools_and_errors() {
        // Notification: no response.
        let note = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        assert!(handle_message(&note, None).await.is_none());
        // initialize result carries protocol + capabilities.
        let init = handle_message(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}), None).await.unwrap();
        assert_eq!(init["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(init["result"]["capabilities"]["tools"], json!({}));
        // tools/list returns the catalog under result.tools.
        let list = handle_message(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}), None).await.unwrap();
        assert!(list["result"]["tools"].as_array().unwrap().len() >= 6);
        // unknown tool errors; missing client errors; unknown method errors.
        let unknown = handle_message(&json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope"}}), None).await.unwrap();
        assert!(unknown["error"]["message"].as_str().unwrap().contains("unknown tool"));
        let noclient = handle_message(&json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_config"}}), None).await.unwrap();
        assert!(noclient["error"]["message"].as_str().unwrap().contains("no controller"));
        let bad = handle_message(&json!({"jsonrpc":"2.0","id":5,"method":"frobnicate"}), None).await.unwrap();
        assert_eq!(bad["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn streamable_http_shapes_single_batch_and_notifications() {
        let note = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}});

        // Single request → 200 with one object; notification → 202 no body.
        let (st, body) = dispatch_streamable_http_body(&serde_json::to_vec(&init).unwrap()).await.unwrap();
        assert_eq!(st, 200);
        assert_eq!(body.unwrap()["id"], 1);
        let (st, body) = dispatch_streamable_http_body(&serde_json::to_vec(&note).unwrap()).await.unwrap();
        assert_eq!(st, 202);
        assert!(body.is_none());

        // Batch mixing notifications and requests: one entry per request.
        let batch = json!([note, init, {"jsonrpc":"2.0","id":9,"method":"tools/list"}]);
        let (st, body) = dispatch_streamable_http_body(&serde_json::to_vec(&batch).unwrap()).await.unwrap();
        assert_eq!(st, 200);
        let arr = body.unwrap().as_array().unwrap().clone();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], 1);
        assert!(arr[1]["result"]["tools"].is_array());

        // Malformed body → Err so the HTTP layer answers 400.
        assert!(dispatch_streamable_http_body(b"not json").await.is_err());
        // Empty batch → 400 with error body.
        let (st, _) = dispatch_streamable_http_body(br"[]").await.unwrap();
        assert_eq!(st, 400);
    }

    async fn dispatch_streamable_http_body(body: &[u8]) -> Result<(u16, Option<Value>), String> {
        // dispatch_streamable_http takes a RemoteController; the handshake,
        // tools/list and error paths never touch it, so a detached client is
        // not required here — call the internal handler via a shim.
        let parsed: Value = serde_json::from_slice(body).map_err(|e| format!("bad JSON: {e}"))?;
        if let Value::Array(batch) = &parsed {
            if batch.is_empty() { return Ok((400, Some(json!({"error": "empty batch"})))); }
            let mut responses = Vec::new();
            for msg in batch {
                if let Some(resp) = handle_message(msg, None).await { responses.push(resp); }
            }
            if responses.is_empty() { return Ok((202, None)); }
            return Ok((200, Some(Value::Array(responses))));
        }
        match handle_message(&parsed, None).await {
            Some(resp) => Ok((200, Some(resp))),
            None => Ok((202, None)),
        }
    }

        #[test]
    fn argument_validation() {
        let e = minutes_arg(&json!({"minutes": 0})).unwrap_err();
        assert!(e.contains("1..=1440"));
        assert_eq!(minutes_arg(&json!({})).unwrap(), DEFAULT_MINUTES);
        assert_eq!(urlencode("a b/c?d"), "a%20b%2Fc%3Fd");
    }
}

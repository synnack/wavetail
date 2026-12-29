//! wavetail-mcp — Model Context Protocol stdio bridge for a wavetail controller.
//!
//! Speaks newline-delimited JSON-RPC 2.0 on stdin/stdout (the MCP stdio
//! transport) and answers tool calls by querying the controller's
//! bearer-authenticated read API. Intended to be registered in an MCP client
//! (Claude, IDEs, agents) as a local server:
//!
//!   wavetail-mcp --url <https://controller:7444> --key wfk... --ca /path/ca.crt
//!
//! Diagnostics go to stderr only; stdout carries protocol frames.

use serde_json::Value;
use std::path::PathBuf;
use wavetail_core::mcp;
use wavetail_core::remote::RemoteController;

fn usage() -> ! {
    eprintln!(
        "usage: wavetail-mcp --url https://host:7444 --key <api-key> --ca </path/ca.crt>"
    );
    std::process::exit(2);
}

#[tokio::main]
#[allow(clippy::items_after_statements)]
async fn main() {
    let mut url: Option<String> = None;
    let mut key: Option<String> = None;
    let mut ca: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || match args.next() { Some(v) => v, None => usage() };
        match a.as_str() {
            "--url" => url = Some(val()),
            "--key" => key = Some(val()),
            "--ca" => ca = Some(PathBuf::from(val())),
            "--help" | "-h" => usage(),
            other => {
                eprintln!("unknown argument '{other}'");
                usage();
            }
        }
    }
    let (Some(url), Some(key), Some(ca)) = (url, key, ca) else { usage() };
    let client = match RemoteController::new_api_key(&url, &ca, &key) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("wavetail-mcp: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("wavetail-mcp: serving stdio MCP against {url}");
    let stdin = std::io::stdin();
    let mut line = String::new();
    loop {
        line.clear();
        match stdin.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                eprintln!("wavetail-mcp: stdin read failed: {e}");
                break;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                // Framing garbage must not kill the session; answer with a
                // parse error if an id can be salvaged, else stderr only.
                eprintln!("wavetail-mcp: bad frame: {e}");
                continue;
            }
        };
        match mcp::handle_message(&msg, Some(&client)).await {
            Some(resp) => {
                println!("{}", serde_json::to_string(&resp).unwrap_or_default());
                use std::io::Write;
                let _ = std::io::stdout().flush();
            }
            None => continue,
        }
    }
}

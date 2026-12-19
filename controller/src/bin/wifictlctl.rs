use serde::Deserialize;
use std::error::Error;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
use wifictl_core::transport;

#[derive(Debug, Deserialize)]
struct CliConfig {
    api_url: String,
    cert: PathBuf,
    key: PathBuf,
    ca: PathBuf,
}

fn usage() -> ! {
    eprintln!(
        "usage: wifictlctl [--config PATH] <command>\n\
         commands:\n\
           health\n\
           snapshot\n\
           get-field <client> <field>\n\
           set-field <client> <field> <json-value> [ttl-ms]\n\
           get-pmk <client> <pmkid>\n\
           set-pmk <client> <pmkid> <json-value> [ttl-ms]\n\
           expire"
    );
    std::process::exit(2);
}

async fn http_request(
    cfg: &CliConfig,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<(u16, String), Box<dyn Error>> {
    let url = cfg.api_url.strip_prefix("https://").ok_or("api_url must start with https://")?;
    let (hostport, _) = url.split_once('/').unwrap_or((url, ""));
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>()?),
        None => (hostport, 443u16),
    };
    let tcp = TcpStream::connect((host, port)).await?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("server name: {e}"))?;
    let connector = TlsConnector::from(transport::client_config(&cfg.cert, &cfg.key, &cfg.ca)?);
    let mut tls = connector.connect(server_name, tcp).await?;
    let body_bytes = body.map(|b| b.to_string()).unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_bytes}",
        body_bytes.len()
    );
    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;
    let mut resp = Vec::new();
    match tls.read_to_end(&mut resp).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(e) => return Err(e.into()),
    }
    let text = String::from_utf8_lossy(&resp).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let mut config_path = "/etc/wifictl/controller.toml".to_string();
    let first = args.next().unwrap_or_else(|| usage());
    let cmd = if first == "--config" {
        config_path = args.next().ok_or("--config requires a path")?;
        args.next().unwrap_or_else(|| usage())
    } else {
        first
    };
    let cfg: CliConfig = toml::from_str(&std::fs::read_to_string(&config_path)?)?;

    let (method, path, body) = match cmd.as_str() {
        "health" => ("GET", "/health".to_string(), None),
        "snapshot" => ("GET", "/v1/state/snapshot".to_string(), None),
        "expire" => ("POST", "/v1/state/expire".to_string(), Some(serde_json::json!({}))),
        "get-field" | "get-pmk" => {
            let client = args.next().ok_or("missing client")?;
            let second = args.next().ok_or("missing field/pmkid")?;
            let key = if cmd == "get-field" {
                serde_json::json!({"kind": "user_field", "client": client, "field": second})
            } else {
                serde_json::json!({"kind": "pmk", "client": client, "pmkid": second})
            };
            ("POST", "/v1/state/get".to_string(), Some(serde_json::json!({"key": key})))
        }
        "set-field" | "set-pmk" => {
            let client = args.next().ok_or("missing client")?;
            let second = args.next().ok_or("missing field/pmkid")?;
            let value: serde_json::Value = serde_json::from_str(&args.next().ok_or("missing json-value")?)?;
            let ttl_ms: Option<u64> = args.next().map(|s| s.parse()).transpose()?;
            let key = if cmd == "set-field" {
                serde_json::json!({"kind": "user_field", "client": client, "field": second})
            } else {
                serde_json::json!({"kind": "pmk", "client": client, "pmkid": second})
            };
            let mut payload = serde_json::json!({"key": key, "value": value});
            if let Some(ttl) = ttl_ms {
                payload["ttl_ms"] = serde_json::json!(ttl);
            }
            ("POST", "/v1/state/set".to_string(), Some(payload))
        }
        _ => usage(),
    };

    let (status, body) = http_request(&cfg, method, &path, body).await?;
    println!("{body}");
    if !(200..300).contains(&status) {
        std::process::exit(1);
    }
    Ok(())
}

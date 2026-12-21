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
    radius_ap_secret: Option<String>,
}

fn usage() -> ! {
    eprintln!(
        "usage: wifictl [--config PATH] <command>\n\
         commands:\n\
           reload                          re-read fleet.toml + reconcile tunnels\n\
           health\n\
           snapshot\n\
           get-field <client> <field>\n\
           set-field <client> <field> <json-value> [ttl-ms]\n\
           get-pmk <client>              get current PMK for client\n\

           expire\n\
           disconnect <ap-ip> <client-mac> [port] [secret]\n\
           binding-add <ap-ip> <client-mac> <client-ip>\n\
           ap [name]                       list AP profiles (optional name filter)\n\
           bindings                        list all MAC/IP bindings\n\
           users [mac-prefix]              list wireless clients (user table)\n\
           presence                        list live radius_session records\n\
           profiles                        list AP profiles (alias for ap)\n\
           pmk [client-prefix]             list PMKs (optional client prefix)"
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

    if cmd == "disconnect" {
        let ap_ip = args.next().ok_or("missing ap-ip")?;
        let mac = args.next().ok_or("missing client-mac")?;
        let port: u16 = args.next().map(|s| s.parse()).transpose()?.unwrap_or(3799);
        let secret = args.next().or(cfg.radius_ap_secret.clone()).ok_or("missing shared secret")?;
        let addr: std::net::SocketAddr = format!("{ap_ip}:{port}").parse()?;
        let mut req = wifictl_core::radius::Packet {
            code: wifictl_core::radius::DISCONNECT_REQUEST,
            id: (std::process::id() & 0xff) as u8,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        req.add(wifictl_core::radius::ATTR_CALLING_STATION_ID, mac.into_bytes());
        wifictl_core::radius::sign_request_authenticator(&mut req, secret.as_bytes());
        let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
        sock.connect(addr).await?;
        sock.send(&req.encode()).await?;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv(&mut buf))
            .await
            .map_err(|_| "DAS timeout")??;
        let resp = wifictl_core::radius::Packet::parse(&buf[..n])?;
        if !wifictl_core::radius::verify_response_authenticator(&resp, &req.authenticator, secret.as_bytes()) {
            return Err("bad DAS response authenticator".into());
        }
        let result = match resp.code {
            wifictl_core::radius::DISCONNECT_ACK => "Disconnect-ACK",
            wifictl_core::radius::DISCONNECT_NAK => "Disconnect-NAK",
            wifictl_core::radius::COA_ACK => "CoA-ACK",
            wifictl_core::radius::COA_NAK => "CoA-NAK",
            _ => "Unknown",
        };
        let error_cause = resp
            .get(101)
            .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
            .unwrap_or(0);
        println!("{}", serde_json::json!({"code": resp.code, "result": result, "error_cause": error_cause}));
        if resp.code != wifictl_core::radius::DISCONNECT_ACK {
            std::process::exit(1);
        }
        return Ok(());
    }

    if cmd == "binding-add" {
        let ap_ip = args.next().ok_or("missing ap-ip")?;
        let mac = args.next().ok_or("missing client-mac")?;
        let ip = args.next().ok_or("missing client-ip")?;
        let mut payload = serde_json::json!({"ap_ip": ap_ip, "mac": mac});
        if ip.contains(':') {
            payload["ipv6"] = serde_json::json!(ip);
        } else {
            payload["ipv4"] = serde_json::json!(ip);
        }
        let (status, body) = http_request(&cfg, "POST", "/v1/agent/binding", Some(payload)).await?;
        println!("{body}");
        if !(200..300).contains(&status) {
            std::process::exit(1);
        }
        return Ok(());
    }

    if cmd == "reload" {
        // Trigger the controller's fleet reload + tunnel reconcile. Admin
        // cert auth required; the mTLS layer picks the client cert from cfg.
        let (status, body) = http_request(&cfg, "POST", "/v1/admin/reload", None).await?;
        println!("{body}");
        if !(200..300).contains(&status) {
            std::process::exit(1);
        }
        return Ok(());
    }

    // Commands that filter the local snapshot need it first.
    if matches!(cmd.as_str(), "ap" | "bindings" | "users" | "presence" | "profiles" | "pmk") {
        let (status, body) = http_request(&cfg, "GET", "/v1/state/snapshot", None).await?;
        if !(200..300).contains(&status) {
            println!("{body}");
            std::process::exit(1);
        }
        let v: serde_json::Value = serde_json::from_str(&body)?;
        let rest: Vec<String> = args.collect();
        let updates = v["updates"].as_array().cloned().unwrap_or_default();
        let mut rows: Vec<String> = Vec::new();
        for u in &updates {
            let key = &u["key"];
            let kind = key["kind"].as_str().unwrap_or("");
            let client = key["client"].as_str().unwrap_or("");
            let field = key["field"].as_str().unwrap_or("");
            let value = &u["value"];
            let matches = match cmd.as_str() {
                "ap" | "profiles" => {
                    // "ap" lists every known AP (ap_info or profile rows);
                    // a name arg filters by client == "ap:<name>".
                    if !client.starts_with("ap:") {
                        false
                    } else {
                        match rest.first() {
                            None => field == "profile" || field == "ap_info",
                            Some(name) => client == &format!("ap:{name}"),
                        }
                    }
                }
                "bindings" => field == "ipv4" || field == "ipv6",
                "users" => {
                    // "users" lists every wireless client (STA) in the user
                    // table: clients keyed by MAC. A MAC prefix arg filters.
                    let is_mac = client.split(':').count() == 6
                        && client.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok());
                    match rest.first() {
                        None => is_mac,
                        Some(prefix) => is_mac && client.starts_with(prefix.as_str()),
                    }
                }
                "presence" => field == "radius_session",
                "pmk" => {
                    // "pmk" lists all PMKs; a client prefix filters. Note
                    // multiple PMKs per client are valid (one per PMKID).
                    match rest.first() {
                        None => kind == "pmk",
                        Some(prefix) => kind == "pmk" && client.starts_with(prefix.as_str()),
                    }
                }
                _ => false,
            };
            if matches {
                rows.push(serde_json::to_string_pretty(u).unwrap_or_default());
            }
        }
        if rows.is_empty() {
            println!("(none)");
        } else {
            for r in rows {
                println!("{r}");
            }
        }
        return Ok(());
    }

    let (method, path, body) = match cmd.as_str() {
        "health" => ("GET", "/health".to_string(), None),
        "snapshot" => ("GET", "/v1/state/snapshot".to_string(), None),
        "expire" => ("POST", "/v1/state/expire".to_string(), Some(serde_json::json!({}))),
        "get-field" => {
            let client = args.next().ok_or("missing client")?;
            let field = args.next().ok_or("missing field")?;
            let key = serde_json::json!({"kind": "user_field", "client": client, "field": field});
            ("POST", "/v1/state/get".to_string(), Some(serde_json::json!({"key": key})))
        }
        "get-pmk" => {
            let client = args.next().ok_or("missing client")?;
            let key = serde_json::json!({"kind": "pmk", "client": client, "pmkid": "current"});
            ("POST", "/v1/state/get".to_string(), Some(serde_json::json!({"key": key})))
        }
        "set-field" => {
            let client = args.next().ok_or("missing client")?;
            let field = args.next().ok_or("missing field")?;
            let value: serde_json::Value = serde_json::from_str(&args.next().ok_or("missing json-value")?)?;
            let ttl_ms: Option<u64> = args.next().map(|s| s.parse()).transpose()?;
            let key = serde_json::json!({"kind": "user_field", "client": client, "field": field});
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

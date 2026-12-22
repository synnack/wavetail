use serde::Deserialize;
use std::error::Error;
use std::io::{Read, Write};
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

const COMMANDS: &[&str] = &[
    "show", "configure", "set", "delete", "load", "commit", "confirm", "rollback", "discard", "git",
    "reload", "health", "snapshot", "get-field", "set-field", "get-pmk", "expire",
    "disconnect", "binding-add", "ap", "bindings", "users", "presence", "profiles",
    "pmk", "help", "exit", "quit",
];

fn usage() -> ! {
    eprintln!(
        "usage: wifictl [--config PATH] <command>\n\
         commands:\n\
           configure                       interactive CLI (tab/? completion)\n\
           show configuration              show active fleet.kdl (secrets unredacted)\n\
           show candidate                  show candidate config\n\
           show diff                       diff candidate vs active\n\
           set <path> <value>              set candidate value, preserving comments/order\n\
           delete <path>                   delete candidate path, preserving comments/order\n\
           load override <file>            replace candidate from file\n\
           load merge <file>               merge file into candidate\n\
           commit [check] [comment TEXT] [confirmed MINUTES]\n\
           confirm                         confirm a commit confirmed\n\
           rollback [N]                    load previous config into candidate\n\
           discard                         discard candidate\n\
           git log|history|push|pull       inspect/push/pull config git history\n\
           reload                          import local fleet.kdl + reconcile\n\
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

fn split_args(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c == '\'' || c == '"' {
                    quote = Some(c);
                } else if c == '\\' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                } else if c.is_whitespace() {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                } else {
                    cur.push(c);
                }
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn complete_tokens(tokens: &[&str]) -> &'static [&'static str] {
    match tokens {
        [] => COMMANDS,
        ["show"] => &["configuration", "candidate", "diff", "compare"],
        ["show", "|"] => &["compare"],
        ["load"] => &["override", "merge"],
        ["commit"] => &["check", "comment", "confirmed"],
        ["git"] => &["status", "log", "history", "push", "pull"],
        ["rollback"] => &[],
        _ => &[],
    }
}

/// Complete the token at the end of `line`. Returns the completed line and,
/// when ambiguous, the matching candidates to display.
pub fn complete_line(line: &str) -> (String, Vec<String>) {
    let start = line.rfind(' ').map(|i| i + 1).unwrap_or(0);
    let before = &line[..start];
    let prefix = &line[start..];
    let tokens: Vec<&str> = before.split_whitespace().collect();
    let options = complete_tokens(&tokens);
    let matches: Vec<String> = options
        .iter()
        .filter(|o| o.starts_with(prefix))
        .map(|o| o.to_string())
        .collect();
    if matches.len() == 1 {
        return (format!("{before}{}", matches[0]), Vec::new());
    }
    if matches.len() > 1 {
        let mut common = matches[0].clone();
        for m in &matches[1..] {
            let n = common
                .chars()
                .zip(m.chars())
                .take_while(|(a, b)| a == b)
                .count();
            common.truncate(n);
        }
        return (format!("{before}{common}"), matches);
    }
    (line.to_string(), Vec::new())
}

fn help_text(line: &str) -> String {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["show"] => "show configuration | show candidate | show diff".into(),
        ["set"] => "set <path> <value>  (e.g. set ssid-profile lab-psk ssid new-ssid, set ap u6plus-01 mtu 1650)".into(),
        ["delete"] => "delete <path>  (e.g. delete ap u6plus-01 uci system.led_blue.default)".into(),
        ["load"] => "load override <file> | load merge <file>".into(),
        ["commit"] => "commit [check] [comment TEXT] [confirmed MINUTES]".into(),
        ["git"] => "git status | git log | git history | git push | git pull".into(),
        ["rollback"] => "rollback [N]  (load previous committed config into candidate)".into(),
        _ => "commands: configure, show, load, commit, confirm, rollback, discard, git, reload, health, snapshot, ap, bindings, users, presence, pmk, exit\nUse TAB to complete, ? for context help.".into(),
    }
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

async fn api_json(
    cfg: &CliConfig,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let (status, text) = http_request(cfg, method, path, body).await?;
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}: {text}").into());
    }
    Ok(serde_json::from_str(&text)?)
}

async fn print_config_value(
    cfg: &CliConfig,
    path: &str,
    key: &str,
) -> Result<(), Box<dyn Error>> {
    let v = api_json(cfg, "GET", path, None).await?;
    match v.get(key).and_then(|c| c.as_str()) {
        Some(s) => println!("{s}"),
        None => println!("(none)"),
    }
    Ok(())
}

async fn dispatch(cfg: &CliConfig, args: &[String]) -> Result<(), Box<dyn Error>> {
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
    let rest = &args[1..];
    match cmd {
        "help" | "?" => {
            println!("{}", help_text(&rest.join(" ")));
            return Ok(());
        }
        "show" => {
            match rest {
                [a] if a == "configuration" => print_config_value(cfg, "/v1/config/active", "config").await?,
                [a] if a == "candidate" => print_config_value(cfg, "/v1/config/candidate", "config").await?,
                [a] if a == "diff" || a == "compare" => {
                    let v = api_json(cfg, "GET", "/v1/config/compare", None).await?;
                    print!("{}", v["diff"].as_str().unwrap_or(""));
                }
                [a, b] if a == "|" && b == "compare" => {
                    let v = api_json(cfg, "GET", "/v1/config/compare", None).await?;
                    print!("{}", v["diff"].as_str().unwrap_or(""));
                }
                _ => return Err("usage: show configuration | show candidate | show diff".into()),
            }
            return Ok(());
        }
        "configure" => {
            let v = api_json(cfg, "POST", "/v1/config/configure", Some(serde_json::json!({}))).await?;
            println!("{}", v["config"].as_str().unwrap_or(""));
            return Ok(());
        }
        "set" => {
            if rest.len() < 2 {
                return Err("usage: set <path...> <value>".into());
            }
            let path = rest[..rest.len() - 1].join(".");
            let value = rest.last().cloned().unwrap_or_default();
            api_json(
                cfg,
                "POST",
                "/v1/config/set",
                Some(serde_json::json!({"path": path, "value": value})),
            )
            .await?;
            println!("set complete");
            return Ok(());
        }
        "delete" => {
            if rest.is_empty() {
                return Err("usage: delete <path...>".into());
            }
            let path = rest.join(".");
            api_json(
                cfg,
                "POST",
                "/v1/config/delete",
                Some(serde_json::json!({"path": path})),
            )
            .await?;
            println!("delete complete");
            return Ok(());
        }
        "load" => {
            let (mode, file) = match rest {
                [m, f] if m == "override" || m == "merge" => (m.as_str(), f.as_str()),
                _ => return Err("usage: load override|merge <file>".into()),
            };
            let text = std::fs::read_to_string(file)?;
            api_json(
                cfg,
                "POST",
                "/v1/config/load",
                Some(serde_json::json!({"mode": mode, "text": text})),
            )
            .await?;
            println!("load {mode} complete");
            return Ok(());
        }
        "commit" => {
            let mut check_only = false;
            let mut comment: Option<String> = None;
            let mut confirmed: Option<u64> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "check" => check_only = true,
                    "comment" => {
                        i += 1;
                        let start = i;
                        while i < rest.len() && rest[i] != "check" && rest[i] != "confirmed" {
                            i += 1;
                        }
                        if start == i {
                            return Err("commit comment requires text".into());
                        }
                        comment = Some(rest[start..i].join(" "));
                        continue;
                    }
                    "confirmed" => {
                        i += 1;
                        let Some(m) = rest.get(i) else { return Err("commit confirmed requires minutes".into()) };
                        confirmed = Some(m.parse()?);
                    }
                    other => return Err(format!("unknown commit option '{other}'").into()),
                }
                i += 1;
            }
            let mut body = serde_json::json!({"check_only": check_only});
            if let Some(c) = comment {
                body["comment"] = serde_json::json!(c);
            }
            if let Some(m) = confirmed {
                body["confirmed_minutes"] = serde_json::json!(m);
            }
            let v = api_json(cfg, "POST", "/v1/config/commit", Some(body)).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            return Ok(());
        }
        "confirm" => {
            let v = api_json(cfg, "POST", "/v1/config/confirm", Some(serde_json::json!({}))).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            return Ok(());
        }
        "rollback" => {
            let n: usize = match rest.first() {
                Some(s) => s.parse()?,
                None => 1,
            };
            let v = api_json(cfg, "POST", "/v1/config/rollback", Some(serde_json::json!({"n": n}))).await?;
            println!("{}", v["config"].as_str().unwrap_or(""));
            return Ok(());
        }
        "discard" => {
            let v = api_json(cfg, "POST", "/v1/config/discard", Some(serde_json::json!({}))).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            return Ok(());
        }
        "git" => {
            match rest.first().map(|s| s.as_str()) {
                Some("log") => {
                    let v = api_json(cfg, "GET", "/v1/config/log", None).await?;
                    print!("{}", v["log"].as_str().unwrap_or(""));
                }
                Some("status") => {
                    let v = api_json(cfg, "GET", "/v1/config/git/status", None).await?;
                    print!("{}", v["status"].as_str().unwrap_or(""));
                }
                Some("history") => {
                    let v = api_json(cfg, "GET", "/v1/config/git/history", None).await?;
                    print!("{}", v["history"].as_str().unwrap_or(""));
                }
                Some("push") => {
                    let v = api_json(cfg, "POST", "/v1/config/git/push", Some(serde_json::json!({}))).await?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                Some("pull") => {
                    let v = api_json(cfg, "POST", "/v1/config/git/pull", Some(serde_json::json!({}))).await?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                }
                _ => return Err("usage: git status|log|push|pull".into()),
            }
            return Ok(());
        }
        "reload" => {
            let v = api_json(cfg, "POST", "/v1/admin/reload", None).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            return Ok(());
        }
        "disconnect" => {
            let ap_ip = rest.first().ok_or("missing ap-ip")?;
            let mac = rest.get(1).ok_or("missing client-mac")?;
            let port: u16 = rest.get(2).map(|s| s.parse()).transpose()?.unwrap_or(3799);
            let secret = rest.get(3).cloned().or(cfg.radius_ap_secret.clone()).ok_or("missing shared secret")?;
            let addr: std::net::SocketAddr = format!("{ap_ip}:{port}").parse()?;
            let mut req = wifictl_core::radius::Packet {
                code: wifictl_core::radius::DISCONNECT_REQUEST,
                id: (std::process::id() & 0xff) as u8,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            req.add(wifictl_core::radius::ATTR_CALLING_STATION_ID, mac.clone().into_bytes());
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
                .and_then(|v| if v.len() >= 4 { Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]])) } else { None })
                .unwrap_or(0);
            println!("{}", serde_json::json!({"code": resp.code, "result": result, "error_cause": error_cause}));
            if resp.code != wifictl_core::radius::DISCONNECT_ACK {
                return Err("disconnect not acknowledged".into());
            }
            return Ok(());
        }
        "binding-add" => {
            let ap_ip = rest.first().ok_or("missing ap-ip")?;
            let mac = rest.get(1).ok_or("missing client-mac")?;
            let ip = rest.get(2).ok_or("missing client-ip")?;
            let mut payload = serde_json::json!({"ap_ip": ap_ip, "mac": mac});
            if ip.contains(':') {
                payload["ipv6"] = serde_json::json!(ip);
            } else {
                payload["ipv4"] = serde_json::json!(ip);
            }
            let (status, body) = http_request(cfg, "POST", "/v1/agent/binding", Some(payload)).await?;
            println!("{body}");
            if !(200..300).contains(&status) {
                return Err(format!("binding-add failed: HTTP {status}").into());
            }
            return Ok(());
        }
        "ap" | "profiles" | "bindings" | "users" | "presence" | "pmk" => {
            let (status, body) = http_request(cfg, "GET", "/v1/state/snapshot", None).await?;
            if !(200..300).contains(&status) {
                return Err(format!("snapshot failed: HTTP {status}: {body}").into());
            }
            let v: serde_json::Value = serde_json::from_str(&body)?;
            let updates = v["updates"].as_array().cloned().unwrap_or_default();
            let mut rows: Vec<String> = Vec::new();
            for u in &updates {
                let key = &u["key"];
                let kind = key["kind"].as_str().unwrap_or("");
                let client = key["client"].as_str().unwrap_or("");
                let field = key["field"].as_str().unwrap_or("");
                let matches = match cmd {
                    "ap" | "profiles" => {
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
                        let is_mac = client.split(':').count() == 6
                            && client.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok());
                        match rest.first() {
                            None => is_mac,
                            Some(prefix) => is_mac && client.starts_with(prefix.as_str()),
                        }
                    }
                    "presence" => field == "radius_session",
                    "pmk" => match rest.first() {
                        None => kind == "pmk",
                        Some(prefix) => kind == "pmk" && client.starts_with(prefix.as_str()),
                    },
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
        "health" | "snapshot" | "expire" | "get-field" | "get-pmk" | "set-field" => {
            let (method, path, body) = match cmd {
                "health" => ("GET", "/health".to_string(), None),
                "snapshot" => ("GET", "/v1/state/snapshot".to_string(), None),
                "expire" => ("POST", "/v1/state/expire".to_string(), Some(serde_json::json!({}))),
                "get-field" => {
                    let client = rest.first().ok_or("missing client")?;
                    let field = rest.get(1).ok_or("missing field")?;
                    let key = serde_json::json!({"kind": "user_field", "client": client, "field": field});
                    ("POST", "/v1/state/get".to_string(), Some(serde_json::json!({"key": key})))
                }
                "get-pmk" => {
                    let client = rest.first().ok_or("missing client")?;
                    let key = serde_json::json!({"kind": "pmk", "client": client, "pmkid": "current"});
                    ("POST", "/v1/state/get".to_string(), Some(serde_json::json!({"key": key})))
                }
                "set-field" => {
                    let client = rest.first().ok_or("missing client")?;
                    let field = rest.get(1).ok_or("missing field")?;
                    let value: serde_json::Value = serde_json::from_str(rest.get(2).ok_or("missing json-value")?)?;
                    let ttl_ms: Option<u64> = rest.get(3).map(|s| s.parse()).transpose()?;
                    let key = serde_json::json!({"kind": "user_field", "client": client, "field": field});
                    let mut payload = serde_json::json!({"key": key, "value": value});
                    if let Some(ttl) = ttl_ms {
                        payload["ttl_ms"] = serde_json::json!(ttl);
                    }
                    ("POST", "/v1/state/set".to_string(), Some(payload))
                }
                _ => unreachable!(),
            };
            let (status, body) = http_request(cfg, method, &path, body).await?;
            println!("{body}");
            if !(200..300).contains(&status) {
                return Err(format!("HTTP {status}").into());
            }
            return Ok(());
        }
        "" => return Err("missing command (try help)".into()),
        other => return Err(format!("unknown command '{other}' (try help)").into()),
    }
}

struct RawMode {
    orig: libc::termios,
}

fn raw_termios(orig: &libc::termios) -> libc::termios {
    let mut raw = *orig;
    unsafe {
        libc::cfmakeraw(&mut raw);
    }
    // cfmakeraw disables output post-processing, so `\n` would move down
    // without returning to column 0. Keep OPOST/ONLCR for normal println
    // output while still reading input raw.
    raw.c_oflag |= libc::OPOST | libc::ONLCR;
    raw
}

impl RawMode {
    fn enter() -> Option<Self> {
        unsafe {
            if libc::isatty(0) != 1 {
                return None;
            }
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut orig) != 0 {
                return None;
            }
            let raw = raw_termios(&orig);
            if libc::tcsetattr(0, libc::TCSANOW, &raw) != 0 {
                return None;
            }
            Some(Self { orig })
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.orig);
        }
    }
}

#[derive(Default)]
struct LineEditor {
    buf: Vec<char>,
    cursor: usize,
}

impl LineEditor {
    fn text(&self) -> String {
        self.buf.iter().collect()
    }
    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    fn set(&mut self, s: &str) {
        self.buf = s.chars().collect();
        self.cursor = self.buf.len();
    }
    fn insert(&mut self, c: char) {
        self.buf.insert(self.cursor, c);
        self.cursor += 1;
    }
    fn backspace(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
            self.buf.remove(self.cursor);
        }
    }
    fn delete(&mut self) {
        if self.cursor < self.buf.len() {
            self.buf.remove(self.cursor);
        }
    }
    fn left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }
    fn right(&mut self) {
        if self.cursor < self.buf.len() {
            self.cursor += 1;
        }
    }
    fn home(&mut self) {
        self.cursor = 0;
    }
    fn end(&mut self) {
        self.cursor = self.buf.len();
    }
    fn word_left(&mut self) {
        let mut i = self.cursor;
        while i > 0 && self.buf[i - 1].is_whitespace() {
            i -= 1;
        }
        while i > 0 && !self.buf[i - 1].is_whitespace() {
            i -= 1;
        }
        self.cursor = i;
    }
    fn word_right(&mut self) {
        let len = self.buf.len();
        let mut i = self.cursor;
        while i < len && self.buf[i].is_whitespace() {
            i += 1;
        }
        while i < len && !self.buf[i].is_whitespace() {
            i += 1;
        }
        self.cursor = i;
    }
    fn delete_word_back(&mut self) {
        let end = self.cursor;
        let mut i = end;
        while i > 0 && self.buf[i - 1].is_whitespace() {
            i -= 1;
        }
        while i > 0 && !self.buf[i - 1].is_whitespace() {
            i -= 1;
        }
        self.buf.drain(i..end);
        self.cursor = i;
    }
}

fn redraw(prompt: &str, line: &str, cursor: usize) {
    print!("\r\x1b[K{prompt}{line}");
    let after = line.chars().count().saturating_sub(cursor);
    if after > 0 {
        print!("\x1b[{after}D");
    }
    let _ = std::io::stdout().flush();
}

fn read_byte() -> std::io::Result<Option<u8>> {
    let mut b = [0u8; 1];
    match std::io::stdin().read(&mut b) {
        Ok(0) => Ok(None),
        Ok(_) => Ok(Some(b[0])),
        Err(e) => Err(e),
    }
}

fn read_interactive_line(prompt: &str, history: &[String]) -> std::io::Result<Option<String>> {
    let _raw = match RawMode::enter() {
        Some(r) => r,
        None => {
            print!("{prompt}");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            let n = std::io::stdin().read_line(&mut line)?;
            if n == 0 {
                return Ok(None);
            }
            return Ok(Some(line.trim_end_matches(['\r', '\n']).to_string()));
        }
    };
    let mut ed = LineEditor::default();
    let mut hist_idx = history.len();
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    loop {
        let Some(b) = read_byte()? else {
            println!();
            return Ok(None);
        };
        match b {
            b'\r' | b'\n' => {
                println!();
                return Ok(Some(ed.text()));
            }
            3 => {
                println!("^C");
                return Ok(Some(String::new()));
            }
            4 => {
                if ed.is_empty() {
                    println!();
                    return Ok(None);
                }
            }
            1 => {
                ed.home();
                redraw(prompt, &ed.text(), ed.cursor);
            }
            5 => {
                ed.end();
                redraw(prompt, &ed.text(), ed.cursor);
            }
            23 => {
                ed.delete_word_back();
                redraw(prompt, &ed.text(), ed.cursor);
            }
            127 | 8 => {
                ed.backspace();
                redraw(prompt, &ed.text(), ed.cursor);
            }
            b'\t' => {
                let (completed, candidates) = complete_line(&ed.text());
                if candidates.is_empty() {
                    ed.set(&completed);
                } else {
                    println!();
                    for c in candidates {
                        print!("{c} ");
                    }
                    println!();
                    ed.set(&completed);
                }
                redraw(prompt, &ed.text(), ed.cursor);
            }
            b'?' if ed.is_empty() || ed.text().ends_with(' ') => {
                println!();
                println!("{}", help_text(&ed.text()));
                redraw(prompt, &ed.text(), ed.cursor);
            }
            27 => {
                // Arrow/home/end/delete: CSI (ESC [), SS3 (ESC O), and
                // Alt-b/f word motion. CSI parameters handle Ctrl/Alt arrows
                // such as ESC[1;5D and ESC[1;5C.
                if let Some(kind) = read_byte()? {
                    if kind == b'[' || kind == b'O' {
                        let mut params = String::new();
                        let mut code = None;
                        loop {
                            match read_byte()? {
                                Some(c) if (0x40..=0x7e).contains(&c) => {
                                    code = Some(c);
                                    break;
                                }
                                Some(c) => params.push(c as char),
                                None => break,
                            }
                        }
                        if let Some(code) = code {
                            let parts: Vec<u32> = params
                                .split(';')
                                .filter_map(|p| p.parse().ok())
                                .collect();
                            let first = parts.first().copied().unwrap_or(0);
                            let modifier = parts.get(1).copied().unwrap_or(0);
                            let word_motion = modifier == 5 || modifier == 3 || (first == 5 && modifier == 0);
                            match code {
                                b'A' => {
                                    if !history.is_empty() {
                                        hist_idx = hist_idx.saturating_sub(1);
                                        ed.set(&history[hist_idx]);
                                    }
                                }
                                b'B' => {
                                    if !history.is_empty() {
                                        if hist_idx + 1 < history.len() {
                                            hist_idx += 1;
                                            ed.set(&history[hist_idx]);
                                        } else {
                                            hist_idx = history.len();
                                            ed.set("");
                                        }
                                    }
                                }
                                b'C' => {
                                    if word_motion {
                                        ed.word_right();
                                    } else {
                                        ed.right();
                                    }
                                }
                                b'D' => {
                                    if word_motion {
                                        ed.word_left();
                                    } else {
                                        ed.left();
                                    }
                                }
                                b'H' => ed.home(),
                                b'F' => ed.end(),
                                b'~' => match first {
                                    1 | 7 => ed.home(),
                                    4 | 8 => ed.end(),
                                    3 => ed.delete(),
                                    _ => {}
                                },
                                _ => {}
                            }
                        }
                    } else if kind == b'b' {
                        ed.word_left();
                    } else if kind == b'f' {
                        ed.word_right();
                    }
                }
                redraw(prompt, &ed.text(), ed.cursor);
            }
            c if (0x20..0x7f).contains(&c) => {
                ed.insert(c as char);
                redraw(prompt, &ed.text(), ed.cursor);
            }
            _ => {}
        }
    }
}

async fn interactive(cfg: &CliConfig) -> Result<(), Box<dyn Error>> {
    println!("wifictl interactive configure mode. TAB completes, ? shows help, exit/quit leaves.");
    let mut history: Vec<String> = Vec::new();
    loop {
        let line = match read_interactive_line("wifictl> ", &history)? {
            Some(l) => l,
            None => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "exit" || trimmed == "quit" {
            break;
        }
        history.push(trimmed.to_string());
        if trimmed == "?" || trimmed.ends_with(" ?") {
            println!("{}", help_text(trimmed.trim_end_matches(" ?").trim_end_matches('?')));
            continue;
        }
        let args = split_args(trimmed);
        if let Err(e) = dispatch(cfg, &args).await {
            eprintln!("error: {e}");
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path = "/etc/wifictl/controller.toml".to_string();
    if args.first().map(|s| s.as_str()) == Some("--config") {
        config_path = args.get(1).cloned().ok_or("--config requires a path")?;
        args.drain(..2);
    }
    if args.is_empty() {
        usage();
    }
    let cfg: CliConfig = toml::from_str(&std::fs::read_to_string(&config_path)?)?;
    if args[0] == "configure" || args[0] == "cli" {
        return interactive(&cfg).await;
    }
    if let Err(e) = dispatch(&cfg, &args).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completes_commands_and_subcommands() {
        let (line, cands) = complete_line("co");
        assert_eq!(line, "co");
        assert!(cands.contains(&"commit".to_string()));
        assert!(cands.contains(&"configure".to_string()));
        assert!(cands.contains(&"confirm".to_string()));
        let (line, _) = complete_line("show conf");
        assert_eq!(line, "show configuration");
        let (line, _) = complete_line("show dif");
        assert_eq!(line, "show diff");
        let (line, _) = complete_line("load over");
        assert_eq!(line, "load override");
        let (line, cands) = complete_line("git pu");
        assert_eq!(line, "git pu");
        assert!(cands.contains(&"push".to_string()) && cands.contains(&"pull".to_string()));
        let (line, _) = complete_line("git pus");
        assert_eq!(line, "git push");
        let (line, _) = complete_line("git hist");
        assert_eq!(line, "git history");
        let (line, _) = complete_line("del");
        assert_eq!(line, "delete");
    }

    #[test]
    fn splits_quoted_arguments() {
        let a = split_args("commit comment \"change ssid\"");
        assert_eq!(a, vec!["commit", "comment", "change ssid"]);
        let b = split_args("load override '/tmp/x y'");
        assert_eq!(b, vec!["load", "override", "/tmp/x y"]);
    }

    #[test]
    fn help_is_contextual() {
        assert!(help_text("show").contains("configuration"));
        assert!(help_text("commit").contains("confirmed"));
        assert!(help_text("").contains("commands"));
    }

    #[test]
    fn raw_termios_keeps_output_newline_translation() {
        let orig: libc::termios = unsafe { std::mem::zeroed() };
        let raw = raw_termios(&orig);
        assert_ne!(raw.c_oflag & libc::OPOST, 0);
        assert_ne!(raw.c_oflag & libc::ONLCR, 0);
        assert_eq!(raw.c_lflag & libc::ECHO, 0);
        assert_eq!(raw.c_lflag & libc::ICANON, 0);
    }

    #[test]
    fn line_editor_supports_cursor_movement_and_delete() {
        let mut ed = LineEditor::default();
        ed.set("show conf");
        assert_eq!(ed.cursor, 9);
        ed.left();
        ed.left();
        assert_eq!(ed.cursor, 7);
        ed.insert('X');
        assert_eq!(ed.text(), "show coXnf");
        ed.right();
        assert_eq!(ed.cursor, 9);
        ed.backspace();
        assert_eq!(ed.text(), "show coXf");
        ed.delete();
        assert_eq!(ed.text(), "show coX");
        ed.home();
        ed.insert('>');
        assert_eq!(ed.text(), ">show coX");
        ed.end();
        ed.backspace();
        assert_eq!(ed.text(), ">show co");
    }

    #[test]
    fn line_editor_supports_word_motion_and_ctrl_w() {
        let mut ed = LineEditor::default();
        ed.set("show configuration now");
        ed.word_left();
        assert_eq!(ed.cursor, 19);
        ed.word_left();
        assert_eq!(ed.cursor, 5);
        ed.word_right();
        assert_eq!(ed.cursor, 18);
        ed.end();
        ed.delete_word_back();
        assert_eq!(ed.text(), "show configuration ");
        ed.set("one two three");
        ed.delete_word_back();
        assert_eq!(ed.text(), "one two ");
    }
}

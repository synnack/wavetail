use serde::Deserialize;
use std::error::Error;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
use wifictl_core::remote::RemoteController;

#[derive(Debug, Deserialize)]
struct LocalConfig {
    api_url: String,
    cert: PathBuf,
    key: PathBuf,
    ca: PathBuf,
    #[serde(default = "default_unit")]
    journal_unit: String,
    #[serde(default)]
    stdin: bool,
}

fn default_unit() -> String { "wifictl-controller".into() }

#[derive(Clone, Debug)]
struct Endpoint {
    host: String,
    port: u16,
    ca: Option<PathBuf>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    facility: String,
}

enum Msg { Line(String), Endpoint(Option<Endpoint>) }

async fn connect(endpoint: &Endpoint) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let tls = if let (Some(cert), Some(key)) = (&endpoint.cert, &endpoint.key) {
        wifictl_core::transport::client_config(cert, key, endpoint.ca.as_deref().unwrap_or(std::path::Path::new("/etc/ssl/certs/ca-certificates.crt")))?
    } else {
        wifictl_core::transport::public_client_config(endpoint.ca.as_deref().unwrap_or(std::path::Path::new("/etc/ssl/certs/ca-certificates.crt")))?
    };
    let connector = TlsConnector::from(tls);
    let tcp = TcpStream::connect((endpoint.host.as_str(), endpoint.port)).await.map_err(|e| e.to_string())?;
    let server = ServerName::try_from(endpoint.host.clone()).map_err(|e| e.to_string())?;
    connector.connect(server, tcp).await.map_err(|e| e.to_string())
}

async fn writer_task(mut rx: tokio::sync::mpsc::Receiver<Msg>) {
    let mut endpoint: Option<Endpoint> = None;
    let mut stream: Option<tokio_rustls::client::TlsStream<TcpStream>> = None;
    while let Some(msg) = rx.recv().await {
        match msg {
            Msg::Endpoint(ep) => { endpoint = ep; stream = None; }
            Msg::Line(line) => {
                let Some(ep) = endpoint.as_ref() else { continue; };
                if stream.is_none() {
                    match connect(ep).await {
                        Ok(s) => stream = Some(s),
                        Err(e) => { eprintln!("wifictl-syslog: connect {}:{}: {e}", ep.host, ep.port); tokio::time::sleep(std::time::Duration::from_secs(2)).await; continue; }
                    }
                }
                if let Some(s) = stream.as_mut() {
                    if s.write_all(line.as_bytes()).await.is_err() || s.write_all(b"\n").await.is_err() || s.flush().await.is_err() {
                        stream = None;
                    }
                }
            }
        }
    }
}

fn spawn_reader(unit: String, stdin: bool, tx: tokio::sync::mpsc::Sender<Msg>, facility: String) {
    std::thread::spawn(move || {
        let lines: Box<dyn Iterator<Item = String>> = if stdin {
            Box::new(BufReader::new(std::io::stdin()).lines().filter_map(|l| l.ok()))
        } else {
            match std::process::Command::new("journalctl").args(["-f", "-o", "json", "--no-pager", "-u", &unit]).stdout(std::process::Stdio::piped()).spawn() {
                Ok(mut child) => {
                    let stdout = child.stdout.take().unwrap();
                    Box::new(BufReader::new(stdout).lines().filter_map(|l| l.ok()))
                }
                Err(e) => { eprintln!("wifictl-syslog: journalctl: {e}"); return; }
            }
        };
        let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "ap".into());
        for line in lines {
            let formatted = wifictl_core::syslog::journal_to_syslog(&line, &host, &facility);
            if tx.blocking_send(Msg::Line(formatted)).is_err() { break; }
        }
    });
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let mut cfg_path = "/etc/wifictl/syslog.toml".to_string();
    if let Some(a) = args.next() {
        if a == "--config" { cfg_path = args.next().ok_or("--config requires path")?; }
        else { cfg_path = a; }
    }
    let cfg: LocalConfig = toml::from_str(&std::fs::read_to_string(&cfg_path)?)?;
    let remote = Arc::new(RemoteController::new(&cfg.api_url, &cfg.cert, &cfg.key, &cfg.ca)?);
    let (tx, rx) = tokio::sync::mpsc::channel::<Msg>(4096);
    tokio::spawn(writer_task(rx));
    let tx_cfg = tx.clone();
    let remote_cfg = remote.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            tick.tick().await;
            let Ok(v) = remote_cfg.json("GET", "/v1/config/active", None).await else { continue; };
            let Some(text) = v.get("config").and_then(|c| c.as_str()) else { continue; };
            let Ok(fleet) = wifictl_core::fleet::parse_kdl(text) else { continue; };
            let ep = fleet.syslog.and_then(|s| if s.enabled && !s.host.is_empty() {
                Some(Endpoint { host: s.host, port: s.port, ca: s.ca.map(PathBuf::from), cert: s.cert.map(PathBuf::from), key: s.key.map(PathBuf::from), facility: s.facility })
            } else { None });
            let _ = tx_cfg.try_send(Msg::Endpoint(ep));
        }
    });
    let facility = "local0".to_string();
    spawn_reader(cfg.journal_unit.clone(), cfg.stdin, tx, facility);
    tokio::signal::ctrl_c().await?;
    Ok(())
}

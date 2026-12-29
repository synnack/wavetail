use serde::Deserialize;
use std::error::Error;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::TcpStream;
use wavetail_core::remote::RemoteController;

#[derive(Debug, Deserialize)]
struct LocalConfig {
    api_url: String,
    cert: PathBuf,
    key: PathBuf,
    ca: PathBuf,
    #[serde(default)]
    journal_unit: Option<String>,
    #[serde(default)]
    journal_units: Vec<String>,
    #[serde(default)]
    stdin: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Endpoint {
    host: String,
    port: u16,
    ca: Option<PathBuf>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    facility: String,
}

enum Msg {
    Journal(String),
    Endpoint(Option<Endpoint>),
}

static DROPPED: AtomicU64 = AtomicU64::new(0);

fn enqueue(tx: &tokio::sync::mpsc::Sender<Msg>, msg: Msg) {
    match tx.try_send(msg) {
        Ok(()) => {}
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            let n = DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 || n % 1000 == 0 {
                eprintln!("wavetail-syslog: queue full, dropped {n} records");
            }
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
    }
}

async fn connect(endpoint: &Endpoint) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
    wavetail_core::syslog::connect_tls(
        &endpoint.host,
        endpoint.port,
        endpoint.ca.as_deref(),
        endpoint.cert.as_deref(),
        endpoint.key.as_deref(),
    )
    .await
}

async fn writer_task(mut rx: tokio::sync::mpsc::Receiver<Msg>) {
    let mut endpoint: Option<Endpoint> = None;
    let mut stream: Option<tokio_rustls::client::TlsStream<TcpStream>> = None;
    let mut retry_after = tokio::time::Instant::now();
    let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "ap".into());
    while let Some(msg) = rx.recv().await {
        match msg {
            Msg::Endpoint(ep) => {
                if ep != endpoint {
                    endpoint = ep;
                    stream = None;
                    retry_after = tokio::time::Instant::now();
                }
            }
            Msg::Journal(raw) => {
                let Some(ep) = endpoint.as_ref() else { continue; };
                if stream.is_none() {
                    if tokio::time::Instant::now() < retry_after {
                        continue;
                    }
                    match connect(ep).await {
                        Ok(s) => stream = Some(s),
                        Err(e) => {
                            eprintln!("wavetail-syslog: connect {}:{}: {e}", ep.host, ep.port);
                            retry_after = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
                            continue;
                        }
                    }
                }
                let line = wavetail_core::syslog::journal_to_syslog(&raw, &host, &ep.facility);
                if let Some(s) = stream.as_mut() {
                    if tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        wavetail_core::syslog::write_line(s, &line),
                    )
                    .await
                    .map(|r| r.is_err())
                    .unwrap_or(true)
                    {
                        stream = None;
                        retry_after = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
                    }
                }
            }
        }
    }
}

fn spawn_reader(units: Vec<String>, stdin: bool, tx: tokio::sync::mpsc::Sender<Msg>) {
    std::thread::spawn(move || {
        if stdin {
            for line in BufReader::new(std::io::stdin()).lines().filter_map(std::result::Result::ok) {
                enqueue(&tx, Msg::Journal(line));
            }
            return;
        }
        loop {
            let mut cmd = std::process::Command::new("journalctl");
            cmd.args(["-f", "-o", "json", "--no-pager"]);
            for unit in &units {
                cmd.args(["-u", unit]);
            }
            cmd.stdout(std::process::Stdio::piped());
            match cmd.spawn() {
                Ok(mut child) => {
                    if let Some(stdout) = child.stdout.take() {
                        for line in BufReader::new(stdout).lines().filter_map(std::result::Result::ok) {
                            enqueue(&tx, Msg::Journal(line));
                        }
                    }
                    let _ = child.wait();
                }
                Err(e) => eprintln!("wavetail-syslog: journalctl: {e}"),
            }
            if tx.is_closed() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
    });
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let mut cfg_path = "/etc/wavetail/syslog.toml".to_string();
    if let Some(a) = args.next() {
        if a == "--config" {
            cfg_path = args.next().ok_or("--config requires path")?;
        } else {
            cfg_path = a;
        }
    }
    let cfg: LocalConfig = toml::from_str(&std::fs::read_to_string(&cfg_path)?)?;
    let remote = Arc::new(RemoteController::new(&cfg.api_url, &cfg.cert, &cfg.key, &cfg.ca)?);
    let (tx, rx) = tokio::sync::mpsc::channel::<Msg>(4096);
    tokio::spawn(writer_task(rx));
    let tx_cfg = tx.clone();
    let remote_cfg = remote.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        let mut last_ep: Option<Option<Endpoint>> = None;
        loop {
            tick.tick().await;
            let Ok(v) = remote_cfg.json("GET", "/v1/config/active", None).await else { continue; };
            let Some(text) = v.get("config").and_then(|c| c.as_str()) else { continue; };
            let Ok(fleet) = wavetail_core::fleet::parse_kdl(text) else { continue; };
            let ep = fleet.syslog.and_then(|s| {
                if s.enabled && !s.host.is_empty() {
                    Some(Endpoint {
                        host: s.host,
                        port: s.port,
                        ca: s.ca.map(PathBuf::from),
                        cert: s.cert.map(PathBuf::from),
                        key: s.key.map(PathBuf::from),
                        facility: s.facility,
                    })
                } else {
                    None
                }
            });
            if last_ep.as_ref() != Some(&ep) {
                last_ep = Some(ep.clone());
                enqueue(&tx_cfg, Msg::Endpoint(ep));
            }
        }
    });
    let mut units = cfg.journal_units.clone();
    if units.is_empty() {
        if let Some(u) = cfg.journal_unit {
            if !u.is_empty() {
                units.push(u);
            }
        }
    }
    spawn_reader(units, cfg.stdin, tx);
    tokio::signal::ctrl_c().await?;
    Ok(())
}

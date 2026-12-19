use serde::Deserialize;
use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use wifictl_core::transport;
use wifictl_core::StateStore;

#[derive(Debug, Deserialize)]
struct Config {
    controller_id: String,
    listen: String,
    api_listen: String,
    peer: String,
    peer_name: String,
    cert: PathBuf,
    key: PathBuf,
    ca: PathBuf,
    clickhouse_url: Option<String>,
    state_flush_ms: Option<u64>,
}

fn load_config(path: &str) -> Result<Config, Box<dyn Error>> {
    let text = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&text)?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let config_path = match args.next() {
        Some(flag) if flag == "--config" => args
            .next()
            .ok_or("--config requires a path")?,
        Some(path) => path,
        None => "/etc/wifictl/controller.toml".to_string(),
    };
    let cfg = load_config(&config_path)?;

    let listen: SocketAddr = cfg.listen.parse()?;
    let api_listen: SocketAddr = cfg.api_listen.parse()?;
    let store = Arc::new(StateStore::new(cfg.controller_id));
    let server_cfg = transport::server_config(&cfg.cert, &cfg.key, &cfg.ca)?;
    let client_cfg = transport::client_config(&cfg.cert, &cfg.key, &cfg.ca)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let connector = TlsConnector::from(client_cfg);

    let api_acceptor = TlsAcceptor::from(transport::server_config(&cfg.cert, &cfg.key, &cfg.ca)?);

    let server_store = store.clone();
    tokio::spawn(async move {
        if let Err(e) = transport::run_peer_server(listen, acceptor, server_store).await {
            eprintln!("peer server error: {e}");
        }
    });
    let api_store = store.clone();
    tokio::spawn(async move {
        if let Err(e) = wifictl_core::api::run_api_server(api_listen, api_acceptor, api_store).await {
            eprintln!("api server error: {e}");
        }
    });
    let expire_store = store.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            tick.tick().await;
            expire_store.expire(wifictl_core::now_ms());
        }
    });

    if let Some(url) = cfg.clickhouse_url.clone() {
        match wifictl_core::persist::load_state(&url, &store).await {
            Ok(n) => eprintln!("loaded {n} state records from ClickHouse"),
            Err(e) => eprintln!("state load error: {e}"),
        }
        let flush_ms = cfg.state_flush_ms.unwrap_or(1000);
        let flush_store = store.clone();
        tokio::spawn(wifictl_core::persist::persistence_loop(url, flush_store, flush_ms));
    }

    let peer_task = tokio::spawn({
        let peer = cfg.peer.clone();
        let peer_name = cfg.peer_name.clone();
        let store = store.clone();
        async move {
            if let Err(e) = transport::run_peer_client(&peer, &peer_name, connector, store).await {
                eprintln!("peer client error: {e}");
            }
        }
    });

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = term.recv() => {},
        _ = peer_task => {},
    }
    if let Some(url) = cfg.clickhouse_url.as_deref() {
        if let Err(e) = wifictl_core::persist::flush_state(url, &store).await {
            eprintln!("final state flush error: {e}");
        }
    }
    Ok(())
}

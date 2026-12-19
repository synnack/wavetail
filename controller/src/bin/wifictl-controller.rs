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

    transport::run_peer_client(&cfg.peer, &cfg.peer_name, connector, store).await?;
    Ok(())
}

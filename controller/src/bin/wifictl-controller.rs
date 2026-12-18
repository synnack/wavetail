use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use wifictl_core::transport;
use wifictl_core::StateStore;

fn env(name: &str) -> Result<String, Box<dyn Error>> {
    std::env::var(name).map_err(|_| format!("missing env {name}").into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let controller_id = env("WIFICTL_CONTROLLER_ID")?;
    let listen: SocketAddr = env("WIFICTL_LISTEN")?.parse()?;
    let peer: SocketAddr = env("WIFICTL_PEER")?.parse()?;
    let peer_name = env("WIFICTL_PEER_NAME")?;
    let cert = PathBuf::from(env("WIFICTL_CERT")?);
    let key = PathBuf::from(env("WIFICTL_KEY")?);
    let ca = PathBuf::from(env("WIFICTL_CA")?);

    let store = Arc::new(StateStore::new(controller_id));
    let server_cfg = transport::server_config(&cert, &key, &ca)?;
    let client_cfg = transport::client_config(&cert, &key, &ca)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let connector = TlsConnector::from(client_cfg);

    let server_store = store.clone();
    tokio::spawn(async move {
        if let Err(e) = transport::run_peer_server(listen, acceptor, server_store).await {
            eprintln!("peer server error: {e}");
        }
    });

    transport::run_peer_client(peer, &peer_name, connector, store).await?;
    Ok(())
}

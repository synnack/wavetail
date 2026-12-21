use serde::Deserialize;
use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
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
    fleet_path: Option<String>,
    clickhouse_url: Option<String>,
    state_flush_ms: Option<u64>,
    expire_interval_s: Option<u64>,
    binding_max_age_s: Option<u64>,
    radius_listen: Option<String>,
    radius_acct_listen: Option<String>,
    radius_radsec_listen: Option<String>,
    radius_upstream: Option<String>,
    radius_acct_upstream: Option<String>,
    radius_ap_secret: Option<String>,
    radius_upstream_secret: Option<String>,
    radius_timeout_ms: Option<u64>,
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
    let fleet_path = cfg.fleet_path.clone().unwrap_or_else(|| "/etc/wifictl/fleet.toml".to_string());

    let listen: SocketAddr = cfg.listen.parse()?;
    let api_listen: SocketAddr = cfg.api_listen.parse()?;
    let store = Arc::new(StateStore::new(cfg.controller_id));
    let server_cfg = transport::server_config(&cfg.cert, &cfg.key, &cfg.ca)?;
    let client_cfg = transport::client_config(&cfg.cert, &cfg.key, &cfg.ca)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let connector = TlsConnector::from(client_cfg);

    let api_acceptor = TlsAcceptor::from(transport::server_config(&cfg.cert, &cfg.key, &cfg.ca)?);

    let joined = Arc::new(AtomicBool::new(false));
    let server_store = store.clone();
    let server_joined = joined.clone();
    tokio::spawn(async move {
        if let Err(e) = transport::run_peer_server(listen, acceptor, server_store, server_joined).await {
            eprintln!("peer server error: {e}");
        }
    });
    let api_store = store.clone();
    let fleet_path_for_api = fleet_path.clone();
    tokio::spawn(async move {
        let lan_ip_for_api = wifictl_core::tunnel_state::discover_lan_ip()
            .unwrap_or_else(|| "10.255.5.44".to_string());
        if let Err(e) = wifictl_core::api::run_api_server(api_listen, api_acceptor, api_store, fleet_path_for_api, lan_ip_for_api).await {
            eprintln!("api server error: {e}");
        }
    });
    let expire_store = store.clone();
    let expire_interval = std::time::Duration::from_secs(cfg.expire_interval_s.unwrap_or(30).max(1));
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(expire_interval);
        loop {
            tick.tick().await;
            expire_store.expire(wifictl_core::now_ms());
            let _ = wifictl_core::binding::expire_stale(
                std::time::Duration::from_secs(cfg.binding_max_age_s.unwrap_or(1800)),
            );
            // Learn MAC->IP bindings from the kernel's vxlan100 neighbor
            // table: the controller is the L3 endpoint that sees client ARP
            // through the tunnels, so its neigh table is the authoritative
            // source. This populates the user table (client keyed by MAC)
            // without the AP guessing. Runs with the expire cadence.
            wifictl_core::binding::sync_neigh_bindings(&expire_store).await;
        }
    });

    if let (Some(upstream), Some(ap_secret), Some(upstream_secret)) = (
        cfg.radius_upstream.clone(),
        cfg.radius_ap_secret.clone(),
        cfg.radius_upstream_secret.clone(),
    ) {
        let acct_upstream = cfg
            .radius_acct_upstream
            .clone()
            .unwrap_or_else(|| {
                let mut addr: SocketAddr = upstream.parse().unwrap_or_else(|_| "127.0.0.1:1812".parse().unwrap());
                addr.set_port(addr.port().saturating_add(1));
                addr.to_string()
            });
        let proxy = wifictl_core::radius_proxy::RadiusProxy {
            upstream: upstream.parse()?,
            acct_upstream: acct_upstream.parse()?,
            ap_secret: Arc::new(ap_secret.into_bytes()),
            upstream_secret: Arc::new(upstream_secret.into_bytes()),
            store: store.clone(),
            timeout: std::time::Duration::from_millis(cfg.radius_timeout_ms.unwrap_or(5000)),
        };
        if let Some(listen) = cfg.radius_listen.clone() {
            let addr: SocketAddr = listen.parse()?;
            let proxy = proxy.clone();
            tokio::spawn(async move {
                if let Err(e) = wifictl_core::radius_proxy::run_udp_proxy(addr, proxy).await {
                    eprintln!("radius udp proxy error: {e}");
                }
            });
        }
        if let Some(listen) = cfg.radius_acct_listen.clone() {
            let addr: SocketAddr = listen.parse()?;
            let proxy = proxy.clone();
            tokio::spawn(async move {
                if let Err(e) = wifictl_core::radius_proxy::run_udp_proxy(addr, proxy).await {
                    eprintln!("radius acct udp proxy error: {e}");
                }
            });
        }
        if let Some(listen) = cfg.radius_radsec_listen.clone() {
            let addr: SocketAddr = listen.parse()?;
            let acceptor = TlsAcceptor::from(transport::server_config(&cfg.cert, &cfg.key, &cfg.ca)?);
            let proxy = proxy.clone();
            tokio::spawn(async move {
                if let Err(e) = wifictl_core::radius_proxy::run_radsec_proxy(addr, acceptor, proxy).await {
                    eprintln!("radius radsec proxy error: {e}");
                }
            });
        }
    }

    if let Some(url) = cfg.clickhouse_url.clone() {
        match wifictl_core::persist::load_state(&url, &store).await {
            Ok(n) => {
                let requeued = store.requeue_all();
                eprintln!("loaded {n} state records from ClickHouse; requeued {requeued} for peer push");
            }
            Err(e) => eprintln!("state load error: {e}"),
        }
        let flush_ms = cfg.state_flush_ms.unwrap_or(1000);
        let flush_store = store.clone();
        tokio::spawn(wifictl_core::persist::persistence_loop(url, flush_store, flush_ms));

        // Load fleet after state so ap_info (hardware facts) is available
        // for profile resolution
        if !fleet_path.is_empty() {
            match wifictl_core::fleet::load_fleet(&fleet_path, &store).await {
                Ok(n) => eprintln!("fleet: loaded {n} APs from {fleet_path}"),
                Err(e) => eprintln!("fleet load error: {e}"),
            }
        }

    } else {
        // No ClickHouse — still load fleet for AP identity/policy
        if !fleet_path.is_empty() {
            match wifictl_core::fleet::load_fleet(&fleet_path, &store).await {
                Ok(n) => eprintln!("fleet: loaded {n} APs from {fleet_path} (no ClickHouse, profiles unresolved)"),
                Err(e) => eprintln!("fleet load error: {e}"),
            }
        }
    }

    let peer_task = tokio::spawn({
        let peer = cfg.peer.clone();
        let peer_name = cfg.peer_name.clone();
        let store = store.clone();
        let joined = joined.clone();
        async move {
            if let Err(e) = transport::run_peer_client(&peer, &peer_name, connector, store, joined).await {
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

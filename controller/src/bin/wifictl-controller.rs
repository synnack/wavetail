use serde::Deserialize;
use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use wifictl_core::transport;
use wifictl_core::StateStore;

#[derive(Debug, Deserialize)]
struct Config {
    controller_id: String,
    controllers: Option<Vec<String>>,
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
    git_dir: Option<PathBuf>,
    git_mode: Option<String>,
    git_remote: Option<String>,
    git_branch: Option<String>,
    git_push: Option<bool>,
    git_poll_s: Option<u64>,
}

fn load_config(path: &str) -> Result<Config, Box<dyn Error>> {
    let text = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&text)?)
}

fn check_uplink_health() -> bool {
    let carrier = std::fs::read_to_string("/sys/class/net/eth0/carrier")
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
    if !carrier {
        return false;
    }
    let v4 = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    if let Some(gw) = wifictl_core::ha::parse_default_gateway_v4(&v4) {
        let ok = std::process::Command::new("ping")
            .args(["-4", "-c", "1", "-W", "1", "-I", "eth0", &gw.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        return wifictl_core::ha::evaluate_uplink_health(carrier, true, ok);
    }
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    if let Some(gw) = wifictl_core::ha::parse_default_gateway_v6(&v6) {
        let ip6 = std::net::Ipv6Addr::from(gw).to_string();
        let ok = std::process::Command::new("ping")
            .args(["-6", "-c", "1", "-W", "1", "-I", "eth0", &ip6])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        return wifictl_core::ha::evaluate_uplink_health(carrier, true, ok);
    }
    false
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
    wifictl_core::telemetry::set_clickhouse_url(cfg.clickhouse_url.clone());
    let fleet_path = cfg.fleet_path.clone().unwrap_or_else(|| "/etc/wifictl/fleet.kdl".to_string());

    let listen: SocketAddr = cfg.listen.parse()?;
    let api_listen: SocketAddr = cfg.api_listen.parse()?;
    let store = Arc::new(StateStore::new(cfg.controller_id.clone()));
    let controllers = cfg
        .controllers
        .clone()
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| vec![cfg.controller_id.clone()]);
    store.set_local(
        wifictl_core::StateKey::UserField { client: "ha".into(), field: "controllers".into() },
        serde_json::json!(controllers),
        None,
    );
    if let Some(local_ip) = wifictl_core::tunnel_state::discover_lan_ip() {
        store.set_local(
            wifictl_core::StateKey::UserField {
                client: format!("controller:{}", cfg.controller_id),
                field: "local_ip".into(),
            },
            serde_json::json!(local_ip),
            None,
        );
    }
    let git_mode = wifictl_core::config::GitMode::parse(cfg.git_mode.as_deref().unwrap_or("local"))?;
    let git_cfg = wifictl_core::config::GitConfig {
        dir: cfg.git_dir.clone(),
        mode: git_mode,
        remote: cfg.git_remote.clone(),
        branch: cfg.git_branch.clone().unwrap_or_else(|| "main".to_string()),
        push: cfg.git_push.unwrap_or(cfg.git_remote.is_some()),
        poll_s: cfg.git_poll_s.unwrap_or(30),
    };
    let config = Arc::new(wifictl_core::config::ConfigManager::new(
        store.clone(),
        PathBuf::from(&fleet_path),
        git_cfg,
    ));
    wifictl_core::dataplane::spawn(store.clone());
    wifictl_core::proxy_io::spawn(store.clone(), cfg.controller_id.clone(), 200_000);
    {
        let uplink_store = store.clone();
        let cid = cfg.controller_id.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            let mut consecutive_fail = 0u32;
            let mut healthy = true;
            loop {
                tick.tick().await;
                let ok = tokio::task::spawn_blocking(check_uplink_health)
                    .await
                    .unwrap_or(false);
                if ok {
                    consecutive_fail = 0;
                    healthy = true;
                } else {
                    consecutive_fail = consecutive_fail.saturating_add(1);
                    if consecutive_fail >= 3 {
                        healthy = false;
                    }
                }
                let key = wifictl_core::StateKey::UserField {
                    client: format!("controller:{cid}"),
                    field: "uplink".into(),
                };
                if uplink_store.get(&key, wifictl_core::now_ms()) != Some(serde_json::json!(healthy)) {
                    uplink_store.set_local(key, serde_json::json!(healthy), None);
                }
            }
        });
    }
    // Startup: re-enable any BFD peers a previous graceful shutdown left in
    // the runtime config (shutdown writes "peer X shutdown", which bfdd
    // keeps until explicitly cleared or frr restarts with saved config).
    {
        let lan_ip = wifictl_core::tunnel_state::discover_lan_ip().unwrap_or_default();
        for ap_ip in wifictl_core::tunnel_state::known_ap_endpoints(&store).await {
            if ap_ip == lan_ip { continue; }
            let script = format!("conf t\nbfd\n peer {ap_ip}\n no shutdown\nend\n");
            let _ = std::process::Command::new("vtysh")
                .args(["-c", &script])
                .status();
        }
    }
    let server_cfg = transport::server_config(&cfg.cert, &cfg.key, &cfg.ca)?;
    let client_cfg = transport::client_config(&cfg.cert, &cfg.key, &cfg.ca)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let connector = TlsConnector::from(client_cfg);

    let api_acceptor = TlsAcceptor::from(transport::api_server_config(&cfg.cert, &cfg.key, &cfg.ca)?);

    let joined = Arc::new(AtomicBool::new(false));
    let server_store = store.clone();
    let server_joined = joined.clone();
    tokio::spawn(async move {
        if let Err(e) = transport::run_peer_server(listen, acceptor, server_store, server_joined).await {
            eprintln!("peer server error: {e}");
        }
    });
    let api_store = store.clone();
    let api_config = config.clone();
    tokio::spawn(async move {
        let lan_ip_for_api = wifictl_core::tunnel_state::discover_lan_ip()
            .unwrap_or_default();
        if let Err(e) = wifictl_core::api::run_api_server(api_listen, api_acceptor, api_store, api_config, lan_ip_for_api).await {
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
            // Fully withdraw clients that have shown no activity for 15
            // minutes: bindings, TK, identity, sessions and PMKs all go, so
            // gone clients disappear from every table instead of lingering.
            expire_store.expire_stale_clients(wifictl_core::now_ms(), wifictl_core::CLIENT_STALE_MS);
            // Learn MAC->IP bindings from the kernel's vxlan100 neighbor
            // table: the controller is the L3 endpoint that sees client ARP
            // through the tunnels, so its neigh table is the authoritative
            // source. Runs with the expire cadence.
            wifictl_core::bindings::sync_neigh_bindings(&expire_store).await;
        }
    });
    {
        let evpn_store = store.clone();
        let evpn_local = cfg.controller_id.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            let mut last_seq = u64::MAX;
            let mut last_sync = std::time::Instant::now()
                - std::time::Duration::from_secs(60);
            loop {
                tick.tick().await;
                let seq = evpn_store.client_mutation_seq();
                // React immediately to ownership/health changes; otherwise
                // only heal kernel/FRR state every 30s.
                if seq == last_seq
                    && last_sync.elapsed() < std::time::Duration::from_secs(30)
                {
                    continue;
                }
                last_seq = seq;
                last_sync = std::time::Instant::now();
                let s = evpn_store.clone();
                let local = evpn_local.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    wifictl_core::evpn::sync(&s, &local);
                }).await;
            }
        });
    }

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
        // Controller-keyed enterprise BSSes: the controller is also the NAS.
        // Same upstream secret as the proxy's upstream hop.
        let relay_cfg = wifictl_core::eap_relay::EapRelayConfig {
            upstream: proxy.upstream,
            acct_upstream: proxy.acct_upstream,
            secret: proxy.upstream_secret.clone(),
            nas_identifier: format!("wifictl-{}", cfg.controller_id),
            timeout: proxy.timeout,
        };
        wifictl_core::eap_relay::init(relay_cfg);
        wifictl_core::eap_relay::warm_up();
        wifictl_core::eap_relay::spawn_accounting(store.clone());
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

    } else {
        eprintln!("no ClickHouse configured; active config comes from peer/state");
    }

    // Start from the synced active config if present; otherwise bootstrap from
    // the local fleet.kdl once. The file is rendered from active state after
    // that, never read as authority on every start.
    match config.startup() {
        Ok(Some(_)) => eprintln!("config: active configuration loaded"),
        Ok(None) => eprintln!("config: no active configuration yet"),
        Err(e) => eprintln!("config startup error: {e}"),
    }

    // Reconcile tunnels once at startup: dataplane::spawn() attaches split0
    // before the active fleet config is loaded, so the per-VLAN state must be
    // re-applied here even when the active config did not change.
    let tunnel_reconciled = Arc::new(AtomicBool::new(false));
    let lan_ip = wifictl_core::tunnel_state::discover_lan_ip().unwrap_or_default();
    if let Err(e) = wifictl_core::tunnel_state::reconcile(&store, &lan_ip).await {
        eprintln!("startup tunnel reconcile failed: {e}");
    } else {
        tunnel_reconciled.store(true, Ordering::Relaxed);
    }

    // Background config reconciler: applies peer updates, writes/commits the
    // rendered fleet.kdl, handles commit-confirmed expiry, and optionally
    // polls an upstream git branch.
    let tick_config = config.clone();
    let tick_store = store.clone();
    let tick_reconciled = tunnel_reconciled.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(500));
        loop {
            tick.tick().await;
            match tick_config.tick() {
                Ok(res) => {
                    let need_tunnel = res.active_changed
                        || !tick_reconciled.load(Ordering::Relaxed);
                    if need_tunnel {
                        let lan_ip = wifictl_core::tunnel_state::discover_lan_ip().unwrap_or_default();
                        match wifictl_core::tunnel_state::reconcile(&tick_store, &lan_ip).await {
                            Ok(()) => tick_reconciled.store(true, Ordering::Relaxed),
                            Err(e) => eprintln!("tunnel reconcile failed: {e}"),
                        }
                    }
                }
                Err(e) => eprintln!("config tick error: {e}"),
            }
        }
    });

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
    // Graceful shutdown, ordered so clients never see a unanswered ARP/ND
    // and the peer owns everything before we stop forwarding:
    //
    //   1. Mark ourselves unhealthy (uplink=false in the store). The peer's
    //      proxy engine and EVPN planner pick this up on their 500ms/2s sync
    //      loops: its proxy starts answering wired-side for our clients
    //      (ForwardVia) while our Type-2 routes are still up — the transfer
    //      is make-before-break.
    //   2. Give the peer a moment to sync + take over, while our proxy keeps
    //      answering and tunnels keep forwarding.
    //   3. AdminDown our BFD sessions (vtysh) so the peer's plan moves
    //      attachment to itself and originates its own Type-2 routes; ours
    //      withdraw on the next evpn::sync.
    //   4. Final flush of state to ClickHouse, then exit. Tunnels stay up in
    //      the kernel until process exit/reboot — no explicit teardown, the
    //      peer already owns everything.
    let my_id = cfg.controller_id.clone();
    let key = wifictl_core::StateKey::UserField {
        client: format!("controller:{my_id}"),
        field: "uplink".into(),
    };
    store.set_local(key, serde_json::json!(false), None);
    // Peer sync loops run at 500ms (proxy) and 2s (evpn reactive); wait long
    // enough for both to observe the flip and for the peer to install
    // redirects, but short enough that shutdown stays snappy.
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    {
        let lan_ip = wifictl_core::tunnel_state::discover_lan_ip().unwrap_or_default();
        for ap_ip in wifictl_core::tunnel_state::known_ap_endpoints(&store).await {
            if ap_ip == lan_ip { continue; }
            // vtysh executes one config session per -c; commands must be
            // newline-separated within a single -c string.
            let script = format!("conf t\nbfd\n peer {ap_ip}\n shutdown\nend\n");
            let _ = std::process::Command::new("vtysh")
                .args(["-c", &script])
                .status();
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    if let Some(url) = cfg.clickhouse_url.as_deref() {
        if let Err(e) = wifictl_core::persist::flush_state(url, &store).await {
            eprintln!("final state flush error: {e}");
        }
    }
    Ok(())
}

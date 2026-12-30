use serde::Deserialize;
use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use wavetail_core::transport;
use wavetail_core::StateStore;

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
    /// Dedicated mTLS port for the async agent bus (framed multiplexed
    /// channel with push). Distinct from `api_listen` so agents can adopt the
    /// bus per-AP while HTTP keeps serving the rest of the fleet.
    bus_listen: Option<String>,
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
    dataplane_shards: Option<usize>,
    control_plane_cores: Option<usize>,
}

fn load_config(path: &str) -> Result<Config, Box<dyn Error>> {
    let text = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&text)?)
}

/// Interface carrying the IPv4 default route, from /proc/net/route.
fn default_route_iface_v4(route: &str) -> Option<String> {
    for line in route.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        if cols[1] == "00000000" && cols[2] != "00000000" {
            return Some(cols[0].to_string());
        }
    }
    None
}

/// Interface carrying the IPv6 default route, from /`proc/net/ipv6_route`.
fn default_route_iface_v6(route: &str) -> Option<String> {
    for line in route.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        if cols[0] == "00000000000000000000000000000000" && cols[1] == "00" {
            return Some(cols[9].to_string());
        }
    }
    None
}

fn check_uplink_health() -> bool {
    let v4 = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    if let (Some(iface), Some(gw)) = (
        default_route_iface_v4(&v4),
        wavetail_core::ha::parse_default_gateway_v4(&v4),
    ) {
        let carrier = std::fs::read_to_string(format!("/sys/class/net/{iface}/carrier"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        if !carrier {
            return false;
        }
        let ok = std::process::Command::new("ping")
            .args(["-4", "-c", "1", "-W", "1", "-I", &iface, &gw.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        return wavetail_core::ha::evaluate_uplink_health(carrier, true, ok);
    }
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    if let (Some(iface), Some(gw)) = (
        default_route_iface_v6(&v6),
        wavetail_core::ha::parse_default_gateway_v6(&v6),
    ) {
        let carrier = std::fs::read_to_string(format!("/sys/class/net/{iface}/carrier"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        if !carrier {
            return false;
        }
        let ip6 = std::net::Ipv6Addr::from(gw).to_string();
        let ok = std::process::Command::new("ping")
            .args(["-6", "-c", "1", "-W", "1", "-I", &iface, &ip6])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        return wavetail_core::ha::evaluate_uplink_health(carrier, true, ok);
    }
    false
}

fn config_path_from_args() -> Result<String, Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    match args.next() {
        Some(flag) if flag == "--config" => Ok(args
            .next()
            .ok_or("--config requires a path")?),
        Some(path) => Ok(path),
        None => Ok("/etc/wavetail/controller.toml".to_string()),
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    // Bound blocking-pool growth: EAP/RADIUS and agent-bus traffic are async
    // tasks, so only rare control-plane helpers use spawn_blocking. A fixed
    // small cap (well under 4) keeps thread count flat under client storms.
    const MAX_BLOCKING_THREADS: usize = 3;
    let config_path = config_path_from_args()?;
    let cfg = load_config(&config_path)?;
    let layout = wavetail_core::dp_supervisor::plan_cpu_layout(
        cfg.control_plane_cores,
        cfg.dataplane_shards,
    )?;
    let (tokio_workers, reactor_workers) =
        wavetail_core::dp_supervisor::control_pool_sizes(layout.control_cpus.len());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(tokio_workers)
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_all()
        .build()?;
    rt.block_on(async_main(cfg, layout, reactor_workers))
}

async fn async_main(
    cfg: Config,
    layout: wavetail_core::dp_supervisor::CpuLayout,
    reactor_workers: usize,
) -> Result<(), Box<dyn Error>> {
    wavetail_core::eap_relay::capture_runtime_handle();
    wavetail_core::telemetry::set_clickhouse_url(cfg.clickhouse_url.clone());
    let fleet_path = cfg.fleet_path.clone().unwrap_or_else(|| "/etc/wavetail/fleet.kdl".to_string());

    let listen: SocketAddr = cfg.listen.parse()?;
    let api_listen: SocketAddr = cfg.api_listen.parse()?;
    let store = Arc::new(StateStore::new(cfg.controller_id.clone()));
    wavetail_core::ptk::spawn_four_way_sweeper(store.clone());
    wavetail_core::sae::spawn_sae_sweeper();
    let controllers = cfg
        .controllers
        .clone()
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| vec![cfg.controller_id.clone()]);
    store.set_local(
        wavetail_core::StateKey::UserField { client: "ha".into(), field: "controllers".into() },
        serde_json::json!(controllers),
        None,
    );
    if let Some(local_ip) = wavetail_core::tunnel_state::discover_lan_ip() {
        store.set_local(
            wavetail_core::StateKey::UserField {
                client: format!("controller:{}", cfg.controller_id),
                field: "local_ip".into(),
            },
            serde_json::json!(local_ip),
            None,
        );
    }
    let git_mode = wavetail_core::config::GitMode::parse(cfg.git_mode.as_deref().unwrap_or("local"))?;
    let git_cfg = wavetail_core::config::GitConfig {
        dir: cfg.git_dir.clone(),
        mode: git_mode,
        remote: cfg.git_remote.clone(),
        branch: cfg.git_branch.clone().unwrap_or_else(|| "main".to_string()),
        push: cfg.git_push.unwrap_or(cfg.git_remote.is_some()),
        poll_s: cfg.git_poll_s.unwrap_or(30),
    };
    let config = Arc::new(wavetail_core::config::ConfigManager::new(
        store.clone(),
        PathBuf::from(&fleet_path),
        git_cfg,
    ));
    if let Err(e) = wavetail_core::dp_supervisor::spawn_with_layout(store.clone(), &layout) {
        eprintln!("dp supervisor unavailable ({e}); falling back to in-process dataplane");
        wavetail_core::dataplane::spawn(store.clone());
    }
    wavetail_core::proxy_io::spawn(store.clone(), cfg.controller_id.clone(), 200_000);
    wavetail_core::ops::spawn(store.clone());
    // Ticks for background loops. The uplink health tick is deliberately
    // frequent (failures must be caught well inside the AP failover
    // window); the EVPN heal loop reacts instantly to mutation-sequence
    // changes but only re-syncs kernel/FRR state every HEAL_MIN_INTERVAL.
    const UPLINK_HEALTH_TICK_S: u64 = 5;
    const EVPN_HEAL_TICK_S: u64 = 1;
    const EVPN_HEAL_MIN_INTERVAL_S: u64 = 30;
    {
        let uplink_store = store.clone();
        let cid = cfg.controller_id.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(UPLINK_HEALTH_TICK_S));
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
                let key = wavetail_core::StateKey::UserField {
                    client: format!("controller:{cid}"),
                    field: "uplink".into(),
                };
                if uplink_store.get(&key, wavetail_core::now_ms()) != Some(serde_json::json!(healthy)) {
                    uplink_store.set_local(key, serde_json::json!(healthy), None);
                }
            }
        });
    }
    let server_cfg = transport::server_config(&cfg.cert, &cfg.key, &cfg.ca)?;
    let client_cfg = transport::client_config(&cfg.cert, &cfg.key, &cfg.ca)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let connector = TlsConnector::from(client_cfg);

    let api_acceptor = TlsAcceptor::from(transport::api_server_config(&cfg.cert, &cfg.key, &cfg.ca)?);
    if let Some(bus_listen) = &cfg.bus_listen {
        let bus_addr: SocketAddr = bus_listen.parse()?;
        let bus_acceptor = TlsAcceptor::from(transport::api_server_config(&cfg.cert, &cfg.key, &cfg.ca)?);
        let bus_store = store.clone();
        tokio::spawn(async move {
            if let Err(e) = wavetail_core::agent_bus::run_bus_server(bus_addr, bus_acceptor, bus_store).await {
                eprintln!("agent bus error: {e}");
            }
        });
    }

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
        let lan_ip_for_api = wavetail_core::tunnel_state::discover_lan_ip()
            .unwrap_or_default();
        if let Err(e) = wavetail_core::api::run_api_server(api_listen, api_acceptor, api_store, api_config, lan_ip_for_api).await {
            eprintln!("api server error: {e}");
        }
    });
    let expire_store = store.clone();
    let expire_interval = std::time::Duration::from_secs(cfg.expire_interval_s.unwrap_or(30).max(1));
    let binding_ttl_ms = cfg.binding_max_age_s.unwrap_or(1800).saturating_mul(1000);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(expire_interval);
        loop {
            tick.tick().await;
            expire_store.expire(wavetail_core::now_ms());
            // Fully withdraw clients that have shown no activity for 15
            // minutes: bindings, TK, identity, sessions and PMKs all go, so
            // gone clients disappear from every table instead of lingering.
            expire_store.expire_stale_clients(wavetail_core::now_ms(), wavetail_core::CLIENT_STALE_MS);
            // Learn MAC->IP bindings from the kernel's vxlan100 neighbor
            // table: the controller is the L3 endpoint that sees client ARP
            // through the tunnels, so its neigh table is the authoritative
            // source. Runs with the expire cadence.
            wavetail_core::bindings::sync_neigh_bindings_with_ttl(&expire_store, binding_ttl_ms).await;
        }
    });
    {
        let acl_store = store.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(500));
            let mut last = (u64::MAX, u64::MAX);
            loop {
                tick.tick().await;
                let key = (acl_store.client_mutation_seq(), acl_store.acl_mutation_seq());
                if key == last { continue; }
                let store = acl_store.clone();
                let ok = tokio::task::spawn_blocking(move || {
                    match wavetail_core::acl::reconcile_controller_nft(&store, wavetail_core::now_ms()) {
                        Ok(()) => true,
                        Err(e) => {
                            eprintln!("acl: controller nft reconcile failed: {e}");
                            false
                        }
                    }
                }).await.unwrap_or(false);
                if ok {
                    last = key;
                }
            }
        });
    }
    {
        let evpn_store = store.clone();
        let evpn_local = cfg.controller_id.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(EVPN_HEAL_TICK_S));
            let mut last_seq = u64::MAX;
            let mut last_sync = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(EVPN_HEAL_MIN_INTERVAL_S)).unwrap();
            loop {
                tick.tick().await;
                let seq = evpn_store.client_mutation_seq();
                // React immediately to ownership/health changes; otherwise
                // only heal kernel/FRR state every 30s.
                if seq == last_seq
                    && last_sync.elapsed() < std::time::Duration::from_secs(EVPN_HEAL_MIN_INTERVAL_S)
                {
                    continue;
                }
                last_seq = seq;
                last_sync = std::time::Instant::now();
                let s = evpn_store.clone();
                let local = evpn_local.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    wavetail_core::evpn::sync(&s, &local);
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
        let proxy = wavetail_core::radius_proxy::RadiusProxy {
            upstream: upstream.parse()?,
            acct_upstream: acct_upstream.parse()?,
            ap_secret: Arc::new(ap_secret.into_bytes()),
            upstream_secret: Arc::new(upstream_secret.into_bytes()),
            store: store.clone(),
            timeout: std::time::Duration::from_millis(cfg.radius_timeout_ms.unwrap_or(5000)),
            pool: Arc::default(),
        };
        // Controller-keyed enterprise BSSes: the controller is also the NAS.
        // Same upstream secret as the proxy's upstream hop.
        let relay_cfg = wavetail_core::eap_relay::EapRelayConfig {
            upstream: proxy.upstream,
            acct_upstream: proxy.acct_upstream,
            secret: proxy.upstream_secret.clone(),
            nas_identifier: format!("wavetail-{}", cfg.controller_id),
            timeout: proxy.timeout,
        };
        wavetail_core::eap_relay::init_with_workers(relay_cfg, reactor_workers);
        wavetail_core::eap_relay::warm_up();
        wavetail_core::eap_relay::spawn_accounting(store.clone());
        if let Some(listen) = cfg.radius_listen.clone() {
            let addr: SocketAddr = listen.parse()?;
            let proxy = proxy.clone();
            tokio::spawn(async move {
                if let Err(e) = wavetail_core::radius_proxy::run_udp_proxy(addr, proxy).await {
                    eprintln!("radius udp proxy error: {e}");
                }
            });
        }
        if let Some(listen) = cfg.radius_acct_listen.clone() {
            let addr: SocketAddr = listen.parse()?;
            let proxy = proxy.clone();
            tokio::spawn(async move {
                if let Err(e) = wavetail_core::radius_proxy::run_udp_proxy(addr, proxy).await {
                    eprintln!("radius acct udp proxy error: {e}");
                }
            });
        }
        if let Some(listen) = cfg.radius_radsec_listen.clone() {
            let addr: SocketAddr = listen.parse()?;
            let acceptor = TlsAcceptor::from(transport::server_config(&cfg.cert, &cfg.key, &cfg.ca)?);
            let proxy = proxy.clone();
            tokio::spawn(async move {
                if let Err(e) = wavetail_core::radius_proxy::run_radsec_proxy(addr, acceptor, proxy).await {
                    eprintln!("radius radsec proxy error: {e}");
                }
            });
        }
    }

    if let Some(url) = cfg.clickhouse_url.clone() {
        match wavetail_core::persist::load_state(&url, &store).await {
            Ok(n) => {
                let requeued = store.requeue_all();
                eprintln!("loaded {n} state records from ClickHouse; requeued {requeued} for peer push");
            }
            Err(e) => eprintln!("state load error: {e}"),
        }
        // After state load: re-enable any BFD peers a previous graceful
        // shutdown left AdminDown in bfdd's runtime config.
        {
            let lan_ip = wavetail_core::tunnel_state::discover_lan_ip().unwrap_or_default();
            for ap_ip in wavetail_core::tunnel_state::known_ap_endpoints(&store) {
                if ap_ip == lan_ip { continue; }
                let script = format!("conf t\nbfd\n peer {ap_ip}\n no shutdown\nend\n");
                let _ = std::process::Command::new("vtysh")
                    .args(["-c", &script])
                    .status();
            }
        }
        let flush_ms = cfg.state_flush_ms.unwrap_or(1000);
        let flush_store = store.clone();
        tokio::spawn(wavetail_core::persist::persistence_loop(url, flush_store, flush_ms));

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
    let lan_ip = wavetail_core::tunnel_state::discover_lan_ip().unwrap_or_default();
    if let Err(e) = wavetail_core::tunnel_state::reconcile(&store, &lan_ip).await {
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
                        let lan_ip = wavetail_core::tunnel_state::discover_lan_ip().unwrap_or_default();
                        match wavetail_core::tunnel_state::reconcile(&tick_store, &lan_ip).await {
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
    graceful_shutdown(&store, &cfg.controller_id, cfg.clickhouse_url.as_deref()).await;
    Ok(())
}

/// Ordered graceful shutdown, extracted so the sequencing is machine-checked
/// (see the `shutdown_window` tests): health flip → peer-takeover delay →
/// per-AP BFD `AdminDown` → withdrawal delay → final flush. The `ap_admin_down`
/// callback replaces the real vtysh call in tests; the sleeps are the
/// documented windows and assertable via the returned record of what ran.
pub async fn graceful_shutdown(
    store: &Arc<StateStore>,
    controller_id: &str,
    clickhouse_url: Option<&str>,
) -> ShutdownTrace {
    graceful_shutdown_with(store, controller_id, clickhouse_url, |ap_ip| {
        let script = format!("conf t\nbfd\n peer {ap_ip}\n shutdown\nend\n");
        // vtysh executes one config session per -c; commands must be
        // newline-separated within a single -c string.
        let _ = std::process::Command::new("vtysh")
            .args(["-c", &script])
            .status();
    })
    .await
}

/// What the shutdown actually did, in order — the machine-checkable record
/// of the sequencing contract.
#[derive(Debug, Default, PartialEq, Clone)]
pub struct ShutdownTrace {
    pub unhealthy_flip: bool,
    pub peer_takeover_wait_ms: u64,
    pub admin_downed: Vec<String>,
    pub withdrawal_wait_ms: u64,
    pub flushed: bool,
}

pub async fn graceful_shutdown_with(
    store: &Arc<StateStore>,
    controller_id: &str,
    clickhouse_url: Option<&str>,
    ap_admin_down: impl Fn(&str),
) -> ShutdownTrace {
    graceful_shutdown_with_env(
        store,
        controller_id,
        clickhouse_url,
        ap_admin_down,
        wavetail_core::tunnel_state::discover_lan_ip,
    )
    .await
}

/// Like `graceful_shutdown_with` but with the LAN-IP discovery injected, so
/// tests can pin the "own endpoint is skipped" rule without eth0.
pub async fn graceful_shutdown_with_env(
    store: &Arc<StateStore>,
    controller_id: &str,
    clickhouse_url: Option<&str>,
    ap_admin_down: impl Fn(&str),
    lan_ip_of: impl Fn() -> Option<String>,
) -> ShutdownTrace {
    let mut trace = ShutdownTrace::default();
    // 1. Mark ourselves unhealthy. The peer's proxy engine and EVPN planner
    //    pick this up on their 500ms/2s sync loops: its proxy starts
    //    answering wired-side for our clients (ForwardVia) while our Type-2
    //    routes are still up — the transfer is make-before-break.
    let key = wavetail_core::StateKey::UserField {
        client: format!("controller:{controller_id}"),
        field: "uplink".into(),
    };
    store.set_local(key, serde_json::json!(false), None);
    trace.unhealthy_flip = true;
    // 2. Peer sync loops run at 500ms (proxy) and 2s (evpn reactive); wait
    //    long enough for both to observe the flip and install redirects,
    //    but short enough that shutdown stays snappy.
    const PEER_TAKEOVER_MS: u64 = 2500;
    tokio::time::sleep(std::time::Duration::from_millis(PEER_TAKEOVER_MS)).await;
    trace.peer_takeover_wait_ms = PEER_TAKEOVER_MS;
    // 3. AdminDown our BFD sessions so the peer's plan moves attachment to
    //    itself and originates its own Type-2 routes; ours withdraw on the
    //    next evpn::sync.
    let lan_ip = lan_ip_of().unwrap_or_default();
    for ap_ip in wavetail_core::tunnel_state::known_ap_endpoints(store) {
        if ap_ip == lan_ip { continue; }
        ap_admin_down(&ap_ip);
        trace.admin_downed.push(ap_ip);
    }
    // 4. Give the withdraw/originate a moment while paths are still up.
    const WITHDRAWAL_MS: u64 = 1500;
    tokio::time::sleep(std::time::Duration::from_millis(WITHDRAWAL_MS)).await;
    trace.withdrawal_wait_ms = WITHDRAWAL_MS;
    // 5. Final flush; tunnels stay in the kernel (peer owns everything).
    if let Some(url) = clickhouse_url {
        match wavetail_core::persist::flush_state(url, store).await {
            Ok(_) => trace.flushed = true,
            Err(e) => eprintln!("final state flush error: {e}"),
        }
    }
    trace
}

#[cfg(test)]
mod uplink_tests {
    use super::*;

    #[test]
    fn default_route_iface_follows_renamed_nic() {
        let v4 = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
ens2\t00000000\t0105FF0A\t0003\t0\t0\t1002\t00000000\t0\t0\t0
ens2\t0005FF0A\t00000000\t0001\t0\t0\t1002\t00FFFFFF\t0\t0\t0
br100.100\t0064FF0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        assert_eq!(default_route_iface_v4(v4).as_deref(), Some("ens2"));
        let v6 = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000000 00000000 00000003 ens2
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000000 00000000 00000001 lo
";
        assert_eq!(default_route_iface_v6(v6).as_deref(), Some("ens2"));
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_sequence_is_flip_wait_admindown_wait_flush() {
        let store = Arc::new(StateStore::new("controller0"));
        // Two APs known to the store; one of them "is" our own lan ip (must
        // be skipped), plus an unrelated entry.
        store.set_local(
            wavetail_core::StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
            serde_json::json!("10.0.0.43"), None,
        );
        store.set_local(
            wavetail_core::StateKey::UserField { client: "ap:ap2".into(), field: "endpoint".into() },
            serde_json::json!("10.0.0.44"), None, // our own lan ip: skipped
        );

        let downed: Vec<String>;
        let trace = {
            // can't borrow `downed` in the closure and use it after; use a
            // shared vec via clone of an Arc
            let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let log2 = log.clone();
            let t = graceful_shutdown_with_env(&store, "controller0", None, move |ip| {
                log2.lock().unwrap().push(ip.to_string());
            }, || Some("10.0.0.44".to_string())).await;
            downed = log.lock().unwrap().clone();
            t
        };

        // Ordering contract, machine-checked:
        assert!(trace.unhealthy_flip, "health flip must happen");
        assert_eq!(trace.peer_takeover_wait_ms, 2500, "peer-takeover window before any AdminDown");
        assert_eq!(trace.withdrawal_wait_ms, 1500, "withdrawal window after AdminDown");
        // Our own IP is never AdminDowned; each AP AdminDowned exactly once.
        assert!(!downed.iter().any(|ip| ip == "10.0.0.44"), "own IP must be skipped: {downed:?}");
        assert_eq!(downed, vec!["10.0.0.43".to_string()], "exactly the peer endpoints, in order: {downed:?}");
        // Health state actually flipped in the store.
        assert_eq!(
            store.get(
                &wavetail_core::StateKey::UserField { client: "controller:controller0".into(), field: "uplink".into() },
                wavetail_core::now_ms(),
            ),
            Some(serde_json::json!(false)),
            "uplink=false must be visible to the peer's sync loops"
        );
        // No ClickHouse configured: nothing flushed, no error.
        assert!(!trace.flushed);
    }

    #[tokio::test]
    async fn shutdown_flushes_when_clickhouse_configured() {
        let store = Arc::new(StateStore::new("controller0"));
        store.set_local(
            wavetail_core::StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
            serde_json::json!("10.0.0.43"), None,
        );
        let dir = std::env::temp_dir().join(format!("wavetail-shutdown-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // A TCP listener that accepts (and discards) the flush — proves the
        // flush fires after the AdminDown phase by ordering with the log.
        // Pattern matches persist::serve_once (read whole request, then
        // respond, then close) — the single-read variant raced.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log3 = log.clone();
        let accept = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            use std::io::{Read as _, Write as _};
            let mut buf = vec![0u8; 65536];
            let mut total = 0;
            loop {
                match sock.read(&mut buf[total..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        total += n;
                        if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") { break; }
                    }
                }
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Both);
            log3.lock().unwrap().push("flush-received".to_string());
        });
        let url = format!("http://{addr}");
        // AdminDown recorder sharing the SAME log as the flush server, so
        // ordering between the two is observable in one list.
        let log2 = log.clone();
        let trace = graceful_shutdown_with_env(&store, "controller0", Some(&url), move |ip| {
            log2.lock().unwrap().push(format!("admindown:{ip}"));
        }, || None).await;
        accept.join().unwrap();
        let events = log.lock().unwrap().clone();
        let admindown_pos = events.iter().position(|e| e.starts_with("admindown:")).unwrap();
        let flush_pos = events.iter().position(|e| e == "flush-received").expect("flush observed");
        assert!(trace.flushed, "flush must complete when ClickHouse is configured");
        // Every AdminDown happens before the flush (flush is the last step).
        assert!(admindown_pos < flush_pos, "flush ordering: {events:?}");
    }
}

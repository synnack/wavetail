//! Control-plane supervisor for dataplane shard worker processes.
//!
//! Owns worker process lifecycle, kernel flow/iface snapshots, crypto snapshot
//! distribution, raw `EAPoL` forwarding, and periodic octet counter collection.
//! None of this sits on the worker packet hot path.

use crate::dp_protocol::{
    hex_decode, shard_for_mac, CtrlMsg, CryptoEntry, WorkerMsg,
};
use crate::dataplane::FastMap;
use crate::splitmac::{self, CryptoKind};
use crate::StateStore;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc::{self, UnboundedSender};

struct CtrlState {
    workers: Vec<Option<(u64, UnboundedSender<CtrlMsg>)>>,
    next_conn: u64,
    ready: Vec<bool>,
    ifaces: Vec<(String, i32)>,
    iface_gen: u64,
    crypto: Vec<HashMap<[u8; 6], CryptoEntry>>,
    acl_roles: Vec<(String, crate::fleet::ClientRoleConfig)>,
    acl_clients: HashMap<String, String>,
}

fn crypto_entry(mac: impl std::borrow::Borrow<[u8; 6]>, c: &splitmac::ClientCrypto) -> CryptoEntry {
        let mac = std::borrow::Borrow::<[u8; 6]>::borrow(&mac);
    CryptoEntry {
        mac: splitmac::mac_str(mac),
        kind: match c.kind {
            CryptoKind::Open => "open",
            CryptoKind::Ccmp => "ccmp",
            CryptoKind::Gcmp => "gcmp",
        }
        .into(),
        tk: crate::dp_protocol::hex_encode(&c.tk),
        aa: splitmac::mac_str(&c.aa),
        vlan: c.vlan,
        raw_chunk_size: c.raw_chunk_size,
        expires_at_ms: c.expires_at_ms,
    }
}

fn crypto_snapshots(store: &StateStore, shards: usize) -> Vec<HashMap<[u8; 6], CryptoEntry>> {
    let now = crate::now_ms();
    let mut out = vec![HashMap::new(); shards];
    for (mac, c) in splitmac::list_clients_crypto(store, now) {
        let mac_s = splitmac::mac_str(&mac);
        if !splitmac::client_is_splitmac(store, &mac_s, now) ||
            !crate::proxy::controller_should_proxy_mac(
                store, store.controller_id(), &mac_s, now,
            )
        {
            continue;
        }
        let s = shard_for_mac(&mac, shards);
        out[s].insert(mac, crypto_entry(mac, &c));
    }
    out
}

fn acl_snapshot(
    store: &StateStore,
    at: u64,
) -> (Vec<(String, crate::fleet::ClientRoleConfig)>, HashMap<String, String>) {
    let mut roles = Vec::new();
    for (client, field, value) in store.control_prefix_entries("client-role:", at) {
        if field == "config" {
            if let Some(name) = client.strip_prefix("client-role:") {
                if let Ok(cfg) = serde_json::from_value::<crate::fleet::ClientRoleConfig>(value) {
                    roles.push((name.to_string(), cfg));
                }
            }
        }
    }
    let clients: HashMap<String, String> = store
        .client_field_snapshot("client_role", at)
        .into_iter()
        .filter_map(|u| {
            let crate::StateKey::UserField { client, .. } = u.key else { return None };
            u.value.as_str().map(|name| (client, name.to_string()))
        })
        .collect();
    (roles, clients)
}

fn scan_active_ifaces() -> Vec<(String, i32)> {
    let mut found = FastMap::default();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.starts_with("gre-") {
                continue;
            }
            if std::path::Path::new(&format!("/sys/class/net/{name}/brport")).exists() {
                continue;
            }
            if let Some(idx) = crate::dataplane::index_for_name(&name) {
                found.insert(name, idx);
            }
        }
    }
    let mut out: Vec<(String, i32)> = found.into_iter().collect();
    out.sort();
    out
}

/// CPUs this process is allowed to run on (respects cgroup/cpuset affinity).
fn online_cpus() -> Vec<usize> {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) == 0 {
            let mut out = Vec::new();
            for cpu in 0..libc::CPU_SETSIZE as usize {
                if libc::CPU_ISSET(cpu, &set) {
                    out.push(cpu);
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    let Ok(s) = std::fs::read_to_string("/sys/devices/system/cpu/online") else {
        let n = std::thread::available_parallelism().map(std::num::NonZero::get).unwrap_or(1);
        return (0..n).collect();
    };
    let mut out = Vec::new();
    for part in s.trim().split(',') {
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(a), Ok(b)) = (a.parse::<usize>(), b.parse::<usize>()) {
                for c in a..=b {
                    out.push(c);
                }
            }
        } else if let Ok(c) = part.parse::<usize>() {
            out.push(c);
        }
    }
    if out.is_empty() {
        out.push(0);
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuLayout {
    pub dataplane_cpus: Vec<usize>,
    pub control_cpus: Vec<usize>,
}

/// Default control share: 25% of cores, minimum one. The larger share leaves
/// headroom for auth/reauth storms and scan/policy control-plane load; the
/// dataplane gets the remaining cores, each pinned to its own worker process.
/// # Errors
///
/// Returns an error when the explicit split is invalid for the available CPUs.
pub fn plan_cpu_layout(
    control_plane_cores: Option<usize>,
    dataplane_shards: Option<usize>,
) -> Result<CpuLayout, String> {
    plan_cpu_layout_for(&online_cpus(), control_plane_cores, dataplane_shards)
}

pub(crate) fn plan_cpu_layout_for(
    cpus: &[usize],
    control_plane_cores: Option<usize>,
    dataplane_shards: Option<usize>,
) -> Result<CpuLayout, String> {
    let cores = cpus.len();
    if cores == 0 {
        return Err("no online CPUs available".into());
    }
    if cores == 1 {
        if control_plane_cores.is_some_and(|c| c != 1)
            || dataplane_shards.is_some_and(|d| d != 1)
        {
            return Err("single-core controller requires one control and one dataplane CPU".into());
        }
        return Ok(CpuLayout {
            dataplane_cpus: vec![cpus[0]],
            control_cpus: vec![cpus[0]],
        });
    }
    let control = match (control_plane_cores, dataplane_shards) {
        (Some(c), Some(d)) => {
            if c == 0 || d == 0 || c + d != cores {
                return Err(format!(
                    "control_plane_cores ({c}) + dataplane_shards ({d}) must equal online CPUs ({cores})"
                ));
            }
            c
        }
        (Some(c), None) => {
            if c == 0 || c >= cores {
                return Err(format!(
                    "control_plane_cores must be between 1 and {} (got {c})",
                    cores - 1
                ));
            }
            c
        }
        (None, Some(d)) => {
            if d == 0 || d >= cores {
                return Err(format!(
                    "dataplane_shards must be between 1 and {} (got {d})",
                    cores - 1
                ));
            }
            cores - d
        }
        (None, None) => (cores / 4).max(1),
    };
    let dataplane = cores - control;
    Ok(CpuLayout {
        dataplane_cpus: cpus[..dataplane].to_vec(),
        control_cpus: cpus[dataplane..].to_vec(),
    })
}

/// Split the control-plane core budget between Tokio request workers and EAP
/// reactor workers. Each side gets at least one thread; the pool does not grow
/// beyond the allocated control cores.
#[must_use] pub fn control_pool_sizes(control_plane_cores: usize) -> (usize, usize) {
    let cores = control_plane_cores.max(1);
    let reactors = cores.div_ceil(2).max(1);
    let tokio = cores.saturating_sub(reactors).max(1);
    (tokio, reactors)
}

fn pin_process_threads(cpus: &[usize]) {
    if cpus.is_empty() {
        return;
    }
    let Ok(rd) = std::fs::read_dir("/proc/self/task") else { return };
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe { libc::CPU_ZERO(&mut set) };
    for &cpu in cpus {
        if cpu < libc::CPU_SETSIZE as usize {
            unsafe { libc::CPU_SET(cpu, &mut set) };
        }
    }
    for e in rd.flatten() {
        let Some(tid) = e.file_name().to_string_lossy().parse::<libc::pid_t>().ok() else {
            continue;
        };
        unsafe {
            libc::syscall(
                libc::SYS_sched_setaffinity,
                tid,
                std::mem::size_of::<libc::cpu_set_t>(),
                &raw const set,
            );
        }
    }
}

fn worker_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("WAVETAIL_DP_WORKER") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join("wavetail-dp-worker");
            if p.exists() {
                return Some(p);
            }
        }
    }
    let p = PathBuf::from("/usr/local/bin/wavetail-dp-worker");
    p.exists().then_some(p)
}

fn spawn_worker_process(
    bin: &PathBuf,
    shard: usize,
    shards: usize,
    ctrl_path: &str,
    cpu: usize,
    fanout_id: u16,
) -> std::io::Result<Child> {
    Command::new(bin)
        .args([
            "--shard",
            &shard.to_string(),
            "--shards",
            &shards.to_string(),
            "--ctrl",
            ctrl_path,
            "--cpu",
            &cpu.to_string(),
            "--fanout-id",
            &fanout_id.to_string(),
        ])
        .stdin(Stdio::null())
        .spawn()
}

fn attach_split_taps(shards: usize) {
    if !std::path::Path::new("/sys/class/net/br100").exists() {
        return;
    }
    let split_vlans = std::fs::read_to_string("/etc/wavetail/split0.vlan")
        .ok()
        .map(|s| {
            s.lines()
                .filter_map(|l| l.trim().parse::<u16>().ok())
                .filter(|v| (1..=4094).contains(v))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let vlan = split_vlans.first().copied();
    for shard in 0..shards {
        let name = format!("split{shard}");
        if !std::path::Path::new(&format!("/sys/class/net/{name}")).exists() {
            continue;
        }
        let linked = std::fs::read_link(format!("/sys/class/net/{name}/master"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n == "br100"))
            .unwrap_or(false);
        if !linked {
            let _ = Command::new("ip")
                .args(["link", "set", &name, "mtu", "1500"])
                .status();
            let _ = Command::new("ip")
                .args(["link", "set", &name, "txqueuelen", "5000"])
                .status();
            let _ = Command::new("ip")
                .args(["link", "set", &name, "master", "br100"])
                .status();
            let _ = Command::new("ip")
                .args(["link", "set", &name, "up"])
                .status();
        }
        crate::tunnel_state::ensure_bridge_hairpin(&name);
        if let Some(vid) = vlan {
            // Remove stale VLAN memberships from a previous configuration.
            if let Ok(out) = Command::new("bridge")
                .args(["vlan", "show", "dev", &name])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines().skip(1) {
                    let toks: Vec<&str> = line.split_whitespace().collect();
                    if toks.len() >= 3 && toks[0] == name {
                        if let Ok(v) = toks[1].parse::<u16>() {
                            if !split_vlans.contains(&v) {
                                let _ = Command::new("bridge")
                                    .args(["vlan", "del", "dev", &name, "vid", &v.to_string()])
                                    .status();
                            }
                        }
                    }
                }
            }
            let _ = Command::new("bridge")
                .args(["vlan", "del", "dev", &name, "vid", "1"])
                .status();
            let _ = Command::new("bridge")
                .args([
                    "vlan",
                    "add",
                    "dev",
                    &name,
                    "vid",
                    &vid.to_string(),
                    "pvid",
                    "untagged",
                ])
                .status();
            for extra in split_vlans.iter().copied().filter(|v| *v != vid) {
                let _ = Command::new("bridge")
                    .args(["vlan", "add", "dev", &name, "vid", &extra.to_string()])
                    .status();
            }
        }
    }
}

async fn write_ctrl(wr: &mut tokio::net::unix::OwnedWriteHalf, msg: &CtrlMsg) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    line.push(b'\n');
    wr.write_all(&line).await
}

async fn handle_conn(
    stream: UnixStream,
    state: Arc<Mutex<CtrlState>>,
    store: Arc<StateStore>,
    shards: usize,
) {
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd).lines();
    let shard = match reader.next_line().await {
        Ok(Some(line)) => match serde_json::from_str::<WorkerMsg>(&line) {
            Ok(WorkerMsg::Hello { shard }) if shard < shards => shard,
            _ => return,
        },
        _ => return,
    };
    let (tx, mut rx) = mpsc::unbounded_channel::<CtrlMsg>();
    let conn_id = {
        let mut st = state.lock().unwrap();
        st.next_conn = st.next_conn.wrapping_add(1).max(1);
        let id = st.next_conn;
        st.workers[shard] = Some((id, tx.clone()));
        st.ready[shard] = false;
        id
    };
    loop {
        tokio::select! {
            line = reader.next_line() => {
                let Ok(Some(line)) = line else { break };
                let msg = match serde_json::from_str::<WorkerMsg>(&line) {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("dp-supervisor: bad worker[{shard}] message: {e}");
                        continue;
                    }
                };
                match msg {
                    WorkerMsg::Hello { .. } => {}
                    WorkerMsg::Ready { .. } => {
                        let (ifaces_msg, crypto_msg, acl_msg) = {
                            let mut st = state.lock().unwrap();
                            st.ready[shard] = true;
                            (
                                CtrlMsg::Ifaces {
                                    gen: st.iface_gen,
                                    active: st.ifaces.clone(),
                                },
                                CtrlMsg::Crypto {
                                    entries: st.crypto[shard].values().cloned().collect(),
                                },
                                CtrlMsg::Acl {
                                    roles: st.acl_roles.clone(),
                                    clients: st
                                        .acl_clients
                                        .iter()
                                        .map(|(k, v)| (k.clone(), v.clone()))
                                        .collect(),
                                },
                            )
                        };
                        let _ = tx.send(ifaces_msg);
                        let _ = tx.send(crypto_msg);
                        let _ = tx.send(acl_msg);
                    }
                    WorkerMsg::Octets { entries } => {
                        let mut parsed = Vec::with_capacity(entries.len());
                        for (mac_s, inp, outp) in entries {
                            if let Some(mac) = splitmac::parse_mac(&mac_s) {
                                parsed.push((mac, (inp, outp)));
                            }
                        }
                        crate::dataplane::octets_apply(&parsed);
                    }
                    WorkerMsg::Eapol { raw } => {
                        if let Some(raw) = hex_decode(&raw) {
                            // EAP exchange work is spawned as an async task
                            // by the relay; this call only parses and
                            // dispatches, so the supervisor loop never blocks
                            // on RADIUS and keeps reading worker messages.
                            if let Err(e) = crate::dataplane::handle_raw_eapol_frame(store.clone(), &raw) {
                                eprintln!("dp-supervisor: worker[{shard}] eapol error: {e}");
                            }
                        }
                    }
                }
            }
            msg = rx.recv() => {
                let Some(msg) = msg else { break };
                if let Err(e) = write_ctrl(&mut wr, &msg).await {
                    eprintln!("dp-supervisor: worker[{shard}] write error: {e}");
                    break;
                }
            }
        }
    }
    let mut st = state.lock().unwrap();
    if matches!(&st.workers[shard], Some((id, _)) if *id == conn_id) {
        st.workers[shard] = None;
        st.ready[shard] = false;
    }
}

/// Start the shard worker processes and the control-plane supervisor.
/// `shards` is used to derive a CPU layout with a minimum one control core.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn spawn(store: Arc<StateStore>, shards: usize) -> Result<(), String> {
    let layout = plan_cpu_layout(None, Some(shards))?;
    spawn_with_layout(store, &layout)
}

/// # Errors
///
/// Returns an error when the worker binary/socket cannot be started.
pub fn spawn_with_layout(
    store: impl std::borrow::Borrow<Arc<StateStore>>,
    layout: &CpuLayout,
) -> Result<(), String> {
    spawn_with_socket(store, layout, None)
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn spawn_with_socket(
    store: impl std::borrow::Borrow<Arc<StateStore>>,
    layout: &CpuLayout,
    socket_path: Option<String>,
) -> Result<(), String> {
        let store = store.borrow();
    let bin = worker_binary().ok_or_else(|| "wavetail-dp-worker binary not found".to_string())?;
    let shards = layout.dataplane_cpus.len();
    if shards == 0 || layout.control_cpus.is_empty() {
        return Err("CPU layout must reserve at least one dataplane and one control CPU".into());
    }
    let socket_path = socket_path.unwrap_or_else(|| "/run/wavetail/dp.sock".to_string());
    if let Some(parent) = std::path::Path::new(&socket_path).parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create dp socket dir: {e}"))?;
    }
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).map_err(|e| format!("bind dp socket: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));
    }

    let crypto = crypto_snapshots(store, shards);
    let (acl_roles, acl_clients) = acl_snapshot(store, crate::now_ms());
    let ifaces = scan_active_ifaces();
    let active_ifaces: Arc<RwLock<FastMap<String, i32>>> = Arc::new(RwLock::new(FastMap::default()));
    {
        let mut guard = active_ifaces.write().unwrap();
        for (name, idx) in &ifaces {
            guard.insert(name.clone(), *idx);
        }
    }
    let state = Arc::new(Mutex::new(CtrlState {
        workers: (0..shards).map(|_| None).collect(),
        next_conn: 0,
        ready: vec![false; shards],
        ifaces,
        iface_gen: 1,
        crypto,
        acl_roles,
        acl_clients,
    }));

    let fanout_id = (std::process::id() & 0x7fff) as u16;
    let mut children: Vec<Option<Child>> = Vec::with_capacity(shards);
    let mut started = 0usize;
    for (shard, &cpu) in layout.dataplane_cpus.iter().enumerate() {
        match spawn_worker_process(&bin, shard, shards, &socket_path, cpu, fanout_id) {
            Ok(child) => {
                children.push(Some(child));
                started += 1;
            }
            Err(e) => {
                eprintln!("dp-supervisor: spawn worker[{shard}] failed: {e}");
                children.push(None);
            }
        }
    }
    if started == 0 {
        let _ = std::fs::remove_file(&socket_path);
        return Err("no dataplane worker process could be spawned".into());
    }
    // Split-MAC controller-handshake EAPoL raw TX injection stays in the control process.
    crate::dataplane::spawn_eapol_tx_thread(active_ifaces.clone());
    let children = Arc::new(Mutex::new(children));
    pin_process_threads(&layout.control_cpus);

    // Accept loop.
    {
        let state = state.clone();
        let store = store.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let state = state.clone();
                        let store = store.clone();
                        tokio::spawn(handle_conn(stream, state, store, shards));
                    }
                    Err(e) => {
                        eprintln!("dp-supervisor: accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
    }

    // State distribution, iface watch, TAP attach and worker respawn loop.
    {
        let state = state.clone();
        let store = store.clone();
        let children = children.clone();
        let active_ifaces = active_ifaces.clone();
        let bin = bin.clone();
        let socket_path = socket_path.clone();
        let worker_cpus = layout.dataplane_cpus.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(20));
            let mut last_owner_seq = store.owner_mutation_seq();
            let mut last_iface_scan = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
            let mut last_tap_attach = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
            let mut last_child_check = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
            loop {
                tick.tick().await;
                let now = Instant::now();

                let (dirty_acl, roles_dirty) = store.take_acl_dirty();
                if roles_dirty {
                    let (roles, clients) = acl_snapshot(&store, crate::now_ms());
                    let mut st = state.lock().unwrap();
                    st.acl_roles.clone_from(&roles);
                    st.acl_clients = clients.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                    let msg = CtrlMsg::Acl {
                        roles,
                        clients: clients.into_iter().collect(),
                    };
                    for s in 0..shards {
                        if let Some((_, tx)) = &st.workers[s] {
                            let _ = tx.send(msg.clone());
                        }
                    }
                } else if !dirty_acl.is_empty() {
                    let now_ms = crate::now_ms();
                    let mut deltas = Vec::with_capacity(dirty_acl.len());
                    let mut st = state.lock().unwrap();
                    for client in dirty_acl {
                        let role = store
                            .get(
                                &crate::StateKey::UserField {
                                    client: client.clone(),
                                    field: "client_role".into(),
                                },
                                now_ms,
                            )
                            .and_then(|v| v.as_str().map(String::from));
                        match &role {
                            Some(r) => {
                                st.acl_clients.insert(client.clone(), r.clone());
                            }
                            None => {
                                st.acl_clients.remove(&client);
                            }
                        }
                        deltas.push((client, role));
                    }
                    let msg = CtrlMsg::AclDelta { clients: deltas };
                    for s in 0..shards {
                        if let Some((_, tx)) = &st.workers[s] {
                            let _ = tx.send(msg.clone());
                        }
                    }
                }

                let dirty_crypto = store.take_crypto_dirty();
                if !dirty_crypto.is_empty() {
                    let now_ms = crate::now_ms();
                    let mut upserts: Vec<Vec<CryptoEntry>> = vec![Vec::new(); shards];
                    let mut removed: Vec<Vec<String>> = vec![Vec::new(); shards];
                    let mut st = state.lock().unwrap();
                    for mac_s in dirty_crypto {
                        let Some(mac) = splitmac::parse_mac(&mac_s) else { continue };
                        let s = shard_for_mac(&mac, shards);
                        let entry = if splitmac::client_is_splitmac(&store, &mac_s, now_ms) &&
                            crate::proxy::controller_should_proxy_mac(
                                &store, store.controller_id(), &mac_s, now_ms,
                            )
                        {
                            splitmac::load_client_crypto(&store, &mac_s, now_ms)
                                .map(|c| crypto_entry(mac, &c))
                        } else {
                            None
                        };
                        if let Some(e) = entry {
                            st.crypto[s].insert(mac, e.clone());
                            upserts[s].push(e);
                        } else {
                            st.crypto[s].remove(&mac);
                            removed[s].push(mac_s);
                        }
                    }
                    for s in 0..shards {
                        if upserts[s].is_empty() && removed[s].is_empty() {
                            continue;
                        }
                        if let Some((_, tx)) = &st.workers[s] {
                            let _ = tx.send(CtrlMsg::CryptoDelta {
                                entries: std::mem::take(&mut upserts[s]),
                                removed: std::mem::take(&mut removed[s]),
                            });
                        }
                    }
                }

                let owner_seq = store.owner_mutation_seq();
                if owner_seq != last_owner_seq {
                    last_owner_seq = owner_seq;
                    let desired = crypto_snapshots(&store, shards);
                    let mut st = state.lock().unwrap();
                    for (s, shard_desired) in desired.iter().enumerate().take(shards) {
                        let mut upserts = Vec::new();
                        let mut removed = Vec::new();
                        for (mac, entry) in shard_desired {
                            if st.crypto[s].get(mac) != Some(entry) {
                                st.crypto[s].insert(*mac, entry.clone());
                                upserts.push(entry.clone());
                            }
                        }
                        let stale: Vec<[u8; 6]> = st.crypto[s]
                            .keys()
                            .copied()
                            .filter(|mac| !shard_desired.contains_key(mac))
                            .collect();
                        for mac in stale {
                            st.crypto[s].remove(&mac);
                            removed.push(splitmac::mac_str(&mac));
                        }
                        if let Some((_, tx)) = &st.workers[s] {
                            if !upserts.is_empty() || !removed.is_empty() {
                                let _ = tx.send(CtrlMsg::CryptoDelta {
                                    entries: std::mem::take(&mut upserts),
                                    removed: std::mem::take(&mut removed),
                                });
                            }
                        }
                    }
                }

                if now.duration_since(last_iface_scan) >= Duration::from_millis(200) {
                    last_iface_scan = now;
                    let ifaces = scan_active_ifaces();
                    let changed = {
                        let st = state.lock().unwrap();
                        st.ifaces != ifaces
                    };
                    if changed {
                        if let Ok(mut guard) = active_ifaces.write() {
                            guard.clear();
                            for (name, idx) in &ifaces {
                                guard.insert(name.clone(), *idx);
                            }
                        }
                        let mut st = state.lock().unwrap();
                        st.ifaces.clone_from(&ifaces);
                        st.iface_gen = st.iface_gen.wrapping_add(1).max(1);
                        let msg = CtrlMsg::Ifaces {
                            gen: st.iface_gen,
                            active: ifaces,
                        };
                        for (_, tx) in st.workers.iter().flatten() {
                            let _ = tx.send(msg.clone());
                        }
                    }
                }

                if now.duration_since(last_tap_attach) >= Duration::from_millis(500) {
                    last_tap_attach = now;
                    attach_split_taps(shards);
                }

                if now.duration_since(last_child_check) >= Duration::from_millis(1000) {
                    last_child_check = now;
                    let mut kids = children.lock().unwrap();
                    for shard in 0..shards {
                        let exited = match kids[shard].as_mut() {
                            Some(c) => matches!(c.try_wait(), Ok(Some(_)) | Err(_)),
                            None => true,
                        };
                        if exited {
                            let cpu = worker_cpus.get(shard).copied().unwrap_or(shard);
                            match spawn_worker_process(
                                &bin,
                                shard,
                                shards,
                                &socket_path,
                                cpu,
                                fanout_id,
                            ) {
                                Ok(child) => kids[shard] = Some(child),
                                Err(e) => {
                                    eprintln!("dp-supervisor: respawn worker[{shard}] failed: {e}");
                                    kids[shard] = None;
                                }
                            }
                            if let Ok(mut st) = state.lock() {
                                st.ready[shard] = false;
                            }
                        }
                    }
                }
            }
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dp_protocol::shard_for_mac;
    use crate::StateKey;

    #[test]
    fn cpu_layout_defaults_to_seventy_five_twenty_five_with_minimum_control() {
        let cpus: Vec<usize> = (0..32).collect();
        let layout = plan_cpu_layout_for(&cpus, None, None).unwrap();
        assert_eq!(layout.control_cpus.len(), 8);
        assert_eq!(layout.dataplane_cpus.len(), 24);
        assert_eq!(layout.dataplane_cpus[0], 0);
        assert_eq!(layout.control_cpus[0], 24);
        for (cores, control, dataplane) in [
            (24, 6, 18),
            (16, 4, 12),
            (8, 2, 6),
            (4, 1, 3),
            (2, 1, 1),
        ] {
            let cpus: Vec<usize> = (0..cores).collect();
            let layout = plan_cpu_layout_for(&cpus, None, None).unwrap();
            assert_eq!(layout.control_cpus.len(), control, "cores={cores}");
            assert_eq!(layout.dataplane_cpus.len(), dataplane, "cores={cores}");
        }
        let one = plan_cpu_layout_for(&[0], None, None).unwrap();
        assert_eq!(one.control_cpus, vec![0]);
        assert_eq!(one.dataplane_cpus, vec![0]);
    }

    #[test]
    fn cpu_layout_honors_explicit_split_and_rejects_conflicts() {
        let cpus: Vec<usize> = (0..16).collect();
        let layout = plan_cpu_layout_for(&cpus, Some(4), None).unwrap();
        assert_eq!(layout.control_cpus.len(), 4);
        assert_eq!(layout.dataplane_cpus.len(), 12);
        let layout = plan_cpu_layout_for(&cpus, None, Some(12)).unwrap();
        assert_eq!(layout.control_cpus.len(), 4);
        assert_eq!(layout.dataplane_cpus.len(), 12);
        let layout = plan_cpu_layout_for(&cpus, Some(4), Some(12)).unwrap();
        assert_eq!(layout.control_cpus.len(), 4);
        assert!(plan_cpu_layout_for(&cpus, Some(4), Some(8)).is_err());
        assert!(plan_cpu_layout_for(&cpus, Some(0), None).is_err());
        assert!(plan_cpu_layout_for(&cpus, Some(16), None).is_err());
        assert!(plan_cpu_layout_for(&cpus, None, Some(16)).is_err());
    }

    #[test]
    fn control_pool_sizes_follow_control_core_budget() {
        assert_eq!(control_pool_sizes(1), (1, 1));
        assert_eq!(control_pool_sizes(2), (1, 1));
        assert_eq!(control_pool_sizes(3), (1, 2));
        assert_eq!(control_pool_sizes(6), (3, 3));
        assert_eq!(control_pool_sizes(8), (4, 4));
        let tmpl = include_str!("../../ansible/roles/wavetail/templates/controller.toml.j2");
        assert!(tmpl.contains("wavetail_control_plane_cores"));
        assert!(tmpl.contains("wavetail_dataplane_shards"));
    }

    #[test]
    fn crypto_snapshot_skips_hostapd_clients() {
        let store = StateStore::new("supervisor-filter");
        let now = crate::now_ms();
        let normal = [0x02u8, 0, 0, 0, 0, 0x71];
        let split = [0x02u8, 0, 0, 0, 0, 0x72];
        let aa = "6e:63:f8:51:d9:52";
        for (mac, iface, splitmac, tk) in [
            (normal, "w2v100", false, [0x44u8; 16]),
            (split, "w2v102", true, [0x55u8; 16]),
        ] {
            let cmac = splitmac::mac_str(&mac);
            store.set_local(
                StateKey::UserField { client: cmac.clone(), field: "ap".into() },
                serde_json::json!("ap1"),
                Some(now + 60_000),
            );
            store.set_local(
                StateKey::UserField { client: cmac.clone(), field: "iface".into() },
                serde_json::json!(iface),
                Some(now + 60_000),
            );
            store.set_local(
                StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: format!("profile:{iface}"),
                },
                serde_json::json!({
                    "ifname": iface,
                    "ssid": "s",
                    "key": "k",
                    "encryption": "psk2",
                    "tunnel_mode": if splitmac { "gre-raw-crypted" } else { "vxlan" },
                }),
                Some(now + 60_000),
            );
            crate::ptk::store_tk(&store, &cmac, aa, "s", true, &tk, &[0x66u8; 16], "ccmp");
        }
        let snaps = crypto_snapshots(&store, 5);
        let all: Vec<String> = snaps
            .into_iter()
            .flat_map(|m| m.into_values().map(|e| e.mac))
            .collect();
        assert_eq!(all, vec![splitmac::mac_str(&split)]);
    }

    #[test]
    fn crypto_snapshot_tracks_owner_and_failover() {
        let now = crate::now_ms();
        let mac = [0x02u8, 0, 0, 0, 0, 0x21];
        let cmac = splitmac::mac_str(&mac);
        let store = Arc::new(StateStore::new("controller0"));
        store.set_local(
            StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        store.set_local(
            StateKey::UserField { client: cmac.clone(), field: "ap".into() },
            serde_json::json!("ap1"),
            Some(now + 60_000),
        );
        store.set_local(
            StateKey::UserField { client: cmac.clone(), field: "owner".into() },
            serde_json::json!("controller0"),
            Some(now + 60_000),
        );
        store.set_local(
            StateKey::UserField { client: cmac.clone(), field: "iface".into() },
            serde_json::json!("w2v102"),
            Some(now + 60_000),
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:w2v102".into() },
            serde_json::json!({"ifname": "w2v102", "tunnel_mode": "gre-raw-crypted"}),
            Some(now + 60_000),
        );
        crate::ptk::store_tk(
            &store, &cmac, "86:f3:d5:4f:32:62", "s", true,
            &[0x55u8; 16], &[0x66u8; 16], "ccmp",
        );
        let before = store.owner_mutation_seq();
        assert!(crypto_snapshots(&store, 1)[0].contains_key(&mac));
        assert!(!crypto_snapshots(&Arc::new(StateStore::new("controller1")), 1)[0]
            .contains_key(&mac));
        // Owner moves to the peer: controller0 drops its crypto entry and
        // controller1 gains it, so only one controller owns the PN space.
        store.set_local(
            StateKey::UserField { client: cmac.clone(), field: "owner".into() },
            serde_json::json!("controller1"),
            Some(now + 60_000),
        );
        assert!(store.owner_mutation_seq() > before);
        assert!(!crypto_snapshots(&store, 1)[0].contains_key(&mac));
        // Owner uplink failure hands proxy/dataplane ownership to peer.
        store.set_local(
            StateKey::UserField { client: "controller:controller0".into(), field: "uplink".into() },
            serde_json::json!(false),
            None,
        );
        store.set_local(
            StateKey::UserField { client: cmac.clone(), field: "owner".into() },
            serde_json::json!("controller0"),
            Some(now + 60_000),
        );
        assert!(!crypto_snapshots(&store, 1)[0].contains_key(&mac),
                "owner uplink down: owner must not transmit");
    }

    #[test]
    fn crypto_snapshot_is_sharded_by_client_mac() {
        let store = StateStore::new("supervisor-test");
        let shards = 5;
        let mut expected = vec![Vec::new(); shards];
        for i in 0..20u8 {
            let mac = [0x02, 0, 0, 0, 0, i];
            let aa = "6e:63:f8:51:d9:52";
            crate::ptk::store_tk(
                &store,
                &splitmac::mac_str(&mac),
                aa,
                "s",
                true,
                &[i; 16],
                &[i; 16],
                if i % 2 == 0 { "ccmp" } else { "gcmp" },
            );
            expected[shard_for_mac(&mac, shards)].push(splitmac::mac_str(&mac));
        }
        let snaps = crypto_snapshots(&store, shards);
        for (s, snap) in snaps.iter().enumerate() {
            let mut got: Vec<String> = snap.values().map(|e| e.mac.clone()).collect();
            got.sort();
            let mut want = expected[s].clone();
            want.sort();
            assert_eq!(got, want, "shard {s}");
        }
    }

    #[tokio::test]
    async fn supervisor_ready_pushes_snapshots_and_accepts_octets() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let store = Arc::new(StateStore::new("sup-proto"));
        let client = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        crate::ptk::store_tk(
            &store,
            &splitmac::mac_str(&client),
            &splitmac::mac_str(&bssid),
            "s",
            true,
            &[0x33u8; 16],
            &[0x44u8; 16],
            "gcmp",
        );
        let shards = 5usize;
        let shard = shard_for_mac(&client, shards);
        let state = Arc::new(Mutex::new(CtrlState {
            workers: (0..shards).map(|_| None).collect(),
            next_conn: 0,
            ready: vec![false; shards],
            ifaces: vec![("gre-eth0.100".into(), 7)],
            iface_gen: 2,
            crypto: crypto_snapshots(&store, shards),
            acl_roles: Vec::new(),
            acl_clients: HashMap::new(),
        }));
        let (server, client_sock) = std::os::unix::net::UnixStream::pair().unwrap();
        server.set_nonblocking(true).unwrap();
        client_sock.set_nonblocking(true).unwrap();
        let server = tokio::net::UnixStream::from_std(server).unwrap();
        let client_sock = tokio::net::UnixStream::from_std(client_sock).unwrap();
        let task = tokio::spawn(handle_conn(server, state.clone(), store.clone(), shards));
        let (rd, mut wr) = client_sock.into_split();
        let mut lines = BufReader::new(rd).lines();

        for msg in [
            WorkerMsg::Hello { shard },
            WorkerMsg::Ready { shard },
        ] {
            let mut line = serde_json::to_vec(&msg).unwrap();
            line.push(b'\n');
            wr.write_all(&line).await.unwrap();
        }
        let l1 = lines.next_line().await.unwrap().unwrap();
        let l2 = lines.next_line().await.unwrap().unwrap();
        let l3 = lines.next_line().await.unwrap().unwrap();
        let m1: CtrlMsg = serde_json::from_str(&l1).unwrap();
        let m2: CtrlMsg = serde_json::from_str(&l2).unwrap();
        let m3: CtrlMsg = serde_json::from_str(&l3).unwrap();
        match m1 {
            CtrlMsg::Ifaces { gen, active } => {
                assert_eq!(gen, 2);
                assert_eq!(active, vec![("gre-eth0.100".to_string(), 7)]);
            }
            other => panic!("expected ifaces, got {other:?}"),
        }
        match m2 {
            CtrlMsg::Crypto { entries } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].mac, splitmac::mac_str(&client));
                assert_eq!(entries[0].kind, "gcmp");
            }
            other => panic!("expected crypto, got {other:?}"),
        }
        match m3 {
            CtrlMsg::Acl { roles, clients } => {
                assert!(roles.is_empty());
                assert!(clients.is_empty());
            }
            other => panic!("expected acl, got {other:?}"),
        }
        let oct = WorkerMsg::Octets {
            entries: vec![(splitmac::mac_str(&client), 123, 456)],
        };
        let mut line = serde_json::to_vec(&oct).unwrap();
        line.push(b'\n');
        wr.write_all(&line).await.unwrap();
        for _ in 0..100 {
            if crate::dataplane::octets_for(&client) == (123, 456) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(crate::dataplane::octets_for(&client), (123, 456));
        drop(wr);
        let _ = task.await;
    }

    #[test]
    fn replace_local_does_not_queue_peer_sync() {
        let store = StateStore::new("replace-test");
        let key = StateKey::UserField { client: "c".into(), field: "tk".into() };
        store.replace_local(key, serde_json::json!({"x": 1}), Some(100));
        assert_eq!(store.pending_len(), 0);
        assert_eq!(store.get(&StateKey::UserField { client: "c".into(), field: "tk".into() }, 50), Some(serde_json::json!({"x": 1})));
    }
}

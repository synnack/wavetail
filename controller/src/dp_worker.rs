//! Dataplane shard worker process.
//!
//! Each worker owns one CPU, one TAP device (`split<N>`), one uplink
//! `AF_PACKET` socket (kernel fanout by client-MAC hash), one downlink TX
//! socket, and all per-client mutable state for its shard. The control plane
//! pushes rare state snapshots/interface maps over a Unix socket; packet
//! processing has no per-packet IPC or shared locks.
//!
//! Protocol references: 802.11-2020 §9.2.4.1.4 (ToDS/FromDS), §9.2.4.4
//! (Sequence Control), §9.2.4.5 (QoS/TID/A-MSDU), §9.3.2.1 (raw data frame),
//! §9.3.2.2 (A-MSDU), §12.5.3.3/§12.5.3.4 (CCMP encapsulation/decapsulation),
//! §12.5.5.3/§12.5.5.4 (GCMP), §12.7.1 (key hierarchy), RFC 3610 (CCM),
//! RFC 4106 (GCM), and RFC 2131/8415 (DHCP relay on the worker path).

use crate::dataplane::{self, ClientTx, FastMap, Shared};
use crate::dp_protocol::{
    attach_accept_filter, attach_packet_fanout_cbpf, hex_encode, CtrlMsg, CryptoEntry,
    WorkerMsg,
};
use crate::{StateKey, StateStore};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// TAP read buffer. 4096 covers a full-MTU raw 802.11 chunk plus headers.
const IO_BUF_SIZE: usize = 4096;
/// Maximum downlink frames drained per poll event and batched together.
const TAP_BATCH_MAX: usize = 4;
/// Event-loop poll timeout: long enough to batch, short enough to keep
/// per-client octet accounting flush intervals accurate.
const TAP_POLL_TIMEOUT_MS: libc::c_int = 50;
/// VLAN map refresh cadence (client VLANs are hot-path reads).
const VLAN_REFRESH_MS: u64 = 500;
/// Per-client octet counters are flushed to the store on this cadence.
const OCTET_FLUSH_MS: u64 = 200;
use std::time::{Duration, Instant};

struct Worker {
    shared: Shared,
    crypto_cache: FastMap<[u8; 6], crate::splitmac::ClientCrypto>,
    crypto_seq: u64,
    acl_cache: crate::acl::AclCache,
    last_pn: FastMap<([u8; 6], u8, [u8; 16]), u64>,
    local_ifaces: FastMap<[u8; 6], Arc<str>>,
    uplink_scratch: Vec<u8>,
    uplink_batch_scratch: [Vec<u8>; TAP_BATCH_MAX],
    reasm: crate::splitmac::ChunkReassembler,
    last_expire: u64,
    tx_state: FastMap<[u8; 6], ClientTx>,
    ifnames: std::collections::HashMap<i32, Arc<str>>,
    known_clients: HashSet<[u8; 6]>,
    tap_fd: RawFd,
    rx_fd: RawFd,
    tx_fd: RawFd,
    ctrl: UnixStream,
    ctrl_inbuf: Vec<u8>,
    last_octet_flush: Instant,
    last_vlan_refresh: Instant,
}

fn send_ctrl(ctrl: &mut UnixStream, msg: &WorkerMsg) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    line.push(b'\n');
    ctrl.write_all(&line)
}

fn expire_key(store: &StateStore, client: &str, field: &str) {
    store.replace_local(
        StateKey::UserField { client: client.to_string(), field: field.into() },
        serde_json::Value::Null,
        Some(0),
    );
}

fn apply_crypto_entry(shared: &Shared, e: &CryptoEntry) -> Option<[u8; 6]> {
    let mac = crate::splitmac::parse_mac(&e.mac)?;
    let client = e.mac.clone();
    if e.vlan != 0 {
        shared.store.replace_local(
            StateKey::UserField { client: client.clone(), field: "vlan".into() },
            serde_json::json!(e.vlan),
            Some(e.expires_at_ms),
        );
    } else {
        expire_key(&shared.store, &client, "vlan");
    }
    shared.store.replace_local(
        StateKey::UserField { client: client.clone(), field: "raw_chunk_size".into() },
        serde_json::json!(e.raw_chunk_size),
        Some(e.expires_at_ms),
    );
    match e.kind.as_str() {
        "open" => {
            expire_key(&shared.store, &client, "tk");
            shared.store.replace_local(
                StateKey::UserField { client, field: "open_bss".into() },
                serde_json::json!({"bssid": e.aa}),
                Some(e.expires_at_ms),
            );
        }
        kind => {
            expire_key(&shared.store, &client, "open_bss");
            shared.store.replace_local(
                StateKey::UserField { client, field: "tk".into() },
                serde_json::json!({
                    "kck_verified": true,
                    "tk": e.tk,
                    "aa": e.aa,
                    "suite": if kind == "gcmp" { "gcmp" } else { "ccmp" },
                }),
                Some(e.expires_at_ms),
            );
        }
    }
    Some(mac)
}

fn expire_crypto_client(shared: &Shared, client: &str) {
    expire_key(&shared.store, client, "tk");
    expire_key(&shared.store, client, "open_bss");
    expire_key(&shared.store, client, "vlan");
    expire_key(&shared.store, client, "raw_chunk_size");
}

fn apply_crypto_snapshot(shared: &Shared, entries: &[CryptoEntry], known: &mut HashSet<[u8; 6]>) {
    let mut new_clients = HashSet::new();
    for e in entries {
        if let Some(mac) = apply_crypto_entry(shared, e) {
            new_clients.insert(mac);
        }
    }
    for mac in known.iter() {
        if !new_clients.contains(mac) {
            expire_crypto_client(shared, &crate::splitmac::mac_str(mac));
        }
    }
    *known = new_clients;
}

fn refresh_cached_entry(w: &mut Worker, e: &CryptoEntry, now: u64) {
    let Some(mac) = crate::splitmac::parse_mac(&e.mac) else { return };
    match crate::splitmac::load_client_crypto(&w.shared.store, &e.mac, now) {
        Some(c) if now < c.expires_at_ms => {
            w.crypto_cache.insert(mac, c);
        }
        _ => {
            w.crypto_cache.remove(&mac);
        }
    }
}

fn handle_ctrl_msg(w: &mut Worker, msg: CtrlMsg) -> bool {
    match msg {
        CtrlMsg::Ifaces { gen, active } => {
            let mut map = FastMap::default();
            for (name, idx) in active {
                map.insert(name, idx);
            }
            if let Ok(mut guard) = w.shared.active_ifaces.write() {
                *guard = map;
            }
            w.shared.iface_gen.store(gen, Ordering::Release);
            true
        }
        CtrlMsg::Crypto { entries } => {
            apply_crypto_snapshot(&w.shared, &entries, &mut w.known_clients);
            w.crypto_cache.clear();
            let now = crate::now_ms_coarse();
            for e in &entries {
                refresh_cached_entry(w, e, now);
            }
            w.crypto_seq = w.shared.store.crypto_mutation_seq();
            true
        }
        CtrlMsg::CryptoDelta { entries, removed } => {
            for mac_s in &removed {
                if let Some(mac) = crate::splitmac::parse_mac(mac_s) {
                    expire_crypto_client(&w.shared, mac_s);
                    w.crypto_cache.remove(&mac);
                    w.known_clients.remove(&mac);
                    // Drop PN state so a later failback re-initializes the
                    // downlink PN from the wall clock instead of replaying
                    // a lower sequence than the failover owner used.
                    w.tx_state.remove(&mac);
                }
            }
            let now = crate::now_ms_coarse();
            for e in &entries {
                if let Some(mac) = apply_crypto_entry(&w.shared, e) {
                    w.known_clients.insert(mac);
                    refresh_cached_entry(w, e, now);
                    // New/changed owner or key: restart the downlink PN
                    // space from the current clock.
                    w.tx_state.remove(&mac);
                }
            }
            w.crypto_seq = w.shared.store.crypto_mutation_seq();
            true
        }
        CtrlMsg::Acl { roles, clients } => {
            w.acl_cache.set_snapshot(&roles, &clients);
            true
        }
        CtrlMsg::AclDelta { clients } => {
            w.acl_cache.apply_delta(&clients);
            true
        }
        CtrlMsg::Shutdown => false,
    }
}

/// Flush up to four queued downlink frames for one CCMP client through the
/// variable-length CCMP batch path (802.11-2020 §12.5.3.3; PN/SC per
/// §9.2.4.4 and replay window §12.5.3.4).
fn flush_downlink_group(
    w: &mut Worker,
    tx_fd: RawFd,
    group_client: &mut Option<[u8; 6]>,
    group_crypto: &mut Option<crate::splitmac::ClientCrypto>,
    group_frames: &mut Vec<&[u8]>,
    now: u64,
) {
    if let (Some(client), Some(crypto)) = (*group_client, group_crypto.as_ref()) {
        if group_frames.len() == 4 && crypto.kind == crate::splitmac::CryptoKind::Ccmp {
            let eths: [&[u8]; 4] = [
                group_frames[0],
                group_frames[1],
                group_frames[2],
                group_frames[3],
            ];
            dataplane::send_downlink_batch4_with(
                &w.shared,
                &mut w.tx_state,
                client,
                crypto,
                &eths,
                now,
                &mut |idx, wire| dataplane::send_wire(tx_fd, idx, wire),
            );
        } else {
            for eth in group_frames.iter() {
                dataplane::send_downlink_single_with(
                    &w.shared,
                    &mut w.tx_state,
                    client,
                    crypto,
                    eth,
                    now,
                    &mut |idx, wire| dataplane::send_wire(tx_fd, idx, wire),
                );
            }
        }
    }
    group_frames.clear();
    *group_client = None;
    *group_crypto = None;
}

/// Process a batch of TAP downlink Ethernet frames: VLAN tag/ACL checks,
/// per-client crypto lookup, unicast batching, and per-client multicast
/// replication (802.11-2020 §9.3.2.1/§9.3.2.2, §12.5.3.3/§12.5.5.3).
fn handle_downlink_batch(w: &mut Worker, frames: &[Vec<u8>], vids: &[u16], now: u64) {
    use crate::wire::{ETH_ALEN, ETH_HDR_LEN, MAC_MULTICAST_BIT};
    let default_vlan = w.shared.split_default_vlan.load(Ordering::Relaxed);
    let tx_fd = w.tx_fd;
    let mut group_client: Option<[u8; 6]> = None;
    let mut group_crypto: Option<crate::splitmac::ClientCrypto> = None;
    let mut group_frames: Vec<&[u8]> = Vec::with_capacity(4);
    for (frame, &vid) in frames.iter().zip(vids.iter()) {
        let frame = frame.as_slice();
        if frame.len() < ETH_HDR_LEN {
            continue;
        }
        let mut dst = [0u8; ETH_ALEN];
        dst.copy_from_slice(&frame[0..ETH_ALEN]);
        if dst[0] & MAC_MULTICAST_BIT != 0 {
            flush_downlink_group(
                w, tx_fd, &mut group_client, &mut group_crypto, &mut group_frames, now,
            );
            let seq = w.shared.store.crypto_mutation_seq();
            if seq != w.crypto_seq {
                dataplane::sync_crypto_cache(&w.shared.store, &mut w.crypto_cache, now);
                w.crypto_seq = seq;
            }
            for (client, crypto) in &w.crypto_cache {
                if now >= crypto.expires_at_ms
                    || dataplane::effective_client_vlan(crypto.vlan, default_vlan) != vid
                {
                    continue;
                }
                if !w.acl_cache.allows_local(client, frame, true) {
                    continue;
                }
                let client = *client;
                dataplane::send_downlink_single_with(
                    &w.shared,
                    &mut w.tx_state,
                    client,
                    crypto,
                    frame,
                    now,
                    &mut |idx, wire| dataplane::send_wire(tx_fd, idx, wire),
                );
            }
            continue;
        }
        let Some((dst, crypto)) = dataplane::prepare_downlink_frame(
            &w.shared,
            &mut w.crypto_cache,
            &mut w.crypto_seq,
            frame,
            now,
        ) else {
            continue;
        };
        if dataplane::effective_client_vlan(crypto.vlan, default_vlan) != vid {
            continue;
        }
        if !w.acl_cache.allows_local(&dst, frame, true) {
            continue;
        }
        let same_group = group_client == Some(dst)
            && group_crypto.as_ref().is_some_and(|c| {
                c.kind == crypto.kind && c.tk == crypto.tk && c.aa == crypto.aa
            });
        if !same_group {
            flush_downlink_group(
                w, tx_fd, &mut group_client, &mut group_crypto, &mut group_frames, now,
            );
            group_client = Some(dst);
            group_crypto = Some(crypto);
        }
        group_frames.push(frame);
        if group_frames.len() == 4 {
            flush_downlink_group(
                w, tx_fd, &mut group_client, &mut group_crypto, &mut group_frames, now,
            );
        }
    }
    flush_downlink_group(
        w, tx_fd, &mut group_client, &mut group_crypto, &mut group_frames, now,
    );
}

fn resolve_worker_ifname(w: &mut Worker, ifindex: i32) -> Option<Arc<str>> {
    if let Some(name) = w.ifnames.get(&ifindex) {
        return Some(name.clone());
    }
    let name: Arc<str> = Arc::from(dataplane::ifname_for_index(ifindex)?);
    w.ifnames.insert(ifindex, name.clone());
    Some(name)
}

fn process_uplink_single_worker(
    w: &mut Worker,
    frame: &[u8],
    ifname: &Arc<str>,
    now: u64,
    eapol_pending: &mut Vec<Vec<u8>>,
) {
    let mut eapol = |full: &[u8]| -> Result<bool, String> {
        if crate::eap_relay::parse_eapol_frame_from_80211(full).is_some() {
            eapol_pending.push(full.to_vec());
            Ok(true)
        } else {
            Ok(false)
        }
    };
    let tap_fd = w.tap_fd;
    let shared = &w.shared;
    let acl_cache = &mut w.acl_cache;
    dataplane::process_uplink_frame(
        shared,
        frame,
        now,
        &mut w.reasm,
        &mut w.last_expire,
        &mut w.crypto_cache,
        &mut w.crypto_seq,
        &mut w.last_pn,
        &mut w.local_ifaces,
        ifname,
        &mut w.uplink_scratch,
        &mut eapol,
        &mut |eth| {
            if eth.len() >= crate::wire::ETH_HDR_LEN {
                let mut src = [0u8; crate::wire::ETH_ALEN];
                src.copy_from_slice(&eth[6..6 + crate::wire::ETH_ALEN]);
                if !acl_cache.allows_local(&src, eth, false) {
                    return;
                }
            }
            let written = unsafe {
                libc::write(
                    tap_fd,
                    eth.as_ptr().cast::<libc::c_void>(),
                    eth.len(),
                )
            };
            if written < 0 {
                dataplane::log_err(
                    shared,
                    format_args!("tap write failed: {}", std::io::Error::last_os_error()),
                );
            }
        },
    );
}

/// Process a group of uplink raw 802.11 frames: try the four-frame CCMP
/// batch decrypt path (802.11-2020 §12.5.3.4), otherwise fall back to the
/// single-frame decrypt/EAPoL/ACL/TAP path.
fn process_uplink_group_worker(
    w: &mut Worker,
    frames: &[&[u8]],
    ifname: &Arc<str>,
    now: u64,
    eapol_pending: &mut Vec<Vec<u8>>,
) {
    if frames.len() == TAP_BATCH_MAX {
        let batch: [&[u8]; TAP_BATCH_MAX] = [
            frames[0],
            frames[1],
            frames[2],
            frames[3],
        ];
        let tap_fd = w.tap_fd;
        let shared = &w.shared;
        let acl_cache = &mut w.acl_cache;
        let handled = dataplane::process_uplink_batch4(
            shared,
            &batch,
            now,
            &mut w.crypto_cache,
            &mut w.crypto_seq,
            &mut w.last_pn,
            &mut w.local_ifaces,
            ifname,
            &mut w.uplink_batch_scratch,
            &mut |eth| {
                if eth.len() >= crate::wire::ETH_HDR_LEN {
                    let mut src = [0u8; crate::wire::ETH_ALEN];
                    src.copy_from_slice(&eth[6..6 + crate::wire::ETH_ALEN]);
                    if !acl_cache.allows_local(&src, eth, false) {
                        return;
                    }
                }
                let written = unsafe {
                    libc::write(
                        tap_fd,
                        eth.as_ptr().cast::<libc::c_void>(),
                        eth.len(),
                    )
                };
                if written < 0 {
                    dataplane::log_err(
                        shared,
                        format_args!("tap write failed: {}", std::io::Error::last_os_error()),
                    );
                }
            },
        );
        if handled {
            return;
        }
    }
    for frame in frames {
        process_uplink_single_worker(w, frame, ifname, now, eapol_pending);
    }
}

/// Read one downlink Ethernet frame from the TAP into `buf`. The buffer
/// length must be restored to IO_BUF_SIZE before every read: truncating it
/// to the previous (possibly tiny ARP/ND) frame would silently truncate every
/// subsequent larger frame.
fn read_tap_frame(fd: RawFd, buf: &mut Vec<u8>) -> isize {
    if buf.len() != IO_BUF_SIZE {
        buf.resize(IO_BUF_SIZE, 0);
    }
    let n = unsafe {
        libc::read(
            fd,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
        )
    };
    if n > 0 {
        buf.truncate(n as usize);
    }
    n
}

fn pin_to_cpu(cpu: usize) {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
    }
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn run_from_args() -> Result<(), Box<dyn std::error::Error>> {
    let mut shard = 0usize;
    let mut shards = 1usize;
    let mut ctrl_path = String::new();
    let mut cpu = 0usize;
    let mut fanout_id = 0u16;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--shard" => shard = args.next().ok_or("--shard requires value")?.parse()?,
            "--shards" => shards = args.next().ok_or("--shards requires value")?.parse()?,
            "--ctrl" => ctrl_path = args.next().ok_or("--ctrl requires path")?,
            "--cpu" => cpu = args.next().ok_or("--cpu requires value")?.parse()?,
            "--fanout-id" => fanout_id = args.next().ok_or("--fanout-id requires value")?.parse()?,
            "--help" | "-h" => {
                eprintln!("usage: wavetail-dp-worker --shard N --shards M --ctrl PATH --cpu CPU --fanout-id ID");
                return Ok(());
            }
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    if ctrl_path.is_empty() || shards == 0 || shard >= shards {
        return Err("invalid worker arguments".into());
    }

    pin_to_cpu(cpu);
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
    }

    let mut ctrl = UnixStream::connect(&ctrl_path)?;
    send_ctrl(&mut ctrl, &WorkerMsg::Hello { shard })?;

    let tap_name = format!("split{shard}");
    let tap_fd = dataplane::create_tap_named(&tap_name)?;
    let mut rx_fd = dataplane::open_packet_socket(dataplane::WAVETAIL_ETH_P)?;
    if let Err(e) = attach_packet_fanout_cbpf(rx_fd, fanout_id, shards as u32) {
        eprintln!(
            "dp-worker[{shard}]: PACKET_FANOUT_CBPF failed ({e}); falling back to per-socket accept filter"
        );
        unsafe { libc::close(rx_fd) };
        rx_fd = dataplane::open_packet_socket(dataplane::WAVETAIL_ETH_P)?;
        attach_accept_filter(rx_fd, shards as u32, shard as u32)?;
    }
    let tx_fd = dataplane::open_packet_socket(0)?;

    let shared = Shared {
        store: Arc::new(StateStore::new(format!("dp-worker-{shard}"))),
        client_ifaces: RwLock::new(FastMap::default()),
        active_ifaces: Arc::new(RwLock::new(FastMap::default())),
        iface_gen: AtomicU64::new(0),
        log_count: AtomicU64::new(0),
        split_default_vlan: AtomicU16::new(dataplane::read_split_default_vlan()),
    };

    let mut w = Worker {
        shared,
        crypto_cache: FastMap::default(),
        crypto_seq: u64::MAX,
        acl_cache: crate::acl::AclCache::new(),
        last_pn: FastMap::default(),
        local_ifaces: FastMap::default(),
        uplink_scratch: Vec::new(),
        uplink_batch_scratch: std::array::from_fn(|_| Vec::new()),
        reasm: crate::splitmac::ChunkReassembler::new(),
        last_expire: 0,
        tx_state: FastMap::default(),
        ifnames: std::collections::HashMap::new(),
        known_clients: HashSet::new(),
        tap_fd,
        rx_fd,
        tx_fd,
        ctrl,
        ctrl_inbuf: Vec::new(),
        last_octet_flush: Instant::now(),
        last_vlan_refresh: Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
    };
    send_ctrl(&mut w.ctrl, &WorkerMsg::Ready { shard })?;

    let mut tap_bufs: [Vec<u8>; TAP_BATCH_MAX] =
        std::array::from_fn(|_| vec![0u8; IO_BUF_SIZE]);
    let mut tap_vids = [0u16; TAP_BATCH_MAX];
    let mut rx_bufs: [Vec<u8>; TAP_BATCH_MAX] =
        std::array::from_fn(|_| vec![0u8; IO_BUF_SIZE]);
    let mut rx_lens = [0usize; TAP_BATCH_MAX];
    let mut rx_ifindices = [0i32; TAP_BATCH_MAX];
    loop {
        let mut fds = [
            libc::pollfd { fd: w.tap_fd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: w.rx_fd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: w.ctrl.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, TAP_POLL_TIMEOUT_MS) };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        if fds[2].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            let mut buf = [0u8; IO_BUF_SIZE];
            match w.ctrl.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    w.ctrl_inbuf.extend_from_slice(&buf[..n]);
                    while let Some(pos) = w.ctrl_inbuf.iter().position(|b| *b == b'\n') {
                        let line: Vec<u8> = w.ctrl_inbuf.drain(..=pos).collect();
                        let line = &line[..line.len().saturating_sub(1)];
                        if line.is_empty() {
                            continue;
                        }
                        match serde_json::from_slice::<CtrlMsg>(line) {
                            Ok(msg) => {
                                if !handle_ctrl_msg(&mut w, msg) {
                                    return Ok(());
                                }
                            }
                            Err(e) => eprintln!("dp-worker[{shard}]: bad control message: {e}"),
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        if w.last_vlan_refresh.elapsed() >= Duration::from_millis(VLAN_REFRESH_MS) {
            w.last_vlan_refresh = Instant::now();
            if let Some(v) = dataplane::read_split_default_vlan_opt() {
                w.shared.split_default_vlan.store(v, Ordering::Relaxed);
            }
        }
        if fds[0].revents & libc::POLLIN != 0 {
            let tap_fd = w.tap_fd;
            let mut count = 0usize;
            while count < TAP_BATCH_MAX {
                let n = read_tap_frame(tap_fd, &mut tap_bufs[count]);
                if n <= 0 {
                    break;
                }
                let default_vlan = w.shared.split_default_vlan.load(Ordering::Relaxed);
                tap_vids[count] =
                    dataplane::strip_tap_vlan_in_place(&mut tap_bufs[count], default_vlan);
                count += 1;
                if count == TAP_BATCH_MAX {
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: tap_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
                if ready <= 0 || pfd.revents & libc::POLLIN == 0 {
                    break;
                }
            }
            if count > 0 {
                let now = crate::now_ms_coarse();
                handle_downlink_batch(
                    &mut w,
                    &tap_bufs[..count],
                    &tap_vids[..count],
                    now,
                );
            }
        }
        if fds[1].revents & libc::POLLIN != 0 {
            let rx_fd = w.rx_fd;
            let mut count = 0usize;
            while count < TAP_BATCH_MAX {
                let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                let mut slen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                let n = unsafe {
                    libc::recvfrom(
                        rx_fd,
                        rx_bufs[count].as_mut_ptr().cast::<libc::c_void>(),
                        rx_bufs[count].len(),
                        0,
                        (&raw mut sll).cast::<libc::sockaddr>(),
                        &mut slen,
                    )
                };
                if n <= 0 {
                    break;
                }
                if sll.sll_pkttype == dataplane::PACKET_OUTGOING {
                    // Drain outgoing copies without consuming a batch slot.
                    continue;
                }
                rx_lens[count] = n as usize;
                rx_ifindices[count] = sll.sll_ifindex;
                count += 1;
                if count == TAP_BATCH_MAX {
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: rx_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
                if ready <= 0 || pfd.revents & libc::POLLIN == 0 {
                    break;
                }
            }
            if count > 0 {
                let now = crate::now_ms_coarse();
                let mut eapol_pending: Vec<Vec<u8>> = Vec::new();
                let mut start = 0usize;
                while start < count {
                    let ifindex = rx_ifindices[start];
                    let mut end = start + 1;
                    while end < count && rx_ifindices[end] == ifindex {
                        end += 1;
                    }
                    let Some(ifname) = resolve_worker_ifname(&mut w, ifindex) else {
                        start = end;
                        continue;
                    };
                    if !ifname.starts_with("gre-") {
                        start = end;
                        continue;
                    }
                    let group: Vec<&[u8]> = (start..end)
                        .map(|i| &rx_bufs[i][..rx_lens[i]])
                        .collect();
                    process_uplink_group_worker(
                        &mut w,
                        &group,
                        &ifname,
                        now,
                        &mut eapol_pending,
                    );
                    start = end;
                }
                for raw in eapol_pending {
                    let _ = send_ctrl(
                        &mut w.ctrl,
                        &WorkerMsg::Eapol { raw: hex_encode(&raw) },
                    );
                }
            }
        }
        if w.last_octet_flush.elapsed() >= Duration::from_millis(OCTET_FLUSH_MS) {
            w.last_octet_flush = Instant::now();
            let entries: Vec<(String, u64, u64)> = dataplane::octets_take()
                .into_iter()
                .map(|(mac, (i, o))| (crate::splitmac::mac_str(&mac), i, o))
                .collect();
            if !entries.is_empty() {
                let _ = send_ctrl(&mut w.ctrl, &WorkerMsg::Octets { entries });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_snapshot_replaces_local_state_without_queueing() {
        let shared = Shared {
            store: Arc::new(StateStore::new("worker-test")),
            client_ifaces: RwLock::new(FastMap::default()),
            active_ifaces: Arc::new(RwLock::new(FastMap::default())),
            iface_gen: AtomicU64::new(0),
            log_count: AtomicU64::new(0),
            split_default_vlan: AtomicU16::new(0),
        };
        let mut known = HashSet::new();
        let client = [0x02, 0, 0, 0, 0, 0x21];
        let bssid = [0x02, 0, 0, 0, 0, 0x31];
        let mac = crate::splitmac::mac_str(&client);
        let aa = crate::splitmac::mac_str(&bssid);
        let now = crate::now_ms();
        apply_crypto_snapshot(
            &shared,
            &[CryptoEntry {
                mac: mac.clone(),
                kind: "gcmp".into(),
                tk: "11".repeat(16),
                aa: aa.clone(),
                vlan: 0,
                raw_chunk_size: crate::splitmac::MAX_RAW_CHUNK as u16,
                expires_at_ms: now + 60_000,
            }],
            &mut known,
        );
        let c = crate::splitmac::load_client_crypto(&shared.store, &mac, now).unwrap();
        assert_eq!(c.kind, crate::splitmac::CryptoKind::Gcmp);
        assert_eq!(c.aa, bssid);
        assert_eq!(shared.store.pending_len(), 0, "worker snapshots must not queue peer sync");

        apply_crypto_snapshot(
            &shared,
            &[CryptoEntry {
                mac: mac.clone(),
                kind: "open".into(),
                tk: String::new(),
                aa: aa.clone(),
                vlan: 0,
                raw_chunk_size: crate::splitmac::MAX_RAW_CHUNK as u16,
                expires_at_ms: now + 60_000,
            }],
            &mut known,
        );
        let c = crate::splitmac::load_client_crypto(&shared.store, &mac, now).unwrap();
        assert_eq!(c.kind, crate::splitmac::CryptoKind::Open);

        apply_crypto_snapshot(&shared, &[], &mut known);
        assert!(crate::splitmac::load_client_crypto(&shared.store, &mac, now).is_none());
    }
}

#[cfg(test)]
mod tx_reset_tests {
    use super::*;
    use crate::dataplane::ClientTx;
    use crate::splitmac::CryptoKind;

    #[test]
    fn tap_read_restores_full_buffer_for_larger_frames() {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let small = [0x55u8; 42];
        let large = [0xaau8; 200];
        assert_eq!(
            unsafe { libc::write(fds[1], small.as_ptr().cast::<libc::c_void>(), small.len()) },
            42
        );
        let mut buf = vec![0u8; IO_BUF_SIZE];
        assert_eq!(read_tap_frame(fds[0], &mut buf), 42);
        assert_eq!(buf.len(), 42);
        assert_eq!(
            unsafe { libc::write(fds[1], large.as_ptr().cast::<libc::c_void>(), large.len()) },
            200
        );
        assert_eq!(read_tap_frame(fds[0], &mut buf), 200);
        assert_eq!(buf.len(), 200, "buffer length must be restored between frames");
        assert_eq!(&buf[..4], &[0xaa; 4]);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn crypto_removal_resets_downlink_pn_for_failback() {
        let tk = [0x5au8; 16];
        let mac = [0x02u8, 0, 0, 0, 0, 0x31];
        let mut tx_state: FastMap<[u8; 6], ClientTx> = FastMap::default();
        let mut old_owner = ClientTx::default();
        let (_, _pn_old) = old_owner.next(CryptoKind::Ccmp, &tk, 1_000);
        let (_, pn_old2) = old_owner.next(CryptoKind::Ccmp, &tk, 1_000);
        tx_state.insert(mac, old_owner);
        // Failover owner starts later with a higher PN base.
        let mut failover = ClientTx::default();
        let (_, pn_failover) = failover.next(CryptoKind::Ccmp, &tk, 2_000);
        assert!(pn_failover > pn_old2);
        // Failback removes and re-adds the client; the fresh PN base must
        // advance past the failover owner's frames.
        tx_state.remove(&mac);
        let mut returned = ClientTx::default();
        let (_, pn_returned) = returned.next(CryptoKind::Ccmp, &tk, 3_000);
        assert!(pn_returned > pn_failover);
        tx_state.insert(mac, returned);
        assert!(tx_state.contains_key(&mac));
    }
}

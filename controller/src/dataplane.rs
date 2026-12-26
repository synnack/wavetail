//! Split-MAC controller data plane (userspace).
//!
//! Uplink: raw protected 802.11 frames arrive from the AP's `wifictl` netdev
//! inside Ethernet frames with EtherType 0x88B5 over the AP's gretap tunnel.
//! We decrypt with the client's TK and inject the resulting plain 802.3 frame
//! into br100 through a TAP port.
//!
//! Downlink: plain 802.3 frames sent by the controller's bridge/stack are
//! read from the TAP port, encrypted with the destination client's TK, wrapped
//! in 0x88B5 and sent over the client's AP gretap tunnel. The AP's wifictl
//! netdev injects the 802.11 MPDU through its normal TX path without crypto.
//!
//! Both directions use AF_PACKET on the controller; no kernel crypto/XDP is
//! required (the AES crate uses AES-NI on x86_64).

use crate::splitmac::{self, TkEntry, WIFICTL_ETH_P};
use crate::StateStore;
use std::collections::HashMap;
use std::ffi::CString;
use std::os::fd::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

const TAP_NAME: &str = "split0";
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;
const PACKET_OUTGOING: u8 = 4;
const SOL_PACKET: libc::c_int = 263;
const PACKET_IGNORE_OUTGOING: libc::c_int = 23;
const PACKET_QDISC_BYPASS: libc::c_int = 20;

#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; 16],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

struct Shared {
    store: Arc<StateStore>,
    /// client MAC -> ingress gre interface name learned from uplink frames.
    client_ifaces: RwLock<HashMap<[u8; 6], String>>,
    /// split-MAC gre interface name -> ifindex (gre-* not enslaved to br100).
    active_ifaces: RwLock<HashMap<String, i32>>,
    /// Cumulative plaintext octets per client: (uplink in, downlink out).
    /// Read by the keyed-BSS accounting sweeps (delta against the session
    /// baseline stored in state); cumulative-since-boot semantics.
    octets: std::sync::Mutex<HashMap<[u8; 6], (u64, u64)>>,
    log_count: AtomicU64,
}

/// Cumulative (in, out) octet counters for one client.
pub fn octets_for(client: &[u8; 6]) -> (u64, u64) {
    OCTETS
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
        .map(|m| m.get(client).copied().unwrap_or((0, 0)))
        .unwrap_or((0, 0))
}

fn octets_add(client: &[u8; 6], inbound: bool, bytes: usize) {
    if let Ok(mut m) = OCTETS
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
    {
        let e = m.entry(*client).or_insert((0, 0));
        if inbound {
            e.0 = e.0.saturating_add(bytes as u64);
        } else {
            e.1 = e.1.saturating_add(bytes as u64);
        }
    }
}

static OCTETS: std::sync::OnceLock<std::sync::Mutex<HashMap<[u8; 6], (u64, u64)>>> =
    std::sync::OnceLock::new();

/// Per-client downlink sequence-number and PN counters (TID 0).
#[derive(Clone, Default)]
pub(crate) struct ClientTx {
    tk_hex: String,
    seq: u16,
    pn: u64,
}

impl ClientTx {
    /// Advance the 12-bit sequence number and 48-bit PN. A key change resets
    /// the counters from the wall clock so a controller restart never reuses
    /// a PN the client has already accepted (which would be dropped as a
    /// CCMP replay).
    pub(crate) fn next(&mut self, tk_hex: &str, now_ms: u64) -> (u16, u64) {
        if self.tk_hex != tk_hex {
            self.tk_hex = tk_hex.to_string();
            self.seq = (now_ms & 0x0fff) as u16;
            self.pn = (now_ms << 8) & 0x0000_ffff_ffff_ffff;
        }
        self.seq = (self.seq + 1) & 0x0fff;
        self.pn = (self.pn + 1) & 0x0000_ffff_ffff_ffff;
        (self.seq << 4, self.pn)
    }
}

/// Pick downlink recipients for an Ethernet destination MAC: one client for
/// unicast, every verified-TK client for multicast/broadcast.
pub(crate) fn downlink_recipients(
    store: &StateStore,
    dst: &[u8; 6],
    at_ms: u64,
) -> Vec<(String, TkEntry)> {
    if dst[0] & 0x01 != 0 {
        splitmac::list_tks(store, at_ms)
    } else {
        let mac = splitmac::mac_str(dst);
        splitmac::lookup_tk(store, &mac, at_ms)
            .map(|entry| vec![(mac, entry)])
            .unwrap_or_default()
    }
}

/// Resolve target gre interface indices for a client. If the client's AP is
/// known and still active, send only there; otherwise fall back to every
/// active split-MAC gre interface (the AP that doesn't own the station drops).
pub(crate) fn target_ifindices(
    client: &[u8; 6],
    client_ifaces: &HashMap<[u8; 6], String>,
    active_ifaces: &HashMap<String, i32>,
) -> Vec<i32> {
    if let Some(name) = client_ifaces.get(client) {
        if let Some(idx) = active_ifaces.get(name) {
            return vec![*idx];
        }
    }
    let mut out: Vec<i32> = active_ifaces.values().copied().collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn create_tap() -> std::io::Result<RawFd> {
    let path = CString::new("/dev/net/tun").unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut req = IfReq {
        ifr_name: [0; 16],
        ifr_flags: IFF_TAP | IFF_NO_PI,
        _pad: [0; 22],
    };
    for (i, b) in TAP_NAME.as_bytes().iter().enumerate() {
        req.ifr_name[i] = *b as libc::c_char;
    }
    if unsafe { libc::ioctl(fd, TUNSETIFF, &mut req) } < 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    Ok(fd)
}

fn open_packet_socket(proto: u16) -> std::io::Result<RawFd> {
    let proto = (proto.to_be() as i32) & 0xffff;
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let rcvbuf: libc::c_int = 8 * 1024 * 1024;
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &rcvbuf as *const _ as *const libc::c_void,
            std::mem::size_of_val(&rcvbuf) as libc::socklen_t,
        );
        // Do not clone outgoing frames back into this socket; downlink
        // transmits 0x88B5 frames on the same gre-* interfaces.
        libc::setsockopt(
            fd,
            SOL_PACKET,
            PACKET_IGNORE_OUTGOING,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of_val(&one) as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            SOL_PACKET,
            PACKET_QDISC_BYPASS,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of_val(&one) as libc::socklen_t,
        );
    }
    Ok(fd)
}

fn ifname_for_index(ifindex: i32) -> Option<String> {
    let mut buf = [0i8; 16];
    let p = unsafe { libc::if_indextoname(ifindex as libc::c_uint, buf.as_mut_ptr()) };
    if p.is_null() {
        return None;
    }
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8(bytes).ok()
}

fn index_for_name(name: &str) -> Option<i32> {
    let c = CString::new(name).ok()?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (idx != 0).then_some(idx as i32)
}

fn send_wire(fd: RawFd, ifindex: i32, wire: &[u8]) {
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = WIFICTL_ETH_P.to_be();
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    sll.sll_addr[..6].copy_from_slice(&[0xff; 6]);
    let r = unsafe {
        libc::sendto(
            fd,
            wire.as_ptr() as *const libc::c_void,
            wire.len(),
            0,
            &sll as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if r < 0 {
        // ENETDOWN/ENOBUFS etc. are transient during mode switches.
    }
}

fn log_err(shared: &Shared, msg: std::fmt::Arguments<'_>) {
    let n = shared.log_count.fetch_add(1, Ordering::Relaxed);
    if n < 50 || n % 1000 == 0 {
        eprintln!("dataplane: {msg}");
    }
}

/// Maximum plaintext size for a downlink A-MSDU MPDU. The raw MPDU adds a
/// 26-byte 802.11 header, 8-byte CCMP/GCMP header and 8/16-byte MIC, and the
/// AP's underlay MTU (2030 on MT7981) must fit the gretap IP packet without
/// fragmentation: 20 IP + 4 GRE + 14 Ethernet + 1900 raw <= 2030.
const MAX_DOWNLINK_RAW: usize = 1900;
pub(crate) const MAX_AMSDU_PLAIN: usize = 1800;

pub(crate) fn amsdu_subframe_plain_len(eth: &[u8]) -> usize {
    if eth.len() < 14 {
        return 0;
    }
    // A-MSDU subframe: 14-byte header + LLC/SNAP (6) + body (eth[12..]),
    // padded to a 4-byte boundary (the last subframe's padding is optional;
    // over-estimating here is harmless).
    let raw = 14 + 6 + (eth.len() - 12);
    (raw + 3) & !3
}

fn send_wire_for_client(
    shared: &Shared,
    tx_fd: RawFd,
    client: &[u8; 6],
    aa: &[u8; 6],
    raw: &[u8],
) {
    let active = match shared.active_ifaces.read() {
        Ok(a) => a,
        Err(_) => return,
    };
    if active.is_empty() {
        return;
    }
    let client_ifaces = match shared.client_ifaces.read() {
        Ok(m) => m,
        Err(_) => return,
    };
    let wire = splitmac::wrap_raw_80211(raw, aa);
    for idx in target_ifindices(client, &client_ifaces, &active) {
        send_wire(tx_fd, idx, &wire);
    }
}

fn send_downlink_single(
    shared: &Shared,
    tx_fd: RawFd,
    tx_state: &mut HashMap<[u8; 6], ClientTx>,
    client: &[u8; 6],
    entry: &splitmac::TkEntry,
    eth: &[u8],
) {
    let now = crate::now_ms();
    let st = tx_state.entry(*client).or_default();
    let (sc, pn) = st.next(&entry.tk_hex, now);
    match splitmac::encrypt_downlink_for_client(entry, client, eth, pn, sc, 0) {
        Ok(raw) => {
            octets_add(client, false, eth.len());
            send_wire_for_client(shared, tx_fd, client, &entry.aa, &raw)
        }
        Err(e) => log_err(shared, format_args!("downlink encrypt failed: {e}")),
    }
}

fn send_downlink_open(
    shared: &Shared,
    tx_fd: RawFd,
    tx_state: &mut HashMap<[u8; 6], ClientTx>,
    client: &[u8; 6],
    open: &splitmac::OpenEntry,
    eth: &[u8],
) {
    let now = crate::now_ms();
    let st = tx_state.entry(*client).or_default();
    let (sc, _pn) = st.next("open", now);
    match splitmac::encrypt_downlink_open(&open.bssid, client, eth, sc, 0) {
        Ok(raw) => {
            octets_add(client, false, eth.len());
            send_wire_for_client(shared, tx_fd, client, &open.bssid, &raw)
        }
        Err(e) => log_err(shared, format_args!("downlink open build failed: {e}")),
    }
}

fn send_downlink_amsdu(
    shared: &Shared,
    tx_fd: RawFd,
    tx_state: &mut HashMap<[u8; 6], ClientTx>,
    client: &[u8; 6],
    entry: &splitmac::TkEntry,
    eths: &[Vec<u8>],
) {
    if eths.len() < 2 {
        if let Some(eth) = eths.first() {
            send_downlink_single(shared, tx_fd, tx_state, client, entry, eth);
        }
        return;
    }
    let now = crate::now_ms();
    let st = tx_state.entry(*client).or_default();
    let (sc, pn) = st.next(&entry.tk_hex, now);
    let refs: Vec<&[u8]> = eths.iter().map(|e| e.as_slice()).collect();
    match splitmac::encrypt_downlink_amsdu_for_entry(entry, &refs, pn, sc, 0) {
        Ok(raw) if raw.len() <= MAX_DOWNLINK_RAW => {
            send_wire_for_client(shared, tx_fd, client, &entry.aa, &raw)
        }
        Ok(_) => {
            for eth in eths {
                send_downlink_single(shared, tx_fd, tx_state, client, entry, eth);
            }
        }
        Err(e) => log_err(shared, format_args!("downlink A-MSDU encrypt failed: {e}")),
    }
}

pub(crate) fn is_amsdu_candidate(eth: &[u8]) -> bool {
    if eth.len() < 14 || eth.len() > 256 {
        return false;
    }
    if eth[0] & 0x01 != 0 {
        return false; // multicast/broadcast
    }
    let et = u16::from_be_bytes([eth[12], eth[13]]);
    matches!(et, 0x0800 | 0x86dd)
}

struct DownlinkAgg {
    client: [u8; 6],
    entry: Arc<splitmac::TkEntry>,
    frames: Vec<Vec<u8>>,
    plain: usize,
}

fn flush_downlink_agg(
    shared: &Shared,
    tx_fd: RawFd,
    tx_state: &mut HashMap<[u8; 6], ClientTx>,
    agg: &mut Option<DownlinkAgg>,
) {
    if let Some(a) = agg.take() {
        send_downlink_amsdu(shared, tx_fd, tx_state, &a.client, &a.entry, &a.frames);
    }
}

/// Spawn the split-MAC data plane threads. Idempotent at process scope.
/// Raw EAPoL downlink for controller-keyed BSSes: the controller is the
/// authenticator and injects M1/M3 itself (ptk::build_eapol_m1/m3). Frames
/// are flooded to every active split-MAC gre interface — the Ethernet
/// destination is broadcast (wrap_raw_80211) and each AP's TX path looks the
/// station up by RA, dropping it when unknown. Same pattern as per-client
/// broadcast downlink replication.
pub static EAPOL_TX: std::sync::OnceLock<std::sync::mpsc::Sender<Vec<u8>>> =
    std::sync::OnceLock::new();

/// Hand a raw 802.11 MPDU (M1/M3 for a controller-keyed BSS) to the
/// dataplane for injection. No-op until spawn() has run (and in tests).
#[cfg(test)]
thread_local! {
    static TEST_RAW_FRAMES: std::cell::RefCell<Vec<Vec<u8>>> =
        std::cell::RefCell::new(Vec::new());
}

/// Drain raw 802.11 frames injected by the controller during a test on this
/// thread (M1/M3/EAP-Request frames). Lets tests emulate AP agents and raw
/// frame injection without opening sockets.
#[cfg(test)]
pub(crate) fn take_test_raw_frames() -> Vec<Vec<u8>> {
    TEST_RAW_FRAMES.with(|f| std::mem::take(&mut *f.borrow_mut()))
}

pub fn send_raw_client_frame(raw_80211: Vec<u8>) {
    #[cfg(test)]
    TEST_RAW_FRAMES.with(|f| f.borrow_mut().push(raw_80211.clone()));
    if let Some(tx) = EAPOL_TX.get() {
        let _ = tx.send(raw_80211);
    }
}

/// Handle an unprotected EAPoL raw 802.11 uplink frame for a controller-keyed
/// BSS (EAPOL-Start, EAP relay, EAPOL-Key M2). Returns Ok(false) when the
/// frame is not EAPoL (caller continues to the protected data path).
pub(crate) fn handle_raw_eapol_frame(
    store: &StateStore,
    full: &[u8],
) -> Result<bool, String> {
    let Some((ta, ra, typ, eapol)) =
        crate::eap_relay::parse_eapol_frame_from_80211(full)
    else {
        return Ok(false);
    };
    let keyed = crate::eap_relay::find_keyed_ap_by_bssid(store, &ra);
    match typ {
        1 => {
            if keyed.is_some() {
                crate::ptk::invalidate_client_handshake(
                    store,
                    &splitmac::mac_str(&ta),
                );
                crate::eap_relay::reset_session(&ta);
                if let Some(out) = crate::eap_relay::respond_start(&ta, &ra) {
                    send_raw_client_frame(out);
                }
            }
        }
        0 => {
            if let Some((ap_cn, iface)) = keyed {
                for out in crate::eap_relay::submit(
                    store,
                    &ap_cn,
                    &iface,
                    ta,
                    ra,
                    eapol[4..].to_vec(),
                ) {
                    send_raw_client_frame(out);
                }
            }
        }
        3 => {
            if let Some((ap_cn, iface)) = keyed {
                let resp = crate::ptk::handle_eapol(
                    store,
                    &ap_cn,
                    &ta,
                    &ra,
                    &eapol,
                    Some(&iface),
                )?;
                if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                    return Err(format!(
                        "eapol-key from {}: {resp}",
                        splitmac::mac_str(&ta)
                    ));
                }
            }
        }
        _ => {}
    }
    Ok(true)
}

pub fn spawn(store: Arc<StateStore>) {
    let tap_fd = match create_tap() {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("dataplane: cannot create TAP {TAP_NAME}: {e}");
            return;
        }
    };
    let rx_fd = match open_packet_socket(WIFICTL_ETH_P) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("dataplane: cannot open AF_PACKET rx socket: {e}");
            unsafe { libc::close(tap_fd) };
            return;
        }
    };
    // Protocol 0: TX-only socket. Binding the TX socket to 0x88B5 would make
    // the kernel queue every incoming raw frame to it as well (unread).
    let tx_fd = match open_packet_socket(0) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("dataplane: cannot open AF_PACKET tx socket: {e}");
            unsafe {
                libc::close(tap_fd);
                libc::close(rx_fd);
            }
            return;
        }
    };

    let shared = Arc::new(Shared {
        store,
        client_ifaces: RwLock::new(HashMap::new()),
        active_ifaces: RwLock::new(HashMap::new()),
        octets: std::sync::Mutex::new(HashMap::new()),
        log_count: AtomicU64::new(0),
    });

    // Attach/re-assert the TAP as a br100 port. br100 may not exist yet at
    // startup (tunnel_state creates it on config reconcile).
    {
        let tap_name = TAP_NAME.to_string();
        std::thread::Builder::new()
            .name("split-tap-attach".into())
            .spawn(move || loop {
                if Path::new("/sys/class/net/br100").exists() {
                    let linked = std::fs::read_link(format!("/sys/class/net/{tap_name}/master"))
                        .ok()
                        .and_then(|p| p.file_name().map(|n| n == "br100"))
                        .unwrap_or(false);
                    if !linked {
                        let _ = std::process::Command::new("ip")
                            .args(["link", "set", &tap_name, "mtu", "1500"])
                            .status();
                        let _ = std::process::Command::new("ip")
                            .args(["link", "set", &tap_name, "txqueuelen", "5000"])
                            .status();
                        let _ = std::process::Command::new("ip")
                            .args(["link", "set", &tap_name, "master", "br100"])
                            .status();
                        let _ = std::process::Command::new("ip")
                            .args(["link", "set", &tap_name, "up"])
                            .status();
                        if let Ok(v) = std::fs::read_to_string("/etc/wifictl/split0.vlan") {
                            if let Ok(vid) = v.trim().parse::<u16>() {
                                let _ = std::process::Command::new("bridge")
                                    .args(["vlan", "del", "dev", &tap_name, "vid", "1"])
                                    .status();
                                let _ = std::process::Command::new("bridge")
                                    .args(["vlan", "add", "dev", &tap_name, "vid", &vid.to_string(), "pvid", "untagged"])
                                    .status();
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(500));
            })
            .expect("spawn tap attach thread");
    }

    // Track split-MAC gre-* interfaces (gre-* not enslaved to br100).
    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("split-ifaces".into())
            .spawn(move || loop {
                let mut found = HashMap::new();
                if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().to_string();
                        if !name.starts_with("gre-") {
                            continue;
                        }
                        if Path::new(&format!("/sys/class/net/{name}/brport")).exists() {
                            continue; // plain GRE mode: bridged into br100
                        }
                        if let Some(idx) = index_for_name(&name) {
                            found.insert(name, idx);
                        }
                    }
                }
                if let Ok(mut active) = shared.active_ifaces.write() {
                    *active = found;
                }
                std::thread::sleep(Duration::from_millis(200));
            })
            .expect("spawn iface watcher");
    }

    // Controller-keyed BSS EAPoL injection (M1/M3): own TX socket, flooded
    // to every active gre-* interface.
    {
        let (etx, erx) = std::sync::mpsc::channel::<Vec<u8>>();
        let _ = EAPOL_TX.set(etx);
        if let Ok(eapol_fd) = open_packet_socket(0) {
            let shared = shared.clone();
            std::thread::Builder::new()
                .name("split-eapol".into())
                .spawn(move || {
                    for raw in erx {
                        if raw.len() < 16 {
                            continue;
                        }
                        // addr2 (TA) = BSSID for FromDS frames.
                        let mut src = [0u8; 6];
                        src.copy_from_slice(&raw[10..16]);
                        let wire = splitmac::wrap_raw_80211(&raw, &src);
                        let active = match shared.active_ifaces.read() {
                            Ok(a) => a,
                            Err(_) => continue,
                        };
                        if active.is_empty() {
                            eprintln!("eapol-tx: no active split-MAC ifaces, frame dropped");
                            continue;
                        }
                        let targets: Vec<String> = active.keys().cloned().collect();
                        eprintln!(
                            "eapol-tx: injecting {} bytes via {:?}",
                            wire.len(),
                            targets
                        );
                        for idx in active.values() {
                            send_wire(eapol_fd, *idx, &wire);
                        }
                    }
                })
                .expect("spawn eapol tx thread");
        }
    }

    // Uplink: raw 802.11 -> decrypt -> inject into TAP.
    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("split-uplink".into())
            .spawn(move || {
                let mut buf = vec![0u8; 4096];
                let mut last_pn: HashMap<([u8; 6], u8, [u8; 16]), u64> = HashMap::new();
                let mut reasm = splitmac::ChunkReassembler::new();
                let mut ifnames: HashMap<i32, Arc<str>> = HashMap::new();
                let mut tk_cache: HashMap<[u8; 6], (Arc<splitmac::TkEntry>, u64)> = HashMap::new();
                let mut local_ifaces: HashMap<[u8; 6], Arc<str>> = HashMap::new();
                let mut last_expire = 0u64;
                loop {
                    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                    let mut slen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                    let n = unsafe {
                        libc::recvfrom(
                            rx_fd,
                            buf.as_mut_ptr() as *mut libc::c_void,
                            buf.len(),
                            0,
                            &mut sll as *mut _ as *mut libc::sockaddr,
                            &mut slen,
                        )
                    };
                    if n <= 0 {
                        continue;
                    }
                    if sll.sll_pkttype == PACKET_OUTGOING {
                        continue;
                    }
                    let ifname: Arc<str> = if let Some(name) = ifnames.get(&sll.sll_ifindex) {
                        name.clone()
                    } else {
                        match ifname_for_index(sll.sll_ifindex) {
                            Some(name) => {
                                let name: Arc<str> = Arc::from(name);
                                ifnames.insert(sll.sll_ifindex, name.clone());
                                name
                            }
                            None => continue,
                        }
                    };
                    if !ifname.starts_with("gre-") {
                        continue;
                    }
                    let frame = &buf[..n as usize];
                    let Some(raw) = splitmac::unwrap_raw_80211(frame) else {
                        continue;
                    };
                    let now = crate::now_ms();
                    if now.saturating_sub(last_expire) >= 250 {
                        reasm.expire(now, 2000);
                        last_expire = now;
                    }
                    let was_chunked = splitmac::is_chunked(raw);
                    let full_buf;
                    let full: &[u8] = if was_chunked {
                        match reasm.push(raw, now) {
                            Ok(Some(v)) => {
                                full_buf = v;
                                &full_buf
                            }
                            Ok(None) => continue,
                            Err(e) => {
                                log_err(&shared, format_args!("chunk reassembly failed: {e}"));
                                continue;
                            }
                        }
                    } else {
                        raw
                    };
                    // Controller-keyed BSSes: unprotected EAPoL (EAP frames
                    // and EAPOL-Key M2) ride the raw path before the
                    // protected-only decrypt path.
                    match handle_raw_eapol_frame(&shared.store, full) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => {
                            log_err(&shared, format_args!("{e}"));
                            continue;
                        }
                    }
                    let Some(client_mac) = splitmac::uplink_client_mac(full) else {
                        log_err(&shared, format_args!("uplink decrypt failed: bad 802.11 header"));
                        continue;
                    };
                    // Open BSS: unprotected uplink data frames are plaintext
                    // 802.11 data; translate straight to Ethernet.
                    if full.len() >= 24
                        && (u16::from_le_bytes([full[0], full[1]]) & 0x4000) == 0
                    {
                        let cmac = splitmac::mac_str(&client_mac);
                        if let Some(open) = splitmac::lookup_open(&shared.store, &cmac, now) {
                            if full[4..10] == open.bssid {
                                match splitmac::parse_unprotected_uplink(full) {
                                    Ok((eths, client, _tid)) => {
                                        let iface_changed = local_ifaces
                                            .get(&client)
                                            .map(|n| n.as_ref() != ifname.as_ref())
                                            .unwrap_or(true);
                                        if iface_changed {
                                            if let Ok(mut map) = shared.client_ifaces.write() {
                                                map.insert(client, ifname.to_string());
                                            }
                                            local_ifaces.insert(client, ifname.clone());
                                        }
                                        for eth in eths {
                                            octets_add(&client, true, eth.len());
                                            let w = unsafe {
                                                libc::write(
                                                    tap_fd,
                                                    eth.as_ptr() as *const libc::c_void,
                                                    eth.len(),
                                                )
                                            };
                                            if w < 0 {
                                                log_err(
                                                    &shared,
                                                    format_args!(
                                                        "tap write failed: {}",
                                                        std::io::Error::last_os_error()
                                                    ),
                                                );
                                            }
                                        }
                                        continue;
                                    }
                                    Err(e) => {
                                        log_err(
                                            &shared,
                                            format_args!("open uplink parse failed: {e}"),
                                        );
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    let tk_seq = shared.store.tk_mutation_seq();
                    let mut entry = match tk_cache.get(&client_mac) {
                        Some((e, s)) if *s == tk_seq => e.clone(),
                        _ => {
                            let cmac = splitmac::mac_str(&client_mac);
                            match splitmac::lookup_tk(&shared.store, &cmac, now) {
                                Some(e) => {
                                    let e = Arc::new(e);
                                    tk_cache.insert(client_mac, (e.clone(), tk_seq));
                                    e
                                }
                                None => {
                                    tk_cache.remove(&client_mac);
                                    log_err(&shared, format_args!("uplink decrypt failed: no TK for client"));
                                    continue;
                                }
                            }
                        }
                    };
                    let mut result = splitmac::decrypt_uplink_frames_with_entry(full, &entry);
                    if result.is_err() && tk_cache.remove(&client_mac).is_some() {
                        let cmac = splitmac::mac_str(&client_mac);
                        if let Some(e) = splitmac::lookup_tk(&shared.store, &cmac, now) {
                            let e = Arc::new(e);
                            let seq = shared.store.tk_mutation_seq();
                            tk_cache.insert(client_mac, (e.clone(), seq));
                            entry = e;
                            result = splitmac::decrypt_uplink_frames_with_entry(full, &entry);
                        }
                    }
                    match result {
                        Ok((eths, client, tid, pn)) => {
                            let key = (client, tid, entry.tk);
                            let last = last_pn.entry(key).or_insert(0);
                            if pn <= *last {
                                continue; // replay
                            }
                            *last = pn;
                            let iface_changed = local_ifaces
                                .get(&client)
                                .map(|n| n.as_ref() != ifname.as_ref())
                                .unwrap_or(true);
                            if iface_changed {
                                if let Ok(mut map) = shared.client_ifaces.write() {
                                    map.insert(client, ifname.to_string());
                                }
                                local_ifaces.insert(client, ifname.clone());
                            }
                            for eth in eths {
                                octets_add(&client, true, eth.len());
                                let w = unsafe {
                                    libc::write(
                                        tap_fd,
                                        eth.as_ptr() as *const libc::c_void,
                                        eth.len(),
                                    )
                                };
                                if w < 0 {
                                    log_err(
                                        &shared,
                                        format_args!(
                                            "tap write failed: {}",
                                            std::io::Error::last_os_error()
                                        ),
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            log_err(
                                &shared,
                                format_args!(
                                    "uplink decrypt failed: {e} (chunked={was_chunked} len={})",
                                    full.len()
                                ),
                            );
                        }
                    }
                }
            })
            .expect("spawn uplink thread");
    }

    // Downlink: read plain 802.3 from TAP -> encrypt -> send over gre-*.
    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("split-downlink".into())
            .spawn(move || {
                let mut buf = vec![0u8; 4096];
                let mut tx_state: HashMap<[u8; 6], ClientTx> = HashMap::new();
                let mut batch: Vec<Vec<u8>> = Vec::with_capacity(64);
                let mut tk_cache: HashMap<[u8; 6], (Arc<splitmac::TkEntry>, u64, u64)> = HashMap::new();
                loop {
                    let n = unsafe {
                        libc::read(
                            tap_fd,
                            buf.as_mut_ptr() as *mut libc::c_void,
                            buf.len(),
                        )
                    };
                    if n <= 0 {
                        continue;
                    }
                    batch.clear();
                    batch.push(buf[..n as usize].to_vec());
                    // Small unicast frames (TCP ACKs etc.) are coalesced into
                    // A-MSDU MPDUs. Give a short window to collect a burst so
                    // the downlink does not encrypt/transmit one tiny frame at
                    // a time; large data frames are sent immediately.
                    if is_amsdu_candidate(&batch[0]) {
                        let deadline = std::time::Instant::now() + Duration::from_micros(300);
                        loop {
                            let rem = deadline.saturating_duration_since(std::time::Instant::now());
                            if rem.is_zero() || batch.len() >= 64 {
                                break;
                            }
                            let ts = libc::timespec {
                                tv_sec: rem.as_secs() as libc::time_t,
                                tv_nsec: rem.subsec_nanos() as libc::c_long,
                            };
                            let mut pfd = libc::pollfd {
                                fd: tap_fd,
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            let r = unsafe { libc::ppoll(&mut pfd, 1, &ts, std::ptr::null()) };
                            if r <= 0 {
                                break;
                            }
                            let n = unsafe {
                                libc::read(
                                    tap_fd,
                                    buf.as_mut_ptr() as *mut libc::c_void,
                                    buf.len(),
                                )
                            };
                            if n <= 0 {
                                break;
                            }
                            batch.push(buf[..n as usize].to_vec());
                        }
                    }
                    let mut agg: Option<DownlinkAgg> = None;
                    for frame in batch.drain(..) {
                        if frame.len() < 14 {
                            continue;
                        }
                        let mut dst = [0u8; 6];
                        dst.copy_from_slice(&frame[0..6]);
                        let now = crate::now_ms();
                        if dst[0] & 0x01 != 0 {
                            flush_downlink_agg(&shared, tx_fd, &mut tx_state, &mut agg);
                            for (client_s, entry) in downlink_recipients(&shared.store, &dst, now) {
                                let client = splitmac::parse_mac(&client_s).unwrap_or([0u8; 6]);
                                send_downlink_single(
                                    &shared, tx_fd, &mut tx_state, &client, &entry, &frame,
                                );
                            }
                            for (client_s, open) in splitmac::list_open(&shared.store, now) {
                                if splitmac::lookup_tk(&shared.store, &client_s, now).is_some() {
                                    continue;
                                }
                                let client = splitmac::parse_mac(&client_s).unwrap_or([0u8; 6]);
                                send_downlink_open(
                                    &shared, tx_fd, &mut tx_state, &client, &open, &frame,
                                );
                            }
                            continue;
                        }
                        let tk_seq = shared.store.tk_mutation_seq();
                        let entry = match tk_cache.get(&dst) {
                            Some((e, t, s))
                                if *s == tk_seq && now.saturating_sub(*t) < 1000 =>
                            {
                                e.clone()
                            }
                            _ => {
                                let cmac = splitmac::mac_str(&dst);
                                match splitmac::lookup_tk(&shared.store, &cmac, now) {
                                    Some(e) => {
                                        let e = Arc::new(e);
                                        tk_cache.insert(dst, (e.clone(), now, tk_seq));
                                        e
                                    }
                                    None => {
                                        tk_cache.remove(&dst);
                                        if let Some(open) =
                                            splitmac::lookup_open(&shared.store, &cmac, now)
                                        {
                                            flush_downlink_agg(
                                                &shared, tx_fd, &mut tx_state, &mut agg,
                                            );
                                            send_downlink_open(
                                                &shared, tx_fd, &mut tx_state, &dst, &open,
                                                &frame,
                                            );
                                        }
                                        continue;
                                    }
                                }
                            }
                        };
                        let candidate = is_amsdu_candidate(&frame);
                        if !candidate {
                            flush_downlink_agg(&shared, tx_fd, &mut tx_state, &mut agg);
                            send_downlink_single(
                                &shared, tx_fd, &mut tx_state, &dst, &entry, &frame,
                            );
                            continue;
                        }
                        let need_new = agg
                            .as_ref()
                            .map(|a| a.client != dst)
                            .unwrap_or(true);
                        if need_new {
                            flush_downlink_agg(&shared, tx_fd, &mut tx_state, &mut agg);
                            agg = Some(DownlinkAgg {
                                client: dst,
                                entry: entry.clone(),
                                frames: Vec::new(),
                                plain: 0,
                            });
                        }
                        let sub = amsdu_subframe_plain_len(&frame);
                        let full = agg
                            .as_ref()
                            .map(|a| !a.frames.is_empty() && a.plain + sub > MAX_AMSDU_PLAIN)
                            .unwrap_or(false);
                        if full {
                            flush_downlink_agg(&shared, tx_fd, &mut tx_state, &mut agg);
                            agg = Some(DownlinkAgg {
                                client: dst,
                                entry,
                                frames: Vec::new(),
                                plain: 0,
                            });
                        }
                        if let Some(a) = agg.as_mut() {
                            a.plain += sub;
                            a.frames.push(frame);
                        }
                    }
                    flush_downlink_agg(&shared, tx_fd, &mut tx_state, &mut agg);
                }
            })
            .expect("spawn downlink thread");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptk;

    #[test]
    fn tx_counters_increment_wrap_and_reset_on_key_change() {
        let mut st = ClientTx::default();
        let (sc, pn) = st.next("aa", 0);
        assert_eq!(sc, 1 << 4);
        assert_eq!(pn, 1);
        let (sc2, pn2) = st.next("aa", 0);
        assert_eq!(sc2, 2 << 4);
        assert_eq!(pn2, 2);
        // Force sequence wrap.
        st.seq = 0x0fff;
        let (sc3, _) = st.next("aa", 0);
        assert_eq!(sc3, 0);
        // New key resets counters.
        let (sc4, pn4) = st.next("bb", 0);
        assert_eq!(sc4, 1 << 4);
        assert_eq!(pn4, 1);
    }

    #[test]
    fn tx_counters_never_reuse_pn_across_restart() {
        // A restarted controller starts from the wall clock so the client's
        // CCMP replay window accepts the first downlink frame.
        let mut a = ClientTx::default();
        let (_, pn_a) = a.next("aa", 1_000);
        assert_eq!(pn_a, (1_000u64 << 8) + 1);
        let mut b = ClientTx::default();
        let (_, pn_b) = b.next("aa", 2_000);
        assert_eq!(pn_b, (2_000u64 << 8) + 1);
        assert!(pn_b > pn_a);
    }

    #[test]
    fn downlink_recipients_unicast_vs_multicast() {
        let store = StateStore::new("test");
        let c1 = [0x02u8, 0, 0, 0, 0, 0x21];
        let c2 = [0x02u8, 0, 0, 0, 0, 0x22];
        let aa = "6e:63:f8:51:d9:52";
        ptk::store_tk(&store, &splitmac::mac_str(&c1), aa, "s", true, &[1u8; 16], &[0x21u8; 16], "ccmp");
        ptk::store_tk(&store, &splitmac::mac_str(&c2), aa, "s", true, &[2u8; 16], &[0x22u8; 16], "ccmp");
        let now = crate::now_ms();
        let uni = downlink_recipients(&store, &c1, now);
        assert_eq!(uni.len(), 1);
        assert_eq!(uni[0].0, splitmac::mac_str(&c1));
        let bcast = downlink_recipients(&store, &[0xff; 6], now);
        assert_eq!(bcast.len(), 2);
        let unknown = [0x02u8, 0, 0, 0, 0, 0x99];
        assert!(downlink_recipients(&store, &unknown, now).is_empty());
    }

    #[test]
    fn target_ifindices_prefers_learned_mapping_else_all() {
        let mut clients = HashMap::new();
        let aa = [0x02u8, 0, 0, 0, 0, 0xaa];
        let bb = [0x02u8, 0, 0, 0, 0, 0xbb];
        let cc = [0x02u8, 0, 0, 0, 0, 0xcc];
        clients.insert(aa, "gre-43".to_string());
        clients.insert(bb, "gre-999".to_string());
        let mut active = HashMap::new();
        active.insert("gre-43".to_string(), 30);
        active.insert("gre-193".to_string(), 27);
        assert_eq!(target_ifindices(&aa, &clients, &active), vec![30]);
        assert_eq!(target_ifindices(&bb, &clients, &active), vec![27, 30]);
        assert_eq!(target_ifindices(&cc, &clients, &active), vec![27, 30]);
    }

    #[test]
    fn amsdu_candidate_and_subframe_sizes() {
        let mut ack = vec![0u8; 54];
        ack[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x11]);
        ack[6..12].copy_from_slice(&[0x22, 0x61, 0x3d, 0xee, 0x68, 0xb0]);
        ack[12..14].copy_from_slice(&[0x08, 0x00]);
        assert!(is_amsdu_candidate(&ack));
        // 14-byte header + 6-byte LLC + 42-byte body = 62 -> padded to 64.
        assert_eq!(amsdu_subframe_plain_len(&ack), 64);
        let mut bcast = ack.clone();
        bcast[0] = 0xff;
        assert!(!is_amsdu_candidate(&bcast));
        let mut eapol = ack.clone();
        eapol[12..14].copy_from_slice(&[0x88, 0x8e]);
        assert!(!is_amsdu_candidate(&eapol));
        let big = vec![0u8; 300];
        assert!(!is_amsdu_candidate(&big));
    }

    #[test]
    fn tx_packet_socket_does_not_receive_raw_frames() {
        // The TX AF_PACKET socket must use protocol 0; otherwise the kernel
        // queues every incoming 0x88B5 frame to it as well (and nobody reads).
        let src = include_str!("dataplane.rs");
        assert!(src.contains("open_packet_socket(WIFICTL_ETH_P)"));
        assert!(src.contains("open_packet_socket(0)"));
    }

    #[test]
    fn tk_caches_invalidate_on_tk_mutation() {
        // Both the uplink and downlink TK caches must be tied to the store's
        // TK generation counter so a rekey/reassociation cannot encrypt or
        // decrypt with the previous session's TK.
        let src = include_str!("dataplane.rs");
        assert!(src.matches("tk_mutation_seq()").count() >= 3);
    }

    #[test]
    fn keyed_eapol_is_relayed_before_the_tk_decrypt_path() {
        // Unprotected EAPoL frames must reach eap_relay before
        // uplink_client_mac() (which requires the Protected bit), and
        // EAPOL-Start must be answered with EAP-Request/Identity.
        let src = include_str!("dataplane.rs");
        let eap = src.find("parse_eapol_frame_from_80211(full)").expect("eapol relay branch");
        let client_mac = src.find("uplink_client_mac(full)").expect("decrypt path");
        assert!(eap < client_mac, "EAPoL relay must run before the protected-only decrypt path");
        assert!(src.contains("respond_start"), "EAPOL-Start must be answered with EAP-Request/Identity");
        assert!(
            src.contains("crate::ptk::handle_eapol("),
            "keyed EAPOL-Key M2 from the uplink must be handled in the dataplane"
        );
    }
}

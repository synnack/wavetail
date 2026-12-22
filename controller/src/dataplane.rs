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

#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; 16],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

struct Shared {
    store: Arc<StateStore>,
    /// client MAC -> ingress gre interface name learned from uplink frames.
    client_ifaces: RwLock<HashMap<String, String>>,
    /// split-MAC gre interface name -> ifindex (gre-* not enslaved to br100).
    active_ifaces: RwLock<HashMap<String, i32>>,
    log_count: AtomicU64,
}

/// Per-client downlink sequence-number and PN counters (TID 0).
#[derive(Clone, Default)]
struct ClientTx {
    tk_hex: String,
    seq: u16,
    pn: u64,
}

impl ClientTx {
    /// Advance the 12-bit sequence number and 48-bit PN. A key change resets
    /// the counters from the wall clock so a controller restart never reuses
    /// a PN the client has already accepted (which would be dropped as a
    /// CCMP replay).
    fn next(&mut self, tk_hex: &str, now_ms: u64) -> (u16, u64) {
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
fn downlink_recipients(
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
fn target_ifindices(
    client: &str,
    client_ifaces: &HashMap<String, String>,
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

fn open_packet_socket() -> std::io::Result<RawFd> {
    let proto = (WIFICTL_ETH_P.to_be() as i32) & 0xffff;
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let rcvbuf: libc::c_int = 8 * 1024 * 1024;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &rcvbuf as *const _ as *const libc::c_void,
            std::mem::size_of_val(&rcvbuf) as libc::socklen_t,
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

/// Spawn the split-MAC data plane threads. Idempotent at process scope.
pub fn spawn(store: Arc<StateStore>) {
    let tap_fd = match create_tap() {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("dataplane: cannot create TAP {TAP_NAME}: {e}");
            return;
        }
    };
    let rx_fd = match open_packet_socket() {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("dataplane: cannot open AF_PACKET rx socket: {e}");
            unsafe { libc::close(tap_fd) };
            return;
        }
    };
    let tx_fd = match open_packet_socket() {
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

    // Uplink: raw 802.11 -> decrypt -> inject into TAP.
    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("split-uplink".into())
            .spawn(move || {
                let mut buf = vec![0u8; 4096];
                let mut last_pn: HashMap<(String, u8, String), u64> = HashMap::new();
                let mut reasm = splitmac::ChunkReassembler::new();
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
                    let ifname = match ifname_for_index(sll.sll_ifindex) {
                        Some(n) if n.starts_with("gre-") => n,
                        _ => continue,
                    };
                    let frame = &buf[..n as usize];
                    let Some(raw) = splitmac::unwrap_raw_80211(frame) else {
                        continue;
                    };
                    let now = crate::now_ms();
                    reasm.expire(now, 2000);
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
                    match splitmac::decrypt_uplink_frames(&shared.store, full, now) {
                        Ok((eths, client, tid, pn, tk_hex)) => {
                            let cmac = splitmac::mac_str(&client);
                            let key = (cmac.clone(), tid, tk_hex);
                            let last = last_pn.entry(key).or_insert(0);
                            if pn <= *last {
                                continue; // replay
                            }
                            *last = pn;
                            if let Ok(mut map) = shared.client_ifaces.write() {
                                map.insert(cmac, ifname);
                            }
                            for eth in eths {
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
                let mut tx_state: HashMap<String, ClientTx> = HashMap::new();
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
                    let frame = &buf[..n as usize];
                    if frame.len() < 14 {
                        continue;
                    }
                    let mut dst = [0u8; 6];
                    dst.copy_from_slice(&frame[0..6]);
                    let now = crate::now_ms();
                    let recipients = downlink_recipients(&shared.store, &dst, now);
                    if recipients.is_empty() {
                        continue;
                    }
                    let active = match shared.active_ifaces.read() {
                        Ok(a) => a,
                        Err(_) => continue,
                    };
                    if active.is_empty() {
                        continue;
                    }
                    let client_ifaces = match shared.client_ifaces.read() {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    for (client, entry) in recipients {
                        let st = tx_state.entry(client.clone()).or_default();
                        let (sc, pn) = st.next(&entry.tk_hex, now);
                        let raw = match splitmac::encrypt_downlink_for_entry(
                            &entry, frame, pn, sc, 0,
                        ) {
                            Ok(r) => r,
                            Err(e) => {
                                log_err(&shared, format_args!("downlink encrypt failed: {e}"));
                                continue;
                            }
                        };
                        let wire = splitmac::wrap_raw_80211(&raw, &entry.aa);
                        for idx in target_ifindices(&client, &client_ifaces, &active) {
                            send_wire(tx_fd, idx, &wire);
                        }
                    }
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
        ptk::store_tk(&store, &splitmac::mac_str(&c1), aa, "s", true, &[1u8; 16], "ccmp");
        ptk::store_tk(&store, &splitmac::mac_str(&c2), aa, "s", true, &[2u8; 16], "ccmp");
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
        clients.insert("aa".to_string(), "gre-43".to_string());
        clients.insert("bb".to_string(), "gre-999".to_string());
        let mut active = HashMap::new();
        active.insert("gre-43".to_string(), 30);
        active.insert("gre-193".to_string(), 27);
        assert_eq!(target_ifindices("aa", &clients, &active), vec![30]);
        assert_eq!(target_ifindices("bb", &clients, &active), vec![27, 30]);
        assert_eq!(target_ifindices("cc", &clients, &active), vec![27, 30]);
    }
}

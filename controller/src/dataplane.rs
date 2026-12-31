//! Split-MAC controller data plane (userspace).
//!
//! Uplink: raw protected 802.11 frames arrive from the AP's `wavetail` netdev
//! inside Ethernet frames with `EtherType` 0x88B5 over the AP's gretap tunnel.
//! We decrypt with the client's TK and inject the resulting plain 802.3 frame
//! into br100 through a TAP port.
//!
//! Downlink: plain 802.3 frames sent by the controller's bridge/stack are
//! read from the TAP port, encrypted with the destination client's TK, wrapped
//! in 0x88B5 and sent over the client's AP gretap tunnel. The AP's wavetail
//! netdev injects the 802.11 MPDU through its normal TX path without crypto.
//!
//! Both directions use `AF_PACKET` on the controller; no kernel crypto/XDP is
//! required (the AES crate uses AES-NI on `x86_64`).
//!
//! Protocol references: 802.11-2020 §9.2.4.1.4 (ToDS/FromDS), §9.2.4.5
//! (QoS/TID/A-MSDU), §9.3.2.1 (data frame/LLC-SNAP), §9.3.2.2 (A-MSDU),
//! §12.5.3 (CCMP), §12.5.5 (GCMP), §12.7.1 (key hierarchy), and RFC 3610/
//! RFC 4106 for CCM/GCM; IEEE 802.1Q/802.1ad VLAN tags; RFC 7348 for VXLAN.

pub(crate) use crate::splitmac::WAVETAIL_ETH_P;
use crate::splitmac;
use crate::wire::{BROADCAST_MAC, ETH_ALEN, ETH_ETHERTYPE_OFFSET, ETH_HDR_LEN, ETH_P_IPV4, ETH_P_IPV6, ETH_TAGGED_HDR_LEN, FNV1A_OFFSET_BASIS, FNV1A_PRIME, MAC_MULTICAST_BIT, VLAN_TAG_LEN, VLAN_VID_MASK};
use crate::StateStore;

/// Socket receive buffer for the `AF_PACKET` TAP sockets: bursty join storms
/// deliver full-MTU frames faster than the worker drains, and the default
/// (~200 KB) drops them.
const TAP_RCVBUF_BYTES: libc::c_int = 8 * 1024 * 1024;
/// txqueuelen for the dataplane TAP: deep enough to absorb a 1024-client
/// join storm burst into the single worker.
const TAP_TXQUEUE_LEN: &str = "5000";
/// A-MSDU aggregation candidates: short unicast frames only, and an
/// aggregate must still fit the client's raw chunk budget.
const AMSDU_CANDIDATE_MAX_LEN: usize = 256;
use std::collections::HashMap;
use std::ffi::CString;
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};
use std::os::fd::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

const TAP_NAME: &str = "split0";
const TUN_DEVICE_PATH: &str = "/dev/net/tun";
const IFNAMSIZ: usize = 16;
const IFREQ_SIZE: usize = 40;
const IFREQ_PAD_LEN: usize = IFREQ_SIZE - IFNAMSIZ - std::mem::size_of::<libc::c_short>();
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;
pub(crate) const PACKET_OUTGOING: u8 = 4;
const SOL_PACKET: libc::c_int = 263;
const PACKET_IGNORE_OUTGOING: libc::c_int = 23;
const PACKET_QDISC_BYPASS: libc::c_int = 20;
const GOLDEN_RATIO_64: u64 = 0x9e37_79b9_7f4a_7c15;
const FRAG_ID_SEED_MUL: u16 = 0x9e37;
const OCTET_CACHE_SLOTS: usize = 8;
const OCTET_CACHE_MASK: usize = OCTET_CACHE_SLOTS - 1;
const DOT11_SEQ_MASK: u16 = 0x0fff;
const DOT11_SEQ_SHIFT: u16 = 4;
const DOT11_PN_MASK: u64 = 0x0000_ffff_ffff_ffff;
const DOT11_PN_TIME_SHIFT: u64 = 8;
const LOG_FIRST_N: u64 = 50;
const LOG_EVERY_N: u64 = 1000;
const REASM_EXPIRE_INTERVAL_MS: u64 = 250;
const TARGET_CACHE_SLOTS: usize = 4;
const TARGET_CACHE_MASK: usize = TARGET_CACHE_SLOTS - 1;
const UPLINK_RESERVE_OVERHEAD: usize = 64;
const MAX_VLAN_TAGS_STRIPPED: usize = 4;
const IO_BUF_SIZE: usize = 4096;
const TAP_ATTACH_RETRY_MS: u64 = 500;
const IFACE_SCAN_MS: u64 = 200;
const DOWNLINK_AGG_WINDOW_US: u64 = 300;
const DOWNLINK_AGG_MAX_FRAMES: usize = 64;

/// Small non-cryptographic hasher for MAC-keyed hot-path maps. The default
/// `SipHash` in std is unnecessarily expensive per packet; these keys are
/// internal identifiers, not attacker-controlled hash-flood input.
#[derive(Default)]
pub(crate) struct FastHasher(u64);

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0 ^ (bytes.len() as u64).wrapping_mul(GOLDEN_RATIO_64);
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            let v = u64::from_ne_bytes(c.try_into().unwrap());
            h = (h ^ v).wrapping_mul(GOLDEN_RATIO_64);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut v = 0u64;
            for (i, b) in rem.iter().enumerate() {
                v |= u64::from(*b) << (i * 8);
            }
            h = (h ^ v).wrapping_mul(GOLDEN_RATIO_64);
        }
        self.0 = h;
    }
}

pub(crate) type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;

#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; IFREQ_PAD_LEN],
}

pub(crate) struct Shared {
    pub(crate) store: Arc<StateStore>,
    /// client MAC -> ingress gre interface name learned from uplink frames.
    pub(crate) client_ifaces: RwLock<FastMap<[u8; 6], String>>,
    /// split-MAC gre interface name -> ifindex (gre-* not enslaved to br100).
    pub(crate) active_ifaces: Arc<RwLock<FastMap<String, i32>>>,
    pub(crate) iface_gen: AtomicU64,
    pub(crate) log_count: AtomicU64,
    /// Default untagged PVID of the split-MAC TAP (first line of
    /// /etc/wavetail/split0.vlan). Other VLANs travel 802.1Q-tagged.
    pub(crate) split_default_vlan: AtomicU16,
}

/// First line of /etc/wavetail/split0.vlan: the untagged split-MAC PVID.
/// Returns None on a missing/partial/invalid file so callers can retain the
/// last known-good value.
pub(crate) fn read_split_default_vlan_opt() -> Option<u16> {
    std::fs::read_to_string("/etc/wavetail/split0.vlan")
        .ok()
        .and_then(|s| s.lines().next().and_then(|l| l.trim().parse::<u16>().ok()))
        .filter(|v| (1..=crate::VLAN_ID_MAX).contains(v))
}

pub(crate) fn read_split_default_vlan() -> u16 {
    read_split_default_vlan_opt().unwrap_or(0)
}

/// 802.1Q (customer VLAN, `EtherType` 0x8100), 802.1ad (provider/Q-in-Q,
/// 0x88a8) and the legacy 802.1QinQ (0x9100) Ethertypes. A client may stack
/// any of these; all are stripped on uplink so
/// a client cannot choose a bridge VLAN other than the assigned one.
pub(crate) const ETH_P_8021Q: u16 = 0x8100;
pub(crate) const ETH_P_8021AD: u16 = 0x88a8;
pub(crate) const ETH_P_QINQ: u16 = 0x9100;

#[inline]
pub(crate) fn is_vlan_ethertype(et: u16) -> bool {
    et == ETH_P_8021Q || et == ETH_P_8021AD || et == ETH_P_QINQ
}

/// Strip an outer 802.1Q/802.1ad tag from a TAP frame in place and return
/// its VLAN (IEEE 802.1Q tag format: TPID, TCI/VID, inner `EtherType`).
/// Untagged frames belong to `default_vlan`.
pub(crate) fn strip_tap_vlan_in_place(frame: &mut Vec<u8>, default_vlan: u16) -> u16 {
    if frame.len() >= 18 && u16::from_be_bytes([frame[12], frame[13]]) == ETH_P_8021Q {
        let vid = u16::from_be_bytes([frame[14], frame[15]]) & 0x0fff;
        frame.drain(12..16);
        vid
    } else {
        default_vlan
    }
}

#[cfg(test)]
pub(crate) fn parse_tap_vlan(
    frame: &[u8],
    default_vlan: u16,
) -> (u16, std::borrow::Cow<'_, [u8]>) {
    if frame.len() >= 18 && u16::from_be_bytes([frame[12], frame[13]]) == ETH_P_8021Q {
        let vid = u16::from_be_bytes([frame[14], frame[15]]) & 0x0fff;
        let mut clean = Vec::with_capacity(frame.len() - 4);
        clean.extend_from_slice(&frame[0..12]);
        clean.extend_from_slice(&frame[16..]);
        (vid, std::borrow::Cow::Owned(clean))
    } else {
        (default_vlan, std::borrow::Cow::Borrowed(frame))
    }
}

#[inline]
pub(crate) fn effective_client_vlan(client_vlan: u16, default_vlan: u16) -> u16 {
    if client_vlan != 0 {
        client_vlan
    } else {
        default_vlan
    }
}

/// Cumulative (in, out) octet counters for one client.
pub fn octets_for(client: &[u8; 6]) -> (u64, u64) {
    let Some(map) = OCTETS.get() else { return (0, 0); };
    match map.get(client) {
        Some(pair) => (pair.0.load(Ordering::Relaxed), pair.1.load(Ordering::Relaxed)),
        None => (0, 0),
    }
}

type OctetPair = Arc<(AtomicU64, AtomicU64)>;

type OctetCacheEntry = Option<([u8; 6], OctetPair)>;

thread_local! {
    static OCTET_CACHE: std::cell::RefCell<[OctetCacheEntry; OCTET_CACHE_SLOTS]> =
        const { std::cell::RefCell::new([None, None, None, None, None, None, None, None]) };
}

fn octets_add(client: impl std::borrow::Borrow<[u8; 6]>, inbound: bool, bytes: usize) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    let slot = (client[5] as usize) & OCTET_CACHE_MASK;
    OCTET_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some((mac, pair)) = &cache[slot] {
            if mac == client {
                let counter = if inbound { &pair.0 } else { &pair.1 };
                counter.fetch_add(bytes as u64, Ordering::Relaxed);
                return;
            }
        }
        let map = OCTETS.get_or_init(dashmap::DashMap::new);
        let pair = map
            .entry(*client)
            .or_insert_with(|| Arc::new((AtomicU64::new(0), AtomicU64::new(0))))
            .clone();
        let counter = if inbound { &pair.0 } else { &pair.1 };
        counter.fetch_add(bytes as u64, Ordering::Relaxed);
        cache[slot] = Some((*client, pair));
    });
}

static OCTETS: std::sync::OnceLock<dashmap::DashMap<[u8; 6], OctetPair>> =
    std::sync::OnceLock::new();

/// Atomically take and zero this process's octet counters for flushing to the
/// controller (worker processes flush periodically; the control process uses
/// [`octets_apply`] to merge deltas).
pub(crate) fn octets_take() -> Vec<([u8; 6], (u64, u64))> {
    let map = OCTETS.get_or_init(dashmap::DashMap::new);
    let mut out = Vec::with_capacity(map.len());
    for entry in map {
        let inp = entry.value().0.swap(0, Ordering::Relaxed);
        let outp = entry.value().1.swap(0, Ordering::Relaxed);
        if inp != 0 || outp != 0 {
            out.push((*entry.key(), (inp, outp)));
        }
    }
    out
}

/// Merge worker octet deltas into this process's counters.
pub(crate) fn octets_apply(entries: &[([u8; 6], (u64, u64))]) {
    let map = OCTETS.get_or_init(dashmap::DashMap::new);
    for (mac, (inp, outp)) in entries {
        let pair = map
            .entry(*mac)
            .or_insert_with(|| Arc::new((AtomicU64::new(0), AtomicU64::new(0))));
        pair.0.fetch_add(*inp, Ordering::Relaxed);
        pair.1.fetch_add(*outp, Ordering::Relaxed);
    }
}

/// Per-client downlink sequence-number and PN counters (TID 0).
#[derive(Clone, Default)]
pub(crate) struct ClientTx {
    kind: Option<splitmac::CryptoKind>,
    tk: [u8; 16],
    seq: u16,
    pn: u64,
}

impl ClientTx {
    /// Advance the 12-bit sequence number and 48-bit PN. A key/kind change
    /// resets the counters from the wall clock so a controller restart never
    /// reuses a PN the client has already accepted (which would be dropped as
    /// a CCMP/GCMP replay).
    #[inline]
    pub(crate) fn next(
        &mut self,
        kind: splitmac::CryptoKind,
        tk: &[u8; 16],
        now_ms: u64,
    ) -> (u16, u64) {
        if self.kind != Some(kind) || self.tk != *tk {
            self.kind = Some(kind);
            self.tk = *tk;
            self.seq = (now_ms as u16) & DOT11_SEQ_MASK;
            self.pn = (now_ms << DOT11_PN_TIME_SHIFT) & DOT11_PN_MASK;
        }
        self.seq = (self.seq + 1) & DOT11_SEQ_MASK;
        self.pn = (self.pn + 1) & DOT11_PN_MASK;
        (self.seq << DOT11_SEQ_SHIFT, self.pn)
    }
}

/// Pick downlink recipients for an Ethernet destination MAC: one client for
/// unicast, every live crypto client (encrypted or open) for
/// multicast/broadcast. This is the cold-path helper used by tests and
/// benchmarks; the dataplane hot loop reads its unified cache directly.
pub(crate) fn downlink_recipients(
    store: &StateStore,
    dst: impl std::borrow::Borrow<[u8; 6]>,
    at_ms: u64,
) -> Vec<([u8; 6], splitmac::ClientCrypto)> {
        let dst = std::borrow::Borrow::<[u8; 6]>::borrow(&dst);
    if dst[0] & MAC_MULTICAST_BIT != 0 {
        splitmac::list_clients_crypto(store, at_ms)
            .into_iter()
            .filter(|(mac, _)| {
                splitmac::client_is_splitmac(store, &splitmac::mac_str(mac), at_ms)
            })
            .collect()
    } else {
        let mac = splitmac::mac_str(dst);
        if !splitmac::client_is_splitmac(store, &mac, at_ms) {
            return Vec::new();
        }
        splitmac::load_client_crypto(store, &mac, at_ms)
            .map(|c| vec![(*dst, c)])
            .unwrap_or_default()
    }
}

/// Resolve target gre interface indices for a client. If the client's AP is
/// known and still active, send only there; otherwise fall back to every
/// active split-MAC gre interface (the AP that doesn't own the station drops).
pub(crate) fn target_ifindices<S1: BuildHasher, S2: BuildHasher>(
    client: impl std::borrow::Borrow<[u8; 6]>,
    client_ifaces: &HashMap<[u8; 6], String, S1>,
    active_ifaces: &HashMap<String, i32, S2>,
) -> Vec<i32> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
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

pub(crate) fn create_tap_named(name: &str) -> std::io::Result<RawFd> {
    let path = CString::new(TUN_DEVICE_PATH).expect("static TUN device path");
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut req = IfReq {
        ifr_name: [0; IFNAMSIZ],
        ifr_flags: IFF_TAP | IFF_NO_PI,
        _pad: [0; IFREQ_PAD_LEN],
    };
    for (i, b) in name.as_bytes().iter().enumerate() {
        if i >= IFNAMSIZ {
            break;
        }
        req.ifr_name[i] = *b as libc::c_char;
    }
    if unsafe { libc::ioctl(fd, TUNSETIFF, &mut req) } < 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    Ok(fd)
}

fn create_tap() -> std::io::Result<RawFd> {
    create_tap_named(TAP_NAME)
}

pub(crate) fn open_packet_socket(proto: u16) -> std::io::Result<RawFd> {
    let proto = i32::from(proto.to_be()) & i32::from(u16::MAX);
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let rcvbuf: libc::c_int = TAP_RCVBUF_BYTES;
    let one: libc::c_int = 1;
    unsafe {
        let set = |level: libc::c_int, name: libc::c_int, val: *const libc::c_int| {
            if libc::setsockopt(
                fd,
                level,
                name,
                val.cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) < 0
            {
                eprintln!(
                    "dataplane: setsockopt level={level} opt={name} failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        };
        set(libc::SOL_SOCKET, libc::SO_RCVBUF, &rcvbuf);
        // Do not clone outgoing frames back into this socket; downlink
        // transmits 0x88B5 frames on the same gre-* interfaces.
        set(SOL_PACKET, PACKET_IGNORE_OUTGOING, &one);
        set(SOL_PACKET, PACKET_QDISC_BYPASS, &one);
    }
    Ok(fd)
}

pub(crate) fn ifname_for_index(ifindex: i32) -> Option<String> {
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

pub(crate) fn index_for_name(name: &str) -> Option<i32> {
    let c = CString::new(name).ok()?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (idx != 0).then_some(idx as i32)
}

pub(crate) fn send_wire(fd: RawFd, ifindex: i32, wire: &[u8]) {
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = WAVETAIL_ETH_P.to_be();
    sll.sll_ifindex = ifindex;
    sll.sll_halen = ETH_ALEN as u8;
    sll.sll_addr[..ETH_ALEN].copy_from_slice(&BROADCAST_MAC);
    let r = unsafe {
        libc::sendto(
            fd,
            wire.as_ptr().cast::<libc::c_void>(),
            wire.len(),
            0,
            (&raw const sll).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if r < 0 {
        // ENETDOWN/ENOBUFS etc. are transient during mode switches.
    }
}

pub(crate) fn log_err(shared: &Shared, msg: std::fmt::Arguments<'_>) {
    let n = shared.log_count.fetch_add(1, Ordering::Relaxed);
    if n < LOG_FIRST_N || n % LOG_EVERY_N == 0 {
        eprintln!("dataplane: {msg}");
    }
}

/// Maximum plaintext size for a downlink A-MSDU MPDU (802.11-2020 §9.3.2.2).
/// Larger raw MPDUs are
/// split into WC chunks sized to the AP's underlay MTU and reassembled by the
/// AP before raw 802.11 injection.
pub(crate) const MAX_AMSDU_PLAIN: usize = 1800;
static RAW_FRAG_ID: std::sync::OnceLock<AtomicU16> = std::sync::OnceLock::new();

fn next_raw_frag_id() -> u16 {
    let seed = (std::process::id() as u16).wrapping_mul(FRAG_ID_SEED_MUL);
    RAW_FRAG_ID.get_or_init(|| AtomicU16::new(seed)).fetch_add(1, Ordering::Relaxed)
}

fn raw_frag_flow() -> u16 {
    static FLOW: std::sync::OnceLock<u16> = std::sync::OnceLock::new();
    *FLOW.get_or_init(|| {
        let pid = std::process::id();
        ((pid ^ (pid >> 8) ^ (pid >> 16)) & 0xffff) as u16
    })
}

pub(crate) fn amsdu_subframe_plain_len(eth: &[u8]) -> usize {
    const AMSDU_SUBFRAME_HDR_LEN: usize = 14;
    const LLC_SNAP_LEN: usize = 8;
    const AMSDU_ALIGN: usize = 4;
    if eth.len() < ETH_HDR_LEN {
        return 0;
    }
    // A-MSDU subframe: 14-byte header + LLC/SNAP (6) + body (eth[12..]),
    // padded to a 4-byte boundary (the last subframe's padding is optional;
    // over-estimating here is harmless).
    let raw = AMSDU_SUBFRAME_HDR_LEN + (LLC_SNAP_LEN - 2) + (eth.len() - ETH_ETHERTYPE_OFFSET);
    (raw + AMSDU_ALIGN - 1) & !(AMSDU_ALIGN - 1)
}

type TargetCacheEntry = Option<(u64, [u8; 6], i32)>;

thread_local! {
    static WIRE_SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    static BATCH_WIRE_SCRATCH: std::cell::RefCell<[Vec<u8>; 4]> =
        const { std::cell::RefCell::new([Vec::new(), Vec::new(), Vec::new(), Vec::new()]) };
    static UPLINK_SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    static TARGET_CACHE: std::cell::RefCell<[TargetCacheEntry; TARGET_CACHE_SLOTS]> =
        const { std::cell::RefCell::new([None; TARGET_CACHE_SLOTS]) };
}

fn uplink_emit_with_vlan_slow<F: FnMut(&[u8])>(
    eth: &[u8],
    vlan: u16,
    default_vlan: u16,
    client_tagged: bool,
    sink: &mut F,
) {
    let controller_tag = vlan != 0 && vlan != default_vlan && eth.len() >= ETH_HDR_LEN;
    UPLINK_SCRATCH.with(|cell| {
        let mut out = cell.borrow_mut();
        out.clear();
        out.reserve(eth.len() + VLAN_TAG_LEN);
        if eth.len() >= ETH_ETHERTYPE_OFFSET {
            out.extend_from_slice(&eth[0..ETH_ETHERTYPE_OFFSET]);
        }
        if controller_tag {
            out.extend_from_slice(&ETH_P_8021Q.to_be_bytes());
            out.extend_from_slice(&(vlan & VLAN_VID_MASK).to_be_bytes());
        }
        // Strip any client-supplied outer 802.1Q/802.1ad tag(s) so a client
        // cannot choose a different bridge VLAN than the controller assigned.
        let mut off = ETH_ETHERTYPE_OFFSET;
        let mut stripped = 0usize;
        if client_tagged {
            while off + VLAN_TAG_LEN <= eth.len() && stripped < MAX_VLAN_TAGS_STRIPPED {
                let et = u16::from_be_bytes([eth[off], eth[off + 1]]);
                if is_vlan_ethertype(et) {
                    off += VLAN_TAG_LEN;
                    stripped += 1;
                } else {
                    break;
                }
            }
        }
        if off < eth.len() {
            out.extend_from_slice(&eth[off..]);
        }
        sink(&out);
    });
}

#[inline]
fn uplink_emit_with_vlan<F: FnMut(&[u8])>(
    shared: &Shared,
    client_vlan: u16,
    eth: &[u8],
    sink: &mut F,
) {
    let default_vlan = shared.split_default_vlan.load(Ordering::Relaxed);
    let vlan = effective_client_vlan(client_vlan, default_vlan);
    let client_tagged = eth.len() >= ETH_TAGGED_HDR_LEN
        && is_vlan_ethertype(u16::from_be_bytes([eth[12], eth[13]]));
    if !client_tagged && (vlan == 0 || vlan == default_vlan) {
        sink(eth);
        return;
    }
    uplink_emit_with_vlan_slow(eth, vlan, default_vlan, client_tagged, sink);
}

#[inline]
fn begin_wire(wire: &mut Vec<u8>, aa: &[u8; 6], payload_len: usize) {
    wire.clear();
    wire.reserve(ETH_HDR_LEN + payload_len + UPLINK_RESERVE_OVERHEAD);
    unsafe {
        let base = wire.as_mut_ptr();
        std::ptr::copy_nonoverlapping(BROADCAST_MAC.as_ptr(), base, ETH_ALEN);
        std::ptr::copy_nonoverlapping(aa.as_ptr(), base.add(ETH_ALEN), ETH_ALEN);
        std::ptr::copy_nonoverlapping(
            WAVETAIL_ETH_P.to_be_bytes().as_ptr(),
            base.add(2 * ETH_ALEN),
            2,
        );
        wire.set_len(ETH_HDR_LEN);
    }
}

fn send_prepared_wire_for_client_with<F: FnMut(i32, &[u8])>(
    shared: &Shared,
    client: impl std::borrow::Borrow<[u8; 6]>,
    wire: &[u8],
    send: &mut F,
) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    let gen = shared.iface_gen.load(Ordering::Acquire);
    let cached = TARGET_CACHE.with(|cell| {
        let cache = cell.borrow();
        cache[(client[5] as usize) & TARGET_CACHE_MASK].and_then(|(g, mac, idx)| {
            if g == gen && mac == *client {
                Some(idx)
            } else {
                None
            }
        })
    });
    if let Some(idx) = cached {
        send(idx, wire);
        return;
    }
    let Ok(active) = shared.active_ifaces.read() else { return };
    if active.is_empty() {
        return;
    }
    let Ok(client_ifaces) = shared.client_ifaces.read() else { return };
    let learned = client_ifaces
        .get(client)
        .and_then(|name| active.get(name.as_str()))
        .copied();
    if let Some(idx) = learned {
        TARGET_CACHE.with(|cell| {
            cell.borrow_mut()[(client[5] as usize) & TARGET_CACHE_MASK] = Some((gen, *client, idx));
        });
        send(idx, wire);
    } else {
        for idx in target_ifindices(client, &client_ifaces, &active) {
            send(idx, wire);
        }
    }
}

fn send_wire_for_client_with<F: FnMut(i32, &[u8])>(
    shared: &Shared,
    client: impl std::borrow::Borrow<[u8; 6]>,
    aa: impl std::borrow::Borrow<[u8; 6]>,
    raw: &[u8],
    send: &mut F,
) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
        let aa = std::borrow::Borrow::<[u8; 6]>::borrow(&aa);
    WIRE_SCRATCH.with(|cell| {
        let mut wire = cell.borrow_mut();
        wire.clear();
        wire.reserve(ETH_HDR_LEN + raw.len());
        wire.extend_from_slice(&BROADCAST_MAC);
        wire.extend_from_slice(aa);
        wire.extend_from_slice(&WAVETAIL_ETH_P.to_be_bytes());
        wire.extend_from_slice(raw);
        send_prepared_wire_for_client_with(shared, client, &wire, send);
    });
}

#[inline]
fn send_raw_chunks_for_client_with<F: FnMut(i32, &[u8])>(
    shared: &Shared,
    client: impl std::borrow::Borrow<[u8; 6]>,
    aa: impl std::borrow::Borrow<[u8; 6]>,
    raw: &[u8],
    chunk_size: usize,
    send: &mut F,
) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
        let aa = std::borrow::Borrow::<[u8; 6]>::borrow(&aa);
    let chunk_size = chunk_size.clamp(1, splitmac::MAX_RAW_CHUNK);
    if raw.len() <= chunk_size || raw.len() > splitmac::MAX_RAW_FRAME {
        send_wire_for_client_with(shared, client, aa, raw, send);
        return;
    }
    let id = next_raw_frag_id();
    let flow = raw_frag_flow();
    let total = raw.len() as u16;
    let mut pos = 0usize;
    while pos < raw.len() {
        let end = (pos + chunk_size).min(raw.len());
        let chunk = &raw[pos..end];
        let mut wire = Vec::with_capacity(ETH_HDR_LEN + splitmac::FRAG_HDR_LEN + chunk.len());
        wire.extend_from_slice(&BROADCAST_MAC);
        wire.extend_from_slice(aa);
        wire.extend_from_slice(&WAVETAIL_ETH_P.to_be_bytes());
        wire.extend_from_slice(&splitmac::FRAG_MAGIC);
        wire.extend_from_slice(&id.to_be_bytes());
        wire.extend_from_slice(&flow.to_be_bytes());
        wire.extend_from_slice(&(pos as u16).to_be_bytes());
        wire.extend_from_slice(&total.to_be_bytes());
        wire.extend_from_slice(chunk);
        send_prepared_wire_for_client_with(shared, client, &wire, send);
        pos = end;
    }
}

#[inline]
fn send_wire_for_client(
    shared: &Shared,
    tx_fd: RawFd,
    client: impl std::borrow::Borrow<[u8; 6]>,
    aa: impl std::borrow::Borrow<[u8; 6]>,
    raw: &[u8],
    chunk_size: usize,
) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
        let aa = std::borrow::Borrow::<[u8; 6]>::borrow(&aa);
    send_raw_chunks_for_client_with(shared, client, aa, raw, chunk_size, &mut |idx, wire| {
        send_wire(tx_fd, idx, wire);
    });
}

#[inline]
pub(crate) fn send_downlink_single_with<F: FnMut(i32, &[u8])>(
    shared: &Shared,
    tx_state: &mut FastMap<[u8; 6], ClientTx>,
    client: impl std::borrow::Borrow<[u8; 6]>,
    crypto: &splitmac::ClientCrypto,
    eth: &[u8],
    now: u64,
    send: &mut F,
) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    let st = tx_state.entry(*client).or_default();
    let (sc, pn) = st.next(crypto.kind, &crypto.tk, now);
    WIRE_SCRATCH.with(|cell| {
        let mut wire = cell.borrow_mut();
        begin_wire(&mut wire, &crypto.aa, eth.len());
        match splitmac::append_downlink_for_crypto_into(
            crypto, client, eth, pn, sc, 0, &mut wire,
        ) {
            Ok(()) => {
                octets_add(client, false, eth.len());
                let raw = &wire[ETH_HDR_LEN..];
                if raw.len() <= crypto.raw_chunk_size as usize
                    || raw.len() > splitmac::MAX_RAW_FRAME
                {
                    send_prepared_wire_for_client_with(shared, client, &wire, send);
                } else {
                    send_raw_chunks_for_client_with(
                        shared,
                        client,
                        crypto.aa,
                        raw,
                        crypto.raw_chunk_size as usize,
                        send,
                    );
                }
            }
            Err(e) => log_err(shared, format_args!("downlink encrypt failed: {e}")),
        }
    });
}

#[inline]
pub(crate) fn send_downlink_batch4_with<F: FnMut(i32, &[u8])>(
    shared: &Shared,
    tx_state: &mut FastMap<[u8; 6], ClientTx>,
    client: impl std::borrow::Borrow<[u8; 6]>,
    crypto: &splitmac::ClientCrypto,
    eths: &[&[u8]; 4],
    now: u64,
    send: &mut F,
) {
    let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    let st = tx_state.entry(*client).or_default();
    let mut scs = [0u16; 4];
    let mut pns = [0u64; 4];
    for j in 0..4 {
        let (sc, pn) = st.next(crypto.kind, &crypto.tk, now);
        scs[j] = sc;
        pns[j] = pn;
    }
    BATCH_WIRE_SCRATCH.with(|cell| {
        let mut wires = cell.borrow_mut();
        for j in 0..4 {
            begin_wire(&mut wires[j], &crypto.aa, eths[j].len());
        }
        match splitmac::append_downlink_batch_for_crypto_into(
            crypto, client, eths, &pns, &scs, 0, &mut wires,
        ) {
            Ok(()) => {
                for j in 0..4 {
                    octets_add(client, false, eths[j].len());
                    let raw = &wires[j][ETH_HDR_LEN..];
                    if raw.len() <= crypto.raw_chunk_size as usize
                        || raw.len() > splitmac::MAX_RAW_FRAME
                    {
                        send_prepared_wire_for_client_with(shared, client, &wires[j], send);
                    } else {
                        send_raw_chunks_for_client_with(
                            shared,
                            client,
                            crypto.aa,
                            raw,
                            crypto.raw_chunk_size as usize,
                            send,
                        );
                    }
                }
            }
            Err(e) => log_err(shared, format_args!("downlink batch encrypt failed: {e}")),
        }
    });
}

#[inline]
fn send_downlink_single(
    shared: &Shared,
    tx_fd: RawFd,
    tx_state: &mut FastMap<[u8; 6], ClientTx>,
    client: impl std::borrow::Borrow<[u8; 6]>,
    crypto: &splitmac::ClientCrypto,
    eth: &[u8],
    now: u64,
) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    send_downlink_single_with(shared, tx_state, client, crypto, eth, now, &mut |idx, wire| {
        send_wire(tx_fd, idx, wire);
    });
}

fn send_downlink_amsdu(
    shared: &Shared,
    tx_fd: RawFd,
    tx_state: &mut FastMap<[u8; 6], ClientTx>,
    client: impl std::borrow::Borrow<[u8; 6]>,
    crypto: &splitmac::ClientCrypto,
    eths: &[Vec<u8>],
    now: u64,
) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    if eths.len() < 2 {
        if let Some(eth) = eths.first() {
            send_downlink_single(shared, tx_fd, tx_state, client, crypto, eth, now);
        }
        return;
    }
    let st = tx_state.entry(*client).or_default();
    let (sc, pn) = st.next(crypto.kind, &crypto.tk, now);
    let refs: Vec<&[u8]> = eths.iter().map(std::vec::Vec::as_slice).collect();
    match splitmac::encrypt_downlink_amsdu_for_crypto(crypto, &refs, pn, sc, 0) {
        Ok(raw) if raw.len() <= splitmac::MAX_RAW_FRAME => {
            send_wire_for_client(
                shared, tx_fd, client, crypto.aa, &raw, crypto.raw_chunk_size as usize,
            );
        }
        Ok(_) => {
            for eth in eths {
                send_downlink_single(shared, tx_fd, tx_state, client, crypto, eth, now);
            }
        }
        Err(e) => log_err(shared, format_args!("downlink A-MSDU encrypt failed: {e}")),
    }
}

/// A-MSDU aggregation eligibility (802.11-2020 §9.3.2.2): unicast small
/// frames that fit the client's raw chunk budget.
pub(crate) fn is_amsdu_candidate(eth: &[u8]) -> bool {
    if eth.len() < ETH_HDR_LEN || eth.len() > AMSDU_CANDIDATE_MAX_LEN {
        return false;
    }
    if eth[0] & MAC_MULTICAST_BIT != 0 {
        return false; // multicast/broadcast
    }
    let et = u16::from_be_bytes([eth[12], eth[13]]);
    matches!(et, ETH_P_IPV4 | ETH_P_IPV6)
}

struct DownlinkAgg {
    client: [u8; 6],
    crypto: splitmac::ClientCrypto,
    frames: Vec<Vec<u8>>,
    plain: usize,
}

fn flush_downlink_agg(
    shared: &Shared,
    tx_fd: RawFd,
    tx_state: &mut FastMap<[u8; 6], ClientTx>,
    agg: &mut Option<DownlinkAgg>,
    now: u64,
) {
    if let Some(a) = agg.take() {
        send_downlink_amsdu(shared, tx_fd, tx_state, a.client, &a.crypto, &a.frames, now);
    }
}

#[inline]
fn lookup_crypto(
    store: &StateStore,
    cache: &mut FastMap<[u8; 6], splitmac::ClientCrypto>,
    client: impl std::borrow::Borrow<[u8; 6]>,
    now: u64,
) -> Option<splitmac::ClientCrypto> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    if let Some(c) = cache.get(client).copied() {
        if now < c.expires_at_ms {
            return Some(c);
        }
        cache.remove(client);
    }
    let cmac = splitmac::mac_str(client);
    if !splitmac::client_is_splitmac(store, &cmac, now) {
        return None;
    }
    let c = splitmac::load_client_crypto(store, &cmac, now)?;
    cache.insert(*client, c);
    Some(c)
}

pub(crate) fn sync_crypto_cache(
    store: &StateStore,
    cache: &mut FastMap<[u8; 6], splitmac::ClientCrypto>,
    now: u64,
) {
    cache.clear();
    for (mac, c) in splitmac::list_clients_crypto(store, now) {
        if now < c.expires_at_ms
            && splitmac::client_is_splitmac(store, &splitmac::mac_str(&mac), now)
        {
            cache.insert(mac, c);
        }
    }
}

/// Shared downlink hot-path prefix: refresh the unified crypto cache when the
/// store's crypto generation changes and look up the destination client.
#[inline]
pub(crate) fn prepare_downlink_frame(
    shared: &Shared,
    crypto_cache: &mut FastMap<[u8; 6], splitmac::ClientCrypto>,
    crypto_seq: &mut u64,
    frame: &[u8],
    now: u64,
) -> Option<([u8; 6], splitmac::ClientCrypto)> {
    if frame.len() < ETH_HDR_LEN {
        return None;
    }
    let mut dst = [0u8; 6];
    dst.copy_from_slice(&frame[0..ETH_ALEN]);
    let seq = shared.store.crypto_mutation_seq();
    if seq != *crypto_seq {
        sync_crypto_cache(&shared.store, crypto_cache, now);
        *crypto_seq = seq;
    }
    let crypto = lookup_crypto(&shared.store, crypto_cache, dst, now)?;
    Some((dst, crypto))
}

/// Batched protected-uplink hot path for four frames of one CCMP client.
/// Returns false without side effects when the batch needs the general
/// single-frame path (chunked, unprotected, A-MSDU, mixed clients, or non-CCMP).
pub(crate) fn process_uplink_batch4<F: FnMut(&[u8])>(
    shared: &Shared,
    frames: &[&[u8]; 4],
    now: u64,
    crypto_cache: &mut FastMap<[u8; 6], splitmac::ClientCrypto>,
    crypto_seq: &mut u64,
    last_pn: &mut FastMap<([u8; 6], u8, [u8; 16]), u64>,
    local_ifaces: &mut FastMap<[u8; 6], Arc<str>>,
    ifname: &Arc<str>,
    scratches: &mut [Vec<u8>; 4],
    sink: &mut F,
) -> bool {
    let mut raws: [&[u8]; 4] = [&[]; 4];
    let mut client_mac: Option<[u8; 6]> = None;
    for j in 0..4 {
        let Some(raw) = splitmac::unwrap_raw_80211(frames[j]) else {
            return false;
        };
        if splitmac::is_chunked(raw) {
            return false;
        }
        if raw.len() < 2
            || (u16::from_le_bytes([raw[0], raw[1]]) & splitmac::IEEE80211_FC_PROTECTED) == 0
        {
            return false;
        }
        let Some(client) = splitmac::uplink_client_mac(raw) else {
            return false;
        };
        if let Some(prev) = client_mac {
            if prev != client {
                return false;
            }
        } else {
            client_mac = Some(client);
        }
        raws[j] = raw;
    }
    let Some(client_mac) = client_mac else {
        return false;
    };
    let seq = shared.store.crypto_mutation_seq();
    if seq != *crypto_seq {
        crypto_cache.clear();
        *crypto_seq = seq;
    }
    let mut crypto = match crypto_cache.get(&client_mac).copied() {
        Some(c) if now < c.expires_at_ms => c,
        _ => {
            let cmac = splitmac::mac_str(&client_mac);
            if let Some(c) = splitmac::load_client_crypto(&shared.store, &cmac, now) {
                crypto_cache.insert(client_mac, c);
                c
            } else {
                crypto_cache.remove(&client_mac);
                log_err(shared, format_args!("uplink decrypt failed: no TK for client"));
                return true;
            }
        }
    };
    if crypto.kind != splitmac::CryptoKind::Ccmp {
        return false;
    }
    let mut attempt = splitmac::decrypt_uplink_batch4_into(
        &raws,
        &crypto.tk,
        crypto.kind,
        scratches,
    );
    if attempt.is_err() {
        let cmac = splitmac::mac_str(&client_mac);
        if let Some(c) = splitmac::load_client_crypto(&shared.store, &cmac, now) {
            if c.kind != crypto.kind || c.tk != crypto.tk || c.aa != crypto.aa {
                crypto = c;
                crypto_cache.insert(client_mac, c);
                attempt = splitmac::decrypt_uplink_batch4_into(
                    &raws,
                    &crypto.tk,
                    crypto.kind,
                    scratches,
                );
            }
        } else {
            crypto_cache.remove(&client_mac);
        }
    }
    match attempt {
        Ok(Some(results)) => {
            for j in 0..4 {
                let (client, tid, pn) = results[j];
                let key = (client, tid, crypto.tk);
                let last = last_pn.entry(key).or_insert(0);
                if pn <= *last {
                    continue;
                }
                *last = pn;
                let iface_changed = local_ifaces
                    .get(&client)
                    .is_none_or(|n| n.as_ref() != ifname.as_ref());
                if iface_changed {
                    if let Ok(mut map) = shared.client_ifaces.write() {
                        map.insert(client, ifname.to_string());
                        shared.iface_gen.fetch_add(1, Ordering::Release);
                    }
                    local_ifaces.insert(client, ifname.clone());
                }
                octets_add(client, true, scratches[j].len());
                uplink_emit_with_vlan(shared, crypto.vlan, &scratches[j], sink);
            }
            true
        }
        Ok(None) => false,
        Err(e) => {
            log_err(shared, format_args!("uplink batch decrypt failed: {e}"));
            true
        }
    }
}

/// Full uplink hot-path processing for one split-MAC Ethernet frame
/// (802.11-2020 §9.3.2.1.1/§9.3.2.1.4 raw MPDU + LLC/SNAP; §12.5.3.4/
/// §12.5.5.4 CCMP/GCMP decapsulation): strip
/// the 0x88B5 wrapper, reassemble chunks, dispatch `EAPoL`, look up the unified
/// crypto cache, decrypt, enforce replay, update the learned ingress iface,
/// account octets, and hand each plain Ethernet frame to `sink` (the TAP
/// write in production, a mock sink in the perf test).
#[inline]
pub(crate) fn process_uplink_frame<F: FnMut(&[u8]), E: FnMut(&[u8]) -> Result<bool, String>>(
    shared: &Shared,
    frame: &[u8],
    now: u64,
    reasm: &mut splitmac::ChunkReassembler,
    last_expire: &mut u64,
    crypto_cache: &mut FastMap<[u8; 6], splitmac::ClientCrypto>,
    crypto_seq: &mut u64,
    last_pn: &mut FastMap<([u8; 6], u8, [u8; 16]), u64>,
    local_ifaces: &mut FastMap<[u8; 6], Arc<str>>,
    ifname: &Arc<str>,
    uplink_scratch: &mut Vec<u8>,
    eapol: &mut E,
    sink: &mut F,
) {
    let Some(raw) = splitmac::unwrap_raw_80211(frame) else {
        return;
    };
    if now.saturating_sub(*last_expire) >= REASM_EXPIRE_INTERVAL_MS {
        reasm.expire(now, splitmac::REASM_TTL_MS);
        *last_expire = now;
    }
    let was_chunked = splitmac::is_chunked(raw);
    let full_buf;
    let full: &[u8] = if was_chunked {
        let reasm_scope = ifname.as_bytes().iter()
            .fold(FNV1A_OFFSET_BASIS, |h, b| (h ^ u32::from(*b)).wrapping_mul(FNV1A_PRIME));
        match reasm.push_scoped(reasm_scope, raw, now) {
            Ok(Some(v)) => {
                full_buf = v;
                &full_buf
            }
            Ok(None) => return,
            Err(e) => {
                log_err(shared, format_args!("chunk reassembly failed: {e}"));
                return;
            }
        }
    } else {
        raw
    };
    // Split-MAC controller-handshake BSSes: only unprotected EAPoL (EAP frames and
    // EAPOL-Key M2) needs the relay path; protected data skips this.
    if full.len() >= 2
        && (u16::from_le_bytes([full[0], full[1]]) & splitmac::IEEE80211_FC_PROTECTED) == 0
    {
        match eapol(full) {
            Ok(true) => return,
            Ok(false) => {}
            Err(e) => {
                log_err(shared, format_args!("{e}"));
                return;
            }
        }
    }
    let Some(client_mac) = splitmac::uplink_client_mac(full) else {
        log_err(shared, format_args!("uplink decrypt failed: bad 802.11 header"));
        return;
    };
    let seq = shared.store.crypto_mutation_seq();
    if seq != *crypto_seq {
        crypto_cache.clear();
        *crypto_seq = seq;
    }
    let mut crypto = match crypto_cache.get(&client_mac).copied() {
        Some(c) if now < c.expires_at_ms => c,
        _ => {
            let cmac = splitmac::mac_str(&client_mac);
            if let Some(c) = splitmac::load_client_crypto(&shared.store, &cmac, now) {
                crypto_cache.insert(client_mac, c);
                c
            } else {
                crypto_cache.remove(&client_mac);
                log_err(shared, format_args!("uplink decrypt failed: no TK for client"));
                return;
            }
        }
    };
    if crypto.kind != splitmac::CryptoKind::Open {
        let mut attempt = splitmac::decrypt_uplink_single_into(
            full,
            &crypto.tk,
            crypto.kind,
            uplink_scratch,
        );
        if attempt.is_err() {
            let cmac = splitmac::mac_str(&client_mac);
            if let Some(c) = splitmac::load_client_crypto(&shared.store, &cmac, now) {
                if c.kind != crypto.kind || c.tk != crypto.tk || c.aa != crypto.aa {
                    crypto = c;
                    crypto_cache.insert(client_mac, c);
                    attempt = splitmac::decrypt_uplink_single_into(
                        full,
                        &crypto.tk,
                        crypto.kind,
                        uplink_scratch,
                    );
                }
            } else {
                crypto_cache.remove(&client_mac);
            }
        }
        match attempt {
            Ok(Some((client, tid, pn))) => {
                let key = (client, tid, crypto.tk);
                let last = last_pn.entry(key).or_insert(0);
                if pn <= *last {
                    return; // replay
                }
                *last = pn;
                let iface_changed = local_ifaces
                    .get(&client).is_none_or(|n| n.as_ref() != ifname.as_ref());
                if iface_changed {
                    if let Ok(mut map) = shared.client_ifaces.write() {
                        map.insert(client, ifname.to_string());
                        shared.iface_gen.fetch_add(1, Ordering::Release);
                    }
                    local_ifaces.insert(client, ifname.clone());
                }
                octets_add(client, true, uplink_scratch.len());
                uplink_emit_with_vlan(shared, crypto.vlan, uplink_scratch, sink);
                return;
            }
            Ok(None) => {}
            Err(e) => {
                log_err(
                    shared,
                    format_args!(
                        "uplink decrypt failed: {e} (chunked={was_chunked} len={})",
                        full.len()
                    ),
                );
                return;
            }
        }
    }
    let mut result = crypto.decrypt_uplink(full);
    if result.is_err() {
        let cmac = splitmac::mac_str(&client_mac);
        if let Some(c) = splitmac::load_client_crypto(&shared.store, &cmac, now) {
            if c.kind != crypto.kind || c.tk != crypto.tk || c.aa != crypto.aa {
                crypto = c;
                crypto_cache.insert(client_mac, c);
                result = crypto.decrypt_uplink(full);
            }
        } else {
            crypto_cache.remove(&client_mac);
        }
    }
    match result {
        Ok((eths, client, tid, pn)) => {
            if crypto.kind != splitmac::CryptoKind::Open {
                let key = (client, tid, crypto.tk);
                let last = last_pn.entry(key).or_insert(0);
                if pn <= *last {
                    return; // replay
                }
                *last = pn;
            }
            let iface_changed = local_ifaces
                .get(&client).is_none_or(|n| n.as_ref() != ifname.as_ref());
            if iface_changed {
                if let Ok(mut map) = shared.client_ifaces.write() {
                    map.insert(client, ifname.to_string());
                    shared.iface_gen.fetch_add(1, Ordering::Release);
                }
                local_ifaces.insert(client, ifname.clone());
            }
            for eth in eths {
                octets_add(client, true, eth.len());
                uplink_emit_with_vlan(shared, crypto.vlan, &eth, sink);
            }
        }
        Err(e) => {
            log_err(
                shared,
                format_args!(
                    "uplink decrypt failed: {e} (chunked={was_chunked} len={})",
                    full.len()
                ),
            );
        }
    }
}

/// Spawn the split-MAC data plane threads. Idempotent at process scope.
/// Raw `EAPoL` downlink for split-MAC controller-handshake BSSes: the controller is the
/// authenticator and injects M1/M3 itself (`ptk::build_eapol_m1/m3`). Frames
/// are flooded to every active split-MAC gre interface — the Ethernet
/// destination is broadcast (`wrap_raw_80211`) and each AP's TX path looks the
/// station up by RA, dropping it when unknown. Same pattern as per-client
/// broadcast downlink replication.
/// Start the split-MAC controller-handshake `EAPoL` raw-frame TX injector. Frames are flooded
/// to every active split-MAC gre-* interface; the AP TX path drops frames for
/// unknown stations. The active-iface map is shared with the control plane.
pub(crate) fn spawn_eapol_tx_thread(active_ifaces: Arc<RwLock<FastMap<String, i32>>>) {
    let (etx, erx) = std::sync::mpsc::channel::<Vec<u8>>();
    let _ = EAPOL_TX.set(etx);
    if let Ok(eapol_fd) = open_packet_socket(0) {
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
                    let Ok(active) = active_ifaces.read() else { continue };
                    if active.is_empty() {
                        eprintln!("eapol-tx: no active split-MAC ifaces, frame dropped");
                        continue;
                    }
                    for idx in active.values() {
                        send_wire(eapol_fd, *idx, &wire);
                    }
                }
            })
            .expect("spawn eapol tx thread");
    }
}

pub static EAPOL_TX: std::sync::OnceLock<std::sync::mpsc::Sender<Vec<u8>>> =
    std::sync::OnceLock::new();

// Hand a raw 802.11 MPDU (M1/M3 for a split-MAC controller-handshake BSS) to the
// dataplane for injection. No-op until spawn() has run (and in tests).
#[cfg(test)]
thread_local! {
    static TEST_RAW_FRAMES: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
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
    {
        if let Some(tx) = EAPOL_TX.get() {
            TEST_RAW_FRAMES.with(|f| f.borrow_mut().push(raw_80211.clone()));
            let _ = tx.send(raw_80211);
        } else {
            TEST_RAW_FRAMES.with(|f| f.borrow_mut().push(raw_80211));
        }
    }
    #[cfg(not(test))]
    if let Some(tx) = EAPOL_TX.get() {
        let _ = tx.send(raw_80211);
    }
}

/// Handle an unprotected `EAPoL` raw 802.11 uplink frame for a split-MAC controller-handshake
/// BSS (EAPOL-Start, EAP relay, EAPOL-Key M2; 802.11-2020 §6.3.22/§12.7.2,
/// 802.11-2020 §9.3.2.1.4 LLC/SNAP `EtherType` 0x888e). Returns Ok(false) when the
/// frame is not `EAPoL` (caller continues to the protected data path).
///
/// Takes the store by Arc: the EAP relay branch dispatches the blocking
/// RADIUS exchange to a worker thread (fully async — a slow upstream never
/// stalls the packet path) and needs an owned handle to get there.
pub(crate) fn handle_raw_eapol_frame(
    store: impl std::borrow::Borrow<Arc<StateStore>>,
    full: &[u8],
) -> Result<bool, String> {
        let store = store.borrow();
    let Some((ta, ra, typ, eapol)) =
        crate::eap_relay::parse_eapol_frame_from_80211(full)
    else {
        return Ok(false);
    };
    if crate::users::is_client_blacklisted(store, &splitmac::mac_str(&ta), crate::now_ms()) {
        return Ok(true);
    }
    if matches!(typ, 0 | 1) {
        crate::users::record_first_ts(
            store, &splitmac::mac_str(&ta), "eap_start_at", crate::now_ms(),
        );
    }
    let keyed = crate::eap_relay::find_keyed_ap_by_bssid(store, &ra);
    match typ {
        1 => {
            if keyed.is_some() {
                let client = splitmac::mac_str(&ta);
                crate::ptk::invalidate_client_handshake(store, &client);
                crate::users::clear_radius_vlan(store, &client);
                crate::eap_relay::reset_session(&ta);
                if let Some(out) = crate::eap_relay::respond_start(&ta, &ra) {
                    send_raw_client_frame(out);
                }
            }
        }
        2 => {
            // EAPOL-Logoff (802.1X-2004 §7.5.3): drop the session, keys,
            // role/VLAN and cached PMKSA, then close accounting promptly.
            if keyed.is_some() {
                let client = splitmac::mac_str(&ta);
                crate::users::logoff_client(store, &client, crate::now_ms());
                crate::eap_relay::request_accounting_tick(store);
            }
        }
        0 => {
            if let Some((ap_cn, iface)) = keyed {
                // Async dispatch: duplicate/retransmitted frames for a client
                // with an exchange in flight are dropped (supplicant
                // retransmit covers it); only a missing runtime handle (sync
                // tests/early startup) falls back to inline processing.
                let dispatched = crate::eap_relay::submit_async(
                    store.clone(),
                    ap_cn.clone(),
                    iface.clone(),
                    ta,
                    ra,
                    eapol[4..].to_vec(),
                );
                if !dispatched {
                    for out in crate::eap_relay::submit_blocking(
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
                if resp.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                    return Err(format!(
                        "eapol-key from {}: {resp}",
                        splitmac::mac_str(&ta)
                    ));
                }
                // Push the authorize action immediately over the async agent
                // bus instead of waiting for the next desired-state poll.
                if let Some(arr) = resp.get("authorize").and_then(|v| v.as_array()) {
                    let authorize: Vec<crate::agent_bus_pb::AuthorizeAction> = arr
                        .iter()
                        .filter_map(|e| {
                            let mac = e.get("mac")?.as_str()?.to_string();
                            let method = e
                                .get("method")
                                .and_then(|m| m.as_str())
                                .unwrap_or("")
                                .to_string();
                            Some(crate::agent_bus_pb::AuthorizeAction { mac, method })
                        })
                        .collect();
                    if !authorize.is_empty() {
                        let msg = crate::agent_bus_pb::AuthorizePush { authorize };
                        crate::agent_bus::queue_push_pb(
                            store.controller_id(),
                            &ap_cn,
                            "/v1/agent/authorize",
                            prost::Message::encode_to_vec(&msg),
                        );
                    }
                }
            }
        }
        _ => {}
    }
    Ok(true)
}

/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn spawn(store: Arc<StateStore>) {
    let tap_fd = match create_tap() {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("dataplane: cannot create TAP {TAP_NAME}: {e}");
            return;
        }
    };
    let rx_fd = match open_packet_socket(WAVETAIL_ETH_P) {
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
        client_ifaces: RwLock::new(FastMap::default()),
        active_ifaces: Arc::new(RwLock::new(FastMap::default())),
        iface_gen: AtomicU64::new(0),
        log_count: AtomicU64::new(0),
        split_default_vlan: AtomicU16::new(0),
    });

    // Attach/re-assert the TAP as a br100 port. br100 may not exist yet at
    // startup (tunnel_state creates it on config reconcile).
    {
        let tap_name = TAP_NAME.to_string();
        let shared_attach = shared.clone();
        std::thread::Builder::new()
            .name("split-tap-attach".into())
            .spawn(move || loop {
                if Path::new("/sys/class/net/br100").exists() {
                    let mut split_default = None;
                    if let Some(vid) = read_split_default_vlan_opt() {
                        shared_attach.split_default_vlan.store(vid, Ordering::Relaxed);
                        split_default = Some(vid);
                    }
                    let linked = std::fs::read_link(format!("/sys/class/net/{tap_name}/master"))
                        .ok()
                        .and_then(|p| p.file_name().map(|n| n == "br100"))
                        .unwrap_or(false);
                    if !linked {
                        let _ = std::process::Command::new("ip")
                            .args(["link", "set", &tap_name, "mtu", &crate::ETH_MTU.to_string()])
                            .status();
                        let _ = std::process::Command::new("ip")
                            .args(["link", "set", &tap_name, "txqueuelen", TAP_TXQUEUE_LEN])
                            .status();
                        let _ = std::process::Command::new("ip")
                            .args(["link", "set", &tap_name, "master", "br100"])
                            .status();
                        let _ = std::process::Command::new("ip")
                            .args(["link", "set", &tap_name, "up"])
                            .status();
                        if let Some(vid) = split_default {
                            if let Ok(v) = std::fs::read_to_string("/etc/wavetail/split0.vlan") {
                                let _ = std::process::Command::new("bridge")
                                    .args(["vlan", "del", "dev", &tap_name, "vid", "1"])
                                    .status();
                                let _ = std::process::Command::new("bridge")
                                    .args(["vlan", "add", "dev", &tap_name, "vid", &vid.to_string(), "pvid", "untagged"])
                                    .status();
                                for extra in v.lines().skip(1).filter_map(|l| l.trim().parse::<u16>().ok()) {
                                    if extra != vid {
                                        let _ = std::process::Command::new("bridge")
                                            .args(["vlan", "add", "dev", &tap_name, "vid", &extra.to_string()])
                                            .status();
                                    }
                                }
                            }
                        }
                    }
                    crate::tunnel_state::ensure_bridge_hairpin(&tap_name);
                }
                std::thread::sleep(Duration::from_millis(TAP_ATTACH_RETRY_MS));
            })
            .expect("spawn tap attach thread");
    }

    // Track split-MAC gre-* interfaces (gre-* not enslaved to br100).
    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("split-ifaces".into())
            .spawn(move || loop {
                let mut found = FastMap::default();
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
                    shared.iface_gen.fetch_add(1, Ordering::Release);
                }
                std::thread::sleep(Duration::from_millis(IFACE_SCAN_MS));
            })
            .expect("spawn iface watcher");
    }

    // Split-MAC controller-handshake BSS EAPoL injection (M1/M3): own TX socket, flooded
    // to every active gre-* interface.
    spawn_eapol_tx_thread(shared.active_ifaces.clone());

    // Uplink: raw 802.11 -> decrypt -> inject into TAP.
    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("split-uplink".into())
            .spawn(move || {
                let mut buf = vec![0u8; IO_BUF_SIZE];
                let mut last_pn: FastMap<([u8; 6], u8, [u8; 16]), u64> = FastMap::default();
                let mut reasm = splitmac::ChunkReassembler::new();
                let mut ifnames: HashMap<i32, Arc<str>> = HashMap::new();
                let mut crypto_cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
                let mut crypto_seq = u64::MAX;
                let mut acl_cache = crate::acl::AclCache::new();
                let mut local_ifaces: FastMap<[u8; 6], Arc<str>> = FastMap::default();
                let mut uplink_scratch = Vec::new();
                let mut last_expire = 0u64;
                loop {
                    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                    let mut slen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                    let n = unsafe {
                        libc::recvfrom(
                            rx_fd,
                            buf.as_mut_ptr().cast::<libc::c_void>(),
                            buf.len(),
                            0,
                            (&raw mut sll).cast::<libc::sockaddr>(),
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
                    let now = crate::now_ms_coarse();
                    process_uplink_frame(
                        &shared,
                        frame,
                        now,
                        &mut reasm,
                        &mut last_expire,
                        &mut crypto_cache,
                        &mut crypto_seq,
                        &mut last_pn,
                        &mut local_ifaces,
                        &ifname,
                        &mut uplink_scratch,
                        &mut |full| handle_raw_eapol_frame(shared.store.clone(), full),
                        &mut |eth| {
                            if eth.len() >= 12 {
                                let mut src = [0u8; 6];
                                src.copy_from_slice(&eth[6..12]);
                                if !acl_cache.allows(&shared.store, &src, eth, false, crate::now_ms_coarse()) {
                                    return;
                                }
                            }
                            let w = unsafe {
                                libc::write(
                                    tap_fd,
                                    eth.as_ptr().cast::<libc::c_void>(),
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
                        },
                    );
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
                let mut buf = vec![0u8; IO_BUF_SIZE];
                let mut tx_state: FastMap<[u8; 6], ClientTx> = FastMap::default();
                let mut batch: Vec<(u16, Vec<u8>)> = Vec::with_capacity(64);
                let mut crypto_cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
                let mut crypto_seq = u64::MAX;
                let mut acl_cache = crate::acl::AclCache::new();
                loop {
                    let n = unsafe {
                        libc::read(
                            tap_fd,
                            buf.as_mut_ptr().cast::<libc::c_void>(),
                            buf.len(),
                        )
                    };
                    if n <= 0 {
                        continue;
                    }
                    let default_vlan = shared.split_default_vlan.load(Ordering::Relaxed);
                    let mut first = buf[..n as usize].to_vec();
                    let first_vid = strip_tap_vlan_in_place(&mut first, default_vlan);
                    batch.clear();
                    batch.push((first_vid, first));
                    // Small unicast frames (TCP ACKs etc.) are coalesced into
                    // A-MSDU MPDUs. Give a short window to collect a burst so
                    // the downlink does not encrypt/transmit one tiny frame at
                    // a time; large data frames are sent immediately.
                    if is_amsdu_candidate(&batch[0].1) {
                        let deadline = std::time::Instant::now()
                            + Duration::from_micros(DOWNLINK_AGG_WINDOW_US);
                        loop {
                            let rem = deadline.saturating_duration_since(std::time::Instant::now());
                            if rem.is_zero() || batch.len() >= DOWNLINK_AGG_MAX_FRAMES {
                                break;
                            }
                            let ts = libc::timespec {
                                tv_sec: rem.as_secs() as libc::time_t,
                                tv_nsec: libc::c_long::from(rem.subsec_nanos()),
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
                                    buf.as_mut_ptr().cast::<libc::c_void>(),
                                    buf.len(),
                                )
                            };
                            if n <= 0 {
                                break;
                            }
                            let default_vlan = shared.split_default_vlan.load(Ordering::Relaxed);
                            let mut next = buf[..n as usize].to_vec();
                            let next_vid = strip_tap_vlan_in_place(&mut next, default_vlan);
                            batch.push((next_vid, next));
                        }
                    }
                    let mut agg: Option<DownlinkAgg> = None;
                    for (vid, frame) in batch.drain(..) {
                        if frame.len() < 14 {
                            continue;
                        }
                        let default_vlan = shared.split_default_vlan.load(Ordering::Relaxed);
                        let mut dst = [0u8; 6];
                        dst.copy_from_slice(&frame[0..6]);
                        let now = crate::now_ms_coarse();
                        let seq = shared.store.crypto_mutation_seq();
                        if seq != crypto_seq {
                            sync_crypto_cache(&shared.store, &mut crypto_cache, now);
                            crypto_seq = seq;
                        }
                        if dst[0] & MAC_MULTICAST_BIT != 0 {
                            flush_downlink_agg(&shared, tx_fd, &mut tx_state, &mut agg, now);
                            for (client, crypto) in &crypto_cache {
                                if now < crypto.expires_at_ms
                                    && effective_client_vlan(crypto.vlan, default_vlan) == vid
                                    && acl_cache.allows(&shared.store, client, &frame, true, now)
                                {
                                    send_downlink_single(
                                        &shared, tx_fd, &mut tx_state, client, crypto, &frame, now,
                                    );
                                }
                            }
                            continue;
                        }
                        let Some((dst, crypto)) = prepare_downlink_frame(
                            &shared,
                            &mut crypto_cache,
                            &mut crypto_seq,
                            &frame,
                            now,
                        ) else {
                            continue;
                        };
                        if effective_client_vlan(crypto.vlan, default_vlan) != vid {
                            continue;
                        }
                        if !acl_cache.allows(&shared.store, &dst, &frame, true, now) {
                            continue;
                        }
                        let candidate =
                            is_amsdu_candidate(&frame) && crypto.kind != splitmac::CryptoKind::Open;
                        if !candidate {
                            flush_downlink_agg(&shared, tx_fd, &mut tx_state, &mut agg, now);
                            send_downlink_single(
                                &shared, tx_fd, &mut tx_state, dst, &crypto, &frame, now,
                            );
                            continue;
                        }
                        let need_new = agg
                            .as_ref().is_none_or(|a| a.client != dst);
                        if need_new {
                            flush_downlink_agg(&shared, tx_fd, &mut tx_state, &mut agg, now);
                            agg = Some(DownlinkAgg {
                                client: dst,
                                crypto,
                                frames: Vec::new(),
                                plain: 0,
                            });
                        }
                        let sub = amsdu_subframe_plain_len(&frame);
                        let full = agg
                            .as_ref()
                            .is_some_and(|a| !a.frames.is_empty() && a.plain + sub > MAX_AMSDU_PLAIN);
                        if full {
                            flush_downlink_agg(&shared, tx_fd, &mut tx_state, &mut agg, now);
                            agg = Some(DownlinkAgg {
                                client: dst,
                                crypto,
                                frames: Vec::new(),
                                plain: 0,
                            });
                        }
                        if let Some(a) = agg.as_mut() {
                            a.plain += sub;
                            a.frames.push(frame);
                        }
                    }
                    flush_downlink_agg(&shared, tx_fd, &mut tx_state, &mut agg, crate::now_ms_coarse());
                }
            })
            .expect("spawn downlink thread");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptk;
    use crate::StateKey;

    #[test]
    fn tx_counters_increment_wrap_and_reset_on_key_change() {
        let mut st = ClientTx::default();
        let (sc, pn) = st.next(splitmac::CryptoKind::Ccmp, &[0xaa; 16], 0);
        assert_eq!(sc, 1 << 4);
        assert_eq!(pn, 1);
        let (sc2, pn2) = st.next(splitmac::CryptoKind::Ccmp, &[0xaa; 16], 0);
        assert_eq!(sc2, 2 << 4);
        assert_eq!(pn2, 2);
        // Force sequence wrap.
        st.seq = 0x0fff;
        let (sc3, _) = st.next(splitmac::CryptoKind::Ccmp, &[0xaa; 16], 0);
        assert_eq!(sc3, 0);
        // New key resets counters.
        let (sc4, pn4) = st.next(splitmac::CryptoKind::Ccmp, &[0xbb; 16], 0);
        assert_eq!(sc4, 1 << 4);
        assert_eq!(pn4, 1);
    }

    #[test]
    fn tx_counters_never_reuse_pn_across_restart() {
        // A restarted controller starts from the wall clock so the client's
        // CCMP replay window accepts the first downlink frame.
        let mut a = ClientTx::default();
        let (_, pn_a) = a.next(splitmac::CryptoKind::Ccmp, &[0xaa; 16], 1_000);
        assert_eq!(pn_a, (1_000u64 << 8) + 1);
        let mut b = ClientTx::default();
        let (_, pn_b) = b.next(splitmac::CryptoKind::Ccmp, &[0xaa; 16], 2_000);
        assert_eq!(pn_b, (2_000u64 << 8) + 1);
        assert!(pn_b > pn_a);
    }

    #[test]
    fn downlink_large_raw_frames_are_chunked_for_ap_reassembly() {
        let store = Arc::new(StateStore::new("chunk-downlink"));
        let mut active = FastMap::default();
        active.insert("gre-test".to_string(), 1);
        let shared = Shared {
            store,
            client_ifaces: RwLock::new(FastMap::default()),
            active_ifaces: Arc::new(RwLock::new(active)),
            iface_gen: AtomicU64::new(0),
            log_count: AtomicU64::new(0),
            split_default_vlan: AtomicU16::new(102),
        };
        let client = [0x02u8, 0, 0, 0, 0, 0x51];
        let now = crate::now_ms_coarse();
        let tk = splitmac::TkEntry {
            tk: [0x33; 16],
            aa: [0x66; 6],
            suite: "ccmp".into(),
            tk_hex: String::new(),
        };
        let mut crypto = splitmac::ClientCrypto::from_tk_entry(&tk, now + 60_000);
        crypto.raw_chunk_size = 64;
        let eth = vec![0x44u8; 300];
        let mut tx_state: FastMap<[u8; 6], ClientTx> = FastMap::default();
        let mut wires = Vec::new();
        send_downlink_single_with(
            &shared,
            &mut tx_state,
            client,
            &crypto,
            &eth,
            now,
            &mut |_idx, wire| wires.push(wire.to_vec()),
        );
        assert!(wires.len() > 1, "large raw MPDU must be chunked");
        let mut reasm = splitmac::ChunkReassembler::new();
        let mut full = None;
        for wire in &wires {
            assert_eq!(&wire[12..14], &splitmac::WAVETAIL_ETH_P.to_be_bytes());
            full = reasm.push(&wire[14..], now).unwrap();
        }
        assert!(full.unwrap().len() > 300);
    }

    #[test]
    fn downlink_recipients_unicast_vs_multicast() {
        let store = StateStore::new("test");
        let c1 = [0x02u8, 0, 0, 0, 0, 0x21];
        let c2 = [0x02u8, 0, 0, 0, 0, 0x22];
        let open_c = [0x02u8, 0, 0, 0, 0, 0x23];
        let aa = "6e:63:f8:51:d9:52";
        ptk::store_tk(&store, &splitmac::mac_str(&c1), aa, "s", true, &[1u8; 16], &[0x21u8; 16], "ccmp");
        ptk::store_tk(&store, &splitmac::mac_str(&c2), aa, "s", true, &[2u8; 16], &[0x22u8; 16], "gcmp");
        store.set_local(
            StateKey::UserField {
                client: splitmac::mac_str(&open_c),
                field: "open_bss".into(),
            },
            serde_json::json!({"bssid": aa}),
            Some(crate::now_ms() + 60_000),
        );
        let now = crate::now_ms();
        let uni = downlink_recipients(&store, c1, now);
        assert_eq!(uni.len(), 1);
        assert_eq!(uni[0].0, c1);
        assert_eq!(uni[0].1.kind, splitmac::CryptoKind::Ccmp);
        let bcast = downlink_recipients(&store, [0xff; 6], now);
        assert_eq!(bcast.len(), 3);
        assert_eq!(
            bcast.iter().filter(|(m, _)| *m == open_c).count(),
            1,
            "open client must appear once in the unified map"
        );
        let open_uni = downlink_recipients(&store, open_c, now);
        assert_eq!(open_uni.len(), 1);
        assert_eq!(open_uni[0].1.kind, splitmac::CryptoKind::Open);
        let unknown = [0x02u8, 0, 0, 0, 0, 0x99];
        assert!(downlink_recipients(&store, unknown, now).is_empty());
    }

    #[test]
    fn downlink_skips_hostapd_clients_with_separate_ap_pn_space() {
        let store = StateStore::new("splitmac-filter");
        let now = crate::now_ms();
        let normal = [0x02u8, 0, 0, 0, 0, 0x61];
        let split = [0x02u8, 0, 0, 0, 0, 0x62];
        let aa = "6e:63:f8:51:d9:52";
        for (mac, iface, splitmac, tk) in [
            (normal, "w2v100", false, [0x11u8; 16]),
            (split, "w2v102", true, [0x22u8; 16]),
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
            ptk::store_tk(&store, &cmac, aa, "s", true, &tk, &[0x33u8; 16], "ccmp");
        }
        let bcast = downlink_recipients(&store, [0xff; 6], now);
        assert_eq!(bcast.len(), 1, "only split-MAC clients use raw downlink: {bcast:?}");
        assert_eq!(bcast[0].0, split);
        assert!(downlink_recipients(&store, normal, now).is_empty());
        let mut cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
        sync_crypto_cache(&store, &mut cache, now);
        assert!(cache.contains_key(&split));
        assert!(!cache.contains_key(&normal));
    }

    #[test]
    fn unified_crypto_cache_tracks_tk_and_open_updates() {
        let store = StateStore::new("cache");
        let now = crate::now_ms();
        let client = [0x02u8, 0, 0, 0, 0, 0x51];
        let bssid = [0x02u8, 0, 0, 0, 0, 0x52];
        let mut cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
        let mut seq = u64::MAX;
        let cur = store.crypto_mutation_seq();
        if cur != seq {
            sync_crypto_cache(&store, &mut cache, now);
            seq = cur;
        }
        assert!(cache.is_empty());

        store.set_local(
            StateKey::UserField { client: splitmac::mac_str(&client), field: "open_bss".into() },
            serde_json::json!({"bssid": splitmac::mac_str(&bssid)}),
            Some(now + 60_000),
        );
        let cur = store.crypto_mutation_seq();
        assert_ne!(cur, seq);
        sync_crypto_cache(&store, &mut cache, now);
        seq = cur;
        let c = lookup_crypto(&store, &mut cache, client, now).unwrap();
        assert_eq!(c.kind, splitmac::CryptoKind::Open);
        assert_eq!(c.aa, bssid);

        // Reassociation with a TK changes kind/tk and invalidates the cache.
        ptk::store_tk(
            &store,
            &splitmac::mac_str(&client),
            &splitmac::mac_str(&bssid),
            "s",
            true,
            &[0x33u8; 16],
            &[0x44u8; 16],
            "gcmp",
        );
        let cur = store.crypto_mutation_seq();
        assert_ne!(cur, seq);
        sync_crypto_cache(&store, &mut cache, now);
        let c = lookup_crypto(&store, &mut cache, client, now).unwrap();
        assert_eq!(c.kind, splitmac::CryptoKind::Gcmp);
        assert_eq!(c.tk, [0x33u8; 16]);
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
        assert_eq!(target_ifindices(aa, &clients, &active), vec![30]);
        assert_eq!(target_ifindices(bb, &clients, &active), vec![27, 30]);
        assert_eq!(target_ifindices(cc, &clients, &active), vec![27, 30]);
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
        assert!(src.contains("open_packet_socket(WAVETAIL_ETH_P)"));
        assert!(src.contains("open_packet_socket(0)"));
    }

    #[test]
    fn tk_caches_invalidate_on_tk_mutation() {
        // Both the uplink and downlink TK caches must be tied to the store's
        // TK generation counter so a rekey/reassociation cannot encrypt or
        // decrypt with the previous session's TK.
        let src = include_str!("dataplane.rs");
        assert!(src.matches("crypto_mutation_seq()").count() >= 2);
        assert!(src.contains("load_client_crypto"), "unified crypto cache miss loader missing");
    }

    #[test]
    fn keyed_eapol_is_relayed_before_the_tk_decrypt_path() {
        // Unprotected EAPoL frames must reach eap_relay before
        // uplink_client_mac() (which requires the Protected bit), and
        // EAPOL-Start must be answered with EAP-Request/Identity.
        let src = include_str!("dataplane.rs");
        assert!(src.contains("parse_eapol_frame_from_80211(full)"),
                "EAPoL relay parser missing");
        assert!(src.contains("handle_raw_eapol_frame(shared.store.clone(), full)"),
                "in-process EAPoL relay handler missing");
        let eap = src.find("match eapol(full)").expect("eapol relay branch");
        let client_mac = src.find("uplink_client_mac(full)").expect("decrypt path");
        assert!(eap < client_mac, "EAPoL relay must run before the protected-only decrypt path");
        assert!(src.contains("respond_start"), "EAPOL-Start must be answered with EAP-Request/Identity");
        assert!(
            src.contains("crate::ptk::handle_eapol("),
            "keyed EAPOL-Key M2 from the uplink must be handled in the dataplane"
        );
    }


    #[test]
    fn dataplane_full_chain_meets_2_6ghz_cpu_line_rate() {
        use crate::bench::perf_tests::{
            best_cycles_per_byte, fast_cpu_candidates, gbps_at_2_6ghz_cpu, pin_to_cpu,
            warmup_cpu,
        };
        use std::hint::black_box;

        if cfg!(debug_assertions) {
            eprintln!(
                "perf: skipping full-chain cycle-budget check in debug build (run with --release)"
            );
            return;
        }
        if !cfg!(target_arch = "x86_64") {
            eprintln!("perf: skipping full-chain cycle-budget check on non-x86_64");
            return;
        }

        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let src = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let ccmp_client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x21];
        let gcmp_client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let ifname: Arc<str> = Arc::from("gre-test");

        let store = Arc::new(StateStore::new("full-chain"));
        ptk::store_tk(
            &store,
            &splitmac::mac_str(&ccmp_client),
            &splitmac::mac_str(&bssid),
            "s",
            true,
            &[0x11u8; 16],
            &[0x21u8; 16],
            "ccmp",
        );
        ptk::store_tk(
            &store,
            &splitmac::mac_str(&gcmp_client),
            &splitmac::mac_str(&bssid),
            "s",
            true,
            &[0x12u8; 16],
            &[0x22u8; 16],
            "gcmp",
        );

        let mut client_ifaces = FastMap::default();
        client_ifaces.insert(ccmp_client, ifname.to_string());
        client_ifaces.insert(gcmp_client, ifname.to_string());
        let mut active_ifaces = FastMap::default();
        active_ifaces.insert(ifname.to_string(), 7i32);
        let shared = Shared {
            store: store.clone(),
            client_ifaces: RwLock::new(client_ifaces),
            active_ifaces: Arc::new(RwLock::new(active_ifaces)),
            iface_gen: AtomicU64::new(0),
            log_count: AtomicU64::new(0),
            split_default_vlan: AtomicU16::new(0),
        };

        let mk_eth = |client: [u8; 6]| {
            let mut eth = vec![0u8; 1500];
            eth[0..6].copy_from_slice(&client);
            eth[6..12].copy_from_slice(&src);
            eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            for (i, b) in eth[14..].iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(31);
            }
            eth
        };
        let ccmp_eth = mk_eth(ccmp_client);
        let gcmp_eth = mk_eth(gcmp_client);

        // --- Downlink full chain: lookup -> PN/SC -> encrypt -> wrap -> sink ---
        let mut ccmp_cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
        let mut ccmp_seq = u64::MAX;
        let mut ccmp_tx: FastMap<[u8; 6], ClientTx> = FastMap::default();
        let mut ccmp_sink = |_idx: i32, wire: &[u8]| {
            black_box(wire);
        };
        {
            let now = crate::now_ms_coarse();
            let (dst, crypto) = prepare_downlink_frame(
                &shared,
                &mut ccmp_cache,
                &mut ccmp_seq,
                &ccmp_eth,
                now,
            )
            .unwrap();
            send_downlink_single_with(
                &shared,
                &mut ccmp_tx,
                dst,
                &crypto,
                &ccmp_eth,
                now,
                &mut ccmp_sink,
            );
        }
        let mut gcmp_cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
        let mut gcmp_seq = u64::MAX;
        let mut gcmp_tx: FastMap<[u8; 6], ClientTx> = FastMap::default();
        let mut gcmp_sink = |_idx: i32, wire: &[u8]| {
            black_box(wire);
        };
        {
            let now = crate::now_ms_coarse();
            let (dst, crypto) = prepare_downlink_frame(
                &shared,
                &mut gcmp_cache,
                &mut gcmp_seq,
                &gcmp_eth,
                now,
            )
            .unwrap();
            send_downlink_single_with(
                &shared,
                &mut gcmp_tx,
                dst,
                &crypto,
                &gcmp_eth,
                now,
                &mut gcmp_sink,
            );
        }

        // --- Uplink frames: prebuilt protected 802.11 MPDUs with increasing PN ---
        let body = &ccmp_eth[12..];
        let make_uplink = |tk: &[u8; 16], client: &[u8; 6], suite: &str| -> Vec<Vec<u8>> {
            let mut frames = Vec::with_capacity(512);
            for pn in 1..=512u64 {
                let raw = if suite == "gcmp" {
                    ptk::build_downlink_frame_gcmp_qos(
                        tk, pn, &bssid, client, &src, client, 0x10, 0, body,
                    )
                } else {
                    ptk::build_downlink_frame_qos(
                        tk, pn, &bssid, client, &src, client, 0x10, 0, body,
                    )
                };
                frames.push(splitmac::wrap_raw_80211(&raw, &bssid));
            }
            frames
        };
        let ccmp_frames = make_uplink(&[0x11u8; 16], &ccmp_client, "ccmp");
        let gcmp_frames = make_uplink(&[0x12u8; 16], &gcmp_client, "gcmp");

        let mut ccmp_up_cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
        let mut ccmp_up_seq = u64::MAX;
        let mut ccmp_pn: FastMap<([u8; 6], u8, [u8; 16]), u64> = FastMap::default();
        let mut ccmp_local: FastMap<[u8; 6], Arc<str>> = FastMap::default();
        let mut ccmp_scratch = Vec::new();
        let mut ccmp_reasm = splitmac::ChunkReassembler::new();
        let mut ccmp_last_expire = 0u64;
        let mut ccmp_up_sink = |eth: &[u8]| {
            black_box(eth);
        };
        process_uplink_frame(
            &shared,
            &ccmp_frames[0],
            crate::now_ms_coarse(),
            &mut ccmp_reasm,
            &mut ccmp_last_expire,
            &mut ccmp_up_cache,
            &mut ccmp_up_seq,
            &mut ccmp_pn,
            &mut ccmp_local,
            &ifname,
            &mut ccmp_scratch,
            &mut |full| handle_raw_eapol_frame(shared.store.clone(), full),
            &mut ccmp_up_sink,
        );
        let mut ccmp_idx = 1usize;

        let mut gcmp_up_cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
        let mut gcmp_up_seq = u64::MAX;
        let mut gcmp_pn: FastMap<([u8; 6], u8, [u8; 16]), u64> = FastMap::default();
        let mut gcmp_local: FastMap<[u8; 6], Arc<str>> = FastMap::default();
        let mut gcmp_scratch = Vec::new();
        let mut gcmp_reasm = splitmac::ChunkReassembler::new();
        let mut gcmp_last_expire = 0u64;
        let mut gcmp_up_sink = |eth: &[u8]| {
            black_box(eth);
        };
        process_uplink_frame(
            &shared,
            &gcmp_frames[0],
            crate::now_ms_coarse(),
            &mut gcmp_reasm,
            &mut gcmp_last_expire,
            &mut gcmp_up_cache,
            &mut gcmp_up_seq,
            &mut gcmp_pn,
            &mut gcmp_local,
            &ifname,
            &mut gcmp_scratch,
            &mut |full| handle_raw_eapol_frame(shared.store.clone(), full),
            &mut gcmp_up_sink,
        );
        let mut gcmp_idx = 1usize;

        let mut ccmp_dl = f64::INFINITY;
        let mut gcmp_dl = f64::INFINITY;
        let mut ccmp_ul = f64::INFINITY;
        let mut gcmp_ul = f64::INFINITY;
        for cpu in fast_cpu_candidates() {
            #[cfg(target_arch = "x86_64")]
            pin_to_cpu(cpu);
            warmup_cpu();

            ccmp_dl = ccmp_dl.min(best_cycles_per_byte(1500, 512, || {
                let now = crate::now_ms_coarse();
                let (dst, crypto) = prepare_downlink_frame(
                    &shared,
                    &mut ccmp_cache,
                    &mut ccmp_seq,
                    &ccmp_eth,
                    now,
                )
                .unwrap();
                send_downlink_single_with(
                    &shared,
                    &mut ccmp_tx,
                    dst,
                    &crypto,
                    &ccmp_eth,
                    now,
                    &mut ccmp_sink,
                );
            }));
            gcmp_dl = gcmp_dl.min(best_cycles_per_byte(1500, 512, || {
                let now = crate::now_ms_coarse();
                let (dst, crypto) = prepare_downlink_frame(
                    &shared,
                    &mut gcmp_cache,
                    &mut gcmp_seq,
                    &gcmp_eth,
                    now,
                )
                .unwrap();
                send_downlink_single_with(
                    &shared,
                    &mut gcmp_tx,
                    dst,
                    &crypto,
                    &gcmp_eth,
                    now,
                    &mut gcmp_sink,
                );
            }));
            ccmp_ul = ccmp_ul.min(best_cycles_per_byte(1500, 512, || {
                if ccmp_idx >= ccmp_frames.len() {
                    ccmp_idx = 0;
                    ccmp_pn.clear();
                }
                let frame = &ccmp_frames[ccmp_idx];
                ccmp_idx += 1;
                let now = crate::now_ms_coarse();
                process_uplink_frame(
                    &shared,
                    frame,
                    now,
                    &mut ccmp_reasm,
                    &mut ccmp_last_expire,
                    &mut ccmp_up_cache,
                    &mut ccmp_up_seq,
                    &mut ccmp_pn,
                    &mut ccmp_local,
                    &ifname,
                    &mut ccmp_scratch,
                    &mut |full| handle_raw_eapol_frame(shared.store.clone(), full),
                    &mut ccmp_up_sink,
                );
            }));
            gcmp_ul = gcmp_ul.min(best_cycles_per_byte(1500, 512, || {
                if gcmp_idx >= gcmp_frames.len() {
                    gcmp_idx = 0;
                    gcmp_pn.clear();
                }
                let frame = &gcmp_frames[gcmp_idx];
                gcmp_idx += 1;
                let now = crate::now_ms_coarse();
                process_uplink_frame(
                    &shared,
                    frame,
                    now,
                    &mut gcmp_reasm,
                    &mut gcmp_last_expire,
                    &mut gcmp_up_cache,
                    &mut gcmp_up_seq,
                    &mut gcmp_pn,
                    &mut gcmp_local,
                    &ifname,
                    &mut gcmp_scratch,
                    &mut |full| handle_raw_eapol_frame(shared.store.clone(), full),
                    &mut gcmp_up_sink,
                );
            }));
        }

        eprintln!(
            "full-chain raw: CCMP dl {ccmp_dl:.3} / ul {ccmp_ul:.3} cyc/B, GCMP dl {gcmp_dl:.3} / ul {gcmp_ul:.3} cyc/B"
        );
        assert!(
            ccmp_dl <= 2.08,
            "full-chain CCMP downlink {:.3} cyc/B => {:.1} Gbps at 2.6GHz CPU (need >=10 Gbps, <=2.08 cyc/B)",
            ccmp_dl,
            gbps_at_2_6ghz_cpu(ccmp_dl)
        );
        assert!(
            ccmp_ul <= 2.08,
            "full-chain CCMP uplink {:.3} cyc/B => {:.1} Gbps at 2.6GHz CPU (need >=10 Gbps, <=2.08 cyc/B)",
            ccmp_ul,
            gbps_at_2_6ghz_cpu(ccmp_ul)
        );
        assert!(
            gcmp_dl <= 0.693,
            "full-chain GCMP downlink {:.3} cyc/B => {:.1} Gbps at 2.6GHz CPU (need >=30 Gbps, <=0.693 cyc/B)",
            gcmp_dl,
            gbps_at_2_6ghz_cpu(gcmp_dl)
        );
        assert!(
            gcmp_ul <= 0.693,
            "full-chain GCMP uplink {:.3} cyc/B => {:.1} Gbps at 2.6GHz CPU (need >=30 Gbps, <=0.693 cyc/B)",
            gcmp_ul,
            gbps_at_2_6ghz_cpu(gcmp_ul)
        );
        eprintln!(
            "perf OK full-chain: CCMP dl {:.3} / ul {:.3} cyc/B ({:.1}/{:.1} Gbps@2.6GHz CPU), GCMP dl {:.3} / ul {:.3} cyc/B ({:.1}/{:.1} Gbps@2.6GHz CPU)",
            ccmp_dl,
            ccmp_ul,
            gbps_at_2_6ghz_cpu(ccmp_dl),
            gbps_at_2_6ghz_cpu(ccmp_ul),
            gcmp_dl,
            gcmp_ul,
            gbps_at_2_6ghz_cpu(gcmp_dl),
            gbps_at_2_6ghz_cpu(gcmp_ul)
        );
    }
    #[test]
    fn dataplane_full_chain_imix_meets_2_6ghz_cpu_line_rate() {
        use crate::bench::perf_tests::{
            best_cycles_per_byte, fast_cpu_candidates, gbps_at_2_6ghz_cpu, pin_to_cpu,
            warmup_cpu,
        };
        use std::hint::black_box;

        if cfg!(debug_assertions) {
            eprintln!(
                "perf: skipping IMIX cycle-budget check in debug build (run with --release)"
            );
            return;
        }
        if !cfg!(target_arch = "x86_64") {
            eprintln!("perf: skipping IMIX cycle-budget check on non-x86_64");
            return;
        }

        const IMIX_FRAME_SIZES: [usize; 4] = [64, 570, 594, 1518];
        const IMIX_FRAME_COUNTS: [usize; 4] = [7, 4, 1, 1];
        const IMIX_CYCLES: usize = 32;
        const IMIX_PACKETS_PER_CYCLE: usize =
            IMIX_FRAME_COUNTS[0] + IMIX_FRAME_COUNTS[1] + IMIX_FRAME_COUNTS[2] + IMIX_FRAME_COUNTS[3];
        const IMIX_BYTES_PER_CYCLE: usize =
            IMIX_FRAME_SIZES[0] * IMIX_FRAME_COUNTS[0]
                + IMIX_FRAME_SIZES[1] * IMIX_FRAME_COUNTS[1]
                + IMIX_FRAME_SIZES[2] * IMIX_FRAME_COUNTS[2]
                + IMIX_FRAME_SIZES[3] * IMIX_FRAME_COUNTS[3];
        const IMIX_TARGET_CPB: f64 = 2.08; // 10 Gbps at 2.6 GHz CPU
        const IMIX_ITERS: usize = 128;
        // Four IMIX cycles contain 52 frames, exactly 13 four-frame CCMP
        // batches, matching continuous downlink batching without a remainder.
        const IMIX_CYCLES_PER_OP: usize = 4;

        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let src = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let ccmp_client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x21];
        let gcmp_client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
        let ifname: Arc<str> = Arc::from("gre-test");

        let store = Arc::new(StateStore::new("imix-full-chain"));
        ptk::store_tk(
            &store,
            &splitmac::mac_str(&ccmp_client),
            &splitmac::mac_str(&bssid),
            "s",
            true,
            &[0x11u8; 16],
            &[0x21u8; 16],
            "ccmp",
        );
        ptk::store_tk(
            &store,
            &splitmac::mac_str(&gcmp_client),
            &splitmac::mac_str(&bssid),
            "s",
            true,
            &[0x12u8; 16],
            &[0x22u8; 16],
            "gcmp",
        );

        let mut client_ifaces = FastMap::default();
        client_ifaces.insert(ccmp_client, ifname.to_string());
        client_ifaces.insert(gcmp_client, ifname.to_string());
        let mut active_ifaces = FastMap::default();
        active_ifaces.insert(ifname.to_string(), 7i32);
        let shared = Shared {
            store: store.clone(),
            client_ifaces: RwLock::new(client_ifaces),
            active_ifaces: Arc::new(RwLock::new(active_ifaces)),
            iface_gen: AtomicU64::new(0),
            log_count: AtomicU64::new(0),
            split_default_vlan: AtomicU16::new(0),
        };

        let mk_eth = |client: [u8; 6], len: usize| {
            let mut eth = vec![0u8; len];
            eth[0..6].copy_from_slice(&client);
            eth[6..12].copy_from_slice(&src);
            eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            for (i, b) in eth[14..].iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(31);
            }
            eth
        };
        let ccmp_eths: Vec<Vec<u8>> = IMIX_FRAME_SIZES
            .iter()
            .map(|&len| mk_eth(ccmp_client, len))
            .collect();
        let gcmp_eths: Vec<Vec<u8>> = IMIX_FRAME_SIZES
            .iter()
            .map(|&len| mk_eth(gcmp_client, len))
            .collect();
        let ccmp_imix: Vec<&[u8]> = {
            let mut frames = Vec::with_capacity(IMIX_PACKETS_PER_CYCLE);
            for (size_idx, &count) in IMIX_FRAME_COUNTS.iter().enumerate() {
                for _ in 0..count {
                    frames.push(ccmp_eths[size_idx].as_slice());
                }
            }
            frames
        };

        let make_imix_uplink = |tk: &[u8; 16], client: &[u8; 6], suite: &str| -> Vec<Vec<u8>> {
            let mut frames = Vec::with_capacity(IMIX_CYCLES * IMIX_PACKETS_PER_CYCLE);
            let mut pn = 1u64;
            for _ in 0..IMIX_CYCLES {
                for (size_idx, &count) in IMIX_FRAME_COUNTS.iter().enumerate() {
                    let body = &mk_eth(*client, IMIX_FRAME_SIZES[size_idx])[12..];
                    for _ in 0..count {
                        let raw = if suite == "gcmp" {
                            ptk::build_downlink_frame_gcmp_qos(
                                tk, pn, &bssid, client, &src, client, 0x10, 0, body,
                            )
                        } else {
                            ptk::build_downlink_frame_qos(
                                tk, pn, &bssid, client, &src, client, 0x10, 0, body,
                            )
                        };
                        frames.push(splitmac::wrap_raw_80211(&raw, &bssid));
                        pn += 1;
                    }
                }
            }
            frames
        };
        let ccmp_uplink = make_imix_uplink(&[0x11u8; 16], &ccmp_client, "ccmp");
        let gcmp_uplink = make_imix_uplink(&[0x12u8; 16], &gcmp_client, "gcmp");

        let mut ccmp_cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
        let mut ccmp_seq = u64::MAX;
        let mut ccmp_tx: FastMap<[u8; 6], ClientTx> = FastMap::default();
        let mut gcmp_cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
        let mut gcmp_seq = u64::MAX;
        let mut gcmp_tx: FastMap<[u8; 6], ClientTx> = FastMap::default();
        let mut dl_sink = |_idx: i32, wire: &[u8]| {
            black_box(wire);
        };

        let mut ccmp_up_cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
        let mut ccmp_up_seq = u64::MAX;
        let mut ccmp_pn: FastMap<([u8; 6], u8, [u8; 16]), u64> = FastMap::default();
        let mut ccmp_local: FastMap<[u8; 6], Arc<str>> = FastMap::default();
        let mut ccmp_batch_scratch: [Vec<u8>; 4] =
            [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        let mut ccmp_up_sink = |eth: &[u8]| {
            black_box(eth);
        };
        let mut gcmp_up_cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
        let mut gcmp_up_seq = u64::MAX;
        let mut gcmp_pn: FastMap<([u8; 6], u8, [u8; 16]), u64> = FastMap::default();
        let mut gcmp_local: FastMap<[u8; 6], Arc<str>> = FastMap::default();
        let mut gcmp_scratch = Vec::new();
        let mut gcmp_reasm = splitmac::ChunkReassembler::new();
        let mut gcmp_last_expire = 0u64;
        let mut gcmp_up_sink = |eth: &[u8]| {
            black_box(eth);
        };

        let mut ccmp_dl = f64::INFINITY;
        let mut gcmp_dl = f64::INFINITY;
        let mut ccmp_ul = f64::INFINITY;
        let mut gcmp_ul = f64::INFINITY;
        for cpu in fast_cpu_candidates() {
            #[cfg(target_arch = "x86_64")]
            pin_to_cpu(cpu);
            warmup_cpu();

            ccmp_dl = ccmp_dl.min(best_cycles_per_byte(
                IMIX_BYTES_PER_CYCLE * IMIX_CYCLES_PER_OP,
                IMIX_ITERS,
                || {
                    let now = crate::now_ms_coarse();
                    let mut pending: Vec<&[u8]> = Vec::with_capacity(4);
                    for _ in 0..IMIX_CYCLES_PER_OP {
                        for &frame in &ccmp_imix {
                            let prepared = prepare_downlink_frame(
                                &shared,
                                &mut ccmp_cache,
                                &mut ccmp_seq,
                                frame,
                                now,
                            )
                            .unwrap();
                            pending.push(frame);
                            if pending.len() == 4 {
                                let eths: [&[u8]; 4] =
                                    [pending[0], pending[1], pending[2], pending[3]];
                                send_downlink_batch4_with(
                                    &shared,
                                    &mut ccmp_tx,
                                    prepared.0,
                                    &prepared.1,
                                    &eths,
                                    now,
                                    &mut dl_sink,
                                );
                                pending.clear();
                            }
                        }
                    }
                },
            ));
            gcmp_dl = gcmp_dl.min(best_cycles_per_byte(IMIX_BYTES_PER_CYCLE, IMIX_ITERS, || {
                let now = crate::now_ms_coarse();
                for (size_idx, &count) in IMIX_FRAME_COUNTS.iter().enumerate() {
                    for _ in 0..count {
                        let (dst, crypto) = prepare_downlink_frame(
                            &shared,
                            &mut gcmp_cache,
                            &mut gcmp_seq,
                            &gcmp_eths[size_idx],
                            now,
                        )
                        .unwrap();
                        send_downlink_single_with(
                            &shared,
                            &mut gcmp_tx,
                            dst,
                            &crypto,
                            &gcmp_eths[size_idx],
                            now,
                            &mut dl_sink,
                        );
                    }
                }
            }));

            let mut ccmp_idx = 0usize;
            ccmp_ul = ccmp_ul.min(best_cycles_per_byte(
                IMIX_BYTES_PER_CYCLE * IMIX_CYCLES_PER_OP,
                IMIX_ITERS,
                || {
                    if ccmp_idx >= ccmp_uplink.len() {
                        ccmp_idx = 0;
                        ccmp_pn.clear();
                    }
                    let now = crate::now_ms_coarse();
                    let groups = IMIX_CYCLES_PER_OP * IMIX_PACKETS_PER_CYCLE / 4;
                    for _ in 0..groups {
                        let frames: [&[u8]; 4] = [
                            &ccmp_uplink[ccmp_idx],
                            &ccmp_uplink[ccmp_idx + 1],
                            &ccmp_uplink[ccmp_idx + 2],
                            &ccmp_uplink[ccmp_idx + 3],
                        ];
                        let handled = process_uplink_batch4(
                            &shared,
                            &frames,
                            now,
                            &mut ccmp_up_cache,
                            &mut ccmp_up_seq,
                            &mut ccmp_pn,
                            &mut ccmp_local,
                            &ifname,
                            &mut ccmp_batch_scratch,
                            &mut ccmp_up_sink,
                        );
                        assert!(handled, "IMIX CCMP uplink batch must use fast path");
                        ccmp_idx += 4;
                    }
                },
            ));
            let mut gcmp_idx = 0usize;
            gcmp_ul = gcmp_ul.min(best_cycles_per_byte(IMIX_BYTES_PER_CYCLE, IMIX_ITERS, || {
                for _ in 0..IMIX_PACKETS_PER_CYCLE {
                    if gcmp_idx >= gcmp_uplink.len() {
                        gcmp_idx = 0;
                        gcmp_pn.clear();
                    }
                    let frame = &gcmp_uplink[gcmp_idx];
                    gcmp_idx += 1;
                    let now = crate::now_ms_coarse();
                    process_uplink_frame(
                        &shared,
                        frame,
                        now,
                        &mut gcmp_reasm,
                        &mut gcmp_last_expire,
                        &mut gcmp_up_cache,
                        &mut gcmp_up_seq,
                        &mut gcmp_pn,
                        &mut gcmp_local,
                        &ifname,
                        &mut gcmp_scratch,
                        &mut |full| handle_raw_eapol_frame(shared.store.clone(), full),
                        &mut gcmp_up_sink,
                    );
                }
            }));
        }

        let avg_bytes = IMIX_BYTES_PER_CYCLE as f64 / IMIX_PACKETS_PER_CYCLE as f64;
        let mpps_at_2_6ghz = |cpb: f64| 2600.0 / (cpb * avg_bytes);
        eprintln!(
            "IMIX raw: CCMP dl {ccmp_dl:.3} / ul {ccmp_ul:.3} cyc/B, GCMP dl {gcmp_dl:.3} / ul {gcmp_ul:.3} cyc/B"
        );
        assert!(
            ccmp_dl <= IMIX_TARGET_CPB,
            "IMIX CCMP downlink {ccmp_dl:.3} cyc/B => {:.1} Gbps@2.6GHz CPU, {:.2} Mpps (need >=10 Gbps, <=2.08 cyc/B)",
            gbps_at_2_6ghz_cpu(ccmp_dl),
            mpps_at_2_6ghz(ccmp_dl)
        );
        assert!(
            ccmp_ul <= IMIX_TARGET_CPB,
            "IMIX CCMP uplink {ccmp_ul:.3} cyc/B => {:.1} Gbps@2.6GHz CPU, {:.2} Mpps (need >=10 Gbps, <=2.08 cyc/B)",
            gbps_at_2_6ghz_cpu(ccmp_ul),
            mpps_at_2_6ghz(ccmp_ul)
        );
        assert!(
            gcmp_dl <= IMIX_TARGET_CPB,
            "IMIX GCMP downlink {gcmp_dl:.3} cyc/B => {:.1} Gbps@2.6GHz CPU, {:.2} Mpps (need >=10 Gbps, <=2.08 cyc/B)",
            gbps_at_2_6ghz_cpu(gcmp_dl),
            mpps_at_2_6ghz(gcmp_dl)
        );
        assert!(
            gcmp_ul <= IMIX_TARGET_CPB,
            "IMIX GCMP uplink {gcmp_ul:.3} cyc/B => {:.1} Gbps@2.6GHz CPU, {:.2} Mpps (need >=10 Gbps, <=2.08 cyc/B)",
            gbps_at_2_6ghz_cpu(gcmp_ul),
            mpps_at_2_6ghz(gcmp_ul)
        );
        eprintln!(
            "perf OK IMIX: CCMP dl/ul {:.1}/{:.1} Gbps ({:.2}/{:.2} Mpps), GCMP dl/ul {:.1}/{:.1} Gbps ({:.2}/{:.2} Mpps) @2.6GHz CPU",
            gbps_at_2_6ghz_cpu(ccmp_dl),
            gbps_at_2_6ghz_cpu(ccmp_ul),
            mpps_at_2_6ghz(ccmp_dl),
            mpps_at_2_6ghz(ccmp_ul),
            gbps_at_2_6ghz_cpu(gcmp_dl),
            gbps_at_2_6ghz_cpu(gcmp_ul),
            mpps_at_2_6ghz(gcmp_dl),
            mpps_at_2_6ghz(gcmp_ul)
        );
    }

    #[test]
    fn tap_vlan_tag_helpers_preserve_default_and_strip_tags() {
        let mut untagged = vec![0u8; 60];
        untagged[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        assert_eq!(strip_tap_vlan_in_place(&mut untagged, 102), 102);
        assert_eq!(untagged.len(), 60);

        let mut tagged = vec![0u8; 64];
        tagged[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        tagged[14..16].copy_from_slice(&100u16.to_be_bytes());
        tagged[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        assert_eq!(strip_tap_vlan_in_place(&mut tagged, 102), 100);
        assert_eq!(tagged.len(), 60);
        assert_eq!(&tagged[12..14], &0x0800u16.to_be_bytes());

        let tagged_slice = [&[0u8; 12][..], &[0x81, 0x00, 0x00, 0x64], &[0x08, 0x00][..]].concat();
        let (vid, clean) = parse_tap_vlan(&tagged_slice, 102);
        assert_eq!(vid, 100);
        assert_eq!(clean.len(), 14);
        assert_eq!(&clean[12..14], &0x0800u16.to_be_bytes());
        assert_eq!(effective_client_vlan(0, 102), 102);
        assert_eq!(effective_client_vlan(100, 102), 100);
    }

    #[test]
    fn uplink_emits_8021q_for_non_default_client_vlan() {
        let store = Arc::new(StateStore::new("vlan-uplink"));
        let shared = Shared {
            store,
            client_ifaces: RwLock::new(FastMap::default()),
            active_ifaces: Arc::new(RwLock::new(FastMap::default())),
            iface_gen: AtomicU64::new(0),
            log_count: AtomicU64::new(0),
            split_default_vlan: AtomicU16::new(102),
        };
        let eth = vec![0xaa; 60];
        let mut out = Vec::new();
        uplink_emit_with_vlan(&shared, 100, &eth, &mut |f| out.push(f.to_vec()));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].len(), 64);
        assert_eq!(&out[0][12..16], &[0x81, 0x00, 0x00, 0x64]);
        out.clear();
        uplink_emit_with_vlan(&shared, 102, &eth, &mut |f| out.push(f.to_vec()));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].len(), 60);
        assert_eq!(out[0], eth);
        out.clear();
        uplink_emit_with_vlan(&shared, 0, &eth, &mut |f| out.push(f.to_vec()));
        assert_eq!(out[0].len(), 60);
        // Client-supplied 802.1Q tag is stripped; default VLAN stays untagged.
        let mut client_tagged = vec![0xbb; 64];
        client_tagged[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        client_tagged[14..16].copy_from_slice(&200u16.to_be_bytes());
        client_tagged[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        out.clear();
        uplink_emit_with_vlan(&shared, 102, &client_tagged, &mut |f| out.push(f.to_vec()));
        assert_eq!(out[0].len(), 60, "client tag stripped on default VLAN");
        assert_eq!(&out[0][12..14], &0x0800u16.to_be_bytes());
        // Non-default VLAN gets exactly one controller-assigned tag.
        out.clear();
        uplink_emit_with_vlan(&shared, 100, &client_tagged, &mut |f| out.push(f.to_vec()));
        assert_eq!(out[0].len(), 64);
        assert_eq!(&out[0][12..16], &[0x81, 0x00, 0x00, 0x64]);
        assert_eq!(&out[0][16..18], &0x0800u16.to_be_bytes());
    }

    #[test]
    fn batch_downlink_and_uplink_match_single_path() {
        use std::hint::black_box;
        let store = Arc::new(StateStore::new("batch-equivalence"));
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let src = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x21];
        let ifname: Arc<str> = Arc::from("gre-test");
        let now = crate::now_ms();
        ptk::store_tk(
            &store,
            &splitmac::mac_str(&client),
            &splitmac::mac_str(&bssid),
            "s",
            true,
            &[0x11u8; 16],
            &[0x21u8; 16],
            "ccmp",
        );
        let mut client_ifaces = FastMap::default();
        client_ifaces.insert(client, ifname.to_string());
        let mut active_ifaces = FastMap::default();
        active_ifaces.insert(ifname.to_string(), 7i32);
        let shared = Shared {
            store: store.clone(),
            client_ifaces: RwLock::new(client_ifaces),
            active_ifaces: Arc::new(RwLock::new(active_ifaces)),
            iface_gen: AtomicU64::new(0),
            log_count: AtomicU64::new(0),
            split_default_vlan: AtomicU16::new(0),
        };
        let crypto = splitmac::load_client_crypto(&store, &splitmac::mac_str(&client), now).unwrap();
        let eths: Vec<Vec<u8>> = [64usize, 100, 300, 1518]
            .iter()
            .map(|&len| {
                let mut eth = vec![0u8; len];
                eth[0..6].copy_from_slice(&client);
                eth[6..12].copy_from_slice(&src);
                eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
                eth
            })
            .collect();
        let refs: [&[u8]; 4] = [&eths[0], &eths[1], &eths[2], &eths[3]];
        let mut batch_tx: FastMap<[u8; 6], ClientTx> = FastMap::default();
        let mut single_tx: FastMap<[u8; 6], ClientTx> = FastMap::default();
        let mut batch_wires = Vec::new();
        let mut single_wires = Vec::new();
        send_downlink_batch4_with(
            &shared,
            &mut batch_tx,
            client,
            &crypto,
            &refs,
            now,
            &mut |_idx, wire| batch_wires.push(wire.to_vec()),
        );
        for eth in &refs {
            send_downlink_single_with(
                &shared,
                &mut single_tx,
                client,
                &crypto,
                eth,
                now,
                &mut |_idx, wire| single_wires.push(wire.to_vec()),
            );
        }
        assert_eq!(batch_wires, single_wires);

        let mut raws = Vec::new();
        for (j, &len) in [2usize, 33, 64, 1500].iter().enumerate() {
            let payload: Vec<u8> = (0..len).map(|i| (i * 9 + j) as u8).collect();
            let raw = ptk::build_downlink_frame_qos(
                &crypto.tk,
                j as u64 + 1,
                &bssid,
                &client,
                &src,
                &client,
                0x10,
                0,
                &payload,
            );
            raws.push(splitmac::wrap_raw_80211(&raw, &bssid));
        }
        let raw_refs: [&[u8]; 4] = [&raws[0], &raws[1], &raws[2], &raws[3]];
        let mut batch_cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
        let mut batch_seq = u64::MAX;
        let mut batch_pn: FastMap<([u8; 6], u8, [u8; 16]), u64> = FastMap::default();
        let mut batch_local: FastMap<[u8; 6], Arc<str>> = FastMap::default();
        let mut batch_scratch: [Vec<u8>; 4] =
            [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        let mut batch_eths = Vec::new();
        let handled = process_uplink_batch4(
            &shared,
            &raw_refs,
            now,
            &mut batch_cache,
            &mut batch_seq,
            &mut batch_pn,
            &mut batch_local,
            &ifname,
            &mut batch_scratch,
            &mut |eth| batch_eths.push(eth.to_vec()),
        );
        assert!(handled);
        let mut single_cache: FastMap<[u8; 6], splitmac::ClientCrypto> = FastMap::default();
        let mut single_seq = u64::MAX;
        let mut single_pn: FastMap<([u8; 6], u8, [u8; 16]), u64> = FastMap::default();
        let mut single_local: FastMap<[u8; 6], Arc<str>> = FastMap::default();
        let mut single_scratch = Vec::new();
        let mut single_eths = Vec::new();
        let mut last_expire = 0u64;
        for raw in &raw_refs {
            process_uplink_frame(
                &shared,
                raw,
                now,
                &mut splitmac::ChunkReassembler::new(),
                &mut last_expire,
                &mut single_cache,
                &mut single_seq,
                &mut single_pn,
                &mut single_local,
                &ifname,
                &mut single_scratch,
                &mut |_full| Ok(false),
                &mut |eth| single_eths.push(eth.to_vec()),
            );
        }
        assert_eq!(batch_eths, single_eths);
        black_box(&batch_wires);
    }

    #[test]
    fn raw_eapol_logoff_clears_session_material_and_marks_user_request() {
        let store = Arc::new(StateStore::new("eap-loggoff"));
        let client = [0x02, 0, 0, 0, 0, 1];
        let client_s = "02:00:00:00:00:01";
        let bssid = [0x02, 0, 0, 0, 0, 2];
        let now = crate::now_ms();
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": crate::splitmac::mac_str(&bssid)}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: client_s.into(), field: "tk".into() },
            serde_json::json!({"tk": "11".repeat(16), "kck_verified": true, "aa": crate::splitmac::mac_str(&bssid)}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: client_s.into(), field: "ft_xxkey".into() },
            serde_json::json!({"ssid": "s", "xxkey": "22".repeat(32)}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: client_s.into(), field: "client_role".into() },
            serde_json::json!("iot"),
            None,
        );
        let mut raw = vec![0u8; 24 + 8 + 4];
        raw[0] = 0x08; raw[1] = 0x01;
        raw[4..10].copy_from_slice(&bssid);
        raw[10..16].copy_from_slice(&client);
        raw[24..32].copy_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        raw[32..36].copy_from_slice(&[2, 2, 0, 0]); // EAPOL-Logoff
        assert!(handle_raw_eapol_frame(store.clone(), &raw).unwrap());
        let tk = store.get(
            &StateKey::UserField { client: client_s.into(), field: "tk".into() },
            now,
        ).unwrap();
        assert_eq!(tk["kck_verified"], false, "logoff invalidates PTK");
        assert!(store.get(
            &StateKey::UserField { client: client_s.into(), field: "ft_xxkey".into() },
            now,
        ).is_some_and(|v| v.is_null()), "logoff drops XXKey");
        assert!(store.get(
            &StateKey::UserField { client: client_s.into(), field: "client_role".into() },
            now,
        ).is_some_and(|v| v.is_null()), "logoff clears role");
        assert!(store.get(
            &StateKey::UserField { client: client_s.into(), field: "session_reset".into() },
            now,
        ).is_some(), "logoff hides client until next association");
        assert_eq!(
            store.get(
                &StateKey::UserField { client: client_s.into(), field: "acct_terminate_cause".into() },
                now,
            ),
            Some(serde_json::json!(1u32)),
            "Stop cause is User Request"
        );
    }

    #[test]
    fn raw_eapol_start_records_eap_start_once() {
        let store = Arc::new(StateStore::new("eap-start"));
        let client = [0x02, 0, 0, 0, 0, 1];
        let bssid = [0x02, 0, 0, 0, 0, 2];
        let now = crate::now_ms();
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "assoc_at".into() },
            serde_json::json!(now - 1_000),
            None,
        );
        let mut raw = vec![0u8; 24 + 8 + 4];
        raw[0] = 0x08; raw[1] = 0x01; // ToDS data
        raw[4..10].copy_from_slice(&bssid);
        raw[10..16].copy_from_slice(&client);
        raw[24..32].copy_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        raw[32..36].copy_from_slice(&[2, 1, 0, 0]); // EAPOL-Start
        assert!(handle_raw_eapol_frame(store.clone(), &raw).unwrap());
        let key = StateKey::UserField {
            client: "02:00:00:00:00:01".into(), field: "eap_start_at".into(),
        };
        let first = store.get(&key, crate::now_ms()).expect("EAP start recorded");
        assert!(handle_raw_eapol_frame(store.clone(), &raw).unwrap());
        assert_eq!(store.get(&key, crate::now_ms()), Some(first));
    }

}

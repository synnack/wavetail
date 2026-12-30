//! `AF_PACKET` wiring for the controller proxy engine.
//!
//! Enabled only when `proxy_interfaces` is configured in controller.toml.
//! Each interface gets a worker that refreshes ownership/bindings from the
//! shared state store, answers ProxyARP/ND for owned clients, snoops genuine
//! RAs, and emits exact-copy unicast RAs on per-client timers.
//!
//! Protocol references: RFC 2131 §2/§4.1 (`DHCPv4`), RFC 2132 §2 (options),
//! RFC 3046 §2.1/§2.2/§3.1/§3.2 (option 82), RFC 8415 §7.2/§7.3/§8/§9/§21.18
//! (`DHCPv6`, Interface-ID), RFC 4861 §4.2/§4.3/§4.4/§7.2.8 (ND/RA/Proxy NA),
//! RFC 6106 §5.1 (RDNSS), RFC 826 (ARP), RFC 6762/6763 (mDNS/DNS-SD),
//! RFC 791/768/8200/4443/1071 (IP/UDP/ICMPv6 headers and checksums).

use crate::ha;
use crate::proxy::ProxyEngine;
use crate::wire::{BROADCAST_MAC, DHCPV4_CLIENT_PORT, DHCPV4_SERVER_PORT, DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT, ETH_ALEN, ETH_ETHERTYPE_OFFSET, ETH_HDR_LEN, ETH_P_8021AD, ETH_P_8021Q, ETH_P_ARP, ETH_P_IPV4, ETH_P_IPV6, ETH_P_QINQ, ETH_TAGGED_HDR_LEN, is_vlan_ethertype, ICMPV6_TYPE_NA, ICMPV6_TYPE_NS, ICMPV6_TYPE_RA, ICMPV6_TYPE_RS, IPPROTO_ICMPV6, IPPROTO_UDP, IPV4_DST_OFFSET, IPV4_FRAGMENT_MASK, IPV4_MIN_HDR_LEN, IPV4_PROTO_OFFSET, IPV4_SRC_OFFSET, IPV4_VERSION, IPV6_ADDR_LEN, IPV6_DST_OFFSET, IPV6_HDR_LEN, IPV6_NEXT_HEADER_OFFSET, IPV6_PAYLOAD_LEN_OFFSET, IPV6_SRC_OFFSET, IPV6_VERSION, IPV6_VERSION_SHIFT, MAC_MULTICAST_BIT, MDNS_PORT, UDP_HDR_LEN, VLAN_TAG_LEN, VLAN_VID_MASK, ZERO_MAC, checksum_fold, checksum_sum, ipv4_header_checksum, ipv4_header_checksum_valid, ipv4_ihl, udp_checksum_v4, udp_checksum_v6};
use crate::{StateKey, StateStore};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ETH_P_ALL: u16 = 0x0003;

#[must_use] pub fn vlan_from_frame(frame: &[u8]) -> u16 {
    if frame.len() >= ETH_TAGGED_HDR_LEN
        && is_vlan_ethertype(u16::from_be_bytes([frame[12], frame[13]]))
    {
        u16::from_be_bytes([frame[14], frame[15]]) & VLAN_VID_MASK
    } else {
        0
    }
}

fn ifindex(name: &str) -> Option<i32> {
    let c = CString::new(name).ok()?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (idx != 0).then_some(idx as i32)
}


const BPF_LD: u16 = 0x00;
const BPF_LDX: u16 = 0x01;
const BPF_RET: u16 = 0x06;
const BPF_JMP: u16 = 0x05;
const BPF_H: u16 = 0x08;
const BPF_B: u16 = 0x10;
const BPF_ABS: u16 = 0x20;
const BPF_IND: u16 = 0x40;
const BPF_MSH: u16 = 0xa0;
const BPF_K: u16 = 0x00;
const BPF_JEQ: u16 = 0x10;

struct BpfBuilder {
    insns: Vec<libc::sock_filter>,
    labels: std::collections::HashMap<&'static str, usize>,
    fixups: Vec<(usize, bool, &'static str)>,
}

impl BpfBuilder {
    fn new() -> Self {
        Self { insns: Vec::new(), labels: std::collections::HashMap::new(), fixups: Vec::new() }
    }
    fn label(&mut self, name: &'static str) {
        self.labels.insert(name, self.insns.len());
    }
    fn emit(&mut self, code: u16, k: u32) {
        self.insns.push(libc::sock_filter { code, jt: 0, jf: 0, k });
    }
    fn jeq(&mut self, k: u32, jt: Option<&'static str>, jf: Option<&'static str>) {
        let idx = self.insns.len();
        self.emit(BPF_JMP | BPF_JEQ | BPF_K, k);
        if let Some(l) = jt {
            self.fixups.push((idx, true, l));
        }
        if let Some(l) = jf {
            self.fixups.push((idx, false, l));
        }
    }
    fn finish(mut self) -> Vec<libc::sock_filter> {
        for (idx, is_true, label) in std::mem::take(&mut self.fixups) {
            let target = self.labels[label];
            let off = target.saturating_sub(idx + 1);
            assert!(off <= 255, "BPF jump too far to {label}: {off}");
            if is_true {
                self.insns[idx].jt = off as u8;
            } else {
                self.insns[idx].jf = off as u8;
            }
        }
        self.insns
    }
}

/// Kernel-side classic BPF filter so the proxy worker never receives bulk
/// traffic: only ARP (RFC 826), `ICMPv6` RS/RA/NS/NA (RFC 4861 §4),
/// UDP 67/68 (RFC 2131 §4.1), 546/547 (RFC 8415 §7.2), and 5353 (RFC 6762).
const BPF_ACCEPT_ALL: u32 = u32::MAX;

fn build_proxy_bpf() -> Vec<libc::sock_filter> {
    const ETH_TYPE_OFFSET: u32 = ETH_ETHERTYPE_OFFSET as u32;
    const VLAN1_TYPE_OFFSET: u32 = (ETH_ETHERTYPE_OFFSET + VLAN_TAG_LEN) as u32;
    const VLAN2_TYPE_OFFSET: u32 = (ETH_ETHERTYPE_OFFSET + 2 * VLAN_TAG_LEN) as u32;
    let mut b = BpfBuilder::new();
    // Ethernet type at offset 12; accept 802.1Q, 802.1ad and legacy QinQ
    // outer tags, plus a second inner tag.
    b.emit(BPF_LD | BPF_H | BPF_ABS, ETH_TYPE_OFFSET);
    b.jeq(u32::from(ETH_P_8021Q), Some("vlan1"), None);
    b.jeq(u32::from(ETH_P_8021AD), Some("vlan1"), None);
    b.jeq(u32::from(ETH_P_QINQ), Some("vlan1"), None);
    b.label("novlan");
    b.jeq(u32::from(ETH_P_ARP), Some("accept"), None);
    b.jeq(u32::from(ETH_P_IPV6), Some("ipv6_novlan"), None);
    b.jeq(u32::from(ETH_P_IPV4), Some("ipv4_novlan"), None);
    b.emit(BPF_RET | BPF_K, 0);
    b.label("vlan1");
    b.emit(BPF_LD | BPF_H | BPF_ABS, VLAN1_TYPE_OFFSET);
    b.jeq(u32::from(ETH_P_8021Q), Some("vlan2"), None);
    b.jeq(u32::from(ETH_P_8021AD), Some("vlan2"), None);
    b.jeq(u32::from(ETH_P_QINQ), Some("vlan2"), None);
    b.jeq(u32::from(ETH_P_ARP), Some("accept"), None);
    b.jeq(u32::from(ETH_P_IPV6), Some("ipv6_vlan1"), None);
    b.jeq(u32::from(ETH_P_IPV4), Some("ipv4_vlan1"), None);
    b.emit(BPF_RET | BPF_K, 0);
    b.label("vlan2");
    b.emit(BPF_LD | BPF_H | BPF_ABS, VLAN2_TYPE_OFFSET);
    b.jeq(u32::from(ETH_P_ARP), Some("accept"), None);
    b.jeq(u32::from(ETH_P_IPV6), Some("ipv6_vlan2"), None);
    b.jeq(u32::from(ETH_P_IPV4), Some("ipv4_vlan2"), None);
    b.emit(BPF_RET | BPF_K, 0);

    // IPv6: only ICMPv6 (next header 58) types RS/RA/NS/NA, or UDP
    // 546/547/5353.
    for (label, base, icmp_label, udp_label) in [
        ("ipv6_novlan", ETH_HDR_LEN as u32, "icmp6_novlan", "udp6_novlan"),
        ("ipv6_vlan1", ETH_TAGGED_HDR_LEN as u32, "icmp6_vlan1", "udp6_vlan1"),
        ("ipv6_vlan2", (ETH_TAGGED_HDR_LEN + VLAN_TAG_LEN) as u32, "icmp6_vlan2", "udp6_vlan2"),
    ] {
        b.label(label);
        b.emit(BPF_LD | BPF_B | BPF_ABS, base + IPV6_NEXT_HEADER_OFFSET as u32);
        b.jeq(u32::from(IPPROTO_ICMPV6), Some(icmp_label), None);
        b.jeq(u32::from(IPPROTO_UDP), Some(udp_label), None);
        b.emit(BPF_RET | BPF_K, 0);
    }
    for (label, base) in [
        ("icmp6_novlan", ETH_HDR_LEN as u32),
        ("icmp6_vlan1", ETH_TAGGED_HDR_LEN as u32),
        ("icmp6_vlan2", (ETH_TAGGED_HDR_LEN + VLAN_TAG_LEN) as u32),
    ] {
        b.label(label);
        b.emit(BPF_LD | BPF_B | BPF_ABS, base + IPV6_HDR_LEN as u32);
        b.jeq(u32::from(ICMPV6_TYPE_RS), Some("accept"), None);
        b.jeq(u32::from(ICMPV6_TYPE_RA), Some("accept"), None);
        b.jeq(u32::from(ICMPV6_TYPE_NS), Some("accept"), None);
        b.jeq(u32::from(ICMPV6_TYPE_NA), Some("accept"), None);
        b.emit(BPF_RET | BPF_K, 0);
    }
    for (label, base) in [
        ("udp6_novlan", ETH_HDR_LEN as u32),
        ("udp6_vlan1", ETH_TAGGED_HDR_LEN as u32),
        ("udp6_vlan2", (ETH_TAGGED_HDR_LEN + VLAN_TAG_LEN) as u32),
    ] {
        b.label(label);
        b.emit(BPF_LD | BPF_H | BPF_ABS, base + IPV6_HDR_LEN as u32);
        b.jeq(u32::from(DHCPV6_CLIENT_PORT), Some("accept"), None);
        b.jeq(u32::from(DHCPV6_SERVER_PORT), Some("accept"), None);
        b.jeq(u32::from(MDNS_PORT), Some("accept"), None);
        b.emit(BPF_LD | BPF_H | BPF_ABS, base + IPV6_HDR_LEN as u32 + 2);
        b.jeq(u32::from(DHCPV6_CLIENT_PORT), Some("accept"), None);
        b.jeq(u32::from(DHCPV6_SERVER_PORT), Some("accept"), None);
        b.jeq(u32::from(MDNS_PORT), Some("accept"), None);
        b.emit(BPF_RET | BPF_K, 0);
    }

    // IPv4: UDP only, ports 67/68/5353; X = IHL bytes for options support.
    for (label, base, udp_label) in [
        ("ipv4_novlan", ETH_HDR_LEN as u32, "udp4_novlan"),
        ("ipv4_vlan1", ETH_TAGGED_HDR_LEN as u32, "udp4_vlan1"),
        ("ipv4_vlan2", (ETH_TAGGED_HDR_LEN + VLAN_TAG_LEN) as u32, "udp4_vlan2"),
    ] {
        b.label(label);
        b.emit(BPF_LD | BPF_B | BPF_ABS, base + IPV4_PROTO_OFFSET as u32);
        b.jeq(u32::from(IPPROTO_UDP), Some(udp_label), None);
        b.emit(BPF_RET | BPF_K, 0);
    }
    for (label, base) in [
        ("udp4_novlan", ETH_HDR_LEN as u32),
        ("udp4_vlan1", ETH_TAGGED_HDR_LEN as u32),
        ("udp4_vlan2", (ETH_TAGGED_HDR_LEN + VLAN_TAG_LEN) as u32),
    ] {
        b.label(label);
        b.emit(BPF_LDX | BPF_B | BPF_MSH, base);
        b.emit(BPF_LD | BPF_H | BPF_IND, base);
        b.jeq(u32::from(DHCPV4_SERVER_PORT), Some("accept"), None);
        b.jeq(u32::from(DHCPV4_CLIENT_PORT), Some("accept"), None);
        b.jeq(u32::from(MDNS_PORT), Some("accept"), None);
        b.emit(BPF_LD | BPF_H | BPF_IND, base + 2);
        b.jeq(u32::from(DHCPV4_SERVER_PORT), Some("accept"), None);
        b.jeq(u32::from(DHCPV4_CLIENT_PORT), Some("accept"), None);
        b.jeq(u32::from(MDNS_PORT), Some("accept"), None);
        b.emit(BPF_RET | BPF_K, 0);
    }
    b.label("accept");
    b.emit(BPF_RET | BPF_K, BPF_ACCEPT_ALL);
    b.finish()
}
fn attach_proxy_filter(fd: RawFd) -> bool {
    let filter = build_proxy_bpf();
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr().cast_mut(),
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const prog).cast::<libc::c_void>(),
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    rc == 0
}

fn open_packet_socket(ifindex: i32) -> Option<RawFd> {
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, i32::from(ETH_P_ALL.to_be()) & 0xffff) };
    if fd < 0 {
        return None;
    }
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = ETH_P_ALL.to_be();
    sll.sll_ifindex = ifindex;
    let rc = unsafe {
        libc::bind(
            fd,
            (&raw const sll).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        unsafe { libc::close(fd) };
        return None;
    }
    if !attach_proxy_filter(fd) {
        eprintln!("proxy: cannot attach BPF filter on interface");
        unsafe { libc::close(fd) };
        return None;
    }
    Some(fd)
}

fn send_frame(fd: RawFd, ifindex: i32, frame: &[u8]) {
    if frame.len() < ETH_HDR_LEN {
        return;
    }
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_ifindex = ifindex;
    sll.sll_halen = ETH_ALEN as u8;
    sll.sll_addr[..ETH_ALEN].copy_from_slice(&frame[0..ETH_ALEN]);
    sll.sll_protocol = u16::from_be_bytes([frame[12], frame[13]]).to_be();
    let r = unsafe {
        libc::sendto(
            fd,
            frame.as_ptr().cast::<libc::c_void>(),
            frame.len(),
            0,
            (&raw const sll).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if r < 0 {
        static SEND_ERRORS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEND_ERRORS.fetch_add(1, Ordering::Relaxed);
        if n < 10 || n % 1000 == 0 {
            eprintln!("proxy: sendto failed: {}", std::io::Error::last_os_error());
        }
    }
}

fn icmpv6_type(frame: &[u8]) -> Option<u8> {
    let (base, ethertype) = l3_offset(frame);
    if ethertype != ETH_P_IPV6 || frame.len() < base + IPV6_HDR_LEN + 1 {
        return None;
    }
    if frame[base] >> IPV6_VERSION_SHIFT != IPV6_VERSION
        || frame[base + IPV6_NEXT_HEADER_OFFSET] != IPPROTO_ICMPV6
    {
        return None;
    }
    Some(frame[base + IPV6_HDR_LEN])
}


/// Parse `bridge vlan show dev PORT` for the port's PVID. Continuation
/// lines for multi-VLAN ports omit the port name (e.g. split0 trunk with
/// `102 PVID Egress Untagged`), so track the current port block.
fn parse_port_pvid(text: &str, port: &str) -> Option<u16> {
    let mut in_port = false;
    for line in text.lines().skip(1) {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        let indented = line.as_bytes().first().is_some_and(|b| *b == b' ' || *b == b'\t');
        if toks[0] == port {
            in_port = true;
        } else if !indented {
            in_port = false;
        }
        if !in_port {
            continue;
        }
        if let Some(pi) = toks.iter().position(|t| *t == "PVID") {
            if pi > 0 {
                if let Ok(v) = toks[pi - 1].parse::<u16>() {
                    return Some(v & 0x0fff);
                }
            }
        }
    }
    None
}

fn bridge_port_vlan(port: &str) -> u16 {
    let out = std::process::Command::new("bridge")
        .args(["vlan", "show", "dev", port])
        .output()
        .ok();
    let Some(out) = out else { return 0 };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_port_pvid(&text, port).unwrap_or(0)
}

fn is_wired_port(name: &str) -> bool {
    !(name.starts_with("vxlan")
        || name.starts_with("gre-")
        || name.starts_with("split")
        || name.starts_with("l2tun"))
}

fn port_ready(vlan: u16, is_wired: bool) -> bool {
    // Tunnel ports carry an untagged frame whose VLAN comes from the bridge
    // PVID. On controller startup reconcile may not have programmed the PVID
    // yet; wait for it instead of binding a worker to VLAN 0 forever.
    is_wired || vlan != 0
}

fn bridge_ports() -> Vec<(String, u16, bool)> {
    let Ok(entries) = std::fs::read_dir("/sys/class/net/br100/brif") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in entries.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.is_empty() {
            continue;
        }
        let vlan = bridge_port_vlan(&name);
        out.push((name.clone(), vlan, is_wired_port(&name)));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn build_wired_map() -> HashMap<u16, String> {
    let mut map = HashMap::new();
    for (name, vlan, wired) in bridge_ports() {
        if wired && vlan != 0 {
            map.entry(vlan).or_insert(name);
        }
    }
    map
}

fn frame_vlan(frame: &[u8], default_vlan: u16) -> u16 {
    let v = vlan_from_frame(frame);
    if v != 0 { v } else { default_vlan }
}

fn strip_outer_vlan(frame: &[u8]) -> Vec<u8> {
    let (l3, _) = l3_offset(frame);
    if l3 > ETH_HDR_LEN && frame.len() >= l3 {
        let mut out = Vec::with_capacity(frame.len() - (l3 - ETH_HDR_LEN));
        out.extend_from_slice(&frame[..ETH_ETHERTYPE_OFFSET]);
        out.extend_from_slice(&frame[l3 - 2..]);
        out
    } else {
        frame.to_vec()
    }
}

fn open_send_socket() -> Option<RawFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            i32::from(ETH_P_ALL.to_be()) & 0xffff,
        )
    };
    (fd >= 0).then_some(fd)
}

#[derive(Clone, Debug)]
pub(crate) struct PendingClient {
    iface: String,
    vlan: u16,
    client_link_local: Option<[u8; 16]>,
}

type CapturedFrames = Mutex<Vec<(String, Vec<u8>)>>;

pub(crate) struct ProxyShared {
    pub(crate) send_fd: RawFd,
    pub(crate) wired_by_vlan: HashMap<u16, String>,
    pub(crate) pending_v4: HashMap<(u16, [u8; 6]), PendingClient>,
    pub(crate) pending_v6: HashMap<(u16, Vec<u8>), PendingClient>,
    pub(crate) client_ifaces: HashMap<(u16, [u8; 6]), String>,
    pub(crate) captured: Option<CapturedFrames>,
    pub(crate) store: Option<Arc<StateStore>>,
    /// Untagged PVID of the split-MAC TAP; 0 disables VLAN tagging (legacy).
    pub(crate) split_default_vlan: u16,
    /// Managed `DHCPv4` lease state for routed interfaces.
    pub(crate) managed_dhcp: crate::managed_dhcp::ManagedDhcp,
    /// UDP socket for L3 `DHCPv4` relay replies (bound to port 67).
    pub(crate) relay_socket: Option<Arc<std::net::UdpSocket>>,
    /// Destination UDP port for DHCP relay servers (67 in production).
    pub(crate) relay_port: u16,
}

impl ProxyShared {
    fn new(send_fd: RawFd, store: Option<Arc<StateStore>>) -> Self {
        Self {
            send_fd,
            wired_by_vlan: build_wired_map(),
            pending_v4: HashMap::new(),
            pending_v6: HashMap::new(),
            client_ifaces: HashMap::new(),
            captured: None,
            store,
            split_default_vlan: crate::dataplane::read_split_default_vlan(),
            managed_dhcp: crate::managed_dhcp::ManagedDhcp::new(),
            relay_socket: None,
            relay_port: 67,
        }
    }
    #[cfg(test)]
    pub(crate) fn new_sim(wired_by_vlan: HashMap<u16, String>) -> Self {
        Self {
            send_fd: -1,
            wired_by_vlan,
            pending_v4: HashMap::new(),
            pending_v6: HashMap::new(),
            client_ifaces: HashMap::new(),
            captured: Some(Mutex::new(Vec::new())),
            store: None,
            split_default_vlan: 0,
            managed_dhcp: crate::managed_dhcp::ManagedDhcp::new(),
            relay_socket: None,
            relay_port: 67,
        }
    }
    pub(crate) fn send_to_iface(&self, iface: &str, frame: &[u8]) {
        if let Some(cap) = &self.captured {
            cap.lock().unwrap().push((iface.to_string(), frame.to_vec()));
            return;
        }
        if self.send_fd >= 0 {
            if let Some(idx) = ifindex(iface) {
                send_frame(self.send_fd, idx, frame);
            }
        }
    }
    /// Reply to a client on a tunnel port. Multi-VLAN split-MAC TAPs use
    /// 802.1Q tags for every VLAN except the default untagged PVID.
    pub(crate) fn send_to_client_iface(&self, iface: &str, vlan: u16, frame: &[u8]) {
        let already_tagged = frame.len() >= ETH_TAGGED_HDR_LEN
            && is_vlan_ethertype(u16::from_be_bytes([frame[12], frame[13]]));
        if iface.starts_with("split")
            && self.split_default_vlan != 0
            && vlan != 0
            && vlan != self.split_default_vlan
            && frame.len() >= ETH_HDR_LEN
            && !already_tagged
        {
            let mut out = Vec::with_capacity(frame.len() + VLAN_TAG_LEN);
            out.extend_from_slice(&frame[..ETH_ETHERTYPE_OFFSET]);
            out.extend_from_slice(&ETH_P_8021Q.to_be_bytes());
            out.extend_from_slice(&(vlan & VLAN_VID_MASK).to_be_bytes());
            out.extend_from_slice(&frame[ETH_ETHERTYPE_OFFSET..]);
            self.send_to_iface(iface, &out);
        } else {
            self.send_to_iface(iface, frame);
        }
    }
    #[cfg(test)]
    pub(crate) fn take_captured(&mut self) -> Vec<(String, Vec<u8>)> {
        match &self.captured {
            Some(cap) => std::mem::take(&mut *cap.lock().unwrap()),
            None => Vec::new(),
        }
    }
}

pub(crate) fn persist_ra(shared: &Arc<Mutex<ProxyShared>>, entry: &ha::RaCacheEntry) {
    let store = shared.lock().unwrap().store.clone();
    let Some(store) = store else { return };
    let hex = crate::dp_protocol::hex_encode(&entry.router_ipv6);
    let key = crate::StateKey::UserField {
        client: "ra".into(),
        field: format!("{}:{}", entry.vlan, hex),
    };
    let expires = if entry.router_lifetime_s > 0 {
        Some(entry.received_ms.saturating_add(u64::from(entry.router_lifetime_s) * 1000))
    } else {
        None
    };
    if let Ok(v) = serde_json::to_value(entry) {
        store.set_local(key, v, expires);
    }
}

pub(crate) fn iface_mac(iface: &str) -> [u8; 6] {
    if let Ok(s) = std::fs::read_to_string(format!("/sys/class/net/{iface}/address")) {
        if let Some(mac) = crate::splitmac::parse_mac(s.trim()) {
            return mac;
        }
    }
    [0x02, 0, 0, 0, 0, 0xfe]
}

/// Send one Router Solicitation on every wired VLAN port not yet solicited.
/// Returns the number of new VLANs solicited. Routers answer with normal
/// multicast RAs which the wired worker caches; we never emit RAs ourselves.
pub(crate) fn solicit_missing_vlans(
    shared: &Arc<Mutex<ProxyShared>>,
    solicited: &mut HashSet<u16>,
) -> usize {
    let sh = shared.lock().unwrap();
    let mut todo: Vec<(u16, String)> = sh
        .wired_by_vlan
        .iter()
        .filter(|(v, _)| !solicited.contains(v))
        .map(|(v, iface)| (*v, iface.clone()))
        .collect();
    todo.sort_by_key(|(v, _)| *v);
    let mut count = 0;
    for (vlan, iface) in todo {
        let frame = ha::build_router_solicitation(iface_mac(&iface));
        sh.send_to_iface(&iface, &frame);
        solicited.insert(vlan);
        count += 1;
    }
    count
}

/// Send GARP/unsolicited NA announcements for newly acquired client ownership
/// on the wired VLAN port. Returns the number of announcements emitted.
pub(crate) fn emit_ownership_announcements(
    engine: &Arc<Mutex<ProxyEngine>>,
    shared: &Arc<Mutex<ProxyShared>>,
) -> usize {
    let announcements = engine.lock().unwrap().take_ownership_announcements();
    let sh = shared.lock().unwrap();
    let mut sent = 0;
    for ann in announcements {
        let Some(iface) = sh.wired_by_vlan.get(&ann.vlan.unwrap_or(0)).cloned() else {
            continue;
        };
        let frame = match ann.ip {
            std::net::IpAddr::V4(v4) => ha::build_garp(ann.mac, v4.octets()),
            std::net::IpAddr::V6(v6) => ha::build_unsolicited_na(ann.mac, v6.octets()),
        };
        sh.send_to_iface(&iface, &frame);
        crate::metrics::proxy_ownership_announcement();
        sent += 1;
    }
    sent
}

fn l3_offset(frame: &[u8]) -> (usize, u16) {
    let mut off = ETH_ETHERTYPE_OFFSET;
    for _ in 0..2 {
        if frame.len() < off + 2 {
            return (off + 2, 0);
        }
        let et = u16::from_be_bytes([frame[off], frame[off + 1]]);
        if !is_vlan_ethertype(et) {
            return (off + 2, et);
        }
        off += VLAN_TAG_LEN;
    }
    if frame.len() < off + 2 {
        (off + 2, 0)
    } else {
        (off + 2, u16::from_be_bytes([frame[off], frame[off + 1]]))
    }
}

/// Locate `DHCPv4` UDP payload and ports (RFC 2131 §4.1: client 68, server 67).
fn dhcpv4_udp(frame: &[u8]) -> Option<(&[u8], u16, u16)> {
    let (base, ethertype) = l3_offset(frame);
    if ethertype != ETH_P_IPV4 || frame.len() < base + IPV4_MIN_HDR_LEN {
        return None;
    }
    let ip = &frame[base..];
    if ip[0] >> 4 != IPV4_VERSION || ip[IPV4_PROTO_OFFSET] != IPPROTO_UDP {
        return None;
    }
    let ihl = ipv4_ihl(ip[0]);
    if ihl < IPV4_MIN_HDR_LEN || ip.len() < ihl + UDP_HDR_LEN {
        return None;
    }
    let udp = &ip[ihl..];
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    Some((&udp[UDP_HDR_LEN..], sport, dport))
}

/// Locate `DHCPv6` UDP payload, ports (RFC 8415 §7.2: client 546, server 547)
/// and IPv6 source address.
fn dhcpv6_udp(frame: &[u8]) -> Option<(&[u8], u16, u16, [u8; 16])> {
    let (base, ethertype) = l3_offset(frame);
    if ethertype != ETH_P_IPV6 || frame.len() < base + IPV6_HDR_LEN + UDP_HDR_LEN {
        return None;
    }
    let ip = &frame[base..];
    if ip[0] >> IPV6_VERSION_SHIFT != IPV6_VERSION
        || ip[IPV6_NEXT_HEADER_OFFSET] != IPPROTO_UDP
    {
        return None;
    }
    let udp = &ip[IPV6_HDR_LEN..];
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    let mut src = [0u8; IPV6_ADDR_LEN];
    src.copy_from_slice(&ip[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + IPV6_ADDR_LEN]);
    Some((&udp[UDP_HDR_LEN..], sport, dport, src))
}

/// IPv4 header length/version/checksum validation (RFC 791 §3.1, RFC 1071).
fn ipv4_header_valid(ip: &[u8], ihl: usize) -> bool {
    ip.len() >= ihl && ihl >= IPV4_MIN_HDR_LEN && ipv4_header_checksum_valid(&ip[..ihl])
}

/// UDP over IPv4 checksum validation (RFC 768; zero checksum is optional).
fn udp4_checksum_valid(ip: &[u8], ihl: usize, udp: &[u8], udp_len: usize) -> bool {
    if udp_len < UDP_HDR_LEN || udp_len > udp.len() || ip.len() < IPV4_MIN_HDR_LEN || ihl > ip.len() {
        return false;
    }
    if u16::from_be_bytes([udp[6], udp[7]]) == 0 {
        return true; /* IPv4 UDP checksum is optional */
    }
    let mut sum = checksum_sum(0, &ip[IPV4_SRC_OFFSET..IPV4_DST_OFFSET + 4]);
    sum += u32::from(IPPROTO_UDP);
    sum += udp_len as u32;
    checksum_fold(checksum_sum(sum, &udp[..udp_len])) == 0
}

/// UDP over IPv6 checksum validation with IPv6 pseudo-header (RFC 8200 §8.1).
fn udp6_checksum_valid(ip6: &[u8], udp: &[u8], udp_len: usize) -> bool {
    if ip6.len() < IPV6_HDR_LEN || udp_len < UDP_HDR_LEN || udp_len > udp.len() {
        return false;
    }
    let mut sum = checksum_sum(0, &ip6[IPV6_SRC_OFFSET..IPV6_DST_OFFSET + IPV6_ADDR_LEN]);
    sum += u32::from(IPPROTO_UDP);
    sum += udp_len as u32;
    checksum_fold(checksum_sum(sum, &udp[..udp_len])) == 0
}

/// Validate a `DHCPv4` client/server timing frame (RFC 2131 §4.1): IPv4/UDP
/// header and checksum, ports 67/68, op=BOOTREQUEST/BOOTREPLY, chaddr and
/// sender/receiver MAC consistency.
pub(crate) fn valid_dhcpv4_timing_frame(frame: &[u8], msg: &crate::ha::DhcpV4Message) -> bool {
    let (base, ethertype) = l3_offset(frame);
    if ethertype != ETH_P_IPV4 || frame.len() < base {
        return false;
    }
    let ip = &frame[base..];
    if ip.len() < IPV4_MIN_HDR_LEN || ip[0] >> 4 != IPV4_VERSION || ip[IPV4_PROTO_OFFSET] != IPPROTO_UDP {
        return false;
    }
    let ihl = ipv4_ihl(ip[0]);
    if ihl < IPV4_MIN_HDR_LEN || ip.len() < ihl + UDP_HDR_LEN || !ipv4_header_valid(ip, ihl) {
        return false;
    }
    let ip_total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if ip_total < ihl + UDP_HDR_LEN || ip_total > ip.len()
        || (u16::from_be_bytes([ip[6], ip[7]]) & IPV4_FRAGMENT_MASK) != 0
    {
        return false;
    }
    let udp = &ip[ihl..];
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < UDP_HDR_LEN || udp_len > ip_total - ihl
        || !udp4_checksum_valid(ip, ihl, udp, udp_len)
    {
        return false;
    }
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    match msg.op {
        1 => {
            sport == DHCPV4_CLIENT_PORT
                && dport == DHCPV4_SERVER_PORT
                && frame[6..12] == msg.client_mac
                && (frame[6] & MAC_MULTICAST_BIT) == 0
                && frame[6..12] != ZERO_MAC
        }
        2 => {
            sport == DHCPV4_SERVER_PORT
                && dport == DHCPV4_CLIENT_PORT
                && (frame[..6] == BROADCAST_MAC || frame[..6] == msg.client_mac)
                && (frame[6] & MAC_MULTICAST_BIT) == 0
                && frame[6..12] != ZERO_MAC
                && ip[12..16] != [0u8; 4]
                && (ip[12] & 0xf0) != 0xe0
        }
        _ => false,
    }
}

/// Validate a `DHCPv6` timing frame (RFC 8415 §7.2/§7.3/§8): IPv6/UDP header
/// and checksum, ports 546/547, and client/server message types.
pub(crate) fn valid_dhcpv6_timing_frame(
    frame: &[u8], msg: &crate::ha::DhcpV6Message, client_mac: impl std::borrow::Borrow<[u8; 6]>,
) -> bool {
        let client_mac = std::borrow::Borrow::<[u8; 6]>::borrow(&client_mac);
    let (base, ethertype) = l3_offset(frame);
    if ethertype != ETH_P_IPV6 || frame.len() < base + IPV6_HDR_LEN + UDP_HDR_LEN {
        return false;
    }
    let ip6 = &frame[base..];
    if ip6[0] >> IPV6_VERSION_SHIFT != IPV6_VERSION
        || ip6[IPV6_NEXT_HEADER_OFFSET] != IPPROTO_UDP
    {
        return false;
    }
    let plen = u16::from_be_bytes([
        ip6[IPV6_PAYLOAD_LEN_OFFSET],
        ip6[IPV6_PAYLOAD_LEN_OFFSET + 1],
    ]) as usize;
    if plen < UDP_HDR_LEN || plen > ip6.len().saturating_sub(IPV6_HDR_LEN) {
        return false;
    }
    let udp = &ip6[IPV6_HDR_LEN..];
    let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if ulen < UDP_HDR_LEN || ulen > plen || !udp6_checksum_valid(ip6, udp, ulen) {
        return false;
    }
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    if matches!(msg.msg_type, 1 | 3 | 4 | 11) {
        sport == DHCPV6_CLIENT_PORT && dport == DHCPV6_SERVER_PORT && frame[6..12] == *client_mac
    } else if matches!(msg.msg_type, 2 | 7) {
        sport == DHCPV6_SERVER_PORT
            && dport == DHCPV6_CLIENT_PORT
            && ip6[8..24] != [0; 16]
            && ip6[8] != 0xff
    } else {
        false
    }
}

const VLAN_PROBE_MAC_PREFIX: [u8; 4] = [0x02, 0x57, 0x49, 0x46];
const BOOTP_MIN_LEN: usize = 240;
const DHCP_MSG_TYPE_OPTION: u8 = 53;
const DHCP_OPTION_LEN_ONE: u8 = 1;
const DHCP_DISCOVER: u8 = 1;
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

/// The controller's routed-VLAN probe injects a DHCP Discover with this
/// locally administered source prefix. A bridge may deliver it as
/// `PACKET_OUTGOING`; accept that one frame so the local managed-DHCP handler
/// sees the same client path a real station uses.
/// Recognize the controller's own `DHCPv4` DISCOVER probe (RFC 2131 §4.1):
/// BOOTREQUEST, UDP 68->67, magic cookie, option 53=1, probe MAC prefix.
pub(crate) fn is_vlan_probe_frame(frame: &[u8]) -> bool {
    let (base, ethertype) = l3_offset(frame);
    if frame.len() < base + IPV4_MIN_HDR_LEN + UDP_HDR_LEN + BOOTP_MIN_LEN
        || frame[6..10] != VLAN_PROBE_MAC_PREFIX
        || ethertype != ETH_P_IPV4
    {
        return false;
    }
    let ip = &frame[base..];
    if ip[IPV4_PROTO_OFFSET] != IPPROTO_UDP {
        return false;
    }
    let ihl = ipv4_ihl(ip[0]);
    if ihl < IPV4_MIN_HDR_LEN
        || frame.len() < base + ihl + UDP_HDR_LEN + BOOTP_MIN_LEN
    {
        return false;
    }
    let udp = &frame[base + ihl..];
    if u16::from_be_bytes([udp[0], udp[1]]) != DHCPV4_CLIENT_PORT
        || u16::from_be_bytes([udp[2], udp[3]]) != DHCPV4_SERVER_PORT
    {
        return false;
    }
    let bootp = &udp[UDP_HDR_LEN..];
    bootp[0] == 1
        && bootp[236..240] == DHCP_MAGIC_COOKIE
        && bootp[240..243] == [DHCP_MSG_TYPE_OPTION, DHCP_OPTION_LEN_ONE, DHCP_DISCOVER]
}

fn worker_accepts_frame(_iface: &str, is_wired: bool, pkttype: u8, frame: &[u8]) -> bool {
    if is_wired || pkttype != libc::PACKET_OUTGOING {
        return true;
    }
    is_vlan_probe_frame(frame)
}

/// Validate an ARP sender binding (RFC 826): Ethernet/IPv4 hardware/protocol
/// types, hlen 6/plen 4, request/reply opcode, unicast sender MAC matching
/// the Ethernet source.
pub(crate) fn valid_arp_sender_frame(frame: &[u8]) -> Option<[u8; 6]> {
    let (l3, ethertype) = l3_offset(frame);
    if ethertype != ETH_P_ARP {
        return None;
    }
    let arp = &frame[l3..];
    if arp.len() < 28
        || u16::from_be_bytes([arp[0], arp[1]]) != 1
        || u16::from_be_bytes([arp[2], arp[3]]) != 0x0800
        || arp[4] != 6 || arp[5] != 4
        || !matches!(u16::from_be_bytes([arp[6], arp[7]]), 1 | 2)
    {
        return None;
    }
    let mac: [u8; 6] = arp[8..14].try_into().ok()?;
    if mac == [0; 6] || (mac[0] & 1) != 0 || frame[6..12] != mac {
        return None;
    }
    Some(mac)
}

/// Validate a client NS/NA timing frame (RFC 4861 §4.3/§4.4/§6.1.1):
/// hop limit 255, `ICMPv6` type 135/136/code 0, checksum (RFC 4443 §2.3).
pub(crate) fn valid_client_nd_timing_frame(frame: &[u8]) -> Option<[u8; 6]> {
    let (l3, ethertype) = l3_offset(frame);
    if ethertype != ETH_P_IPV6 || frame.len() < l3 + 40 + 8 {
        return None;
    }
    let mac: [u8; 6] = frame[6..12].try_into().ok()?;
    if mac == [0; 6] || (mac[0] & 1) != 0 {
        return None;
    }
    let ip6 = &frame[l3..];
    if ip6[0] >> 4 != 6 || ip6[6] != 58 || ip6[7] != 255 {
        return None;
    }
    let plen = u16::from_be_bytes([ip6[4], ip6[5]]) as usize;
    if plen < 8 || plen > ip6.len().saturating_sub(40) {
        return None;
    }
    let icmp = &ip6[40..40 + plen];
    if !matches!(icmp[0], 135 | 136) || icmp[1] != 0 {
        return None;
    }
    let src: [u8; 16] = ip6[8..24].try_into().ok()?;
    let dst: [u8; 16] = ip6[24..40].try_into().ok()?;
    if crate::ha::icmpv6_checksum(&src, &dst, icmp) != 0 {
        return None;
    }
    Some(mac)
}

/// Validate an RS/RA timing frame (RFC 4861 §4.1/§4.2/§6.1.1/§6.1.2):
/// hop limit 255, `ICMPv6` type 133/134/code 0, checksum, link-local RA source,
/// and MAC direction matching the client.
pub(crate) fn valid_nd_timing_frame(frame: &[u8], reply: bool, mac: impl std::borrow::Borrow<[u8; 6]>) -> bool {
        let mac = std::borrow::Borrow::<[u8; 6]>::borrow(&mac);
    let (l3, ethertype) = l3_offset(frame);
    if ethertype != ETH_P_IPV6 || frame.len() < l3 + 40 + 8 {
        return false;
    }
    let ip6 = &frame[l3..];
    if ip6[0] >> 4 != 6 || ip6[6] != 58 || ip6[7] != 255 || ip6[40 + 1] != 0 {
        return false;
    }
    let plen = u16::from_be_bytes([ip6[4], ip6[5]]) as usize;
    if plen < 8 || plen > ip6.len().saturating_sub(40) {
        return false;
    }
    let icmp = &ip6[40..40 + plen];
    if icmp[0] != if reply { 134 } else { 133 } {
        return false;
    }
    let src: [u8; 16] = ip6[8..24].try_into().unwrap();
    let dst: [u8; 16] = ip6[24..40].try_into().unwrap();
    if crate::ha::icmpv6_checksum(&src, &dst, icmp) != 0 {
        return false;
    }
    if reply {
        plen >= 16
            && frame[..6] == *mac
            && (frame[6] & 1) == 0
            && frame[6..12] != [0u8; 6]
            && src[0] == 0xfe && (src[1] & 0xc0) == 0x80
    } else {
        frame[6..12] == *mac && (frame[6] & 1) == 0 && frame[6..12] != [0u8; 6]
    }
}

pub(crate) fn udp_ports(frame: &[u8]) -> Option<(u16, u16)> {
    if frame.len() < ETH_HDR_LEN {
        return None;
    }
    let (base, et) = l3_offset(frame);
    if et == ETH_P_IPV4 {
        let ip = frame.get(base..)?;
        if ip.len() < IPV4_MIN_HDR_LEN
            || ip[0] >> 4 != IPV4_VERSION
            || ip[IPV4_PROTO_OFFSET] != IPPROTO_UDP
        {
            return None;
        }
        let ihl = ipv4_ihl(ip[0]);
        if ihl < IPV4_MIN_HDR_LEN || ip.len() < ihl + UDP_HDR_LEN {
            return None;
        }
        let udp = &ip[ihl..];
        Some((u16::from_be_bytes([udp[0], udp[1]]), u16::from_be_bytes([udp[2], udp[3]])))
    } else if et == ETH_P_IPV6 {
        let ip = frame.get(base..)?;
        if ip.len() < IPV6_HDR_LEN + UDP_HDR_LEN
            || ip[0] >> IPV6_VERSION_SHIFT != IPV6_VERSION
            || ip[IPV6_NEXT_HEADER_OFFSET] != IPPROTO_UDP
        {
            return None;
        }
        let udp = &ip[IPV6_HDR_LEN..];
        Some((u16::from_be_bytes([udp[0], udp[1]]), u16::from_be_bytes([udp[2], udp[3]])))
    } else {
        None
    }
}

/// mDNS frame classification: multicast Ethernet destination and UDP port
/// 5353 (RFC 6762 §3/§5/§18, link-local multicast mapping).
fn is_mdns_frame(frame: &[u8]) -> bool {
    if frame.len() < ETH_HDR_LEN || (frame[0] & MAC_MULTICAST_BIT) == 0 {
        return false;
    }
    match udp_ports(frame) {
        Some((s, d)) => s == MDNS_PORT || d == MDNS_PORT,
        None => false,
    }
}

/// Rewrite a `DHCPv4` server reply for the client (RFC 2131 §4.1 BOOTREPLY,
/// RFC 3046 §2.2 option 82 removal): strip outer VLAN and set Ethernet dest.
fn rewrite_dhcpv4_reply(frame: &[u8], client_mac: [u8; 6]) -> Option<Vec<u8>> {
    let mut out = strip_outer_vlan(frame);
    // RFC 3046 §2.2: the last relay removes option 82 from the reply so the
    // client never sees our circuit id. No-op when the packet has none.
    if let Some(stripped) = strip_dhcpv4_option82(&out) {
        out = stripped;
    }
    if out.len() < 14 {
        return None;
    }
    out[0..6].copy_from_slice(&client_mac);
    Some(out)
}

/// Rewrite a `DHCPv6` server reply for the client (RFC 8415 §8/§9/§18):
/// set Ethernet dest to the client MAC, IPv6 dest to its link-local source,
/// and recompute the UDP checksum over the IPv6 pseudo-header (RFC 8200 §8.1).
fn rewrite_dhcpv6_reply(
    frame: &[u8],
    client_mac: [u8; 6],
    client_link_local: [u8; 16],
) -> Option<Vec<u8>> {
    let mut out = strip_outer_vlan(frame);
    if out.len() < 14 + 40 + 8 {
        return None;
    }
    out[0..6].copy_from_slice(&client_mac);
    let ip = &mut out[14..];
    if ip[0] >> 4 != 6 || ip[6] != 17 {
        return None;
    }
    let mut src = [0u8; 16];
    src.copy_from_slice(&ip[8..24]);
    ip[24..40].copy_from_slice(&client_link_local);
    let udp_len = u16::from_be_bytes([ip[40 + 4], ip[40 + 5]]) as usize;
    if udp_len < 8 || ip.len() < 40 + udp_len {
        return None;
    }
    ip[40 + 6] = 0;
    ip[40 + 7] = 0;
    let csum = {
        let udp = &ip[40..40 + udp_len];
        udp_checksum_v6(&src, &client_link_local, udp)
    };
    ip[40 + 6..40 + 8].copy_from_slice(&csum.to_be_bytes());
    Some(out)
}

/// `DHCPv6` server-to-client message types (RFC 8415 §7.3): Advertise(2),
/// Reply(7), Reconfigure(8), Reconfigure-Reply(9), Relay-Reply(10), Leasequery-Reply(13).
fn is_server_dhcpv6_type(t: u8) -> bool {
    matches!(t, 2 | 7 | 8 | 9 | 10 | 13)
}

/// The `DHCPv6` analogue of option 82: Interface-ID (option 18) is the relay
/// agent's "which port did this come from" attribute (RFC 8415 §21.18).
const DHCPV6_OPTION_INTERFACE_ID: u16 = 18;
/// `DHCPv4` Relay Agent Information (RFC 3046): sub-option 1 = Circuit ID
/// ("ap/band/ssid"), sub-option 2 = Remote ID (the BSSID the client is
/// attached to).
const DHCPV4_OPTION_RELAY_AGENT_INFO: u8 = 82;

/// Human label for a stored band value ("2g" → "2.4GHz"); unknown values
/// pass through unchanged.
fn band_label(band: &str) -> String {
    match band {
        "2g" => "2.4GHz".into(),
        "5g" => "5GHz".into(),
        "6g" => "6GHz".into(),
        other => other.into(),
    }
}

/// Circuit ID + Remote ID for a client, from its binding state: circuit id
/// is "ap/band/ssid" (segments skipped when unknown, so a client with only
/// a known AP yields just the AP name), remote id is the BSSID the client
/// attaches to, resolved from the AP's bss/keyed-BSS maps. None when the
/// client has no known AP — never fabricate a location.
fn client_relay_info(store: &StateStore, mac_s: &str, now: u64) -> Option<(String, String)> {
    let ap = store
        .get(
            &crate::StateKey::UserField { client: mac_s.to_string(), field: "ap".into() },
            now,
        )
        .and_then(|v| v.as_str().map(String::from))?;
    let iface = store
        .get(
            &crate::StateKey::UserField { client: mac_s.to_string(), field: "iface".into() },
            now,
        )
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default();

    // Band + SSID from the AP profile matching the client's radio iface
    // (profiles are keyed by uci section; match on ifname/ifaces).
    let mut band: Option<String> = None;
    let mut ssid: Option<String> = None;
    for (_field, value) in store.ap_user_fields(&ap, "profile:", now) {
        let matches = value.get("ifname").and_then(|v| v.as_str()) == Some(iface.as_str())
            || value.get("ifaces").and_then(|v| v.as_str()) == Some(iface.as_str());
        if matches {
            band = value.get("band").and_then(|v| v.as_str()).map(String::from);
            ssid = value.get("ssid").and_then(|v| v.as_str()).map(String::from);
            break;
        }
    }

    // BSSID: the AP's bss map (agent-reported BSS netdev MACs), falling back
    // to the keyed-BSS registry, then to the client MAC (better than nothing
    // — and identical to the BOOTP header, so never wrong, just redundant).
    let mut bssid: Option<String> = None;
    for field in ["bss_map", "keyed_bss"] {
        if let Some(v) = store.get(
            &crate::StateKey::UserField {
                client: format!("ap:{ap}"),
                field: field.into(),
            },
            now,
        ) {
            if let Some(m) = v.get(&iface).and_then(|m| m.as_str()) {
                bssid = Some(m.to_string());
                break;
            }
        }
    }
    let bssid = bssid.unwrap_or_else(|| mac_s.to_string());

    let mut parts = vec![ap];
    if let Some(b) = band {
        parts.push(band_label(&b));
    }
    if let Some(s) = ssid {
        parts.push(s);
    }
    Some((parts.join("/"), bssid))
}

/// Recompute IPv4 total length / header checksum, UDP length and UDP
/// checksum after the DHCP payload of an (un-VLAN-tagged) Ethernet frame
/// changed by `delta` bytes (RFC 791 §3.1, RFC 768, RFC 1071).
fn adjust_v4_lengths(frame: &mut [u8], delta: i32) {
    let ihl = ((frame[14] & 0x0f) as usize) * 4;
    let u = 14 + ihl;
    let total = (i32::from(u16::from_be_bytes([frame[16], frame[17]])) + delta) as u16;
    frame[16..18].copy_from_slice(&total.to_be_bytes());
    frame[14 + 10] = 0;
    frame[14 + 11] = 0;
    let hcsum = ipv4_header_checksum(&frame[14..14 + ihl]);
    frame[14 + 10..14 + 12].copy_from_slice(&hcsum.to_be_bytes());
    let ulen = (i32::from(u16::from_be_bytes([frame[u + 4], frame[u + 5]])) + delta) as u16;
    frame[u + 4..u + 6].copy_from_slice(&ulen.to_be_bytes());
    let src: [u8; 4] = frame[14 + 12..14 + 16].try_into().unwrap();
    let dst: [u8; 4] = frame[14 + 16..14 + 20].try_into().unwrap();
    frame[u + 6] = 0;
    frame[u + 7] = 0;
    let csum = udp_checksum_v4(src, dst, &frame[u..]);
    frame[u + 6..u + 8].copy_from_slice(&csum.to_be_bytes());
}

/// Insert a Relay-Agent-Information (option 82) into a `DHCPv4` request
/// before the end-of-options marker, fixing IP/UDP lengths and checksum.
/// Circuit ID carries "{ap}/{radio}" so the DHCP server can log where the
/// client sits; Remote ID is the client MAC. Returns None (caller forwards
/// the frame unchanged) when the frame is not a parseable DHCP request,
/// the option would not fit, or a relay upstream already tagged it
/// (RFC 3046 §2.1: never add a second).
fn insert_dhcpv4_option82(frame: &[u8], circuit_id: &str, remote_id: &str) -> Option<Vec<u8>> {
    if frame.len() < 14 + 20 + 8 + 240 {
        return None;
    }
    let ip = &frame[14..];
    if ip[0] >> 4 != 4 || ip[9] != 17 {
        return None;
    }
    let ihl = (ip[0] & 0x0f) as usize * 4;
    if ihl < 20 || ip.len() < ihl + 8 + 240 {
        return None;
    }
    let bootp_off = 14 + ihl + 8;
    if frame[bootp_off + 236..bootp_off + 240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    let sub = 2 + circuit_id.len() + 2 + remote_id.len();
    if sub > 255 {
        return None;
    }
    let mut opt = Vec::with_capacity(2 + sub);
    opt.push(DHCPV4_OPTION_RELAY_AGENT_INFO);
    opt.push(sub as u8);
    opt.push(1u8);
    opt.push(circuit_id.len() as u8);
    opt.extend_from_slice(circuit_id.as_bytes());
    opt.push(2u8);
    opt.push(remote_id.len() as u8);
    opt.extend_from_slice(remote_id.as_bytes());

    // Walk the options to the end marker; refuse an already-tagged packet.
    let options_start = bootp_off + 240;
    let mut off = options_start;
    let mut insert_at = None;
    while off < frame.len() {
        let code = frame[off];
        if code == 255 {
            insert_at = Some(off);
            break;
        }
        if code == 0 {
            off += 1;
            continue;
        }
        if code == DHCPV4_OPTION_RELAY_AGENT_INFO {
            return None;
        }
        if off + 2 > frame.len() {
            break;
        }
        let len = frame[off + 1] as usize;
        if off + 2 + len > frame.len() {
            break;
        }
        off += 2 + len;
    }
    let at = insert_at?;
    let mut out = Vec::with_capacity(frame.len() + opt.len());
    out.extend_from_slice(&frame[..at]);
    out.extend_from_slice(&opt);
    out.extend_from_slice(&frame[at..]);
    adjust_v4_lengths(&mut out, opt.len() as i32);
    Some(out)
}

/// Remove a Relay-Agent-Information option from the DHCP options of an
/// (un-VLAN-tagged) frame. None when there is nothing to remove.
fn strip_dhcpv4_option82(frame: &[u8]) -> Option<Vec<u8>> {
    if frame.len() < 14 + 20 + 8 + 240 {
        return None;
    }
    let ip = &frame[14..];
    if ip[0] >> 4 != 4 || ip[9] != 17 {
        return None;
    }
    let ihl = (ip[0] & 0x0f) as usize * 4;
    if ihl < 20 || ip.len() < ihl + 8 + 240 {
        return None;
    }
    let bootp_off = 14 + ihl + 8;
    if frame[bootp_off + 236..bootp_off + 240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    let mut off = bootp_off + 240;
    let mut remove = None;
    while off < frame.len() {
        let code = frame[off];
        if code == 255 {
            break;
        }
        if code == 0 {
            off += 1;
            continue;
        }
        if off + 2 > frame.len() {
            break;
        }
        let len = frame[off + 1] as usize;
        if off + 2 + len > frame.len() {
            break;
        }
        if code == DHCPV4_OPTION_RELAY_AGENT_INFO {
            remove = Some((off, off + 2 + len));
            break;
        }
        off += 2 + len;
    }
    let (start, end) = remove?;
    let mut out = frame.to_vec();
    out.drain(start..end);
    adjust_v4_lengths(&mut out, -((end - start) as i32));
    Some(out)
}

/// `DHCPv6` equivalent of option 82: insert Interface-ID (option 18) into a
/// client message (Solicit/Request/Renew/…) so the server logs the client's
/// AP and radio. RFC 8415 defines Interface-ID within Relay-Forward
/// encapsulation; a bare option in the clear message is the L2-proxy
/// analogue — servers that don't consume it ignore unknown options
/// harmlessly. Returns None for unparseable frames or if the message
/// already carries one. `frame` must be un-VLAN-tagged.
fn insert_dhcpv6_interface_id(frame: &[u8], interface_id: &str) -> Option<Vec<u8>> {
    if frame.len() < 14 + 40 + 8 + 4 {
        return None;
    }
    let ip = &frame[14..];
    if ip[0] >> 4 != 6 || ip[6] != 17 {
        return None;
    }
    let payload_off = 14 + 40 + 8;
    let payload = &frame[payload_off..];
    if !is_client_dhcpv6_type(payload[0]) {
        return None;
    }
    // Refuse an already-tagged message (walk the option TLVs).
    let mut off = 4;
    while off + 4 <= payload.len() {
        let code = u16::from_be_bytes([payload[off], payload[off + 1]]);
        let len = u16::from_be_bytes([payload[off + 2], payload[off + 3]]) as usize;
        if off + 4 + len > payload.len() {
            return None;
        }
        if code == DHCPV6_OPTION_INTERFACE_ID {
            return None;
        }
        off += 4 + len;
    }
    let mut opt = Vec::with_capacity(4 + interface_id.len());
    opt.extend_from_slice(&DHCPV6_OPTION_INTERFACE_ID.to_be_bytes());
    opt.extend_from_slice(&(interface_id.len() as u16).to_be_bytes());
    opt.extend_from_slice(interface_id.as_bytes());
    let opt_len = opt.len();
    let mut out = frame.to_vec();
    out.splice(payload_off + 4..payload_off + 4, opt);
    // IPv6 payload length and UDP length.
    let paylen = u16::from_be_bytes([out[14 + 4], out[14 + 5]]) as usize + opt_len;
    out[14 + 4..14 + 6].copy_from_slice(&(paylen as u16).to_be_bytes());
    let u = 14 + 40;
    let ulen = u16::from_be_bytes([out[u + 4], out[u + 5]]) as usize + opt_len;
    out[u + 4..u + 6].copy_from_slice(&(ulen as u16).to_be_bytes());
    let src: [u8; 16] = out[14 + 8..14 + 24].try_into().unwrap();
    let dst: [u8; 16] = out[14 + 24..14 + 40].try_into().unwrap();
    out[u + 6] = 0;
    out[u + 7] = 0;
    let csum = udp_checksum_v6(&src, &dst, &out[u..]);
    out[u + 6..u + 8].copy_from_slice(&csum.to_be_bytes());
    Some(out)
}

/// `DHCPv6` client-to-server message types (RFC 8415 §7.3): Solicit(1),
/// Request(3), Confirm(4), Renew(5), Rebind(6), Information-Request(11).
fn is_client_dhcpv6_type(t: u8) -> bool {
    matches!(t, 1 | 3 | 4 | 5 | 6 | 11)
}

/// Record a DHCPACK lease (RFC 2131 §4.3.2 msg type 5) in replicated state.
fn record_dhcpv4_reply_lease(
    store: &StateStore,
    frame: &[u8],
    msg: &ha::DhcpV4Message,
    vlan: u16,
    now: u64,
) {
    let mac_s = crate::splitmac::mac_str(&msg.client_mac);
    if valid_dhcpv4_timing_frame(frame, msg) {
        crate::users::record_dhcpv4_timing(store, &mac_s, vlan, msg, now);
    }
    if msg.msg_type == Some(5) && msg.yiaddr != [0; 4] {
        let ip = std::net::Ipv4Addr::from(msg.yiaddr);
        crate::bindings::record_client_addr(
            store,
            &mac_s,
            "ipv4",
            &ip.to_string(),
            Some(now.saturating_add(crate::HOUR_MS)),
        );
    }
}

/// Learn client L2/L3 bindings from ARP (RFC 826) and NS/NA (RFC 4861
/// §4.3/§4.4) traffic traversing the tunnel.
fn record_tunnel_binding(
    shared: &Arc<Mutex<ProxyShared>>, clean: &[u8], ethertype: u16, now: u64,
) {
    let Some(store) = shared.lock().unwrap().store.clone() else { return };
    let expires = Some(now.saturating_add(crate::HOUR_MS));
    if clean.len() < 2 * ETH_ALEN {
        return;
    }
    let mut src_mac = [0u8; ETH_ALEN];
    src_mac.copy_from_slice(&clean[ETH_ALEN..2 * ETH_ALEN]);
    let mac = crate::splitmac::mac_str(&src_mac);
    if ethertype == ETH_P_ARP {
        if let Some(macb) = valid_arp_sender_frame(clean) {
            crate::users::record_first_ts(&store, &crate::splitmac::mac_str(&macb), "first_arp_at", now);
        }
        if clean.len() < 14 + 28 { return; }
        let a = &clean[14..];
        if u16::from_be_bytes([a[0], a[1]]) != 1 ||
           u16::from_be_bytes([a[2], a[3]]) != 0x0800 ||
           a[4] != 6 || a[5] != 4 { return; }
        let oper = u16::from_be_bytes([a[6], a[7]]);
        if oper != 1 && oper != 2 { return; }
        let ip = std::net::Ipv4Addr::new(a[14], a[15], a[16], a[17]);
        if ip.is_unspecified() || ip.is_multicast() { return; }
        crate::fingerprint::record_mac(&store, [clean[6], clean[7], clean[8], clean[9], clean[10], clean[11]]);
        crate::bindings::record_client_addr(&store, &mac, "ipv4", &ip.to_string(), expires);
    } else if ethertype == ETH_P_IPV6 {
        if let Some(macb) = valid_client_nd_timing_frame(clean) {
            crate::users::record_first_ts(&store, &crate::splitmac::mac_str(&macb), "first_nd_at", now);
        }
        if clean.len() < 14 + 40 + 8 { return; }
        let ip6 = &clean[14..];
        if ip6[0] >> 4 != 6 || ip6[6] != 58 { return; }
        let icmp = ip6[40];
        if icmp != 135 && icmp != 136 { return; }
        let mut src = [0u8; 16];
        src.copy_from_slice(&ip6[8..24]);
        if src == [0u8; 16] { return; }
        let addr = std::net::Ipv6Addr::from(src);
        if addr.is_multicast() || addr.is_unspecified() { return; }
        crate::fingerprint::record_mac(&store, [clean[6], clean[7], clean[8], clean[9], clean[10], clean[11]]);
        crate::bindings::record_client_addr(&store, &mac, "ipv6", &addr.to_string(), expires);
    }
}

/// Handle an uplink/tunnel proxy frame: mDNS (RFC 6762/6763), ARP (RFC 826),
/// DHCPv4/option 82 (RFC 2131/3046/8925), DHCPv6/Interface-ID (RFC 8415
/// §21.18), and ND/RA (RFC 4861/4862/6106).
pub(crate) fn handle_tunnel_frame(
    iface: &str,
    vlan: u16,
    frame: &[u8],
    now: u64,
    engine: &Arc<Mutex<ProxyEngine>>,
    shared: &Arc<Mutex<ProxyShared>>,
    outgoing: bool,
) {
    let clean = strip_outer_vlan(frame);
    let ethertype = if clean.len() >= 14 {
        u16::from_be_bytes([clean[12], clean[13]])
    } else {
        0
    };
    record_tunnel_binding(shared, &clean, ethertype, now);
    if clean.len() >= 12 {
        let mut src_mac = [0u8; 6];
        src_mac.copy_from_slice(&clean[6..12]);
        shared.lock().unwrap().client_ifaces.insert((vlan, src_mac), iface.to_string());
    }
    if is_mdns_frame(&clean) {
        let mut src_mac = [0u8; 6];
        src_mac.copy_from_slice(&clean[6..12]);
        if let Some(store) = shared.lock().unwrap().store.clone() {
            let mac_s = format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                src_mac[0], src_mac[1], src_mac[2], src_mac[3], src_mac[4], src_mac[5]);
            crate::fingerprint::record_mac(&store, src_mac);
            crate::fingerprint::record_mdns(&store, &mac_s, &clean);
            let ap = store.get(
                &StateKey::UserField { client: mac_s.clone(), field: "ap".into() },
                now,
            ).and_then(|v| v.as_str().map(String::from));
            let area = ap.as_ref().and_then(|a| {
                store.get(
                    &StateKey::UserField { client: format!("ap:{a}"), field: "fleet".into() },
                    now,
                ).and_then(|v| v.get("area").and_then(|x| x.as_str()).map(String::from))
            });
            crate::mdns::record_frame(&store, vlan, &clean, ap.as_deref(), area.as_deref(), now);
        }
        let services = crate::mdns::services_in_frame(&clean);
        let (to_wired, targets, w2w) = {
            let eng = engine.lock().unwrap();
            if eng.mdns_is_known_device(&src_mac) {
                (false, eng.mdns_wireless_device_targets(&src_mac, &services), Vec::new())
            } else {
                (
                    eng.mdns_wireless_to_wired(&src_mac, &services),
                    Vec::new(),
                    eng.mdns_wireless_to_wireless_targets(&src_mac, &services),
                )
            }
        };
        if to_wired {
            let wired = shared.lock().unwrap().wired_by_vlan.get(&vlan).cloned();
            if let Some(wired) = wired {
                shared.lock().unwrap().send_to_iface(&wired, &clean);
                crate::metrics::proxy_mdns_relayed();
            }
        }
        let all_targets: Vec<[u8; 6]> = targets.into_iter().chain(w2w).collect();
        if !all_targets.is_empty() {
            let sh = shared.lock().unwrap();
            for t in all_targets {
                if let Some(tif) = sh.client_ifaces.get(&(vlan, t)) {
                    let mut out = clean.clone();
                    out[0..6].copy_from_slice(&t);
                    sh.send_to_client_iface(tif, vlan, &out);
                    crate::metrics::proxy_mdns_relayed();
                }
            }
        }
        return;
    }
    if ethertype == ETH_P_ARP {
        let reply = engine.lock().unwrap().handle_arp(&clean);
        if let Some(reply) = reply {
            shared.lock().unwrap().send_to_client_iface(iface, vlan, &reply);
            crate::metrics::proxy_arp_reply();
        }
        return;
    }
    if ethertype != ETH_P_IPV6 && ethertype != ETH_P_IPV4 {
        return;
    }
    if ethertype == ETH_P_IPV4 {
        if let Some((_payload, sport, dport)) = dhcpv4_udp(&clean) {
            if sport == 68 && dport == 67 {
                let Some(msg) = ha::parse_dhcpv4(&clean) else { return };
                if msg.op != 1 {
                    return;
                }
                let owned = engine.lock().unwrap().should_proxy_mac(&msg.client_mac);
                if owned == Some(false) {
                    return;
                }
                let mut relay_frame: Option<Vec<u8>> = None;
                if let Some(store) = shared.lock().unwrap().store.clone() {
                    let mac_s = format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        msg.client_mac[0], msg.client_mac[1], msg.client_mac[2],
                        msg.client_mac[3], msg.client_mac[4], msg.client_mac[5]);
                    crate::fingerprint::record_mac(&store, msg.client_mac);
                    crate::fingerprint::record_dhcpv4(&store, &mac_s, &msg);
                    if valid_dhcpv4_timing_frame(&clean, &msg) {
                        crate::users::record_dhcpv4_timing(&store, &mac_s, vlan, &msg, now);
                    }
                    // Option 82 (RFC 3046): tag the request with the client's
                    // AP/band/SSID and BSSID so the DHCP server logs where
                    // the client sits.
                    if let Some((circuit, bssid)) = client_relay_info(&store, &mac_s, now) {
                        relay_frame = insert_dhcpv4_option82(&clean, &circuit, &bssid);
                    }
                }
                let managed_store = shared.lock().unwrap().store.clone();
                if let Some(store) = managed_store {
                    let outcome = {
                        let mut sh = shared.lock().unwrap();
                        sh.managed_dhcp.handle_request(
                            &store,
                            vlan,
                            relay_frame.as_deref().unwrap_or(&clean),
                            crate::tunnel_state::anycast_gateway_mac(vlan),
                            now,
                        )
                    };
                    match outcome {
                        crate::managed_dhcp::ManagedOutcome::NotManaged => {}
                        crate::managed_dhcp::ManagedOutcome::Consumed => return,
                        crate::managed_dhcp::ManagedOutcome::Relay { servers, payload } => {
                            let (sock, port) = {
                                let sh = shared.lock().unwrap();
                                (sh.relay_socket.clone(), sh.relay_port)
                            };
                            if let Some(sock) = sock {
                                for server in servers {
                                    let _ = sock.send_to(&payload, (server, port));
                                }
                                crate::metrics::proxy_dhcpv4_relayed();
                            }
                            return;
                        }
                        crate::managed_dhcp::ManagedOutcome::Reply(reply) => {
                            if let Some(rmsg) = ha::parse_dhcpv4(&reply) {
                                let reply_store = shared.lock().unwrap().store.clone();
                                if let Some(store) = reply_store {
                                    record_dhcpv4_reply_lease(&store, &reply, &rmsg, vlan, now);
                                }
                            }
                            // A locally originated controller VLAN probe is
                            // transmitted through br100.<vlan>; sending its reply
                            // out the tunnel port would never reach the probe
                            // socket. Hand it back through the VLAN interface so
                            // the probe sees the outgoing reply. Frames arriving
                            // from a remote tunnel still reply on that tunnel.
                            let reply_iface = if outgoing && is_vlan_probe_frame(frame) {
                                format!("br100.{vlan}")
                            } else {
                                iface.to_string()
                            };
                            shared.lock().unwrap().send_to_client_iface(&reply_iface, vlan, &reply);
                            crate::metrics::proxy_dhcpv4_relayed();
                            return;
                        }
                    }
                }
                let wired = shared.lock().unwrap().wired_by_vlan.get(&vlan).cloned();
                if let Some(wired) = wired {
                    {
                        let mut sh = shared.lock().unwrap();
                        sh.pending_v4.insert(
                            (vlan, msg.client_mac),
                            PendingClient { iface: iface.to_string(), vlan, client_link_local: None },
                        );
                        sh.client_ifaces.insert((vlan, msg.client_mac), iface.to_string());
                    }
                    let sh = shared.lock().unwrap();
                    match &relay_frame {
                        Some(f) => sh.send_to_iface(&wired, f),
                        None => sh.send_to_iface(&wired, &clean),
                    }
                    crate::metrics::proxy_dhcpv4_relayed();
                }
            }
        }
        return;
    }
    // IPv6
    if let Some((_payload, sport, dport, src_ll)) = dhcpv6_udp(&clean) {
        if sport == 546 && dport == 547 {
            let Some(msg) = ha::parse_dhcpv6(&clean) else { return };
            if !is_client_dhcpv6_type(msg.msg_type) {
                return;
            }
            if let Some(cid) = msg.client_id.clone() {
                let mut relay_frame: Option<Vec<u8>> = None;
                if let Some(mac) = ha::dhcpv6_client_mac(&cid) {
                    if engine.lock().unwrap().should_proxy_mac(&mac) == Some(false) {
                        return;
                    }
                    if let Some(store) = shared.lock().unwrap().store.clone() {
                        let mac_s = format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                        crate::fingerprint::record_mac(&store, mac);
                        crate::fingerprint::record_dhcpv6(&store, &mac_s, &msg);
                        if valid_dhcpv6_timing_frame(&clean, &msg, mac) {
                            crate::users::record_dhcpv6_timing(&store, &mac_s, vlan, &msg, now);
                        }
                        // DHCPv6 analogue of option 82: Interface-ID (option
                        // 18) with the client's AP/band/SSID.
                        if let Some((circuit, _bssid)) = client_relay_info(&store, &mac_s, now) {
                            relay_frame = insert_dhcpv6_interface_id(&clean, &circuit);
                        }
                    }
                    let mut sh = shared.lock().unwrap();
                    sh.client_ifaces.insert((vlan, mac), iface.to_string());
                }
                let wired = shared.lock().unwrap().wired_by_vlan.get(&vlan).cloned();
                if let Some(wired) = wired {
                    {
                        let mut sh = shared.lock().unwrap();
                        sh.pending_v6.insert(
                            (vlan, cid),
                            PendingClient {
                                iface: iface.to_string(),
                                vlan,
                                client_link_local: Some(src_ll),
                            },
                        );
                    }
                    let sh = shared.lock().unwrap();
                    match &relay_frame {
                        Some(f) => sh.send_to_iface(&wired, f),
                        None => sh.send_to_iface(&wired, &clean),
                    }
                    crate::metrics::proxy_dhcpv6_relayed();
                }
            }
        }
        return;
    }
    // RS/RA/NS/NA
    if icmpv6_type(&clean).is_none() {
        return;
    }
    let (ns_reply, rs_replies, ra_entry) = {
        let mut eng = engine.lock().unwrap();
        let ns = eng.handle_nd_ns(&clean);
        let mut rs = Vec::new();
        let mut ra_entry = None;
        if ns.is_none() {
            if icmpv6_type(&clean) == Some(133) && clean.len() >= 20 {
                let mut client_mac = [0u8; 6];
                client_mac.copy_from_slice(&clean[6..12]);
                if eng.should_proxy_mac(&client_mac) != Some(false) {
                    let mut entries = eng.ra_cache.for_vlan(vlan, now);
                    if entries.is_empty() {
                        entries = eng.ra_cache.for_vlan(0, now);
                    }
                    for entry in entries {
                        rs.push(entry.unicast_frame_for(client_mac));
                    }
                    eng.ensure_ra_for_client(client_mac, vlan, now);
                }
            } else if icmpv6_type(&clean) == Some(134) {
                ra_entry = eng.observe_ra_entry(&clean, vlan, now);
            }
        }
        (ns, rs, ra_entry)
    };
    if let Some(entry) = ra_entry {
        crate::metrics::proxy_ra_received();
        persist_ra(shared, &entry);
    }
    if clean.len() >= 12 && icmpv6_type(&clean) == Some(133) {
        let client_mac: [u8; 6] = clean[6..12].try_into().unwrap();
        if valid_nd_timing_frame(&clean, false, client_mac) {
            if let Some(store) = shared.lock().unwrap().store.clone() {
                let mac_s = crate::splitmac::mac_str(&client_mac);
                crate::users::record_rs(&store, &mac_s, vlan, now, !rs_replies.is_empty());
            }
        }
    }
    if let Some(reply) = ns_reply {
        shared.lock().unwrap().send_to_client_iface(iface, vlan, &reply);
        crate::metrics::proxy_nd_reply();
    } else {
        for reply in rs_replies {
            shared.lock().unwrap().send_to_client_iface(iface, vlan, &reply);
            crate::metrics::proxy_ra_relayed();
        }
    }
    // Track client interface for periodic RA delivery.
    if clean.len() >= 12 {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&clean[6..12]);
        if icmpv6_type(&clean) == Some(133) {
            shared.lock().unwrap().client_ifaces.insert((vlan, mac), iface.to_string());
        }
    }
}

/// Handle a wired-side proxy frame: mDNS (RFC 6762/6763), `ProxyARP` (RFC 826),
/// DHCPv4/DHCPv6 replies (RFC 2131/8415), and ProxyND/RA snooping (RFC 4861).
pub(crate) fn handle_wired_frame(
    vlan: u16,
    frame: &[u8],
    now: u64,
    engine: &Arc<Mutex<ProxyEngine>>,
    shared: &Arc<Mutex<ProxyShared>>,
) {
    let clean = strip_outer_vlan(frame);
    let ethertype = if clean.len() >= 14 {
        u16::from_be_bytes([clean[12], clean[13]])
    } else {
        0
    };
    if is_mdns_frame(&clean) {
        if clean.len() >= 12 {
            let mut src_mac = [0u8; 6];
            src_mac.copy_from_slice(&clean[6..12]);
            if let Some(store) = shared.lock().unwrap().store.clone() {
                let mac_s = format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    src_mac[0], src_mac[1], src_mac[2], src_mac[3], src_mac[4], src_mac[5]);
                crate::fingerprint::record_mac(&store, src_mac);
                crate::fingerprint::record_mdns(&store, &mac_s, &clean);
                crate::mdns::record_frame(&store, vlan, &clean, None, None, now);
            }
            let services = crate::mdns::services_in_frame(&clean);
            let targets = engine.lock().unwrap().mdns_wired_to_wireless_targets(vlan, &src_mac, &services);
            let sh = shared.lock().unwrap();
            for t in targets {
                if let Some(iface) = sh.client_ifaces.get(&(vlan, t)) {
                    let mut out = clean.clone();
                    out[0..6].copy_from_slice(&t);
                    sh.send_to_client_iface(iface, vlan, &out);
                    crate::metrics::proxy_mdns_relayed();
                }
            }
        }
        return;
    }
    if ethertype == ETH_P_ARP {
        let reply = engine.lock().unwrap().handle_arp(&clean);
        if let Some(reply) = reply {
            let iface = shared.lock().unwrap().wired_by_vlan.get(&vlan).cloned();
            if let Some(iface) = iface {
                shared.lock().unwrap().send_to_iface(&iface, &reply);
                crate::metrics::proxy_arp_reply();
            }
        }
        return;
    }
    if ethertype == ETH_P_IPV4 {
        if let Some((_payload, sport, dport)) = dhcpv4_udp(&clean) {
            if sport == 67 && dport == 68 {
                let Some(msg) = ha::parse_dhcpv4(&clean) else { return };
                if msg.op != 2 {
                    return;
                }
                let pending = shared.lock().unwrap().pending_v4.get(&(vlan, msg.client_mac)).cloned();
                if let Some(p) = pending {
                    if let Some(reply) = rewrite_dhcpv4_reply(&clean, msg.client_mac) {
                        if let Some(store) = shared.lock().unwrap().store.clone() {
                            record_dhcpv4_reply_lease(&store, &clean, &msg, vlan, now);
                        }
                        let sh = shared.lock().unwrap();
                        sh.send_to_client_iface(&p.iface, p.vlan, &reply);
                        crate::metrics::proxy_dhcpv4_relayed();
                    }
                }
            }
        }
        return;
    }
    if ethertype == ETH_P_IPV6 {
        if let Some((_payload, sport, dport, _src)) = dhcpv6_udp(&clean) {
            if sport == 547 && dport == 546 {
                let Some(msg) = ha::parse_dhcpv6(&clean) else { return };
                if !is_server_dhcpv6_type(msg.msg_type) {
                    return;
                }
                let Some(cid) = msg.client_id.clone() else { return };
                let pending = shared.lock().unwrap().pending_v6.get(&(vlan, cid.clone())).cloned();
                if let Some(p) = pending {
                    if let (Some(ll), Some(mac)) = (p.client_link_local, ha::dhcpv6_client_mac(&cid)) {
                        if let Some(reply) = rewrite_dhcpv6_reply(&clean, mac, ll) {
                            if let Some(store) = shared.lock().unwrap().store.clone() {
                                let mac_s = format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                                if valid_dhcpv6_timing_frame(&clean, &msg, mac) {
                                    crate::users::record_dhcpv6_timing(&store, &mac_s, vlan, &msg, now);
                                }
                            }
                            let sh = shared.lock().unwrap();
                            sh.send_to_client_iface(&p.iface, p.vlan, &reply);
                            crate::metrics::proxy_dhcpv6_relayed();
                        }
                    }
                }
            }
            return;
        }
        if icmpv6_type(&clean) == Some(135) {
            let reply = engine.lock().unwrap().handle_nd_ns(&clean);
            if let Some(reply) = reply {
                let iface = shared.lock().unwrap().wired_by_vlan.get(&vlan).cloned();
                if let Some(iface) = iface {
                    shared.lock().unwrap().send_to_iface(&iface, &reply);
                    crate::metrics::proxy_nd_reply();
                }
            }
            return;
        }
        if icmpv6_type(&clean) == Some(134) {
            let entry = engine.lock().unwrap().observe_ra_entry(&clean, vlan, now);
            if let Some(entry) = entry {
                crate::metrics::proxy_ra_received();
                persist_ra(shared, &entry);
            }
        }
    }
}

fn poll_needs_backoff(revents: i16) -> bool {
    revents != 0 && (revents & libc::POLLIN) == 0
}

/// Spawn a proxy worker for a bridge port, or refresh the PVID of an already
/// running worker. A port can be bridged with the default PVID before
/// reconcile/dataplane attaches its configured VLAN; the worker must follow
/// the live PVID instead of keeping the startup value forever.
fn sync_port_worker(
    spawned: &mut HashMap<(String, i32), Arc<AtomicU16>>,
    name: &str,
    idx: i32,
    vlan: u16,
    is_wired: bool,
) -> Option<Arc<AtomicU16>> {
    if let Some(existing) = spawned.get(&(name.to_string(), idx)) {
        if port_ready(vlan, is_wired) {
            existing.store(vlan, Ordering::Relaxed);
        }
        return None;
    }
    if !port_ready(vlan, is_wired) {
        return None;
    }
    let port_vlan = Arc::new(AtomicU16::new(vlan));
    spawned.insert((name.to_string(), idx), port_vlan.clone());
    Some(port_vlan)
}

fn worker(
    iface: impl AsRef<str>,
    iface_index: i32,
    port_vlan: impl std::borrow::Borrow<Arc<AtomicU16>>,
    is_wired: bool,
    engine: impl std::borrow::Borrow<Arc<Mutex<ProxyEngine>>>,
    shared: impl std::borrow::Borrow<Arc<Mutex<ProxyShared>>>,
) {
        let iface = iface.as_ref();
        let port_vlan = port_vlan.borrow();
        let engine = engine.borrow();
        let shared = shared.borrow();
    let Some(fd) = open_packet_socket(iface_index) else {
        eprintln!("proxy: cannot open AF_PACKET on '{iface}'");
        return;
    };
    let mut buf = vec![0u8; 4096];
    loop {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
        if rc < 0 {
            if ifindex(iface) != Some(iface_index) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        if rc == 0 {
            if ifindex(iface) != Some(iface_index) {
                break;
            }
            continue;
        }
        if poll_needs_backoff(pfd.revents) {
            // Removed/down interfaces can report POLLERR/POLLHUP forever; do
            // not spin at 100% CPU while waiting for the supervisor to notice.
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut slen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                fd,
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
        let frame = &buf[..n as usize];
        if !worker_accepts_frame(iface, is_wired, sll.sll_pkttype, frame) {
            continue;
        }
        let vlan = frame_vlan(frame, port_vlan.load(Ordering::Relaxed));
        let now = crate::now_ms();
        if is_wired {
            handle_wired_frame(vlan, frame, now, engine, shared);
        } else {
            handle_tunnel_frame(
                iface,
                vlan,
                frame,
                now,
                engine,
                shared,
                sll.sll_pkttype == libc::PACKET_OUTGOING,
            );
        }
    }
}

/// Emit due exact-copy RAs toward wireless clients via their tunnel port.
fn ra_sender(engine: impl std::borrow::Borrow<Arc<Mutex<ProxyEngine>>>, shared: impl std::borrow::Borrow<Arc<Mutex<ProxyShared>>>) {
        let shared = shared.borrow();
        let engine = engine.borrow();
    loop {
        let now = crate::now_ms();
        let due = {
            let mut eng = engine.lock().unwrap();
            eng.poll_ra(now)
        };
        if !due.is_empty() {
            let sh = shared.lock().unwrap();
            for (client, vlan, frame) in due {
                if let Some(iface) = sh.client_ifaces.get(&(vlan, client)) {
                    sh.send_to_client_iface(iface, vlan, &frame);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(crate) fn relay_receiver(sock: impl std::borrow::Borrow<Arc<std::net::UdpSocket>>, shared: impl std::borrow::Borrow<Arc<Mutex<ProxyShared>>>, store: impl std::borrow::Borrow<Arc<StateStore>>) {
        let store = store.borrow();
        let shared = shared.borrow();
        let sock = sock.borrow();
    let mut buf = vec![0u8; 4096];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                let std::net::IpAddr::V4(server_ip) = src.ip() else { continue; };
                let now = crate::now_ms();
                let out = {
                    let mut sh = shared.lock().unwrap();
                    sh.managed_dhcp.handle_relay_reply(store, &buf[..n], server_ip, now)
                };
                let Some((vlan, mac, frame)) = out else { continue; };
                if let Some(msg) = ha::parse_dhcpv4(&frame) {
                    record_dhcpv4_reply_lease(store, &frame, &msg, vlan, now);
                }
                if let Some(clean) = rewrite_dhcpv4_reply(&frame, mac) {
                    let iface = shared.lock().unwrap().client_ifaces.get(&(vlan, mac)).cloned();
                    if let Some(iface) = iface {
                        shared.lock().unwrap().send_to_client_iface(&iface, vlan, &clean);
                        crate::metrics::proxy_dhcpv4_relayed();
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn supervisor(store: impl std::borrow::Borrow<Arc<StateStore>>, controller_id: String) {
        let store = store.borrow();
    let engine = Arc::new(Mutex::new(ProxyEngine::new(
        controller_id,
        Vec::new(),
        200_000,
    )));
    let Some(send_fd) = open_send_socket() else {
        eprintln!("proxy: cannot open raw send socket");
        return;
    };
    let shared = Arc::new(Mutex::new(ProxyShared::new(send_fd, Some(store.clone()))));
    {
        let e = engine.clone();
        let sh = shared.clone();
        let _ = std::thread::Builder::new()
            .name("proxy-ra-sender".into())
            .spawn(move || ra_sender(e, sh));
    }
    match std::net::UdpSocket::bind("0.0.0.0:67") {
        Ok(sock) => {
            let _ = sock.set_nonblocking(true);
            let sock = Arc::new(sock);
            shared.lock().unwrap().relay_socket = Some(sock.clone());
            let sh = shared.clone();
            let st = store.clone();
            let _ = std::thread::Builder::new()
                .name("proxy-dhcp-relay".into())
                .spawn(move || relay_receiver(sock, sh, st));
        }
        Err(e) => eprintln!("proxy: DHCP relay socket bind failed: {e}"),
    }
    let mut spawned: HashMap<(String, i32), Arc<AtomicU16>> = HashMap::new();
    let mut solicited_vlans: HashSet<u16> = HashSet::new();
    loop {
        let wired = build_wired_map();
        let split_vlan = crate::dataplane::read_split_default_vlan_opt();
        {
            let mut sh = shared.lock().unwrap();
            sh.wired_by_vlan = wired;
            if let Some(v) = split_vlan {
                sh.split_default_vlan = v;
            }
        }
        let (changed, ra_keys, full) = store.take_proxy_dirty();
        if full {
            engine.lock().unwrap().sync_from_store(store);
        } else if !changed.is_empty() || !ra_keys.is_empty() {
            engine
                .lock()
                .unwrap()
                .apply_client_changes(store, &changed, &ra_keys, crate::now_ms());
        }
        if full || !changed.is_empty() || !ra_keys.is_empty() {
            emit_ownership_announcements(&engine, &shared);
        }
        {
            let now = crate::now_ms();
            let mut sh = shared.lock().unwrap();
            sh.managed_dhcp.sync_periodic(store, now);
        }
        solicit_missing_vlans(&shared, &mut solicited_vlans);
        for (name, vlan, is_wired) in bridge_ports() {
            let Some(idx) = ifindex(&name) else { continue };
            let Some(port_vlan) = sync_port_worker(&mut spawned, &name, idx, vlan, is_wired)
            else {
                continue;
            };
            let engine = engine.clone();
            let shared = shared.clone();
            let iface = name.clone();
            let _ = std::thread::Builder::new()
                .name(format!("proxy-{name}"))
                .spawn(move || worker(iface, idx, port_vlan, is_wired, engine, shared));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Auto-discover the controller bridge ports (br100/brif) and spawn proxy
/// workers. This is internal wiring; no user configuration is required.
pub fn spawn(store: Arc<StateStore>, controller_id: String, _ra_interval_ms: u64) {
    let _ = std::thread::Builder::new()
        .name("proxy-supervisor".into())
        .spawn(move || supervisor(store, controller_id));
}


#[cfg(test)]
mod tests {
    use super::*;

    fn eval_bpf(insns: &[libc::sock_filter], frame: &[u8]) -> u32 {
        let mut a: u32 = 0;
        let mut x: usize = 0;
        let mut pc = 0usize;
        let load = |off: usize, n: usize| -> u32 {
            if off + n > frame.len() { return 0; }
            match n {
                1 => u32::from(frame[off]),
                2 => u32::from(u16::from_be_bytes([frame[off], frame[off + 1]])),
                4 => u32::from_be_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]]),
                _ => 0,
            }
        };
        while pc < insns.len() {
            let i = &insns[pc];
            match i.code {
                0x28 => { a = load(i.k as usize, 2); pc += 1; }
                0x30 => { a = load(i.k as usize, 1); pc += 1; }
                0x48 => { a = load(i.k as usize + x, 2); pc += 1; }
                0xb1 => { x = 4 * (load(i.k as usize, 1) as usize & 0xf); pc += 1; }
                0x15 => { pc += 1 + if a == i.k { i.jt as usize } else { i.jf as usize }; }
                0x05 => { pc += 1 + i.k as usize; }
                0x06 => return i.k,
                other => panic!("unhandled BPF opcode {other:#x}"),
            }
        }
        0
    }

    fn accepted(frame: &[u8]) -> bool {
        eval_bpf(&build_proxy_bpf(), frame) != 0
    }

    fn eth(ethertype: u16) -> Vec<u8> {
        let mut f = vec![0u8; 64];
        f[12..14].copy_from_slice(&ethertype.to_be_bytes());
        f
    }

    #[test]
    fn tunnel_port_waits_for_bridge_pvid() {
        assert!(!port_ready(0, false));
        assert!(port_ready(100, false));
        assert!(port_ready(0, true));
    }

    #[test]
    fn proxy_worker_tracks_pvid_changes_without_respawn() {
        let mut spawned: HashMap<(String, i32), Arc<AtomicU16>> = HashMap::new();
        let first = sync_port_worker(&mut spawned, "split0", 7, 1, false)
            .expect("initial worker spawn");
        assert_eq!(first.load(Ordering::Relaxed), 1);
        assert!(
            sync_port_worker(&mut spawned, "split0", 7, 102, false).is_none(),
            "existing worker must be reused"
        );
        assert_eq!(
            first.load(Ordering::Relaxed),
            102,
            "existing worker must follow the live PVID"
        );
    }

    #[test]
    fn proxy_bpf_filter_accepts_only_slow_protocols() {
        // ARP
        assert!(accepted(&eth(0x0806)));
        // IPv6 NS/RA types 135/134; reject TCP and unrelated ICMPv6 types.
        let mut v6 = eth(0x86dd);
        v6[20] = 58; // next header
        v6[54] = 135;
        assert!(accepted(&v6));
        v6[54] = 134;
        assert!(accepted(&v6));
        v6[54] = 128; // ping
        assert!(!accepted(&v6));
        let mut v6_tcp = eth(0x86dd);
        v6_tcp[20] = 6;
        assert!(!accepted(&v6_tcp));
        // IPv6 DHCPv6 / mDNS UDP ports.
        let mut v6_udp = eth(0x86dd);
        v6_udp[20] = 17;
        v6_udp[54..56].copy_from_slice(&547u16.to_be_bytes());
        assert!(accepted(&v6_udp));
        v6_udp[54..56].copy_from_slice(&12345u16.to_be_bytes());
        assert!(!accepted(&v6_udp));
        // IPv4 UDP DHCP / mDNS; reject TCP.
        let mut v4 = eth(0x0800);
        v4[14] = 0x45;
        v4[23] = 17;
        v4[34..36].copy_from_slice(&68u16.to_be_bytes());
        assert!(accepted(&v4));
        v4[34..36].copy_from_slice(&12345u16.to_be_bytes());
        v4[36..38].copy_from_slice(&12345u16.to_be_bytes());
        assert!(!accepted(&v4));
        v4[23] = 6;
        assert!(!accepted(&v4));
        // 802.1Q / 802.1ad / legacy QinQ tagged ARP.
        for outer in [0x8100u16, 0x88a8, 0x9100] {
            let mut tagged = vec![0u8; 64];
            tagged[12..14].copy_from_slice(&outer.to_be_bytes());
            tagged[16..18].copy_from_slice(&0x0806u16.to_be_bytes());
            assert!(accepted(&tagged), "outer {outer:#x}");
        }
        // Double-tagged QinQ ARP and IPv4 UDP 68->67.
        let mut qinq = vec![0u8; 64];
        qinq[12..14].copy_from_slice(&0x88a8u16.to_be_bytes());
        qinq[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
        qinq[20..22].copy_from_slice(&0x0806u16.to_be_bytes());
        assert!(accepted(&qinq));
        let mut qinq4 = vec![0u8; 64];
        qinq4[12..14].copy_from_slice(&0x88a8u16.to_be_bytes());
        qinq4[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
        qinq4[20..22].copy_from_slice(&0x0800u16.to_be_bytes());
        qinq4[22] = 0x45;
        qinq4[31] = 17;
        qinq4[42..44].copy_from_slice(&68u16.to_be_bytes());
        assert!(accepted(&qinq4));
        assert!(!accepted(&eth(0x88b5)));
    }

    #[test]
    fn icmpv6_type_recognizes_rs_and_ra_with_vlan() {
        let mut f = vec![0u8; 64];
        f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        f[14] = 0x60;
        f[20] = 58;
        f[54] = 133;
        assert_eq!(icmpv6_type(&f), Some(133));
        let mut tagged = vec![0u8; 68];
        tagged[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        tagged[16..18].copy_from_slice(&0x86ddu16.to_be_bytes());
        tagged[18] = 0x60;
        tagged[24] = 58;
        tagged[58] = 134;
        assert_eq!(icmpv6_type(&tagged), Some(134));
        let mut tcp = vec![0u8; 64];
        tcp[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        tcp[14] = 0x60;
        tcp[20] = 6;
        assert_eq!(icmpv6_type(&tcp), None);
        // QinQ double-tagged IPv6 RS.
        let mut qinq = vec![0u8; 72];
        qinq[12..14].copy_from_slice(&0x88a8u16.to_be_bytes());
        qinq[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
        qinq[20..22].copy_from_slice(&0x86ddu16.to_be_bytes());
        qinq[22] = 0x60;
        qinq[28] = 58;
        qinq[62] = 133;
        assert_eq!(icmpv6_type(&qinq), Some(133));
        assert_eq!(vlan_from_frame(&qinq), 0);
    }

    #[test]
    fn vlan_tag_is_extracted_from_8021q_frames() {
        for et in [0x8100u16, 0x88a8, 0x9100] {
            let mut f = vec![0u8; 22];
            f[12..14].copy_from_slice(&et.to_be_bytes());
            f[14..16].copy_from_slice(&0x0064u16.to_be_bytes());
            assert_eq!(vlan_from_frame(&f), 100);
        }
        let mut qinq = vec![0u8; 22];
        qinq[12..14].copy_from_slice(&0x88a8u16.to_be_bytes());
        qinq[14..16].copy_from_slice(&0x00c8u16.to_be_bytes());
        qinq[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
        qinq[18..20].copy_from_slice(&0x0005u16.to_be_bytes());
        assert_eq!(vlan_from_frame(&qinq), 200, "outer S-tag VID");
        let clean = strip_outer_vlan(&qinq);
        assert_eq!(clean.len(), 14);
        // Double-tagged frame strips both service/customer tags for L3 parsing.
        let mut payload = vec![0u8; 64];
        payload[12..14].copy_from_slice(&0x88a8u16.to_be_bytes());
        payload[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
        payload[20..22].copy_from_slice(&0x0806u16.to_be_bytes());
        let clean = strip_outer_vlan(&payload);
        assert_eq!(&clean[12..14], &0x0806u16.to_be_bytes());
        let untagged = vec![0u8; 18];
        assert_eq!(vlan_from_frame(&untagged), 0);
        assert_eq!(vlan_from_frame(&[0u8; 10]), 0);
    }

    #[test]
    fn tunnel_frames_learn_arp_and_nd_bindings() {
        let store = Arc::new(StateStore::new("controller0"));
        let mut sh = ProxyShared::new_sim(HashMap::new());
        sh.store = Some(store.clone());
        let shared = Arc::new(Mutex::new(sh));
        let engine = Arc::new(Mutex::new(ProxyEngine::new("controller0", vec![], 1000)));
        let mac = [0x02, 0, 0, 0, 0, 1];

        let mut arp = vec![0u8; 42];
        arp[6..12].copy_from_slice(&mac);
        arp[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
        arp[14..16].copy_from_slice(&1u16.to_be_bytes());
        arp[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        arp[18] = 6; arp[19] = 4;
        arp[20..22].copy_from_slice(&2u16.to_be_bytes());
        arp[22..28].copy_from_slice(&mac);
        arp[28..32].copy_from_slice(&[10, 0, 0, 5]);
        handle_tunnel_frame("split0", 102, &arp, crate::now_ms(), &engine, &shared, false);

        let mut nd = vec![0u8; 14 + 40 + 8];
        nd[6..12].copy_from_slice(&mac);
        nd[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        nd[14] = 0x60;
        nd[14 + 6] = 58;
        nd[14 + 8..14 + 24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]);
        nd[14 + 40] = 136;
        handle_tunnel_frame("split0", 102, &nd, crate::now_ms(), &engine, &shared, false);

        let key4 = crate::StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ipv4".into() };
        let key6 = crate::StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ipv6".into() };
        assert_eq!(store.get(&key4, crate::now_ms()), Some(serde_json::json!(["10.0.0.5"])));
        assert_eq!(store.get(&key6, crate::now_ms()), Some(serde_json::json!(["2001:db8::5"])));
    }

    #[test]
    fn dhcp_proxy_rewrites_replies_unicast_and_checksum() {
        // DHCPv4 offer: rewrite only Ethernet destination to client MAC.
        let mut offer = vec![0u8; 14 + 20 + 8 + 240 + 4];
        offer[0..6].copy_from_slice(&[0xff; 6]);
        offer[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xaa]);
        offer[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut offer[14..];
        ip[0] = 0x45;
        ip[9] = 17;
        let udp = &mut ip[20..];
        udp[0..2].copy_from_slice(&67u16.to_be_bytes());
        udp[2..4].copy_from_slice(&68u16.to_be_bytes());
        let bootp = &mut udp[8..];
        bootp[0] = 2;
        bootp[28..34].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x11]);
        bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        bootp[240] = 53;
        bootp[241] = 1;
        bootp[242] = 2;
        bootp[243] = 255;
        let out = rewrite_dhcpv4_reply(&offer, [0x02, 0, 0, 0, 0, 0x11]).unwrap();
        assert_eq!(&out[0..6], &[0x02, 0, 0, 0, 0, 0x11]);
        assert_eq!(&out[6..12], &[0x02, 0, 0, 0, 0, 0xaa]);

        // DHCPv6 advertise: rewrite dest IPv6 to client link-local and fix UDP checksum.
        let mut adv = vec![0u8; 14 + 40 + 8 + 4];
        adv[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let ip6 = &mut adv[14..];
        ip6[0] = 0x60;
        ip6[6] = 17;
        ip6[8..24].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip6[24..40].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99]);
        let udp6 = &mut ip6[40..];
        udp6[0..2].copy_from_slice(&547u16.to_be_bytes());
        udp6[2..4].copy_from_slice(&546u16.to_be_bytes());
        udp6[4..6].copy_from_slice(&12u16.to_be_bytes());
        udp6[8] = 2;
        let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
        let out = rewrite_dhcpv6_reply(&adv, [0x02, 0, 0, 0, 0, 0x10], ll).unwrap();
        assert_eq!(&out[0..6], &[0x02, 0, 0, 0, 0, 0x10]);
        assert_eq!(&out[14 + 24..14 + 40], &ll);
        let udp = &out[14 + 40..];
        let mut zero = udp[..12].to_vec();
        zero[6] = 0;
        zero[7] = 0;
        let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            u16::from_be_bytes([udp[6], udp[7]]),
            udp_checksum_v6(&src, &ll, &zero)
        );
    }

    /// Walk the `DHCPv4` options of a frame (un-VLAN-tagged) and return the
    /// payload of the first option with `code`, including the code+len
    /// bytes. None when absent.
    fn dhcpv4_option(frame: &[u8], code: u8) -> Option<Vec<u8>> {
        let ip = frame.get(14..)?;
        let ihl = (ip[0] & 0x0f) as usize * 4;
        let bootp = frame.get(14 + ihl + 8..)?;
        let mut off = 240;
        while off < bootp.len() {
            let c = bootp[off];
            if c == 255 {
                return None;
            }
            if c == 0 {
                off += 1;
                continue;
            }
            let len = *bootp.get(off + 1)? as usize;
            if off + 2 + len > bootp.len() {
                return None;
            }
            if c == code {
                return Some(bootp[off..off + 2 + len].to_vec());
            }
            off += 2 + len;
        }
        None
    }

    /// Walk the `DHCPv6` options of a frame and return the payload of the
    /// first option with `code`.
    fn dhcpv6_option(frame: &[u8], code: u16) -> Option<Vec<u8>> {
        let payload = frame.get(14 + 40 + 8..)?;
        let mut off = 4;
        while off + 4 <= payload.len() {
            let c = u16::from_be_bytes([payload[off], payload[off + 1]]);
            let len = u16::from_be_bytes([payload[off + 2], payload[off + 3]]) as usize;
            if off + 4 + len > payload.len() {
                return None;
            }
            if c == code {
                return Some(payload[off + 4..off + 4 + len].to_vec());
            }
            off += 4 + len;
        }
        None
    }

    fn dhcpv4_request_frame(client_mac: [u8; 6]) -> Vec<u8> {
        let mut req = vec![0u8; 14 + 20 + 8 + 240 + 8];
        req[0..6].copy_from_slice(&[0xff; 6]);
        req[6..12].copy_from_slice(&client_mac);
        req[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut req[14..];
        ip[0] = 0x45;
        ip[9] = 17;
        ip[2..4].copy_from_slice(&((20 + 8 + 240 + 8) as u16).to_be_bytes());
        ip[12..16].copy_from_slice(&[0, 0, 0, 0]);
        ip[16..20].copy_from_slice(&[255, 255, 255, 255]);
        let udp = &mut ip[20..];
        udp[0..2].copy_from_slice(&68u16.to_be_bytes());
        udp[2..4].copy_from_slice(&67u16.to_be_bytes());
        udp[4..6].copy_from_slice(&((8 + 240 + 8) as u16).to_be_bytes());
        let bootp = &mut udp[8..];
        bootp[0] = 1; // op: request
        bootp[28..34].copy_from_slice(&client_mac);
        bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        bootp[240] = 53;
        bootp[241] = 1;
        bootp[242] = 1; // DISCOVER
        bootp[243] = 255;
        req
    }

    #[test]
    fn bridge_vlan_parser_reads_pvid_on_continuation_line() {
        // split0 is a trunk port; its PVID appears on a continuation line.
        let split = "\
port              vlan-id
split0            100
                  101
                  102 PVID Egress Untagged
";
        assert_eq!(parse_port_pvid(split, "split0"), Some(102));
        let single = "\
port              vlan-id
veth100_br        100 PVID Egress Untagged
veth102_br        102 PVID Egress Untagged
";
        assert_eq!(parse_port_pvid(single, "veth102_br"), Some(102));
        assert_eq!(parse_port_pvid(single, "veth100_br"), Some(100));
        assert_eq!(parse_port_pvid(single, "split0"), None);
    }

    #[test]
    fn dhcpv4_request_gets_option82_with_ap_band_ssid_and_bssid() {
        let mac = [0x02, 0, 0, 0, 0, 0x21];
        let req = dhcpv4_request_frame(mac);
        let bssid = "02:00:00:00:00:01";
        let out = insert_dhcpv4_option82(&req, "ap-1/5GHz/Corp", bssid).unwrap();

        // Parseable end to end, message type intact.
        let msg = ha::parse_dhcpv4(&out).unwrap();
        assert_eq!(msg.msg_type, Some(1));

        // Option 82 present with sub-options 1 (circuit id) and 2 (remote id).
        let o82 = dhcpv4_option(&out, 82).expect("option 82 inserted");
        assert_eq!(o82[0], 82);
        let sub_len = o82[1] as usize;
        assert_eq!(sub_len, 2 + 14 + 2 + bssid.len(), "2+cid+2+rid");
        let body = &o82[2..];
        assert_eq!(body[0], 1, "sub-option 1 = circuit id");
        let cid_len = body[1] as usize;
        assert_eq!(std::str::from_utf8(&body[2..2 + cid_len]).unwrap(), "ap-1/5GHz/Corp");
        assert_eq!(&body[2 + cid_len..2 + cid_len + 2], &[2, bssid.len() as u8], "sub-option 2 = remote id");
        assert_eq!(std::str::from_utf8(&body[4 + cid_len..]).unwrap(), bssid);

        // Original option (53) still present and before 82.
        assert_eq!(dhcpv4_option(&out, 53).map(|o| o[2]), Some(1));

        // Lengths grew by the option size; checksum is valid.
        let opt_len = o82.len();
        assert_eq!(
            u16::from_be_bytes([out[16], out[17]]),
            (20 + 8 + 240 + 8 + opt_len) as u16,
            "IP total length includes the new option"
        );
        let ihl = ((out[14] & 0x0f) * 4) as usize;
        assert_eq!(
            u16::from_be_bytes([out[14 + ihl + 4], out[14 + ihl + 5]]),
            (8 + 240 + 8 + opt_len) as u16,
            "UDP length includes the new option"
        );
        let mut udp = out[14 + ihl..].to_vec();
        udp[6] = 0;
        udp[7] = 0;
        let src: [u8; 4] = out[14 + 12..14 + 16].try_into().unwrap();
        let dst: [u8; 4] = out[14 + 16..14 + 20].try_into().unwrap();
        assert_eq!(
            u16::from_be_bytes([out[14 + ihl + 6], out[14 + ihl + 7]]),
            udp_checksum_v4(src, dst, &udp),
            "recomputed UDP checksum is valid"
        );
        let mut iphdr = out[14..14 + ihl].to_vec();
        let stored_ip = u16::from_be_bytes([iphdr[10], iphdr[11]]);
        iphdr[10] = 0;
        iphdr[11] = 0;
        assert_eq!(stored_ip, ipv4_header_checksum(&iphdr), "IPv4 header checksum valid");
    }

    #[test]
    fn dhcp_relay_options_preserve_existing_and_reject_malformed() {
        let mac = [0x02, 0, 0, 0, 0, 0x31];
        let frame = dhcpv4_request_frame(mac);
        // Existing option 82: must not add a second.
        let with82 = insert_dhcpv4_option82(&frame, "ap1/5g/ssid", "aa:bb:cc:dd:ee:ff").unwrap();
        assert!(insert_dhcpv4_option82(&with82, "ap1/5g/ssid", "aa:bb:cc:dd:ee:ff").is_none());
        // Truncated option length is refused.
        let mut malformed = frame.clone();
        let bootp_off = 14 + 20 + 8;
        let end = malformed.len() - 1;
        malformed[bootp_off + 240] = 53;
        malformed[bootp_off + 241] = 200;
        let _ = end;
        assert!(insert_dhcpv4_option82(&malformed, "ap1/5g/ssid", "aa:bb:cc:dd:ee:ff").is_none());
        // DHCPv6 existing Interface-ID is not duplicated; malformed option TLVs rejected.
        let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
        let v6 = dhcpv6_solicit_frame(ll);
        let tagged = insert_dhcpv6_interface_id(&v6, "ap1/5g/ssid").unwrap();
        assert!(insert_dhcpv6_interface_id(&tagged, "ap1/5g/ssid").is_none());
        let mut bad6 = v6.clone();
        let opt_off = 14 + 40 + 8 + 4;
        bad6[opt_off..opt_off + 2].copy_from_slice(&1u16.to_be_bytes());
        bad6[opt_off + 2..opt_off + 4].copy_from_slice(&500u16.to_be_bytes());
        assert!(insert_dhcpv6_interface_id(&bad6, "ap1/5g/ssid").is_none());
    }

    #[test]
    fn dhcpv4_request_without_ap_state_is_forwarded_untouched() {
        let mac = [0x02, 0, 0, 0, 0, 0x99];
        let _req = dhcpv4_request_frame(mac);
        // No known AP → no circuit id → no insertion (never fabricate).
        assert!(client_relay_info(&StateStore::new("controller0"), "02:00:00:00:00:99", crate::now_ms()).is_none());
    }

    #[test]
    fn dhcpv4_reply_drops_option82_before_redelivery() {
        // OFFER carrying option 82, as a relayed reply would: the relay must
        // strip it (RFC 3046 §2.2) before the client sees it.
        let mut offer = vec![0u8; 14 + 20 + 8 + 240 + 10];
        offer[0..6].copy_from_slice(&[0xff; 6]);
        offer[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xaa]);
        offer[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut offer[14..];
        ip[0] = 0x45;
        ip[9] = 17;
        ip[2..4].copy_from_slice(&((20 + 8 + 240 + 10) as u16).to_be_bytes());
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 5]);
        let udp = &mut ip[20..];
        udp[0..2].copy_from_slice(&67u16.to_be_bytes());
        udp[2..4].copy_from_slice(&68u16.to_be_bytes());
        udp[4..6].copy_from_slice(&((240 + 10) as u16).to_be_bytes());
        let bootp = &mut udp[8..];
        bootp[0] = 2;
        bootp[28..34].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x11]);
        bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        bootp[240] = 53;
        bootp[241] = 1;
        bootp[242] = 2; // OFFER
        bootp[243] = 82;
        bootp[244] = 4;
        bootp[245..249].copy_from_slice(b"ap-1");
        bootp[249] = 255;

        let out = rewrite_dhcpv4_reply(&offer, [0x02, 0, 0, 0, 0, 0x11]).unwrap();
        // Destination is the client; option 82 is gone; type survives.
        assert_eq!(&out[0..6], &[0x02, 0, 0, 0, 0, 0x11]);
        assert!(dhcpv4_option(&out, 82).is_none(), "reply must not carry option 82");
        let msg = ha::parse_dhcpv4(&out).unwrap();
        assert_eq!(msg.msg_type, Some(2));
        // Checksum still valid after the payload shrank by 6 bytes.
        let ihl = ((out[14] & 0x0f) * 4) as usize;
        let src: [u8; 4] = out[14 + 12..14 + 16].try_into().unwrap();
        let dst: [u8; 4] = out[14 + 16..14 + 20].try_into().unwrap();
        let mut udp = out[14 + ihl..].to_vec();
        udp[6] = 0;
        udp[7] = 0;
        assert_eq!(
            u16::from_be_bytes([out[14 + ihl + 6], out[14 + ihl + 7]]),
            udp_checksum_v4(src, dst, &udp)
        );
        let mut iphdr = out[14..14 + ihl].to_vec();
        let stored_ip = u16::from_be_bytes([iphdr[10], iphdr[11]]);
        iphdr[10] = 0;
        iphdr[11] = 0;
        assert_eq!(stored_ip, ipv4_header_checksum(&iphdr), "IPv4 header checksum valid after strip");
    }

    fn dhcpv6_solicit_frame(client_ll: [u8; 16]) -> Vec<u8> {
        // msg type 1 (Solicit) + 3-byte xid + option 8 (elapsed time, 2B).
        let mut req = vec![0u8; 14 + 40 + 8 + 10];
        req[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let ip6 = &mut req[14..];
        ip6[0] = 0x60;
        ip6[6] = 17;
        ip6[4..6].copy_from_slice(&((8 + 10) as u16).to_be_bytes());
        ip6[8..24].copy_from_slice(&client_ll);
        ip6[24..40].copy_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2]);
        let udp6 = &mut ip6[40..];
        udp6[0..2].copy_from_slice(&546u16.to_be_bytes());
        udp6[2..4].copy_from_slice(&547u16.to_be_bytes());
        udp6[4..6].copy_from_slice(&((8 + 10) as u16).to_be_bytes());
        let payload = &mut udp6[8..];
        payload[0] = 1; // Solicit
        payload[1..4].copy_from_slice(&[0x0a, 0x0b, 0x0c]);
        payload[4..6].copy_from_slice(&8u16.to_be_bytes()); // elapsed time
        payload[6..8].copy_from_slice(&2u16.to_be_bytes());
        req
    }

    #[test]
    fn dhcpv6_solicit_gets_interface_id_with_ap_band_ssid() {
        let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
        let req = dhcpv6_solicit_frame(ll);
        let circuit = "ap-1/5GHz/Corp";
        let out = insert_dhcpv6_interface_id(&req, circuit).unwrap();

        let iface = dhcpv6_option(&out, 18).expect("interface-id inserted");
        assert_eq!(std::str::from_utf8(&iface).unwrap(), circuit);
        // Original option 8 still present.
        assert_eq!(dhcpv6_option(&out, 8).map(|o| o.len()), Some(2));

        // Payload/UDP lengths grew by the option TLV (4 + circuit len);
        // checksum valid.
        let grow = (4 + circuit.len()) as u16;
        assert_eq!(
            u16::from_be_bytes([out[14 + 4], out[14 + 5]]),
            (8 + 10) + grow
        );
        let u = 14 + 40;
        assert_eq!(u16::from_be_bytes([out[u + 4], out[u + 5]]), (8 + 10) + grow);
        let src: [u8; 16] = out[14 + 8..14 + 24].try_into().unwrap();
        let dst: [u8; 16] = out[14 + 24..14 + 40].try_into().unwrap();
        let mut udp = out[u..].to_vec();
        udp[6] = 0;
        udp[7] = 0;
        assert_eq!(u16::from_be_bytes([out[u + 6], out[u + 7]]), udp_checksum_v6(&src, &dst, &udp));

        // Server messages are never tagged (function refuses).
        let mut reply = dhcpv6_solicit_frame(ll);
        reply[14 + 40 + 8] = 2; // ADVERTISE
        assert!(insert_dhcpv6_interface_id(&reply, circuit).is_none());
    }

    /// Full pipeline: a client DISCOVER from a split-MAC tunnel port goes to
    /// the wired VLAN port carrying option 82 with AP/band/SSID and BSSID.
    #[test]
    fn tunnel_dhcpv4_request_reaches_wired_with_option82() {
        let store = Arc::new(StateStore::new("controller0"));
        let mac = [0x02, 0, 0, 0, 0, 0x21];
        let mac_s = "02:00:00:00:00:21";
        let bssid_s = "02:00:00:00:00:01";
        store.set_local(
            crate::StateKey::UserField { client: mac_s.into(), field: "ap".into() },
            serde_json::json!("ap-1"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: mac_s.into(), field: "iface".into() },
            serde_json::json!("w2v5"),
            None,
        );
        // AP profile matching the client's netdev: band + ESSID for the
        // circuit id; bss map: iface -> BSSID for the remote id.
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap-1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifname": "w2v5", "band": "5g", "ssid": "wavetail-eap"}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap-1".into(), field: "bss_map".into() },
            serde_json::json!({"w2v5": bssid_s}),
            None,
        );
        let mut sh = ProxyShared::new_sim(HashMap::from([(100u16, "wired0".to_string())]));
        sh.store = Some(store.clone());
        let shared = Arc::new(Mutex::new(sh));
        let engine = Arc::new(Mutex::new(ProxyEngine::new("controller0", vec![], 1000)));

        handle_tunnel_frame(
            "split0",
            100,
            &dhcpv4_request_frame(mac),
            crate::now_ms(),
            &engine,
            &shared,
            false,
        );

        let mut sh = shared.lock().unwrap();
        let captured = sh.take_captured();
        let sent = captured
            .iter()
            .find(|(iface, _)| iface == "wired0")
            .expect("request relayed to the wired VLAN port");
        let o82 = dhcpv4_option(&sent.1, 82).expect("option 82 on the relayed request");
        let body = &o82[2..];
        let cid_len = body[1] as usize;
        assert_eq!(
            std::str::from_utf8(&body[2..2 + cid_len]).unwrap(),
            "ap-1/5GHz/wavetail-eap",
            "circuit id names AP, band and ESSID"
        );
        assert_eq!(
            std::str::from_utf8(&body[4 + cid_len..]).unwrap(),
            bssid_s,
            "remote id is the BSSID"
        );
    }

    #[test]
    fn client_relay_info_segments_skip_unknown_and_bssid_falls_back() {
        let store = Arc::new(StateStore::new("controller0"));
        // Only AP known: circuit is just the AP name, remote id falls back
        // to the client MAC.
        store.set_local(
            crate::StateKey::UserField { client: "02:00:00:00:00:99".into(), field: "ap".into() },
            serde_json::json!("ap-9"),
            None,
        );
        let (circuit, bssid) =
            client_relay_info(&store, "02:00:00:00:00:99", crate::now_ms()).unwrap();
        assert_eq!(circuit, "ap-9");
        assert_eq!(bssid, "02:00:00:00:00:99");
        // No AP at all: no relay info, no fabrication.
        assert!(client_relay_info(&store, "02:00:00:00:00:77", crate::now_ms()).is_none());
    }

    #[test]
    fn vlan_strip_and_pvid_helpers() {
        let mut f = vec![0u8; 64];
        f[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        f[14..16].copy_from_slice(&100u16.to_be_bytes());
        f[16..18].copy_from_slice(&0x0806u16.to_be_bytes());
        let clean = strip_outer_vlan(&f);
        assert_eq!(clean.len(), 60);
        assert_eq!(&clean[12..14], &0x0806u16.to_be_bytes());
        assert_eq!(frame_vlan(&f, 100), 100);
        let untagged = vec![0u8; 64];
        assert_eq!(frame_vlan(&untagged, 101), 101);
        assert!(is_wired_port("tap0"));
        assert!(!is_wired_port("vxlan100"));
    }
    #[test]
    fn poll_backoff_prevents_removed_interface_spin() {
        assert!(poll_needs_backoff(libc::POLLERR));
        assert!(poll_needs_backoff(libc::POLLHUP));
        assert!(poll_needs_backoff(libc::POLLNVAL));
        assert!(!poll_needs_backoff(libc::POLLIN));
        assert!(!poll_needs_backoff(0));
    }

    #[test]
    fn client_reply_tags_non_default_split_vlan() {
        let mut sh = ProxyShared::new_sim(HashMap::new());
        sh.split_default_vlan = 102;
        let frame = vec![0xaa; 60];
        sh.send_to_client_iface("split0", 100, &frame);
        sh.send_to_client_iface("split0", 102, &frame);
        sh.send_to_client_iface("vxlan100", 100, &frame);
        let cap = sh.take_captured();
        assert_eq!(cap.len(), 3);
        assert_eq!(cap[0].0, "split0");
        assert_eq!(cap[0].1.len(), 64);
        assert_eq!(&cap[0].1[12..16], &[0x81, 0x00, 0x00, 0x64]);
        assert_eq!(cap[1].1.len(), 60);
        assert_eq!(cap[2].1.len(), 60, "non-split tunnel ports stay untagged");
    }

    fn dhcpv4_offer_frame(client_mac: [u8; 6]) -> Vec<u8> {
        let mut offer = vec![0u8; 14 + 20 + 8 + 240 + 4];
        offer[0..6].copy_from_slice(&[0xff; 6]);
        offer[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xaa]);
        offer[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut offer[14..];
        ip[0] = 0x45;
        ip[9] = 17;
        ip[2..4].copy_from_slice(&((20 + 8 + 240 + 4) as u16).to_be_bytes());
        ip[12..16].copy_from_slice(&[10, 0, 100, 1]);
        ip[16..20].copy_from_slice(&[10, 0, 100, 5]);
        let udp = &mut ip[20..];
        udp[0..2].copy_from_slice(&67u16.to_be_bytes());
        udp[2..4].copy_from_slice(&68u16.to_be_bytes());
        udp[4..6].copy_from_slice(&((240 + 4) as u16).to_be_bytes());
        let bootp = &mut udp[8..];
        bootp[0] = 2;
        bootp[28..34].copy_from_slice(&client_mac);
        bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        bootp[240] = 53;
        bootp[241] = 1;
        bootp[242] = 2; // OFFER
        bootp[243] = 255;
        offer
    }

    #[test]
    fn dhcpv4_reply_is_scoped_to_client_vlan() {
        let mac = [0x02, 0, 0, 0, 0, 0x21];
        let mut sh = ProxyShared::new_sim(HashMap::from([
            (100u16, "wired100".to_string()),
            (200u16, "wired200".to_string()),
        ]));
        sh.split_default_vlan = 102;
        let shared = Arc::new(Mutex::new(sh));
        let engine = Arc::new(Mutex::new(ProxyEngine::new("controller0", vec![], 1000)));
        handle_tunnel_frame(
            "split0",
            100,
            &dhcpv4_request_frame(mac),
            crate::now_ms(),
            &engine,
            &shared,
            false,
        );
        {
            let mut sh = shared.lock().unwrap();
            let cap = sh.take_captured();
            assert!(cap.iter().any(|(i, _)| i == "wired100"));
        }
        let offer = dhcpv4_offer_frame(mac);
        // Offer arriving on another VLAN must not be delivered to this client.
        handle_wired_frame(200, &offer, crate::now_ms(), &engine, &shared);
        assert!(shared.lock().unwrap().take_captured().is_empty());
        handle_wired_frame(100, &offer, crate::now_ms(), &engine, &shared);
        let cap = shared.lock().unwrap().take_captured();
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, "split0");
        assert_eq!(&cap[0].1[12..16], &[0x81, 0x00, 0x00, 0x64]);
    }

    #[test]
    fn split0_accepts_only_outgoing_vlan_probe_frames() {
        let probe = crate::ops::build_dhcp_discover([0x02, 0x57, 0x49, 0x46, 0, 101], 0x1234, "");
        assert!(is_vlan_probe_frame(&probe));
        let mut tagged = probe.clone();
        tagged.splice(12..12, [0x81, 0x00, 0x00, 0x65]);
        assert!(is_vlan_probe_frame(&tagged));
        let mut client = probe.clone();
        client[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        assert!(!is_vlan_probe_frame(&client));
        assert!(worker_accepts_frame("split0", false, libc::PACKET_OUTGOING, &probe));
        assert!(!worker_accepts_frame("split0", false, libc::PACKET_OUTGOING, &client));
        assert!(worker_accepts_frame("gre-1-101", false, libc::PACKET_OUTGOING, &probe));
        assert!(worker_accepts_frame("vxlan100", false, libc::PACKET_OUTGOING, &probe));
        assert!(worker_accepts_frame("ens7", true, libc::PACKET_OUTGOING, &client));
        assert!(worker_accepts_frame("split0", false, libc::PACKET_HOST, &client));
    }

    #[test]
    fn probe_reply_is_sent_via_vlan_interface() {
        let store = Arc::new(StateStore::new("controller0"));
        for (vlan, subnet) in [(100u16, "10.255.100.0/24"), (101u16, "10.255.101.0/24")] {
            store.set_local(
                crate::StateKey::UserField {
                    client: format!("vlan:{vlan}"),
                    field: "config".into(),
                },
                serde_json::json!({
                    "vlan": vlan,
                    "routed_interface": {"dhcp": true, "subnet_ipv4": subnet},
                }),
                None,
            );
        }
        let mut sh = ProxyShared::new_sim(HashMap::new());
        sh.store = Some(store.clone());
        let shared = Arc::new(Mutex::new(sh));
        let engine = Arc::new(Mutex::new(ProxyEngine::new("controller0", vec![], 1000)));
        let probe = crate::ops::build_dhcp_discover([0x02, 0x57, 0x49, 0x46, 0, 101], 0x1234, "");
        handle_tunnel_frame(
            "gre-1-101",
            101,
            &probe,
            crate::now_ms(),
            &engine,
            &shared,
            true,
        );
        let cap = shared.lock().unwrap().take_captured();
        let reply = cap.iter().find(|(iface, _)| iface == "br100.101")
            .expect("local probe reply must leave through br100.101");
        let parsed = crate::ops::parse_dhcp_reply(&reply.1).expect("valid DHCP reply");
        assert_eq!(parsed.msg_type, 2);
        assert_eq!(parsed.xid, 0x1234);
        assert_eq!(parsed.client_mac, [0x02, 0x57, 0x49, 0x46, 0, 101]);

        // A probe frame arriving from a remote tunnel replies back on that
        // tunnel so the originating controller receives it.
        let shared = Arc::new(Mutex::new({
            let mut sh = ProxyShared::new_sim(HashMap::new());
            sh.store = Some(store);
            sh
        }));
        handle_tunnel_frame(
            "vxlan100",
            100,
            &probe,
            crate::now_ms(),
            &engine,
            &shared,
            false,
        );
        let cap = shared.lock().unwrap().take_captured();
        assert!(cap.iter().any(|(iface, _)| iface == "vxlan100"),
            "remote probe reply must use the ingress tunnel: {cap:?}");
    }

}

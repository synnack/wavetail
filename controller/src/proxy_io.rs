//! AF_PACKET wiring for the controller proxy engine.
//!
//! Enabled only when `proxy_interfaces` is configured in controller.toml.
//! Each interface gets a worker that refreshes ownership/bindings from the
//! shared state store, answers ProxyARP/ND for owned clients, snoops genuine
//! RAs, and emits exact-copy unicast RAs on per-client timers.

use crate::ha;
use crate::proxy::ProxyEngine;
use crate::StateStore;
use std::ffi::CString;
use std::os::fd::RawFd;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ETH_P_ALL: u16 = 0x0003;
const ETH_P_ARP: u16 = 0x0806;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_8021Q: u16 = 0x8100;

pub fn vlan_from_frame(frame: &[u8]) -> u16 {
    if frame.len() >= 18 && u16::from_be_bytes([frame[12], frame[13]]) == ETH_P_8021Q {
        u16::from_be_bytes([frame[14], frame[15]]) & 0x0fff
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
const BPF_W: u16 = 0x00;
const BPF_H: u16 = 0x08;
const BPF_B: u16 = 0x10;
const BPF_ABS: u16 = 0x20;
const BPF_IND: u16 = 0x40;
const BPF_MSH: u16 = 0xa0;
const BPF_K: u16 = 0x00;
const BPF_JA: u16 = 0x00;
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
    fn ja(&mut self, label: &'static str) {
        let idx = self.insns.len();
        self.emit(BPF_JMP | BPF_JA | BPF_K, 0);
        self.fixups.push((idx, true, label));
    }
    fn finish(mut self) -> Vec<libc::sock_filter> {
        for (idx, is_true, label) in self.fixups.clone() {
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
/// traffic: only ARP, ICMPv6 RS/RA/NS/NA, and UDP 67/68/546/547/5353.
fn build_proxy_bpf() -> Vec<libc::sock_filter> {
    let mut b = BpfBuilder::new();
    // Ethernet type at offset 12; handle 802.1Q by re-reading at 16.
    b.emit(BPF_LD | BPF_H | BPF_ABS, 12);
    b.jeq(0x8100, Some("vlan"), Some("novlan"));
    b.label("novlan");
    b.jeq(0x0806, Some("accept"), None);
    b.jeq(0x86dd, Some("ipv6_novlan"), None);
    b.jeq(0x0800, Some("ipv4_novlan"), None);
    b.emit(BPF_RET | BPF_K, 0);
    b.label("vlan");
    b.emit(BPF_LD | BPF_H | BPF_ABS, 16);
    b.jeq(0x0806, Some("accept"), None);
    b.jeq(0x86dd, Some("ipv6_vlan"), None);
    b.jeq(0x0800, Some("ipv4_vlan"), None);
    b.emit(BPF_RET | BPF_K, 0);

    // IPv6: only ICMPv6 (next header 58) types RS/RA/NS/NA, or UDP
    // 546/547/5353.
    for (label, base) in [("ipv6_novlan", 14u32), ("ipv6_vlan", 18u32)] {
        b.label(label);
        b.emit(BPF_LD | BPF_B | BPF_ABS, base + 6);
        b.jeq(58, Some(if base == 14 { "icmp6_novlan" } else { "icmp6_vlan" }), None);
        b.jeq(17, Some(if base == 14 { "udp6_novlan" } else { "udp6_vlan" }), None);
        b.emit(BPF_RET | BPF_K, 0);
    }
    for (label, base) in [("icmp6_novlan", 14u32), ("icmp6_vlan", 18u32)] {
        b.label(label);
        b.emit(BPF_LD | BPF_B | BPF_ABS, base + 40);
        b.jeq(133, Some("accept"), None);
        b.jeq(134, Some("accept"), None);
        b.jeq(135, Some("accept"), None);
        b.jeq(136, Some("accept"), None);
        b.emit(BPF_RET | BPF_K, 0);
    }
    for (label, base) in [("udp6_novlan", 14u32), ("udp6_vlan", 18u32)] {
        b.label(label);
        b.emit(BPF_LD | BPF_H | BPF_ABS, base + 40);
        b.jeq(546, Some("accept"), None);
        b.jeq(547, Some("accept"), None);
        b.jeq(5353, Some("accept"), None);
        b.emit(BPF_LD | BPF_H | BPF_ABS, base + 42);
        b.jeq(546, Some("accept"), None);
        b.jeq(547, Some("accept"), None);
        b.jeq(5353, Some("accept"), None);
        b.emit(BPF_RET | BPF_K, 0);
    }

    // IPv4: UDP only, ports 67/68/5353; X = IHL bytes for options support.
    for (label, base, udp_label) in [
        ("ipv4_novlan", 14u32, "udp4_novlan"),
        ("ipv4_vlan", 18u32, "udp4_vlan"),
    ] {
        b.label(label);
        b.emit(BPF_LD | BPF_B | BPF_ABS, base + 9);
        b.jeq(17, Some(udp_label), None);
        b.emit(BPF_RET | BPF_K, 0);
    }
    for (label, base) in [("udp4_novlan", 14u32), ("udp4_vlan", 18u32)] {
        b.label(label);
        b.emit(BPF_LDX | BPF_B | BPF_MSH, base);
        b.emit(BPF_LD | BPF_H | BPF_IND, base);
        b.jeq(67, Some("accept"), None);
        b.jeq(68, Some("accept"), None);
        b.jeq(5353, Some("accept"), None);
        b.emit(BPF_LD | BPF_H | BPF_IND, base + 2);
        b.jeq(67, Some("accept"), None);
        b.jeq(68, Some("accept"), None);
        b.jeq(5353, Some("accept"), None);
        b.emit(BPF_RET | BPF_K, 0);
    }
    b.label("accept");
    b.emit(BPF_RET | BPF_K, 0xffff_ffff);
    b.finish()
}

fn attach_proxy_filter(fd: RawFd) -> bool {
    let filter = build_proxy_bpf();
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr() as *mut libc::sock_filter,
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &prog as *const libc::sock_fprog as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    rc == 0
}

fn open_packet_socket(ifindex: i32) -> Option<RawFd> {
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, (ETH_P_ALL.to_be() as i32) & 0xffff) };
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
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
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
    if frame.len() < 14 {
        return;
    }
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    sll.sll_addr[..6].copy_from_slice(&frame[0..6]);
    sll.sll_protocol = u16::from_be_bytes([frame[12], frame[13]]).to_be();
    unsafe {
        libc::sendto(
            fd,
            frame.as_ptr() as *const libc::c_void,
            frame.len(),
            0,
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        );
    }
}

fn icmpv6_type(frame: &[u8]) -> Option<u8> {
    let base = if frame.len() >= 18 && u16::from_be_bytes([frame[12], frame[13]]) == ETH_P_8021Q {
        18
    } else {
        14
    };
    if frame.len() < base + 41 {
        return None;
    }
    if u16::from_be_bytes([frame[base - 2], frame[base - 1]]) != ETH_P_IPV6 && base == 14 {
        return None;
    }
    if base == 18 && u16::from_be_bytes([frame[16], frame[17]]) != ETH_P_IPV6 {
        return None;
    }
    if frame[base] >> 4 != 6 || frame[base + 6] != 58 {
        return None;
    }
    Some(frame[base + 40])
}

fn worker(
    store: Arc<StateStore>,
    iface: String,
    engine: Arc<Mutex<ProxyEngine>>,
) {
    let Some(idx) = ifindex(&iface) else {
        return;
    };
    let Some(fd) = open_packet_socket(idx) else {
        eprintln!("proxy: cannot open AF_PACKET on '{iface}'");
        return;
    };
    let mut buf = vec![0u8; 4096];
    loop {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
        if rc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
            continue;
        }
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut slen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                &mut slen,
            )
        };
        if n <= 0 || sll.sll_pkttype == libc::PACKET_OUTGOING {
            continue;
        }
        let frame = &buf[..n as usize];
        let ethertype = if frame.len() >= 14 {
            u16::from_be_bytes([frame[12], frame[13]])
        } else {
            0
        };
        let now = crate::now_ms();
        if ethertype == ETH_P_ARP {
            let reply = engine.lock().unwrap().handle_arp(frame);
            if let Some(reply) = reply {
                send_frame(fd, idx, &reply);
            }
        } else if ethertype == ETH_P_IPV6 {
            let (ns_reply, rs_reply) = {
                let mut eng = engine.lock().unwrap();
                let ns = eng.handle_nd_ns(frame);
                let mut rs = None;
                if ns.is_none() {
                    if icmpv6_type(frame) == Some(133) && frame.len() >= 20 {
                        let vlan = vlan_from_frame(frame);
                        if let Some(entry) = eng.ra_cache.for_vlan(vlan, now).into_iter().next() {
                            let mut client_mac = [0u8; 6];
                            client_mac.copy_from_slice(&frame[6..12]);
                            rs = Some(entry.unicast_frame_for(client_mac));
                        }
                    } else {
                        let vlan = vlan_from_frame(frame);
                        eng.observe_ra(frame, vlan, now);
                    }
                }
                (ns, rs)
            };
            if let Some(reply) = ns_reply {
                send_frame(fd, idx, &reply);
            } else if let Some(reply) = rs_reply {
                send_frame(fd, idx, &reply);
            }
        }
        let _ = &store;
    }
}

/// Emit due exact-copy RAs toward wireless clients via br100.
fn ra_sender(engine: Arc<Mutex<ProxyEngine>>) {
    loop {
        let Some(idx) = ifindex("br100") else {
            std::thread::sleep(Duration::from_millis(250));
            continue;
        };
        let Some(fd) = open_packet_socket(idx) else {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        };
        loop {
            let due = {
                let mut eng = engine.lock().unwrap();
                eng.poll_ra(crate::now_ms())
            };
            for (_client, frame) in due {
                send_frame(fd, idx, &frame);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn supervisor(store: Arc<StateStore>, controller_id: String) {
    let engine = Arc::new(Mutex::new(ProxyEngine::new(
        controller_id,
        Vec::new(),
        200_000,
    )));
    {
        let e = engine.clone();
        let _ = std::thread::Builder::new()
            .name("proxy-ra-sender".into())
            .spawn(move || ra_sender(e));
    }
    let mut spawned: HashSet<String> = HashSet::new();
    let mut last_seq = u64::MAX;
    loop {
        let seq = store.client_mutation_seq();
        if seq != last_seq {
            engine.lock().unwrap().sync_from_store(&store);
            last_seq = seq;
        }
        if let Ok(entries) = std::fs::read_dir("/sys/class/net/br100/brif") {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.is_empty() || !spawned.insert(name.clone()) {
                    continue;
                }
                let store = store.clone();
                let engine = engine.clone();
                let _ = std::thread::Builder::new()
                    .name(format!("proxy-{name}"))
                    .spawn(move || worker(store, name, engine));
            }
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
                1 => frame[off] as u32,
                2 => u16::from_be_bytes([frame[off], frame[off + 1]]) as u32,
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
        // 802.1Q tagged ARP.
        let mut tagged = vec![0u8; 64];
        tagged[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        tagged[16..18].copy_from_slice(&0x0806u16.to_be_bytes());
        assert!(accepted(&tagged));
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
    }

    #[test]
    fn vlan_tag_is_extracted_from_8021q_frames() {
        let mut f = vec![0u8; 18];
        f[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        f[14..16].copy_from_slice(&0x0064u16.to_be_bytes());
        assert_eq!(vlan_from_frame(&f), 100);
        let untagged = vec![0u8; 18];
        assert_eq!(vlan_from_frame(&untagged), 0);
        assert_eq!(vlan_from_frame(&[0u8; 10]), 0);
    }
}

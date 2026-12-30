//! Local integration tests for the controller proxy slow path.
//!
//! These tests simulate a fake wired router and fake wireless clients using
//! real Ethernet/IPv4/IPv6/ICMPv6/DHCP frames. They exercise the same packet
//! handlers used by the `AF_PACKET` workers, including ownership gating,
//! DHCPv4/DHCPv6 relay, exact-copy RA relay with `OtherConfig`, peer RA cache
//! sync, roaming, controller uplink failure, and AP tunnel/BFD failure.
//!
//! Protocol references: RFC 826 (ARP), RFC 4861 §4.1-§4.4/§7.2.8 (ND/RA/
//! Proxy NA), RFC 6106 §5.1 (RDNSS), RFC 2131/2132/3046/8925 (`DHCPv4`/
//! option 82/option 108), RFC 8415 §8/§9/§21.18 (DHCPv6/Interface-ID), and
//! RFC 6762/6763 (mDNS/DNS-SD).

use crate::proxy::ProxyEngine;
use crate::proxy_io::{emit_ownership_announcements, handle_tunnel_frame, handle_wired_frame, solicit_missing_vlans, ProxyShared};
use crate::{StateKey, StateStore};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub(crate) struct Sim {
    store: Arc<StateStore>,
    engine: Arc<Mutex<ProxyEngine>>,
    shared: Arc<Mutex<ProxyShared>>,
    now: u64,
}

impl Sim {
    pub(crate) fn new(
        local: &str,
        controllers: &[&str],
        wired: &[(u16, &str)],
        store: Arc<StateStore>,
    ) -> Self {
        let mut map = HashMap::new();
        for (vlan, port) in wired {
            map.insert(*vlan, (*port).to_string());
        }
        let mut shared = ProxyShared::new_sim(map);
        shared.store = Some(store.clone());
        let shared = Arc::new(Mutex::new(shared));
        let engine = Arc::new(Mutex::new(ProxyEngine::new(
            local,
            controllers.iter().map(|s| (*s).to_string()).collect(),
            1000,
        )));
        let mut sim = Self { store, engine, shared, now: crate::now_ms() };
        sim.sync();
        sim
    }

    fn sync(&mut self) {
        self.engine.lock().unwrap().sync_from_store(&self.store);
        let _ = emit_ownership_announcements(&self.engine, &self.shared);
    }

    pub(crate) fn clear(&mut self) -> Vec<(String, Vec<u8>)> {
        self.shared.lock().unwrap().take_captured()
    }

    pub(crate) fn client(&mut self, iface: &str, vlan: u16, frame: &[u8]) -> Vec<(String, Vec<u8>)> {
        let _ = self.clear();
        handle_tunnel_frame(iface, vlan, frame, self.now, &self.engine, &self.shared, false);
        self.clear()
    }

    pub(crate) fn router(&mut self, vlan: u16, frame: &[u8]) -> Vec<(String, Vec<u8>)> {
        let _ = self.clear();
        handle_wired_frame(vlan, frame, self.now, &self.engine, &self.shared);
        self.clear()
    }
}

pub(crate) fn set_store_base(store: &StateStore, controllers: &[&str]) {
    store.set_local(
        StateKey::UserField { client: "ha".into(), field: "controllers".into() },
        serde_json::json!(controllers),
        None,
    );
}

pub(crate) fn set_pair(store: &StateStore, ap: &str, pair: &[&str]) {
    store.set_local(
        StateKey::UserField { client: format!("ap:{ap}"), field: "pair".into() },
        serde_json::json!(pair),
        None,
    );
}

fn set_client(store: &StateStore, mac: &str, ap: &str, vlan: u16) {
    store.set_local(
        StateKey::UserField { client: mac.into(), field: "ap".into() },
        serde_json::json!(ap),
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac.into(), field: "vlan".into() },
        serde_json::json!(vlan),
        None,
    );
}

fn set_uplink(store: &StateStore, controller: &str, healthy: bool) {
    store.set_local(
        StateKey::UserField { client: format!("controller:{controller}"), field: "uplink".into() },
        serde_json::json!(healthy),
        None,
    );
}

fn set_bfd(store: &StateStore, ap: &str, controller: &str, healthy: bool) {
    store.set_local(
        StateKey::UserField {
            client: format!("ap:{ap}"),
            field: format!("bfd:{controller}"),
        },
        serde_json::json!(healthy),
        None,
    );
}

pub(crate) fn mac_bytes(mac: &str) -> [u8; 6] {
    let mut out = [0u8; 6];
    for (i, p) in mac.split(':').enumerate() {
        out[i] = u8::from_str_radix(p, 16).unwrap();
    }
    out
}

pub(crate) const DHCPV6_ALL_SERVERS_MAC: [u8; 6] = [0x33, 0x33, 0, 1, 0, 2];
pub(crate) const DHCPV6_ALL_SERVERS_IP: [u8; 16] = [
    0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2,
];
pub(crate) const DHCPV6_SERVER_LL: [u8; 16] = [
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
];
pub(crate) const DHCPV6_CONTROLLER_LL: [u8; 16] = [
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0,
];
pub(crate) const TEST_ROUTER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0xfe];

pub(crate) fn dhcpv4_frame(op: u8, msg_type: u8, client_mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut f = vec![0u8; 14 + 20 + 8 + 240 + 4];
    if op == 1 {
        f[0..6].copy_from_slice(&[0xff; 6]);
        f[6..12].copy_from_slice(&client_mac);
    } else {
        f[0..6].copy_from_slice(&[0xff; 6]);
        f[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xfe]);
    }
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut f[14..];
    ip[0] = 0x45;
    let total = 20 + 8 + 240 + 4;
    ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    if op == 1 {
        ip[12..16].copy_from_slice(&[0, 0, 0, 0]);
        ip[16..20].copy_from_slice(&[255, 255, 255, 255]);
    } else {
        ip[12..16].copy_from_slice(&[10, 0, 100, 1]);
        ip[16..20].copy_from_slice(&[255, 255, 255, 255]);
    }
    let udp = &mut ip[20..];
    if op == 1 {
        udp[0..2].copy_from_slice(&68u16.to_be_bytes());
        udp[2..4].copy_from_slice(&67u16.to_be_bytes());
    } else {
        udp[0..2].copy_from_slice(&67u16.to_be_bytes());
        udp[2..4].copy_from_slice(&68u16.to_be_bytes());
    }
    let udp_len = (8 + 240 + 4) as u16;
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    let bootp = &mut udp[8..];
    bootp[0] = op;
    bootp[1] = 1;
    bootp[2] = 6;
    bootp[4..8].copy_from_slice(&xid.to_be_bytes());
    bootp[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
    bootp[28..34].copy_from_slice(&client_mac);
    bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
    bootp[240..244].copy_from_slice(&[53, 1, msg_type, 255]);
    finish_ipv4(&mut f);
    f
}

pub(crate) fn dhcpv4_ack_frame(client_mac: [u8; 6], xid: u32, yiaddr: [u8; 4]) -> Vec<u8> {
    let mut f = dhcpv4_frame(2, 5, client_mac, xid);
    f[14 + 20 + 8 + 16..14 + 20 + 8 + 20].copy_from_slice(&yiaddr);
    finish_ipv4(&mut f);
    f
}

fn finish_ipv4(f: &mut [u8]) {
    let ip = &mut f[14..];
    let ihl = (ip[0] & 0x0f) as usize * 4;
    ip[10] = 0; ip[11] = 0;
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < ihl {
        sum += u32::from(u16::from_be_bytes([ip[i], ip[i + 1]]));
        i += 2;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

pub(crate) fn dhcpv6_frame(
    msg_type: u8,
    client_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 16],
    dst_mac: [u8; 6],
    dst_ip: [u8; 16],
    sport: u16,
    dport: u16,
) -> Vec<u8> {
    let mut duid = vec![0u8, 3, 0, 1];
    duid.extend_from_slice(&client_mac);
    let mut msg = vec![msg_type, 0x12, 0x34, 0x56];
    msg.extend_from_slice(&1u16.to_be_bytes()); // client-id option
    msg.extend_from_slice(&(duid.len() as u16).to_be_bytes());
    msg.extend_from_slice(&duid);
    let mut f = Vec::new();
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&0x86ddu16.to_be_bytes());
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&((8 + msg.len()) as u16).to_be_bytes());
    f.push(17);
    f.push(64);
    f.extend_from_slice(&src_ip);
    f.extend_from_slice(&dst_ip);
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&((8 + msg.len()) as u16).to_be_bytes());
    f.extend_from_slice(&[0, 0]); // checksum
    f.extend_from_slice(&msg);
    finish_udp6(&mut f);
    f
}

fn finish_udp6(f: &mut [u8]) {
    let ip = &mut f[14..];
    let src: [u8; 16] = ip[8..24].try_into().unwrap();
    let dst: [u8; 16] = ip[24..40].try_into().unwrap();
    let plen = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let udp = &mut ip[40..40 + plen];
    udp[6] = 0; udp[7] = 0;
    let csum = udp6_checksum(&src, &dst, udp);
    let csum = if csum == 0 { 0xffff } else { csum };
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
}

fn finish_icmpv6(f: &mut [u8]) {
    let ip = &mut f[14..];
    let src: [u8; 16] = ip[8..24].try_into().unwrap();
    let dst: [u8; 16] = ip[24..40].try_into().unwrap();
    let len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let icmp = &mut ip[40..40 + len];
    icmp[2] = 0; icmp[3] = 0;
    let csum = crate::ha::icmpv6_checksum(&src, &dst, icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
}

pub(crate) fn ra_frame(router_mac: [u8; 6], other_config: bool) -> Vec<u8> {
    let mut icmp = vec![0u8; 24];
    icmp[0] = 134;
    icmp[4] = 64;
    icmp[5] = if other_config { 0x40 } else { 0 };
    icmp[6..8].copy_from_slice(&1800u16.to_be_bytes());
    icmp[16..18].copy_from_slice(&[3, 1]); // 8-byte option, preserved verbatim
    icmp[18..24].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
    let mut f = Vec::new();
    f.extend_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
    f.extend_from_slice(&router_mac);
    f.extend_from_slice(&0x86ddu16.to_be_bytes());
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    f.push(58);
    f.push(255);
    f.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    f.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    f.extend_from_slice(&icmp);
    finish_icmpv6(&mut f);
    f
}

pub(crate) fn rs_frame(client_mac: [u8; 6], client_ll: [u8; 16]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&[0x33, 0x33, 0, 0, 0, 2]);
    f.extend_from_slice(&client_mac);
    f.extend_from_slice(&0x86ddu16.to_be_bytes());
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&8u16.to_be_bytes());
    f.push(58);
    f.push(255);
    f.extend_from_slice(&client_ll);
    f.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    f.extend_from_slice(&[133, 0, 0, 0, 0, 0, 0, 0]);
    finish_icmpv6(&mut f);
    f
}

pub(crate) fn client_ll(last: u8) -> [u8; 16] {
    [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]
}

fn udp6_checksum(src: &[u8; 16], dst: &[u8; 16], udp: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in [src.as_slice(), dst.as_slice()] {
        for w in chunk.chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
    }
    let len = udp.len() as u32;
    sum += (len >> 16) + (len & 0xffff) + 17;
    let mut i = 0;
    while i + 1 < udp.len() {
        sum += u32::from(u16::from_be_bytes([udp[i], udp[i + 1]]));
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(crate) fn set_client_ip(store: &StateStore, mac: &str, ap: &str, vlan: u16, ipv4: Option<&str>, ipv6: Option<&str>) {
    set_client(store, mac, ap, vlan);
    if let Some(v) = ipv4 {
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "ipv4".into() },
            serde_json::json!(v),
            None,
        );
    }
    if let Some(v) = ipv6 {
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "ipv6".into() },
            serde_json::json!(v),
            None,
        );
    }
}

fn arp_request(sender_mac: [u8; 6], sender_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
    let mut f = vec![0u8; 42];
    f[0..6].copy_from_slice(&[0xff; 6]);
    f[6..12].copy_from_slice(&sender_mac);
    f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    f[14..16].copy_from_slice(&1u16.to_be_bytes());
    f[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    f[18] = 6;
    f[19] = 4;
    f[20..22].copy_from_slice(&1u16.to_be_bytes());
    f[22..28].copy_from_slice(&sender_mac);
    f[28..32].copy_from_slice(&sender_ip);
    f[38..42].copy_from_slice(&target_ip);
    f
}

fn mdns_frame(src_mac: [u8; 6], dst_mac: [u8; 6], dport: u16) -> Vec<u8> {
    let mut f = vec![0u8; 14 + 20 + 8 + 12];
    f[0..6].copy_from_slice(&dst_mac);
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut f[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((20 + 8 + 12) as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&[10, 0, 100, 10]);
    ip[16..20].copy_from_slice(&[224, 0, 0, 251]);
    let udp = &mut ip[20..];
    udp[0..2].copy_from_slice(&dport.to_be_bytes());
    udp[2..4].copy_from_slice(&dport.to_be_bytes());
    udp[4..6].copy_from_slice(&((8 + 12) as u16).to_be_bytes());
    udp[8..].copy_from_slice(b"mdns-payload");
    f
}

pub(crate) fn ns_frame(src_mac: [u8; 6], src_ip: [u8; 16], target: [u8; 16]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&[0x33, 0x33, 0xff, target[13], target[14], target[15]]);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&0x86ddu16.to_be_bytes());
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&32u16.to_be_bytes());
    f.push(58);
    f.push(255);
    f.extend_from_slice(&src_ip);
    f.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, target[13], target[14], target[15]]);
    f.push(135);
    f.push(0);
    f.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    f.extend_from_slice(&target);
    f.extend_from_slice(&[1, 1]);
    f.extend_from_slice(&src_mac);
    finish_icmpv6(&mut f);
    f
}

fn one(caps: &[(String, Vec<u8>)], iface: &str) -> Vec<u8> {
    let matching: Vec<&(String, Vec<u8>)> = caps.iter().filter(|(i, _)| i == iface).collect();
    assert_eq!(matching.len(), 1, "expected exactly one frame on {iface}, got {caps:?}");
    matching[0].1.clone()
}

/// `one()` + assert the relayed `DHCPv4` request carries option 82 for
/// (circuit, remote). Returns the frame for further checks.
fn one82(caps: &[(String, Vec<u8>)], iface: &str, circuit: &str, remote: &str) -> Vec<u8> {
    let f = one(caps, iface);
    assert_option82(&f, circuit, remote);
    f
}

/// Assert a `DHCPv4` frame carries option 82 with the given circuit id
/// (sub-option 1) and remote id (sub-option 2).
fn assert_option82(frame: &[u8], circuit: &str, remote: &str) {
    let bootp = &frame[14 + 20 + 8..];
    let mut off = 240;
    loop {
        assert!(off < bootp.len(), "options unterminated");
        let code = bootp[off];
        assert!((code != 255), "no option 82 found");
        if code == 0 {
            off += 1;
            continue;
        }
        let len = bootp[off + 1] as usize;
        if code == 82 {
            let body = &bootp[off..off + 2 + len];
            assert_eq!(body[2], 1, "sub-option 1 = circuit id");
            let cl = body[3] as usize;
            assert_eq!(std::str::from_utf8(&body[4..4 + cl]).unwrap(), circuit);
            assert_eq!(&body[4 + cl..4 + cl + 2], &[2, remote.len() as u8]);
            assert_eq!(std::str::from_utf8(&body[6 + cl..]).unwrap(), remote);
            return;
        }
        off += 2 + len;
    }
}

/// Assert a `DHCPv6` frame carries Interface-ID (option 18) with `id`.
fn assert_option18(frame: &[u8], id: &str) {
    let payload = &frame[14 + 40 + 8..];
    let mut off = 4;
    loop {
        assert!(off + 4 <= payload.len(), "options unterminated");
        let code = u16::from_be_bytes([payload[off], payload[off + 1]]);
        let len = u16::from_be_bytes([payload[off + 2], payload[off + 3]]) as usize;
        if code == 18 {
            assert_eq!(std::str::from_utf8(&payload[off + 4..off + 4 + len]).unwrap(), id);
            return;
        }
        off += 4 + len;
    }
}

#[test]
fn fake_router_dhcpv4_proxy_success_and_failures() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    let mac1 = mac_bytes("02:00:00:00:00:01"); // hash owner controller0
    let mac2 = mac_bytes("02:00:00:00:00:02"); // hash owner controller1
    set_client(&store, "02:00:00:00:00:01", "ap1", 100);
    set_client(&store, "02:00:00:00:00:02", "ap1", 100);
    let mut sim = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store.clone());

    let discover = dhcpv4_frame(1, 1, mac1, 0x1122_3344);
    let relayed = one(&sim.client("tun100", 100, &discover), "router0");
    assert_eq!(&relayed[0..14], &discover[0..14], "Ethernet header preserved");
    assert_option82(&relayed, "ap1", "02:00:00:00:00:01");

    let offer = dhcpv4_frame(2, 2, mac1, 0x1122_3344);
    let caps = sim.router(100, &offer);
    let reply = one(&caps, "tun100");
    assert_eq!(&reply[0..6], &mac1, "offer must be unicast to client MAC");
    assert_eq!(reply[14 + 20 + 8], 2, "DHCP offer op must be BOOTREPLY");

    let request = dhcpv4_frame(1, 3, mac1, 0x1122_3344);
    let relayed_req = one(&sim.client("tun100", 100, &request), "router0");
    assert_option82(&relayed_req, "ap1", "02:00:00:00:00:01");
    let ack = dhcpv4_frame(2, 5, mac1, 0x1122_3344);
    assert_eq!(&one(&sim.router(100, &ack), "tun100")[0..6], &mac1);

    // Failure: client owned by controller1 must not be proxied by controller0.
    let discover2 = dhcpv4_frame(1, 1, mac2, 0x5566_7788);
    assert!(sim.client("tun100", 100, &discover2).is_empty(), "non-owner must not relay DHCP");

    // Failure: server reply with no pending client request is dropped.
    let unknown = dhcpv4_frame(2, 2, [0x02, 0, 0, 0, 0, 0x99], 0x99);
    assert!(sim.router(100, &unknown).is_empty());
}

#[test]
fn managed_dhcp_answers_tunnel_client_without_wired_relay() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    let mac = mac_bytes("02:00:00:00:00:01");
    set_client(&store, "02:00:00:00:00:01", "ap1", 100);
    store.set_local(
        StateKey::UserField { client: "vlan:100".into(), field: "config".into() },
        serde_json::json!({
            "routed_interface": {
                "dhcp": true,
                "subnet_ipv4": "10.0.100.0/24",
                "subnet_ipv6": null,
                "ipv6_only_preferred": null,
                "router_advertisements": false,
                "name_servers": ["10.0.0.53"]
            }
        }),
        None,
    );
    let mut sim = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store.clone());
    let discover = dhcpv4_frame(1, 1, mac, 0x5151_5151);
    let caps = sim.client("tun100", 100, &discover);
    let reply = one(&caps, "tun100");
    assert!(caps.iter().all(|(iface, _)| iface == "tun100"), "managed DHCP must not relay to wired: {caps:?}");
    assert_eq!(&reply[0..6], &mac);
    assert_eq!(&reply[6..12], &crate::tunnel_state::anycast_gateway_mac(100),
        "managed DHCP reply must use the shared anycast gateway MAC");
    let msg = crate::ha::parse_dhcpv4(&reply).expect("managed reply parses");
    assert_eq!(msg.msg_type, Some(2));
    assert_eq!(msg.yiaddr, [10, 0, 100, 5]);
    let stored = store.get(
        &StateKey::UserField { client: "dhcp4:100".into(), field: "10.0.100.5".into() },
        sim.now,
    ).expect("managed offer recorded in replicated state");
    assert_eq!(stored["mac"], "02:00:00:00:00:01");
}

#[test]
fn dhcp_relay_exchanges_with_fake_external_server() {
    use std::net::UdpSocket;
    use std::time::Duration;

    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    let mac = mac_bytes("02:00:00:00:00:01");
    set_client(&store, "02:00:00:00:00:01", "ap1", 100);
    store.set_local(
        StateKey::UserField { client: "vlan:100".into(), field: "config".into() },
        serde_json::json!({
            "routed_interface": {
                "dhcp": true,
                "subnet_ipv4": "10.0.100.0/24",
                "subnet_ipv6": null,
                "ipv6_only_preferred": null,
                "dhcp_relay": ["127.0.0.1"],
                "router_advertisements": false,
                "name_servers": ["10.0.0.53"]
            }
        }),
        None,
    );

    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let server_port = server.local_addr().unwrap().port();
    let server_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        for (want_type, reply_type) in [(1u8, 2u8), (3u8, 5u8)] {
            let (n, peer) = server.recv_from(&mut buf).expect("relay request");
            let p = &buf[..n];
            assert!(p.len() >= 244 && p[236..240] == [99, 130, 83, 99]);
            assert_eq!(p[0], 1);
            assert_eq!(p[3], 1, "relay hops incremented");
            assert_eq!(&p[24..28], &[10, 0, 100, 2], "giaddr set to controller internal address");
            let mut off = 240usize;
            let mut msg_type = None;
            let mut has_82 = false;
            while off < p.len() {
                let code = p[off];
                if code == 255 { break; }
                if code == 0 { off += 1; continue; }
                let len = p[off + 1] as usize;
                if code == 53 && len == 1 { msg_type = Some(p[off + 2]); }
                if code == 82 { has_82 = true; }
                off += 2 + len;
            }
            assert_eq!(msg_type, Some(want_type));
            assert!(has_82, "option 82 preserved toward relay server");
            let xid = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
            let mut chaddr = [0u8; 6];
            chaddr.copy_from_slice(&p[28..34]);
            let mut reply = vec![0u8; 244];
            reply[0] = 2;
            reply[1] = 1;
            reply[2] = 6;
            reply[4..8].copy_from_slice(&xid.to_be_bytes());
            reply[16..20].copy_from_slice(&[10, 0, 100, 5]);
            reply[24..28].copy_from_slice(&[10, 0, 100, 2]);
            reply[28..34].copy_from_slice(&chaddr);
            reply[236..240].copy_from_slice(&[99, 130, 83, 99]);
            reply[240..244].copy_from_slice(&[53, 1, reply_type, 255]);
            server.send_to(&reply, peer).unwrap();
        }
    });

    let mut sim = Sim::new("controller0", &["controller0", "controller1"], &[], store.clone());
    let relay_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    relay_sock.set_nonblocking(true).unwrap();
    {
        let mut sh = sim.shared.lock().unwrap();
        sh.relay_socket = Some(relay_sock.clone());
        sh.relay_port = server_port;
    }
    {
        let sh = sim.shared.clone();
        let st = store.clone();
        std::thread::spawn(move || crate::proxy_io::relay_receiver(relay_sock, sh, st));
    }
    let wait_reply = |sim: &mut Sim| -> Vec<(String, Vec<u8>)> {
        for _ in 0..200 {
            let caps = sim.clear();
            if !caps.is_empty() { return caps; }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("timed out waiting for relayed DHCP reply");
    };

    let mut caps = sim.client("tun100", 100, &dhcpv4_frame(1, 1, mac, 0x7777_0001));
    if caps.is_empty() { caps = wait_reply(&mut sim); }
    let offer = one(&caps, "tun100");
    let msg = crate::ha::parse_dhcpv4(&offer).expect("offer parses");
    assert_eq!(msg.msg_type, Some(2));
    assert_eq!(msg.yiaddr, [10, 0, 100, 5]);
    assert_eq!(&offer[0..6], &mac);

    let mut caps = sim.client("tun100", 100, &dhcpv4_frame(1, 3, mac, 0x7777_0001));
    if caps.is_empty() { caps = wait_reply(&mut sim); }
    let ack = one(&caps, "tun100");
    let msg = crate::ha::parse_dhcpv4(&ack).expect("ack parses");
    assert_eq!(msg.msg_type, Some(5));
    assert_eq!(msg.yiaddr, [10, 0, 100, 5]);
    server_thread.join().unwrap();
}

#[test]
fn client_dhcp_and_rs_timings_are_recorded_and_aggregated() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    let mac = mac_bytes("02:00:00:00:00:01");
    let mac_s = "02:00:00:00:00:01";
    set_client(&store, mac_s, "ap1", 100);
    let base = crate::now_ms();
    store.set_local(
        StateKey::UserField { client: mac_s.into(), field: "assoc_at".into() },
        serde_json::json!(base),
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac_s.into(), field: "last_seen".into() },
        serde_json::json!(base),
        None,
    );
    let mut sim = Sim::new(
        "controller0",
        &["controller0", "controller1"],
        &[(100, "router0")],
        store.clone(),
    );
    let ll = client_ll(1);
    let router_mac = [0x02, 0, 0, 0, 0, 0xfe];

    // First RS before any RA is cached: start timestamp recorded, no RA yet.
    sim.now = base + 100;
    assert!(sim.client("tun100", 100, &rs_frame(mac, ll)).is_empty());
    // Router advertises, then the client's next RS gets an exact RA copy.
    sim.now = base + 300;
    let _ = sim.router(100, &ra_frame(router_mac, true));
    let _ = sim.client("tun100", 100, &rs_frame(mac, ll));

    // DHCPv4 Discover -> Offer -> Request (retry) -> ACK.
    sim.now = base + 400;
    let _ = sim.client("tun100", 100, &dhcpv4_frame(1, 1, mac, 0x4242));
    sim.now = base + 500;
    let _ = sim.router(100, &dhcpv4_frame(2, 2, mac, 0x4242));
    sim.now = base + 600;
    let _ = sim.client("tun100", 100, &dhcpv4_frame(1, 3, mac, 0x4242));
    sim.now = base + 610;
    let _ = sim.client("tun100", 100, &dhcpv4_frame(1, 3, mac, 0x4242));
    sim.now = base + 650;
    let mut ack = dhcpv4_frame(2, 5, mac, 0x4242);
    ack[14 + 20 + 8 + 16..14 + 20 + 8 + 20].copy_from_slice(&[10, 0, 100, 50]);
    let _ = sim.router(100, &ack);

    // DHCPv6 Solicit -> Advertise -> Request -> Reply.
    let ff_all_dhcp = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 2];
    let server_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let ctl_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0];
    sim.now = base + 700;
    let _ = sim.client(
        "tun100",
        100,
        &dhcpv6_frame(1, mac, mac, ll, [0x33, 0x33, 0, 1, 0, 2], ff_all_dhcp, 546, 547),
    );
    sim.now = base + 800;
    let _ = sim.router(
        100,
        &dhcpv6_frame(2, mac, router_mac, server_ll, [0x02, 0, 0, 0, 0, 0xc0], ctl_ll, 547, 546),
    );
    sim.now = base + 900;
    let _ = sim.client(
        "tun100",
        100,
        &dhcpv6_frame(3, mac, mac, ll, [0x33, 0x33, 0, 1, 0, 2], ff_all_dhcp, 546, 547),
    );
    sim.now = base + 950;
    let _ = sim.router(
        100,
        &dhcpv6_frame(7, mac, router_mac, server_ll, [0x02, 0, 0, 0, 0, 0xc0], ctl_ll, 547, 546),
    );

    let rows = crate::users::build_users(&store, base + 2_000);
    let row = rows.iter().find(|r| r.mac == mac_s).expect("client row");
    assert_eq!(row.assoc_ms, Some(base));
    assert_eq!(row.rs_ms, Some(base + 100));
    assert_eq!(row.ra_ms, Some(base + 300));
    assert_eq!(row.rs_count, Some(2));
    assert_eq!(row.rs_delay_ms, Some(100));
    assert_eq!(row.ra_delay_ms, Some(300));
    assert_eq!(row.rs_to_ra_ms, Some(200));
    assert_eq!(row.dhcpv4_start_ms, Some(base + 400));
    assert_eq!(row.dhcpv4_offer_ms, Some(base + 500));
    assert_eq!(row.dhcpv4_ack_ms, Some(base + 650));
    assert_eq!(row.dhcpv4_requests, Some(3));
    assert_eq!(row.dhcpv4_start_delay_ms, Some(400));
    assert_eq!(row.dhcpv4_done_delay_ms, Some(650));
    assert_eq!(row.dhcpv4_handshake_ms, Some(250));
    assert_eq!(row.ipv4.as_deref(), Some("10.0.100.50"));
    assert_eq!(row.ipv4_ms, Some(650));
    assert_eq!(row.dhcpv6_start_ms, Some(base + 700));
    assert_eq!(row.dhcpv6_adv_ms, Some(base + 800));
    assert_eq!(row.dhcpv6_reply_ms, Some(base + 950));
    assert_eq!(row.dhcpv6_requests, Some(2));
    assert_eq!(row.dhcpv6_start_delay_ms, Some(700));
    assert_eq!(row.dhcpv6_done_delay_ms, Some(950));
    assert_eq!(row.dhcpv6_handshake_ms, Some(250));
    assert!(row.trouble.contains(&"dhcpv4_retries".to_string()), "{:?}", row.trouble);

    // Neither another exchange nor a repeated RS can change a completed
    // phase, even inside the initial observation window.
    sim.now = base + 1_100;
    let _ = sim.client("tun100", 100, &rs_frame(mac, ll));
    let _ = sim.client("tun100", 100, &dhcpv4_frame(1, 1, mac, 0x4343));
    let _ = sim.router(100, &dhcpv4_frame(2, 6, mac, 0x4343));
    let row = &crate::users::build_users(&store, sim.now)[0];
    assert_eq!(row.rs_count, Some(2));
    assert_eq!(row.dhcpv4_requests, Some(3));
    assert_eq!(row.dhcpv4_nak_ms, None);
    assert_eq!(row.dhcpv4_handshake_ms, Some(250));

    // The next association may reuse a lease or perform a fresh exchange.
    // Previous completions must not freeze the counters or the new reply.
    let roam = base + 2_000;
    crate::users::record_association(&store, mac_s, "ap1", roam, None, None);
    sim.now = roam + 10;
    let mut renew = dhcpv4_frame(1, 3, mac, 0x4444);
    renew[14 + 20 + 8 + 12..14 + 20 + 8 + 16].copy_from_slice(&[10, 0, 100, 50]);
    let _ = sim.client("tun100", 100, &renew);
    let mut renew_ack = dhcpv4_frame(2, 5, mac, 0x4444);
    renew_ack[14 + 20 + 8 + 16..14 + 20 + 8 + 20].copy_from_slice(&[10, 0, 100, 50]);
    let _ = sim.router(100, &renew_ack);
    let _ = sim.client("tun100", 100,
        &dhcpv6_frame(5, mac, mac, ll, [0x33, 0x33, 0, 1, 0, 2], ff_all_dhcp, 546, 547));
    sim.now = roam + 50;
    let _ = sim.client("tun100", 100, &dhcpv4_frame(1, 3, mac, 0x4545));
    let _ = sim.router(100, &renew_ack);
    let row = &crate::users::build_users(&store, sim.now)[0];
    assert_eq!(row.dhcpv4_start_delay_ms, Some(50));
    assert_eq!(row.dhcpv4_requests, Some(1));
    assert_eq!(row.dhcpv4_ack_ms, None);
    assert_eq!(row.first_ipv4_ms, Some(base + 650));
    assert_eq!(row.ipv4_ms, None);
    assert_eq!(row.dhcpv6_start_ms, None);
    sim.now = roam + 80;
    let _ = sim.router(100, &dhcpv4_frame(2, 5, mac, 0x4545));
    let row = &crate::users::build_users(&store, sim.now)[0];
    assert_eq!(row.dhcpv4_handshake_ms, Some(30));
    assert_eq!(row.dhcpv4_done_delay_ms, Some(80));
}

#[test]
fn invalid_dhcp_and_nd_checksums_do_not_set_join_timing() {
    let store = Arc::new(StateStore::new("controller0"));
    let client = "02:00:00:00:00:01";
    let mac = mac_bytes(client);
    set_client(&store, client, "ap1", 100);
    let base = crate::now_ms();
    crate::users::record_association(&store, client, "ap1", base, None, None);
    let mut sim = Sim::new("controller0", &["controller0"], &[(100, "router0")], store.clone());
    sim.now = base + 100;
    let mut bad4 = dhcpv4_frame(1, 1, mac, 0x6161);
    bad4[14 + 10] ^= 1;
    let _ = sim.client("tun100", 100, &bad4);
    let mut bad6 = dhcpv6_frame(
        1, mac, mac, client_ll(1), [0x33, 0x33, 0, 1, 0, 2],
        [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], 546, 547,
    );
    bad6[14 + 40 + 6] ^= 1;
    let _ = sim.client("tun100", 100, &bad6);
    let mut bad_rs = rs_frame(mac, client_ll(1));
    bad_rs[14 + 40 + 2] ^= 1;
    let _ = sim.client("tun100", 100, &bad_rs);
    let target = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut bad_ns = ns_frame(mac, client_ll(1), target);
    bad_ns[14 + 40 + 2] ^= 1;
    let _ = sim.client("tun100", 100, &bad_ns);
    for field in [
        "dhcpv4_start", "dhcpv4_requests", "dhcpv6_start", "dhcpv6_requests",
        "rs", "rs_count", "first_arp_at", "first_nd_at",
    ] {
        assert_eq!(
            store.get(&StateKey::UserField { client: client.into(), field: field.into() }, sim.now),
            None,
            "{field}",
        );
    }
    let _ = sim.client("tun100", 100, &rs_frame(mac, client_ll(1)));
    let _ = sim.client("tun100", 100, &ns_frame(mac, client_ll(1), target));
    let row = &crate::users::build_users(&store, sim.now)[0];
    assert_eq!(row.rs_delay_ms, Some(100));
    assert_eq!(row.first_nd_ms, Some(base + 100));
}

#[test]
fn first_arp_and_nd_are_recorded_once_per_association() {
    let store = Arc::new(StateStore::new("controller0"));
    let client = "02:00:00:00:00:01";
    let mac = mac_bytes(client);
    set_client(&store, client, "ap1", 100);
    let base = crate::now_ms();
    crate::users::record_association(&store, client, "ap1", base, None, None);
    let mut sim = Sim::new("controller0", &["controller0"], &[(100, "router0")], store.clone());
    sim.now = base + 100;
    let _ = sim.client("tun100", 100, &arp_request(mac, [10, 0, 100, 50], [10, 0, 100, 1]));
    let row = &crate::users::build_users(&store, sim.now)[0];
    assert_eq!(row.first_arp_ms, Some(base + 100));
    sim.now = base + 200;
    let _ = sim.client("tun100", 100, &arp_request(mac, [10, 0, 100, 51], [10, 0, 100, 1]));
    let row = &crate::users::build_users(&store, sim.now)[0];
    assert_eq!(row.first_arp_ms, Some(base + 100));
    let target = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    sim.now = base + 300;
    let _ = sim.client("tun100", 100, &ns_frame(mac, client_ll(1), target));
    let row = &crate::users::build_users(&store, sim.now)[0];
    assert_eq!(row.first_nd_ms, Some(base + 300));
    sim.now = base + 400;
    let _ = sim.client("tun100", 100, &ns_frame(mac, client_ll(1), target));
    let row = &crate::users::build_users(&store, sim.now)[0];
    assert_eq!(row.first_nd_ms, Some(base + 300));
    crate::users::record_association(&store, client, "ap1", base + 1_000, None, None);
    let row = &crate::users::build_users(&store, base + 1_000)[0];
    assert_eq!(row.first_arp_ms, None);
    assert_eq!(row.first_nd_ms, None);
}

#[test]
fn late_first_observation_updates_addresses_but_not_join_timing() {
    let store = Arc::new(StateStore::new("controller0"));
    let client = "02:00:00:00:00:01";
    let mac = mac_bytes(client);
    set_client(&store, client, "ap1", 100);
    let base = crate::now_ms();
    crate::users::record_association(&store, client, "ap1", base, None, None);
    let mut sim = Sim::new("controller0", &["controller0"], &[(100, "router0")], store.clone());
    sim.now = base + 131_766;
    let _ = sim.client("tun100", 100, &rs_frame(mac, client_ll(1)));
    sim.now = base + 911_285;
    let _ = sim.client("tun100", 100, &dhcpv4_frame(1, 1, mac, 0x4242));
    let _ = sim.router(100, &dhcpv4_frame(2, 2, mac, 0x4242));
    sim.now += 99;
    let mut ack = dhcpv4_frame(2, 5, mac, 0x4242);
    ack[14 + 20 + 8 + 16..14 + 20 + 8 + 20].copy_from_slice(&[10, 0, 100, 50]);
    let _ = sim.router(100, &ack);
    for field in ["rs", "rs_count", "dhcpv4_start", "dhcpv4_requests", "dhcpv4_offer", "dhcpv4_ack"] {
        assert_eq!(store.get(&StateKey::UserField { client: client.into(), field: field.into() }, sim.now),
            None, "{field}");
    }
    let row = &crate::users::build_users(&store, crate::now_ms())[0];
    assert_eq!(row.ipv4.as_deref(), Some("10.0.100.50"));
    assert_eq!(row.dhcpv4_handshake_ms, None);
    assert_eq!(row.ipv4_ms, None);
}

#[test]
fn client_fingerprint_is_recorded_from_existing_proxy_frames() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    let mac = mac_bytes("02:00:00:00:00:01");
    let mac_s = "02:00:00:00:00:01";
    set_client(&store, mac_s, "ap1", 100);
    let mut sim = Sim::new(
        "controller0",
        &["controller0", "controller1"],
        &[(100, "router0")],
        store.clone(),
    );
    let mut discover = dhcpv4_frame(1, 1, mac, 0x7777);
    discover.truncate(14 + 20 + 8 + 240);
    discover.extend_from_slice(&[53, 1, 1, 55, 5, 1, 3, 6, 15, 51, 60, 15]);
    discover.extend_from_slice(b"android-dhcp-14");
    discover.push(255);
    let new_ip_len = (discover.len() - 14) as u16;
    discover[14 + 2..14 + 4].copy_from_slice(&new_ip_len.to_be_bytes());
    let new_udp_len = (discover.len() - 14 - 20) as u16;
    discover[14 + 20 + 4..14 + 20 + 6].copy_from_slice(&new_udp_len.to_be_bytes());
    finish_ipv4(&mut discover);
    let _ = sim.client("tun100", 100, &discover);
    let fp = store.get(
        &StateKey::UserField { client: mac_s.into(), field: "dhcp_fingerprint".into() },
        crate::now_ms(),
    ).expect("dhcp fingerprint recorded");
    assert_eq!(fp["vendor_class"], "android-dhcp-14");
    assert_eq!(fp["option55"], serde_json::json!([1, 3, 6, 15, 51]));
    let rows = crate::users::build_users(&store, crate::now_ms());
    let row = rows.iter().find(|r| r.mac == mac_s).expect("client row");
    assert_eq!(row.device_type.as_deref(), Some("phone"), "{:?}", row.device_evidence);
    let raw = row.fingerprints.dhcpv4.as_ref().expect("raw dhcpv4 fingerprint exposed");
    assert_eq!(raw["vendor_class"], "android-dhcp-14");
    assert_eq!(raw["option55"], serde_json::json!([1, 3, 6, 15, 51]));
    assert_eq!(row.fingerprints.mac_randomized, Some(true));
}

#[test]
fn client_dhcp_no_lease_is_flagged() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    let mac = mac_bytes("02:00:00:00:00:01");
    let mac_s = "02:00:00:00:00:01";
    set_client(&store, mac_s, "ap1", 100);
    let base = crate::now_ms();
    store.set_local(
        StateKey::UserField { client: mac_s.into(), field: "assoc_at".into() },
        serde_json::json!(base),
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac_s.into(), field: "last_seen".into() },
        serde_json::json!(base),
        None,
    );
    let mut sim = Sim::new(
        "controller0",
        &["controller0", "controller1"],
        &[(100, "router0")],
        store.clone(),
    );
    let ll = client_ll(1);
    let router_mac = [0x02, 0, 0, 0, 0, 0xfe];
    let server_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let ctl_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0];
    let ff_all_dhcp = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 2];

    // DHCPv4: Discover -> NAK (server has no lease to offer).
    sim.now = base + 100;
    let _ = sim.client("tun100", 100, &dhcpv4_frame(1, 1, mac, 0x5151));
    sim.now = base + 200;
    let _ = sim.router(100, &dhcpv4_frame(2, 6, mac, 0x5151));

    // DHCPv6: Solicit -> Reply carrying Status Code NoAddrsAvail.
    sim.now = base + 300;
    let _ = sim.client(
        "tun100",
        100,
        &dhcpv6_frame(1, mac, mac, ll, [0x33, 0x33, 0, 1, 0, 2], ff_all_dhcp, 546, 547),
    );
    sim.now = base + 400;
    let mut rep = dhcpv6_frame(
        7,
        mac,
        router_mac,
        server_ll,
        [0x02, 0, 0, 0, 0, 0xc0],
        ctl_ll,
        547,
        546,
    );
    let extra = [0u8, 13, 0, 2, 0, 2];
    let old_len = rep.len();
    rep.extend_from_slice(&extra);
    let new_len = (old_len - 14 - 40 + extra.len()) as u16;
    rep[14 + 4..14 + 6].copy_from_slice(&new_len.to_be_bytes());
    rep[14 + 40 + 4..14 + 40 + 6].copy_from_slice(&new_len.to_be_bytes());
    finish_udp6(&mut rep);
    let _ = sim.router(100, &rep);

    let rows = crate::users::build_users(&store, base + 20_000);
    let row = rows.iter().find(|r| r.mac == mac_s).expect("client row");
    assert_eq!(row.dhcpv4_nak_ms, Some(base + 200));
    assert_eq!(row.dhcpv6_nolease_ms, Some(base + 400));
    assert!(row.trouble.contains(&"dhcpv4_no_lease".to_string()), "{:?}", row.trouble);
    assert!(row.trouble.contains(&"dhcpv6_no_lease".to_string()), "{:?}", row.trouble);
    assert!(!row.trouble.contains(&"dhcpv4_timeout".to_string()), "{:?}", row.trouble);
    assert!(!row.trouble.contains(&"dhcpv6_timeout".to_string()), "{:?}", row.trouble);

    // An INIT-REBOOT NAK can be followed by a successful fresh exchange.
    // Preserve the initial failure and show that the client recovered.
    sim.now = base + 500;
    let _ = sim.client("tun100", 100, &dhcpv4_frame(1, 3, mac, 0x5252));
    let _ = sim.router(100, &dhcpv4_frame(2, 5, mac, 0x5252));
    let _ = sim.client("tun100", 100,
        &dhcpv6_frame(3, mac, mac, ll, [0x33, 0x33, 0, 1, 0, 2], ff_all_dhcp, 546, 547));
    let _ = sim.router(100,
        &dhcpv6_frame(7, mac, router_mac, server_ll, [0x02, 0, 0, 0, 0, 0xc0], ctl_ll, 547, 546));
    let row = &crate::users::build_users(&store, sim.now)[0];
    assert_eq!(row.dhcpv4_nak_ms, Some(base + 200));
    assert_eq!(row.dhcpv6_nolease_ms, Some(base + 400));
    assert_eq!(row.dhcpv4_done_delay_ms, Some(500));
    assert_eq!(row.dhcpv6_done_delay_ms, Some(500));
    assert!(!row.trouble.iter().any(|f| f.ends_with("_no_lease")));
}

#[test]
fn fake_router_ra_otherconfig_and_dhcpv6_success_and_failures() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    let mac1 = mac_bytes("02:00:00:00:00:01");
    let mac2 = mac_bytes("02:00:00:00:00:02");
    set_client(&store, "02:00:00:00:00:01", "ap1", 100);
    set_client(&store, "02:00:00:00:00:02", "ap1", 100);
    let mut sim = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store.clone());

    let router_mac = [0x02, 0, 0, 0, 0, 0xfe];
    let ll1 = client_ll(1);
    let rs = rs_frame(mac1, ll1);

    // Failure: RS before any genuine RA is cached gets no RA (no synthetic RA).
    assert!(sim.client("tun100", 100, &rs).is_empty());

    // Fake router advertises prefix + OtherConfig; proxy caches exact RA.
    let ra = ra_frame(router_mac, true);
    assert!(sim.router(100, &ra).is_empty(), "RA snooping must not broadcast");
    let caps = sim.client("tun100", 100, &rs);
    let ra_reply = one(&caps, "tun100");
    assert_eq!(&ra_reply[0..6], &mac1);
    assert_eq!(&ra_reply[6..12], &router_mac);
    assert_eq!(&ra_reply[14..], &ra[14..], "RA payload/options must be byte-exact");
    assert_ne!(ra_reply[14 + 40 + 5] & 0x40, 0, "OtherConfig flag must be preserved");
    assert_eq!(ra_reply.len(), 14 + (ra.len() - 14), "no MTU/RA synthesis");

    // DHCPv6 Solicit -> wired router, Advertise -> unicast client link-local.
    let ff_all_dhcp = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 2];
    let sol = dhcpv6_frame(
        1,
        mac1,
        mac1,
        ll1,
        [0x33, 0x33, 0, 1, 0, 2],
        ff_all_dhcp,
        546,
        547,
    );
    let relayed_sol = one(&sim.client("tun100", 100, &sol), "router0");
    assert_eq!(&relayed_sol[0..14], &sol[0..14], "Ethernet header preserved");
    assert_eq!(
        &relayed_sol[14 + 40 + 8..14 + 40 + 8 + 4],
        &sol[14 + 40 + 8..14 + 40 + 8 + 4],
        "msg type + xid identical"
    );
    assert_option18(&relayed_sol, "ap1");

    let server_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let ctl_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0];
    let adv = dhcpv6_frame(
        2,
        mac1,
        router_mac,
        server_ll,
        [0x02, 0, 0, 0, 0, 0xc0],
        ctl_ll,
        547,
        546,
    );
    let caps = sim.router(100, &adv);
    let reply = one(&caps, "tun100");
    assert_eq!(&reply[0..6], &mac1, "DHCPv6 reply must be unicast to client");
    assert_eq!(&reply[14 + 24..14 + 40], &ll1, "dest IPv6 must be client link-local");
    let udp = &reply[14 + 40..];
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    let mut zero = udp[..udp_len].to_vec();
    zero[6] = 0;
    zero[7] = 0;
    assert_eq!(
        u16::from_be_bytes([udp[6], udp[7]]),
        udp6_checksum(&server_ll, &ll1, &zero),
        "DHCPv6 UDP checksum must be valid after dest rewrite"
    );

    // OtherConfig/stateless DHCPv6: Information-Request (type 11) is relayed
    // to the router and the DNS-bearing Reply (type 7) is unicast back.
    let info_req = dhcpv6_frame(11, mac1, mac1, ll1, [0x33, 0x33, 0, 1, 0, 2], ff_all_dhcp, 546, 547);
    let relayed_info = one(&sim.client("tun100", 100, &info_req), "router0");
    assert_eq!(
        &relayed_info[14 + 40 + 8..14 + 40 + 8 + 4],
        &info_req[14 + 40 + 8..14 + 40 + 8 + 4],
        "msg type + xid identical"
    );
    assert_option18(&relayed_info, "ap1");
    let reply6 = dhcpv6_frame(7, mac1, router_mac, server_ll, [0x02, 0, 0, 0, 0, 0xc0], ctl_ll, 547, 546);
    let caps = sim.router(100, &reply6);
    let r = one(&caps, "tun100");
    assert_eq!(&r[0..6], &mac1);
    assert_eq!(&r[14 + 24..14 + 40], &ll1);
    assert_eq!(r[14 + 40 + 8], 7, "DHCPv6 Reply must be relayed with payload intact");

    // Failure: non-owner controller0 must not relay DHCPv6 or RA for mac2.
    let sol2 = dhcpv6_frame(1, mac2, mac2, ll1, [0x33, 0x33, 0, 1, 0, 2], ff_all_dhcp, 546, 547);
    assert!(sim.client("tun100", 100, &sol2).is_empty());
    // Failure: server reply with no pending request is dropped.
    let unknown_adv = dhcpv6_frame(
        2,
        [0x02, 0, 0, 0, 0, 0x99],
        router_mac,
        server_ll,
        [0x02, 0, 0, 0, 0, 0xc0],
        ctl_ll,
        547,
        546,
    );
    assert!(sim.router(100, &unknown_adv).is_empty());
}

#[test]
fn fake_router_relays_all_cached_real_routers_exactly() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    let mac = mac_bytes("02:00:00:00:00:01");
    set_client(&store, "02:00:00:00:00:01", "ap1", 100);
    let mut sim = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store.clone());
    let r1_mac = [0x02, 0, 0, 0, 0, 0xfe];
    let r2_mac = [0x02, 0, 0, 0, 0, 0xfd];
    let ra1 = ra_frame(r1_mac, true);
    let mut ra2 = ra1.clone();
    ra2[6..12].copy_from_slice(&r2_mac);
    ra2[14 + 8 + 15] = 0x02; // second router link-local source
    finish_icmpv6(&mut ra2);
    assert!(sim.router(100, &ra1).is_empty());
    assert!(sim.router(100, &ra2).is_empty());
    let rs = rs_frame(mac, client_ll(1));
    let caps = sim.client("tun100", 100, &rs);
    let ras: Vec<&Vec<u8>> = caps.iter().filter(|(i, _)| i == "tun100").map(|(_, f)| f).collect();
    assert_eq!(ras.len(), 2, "RS must receive one exact copy per cached real router");
    for f in &ras {
        assert_eq!(&f[0..6], &mac);
        let src = &f[6..12];
        assert!(src == r1_mac || src == r2_mac);
        if src == r1_mac {
            assert_eq!(&f[14..], &ra1[14..]);
        } else {
            assert_eq!(&f[14..], &ra2[14..]);
        }
    }
    // Timer relay also delivers both routers' exact copies.
    sim.engine.lock().unwrap().schedule_ra_for_client(mac, 100, sim.now);
    let due = sim.engine.lock().unwrap().poll_ra(sim.now + 1000);
    assert_eq!(due.len(), 2);
    assert_ne!(due[0].2, due[1].2);
}

#[test]
fn fake_roaming_failover_uplink_and_tunnel_down() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    set_pair(&store, "ap2", &["controller1", "controller0"]);
    set_client(&store, "02:00:00:00:00:01", "ap1", 100); // owner controller0 on ap1
    set_uplink(&store, "controller0", true);
    set_uplink(&store, "controller1", true);
    let mut c0 = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store.clone());
    let mut c1 = Sim::new("controller1", &["controller0", "controller1"], &[(100, "router0")], store.clone());

    let mac1 = mac_bytes("02:00:00:00:00:01");
    let ll1 = client_ll(1);
    let router_mac = [0x02, 0, 0, 0, 0, 0xfe];
    let ra = ra_frame(router_mac, true);
    let _ = c0.router(100, &ra);
    c1.sync(); // RA cache synchronized from state (peer sync)
    let rs = rs_frame(mac1, ll1);
    assert_eq!(one(&c0.client("tun100", 100, &rs), "tun100")[0..6], mac1);
    assert!(c1.client("tun100", 100, &rs).is_empty(), "non-owner does not answer RS");

    // Controller uplink down: owner stops proxying; healthy peer takes over
    // using the synchronized RA cache.
    set_uplink(&store, "controller0", false);
    c0.sync();
    c1.sync();
    let discover = dhcpv4_frame(1, 1, mac1, 0x1001);
    assert!(c0.client("tun100", 100, &discover).is_empty(), "owner uplink down drops DHCP");
    one82(&c1.client("tun100", 100, &discover), "router0", "ap1", "02:00:00:00:00:01");
    assert!(c0.client("tun100", 100, &rs).is_empty(), "owner uplink down drops RA");
    assert_eq!(one(&c1.client("tun100", 100, &rs), "tun100")[0..6], mac1, "healthy peer answers RA");

    // Uplink recovered, but AP tunnel/BFD to controller0 is down: AP hashes
    // affected clients to controller1, which takes over.
    set_uplink(&store, "controller0", true);
    set_bfd(&store, "ap1", "controller0", false);
    set_bfd(&store, "ap1", "controller1", true);
    c0.sync();
    c1.sync();
    assert!(c0.client("tun100", 100, &discover).is_empty(), "BFD down drops owner proxy");
    one82(&c1.client("tun100", 100, &discover), "router0", "ap1", "02:00:00:00:00:01");

    // Both controller0 tunnel and controller1 uplink down: fail closed.
    set_uplink(&store, "controller1", false);
    c0.sync();
    c1.sync();
    assert!(c0.client("tun100", 100, &discover).is_empty());
    assert!(c1.client("tun100", 100, &discover).is_empty());

    // Restore health, then fake roaming to ap2 (pair order makes controller1
    // owner for this MAC): old owner stops immediately, new owner proxies.
    set_uplink(&store, "controller1", true);
    set_bfd(&store, "ap1", "controller0", true);
    set_client(&store, "02:00:00:00:00:01", "ap2", 100);
    c0.sync();
    c1.sync();
    assert!(c0.client("tun100", 100, &discover).is_empty(), "old owner must stop after roam");
    one82(&c1.client("tun100", 100, &discover), "router0", "ap2", "02:00:00:00:00:01");
    assert_eq!(one(&c1.client("tun100", 100, &rs), "tun100")[0..6], mac1, "new owner answers RA after roam");
}


#[test]
fn ownership_takeover_emits_garp_and_unsolicited_na_on_wired_side() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    set_pair(&store, "ap2", &["controller1", "controller0"]);
    let mac_s = "02:00:00:00:00:01";
    let mac = mac_bytes(mac_s);
    let ip4 = [10, 0, 100, 201];
    let ip6 = [0x20, 0x01, 0x0d, 0xb8, 0x01, 0, 0, 0,
               0, 0, 0, 0, 0, 0, 0, 1];
    set_client_ip(&store, mac_s, "ap1", 100, Some("10.0.100.201"), Some("2001:db8:100::1"));
    let mut c0 = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store.clone());
    let mut c1 = Sim::new("controller1", &["controller0", "controller1"], &[(100, "router0")], store.clone());
    let _ = c0.clear();
    let _ = c1.clear();

    // BFD/tunnel loss to the owner makes controller1 the effective proxy; it
    // must announce both IPv4 and IPv6 client bindings on the wired VLAN.
    set_bfd(&store, "ap1", "controller0", false);
    set_bfd(&store, "ap1", "controller1", true);
    c0.sync();
    c1.sync();
    assert!(c0.clear().is_empty(), "old owner must not announce when losing proxy role");
    let caps = c1.clear();
    assert_eq!(caps.len(), 2, "new proxy must emit GARP and unsolicited NA");
    let garp = caps.iter().find(|(_, f)| f.len() >= 14 && f[12..14] == [0x08, 0x06]).expect("GARP");
    assert_eq!(garp.0, "router0");
    let g = &garp.1;
    assert_eq!(g.len(), 42);
    assert_eq!(&g[0..6], &[0xff; 6]);
    assert_eq!(&g[6..12], &mac);
    assert_eq!(u16::from_be_bytes([g[20], g[21]]), 1);
    assert_eq!(&g[22..28], &mac);
    assert_eq!(&g[28..32], &ip4);
    assert_eq!(&g[38..42], &ip4);
    let na = caps.iter().find(|(_, f)| f.len() >= 14 && f[12..14] == [0x86, 0xdd]).expect("unsolicited NA");
    assert_eq!(na.0, "router0");
    let n = &na.1;
    assert_eq!(&n[0..6], &[0x33, 0x33, 0, 0, 0, 1]);
    assert_eq!(&n[6..12], &mac);
    let ip = &n[14..];
    assert_eq!(&ip[8..24], &ip6);
    assert_eq!(&ip[24..40], &[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let icmp = &ip[40..];
    assert_eq!(icmp[0], 136);
    assert_eq!(icmp[4], 0x20);
    assert_eq!(&icmp[8..24], &ip6);
    assert_eq!(&icmp[26..32], &mac);

    // Owner recovers: controller0 announces again; controller1 stops.
    set_bfd(&store, "ap1", "controller0", true);
    c0.sync();
    c1.sync();
    let caps0 = c0.clear();
    assert_eq!(caps0.len(), 2, "recovered owner must re-announce client bindings");
    assert!(c1.clear().is_empty(), "old proxy must not announce after recovery");

    // Roaming changes owner to controller1; controller1 announces.
    set_client_ip(&store, mac_s, "ap2", 100, Some("10.0.100.201"), Some("2001:db8:100::1"));
    c0.sync();
    c1.sync();
    let caps1 = c1.clear();
    assert_eq!(caps1.len(), 2, "new owner must announce after roaming");
}

#[test]
fn ownership_announcements_are_not_repeated_and_only_cover_present_families() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    let mac_s = "02:00:00:00:00:01";
    set_client_ip(&store, mac_s, "ap1", 100, Some("10.0.100.201"), None);
    let mut c0 = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store.clone());
    let first = c0.clear();
    assert_eq!(first.len(), 1, "initial IPv4 binding announces one GARP");
    assert_eq!(&first[0].1[12..14], &[0x08, 0x06]);
    c0.sync();
    assert!(c0.clear().is_empty(), "unchanged ownership must not re-announce");

    // A newly learned IPv6 binding is announced with unsolicited NA only.
    store.set_local(
        StateKey::UserField { client: mac_s.into(), field: "ipv6".into() },
        serde_json::json!("2001:db8:100::1"),
        None,
    );
    c0.sync();
    let v6only = c0.clear();
    assert_eq!(v6only.len(), 1, "new IPv6 binding announces one NA");
    assert_eq!(&v6only[0].1[12..14], &[0x86, 0xdd]);
    c0.sync();
    assert!(c0.clear().is_empty(), "IPv6 binding must not re-announce");

    // No wired port for the VLAN means no announcement frame is emitted.
    let mut no_wired = Sim::new("controller0", &["controller0", "controller1"], &[], store.clone());
    let _ = no_wired.clear();
    set_client_ip(&store, mac_s, "ap1", 101, Some("10.0.101.201"), None);
    no_wired.sync();
    assert!(no_wired.clear().is_empty(), "missing wired VLAN port must skip announcement");
}

pub(crate) fn mdns_dns_frame(src_mac: [u8; 6], service: &str, instance: Option<&str>, host: Option<&str>) -> Vec<u8> {
    let mut frame = vec![0u8; 14 + 20 + 8];
    frame[0..6].copy_from_slice(&[0x01, 0x00, 0x5e, 0, 0, 0xfb]);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut frame[14..];
    ip[0] = 0x45; ip[9] = 17;
    ip[12..16].copy_from_slice(&[10, 0, 100, 9]);
    ip[16..20].copy_from_slice(&[224, 0, 0, 251]);
    let udp = &mut ip[20..];
    udp[0..2].copy_from_slice(&5353u16.to_be_bytes());
    udp[2..4].copy_from_slice(&5353u16.to_be_bytes());
    let labels = |s: &str, out: &mut Vec<u8>| {
        for l in s.split('.') {
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
    };
    let mut dns = Vec::new();
    if let Some(inst) = instance {
        dns.extend_from_slice(&[0, 0, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0]);
        labels(&format!("{service}.local"), &mut dns);
        dns.extend_from_slice(&[0, 12, 0, 1]);
        labels(&format!("{service}.local"), &mut dns);
        dns.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 120]);
        let mut rdata = Vec::new();
        labels(&format!("{inst}.{service}.local"), &mut rdata);
        dns.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        dns.extend_from_slice(&rdata);
        if let Some(h) = host {
            labels(&format!("{inst}.{service}.local"), &mut dns);
            dns.extend_from_slice(&[0, 33, 0, 1, 0, 0, 0, 120]);
            let mut srv = vec![0u8; 6];
            labels(h, &mut srv);
            dns.extend_from_slice(&(srv.len() as u16).to_be_bytes());
            dns.extend_from_slice(&srv);
        }
    } else {
        // Query only: one question for _service._proto.local PTR.
        dns.extend_from_slice(&[0, 0, 0x00, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        labels(&format!("{service}.local"), &mut dns);
        dns.extend_from_slice(&[0, 12, 0, 1]);
    }
    let ulen = (8 + dns.len()) as u16;
    udp[4..6].copy_from_slice(&ulen.to_be_bytes());
    frame.extend_from_slice(&dns);
    frame
}

#[test]
fn mdns_device_service_whitelist_is_area_scoped() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    set_pair(&store, "ap2", &["controller0", "controller1"]);
    let mac1_s = "02:00:00:00:00:11";
    let mac2_s = "02:00:00:00:00:12";
    let dev_s = "02:00:00:00:00:99";
    set_client_ip(&store, mac1_s, "ap1", 100, Some("10.0.100.201"), None);
    set_client_ip(&store, mac2_s, "ap2", 100, Some("10.0.100.202"), None);
    for mac in [mac1_s, mac2_s] {
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "owner".into() },
            serde_json::json!("controller0"),
            None,
        );
    }
    let dev_mac = mac_bytes(dev_s);
    let common = serde_json::json!({
        "mdns_whitelist_active": true,
        "mdns_device_macs": [dev_s],
    });
    store.set_local(
        StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
        serde_json::json!({
            "area": "lobby",
            "mdns_whitelist_active": true,
            "mdns_device_macs": [dev_s],
            "mdns_devices": [{"mac": dev_s, "services": ["_ipp._tcp"]}],
        }),
        None,
    );
    store.set_local(
        StateKey::UserField { client: "ap:ap2".into(), field: "fleet".into() },
        serde_json::json!({
            "area": "warehouse",
            "mdns_whitelist_active": true,
            "mdns_device_macs": [dev_s],
            "mdns_devices": [],
        }),
        None,
    );
    let _ = common;
    let mut sim = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store.clone());
    let mac1 = mac_bytes(mac1_s);
    let mac2 = mac_bytes(mac2_s);
    let _ = sim.client("tun1", 100, &arp_request(mac1, [10, 0, 100, 201], [10, 0, 100, 1]));
    let _ = sim.client("tun2", 100, &arp_request(mac2, [10, 0, 100, 202], [10, 0, 100, 1]));

    // Wired printer response allowed only for APs whose area allows looking it up.
    let ipp = mdns_dns_frame(dev_mac, "_ipp._tcp", Some("Kyocera ECOSYS M5521cdn"), Some("printer.local"));
    let caps = sim.router(100, &ipp);
    assert!(caps.iter().any(|(i, f)| i == "tun1" && f[0..6] == mac1), "{caps:?}");
    assert!(!caps.iter().any(|(i, _)| i == "tun2"), "{caps:?}");
    let snap = crate::mdns::snapshot_json(&store, crate::now_ms());
    let devices = snap["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["services"][0]["service"], "_ipp._tcp");
    assert_eq!(devices[0]["services"][0]["instances"][0], "Kyocera ECOSYS M5521cdn");
    let fp = store.get(
        &StateKey::UserField { client: dev_s.into(), field: "mdns_fingerprint".into() },
        crate::now_ms(),
    ).expect("wired mDNS fingerprint recorded");
    assert!(fp["services"].as_array().unwrap().iter().any(|s| s == "_ipp._tcp"), "{fp}");
    assert!(fp["instances"].as_array().unwrap().iter().any(|s| s == "Kyocera ECOSYS M5521cdn"), "{fp}");

    // A service not on the device whitelist is not relayed.
    let http = mdns_dns_frame(dev_mac, "_http._tcp", Some("Kyocera ECOSYS M5521cdn"), Some("printer.local"));
    assert!(sim.router(100, &http).is_empty());

    // Client queries in the allowed area reach wired; other areas do not.
    let query = mdns_dns_frame(mac1, "_ipp._tcp", None, None);
    let caps = sim.client("tun1", 100, &query);
    assert!(caps.iter().any(|(i, _)| i == "router0"), "{caps:?}");
    let query2 = mdns_dns_frame(mac2, "_ipp._tcp", None, None);
    assert!(sim.client("tun2", 100, &query2).is_empty());
}

#[test]
fn mdns_whitelist_policy_relays_only_allowed_directions_and_radios() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    let mac1_s = "02:00:00:00:00:01";
    let mac2_s = "02:00:00:00:00:02";
    set_client_ip(&store, mac1_s, "ap1", 100, Some("10.0.100.201"), None);
    set_client_ip(&store, mac2_s, "ap1", 100, Some("10.0.100.202"), None);
    for mac in [mac1_s, mac2_s] {
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "owner".into() },
            serde_json::json!("controller0"),
            None,
        );
    }
    store.set_local(
        StateKey::UserField { client: mac1_s.into(), field: "band".into() },
        serde_json::json!("5g"),
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac2_s.into(), field: "band".into() },
        serde_json::json!("2g"),
        None,
    );
    store.set_local(
        StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
        serde_json::json!({
            "mdns_wireless_to_wired": true,
            "mdns_wired_to_wireless": {"2g": false, "5g": true, "6g": false},
            "mdns_wireless_to_wireless": {"2g": false, "5g": true, "6g": false},
        }),
        None,
    );
    let mut sim = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store.clone());
    let mac1 = mac_bytes(mac1_s);
    let mac2 = mac_bytes(mac2_s);
    // Populate client_ifaces for mac2.
    let arp = arp_request(mac2, [10, 0, 100, 202], [10, 0, 100, 1]);
    let _ = sim.client("tun2", 100, &arp);
    let mdns_dst = [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb];
    // Wireless (5g) -> wired + wireless peer on same AP/VLAN.
    let m = mdns_frame(mac1, mdns_dst, 5353);
    let caps = sim.client("tun1", 100, &m);
    assert!(caps.iter().any(|(i, f)| i == "router0" && f[6..12] == mac1));
    assert!(caps.iter().any(|(i, f)| i == "tun2" && f[0..6] == mac2));
    assert!(!caps.iter().any(|(i, _)| i == "tun1"),
            "mDNS wireless relay must not loop back to the sender");
    // Wired -> wireless only for 5g target (mac1), not 2g target (mac2).
    let wired_m = mdns_frame([0x02, 0, 0, 0, 0, 0xfe], mdns_dst, 5353);
    let caps = sim.router(100, &wired_m);
    assert!(caps.iter().any(|(i, f)| i == "tun1" && f[0..6] == mac1));
    assert!(!caps.iter().any(|(i, _)| i == "tun2"));
    // Wired mDNS sourced by a client MAC must not be relayed back to it.
    let caps = sim.router(100, &mdns_frame(mac1, mdns_dst, 5353));
    assert!(!caps.iter().any(|(i, _)| i == "tun1"),
            "mDNS wired relay must not loop back to the source client");
    // SSDP (port 1900) is never relayed.
    let ssdp = mdns_frame(mac1, [0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa], 1900);
    assert!(sim.client("tun1", 100, &ssdp).is_empty());
    // Policy off by default: no relay without the fleet whitelist.
    let store2 = Arc::new(StateStore::new("controller0"));
    set_store_base(&store2, &["controller0", "controller1"]);
    set_pair(&store2, "ap1", &["controller0", "controller1"]);
    set_client_ip(&store2, mac1_s, "ap1", 100, Some("10.0.100.201"), None);
    store2.set_local(
        StateKey::UserField { client: mac1_s.into(), field: "owner".into() },
        serde_json::json!("controller0"),
        None,
    );
    let mut sim2 = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store2.clone());
    assert!(sim2.client("tun1", 100, &mdns_frame(mac1, mdns_dst, 5353)).is_empty());
}

#[test]
fn fake_router_proxy_works_on_all_tunnel_vlans_100_101_102() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    for vlan in [100u16, 101, 102] {
        let mac = format!("02:00:00:00:00:{:02x}", vlan & 0xff);
        set_client_ip(&store, &mac, "ap1", vlan, None, None);
        store.set_local(
            StateKey::UserField { client: mac.clone(), field: "owner".into() },
            serde_json::json!("controller0"),
            None,
        );
    }
    // Build a wired map for all three VLANs (owned strings).
    let mut map = HashMap::new();
    for vlan in [100u16, 101, 102] {
        map.insert(vlan, format!("router{}", vlan - 100));
    }
    let mut shared = ProxyShared::new_sim(map);
    shared.store = Some(store.clone());
    let shared = Arc::new(Mutex::new(shared));
    let engine = Arc::new(Mutex::new(ProxyEngine::new(
        "controller0",
        vec!["controller0".into(), "controller1".into()],
        1000,
    )));
    engine.lock().unwrap().sync_from_store(&store);
    for vlan in [100u16, 101, 102] {
        let mac = mac_bytes(&format!("02:00:00:00:00:{:02x}", vlan & 0xff));
        let ll = client_ll((vlan & 0xff) as u8);
        let iface = format!("tun{vlan}");
        let router_iface = format!("router{}", vlan - 100);
        let router_mac = [0x02, 0, 0, 0, 0, (vlan & 0xff) as u8];
        // RA with OtherConfig -> RS gets exact copy on this VLAN.
        let ra = ra_frame(router_mac, true);
        handle_wired_frame(vlan, &ra, 10_000, &engine, &shared);
        let _ = shared.lock().unwrap().take_captured();
        let rs = rs_frame(mac, ll);
        handle_tunnel_frame(&iface, vlan, &rs, 10_000, &engine, &shared, false);
        let caps = shared.lock().unwrap().take_captured();
        let ra_rep = one(&caps, &iface);
        assert_eq!(&ra_rep[14..], &ra[14..], "VLAN {vlan} RA must be byte-exact");
        // DHCPv4 Discover -> wired port, Offer -> client tunnel.
        let discover = dhcpv4_frame(1, 1, mac, 0x2200 + u32::from(vlan));
        handle_tunnel_frame(&iface, vlan, &discover, 10_000, &engine, &shared, false);
        let caps = shared.lock().unwrap().take_captured();
        let relayed = one(&caps, &router_iface);
        assert_eq!(&relayed[0..14], &discover[0..14], "VLAN {vlan} eth header");
        assert_option82(&relayed, "ap1", &format!("02:00:00:00:00:{:02x}", vlan & 0xff));
        let offer = dhcpv4_frame(2, 2, mac, 0x2200 + u32::from(vlan));
        handle_wired_frame(vlan, &offer, 10_000, &engine, &shared);
        let caps = shared.lock().unwrap().take_captured();
        assert_eq!(&one(&caps, &iface)[0..6], &mac, "VLAN {vlan} DHCPv4 reply");
        // DHCPv6 Information-Request -> wired, Reply -> client tunnel.
        let ff_all_dhcp = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 2];
        let info = dhcpv6_frame(11, mac, mac, ll, [0x33, 0x33, 0, 1, 0, 2], ff_all_dhcp, 546, 547);
        handle_tunnel_frame(&iface, vlan, &info, 10_000, &engine, &shared, false);
        let caps = shared.lock().unwrap().take_captured();
        let relayed6 = one(&caps, &router_iface);
        assert_eq!(
            &relayed6[14 + 40 + 8..14 + 40 + 8 + 4],
            &info[14 + 40 + 8..14 + 40 + 8 + 4],
            "VLAN {vlan} msg type + xid"
        );
        assert_option18(&relayed6, "ap1");
        let server_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let ctl_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0];
        let rep6 = dhcpv6_frame(7, mac, router_mac, server_ll, [0x02, 0, 0, 0, 0, 0xc0], ctl_ll, 547, 546);
        handle_wired_frame(vlan, &rep6, 10_000, &engine, &shared);
        let caps = shared.lock().unwrap().take_captured();
        let r = one(&caps, &iface);
        assert_eq!(&r[0..6], &mac, "VLAN {vlan} DHCPv6 reply dest MAC");
        assert_eq!(&r[14 + 24..14 + 40], &ll, "VLAN {vlan} DHCPv6 reply dest IPv6");
    }
}

#[test]
fn ra_rs_immediate_and_per_client_timers() {
    let mut e = ProxyEngine::new("controller0", vec!["controller0".into()], 1000);
    let router_mac = [0x02, 0, 0, 0, 0, 0xfe];
    let ra = ra_frame(router_mac, true);
    assert!(e.observe_ra(&ra, 100, 1000));
    let mac1 = mac_bytes("02:00:00:00:00:01");
    let mac3 = mac_bytes("02:00:00:00:00:03");
    e.schedule_ra_for_client(mac1, 100, 1000);
    e.schedule_ra_for_client(mac3, 100, 1500);
    // Per-client timer: mac1 is due at 1000, mac3 at 1500; each receives an
    // exact copy with OtherConfig preserved, independently rescheduled.
    let due = e.poll_ra(1000);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].0, mac1);
    assert_eq!(&due[0].2[14..], &ra[14..]);
    assert_ne!(due[0].2[14 + 40 + 5] & 0x40, 0);
    assert!(e.poll_ra(1001).is_empty());
    let due = e.poll_ra(1500);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].0, mac3);
    let due = e.poll_ra(2000);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].0, mac1);
    // Expired RA cache stops timer copies.
    assert!(e.poll_ra(1000 + 1800 * 1000 + 1).is_empty());
}

#[test]
fn proxy_start_sends_one_router_solicitation_per_vlan() {
    let mut shared = ProxyShared::new_sim(HashMap::from([
        (100u16, "router0".to_string()),
        (101u16, "router1".to_string()),
    ]));
    shared.send_fd = -1;
    let shared = Arc::new(Mutex::new(shared));
    let mut solicited = std::collections::HashSet::new();
    assert_eq!(solicit_missing_vlans(&shared, &mut solicited), 2);
    let caps = shared.lock().unwrap().take_captured();
    assert_eq!(caps.len(), 2);
    for (iface, frame) in &caps {
        assert!(iface == "router0" || iface == "router1");
        assert_eq!(frame.len(), 62);
        assert_eq!(&frame[0..6], &[0x33, 0x33, 0, 0, 0, 2]);
        assert_eq!(&frame[12..14], &0x86ddu16.to_be_bytes());
        assert_eq!(frame[14 + 6], 58);
        assert_eq!(frame[14 + 7], 255);
        assert_eq!(frame[14 + 40], 133, "must be RS, never an RA");
        assert_eq!(&frame[14 + 24..14 + 40], &[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    }
    // Re-running does not re-solicit existing VLANs.
    assert_eq!(solicit_missing_vlans(&shared, &mut solicited), 0);
    assert!(shared.lock().unwrap().take_captured().is_empty());
    // A newly added VLAN gets exactly one solicitation.
    shared.lock().unwrap().wired_by_vlan.insert(102, "router2".to_string());
    assert_eq!(solicit_missing_vlans(&shared, &mut solicited), 1);
    let caps = shared.lock().unwrap().take_captured();
    assert_eq!(caps.len(), 1);
    assert_eq!(caps[0].0, "router2");
}

#[test]
fn proxyarp_and_proxynd_answer_both_wired_and_tunnel_sides() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    let mac1 = mac_bytes("02:00:00:00:00:01");
    set_client_ip(&store, "02:00:00:00:00:01", "ap1", 100, Some("10.0.100.10"), Some("2001:db8:100::10"));
    let mut sim = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store.clone());
    let router_mac = [0x02, 0, 0, 0, 0, 0xfe];
    let router_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    // Wired-to-wireless ARP request: reply goes back on wired port preserving
    // the wireless client's real MAC.
    let req = arp_request(router_mac, [10, 0, 100, 1], [10, 0, 100, 10]);
    let caps = sim.router(100, &req);
    let rep = one(&caps, "router0");
    assert_eq!(&rep[6..12], &mac1);
    assert_eq!(&rep[0..6], &router_mac);
    // Wired-to-wireless ND: NA goes back on wired port preserving client MAC.
    let target = [0x20, 0x01, 0x0d, 0xb8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
    let ns = ns_frame(router_mac, router_ll, target);
    let caps = sim.router(100, &ns);
    let na = one(&caps, "router0");
    assert_eq!(&na[6..12], &mac1);
    assert_eq!(na[54], 136);
    assert_eq!(&na[62..78], &target);
    // Client resolving the upstream router link-local via ProxyND (no
    // link-local multicast flood): answer with router MAC from RA cache.
    let ra = ra_frame(router_mac, true);
    assert!(sim.router(100, &ra).is_empty());
    let client_ns = ns_frame(mac1, router_ll, router_ll);
    let caps = sim.client("tun100", 100, &client_ns);
    let na = one(&caps, "tun100");
    assert_eq!(&na[6..12], &router_mac);
    assert_eq!(&na[62..78], &router_ll);
    // Wireless/AP-side ARP request: reply goes back on tunnel port preserving
    // client MAC; AP tunnel-port learning off prevents FDB poisoning.
    let ap_mac = [0x02, 0, 0, 0, 0, 0xaa];
    let req = arp_request(ap_mac, [10, 0, 100, 43], [10, 0, 100, 10]);
    let caps = sim.client("tun100", 100, &req);
    let rep = one(&caps, "tun100");
    assert_eq!(&rep[6..12], &mac1);
    assert_eq!(&rep[0..6], &ap_mac);
}

#[test]
fn unknown_broadcast_and_multicast_are_not_proxied() {
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    set_client_ip(&store, "02:00:00:00:00:01", "ap1", 100, Some("10.0.100.10"), None);
    let mut sim = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store.clone());
    let client_mac = mac_bytes("02:00:00:00:00:01");
    // Generic broadcast/multicast/unknown unicast frames are ignored by the
    // proxy slow path: no synthesized reply and no broadcast output.
    for dst in [[0xff; 6], [0x01, 0x00, 0x5e, 0, 0, 1], [0x02, 0, 0, 0, 0, 0xaa]] {
        let mut f = Vec::new();
        f.extend_from_slice(&dst);
        f.extend_from_slice(&client_mac);
        f.extend_from_slice(&0x88b5u16.to_be_bytes());
        f.extend_from_slice(b"broadcast-not-proxied");
        assert!(sim.client("tun100", 100, &f).is_empty(), "client BUM must not be answered");
        assert!(sim.router(100, &f).is_empty(), "wired BUM must not be answered");
    }
}

#[test]
fn graceful_shutdown_window_peer_answers_before_bfd_flips() {
    // Ordered controller shutdown: (1) uplink flip unhealthy — the dying
    // controller's proxy stops and the peer's must start in the same sync
    // tick; BFD is STILL UP here, so attachment has not moved yet. (2) the
    // later BFD AdminDown only moves attachment; the proxy handover must
    // already be complete. No packet may fall between the two.
    let store = Arc::new(StateStore::new("controller0"));
    set_store_base(&store, &["controller0", "controller1"]);
    set_pair(&store, "ap1", &["controller0", "controller1"]);
    set_client(&store, "02:00:00:00:00:01", "ap1", 100); // owner controller0
    set_uplink(&store, "controller0", true);
    set_uplink(&store, "controller1", true);
    set_bfd(&store, "ap1", "controller0", true);
    set_bfd(&store, "ap1", "controller1", true);
    let mut c0 = Sim::new("controller0", &["controller0", "controller1"], &[(100, "router0")], store.clone());
    let mut c1 = Sim::new("controller1", &["controller0", "controller1"], &[(100, "router0")], store.clone());
    let mac1 = mac_bytes("02:00:00:00:00:01");
    let ll1 = client_ll(1);
    let router_mac = [0x02, 0, 0, 0, 0, 0xfe];
    let ra = ra_frame(router_mac, true);
    let _ = c0.router(100, &ra);
    let discover = dhcpv4_frame(1, 1, mac1, 0x1001);
    let rs = rs_frame(mac1, ll1);
    c1.sync();

    // Baseline: healthy owner answers, peer does not.
    one82(&c0.client("tun100", 100, &discover), "router0", "ap1", "02:00:00:00:00:01");
    assert!(c1.client("tun100", 100, &discover).is_empty());

    // Step 1: uplink flip only (BFD still up). Both engines must see the
    // new health in the same generation: the dying owner stops answering
    // and the peer takes over without any window where neither answers.
    set_uplink(&store, "controller0", false);
    c0.sync();
    c1.sync();
    assert!(c0.client("tun100", 100, &discover).is_empty(), "dying owner must stop answering");
    one82(&c1.client("tun100", 100, &discover), "router0", "ap1", "02:00:00:00:00:01");
    assert_eq!(
        one(&c1.client("tun100", 100, &rs), "tun100")[0..6],
        mac1,
        "peer answers RS in the window"
    );

    // Step 3: BFD AdminDown moves attachment. Proxy behaviour must be
    // identical before and after — the handover already happened.
    set_bfd(&store, "ap1", "controller0", false);
    c0.sync();
    c1.sync();
    assert!(c0.client("tun100", 100, &discover).is_empty());
    one82(&c1.client("tun100", 100, &discover), "router0", "ap1", "02:00:00:00:00:01");

    // EVPN plan view: in the shutdown window (uplink down, BFD up) the
    // route is still attached to controller0 but forwarding is via the
    // peer; after BFD down the attachment moves and the old owner withdraws.
    set_bfd(&store, "ap1", "controller0", true);
    let plan_window = crate::evpn::plan_from_store(&store, "controller0", 0, &[]);
    set_bfd(&store, "ap1", "controller0", false);
    let plan_after = crate::evpn::plan_from_store(&store, "controller0", 0, &[]);
    let peer_plan = crate::evpn::plan_from_store(&store, "controller1", 0, &[]);
    assert_eq!(plan_window.decisions["02:00:00:00:00:01"], "forward_via:controller1",
        "unhealthy owner forwards via peer while BFD still up");
    // After handoff the attachment is the peer, so the old owner's plan
    // shows the decision from the new attachment's perspective ("local")
    // plus the MAC in withdraw; the peer owns the route.
    assert_eq!(plan_after.decisions["02:00:00:00:00:01"], "local",
        "decision reflects the new attachment's context after handoff");
    assert!(plan_after.withdraw.contains(&"02:00:00:00:00:01".to_string()),
        "old owner must withdraw the route once attachment moved");
    assert_eq!(peer_plan.routes.len(), 1, "peer owns the route after handoff");
}

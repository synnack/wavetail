//! Managed `DHCPv4` service for controller routed interfaces.
//!
//! The controller proxy already sees every client `DHCPv4` message and keeps
//! replicated client/lease state. Managed mode serves leases locally from a
//! per-controller slice of the dynamic pool, borrowing from other slices when
//! its own slice reaches its headroom threshold. All leases are stored in the
//! replicated `StateStore` so any controller can renew or reclaim them after a
//! failover.
//!
//! Protocol references: RFC 2131 §2/§3/§4.1/§4.3 (`DHCPv4` message format,
//! server behavior, DISCOVER/OFFER/REQUEST/ACK/NAK/DECLINE/RELEASE/INFORM),
//! RFC 2132 §2/§3/§9 (option encoding, subnet/router/DNS/lease/PRL/max-size),
//! RFC 3046 §2.1 (relay agent hops/giaddr), and RFC 8925 §3.3 (IPv6-Only
//! Preferred option 108).

use crate::{StateKey, StateStore};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

pub const MIN_PARTITION_SIZE: u32 = 64;
const DEFAULT_LEASE_SECONDS: u32 = 3600;
const OFFER_LEASE_SECONDS: u32 = 60;
const SYNC_INTERVAL_MS: u64 = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedVlanConfig {
    pub subnet_ipv4: Option<(u32, u8)>,
    pub subnet_ipv6: bool,
    pub ipv6_only_preferred: Option<u32>,
    pub dhcp_relay: Vec<Ipv4Addr>,
    pub name_servers: Vec<Ipv4Addr>,
}

impl ManagedVlanConfig {
    fn network(&self) -> Option<u32> { self.subnet_ipv4.map(|(n, _)| n) }
    fn prefix(&self) -> Option<u8> { self.subnet_ipv4.map(|(_, p)| p) }
    fn gateway(&self) -> Option<Ipv4Addr> {
        self.network().map(|n| Ipv4Addr::from(n.saturating_add(1)))
    }
    fn netmask(&self) -> Option<Ipv4Addr> {
        self.prefix().map(|p| Ipv4Addr::from(if p == 0 { 0 } else { !0u32 << (32 - p) }))
    }
}

#[derive(Debug, Clone)]
struct Lease {
    ip: u32,
    mac: [u8; 6],
    client_id: Option<Vec<u8>>,
    hostname: Option<String>,
    expires_at_ms: u64,
    owner: String,
    partition: usize,
}

#[derive(Default)]
struct VlanState {
    by_ip: HashMap<u32, Lease>,
    by_mac: HashMap<[u8; 6], u32>,
    used_by_partition: HashMap<usize, u32>,
    next_ip: HashMap<usize, u32>,
    loaded: bool,
    last_sync_ms: u64,
    warned_pool: bool,
}

#[derive(Debug, Clone)]
struct PendingRelay {
    vlan: u16,
    giaddr: Ipv4Addr,
    servers: Vec<Ipv4Addr>,
    expires_at_ms: u64,
}

#[derive(Default)]
pub struct ManagedDhcp {
    vlans: HashMap<u16, VlanState>,
    pending_relays: HashMap<(u32, [u8; 6]), PendingRelay>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedOutcome {
    NotManaged,
    Consumed,
    Reply(Vec<u8>),
    Relay { servers: Vec<Ipv4Addr>, payload: Vec<u8> },
}

#[derive(Debug, Clone)]
struct DhcpRequest {
    msg_type: u8,
    xid: u32,
    flags: u16,
    ciaddr: [u8; 4],
    mac: [u8; 6],
    requested_ip: Option<u32>,
    server_id: Option<u32>,
    client_id: Option<Vec<u8>>,
    hostname: Option<String>,
    prl: Vec<u8>,
    max_msg_size: Option<u16>,
}

/// Warnings for all managed routed interfaces in a fleet.
#[must_use] pub fn fleet_warnings(fleet: &crate::fleet::FleetConfig, controllers: usize) -> Vec<String> {
    let mut out = Vec::new();
    for (vlan_name, vc) in &fleet.vlans {
        let Some(ri) = &vc.routed_interface else { continue };
        if !ri.dhcp_enabled() { continue; }
        let Some(subnet) = &ri.subnet_ipv4 else { continue };
        for w in partition_warnings(subnet, controllers) {
            out.push(format!("vlan {vlan_name}: {w}"));
        }
    }
    out
}

#[must_use] pub fn parse_ipv4_cidr(cidr: &str) -> Option<(u32, u8)> {
    let (addr, prefix_s) = cidr.split_once('/')?;
    let addr: Ipv4Addr = addr.parse().ok()?;
    let prefix: u8 = prefix_s.parse().ok()?;
    if prefix > 32 { return None; }
    let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
    Some((u32::from(addr) & mask, prefix))
}

fn dynamic_range(subnet: (u32, u8), controllers: usize) -> Option<(u32, u32)> {
    let (network, prefix) = subnet;
    if !(2..=30).contains(&prefix) { return None; }
    let controllers = controllers.max(1) as u32;
    let mask = !0u32 << (32 - prefix);
    let broadcast = network | !mask;
    let start = network.checked_add(controllers.saturating_add(3))?;
    let end = broadcast.checked_sub(1)?;
    if start >= end { return None; }
    Some((start, end))
}

fn controller_partition(start: u32, end: u32, index: usize, count: usize) -> Option<(u32, u32)> {
    let count = count.max(1) as u32;
    let index = index as u32;
    let total = end.checked_sub(start)?.checked_add(1)?;
    let base = total / count;
    let rem = total % count;
    let len = base + u32::from(index < rem);
    if len == 0 { return None; }
    let offset = index.saturating_mul(base).saturating_add(index.min(rem));
    let p_start = start.checked_add(offset)?;
    let p_end = p_start.checked_add(len - 1)?;
    Some((p_start, p_end))
}

fn partition_index_for_ip(start: u32, end: u32, ip: u32, count: usize) -> Option<usize> {
    for i in 0..count.max(1) {
        if let Some((a, b)) = controller_partition(start, end, i, count) {
            if ip >= a && ip <= b { return Some(i); }
        }
    }
    None
}

/// Warnings for a routed IPv4 pool sized for `controllers` controllers.
#[must_use] pub fn partition_warnings(subnet: &str, controllers: usize) -> Vec<String> {
    let Some(parsed) = parse_ipv4_cidr(subnet) else { return Vec::new(); };
    let Some((start, end)) = dynamic_range(parsed, controllers) else {
        return vec![format!(
            "DHCP pool {subnet} has no usable addresses after reserving gateway and {controllers} controller addresses"
        )];
    };
    let total = end - start + 1;
    let controllers = controllers.max(1) as u32;
    let per = total / controllers;
    let mut out = Vec::new();
    if per == 0 {
        out.push(format!(
            "DHCP pool {subnet} has {total} dynamic addresses, too few for {controllers} controllers"
        ));
    } else if per < MIN_PARTITION_SIZE {
        out.push(format!(
            "DHCP pool {subnet} yields only {per} dynamic addresses per controller for {controllers} controllers (recommended at least {MIN_PARTITION_SIZE})"
        ));
    }
    out
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 { return None; }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

fn mac_str(mac: [u8; 6]) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes { s.push_str(&format!("{b:02x}")); }
    s
}

fn controller_index_and_count(store: &StateStore, now: u64) -> (usize, usize) {
    let controllers: Vec<String> = store.get(
        &StateKey::UserField { client: "ha".into(), field: "controllers".into() },
        now,
    ).and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
    let count = controllers.len().max(1);
    let index = controllers.iter().position(|c| c == store.controller_id()).unwrap_or(0);
    (index, count)
}

fn load_vlan_config(store: &StateStore, vlan: u16, now: u64) -> Option<ManagedVlanConfig> {
    let value = store.get(
        &StateKey::UserField { client: format!("vlan:{vlan}"), field: "config".into() },
        now,
    )?;
    let ri = value.get("routed_interface")?.as_object()?;
    if !ri.get("dhcp").and_then(serde_json::Value::as_bool).unwrap_or(false) {
        return None;
    }
    let subnet_ipv4 = ri.get("subnet_ipv4").and_then(|v| v.as_str()).and_then(parse_ipv4_cidr);
    let subnet_ipv6 = ri.get("subnet_ipv6").and_then(|v| v.as_str()).is_some();
    let ipv6_only_preferred = ri.get("ipv6_only_preferred").and_then(serde_json::Value::as_u64).map(|v| v as u32);
    let dhcp_relay = ri.get("dhcp_relay")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).filter_map(|s| s.parse::<Ipv4Addr>().ok()).collect())
        .unwrap_or_default();
    let name_servers = ri.get("name_servers")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).filter_map(|s| s.parse::<Ipv4Addr>().ok()).collect())
        .unwrap_or_default();
    Some(ManagedVlanConfig { subnet_ipv4, subnet_ipv6, ipv6_only_preferred, dhcp_relay, name_servers })
}

/// Parse a client `DHCPv4` request (RFC 2131 §2/§4.1): BOOTREQUEST op=1,
/// UDP 68->67, BOOTP magic cookie, options 53 (type), 50 (requested IP),
/// 54 (server id), 61 (client id), 12 (hostname), 55 (PRL), 57 (max size).
fn parse_request(frame: &[u8]) -> Option<DhcpRequest> {
    if frame.len() < 14 + 20 + 8 + 240 { return None; }
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 { return None; }
    let ip = &frame[14..];
    if ip[0] >> 4 != 4 || ip[9] != 17 { return None; }
    let ihl = (ip[0] & 0x0f) as usize * 4;
    if ihl < 20 || ip.len() < ihl + 8 + 240 { return None; }
    let udp = &ip[ihl..];
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    if sport != 68 || dport != 67 { return None; }
    let bootp = &udp[8..];
    if bootp[0] != 1 || bootp.len() < 240 || bootp[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&bootp[28..34]);
    let mut ciaddr = [0u8; 4];
    ciaddr.copy_from_slice(&bootp[12..16]);
    let flags = u16::from_be_bytes([bootp[10], bootp[11]]);
    let xid = u32::from_be_bytes([bootp[4], bootp[5], bootp[6], bootp[7]]);
    let mut msg_type = None;
    let mut requested_ip = None;
    let mut server_id = None;
    let mut client_id = None;
    let mut hostname = None;
    let mut prl = Vec::new();
    let mut max_msg_size = None;
    let mut off = 240usize;
    while off < bootp.len() {
        let code = bootp[off];
        if code == 255 { break; }
        if code == 0 { off += 1; continue; }
        if off + 2 > bootp.len() { break; }
        let len = bootp[off + 1] as usize;
        if off + 2 + len > bootp.len() { break; }
        let val = &bootp[off + 2..off + 2 + len];
        match code {
            53 if len == 1 => msg_type = Some(val[0]),
            50 if len == 4 => requested_ip = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]])),
            54 if len == 4 => server_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]])),
            61 if !val.is_empty() => client_id = Some(val.to_vec()),
            12 => hostname = Some(String::from_utf8_lossy(val).trim_matches('\0').to_string()),
            55 => prl = val.to_vec(),
            57 if len == 2 => max_msg_size = Some(u16::from_be_bytes([val[0], val[1]])),
            _ => {}
        }
        off += 2 + len;
    }
    Some(DhcpRequest {
        msg_type: msg_type?, xid, flags, ciaddr, mac, requested_ip, server_id,
        client_id, hostname, prl, max_msg_size,
    })
}

fn push_option(opts: &mut Vec<u8>, code: u8, val: &[u8]) {
    opts.push(code);
    opts.push(val.len() as u8);
    opts.extend_from_slice(val);
}

/// Build a BOOTREPLY/offer/ack/nak frame (RFC 2131 §4.1/§4.3, RFC 2132 §2
/// option encoding): op=2, broadcast flag, server identifier 54, lease 51,
/// T1/T2 58/59, subnet 1, router 3, DNS 6, and RFC 8925 option 108 when
/// configured. Minimum reply size honors option 57 (default 576, clamped
/// to 300..1500 as in RFC 2131 §4.1).
fn build_reply(
    req: &DhcpRequest,
    msg_type: u8,
    yiaddr: u32,
    ciaddr: u32,
    server_id: Ipv4Addr,
    cfg: &ManagedVlanConfig,
    server_mac: [u8; 6],
    lease_seconds: Option<u32>,
    v6_only_preferred: Option<u32>,
) -> Vec<u8> {
    let mut bootp = vec![0u8; 240];
    bootp[0] = 2; // BOOTREPLY
    bootp[1] = 1;
    bootp[2] = 6;
    bootp[4..8].copy_from_slice(&req.xid.to_be_bytes());
    bootp[10..12].copy_from_slice(&(req.flags | 0x8000).to_be_bytes());
    bootp[12..16].copy_from_slice(&ciaddr.to_be_bytes());
    bootp[16..20].copy_from_slice(&yiaddr.to_be_bytes());
    bootp[20..24].copy_from_slice(&server_id.octets());
    bootp[28..34].copy_from_slice(&req.mac);
    bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
    let mut opts = Vec::new();
    push_option(&mut opts, 53, &[msg_type]);
    push_option(&mut opts, 54, &server_id.octets());
    if let Some(secs) = lease_seconds {
        push_option(&mut opts, 51, &secs.to_be_bytes());
        push_option(&mut opts, 58, &(secs / 2).to_be_bytes());
        push_option(&mut opts, 59, &((secs * 7) / 8).to_be_bytes());
        if let Some(mask) = cfg.netmask() {
            push_option(&mut opts, 1, &mask.octets());
        }
        if let Some(gw) = cfg.gateway() {
            push_option(&mut opts, 3, &gw.octets());
        }
        if !cfg.name_servers.is_empty() {
            let mut dns = Vec::new();
            for ns in &cfg.name_servers { dns.extend_from_slice(&ns.octets()); }
            push_option(&mut opts, 6, &dns);
        }
    } else if msg_type == 5 && cfg.subnet_ipv4.is_some() {
        if let Some(mask) = cfg.netmask() { push_option(&mut opts, 1, &mask.octets()); }
        if let Some(gw) = cfg.gateway() { push_option(&mut opts, 3, &gw.octets()); }
        if !cfg.name_servers.is_empty() {
            let mut dns = Vec::new();
            for ns in &cfg.name_servers { dns.extend_from_slice(&ns.octets()); }
            push_option(&mut opts, 6, &dns);
        }
    }
    if let Some(secs) = v6_only_preferred {
        push_option(&mut opts, 108, &secs.to_be_bytes());
    }
    opts.push(255);
    bootp.extend_from_slice(&opts);
    let min_len = req.max_msg_size.unwrap_or(576).clamp(300, 1500) as usize;
    if bootp.len() < min_len { bootp.resize(min_len, 0); }

    let udp_len = 8 + bootp.len();
    let mut udp = vec![0u8; 8 + bootp.len()];
    udp[0..2].copy_from_slice(&67u16.to_be_bytes());
    udp[2..4].copy_from_slice(&68u16.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(&bootp);
    let src = server_id.octets();
    let dst = [255u8, 255, 255, 255];
    let csum = crate::wire::udp_checksum_v4(src, dst, &udp);
    udp[6..8].copy_from_slice(&csum.to_be_bytes());

    let total_len = 20 + udp.len();
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let ipc = crate::wire::ipv4_header_checksum(&ip);
    ip[10..12].copy_from_slice(&ipc.to_be_bytes());
    ip.extend_from_slice(&udp);

    let mut out = Vec::with_capacity(14 + ip.len());
    out.extend_from_slice(&req.mac);
    out.extend_from_slice(&server_mac);
    out.extend_from_slice(&0x0800u16.to_be_bytes());
    out.extend_from_slice(&ip);
    out
}

/// Locate the BOOTP payload inside an Ethernet/IPv4/UDP frame (RFC 2131
/// §2/§4.1): UDP 67/68 and BOOTP magic cookie 99.130.83.99.
fn extract_bootp(frame: &[u8]) -> Option<(usize, usize)> {
    if frame.len() < 14 + 20 + 8 + 240 { return None; }
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 { return None; }
    let ip = &frame[14..];
    if ip[0] >> 4 != 4 || ip[9] != 17 { return None; }
    let ihl = (ip[0] & 0x0f) as usize * 4;
    if ihl < 20 || ip.len() < ihl + 8 + 240 { return None; }
    let udp = &ip[ihl..];
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    if !((sport == 68 && dport == 67) || (sport == 67 && dport == 68)) { return None; }
    let off = 14 + ihl + 8;
    if frame[off + 236..off + 240] != [99, 130, 83, 99] { return None; }
    Some((off, frame.len() - off))
}

/// Wrap a BOOTP payload in Ethernet/IPv4/UDP with valid IPv4 header and UDP
/// checksums (RFC 791 §3.1, RFC 768, RFC 1071).
fn build_bootp_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    sport: u16,
    dport: u16,
    bootp: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + bootp.len();
    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&sport.to_be_bytes());
    udp[2..4].copy_from_slice(&dport.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(bootp);
    let src = src_ip.octets();
    let dst = dst_ip.octets();
    let csum = crate::wire::udp_checksum_v4(src, dst, &udp);
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    let total_len = 20 + udp.len();
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let ipc = crate::wire::ipv4_header_checksum(&ip);
    ip[10..12].copy_from_slice(&ipc.to_be_bytes());
    ip.extend_from_slice(&udp);
    let mut out = Vec::with_capacity(14 + ip.len());
    out.extend_from_slice(&dst_mac);
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&0x0800u16.to_be_bytes());
    out.extend_from_slice(&ip);
    out
}

impl ManagedDhcp {
    #[must_use] pub fn new() -> Self { Self::default() }

    fn sync_from_store(&mut self, store: &StateStore, now: u64) {
        for u in store.dhcp_snapshot(now) {
            let StateKey::UserField { client, field } = &u.key else { continue };
            let Some(vid) = client.strip_prefix("dhcp4:").and_then(|s| s.parse::<u16>().ok()) else { continue };
            let Ok(ip) = field.parse::<Ipv4Addr>() else { continue };
            let Some(mac) = u.value.get("mac").and_then(|v| v.as_str()).and_then(parse_mac) else { continue };
            let expires = u.expires_at_ms
                .or_else(|| u.value.get("expires_at_ms").and_then(serde_json::Value::as_u64))
                .unwrap_or(now.saturating_add(u64::from(DEFAULT_LEASE_SECONDS) * 1000));
            if expires <= now { continue; }
            let lease = Lease {
                ip: u32::from(ip),
                mac,
                client_id: u.value.get("client_id").and_then(|v| v.as_str()).and_then(|s| {
                    if s.is_empty() { None } else { crate::dp_protocol::hex_decode(s) }
                }),
                hostname: u.value.get("hostname").and_then(|v| v.as_str()).map(String::from),
                expires_at_ms: expires,
                owner: u.value.get("owner").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                partition: u.value.get("partition").and_then(serde_json::Value::as_u64).unwrap_or(0) as usize,
            };
            let st = self.vlans.entry(vid).or_default();
            let replace = st.by_ip.get(&lease.ip).is_none_or(|old| old.expires_at_ms < lease.expires_at_ms);
            if replace {
                st.by_ip.insert(lease.ip, lease);
            }
        }
        for st in self.vlans.values_mut() {
            st.by_ip.retain(|_, l| l.expires_at_ms > now);
            st.by_mac.clear();
            st.used_by_partition.clear();
            for (ip, l) in &st.by_ip {
                st.by_mac.insert(l.mac, *ip);
                *st.used_by_partition.entry(l.partition).or_insert(0) += 1;
            }
            st.loaded = true;
            st.last_sync_ms = now;
        }
    }

    /// Match a relayed `DHCPv4` server reply to a pending client request using
    /// (xid, chaddr, giaddr) (RFC 2131 §4.1/§4.3.2) and return the frame to
    /// send back to the client. ACK/NAK complete the pending relay.
    pub fn handle_relay_reply(
        &mut self,
        _store: &StateStore,
        payload: &[u8],
        server_ip: Ipv4Addr,
        now: u64,
    ) -> Option<(u16, [u8; 6], Vec<u8>)> {
        if payload.len() < 240 || payload[0] != 2 || payload[236..240] != [99, 130, 83, 99] {
            return None;
        }
        let xid = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&payload[28..34]);
        let giaddr = Ipv4Addr::new(payload[24], payload[25], payload[26], payload[27]);
        let pending = self.pending_relays.get(&(xid, mac))?.clone();
        if pending.expires_at_ms <= now || pending.giaddr != giaddr {
            return None;
        }
        // RFC 2131 §4.1/§4.3.2 + RFC 3046 §2.1: only configured relay servers
        // may answer, and the Server Identifier option must agree with the
        // source address when present.
        if !pending.servers.contains(&server_ip) {
            return None;
        }
        let (msg_type, server_id) = {
            let mut off = 240usize;
            let mut t = None;
            let mut sid = None;
            while off < payload.len() {
                let code = payload[off];
                if code == 255 { break; }
                if code == 0 { off += 1; continue; }
                if off + 2 > payload.len() { break; }
                let len = payload[off + 1] as usize;
                if off + 2 + len > payload.len() { break; }
                if code == 53 && len == 1 {
                    t = Some(payload[off + 2]);
                } else if code == 54 && len == 4 {
                    sid = Some(Ipv4Addr::new(
                        payload[off + 2],
                        payload[off + 3],
                        payload[off + 4],
                        payload[off + 5],
                    ));
                }
                off += 2 + len;
            }
            (t, sid)
        };
        if !matches!(msg_type, Some(2 | 5 | 6)) {
            return None;
        }
        if let Some(sid) = server_id {
            if sid != server_ip || !pending.servers.contains(&sid) {
                return None;
            }
        }
        if matches!(msg_type, Some(5 | 6)) {
            self.pending_relays.remove(&(xid, mac));
        }
        let frame = build_bootp_frame(
            mac,
            [0x02, 0, 0, 0, 0, 0xfe],
            server_ip,
            Ipv4Addr::new(255, 255, 255, 255),
            67,
            68,
            payload,
        );
        Some((pending.vlan, mac, frame))
    }

    pub fn sync_periodic(&mut self, store: &StateStore, now: u64) {
        let due = self.vlans.values().any(|st| now.saturating_sub(st.last_sync_ms) >= SYNC_INTERVAL_MS) || self.vlans.is_empty();
        if due { self.sync_from_store(store, now); }
    }

    fn ensure_loaded(&mut self, store: &StateStore, vlan: u16, now: u64) {
        let due = match self.vlans.get(&vlan) {
            Some(st) => !st.loaded || now.saturating_sub(st.last_sync_ms) >= SYNC_INTERVAL_MS,
            None => true,
        };
        if due { self.sync_from_store(store, now); }
    }

    fn store_lease(store: &StateStore, vlan: u16, lease: &Lease) {
        let ip = Ipv4Addr::from(lease.ip).to_string();
        let key = StateKey::UserField { client: format!("dhcp4:{vlan}"), field: ip };
        let value = serde_json::json!({
            "mac": mac_str(lease.mac),
            "client_id": lease.client_id.as_deref().map(hex_bytes).unwrap_or_default(),
            "hostname": lease.hostname,
            "expires_at_ms": lease.expires_at_ms,
            "owner": lease.owner,
            "partition": lease.partition,
        });
        store.set_local(key, value, Some(lease.expires_at_ms));
    }

    fn release_store(store: &StateStore, vlan: u16, ip: u32, now: u64) {
        let key = StateKey::UserField {
            client: format!("dhcp4:{vlan}"),
            field: Ipv4Addr::from(ip).to_string(),
        };
        store.set_local(key, serde_json::json!({"released": true}), Some(now.saturating_sub(1)));
    }

    fn put_lease(&mut self, store: &StateStore, vlan: u16, lease: Lease) {
        let ip = lease.ip;
        let mac = lease.mac;
        let part = lease.partition;
        Self::store_lease(store, vlan, &lease);
        let st = self.vlans.entry(vlan).or_default();
        if let Some(old_ip) = st.by_mac.get(&mac).copied() {
            if old_ip != ip {
                if let Some(old) = st.by_ip.remove(&old_ip) {
                    if let Some(n) = st.used_by_partition.get_mut(&old.partition) {
                        *n = n.saturating_sub(1);
                    }
                }
            }
        }
        if let Some(old) = st.by_ip.insert(ip, lease) {
            if let Some(n) = st.used_by_partition.get_mut(&old.partition) {
                *n = n.saturating_sub(1);
            }
            if old.mac != mac && st.by_mac.get(&old.mac) == Some(&ip) {
                st.by_mac.remove(&old.mac);
            }
        }
        *st.used_by_partition.entry(part).or_insert(0) += 1;
        st.by_mac.insert(mac, ip);
    }

    fn ip_is_free(&mut self, store: &StateStore, vlan: u16, ip: u32, now: u64) -> bool {
        if self.vlans.entry(vlan).or_default().by_ip.contains_key(&ip) {
            return false;
        }
        store
            .get(
                &StateKey::UserField {
                    client: format!("dhcp4:{vlan}"),
                    field: Ipv4Addr::from(ip).to_string(),
                },
                now,
            )
            .is_none()
    }

    fn drop_lease(&mut self, store: &StateStore, vlan: u16, ip: u32, now: u64) {
        let st = self.vlans.entry(vlan).or_default();
        if let Some(lease) = st.by_ip.remove(&ip) {
            if st.by_mac.get(&lease.mac) == Some(&ip) {
                st.by_mac.remove(&lease.mac);
            }
            if let Some(n) = st.used_by_partition.get_mut(&lease.partition) {
                *n = n.saturating_sub(1);
            }
        }
        Self::release_store(store, vlan, ip, now);
    }
}

impl ManagedDhcp {
    fn find_free_ip(
        store: &StateStore,
        vlan: u16,
        st: &mut VlanState,
        subnet: (u32, u8),
        controller_index: usize,
        controller_count: usize,
        now: u64,
    ) -> Option<(u32, usize)> {
        let (start, end) = dynamic_range(subnet, controller_count)?;
        let (home_start, home_end) = controller_partition(start, end, controller_index, controller_count)?;
        let home_len = home_end - home_start + 1;
        let headroom = (home_len / 10).max(4);
        let parts: Vec<(usize, u32, u32)> = (0..controller_count)
            .filter_map(|i| controller_partition(start, end, i, controller_count).map(|(a, b)| (i, a, b)))
            .collect();
        let free_in = |st: &VlanState, i: usize, a: u32, b: u32| -> u32 {
            let len = b - a + 1;
            len.saturating_sub(st.used_by_partition.get(&i).copied().unwrap_or(0))
        };
        let check = |st: &VlanState, ip: u32| -> bool {
            if st.by_ip.contains_key(&ip) { return false; }
            let key = StateKey::UserField {
                client: format!("dhcp4:{vlan}"),
                field: Ipv4Addr::from(ip).to_string(),
            };
            store.get(&key, now).is_none()
        };
        let scan = |st: &mut VlanState, i: usize, a: u32, b: u32| -> Option<u32> {
            let len = b - a + 1;
            let mut hint = *st.next_ip.get(&i).unwrap_or(&a);
            if hint < a || hint > b { hint = a; }
            for off in 0..len {
                let ip = a + ((hint - a + off) % len);
                if check(st, ip) {
                    st.next_ip.insert(i, if ip == b { a } else { ip + 1 });
                    return Some(ip);
                }
            }
            None
        };
        let home_free = free_in(st, controller_index, home_start, home_end);
        if home_free > headroom {
            if let Some(ip) = scan(st, controller_index, home_start, home_end) {
                return Some((ip, controller_index));
            }
        }
        // Borrow from another partition that still has headroom.
        for &(i, a, b) in &parts {
            if i == controller_index { continue; }
            if free_in(st, i, a, b) > headroom {
                if let Some(ip) = scan(st, i, a, b) { return Some((ip, i)); }
            }
        }
        if home_free > 0 {
            if let Some(ip) = scan(st, controller_index, home_start, home_end) {
                return Some((ip, controller_index));
            }
        }
        for &(i, a, b) in &parts {
            if i == controller_index { continue; }
            if let Some(ip) = scan(st, i, a, b) { return Some((ip, i)); }
        }
        None
    }

    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn handle_request(
        &mut self,
        store: &Arc<StateStore>,
        vlan: u16,
        frame: &[u8],
        server_mac: [u8; 6],
        now: u64,
    ) -> ManagedOutcome {
        let Some(cfg) = load_vlan_config(store, vlan, now) else { return ManagedOutcome::NotManaged; };
        let Some(req) = parse_request(frame) else { return ManagedOutcome::Consumed; };
        self.ensure_loaded(store, vlan, now);
        if let Some(subnet) = cfg.subnet_ipv4 {
            let should_warn = self.vlans.get(&vlan).is_none_or(|st| !st.warned_pool);
            if should_warn {
                let (_, count) = controller_index_and_count(store, now);
                let cidr = format!("{}/{}", Ipv4Addr::from(subnet.0), subnet.1);
                for w in partition_warnings(&cidr, count) {
                    eprintln!("managed dhcp warning: vlan {vlan}: {w}");
                }
                self.vlans.entry(vlan).or_default().warned_pool = true;
            }
        }
        // External DHCPv4 relay (RFC 3046/§2131 §4.1): increment hops,
        // set giaddr, and remember (xid, chaddr) for the server reply.
        if !cfg.dhcp_relay.is_empty() {
            if req.msg_type != 1 && req.msg_type != 3 && req.msg_type != 4 && req.msg_type != 7 && req.msg_type != 8 {
                return ManagedOutcome::Consumed;
            }
            let Some(subnet) = cfg.subnet_ipv4 else { return ManagedOutcome::Consumed; };
            let Some((off, len)) = extract_bootp(frame) else { return ManagedOutcome::Consumed; };
            let mut payload = frame[off..off + len].to_vec();
            if payload.len() < 240 { return ManagedOutcome::Consumed; }
            if payload[3] >= 16 { return ManagedOutcome::Consumed; }
            payload[3] = payload[3].saturating_add(1);
            let (controller_index, _) = controller_index_and_count(store, now);
            let giaddr = Ipv4Addr::from(subnet.0.saturating_add(controller_index as u32 + 2));
            payload[24..28].copy_from_slice(&giaddr.octets());
            self.pending_relays.retain(|_, p| p.expires_at_ms > now);
            self.pending_relays.insert(
                (req.xid, req.mac),
                PendingRelay {
                    vlan,
                    giaddr,
                    servers: cfg.dhcp_relay.clone(),
                    expires_at_ms: now.saturating_add(60_000),
                },
            );
            return ManagedOutcome::Relay { servers: cfg.dhcp_relay.clone(), payload };
        }

        // DHCPDECLINE (4) / DHCPRELEASE (7): release the client's lease
        // (RFC 2131 §3.1/§4.3.3).
        match req.msg_type {
            4 => {
                if let Some(ip) = req.requested_ip.or_else(|| {
                    if req.ciaddr == [0; 4] { None } else { Some(u32::from_be_bytes(req.ciaddr)) }
                }) {
                    self.drop_lease(store, vlan, ip, now);
                }
                return ManagedOutcome::Consumed;
            }
            7 => {
                if let Some(ip) = self.vlans.get(&vlan).and_then(|st| st.by_mac.get(&req.mac).copied()) {
                    self.drop_lease(store, vlan, ip, now);
                }
                return ManagedOutcome::Consumed;
            }
            _ => {}
        }
        if req.msg_type != 1 && req.msg_type != 3 && req.msg_type != 8 { return ManagedOutcome::Consumed; }

        // IPv6-only routed interface: answer DHCPv4 with RFC 8925 option 108
        // and no IPv4 lease. This is the exact case option 108 is designed for.
        if cfg.subnet_ipv4.is_none() {
            let Some(secs) = cfg.ipv6_only_preferred else { return ManagedOutcome::Consumed; };
            if !req.prl.contains(&108) { return ManagedOutcome::Consumed; }
            let server_id = Ipv4Addr::new(169, 254, server_mac[4], server_mac[5]);
            let msg_type = if req.msg_type == 1 { 2 } else { 5 };
            return ManagedOutcome::Reply(build_reply(
                &req, msg_type, 0, 0, server_id, &cfg, server_mac, None, Some(secs),
            ));
        }
        let subnet = cfg.subnet_ipv4.unwrap();
        let server_id = cfg.gateway().unwrap();
        if let Some(sid) = req.server_id {
            if sid != u32::from(server_id) {
                return ManagedOutcome::Consumed;
            }
        }
        if let Some(secs) = cfg.ipv6_only_preferred {
            if req.prl.contains(&108) && (req.msg_type == 1 || req.msg_type == 3) {
                let msg_type = if req.msg_type == 1 { 2 } else { 5 };
                return ManagedOutcome::Reply(build_reply(
                    &req, msg_type, 0, 0, server_id, &cfg, server_mac, None, Some(secs),
                ));
            }
        }

        let (controller_index, controller_count) = controller_index_and_count(store, now);
        let owner = store.controller_id().to_string();
        let existing = self.vlans.get(&vlan).and_then(|st| st.by_mac.get(&req.mac).copied())
            .and_then(|ip| self.vlans.get(&vlan).and_then(|st| st.by_ip.get(&ip).cloned()))
            .filter(|l| l.expires_at_ms > now);

        // DHCPDISCOVER -> DHCPOFFER (1->2), DHCPREQUEST -> DHCPACK/NAK
        // (3->5/6), DHCPINFORM -> DHCPACK (8->5) per RFC 2131 §4.3.
        match req.msg_type {
            1 => {
                let lease = if let Some(mut lease) = existing {
                    lease.expires_at_ms = now.saturating_add(u64::from(OFFER_LEASE_SECONDS) * 1000);
                    lease.hostname.clone_from(&req.hostname);
                    lease.client_id.clone_from(&req.client_id);
                    lease
                } else {
                    let Some((ip, partition)) = ({
                        let st = self.vlans.entry(vlan).or_default();
                        Self::find_free_ip(store, vlan, st, subnet, controller_index, controller_count, now)
                    }) else { return ManagedOutcome::Consumed; };
                    Lease {
                        ip,
                        mac: req.mac,
                        client_id: req.client_id.clone(),
                        hostname: req.hostname.clone(),
                        expires_at_ms: now.saturating_add(u64::from(OFFER_LEASE_SECONDS) * 1000),
                        owner,
                        partition,
                    }
                };
                let ip = lease.ip;
                self.put_lease(store, vlan, lease);
                ManagedOutcome::Reply(build_reply(
                    &req, 2, ip, 0, server_id, &cfg, server_mac, Some(OFFER_LEASE_SECONDS), None,
                ))
            }
            3 => {
                let wanted = req.requested_ip.or_else(|| {
                    if req.ciaddr == [0; 4] { None } else { Some(u32::from_be_bytes(req.ciaddr)) }
                });
                let Some((start, end)) = dynamic_range(subnet, controller_count) else { return ManagedOutcome::Consumed };
                let in_pool = |ip: u32| ip >= start && ip <= end;
                if let Some(mut lease) = existing {
                    if let Some(want) = wanted {
                        if want != lease.ip {
                            let free = in_pool(want) && self.ip_is_free(store, vlan, want, now);
                            if free {
                                lease.ip = want;
                                lease.partition = partition_index_for_ip(start, end, want, controller_count)
                                    .unwrap_or(lease.partition);
                            } else {
                                return ManagedOutcome::Reply(build_reply(
                                    &req, 6, 0, 0, server_id, &cfg, server_mac, None, None,
                                ));
                            }
                        }
                    }
                    lease.expires_at_ms = now.saturating_add(u64::from(DEFAULT_LEASE_SECONDS) * 1000);
                    lease.hostname.clone_from(&req.hostname);
                    lease.client_id.clone_from(&req.client_id);
                    let ip = lease.ip;
                    self.put_lease(store, vlan, lease);
                    ManagedOutcome::Reply(build_reply(
                        &req, 5, ip, u32::from_be_bytes(req.ciaddr), server_id, &cfg, server_mac,
                        Some(DEFAULT_LEASE_SECONDS), None,
                    ))
                } else if let Some(ip) = wanted.filter(|ip| {
                    in_pool(*ip) && self.ip_is_free(store, vlan, *ip, now)
                }) {
                    let partition = partition_index_for_ip(start, end, ip, controller_count).unwrap_or(controller_index);
                    let lease = Lease {
                        ip, mac: req.mac, client_id: req.client_id.clone(),
                        hostname: req.hostname.clone(),
                        expires_at_ms: now.saturating_add(u64::from(DEFAULT_LEASE_SECONDS) * 1000),
                        owner, partition,
                    };
                    self.put_lease(store, vlan, lease);
                    ManagedOutcome::Reply(build_reply(
                        &req, 5, ip, u32::from_be_bytes(req.ciaddr), server_id, &cfg, server_mac,
                        Some(DEFAULT_LEASE_SECONDS), None,
                    ))
                } else {
                    ManagedOutcome::Reply(build_reply(
                        &req, 6, 0, 0, server_id, &cfg, server_mac, None, None,
                    ))
                }
            }
            8 => ManagedOutcome::Reply(build_reply(
                &req, 5, 0, u32::from_be_bytes(req.ciaddr), server_id, &cfg, server_mac, None, None,
            )),
            _ => ManagedOutcome::Consumed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StateKey;
    use serde_json::json;

    fn seed_vlan(store: &StateStore, subnet4: Option<&str>, subnet6: Option<&str>, v6only: Option<u32>) {
        store.set_local(
            StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            json!(["controller0", "controller1"]),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "vlan:100".into(), field: "config".into() },
            json!({
                "routed_interface": {
                    "dhcp": true,
                    "subnet_ipv4": subnet4,
                    "subnet_ipv6": subnet6,
                    "ipv6_only_preferred": v6only,
                    "router_advertisements": true,
                    "name_servers": ["10.0.0.53"],
                }
            }),
            None,
        );
    }

    fn request_frame(msg_type: u8, mac: [u8; 6], xid: u32, requested: Option<u32>, server: Option<u32>, prl: &[u8]) -> Vec<u8> {
        let mut bootp = vec![0u8; 240];
        bootp[0] = 1;
        bootp[1] = 1;
        bootp[2] = 6;
        bootp[4..8].copy_from_slice(&xid.to_be_bytes());
        bootp[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
        bootp[28..34].copy_from_slice(&mac);
        bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        let mut opts = Vec::new();
        push_option(&mut opts, 53, &[msg_type]);
        if let Some(ip) = requested { push_option(&mut opts, 50, &ip.to_be_bytes()); }
        if let Some(ip) = server { push_option(&mut opts, 54, &ip.to_be_bytes()); }
        if !prl.is_empty() { push_option(&mut opts, 55, prl); }
        opts.push(255);
        bootp.extend_from_slice(&opts);
        bootp.resize(300, 0);
        let udp_len = 8 + bootp.len();
        let mut udp = vec![0u8; 8 + bootp.len()];
        udp[0..2].copy_from_slice(&68u16.to_be_bytes());
        udp[2..4].copy_from_slice(&67u16.to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        udp[8..].copy_from_slice(&bootp);
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip.extend_from_slice(&udp);
        let mut frame = vec![0xffu8; 6];
        frame.extend_from_slice(&mac);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame
    }

    fn reply_option(reply: &[u8], code: u8) -> Option<Vec<u8>> {
        if reply.len() < 14 + 20 + 8 + 240 { return None; }
        let ihl = (reply[14] & 0x0f) as usize * 4;
        let bootp = &reply[14 + ihl + 8..];
        let mut off = 240;
        while off < bootp.len() {
            let c = bootp[off];
            if c == 255 { break; }
            if c == 0 { off += 1; continue; }
            if off + 2 > bootp.len() { break; }
            let len = bootp[off + 1] as usize;
            if off + 2 + len > bootp.len() { break; }
            if c == code { return Some(bootp[off + 2..off + 2 + len].to_vec()); }
            off += 2 + len;
        }
        None
    }

    fn reply_yiaddr(reply: &[u8]) -> Ipv4Addr {
        let ihl = (reply[14] & 0x0f) as usize * 4;
        let bootp = &reply[14 + ihl + 8..];
        Ipv4Addr::new(bootp[16], bootp[17], bootp[18], bootp[19])
    }

    #[test]
    fn dhcp_relay_sets_giaddr_and_returns_server_reply_to_client() {
        let store = Arc::new(StateStore::new("controller0"));
        store.set_local(
            StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            json!(["controller0", "controller1"]),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "vlan:100".into(), field: "config".into() },
            json!({
                "routed_interface": {
                    "dhcp": true,
                    "subnet_ipv4": "10.0.100.0/24",
                    "subnet_ipv6": null,
                    "ipv6_only_preferred": null,
                    "dhcp_relay": ["10.0.0.10"],
                    "router_advertisements": false,
                    "name_servers": ["10.0.0.53"],
                }
            }),
            None,
        );
        let mac = [0x02, 0, 0, 0, 0, 9];
        let disc = request_frame(1, mac, 0x4444, None, None, &[1, 3, 6]);
        let mut managed = ManagedDhcp::new();
        let (servers, payload) = match managed.handle_request(&store, 100, &disc, [0x02, 0, 0, 0, 0, 0xfe], 1_000) {
            ManagedOutcome::Relay { servers, payload } => (servers, payload),
            other => panic!("expected relay outcome, got {other:?}"),
        };
        assert_eq!(servers, vec![Ipv4Addr::new(10, 0, 0, 10)]);
        assert_eq!(payload[3], 1, "relay hops incremented");
        assert_eq!(&payload[24..28], &[10, 0, 100, 2], "giaddr is controller internal address");

        let mut reply = vec![0u8; 244];
        reply[0] = 2;
        reply[1] = 1;
        reply[2] = 6;
        reply[4..8].copy_from_slice(&0x4444u32.to_be_bytes());
        reply[16..20].copy_from_slice(&[10, 0, 100, 5]);
        reply[24..28].copy_from_slice(&[10, 0, 100, 2]);
        reply[28..34].copy_from_slice(&mac);
        reply[236..240].copy_from_slice(&[99, 130, 83, 99]);
        reply[240..244].copy_from_slice(&[53, 1, 5, 255]);
        let (vlan, got_mac, frame) = managed.handle_relay_reply(
            &store, &reply, Ipv4Addr::new(10, 0, 0, 10), 2_000,
        ).expect("relay reply matched pending request");
        assert_eq!(vlan, 100);
        assert_eq!(got_mac, mac);
        let msg = crate::ha::parse_dhcpv4(&frame).unwrap();
        assert_eq!(msg.msg_type, Some(5));
        assert_eq!(msg.yiaddr, [10, 0, 100, 5]);
        assert_eq!(&frame[14 + 12..14 + 16], &[10, 0, 0, 10], "reply source is DHCP server");

        // Server-source and Server Identifier validation (RFC 2131 §4.3.2).
        let disc2 = request_frame(1, mac, 0x5555, None, None, &[1, 3, 6]);
        assert!(matches!(
            managed.handle_request(&store, 100, &disc2, [0x02, 0, 0, 0, 0, 0xfe], 3_000),
            ManagedOutcome::Relay { .. }
        ));
        let mut reply2 = vec![0u8; 250];
        reply2[0] = 2;
        reply2[1] = 1;
        reply2[2] = 6;
        reply2[4..8].copy_from_slice(&0x5555u32.to_be_bytes());
        reply2[16..20].copy_from_slice(&[10, 0, 100, 6]);
        reply2[24..28].copy_from_slice(&[10, 0, 100, 2]);
        reply2[28..34].copy_from_slice(&mac);
        reply2[236..240].copy_from_slice(&[99, 130, 83, 99]);
        // Options: msg type ACK, server id 10.0.0.10, end.
        reply2[240..250].copy_from_slice(&[
            53, 1, 5,
            54, 4, 10, 0, 0, 10,
            255,
        ]);
        assert!(
            managed.handle_relay_reply(&store, &reply2, Ipv4Addr::new(10, 0, 0, 99), 4_000).is_none(),
            "reply from non-configured server must be dropped"
        );
        // Spoofed Server Identifier option disagrees with the source.
        reply2[245] = 11;
        assert!(
            managed.handle_relay_reply(&store, &reply2, Ipv4Addr::new(10, 0, 0, 10), 4_000).is_none(),
            "mismatched Server Identifier must be dropped"
        );
        reply2[245] = 10;
        let ok = managed
            .handle_relay_reply(&store, &reply2, Ipv4Addr::new(10, 0, 0, 10), 4_000)
            .expect("configured server reply accepted");
        assert_eq!(ok.0, 100);
    }

    #[test]
    fn sync_from_store_decodes_hex_client_id_and_keeps_none() {
        let store = StateStore::new("controller0");
        let now = 10_000u64;
        let mac = [0x02, 0, 0, 0, 0, 0x11];
        store.set_local(
            StateKey::UserField { client: "dhcp4:100".into(), field: "10.0.100.5".into() },
            json!({"mac": "02:00:00:00:00:11", "client_id": "0102ab", "expires_at_ms": now + 60_000}),
            Some(now + 60_000),
        );
        store.set_local(
            StateKey::UserField { client: "dhcp4:100".into(), field: "10.0.100.6".into() },
            json!({"mac": "02:00:00:00:00:12", "client_id": "", "expires_at_ms": now + 60_000}),
            Some(now + 60_000),
        );
        let mut managed = ManagedDhcp::new();
        managed.sync_from_store(&store, now);
        let st = managed.vlans.get(&100).expect("vlan synced");
        let l5 = st.by_ip.get(&u32::from(Ipv4Addr::new(10, 0, 100, 5))).unwrap();
        assert_eq!(l5.client_id.as_deref(), Some(&[1u8, 2, 0xab][..]));
        let l6 = st.by_ip.get(&u32::from(Ipv4Addr::new(10, 0, 100, 6))).unwrap();
        assert_eq!(l6.client_id, None);
        let _ = mac;
    }

    #[test]
    fn put_lease_replaces_previous_mac_mapping_and_ip_is_free_checks_store() {
        let store = StateStore::new("controller0");
        let now = 10_000u64;
        let mut managed = ManagedDhcp::new();
        let a = [0x02, 0, 0, 0, 0, 0x21];
        let b = [0x02, 0, 0, 0, 0, 0x22];
        let ip = u32::from(Ipv4Addr::new(10, 0, 100, 7));
        let lease = |mac, owner: &str| Lease {
            ip,
            mac,
            client_id: None,
            hostname: None,
            expires_at_ms: now + 60_000,
            owner: owner.into(),
            partition: 0,
        };
        managed.put_lease(&store, 100, lease(a, "controller0"));
        managed.put_lease(&store, 100, lease(b, "controller0"));
        let st = managed.vlans.get(&100).unwrap();
        assert_eq!(st.by_ip.get(&ip).unwrap().mac, b);
        assert_eq!(st.by_mac.get(&a), None);
        assert_eq!(st.by_mac.get(&b), Some(&ip));
        assert_eq!(st.used_by_partition.get(&0).copied(), Some(1));

        let remote = u32::from(Ipv4Addr::new(10, 0, 100, 8));
        store.set_local(
            StateKey::UserField { client: "dhcp4:100".into(), field: "10.0.100.8".into() },
            json!({"mac": "02:00:00:00:00:23"}),
            Some(now + 60_000),
        );
        assert!(!managed.ip_is_free(&store, 100, remote, now));
        assert!(managed.ip_is_free(&store, 100, u32::from(Ipv4Addr::new(10, 0, 100, 9)), now));
    }

    #[test]
    fn fleet_warnings_use_controller_count() {
        let kdl = r#"site "lab" {
    name-server "10.0.0.53"
}
vlans {
    vlan vlan100 {
        vlan-id 100
        routed-interface {
            subnet-ipv4 "10.0.100.0/24"
        }
    }
}
"#;
        let fleet = crate::fleet::parse_kdl(kdl).unwrap();
        assert!(fleet_warnings(&fleet, 2).is_empty());
        let warnings = fleet_warnings(&fleet, 10);
        assert!(warnings.iter().any(|w| w.contains("only 24")), "{warnings:?}");
    }

    #[test]
    fn managed_mode_wiring_contract() {
        let proxy = include_str!("proxy_io.rs");
        assert!(proxy.contains("managed_dhcp.handle_request"), "proxy must dispatch managed DHCP");
        assert!(proxy.contains("ManagedOutcome::Reply"), "proxy must send managed replies to client");
        assert!(proxy.contains("ManagedOutcome::Relay") && proxy.contains("proxy-dhcp-relay"),
            "proxy must support L3 DHCP relay socket handling");
        let lib = include_str!("lib.rs");
        assert!(lib.contains("dhcp_snapshot") && lib.contains("dhcp_entries"), "lease state must have a dedicated replicated index");
        let ts = include_str!("tunnel_state.rs");
        assert!(!ts.contains("/etc/dhcp/dhcpd.conf") && !ts.contains("render_dhcpd_conf"), "routed mode must not run an external DHCP server");
        let cfg = include_str!("config.rs");
        assert!(cfg.contains("ipv6-only-preferred") && !cfg.contains("dhcp-mode"));
    }

    #[test]
    fn partitions_dynamic_range_and_warns_on_small_pools() {
        let parsed = parse_ipv4_cidr("10.0.100.0/24").unwrap();
        let (start, end) = dynamic_range(parsed, 2).unwrap();
        assert_eq!(Ipv4Addr::from(start), Ipv4Addr::new(10, 0, 100, 5));
        assert_eq!(Ipv4Addr::from(end), Ipv4Addr::new(10, 0, 100, 254));
        let (a0, b0) = controller_partition(start, end, 0, 2).unwrap();
        let (a1, b1) = controller_partition(start, end, 1, 2).unwrap();
        assert_eq!((Ipv4Addr::from(a0), Ipv4Addr::from(b0)), (Ipv4Addr::new(10, 0, 100, 5), Ipv4Addr::new(10, 0, 100, 129)));
        assert_eq!((Ipv4Addr::from(a1), Ipv4Addr::from(b1)), (Ipv4Addr::new(10, 0, 100, 130), Ipv4Addr::new(10, 0, 100, 254)));
        assert!(partition_warnings("10.0.100.0/24", 2).is_empty());
        let warn = partition_warnings("10.0.100.0/24", 10);
        assert!(warn.iter().any(|w| w.contains("only 24")), "{warn:?}");
        let parsed15 = parse_ipv4_cidr("10.0.0.0/15").unwrap();
        assert!(partition_warnings("10.0.0.0/15", 10).is_empty(), "{:?}", partition_warnings("10.0.0.0/15", 10));
        let (s15, e15) = dynamic_range(parsed15, 10).unwrap();
        let (a, b) = controller_partition(s15, e15, 0, 10).unwrap();
        assert!(b - a + 1 >= 13_000);
    }

    #[test]
    fn discover_request_ack_and_release_use_managed_lease() {
        let store = Arc::new(StateStore::new("controller0"));
        seed_vlan(&store, Some("10.0.100.0/24"), Some("2001:db8:100::/64"), None);
        let mac = [0x02, 0, 0, 0, 0, 1];
        let mut managed = ManagedDhcp::new();
        let disc = request_frame(1, mac, 0x1122_3344, None, None, &[1, 3, 6, 15, 51]);
        let reply = match managed.handle_request(&store, 100, &disc, [0x02, 0, 0, 0, 0, 0xfe], 1_000) {
            ManagedOutcome::Reply(r) => r,
            other => panic!("expected offer, got {other:?}"),
        };
        let offer = crate::ha::parse_dhcpv4(&reply).unwrap();
        assert_eq!(offer.msg_type, Some(2));
        assert_eq!(offer.yiaddr, [10, 0, 100, 5]);
        let key = StateKey::UserField { client: "dhcp4:100".into(), field: "10.0.100.5".into() };
        let stored = store.get(&key, 1_000).expect("offer lease stored");
        assert_eq!(stored["mac"], "02:00:00:00:00:01");

        let req = request_frame(3, mac, 0x1122_3344, Some(u32::from(Ipv4Addr::new(10, 0, 100, 5))), Some(u32::from(Ipv4Addr::new(10, 0, 100, 1))), &[1, 3, 6, 15, 51]);
        let ack_reply = match managed.handle_request(&store, 100, &req, [0x02, 0, 0, 0, 0, 0xfe], 2_000) {
            ManagedOutcome::Reply(r) => r,
            other => panic!("expected ack, got {other:?}"),
        };
        let ack = crate::ha::parse_dhcpv4(&ack_reply).unwrap();
        assert_eq!(ack.msg_type, Some(5));
        assert_eq!(ack.yiaddr, [10, 0, 100, 5]);
        assert_eq!(reply_option(&ack_reply, 1), Some(vec![255, 255, 255, 0]));
        assert_eq!(reply_option(&ack_reply, 3), Some(vec![10, 0, 100, 1]));
        assert_eq!(reply_option(&ack_reply, 6), Some(vec![10, 0, 0, 53]));

        let rel = request_frame(7, mac, 0x1122_3344, None, None, &[]);
        assert_eq!(managed.handle_request(&store, 100, &rel, [0x02, 0, 0, 0, 0, 0xfe], 3_000), ManagedOutcome::Consumed);
        assert!(store.get(&key, 3_000).is_none());
    }

    #[test]
    fn allocator_borrows_from_other_partition_when_home_fills() {
        let store = Arc::new(StateStore::new("controller0"));
        seed_vlan(&store, Some("10.0.100.0/27"), None, None);
        let mut managed = ManagedDhcp::new();
        let mut ips = Vec::new();
        for i in 0..10u8 {
            let mac = [0x02, 0, 0, 0, 1, i + 1];
            let disc = request_frame(1, mac, 100 + u32::from(i), None, None, &[1, 3, 6]);
            let reply = match managed.handle_request(&store, 100, &disc, [0x02, 0, 0, 0, 0, 0xfe], 1_000) {
                ManagedOutcome::Reply(r) => r,
                other => panic!("expected offer for {i}, got {other:?}"),
            };
            ips.push(reply_yiaddr(&reply));
        }
        // Home partition for controller0 on a /27 is .5-.17; the tenth
        // lease is borrowed from controller1's .18-.30 partition.
        assert_eq!(ips[9], Ipv4Addr::new(10, 0, 100, 18), "{ips:?}");
        assert!(ips[..9].iter().all(|ip| ip.octets()[3] >= 5 && ip.octets()[3] <= 17));
    }

    #[test]
    fn dhcp_inform_decline_nak_and_relay_limits() {
        let store = Arc::new(StateStore::new("controller0"));
        seed_vlan(&store, Some("10.0.100.0/24"), None, None);
        let mac = [0x02, 0, 0, 0, 0, 0x21];
        let mut managed = ManagedDhcp::new();
        // DHCPINFORM: ACK with yiaddr=0, ciaddr preserved, config options present.
        let mut inform = request_frame(8, mac, 0x7001, None, None, &[1, 3, 6]);
        inform[42 + 12..42 + 16].copy_from_slice(&[10, 0, 100, 5]);
        let reply = match managed.handle_request(&store, 100, &inform, [0x02, 0, 0, 0, 0, 0xfe], 1_000) {
            ManagedOutcome::Reply(r) => r, other => panic!("expected inform ACK, got {other:?}"),
        };
        let msg = crate::ha::parse_dhcpv4(&reply).unwrap();
        assert_eq!(msg.msg_type, Some(5));
        assert_eq!(msg.yiaddr, [0, 0, 0, 0]);
        assert_eq!(msg.ciaddr, [10, 0, 100, 5]);
        assert!(reply_option(&reply, 1).is_some());
        assert!(reply_option(&reply, 3).is_some());
        assert!(reply_option(&reply, 6).is_some());

        // Allocate a lease, then DHCPDECLINE it and verify it is released.
        let disc = request_frame(1, mac, 0x7002, None, None, &[1, 3, 6]);
        let offer = match managed.handle_request(&store, 100, &disc, [0x02, 0, 0, 0, 0, 0xfe], 2_000) {
            ManagedOutcome::Reply(r) => r, other => panic!("expected offer, got {other:?}"),
        };
        let ip = reply_yiaddr(&offer);
        let req = request_frame(3, mac, 0x7002, Some(u32::from(ip)), Some(u32::from(Ipv4Addr::new(10, 0, 100, 1))), &[1, 3, 6]);
        assert!(matches!(managed.handle_request(&store, 100, &req, [0x02, 0, 0, 0, 0, 0xfe], 3_000), ManagedOutcome::Reply(_)));
        let key = StateKey::UserField { client: "dhcp4:100".into(), field: ip.to_string() };
        assert!(store.get(&key, 3_000).is_some());
        let decline = request_frame(4, mac, 0x7003, Some(u32::from(ip)), None, &[]);
        assert!(matches!(managed.handle_request(&store, 100, &decline, [0x02, 0, 0, 0, 0, 0xfe], 4_000), ManagedOutcome::Consumed));
        assert!(store.get(&key, 4_000).is_none(), "DECLINE must release lease");

        // Requesting an address outside the pool yields DHCPNAK.
        let bad = request_frame(3, mac, 0x7004, Some(u32::from(Ipv4Addr::new(10, 0, 100, 1))), None, &[1, 3, 6]);
        let nak = match managed.handle_request(&store, 100, &bad, [0x02, 0, 0, 0, 0, 0xfe], 5_000) {
            ManagedOutcome::Reply(r) => r, other => panic!("expected NAK, got {other:?}"),
        };
        assert_eq!(crate::ha::parse_dhcpv4(&nak).unwrap().msg_type, Some(6));
        // Wrong server identifier is ignored.
        let wrong = request_frame(3, mac, 0x7005, None, Some(u32::from(Ipv4Addr::new(10, 0, 100, 99))), &[1, 3, 6]);
        assert!(matches!(managed.handle_request(&store, 100, &wrong, [0x02, 0, 0, 0, 0, 0xfe], 6_000), ManagedOutcome::Consumed));

        // Relay hop limit: 16 is dropped, 15 becomes 16.
        let store2 = Arc::new(StateStore::new("controller0"));
        store2.set_local(
            StateKey::UserField { client: "vlan:100".into(), field: "config".into() },
            json!({"routed_interface": {"dhcp": true, "subnet_ipv4": "10.0.100.0/24",
                "dhcp_relay": ["10.0.0.10"], "router_advertisements": false}}),
            None,
        );
        let mut managed2 = ManagedDhcp::new();
        let mut frame = request_frame(1, mac, 0x7010, None, None, &[]);
        frame[42 + 3] = 16;
        assert!(matches!(managed2.handle_request(&store2, 100, &frame, [0x02, 0, 0, 0, 0, 0xfe], 1_000), ManagedOutcome::Consumed));
        frame[42 + 3] = 15;
        let (servers, payload) = match managed2.handle_request(&store2, 100, &frame, [0x02, 0, 0, 0, 0, 0xfe], 1_000) {
            ManagedOutcome::Relay { servers, payload } => (servers, payload), other => panic!("expected relay, got {other:?}"),
        };
        assert_eq!(servers, vec![Ipv4Addr::new(10, 0, 0, 10)]);
        assert_eq!(payload[3], 16);
        // Mismatched giaddr and expired pending relay are rejected.
        let mut reply = vec![0u8; 244];
        reply[0] = 2; reply[1] = 1; reply[2] = 6;
        reply[4..8].copy_from_slice(&0x7010u32.to_be_bytes());
        reply[16..20].copy_from_slice(&[10, 0, 100, 5]);
        reply[24..28].copy_from_slice(&[10, 0, 100, 3]); // wrong giaddr
        reply[28..34].copy_from_slice(&mac);
        reply[236..240].copy_from_slice(&[99, 130, 83, 99]);
        reply[240..244].copy_from_slice(&[53, 1, 5, 255]);
        assert!(managed2.handle_relay_reply(&store2, &reply, Ipv4Addr::new(10, 0, 0, 10), 2_000).is_none());
        reply[24..28].copy_from_slice(&[10, 0, 100, 2]);
        assert!(managed2.handle_relay_reply(&store2, &reply, Ipv4Addr::new(10, 0, 0, 10), 61_001).is_none());
    }

    #[test]
    fn rfc8925_option_108_for_ipv6_only_interface() {
        let store = Arc::new(StateStore::new("controller0"));
        seed_vlan(&store, None, Some("2001:db8:100::/64"), Some(1800));
        let mac = [0x02, 0, 0, 0, 0, 2];
        let mut managed = ManagedDhcp::new();
        let disc = request_frame(1, mac, 0x3333, None, None, &[108]);
        let reply = match managed.handle_request(&store, 100, &disc, [0x02, 0, 0, 0, 0, 0xfe], 1_000) {
            ManagedOutcome::Reply(r) => r,
            other => panic!("expected ipv6-only option 108 offer, got {other:?}"),
        };
        let offer = crate::ha::parse_dhcpv4(&reply).unwrap();
        assert_eq!(offer.msg_type, Some(2));
        assert_eq!(offer.yiaddr, [0, 0, 0, 0]);
        assert_eq!(reply_option(&reply, 108), Some(1800u32.to_be_bytes().to_vec()));
    }

    #[test]
    fn leases_replicate_to_peer_controllers() {
        let store0 = Arc::new(StateStore::new("controller0"));
        seed_vlan(&store0, Some("10.0.100.0/24"), None, None);
        store0.set_local(
            StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            json!(["controller0"]),
            None,
        );
        let mac1 = [0x02, 0, 0, 0, 0, 1];
        let disc1 = request_frame(1, mac1, 0x1111, None, None, &[1, 3, 6]);
        let mut managed0 = ManagedDhcp::new();
        let reply0 = match managed0.handle_request(&store0, 100, &disc1, [0x02, 0, 0, 0, 0, 0xfe], 1_000) {
            ManagedOutcome::Reply(r) => r,
            other => panic!("expected offer, got {other:?}"),
        };
        assert_eq!(reply_yiaddr(&reply0), Ipv4Addr::new(10, 0, 100, 4));
        let update = store0.get_update(
            &StateKey::UserField { client: "dhcp4:100".into(), field: "10.0.100.4".into() },
            1_000,
        ).expect("lease state exists");

        let store1 = Arc::new(StateStore::new("controller1"));
        seed_vlan(&store1, Some("10.0.100.0/24"), None, None);
        store1.set_local(
            StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            json!(["controller0"]),
            None,
        );
        store1.apply_remote(update);
        let mac2 = [0x02, 0, 0, 0, 0, 2];
        let disc2 = request_frame(1, mac2, 0x2222, None, None, &[1, 3, 6]);
        let mut managed1 = ManagedDhcp::new();
        let reply1 = match managed1.handle_request(&store1, 100, &disc2, [0x02, 0, 0, 0, 0, 0xfe], 1_000) {
            ManagedOutcome::Reply(r) => r,
            other => panic!("expected offer on peer, got {other:?}"),
        };
        assert_eq!(reply_yiaddr(&reply1), Ipv4Addr::new(10, 0, 100, 5));
    }

    #[test]
    fn rfc8925_option_108_for_ipv6_mostly() {
        let store = Arc::new(StateStore::new("controller0"));
        seed_vlan(&store, Some("10.0.100.0/24"), Some("2001:db8:100::/64"), Some(1800));
        let mac = [0x02, 0, 0, 0, 0, 2];
        let mut managed = ManagedDhcp::new();
        let disc = request_frame(1, mac, 0x2222, None, None, &[1, 3, 6, 108]);
        let reply = match managed.handle_request(&store, 100, &disc, [0x02, 0, 0, 0, 0, 0xfe], 1_000) {
            ManagedOutcome::Reply(r) => r,
            other => panic!("expected option 108 offer, got {other:?}"),
        };
        let offer = crate::ha::parse_dhcpv4(&reply).unwrap();
        assert_eq!(offer.msg_type, Some(2));
        assert_eq!(offer.yiaddr, [0, 0, 0, 0]);
        assert_eq!(reply_option(&reply, 108), Some(1800u32.to_be_bytes().to_vec()));
        assert!(store.get(&StateKey::UserField { client: "dhcp4:100".into(), field: "10.0.100.5".into() }, 1_000).is_none());

        // Client that does not request option 108 still gets IPv4.
        let disc4 = request_frame(1, mac, 0x2223, None, None, &[1, 3, 6]);
        let reply4 = match managed.handle_request(&store, 100, &disc4, [0x02, 0, 0, 0, 0, 0xfe], 2_000) {
            ManagedOutcome::Reply(r) => r,
            other => panic!("expected ipv4 offer, got {other:?}"),
        };
        assert_eq!(reply_yiaddr(&reply4), Ipv4Addr::new(10, 0, 100, 5));
        assert!(reply_option(&reply4, 108).is_none());

    }
}

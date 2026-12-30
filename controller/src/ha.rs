//! High-availability primitives for the locked HA/failover/high-density design.
//!
//! This module holds pure, testable pieces shared by the controller and the
//! AP tunnel fast path:
//! - deterministic controller-pair assignment (up to 10 controllers, 2 per AP);
//! - source-MAC owner selection matching `ap/l2tun`'s FNV-1a hash;
//! - exact-copy Router Advertisement cache/unicast relay helpers;
//! - L2 destination classification for unknown-unicast drop policy.
//!
//! Protocol references: RFC 826 (ARP request/reply/GARP), RFC 4861 §4.1
//! (Router Solicitation), §4.2/§6.1.2 (RA validation), §4.3/§4.4/§7.2.4/
//! §7.2.6/§7.2.8 (NS/NA/unsolicited/proxy NA), RFC 4862 §5.4 (DAD),
//! RFC 2131/2132 (`DHCPv4`), RFC 8415 §7.3/§9/§11.2/§11.4/§21.2 (`DHCPv6`),
//! and RFC 1071/791/768/4443/8200 (checksums and IP headers).

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const MAX_CONTROLLERS: usize = 10;

/// FNV-1a 32-bit hash over a 6-byte source MAC, matching `l2tun_select_peer()`.
#[must_use] pub fn mac_hash_index(mac: &[u8; 6]) -> usize {
    let mut h = crate::wire::FNV1A_OFFSET_BASIS;
    for b in mac {
        h = (h ^ u32::from(*b)).wrapping_mul(crate::wire::FNV1A_PRIME);
    }
    (h & 1) as usize
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn parse_mac(mac: &str) -> Result<[u8; 6], String> {
    crate::splitmac::parse_mac(mac).ok_or_else(|| format!("invalid MAC '{mac}'"))
}

/// Select the active owner for a client source MAC from an AP's controller pair.
/// Pair order must be identical on the AP and all controllers.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn select_owner<'a>(pair: &'a [String], src_mac: &str) -> Result<&'a str, String> {
    if pair.is_empty() {
        return Err("empty controller pair".into());
    }
    if pair.len() == 1 {
        return Ok(&pair[0]);
    }
    if pair.len() > 2 {
        return Err("an AP may have at most two controller tunnels".into());
    }
    let mac = parse_mac(src_mac)?;
    Ok(&pair[mac_hash_index(&mac)])
}

/// Assign every AP exactly two controllers (or one in single-controller mode)
/// while balancing terminations across up to 10 controllers. Assignment is
/// deterministic for a given controller/AP set.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn assign_controller_pairs(
    controllers: &[String],
    aps: &[String],
) -> Result<HashMap<String, Vec<String>>, String> {
    let mut ctrls: Vec<String> = controllers
        .iter()
        .filter(|c| !c.trim().is_empty())
        .cloned()
        .collect();
    ctrls.sort();
    ctrls.dedup();
    if ctrls.is_empty() {
        return Err("no controllers configured".into());
    }
    if ctrls.len() > MAX_CONTROLLERS {
        return Err(format!("at most {MAX_CONTROLLERS} controllers supported"));
    }
    let mut aps_sorted: Vec<String> = aps.to_vec();
    aps_sorted.sort();
    aps_sorted.dedup();

    let mut counts: HashMap<String, usize> = ctrls.iter().map(|c| (c.clone(), 0)).collect();
    let mut out = HashMap::new();
    for ap in aps_sorted {
        let mut order = ctrls.clone();
        order.sort_by(|a, b| {
            counts
                .get(a)
                .unwrap_or(&0)
                .cmp(counts.get(b).unwrap_or(&0))
                .then_with(|| a.cmp(b))
        });
        let mut pair = Vec::new();
        if let Some(first) = order.first() {
            pair.push(first.clone());
            *counts.get_mut(first).unwrap() += 1;
        }
        if ctrls.len() >= 2 {
            // Pick the next least-loaded controller that is not the first.
            let mut rest: Vec<&String> = order.iter().skip(1).collect();
            rest.sort_by(|a, b| {
                counts
                    .get(*a)
                    .unwrap_or(&0)
                    .cmp(counts.get(*b).unwrap_or(&0))
                    .then_with(|| a.cmp(b))
            });
            if let Some(second) = rest.first() {
                pair.push((*second).clone());
                *counts.get_mut(*second).unwrap() += 1;
            }
        }
        pair.sort();
        out.insert(ap, pair);
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L2DstClass {
    Unicast,
    Broadcast,
    Multicast,
}

#[must_use] pub fn classify_l2_dst(mac: [u8; 6]) -> L2DstClass {
    if mac == [0xff; 6] {
        L2DstClass::Broadcast
    } else if mac[0] & crate::wire::MAC_MULTICAST_BIT != 0 {
        L2DstClass::Multicast
    } else {
        L2DstClass::Unicast
    }
}

/// Locked policy: unknown unicast must be dropped, never flooded to wireless.
#[must_use] pub fn should_deliver_l2(
    dst: [u8; 6],
    known_macs: &HashSet<[u8; 6], impl std::hash::BuildHasher>,
) -> bool {
    match classify_l2_dst(dst) {
        L2DstClass::Unicast => known_macs.contains(&dst),
        // Broadcast/multicast delivery is handled by explicit protocol
        // proxies (ProxyARP/ND, DHCP, RA copies, mDNS whitelist), not here.
        L2DstClass::Broadcast | L2DstClass::Multicast => false,
    }
}

/// Cached genuine Router Advertisement for one VLAN/router.
/// Build an IPv6 Router Solicitation for a VLAN/wired port. Source IPv6 is
/// unspecified and no SLLAO is included; the router answers with its normal
/// multicast RA, which the wired proxy worker snoops into the RA cache.
/// RFC 4861 §4.1/§6.3.7: RS type 133 to all-routers `ff02::2`, hop limit 255,
/// no Source Link-Layer Address option when the source is unspecified.
#[must_use] pub fn build_router_solicitation(src_mac: [u8; 6]) -> Vec<u8> {
    let src_ip = [0u8; 16];
    let mut dst_ip = [0u8; 16];
    dst_ip[0] = 0xff;
    dst_ip[1] = 0x02;
    dst_ip[15] = 0x02;
    let mut icmp = vec![0u8; 8];
    icmp[0] = 133; // Router Solicitation
    let csum = icmpv6_checksum(&src_ip, &dst_ip, &icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    let mut out = Vec::with_capacity(14 + 40 + 8);
    out.extend_from_slice(&[0x33, 0x33, 0, 0, 0, 2]);
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&0x86ddu16.to_be_bytes());
    out.extend_from_slice(&[0x60, 0, 0, 0]);
    out.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    out.push(58);
    out.push(255);
    out.extend_from_slice(&src_ip);
    out.extend_from_slice(&dst_ip);
    out.extend_from_slice(&icmp);
    out
}

/// Gratuitous ARP announcement for an owned IPv4 client, sent on the wired
/// side on ownership takeover so upstream switches/hosts relearn the client's
/// MAC on the new controller port. Sender and target protocol address are the
/// client IP; Ethernet destination is broadcast. ARP operation/fields per
/// RFC 826 (request opcode 1, sender/target protocol address equal).
#[must_use] pub fn build_garp(client_mac: [u8; 6], client_ipv4: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + 28);
    out.extend_from_slice(&[0xff; 6]);
    out.extend_from_slice(&client_mac);
    out.extend_from_slice(&0x0806u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
    out.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    out.push(6);
    out.push(4);
    out.extend_from_slice(&1u16.to_be_bytes()); // ARP request (gratuitous)
    out.extend_from_slice(&client_mac); // sender MAC
    out.extend_from_slice(&client_ipv4); // sender IP == target IP
    out.extend_from_slice(&[0u8; 6]); // target MAC unspecified
    out.extend_from_slice(&client_ipv4);
    out
}

/// Unsolicited Neighbor Advertisement for an owned IPv6 client, sent to the
/// all-nodes multicast group on the wired side on ownership takeover.
/// Exact client MAC/IPv6 identity is preserved; solicited=0, override=1
/// (RFC 4861 §4.4/§7.2.6; target link-layer address option type 2).
#[must_use] pub fn build_unsolicited_na(client_mac: [u8; 6], client_ipv6: [u8; 16]) -> Vec<u8> {
    let mut dst_ip = [0u8; 16];
    dst_ip[0] = 0xff;
    dst_ip[1] = 0x02;
    dst_ip[15] = 0x01;
    let mut icmp = vec![0u8; 24 + 8];
    icmp[0] = 136; // Neighbor Advertisement
    icmp[1] = 0;
    icmp[4] = 0x20; // Override=1, Solicited=0, Router=0
    icmp[8..24].copy_from_slice(&client_ipv6);
    icmp[24] = 2; // target link-layer address
    icmp[25] = 1;
    icmp[26..32].copy_from_slice(&client_mac);
    let csum = icmpv6_checksum(&client_ipv6, &dst_ip, &icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    let mut out = Vec::with_capacity(14 + 40 + icmp.len());
    out.extend_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
    out.extend_from_slice(&client_mac);
    out.extend_from_slice(&0x86ddu16.to_be_bytes());
    out.extend_from_slice(&[0x60, 0, 0, 0]);
    out.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    out.push(58);
    out.push(255);
    out.extend_from_slice(&client_ipv6);
    out.extend_from_slice(&dst_ip);
    out.extend_from_slice(&icmp);
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RaCacheEntry {
    pub vlan: u16,
    pub router_mac: [u8; 6],
    pub router_ipv6: [u8; 16],
    /// Raw IPv6 packet (IPv6 header + `ICMPv6` RA payload), preserved byte-for-byte.
    pub ipv6_packet: Vec<u8>,
    pub router_lifetime_s: u16,
    pub received_ms: u64,
}

impl RaCacheEntry {
    #[must_use] pub fn is_expired(&self, now_ms: u64) -> bool {
        self.router_lifetime_s > 0
            && now_ms.saturating_sub(self.received_ms) > u64::from(self.router_lifetime_s) * 1000
    }

    /// Build an exact L2-unicast copy of the real RA: only the Ethernet
    /// destination changes to the client MAC; router MAC/IPv6 and RA payload
    /// (including checksum) are unchanged.
    #[must_use] pub fn unicast_frame_for(&self, client_mac: [u8; 6]) -> Vec<u8> {
        let mut out = Vec::with_capacity(14 + self.ipv6_packet.len());
        out.extend_from_slice(&client_mac);
        out.extend_from_slice(&self.router_mac);
        out.extend_from_slice(&0x86ddu16.to_be_bytes());
        out.extend_from_slice(&self.ipv6_packet);
        out
    }
}

/// Parse a genuine Ethernet/IPv6/ICMPv6 Router Advertisement frame.
/// Returns None for anything that is not an RA or is malformed.
/// RFC 4861 §6.1.2 validation: link-local source, hop limit 255, `ICMPv6` type
/// 134/code 0, valid checksum (RFC 4443 §2.3), and non-zero option lengths.
#[must_use] pub fn parse_ra_frame(frame: &[u8], vlan: u16, now_ms: u64) -> Option<RaCacheEntry> {
    if frame.len() < 14 + 40 + 16 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x86dd {
        return None;
    }
    let ip = &frame[14..];
    if ip[0] >> 4 != 6 || ip[6] != 58 || ip[7] != 255 {
        return None;
    }
    let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    if payload_len < 16 || ip.len() < 40 + payload_len {
        return None;
    }
    let src_ipv6: [u8; 16] = ip[8..24].try_into().ok()?;
    if src_ipv6[0] != 0xfe || (src_ipv6[1] & 0xc0) != 0x80 {
        return None; // RFC 4861: Router Advertisement source must be link-local
    }
    let dst_ipv6: [u8; 16] = ip[24..40].try_into().ok()?;
    let icmp = &ip[40..40 + payload_len];
    if icmp[0] != 134 || icmp[1] != 0 {
        return None;
    }
    if icmpv6_checksum(&src_ipv6, &dst_ipv6, icmp) != 0 {
        return None;
    }
    if !nd_options_valid(icmp, 16) {
        return None;
    }
    let router_lifetime_s = u16::from_be_bytes([icmp[6], icmp[7]]);
    let mut router_mac = [0u8; 6];
    router_mac.copy_from_slice(&frame[6..12]);
    let mut router_ipv6 = [0u8; 16];
    router_ipv6.copy_from_slice(&ip[8..24]);
    Some(RaCacheEntry {
        vlan,
        router_mac,
        router_ipv6,
        ipv6_packet: ip[..40 + payload_len].to_vec(),
        router_lifetime_s,
        received_ms: now_ms,
    })
}

#[derive(Debug, Default)]
pub struct RaCache {
    by_vlan: HashMap<u16, Vec<RaCacheEntry>>,
}

impl RaCache {
    pub fn update(&mut self, entry: RaCacheEntry) {
        let list = self.by_vlan.entry(entry.vlan).or_default();
        if let Some(existing) = list
            .iter_mut()
            .find(|e| e.router_ipv6 == entry.router_ipv6)
        {
            *existing = entry;
        } else {
            list.push(entry);
        }
    }

    pub fn prune(&mut self, now_ms: u64) {
        for list in self.by_vlan.values_mut() {
            list.retain(|e| !e.is_expired(now_ms));
        }
        self.by_vlan.retain(|_, v| !v.is_empty());
    }

    /// Find a cached genuine router by its link-local/source IPv6 address.
    #[must_use] pub fn router_by_ipv6(&self, ipv6: &[u8; 16], now_ms: u64) -> Option<RaCacheEntry> {
        for list in self.by_vlan.values() {
            for e in list {
                if !e.is_expired(now_ms) && &e.router_ipv6 == ipv6 {
                    return Some(e.clone());
                }
            }
        }
        None
    }

    #[must_use] pub fn for_vlan(&self, vlan: u16, now_ms: u64) -> Vec<RaCacheEntry> {
        self.by_vlan
            .get(&vlan)
            .map(|list| {
                list.iter()
                    .filter(|e| !e.is_expired(now_ms))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}


// ---------------------------------------------------------------------------
// ProxyARP / ProxyND packet helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpRequest {
    pub sender_mac: [u8; 6],
    pub sender_ip: [u8; 4],
    pub target_ip: [u8; 4],
}

#[must_use] pub fn parse_arp_request(frame: &[u8]) -> Option<ArpRequest> {
    if frame.len() < 42 || u16::from_be_bytes([frame[12], frame[13]]) != 0x0806 {
        return None;
    }
    let arp = &frame[14..];
    if u16::from_be_bytes([arp[0], arp[1]]) != 1
        || u16::from_be_bytes([arp[2], arp[3]]) != 0x0800
        || arp[4] != 6
        || arp[5] != 4
        || u16::from_be_bytes([arp[6], arp[7]]) != 1
    {
        return None;
    }
    let mut sender_mac = [0u8; 6];
    sender_mac.copy_from_slice(&arp[8..14]);
    let mut sender_ip = [0u8; 4];
    sender_ip.copy_from_slice(&arp[14..18]);
    let mut target_ip = [0u8; 4];
    target_ip.copy_from_slice(&arp[24..28]);
    Some(ArpRequest { sender_mac, sender_ip, target_ip })
}

/// Build a unicast ARP reply. For transparent `ProxyARP`, `reply_mac` is the
/// real client/target MAC (preserving wired ARP caches across controller
/// failover). RFC 826 packet format/operation: opcode 2, sender is target MAC,
/// target is requester.
#[must_use] pub fn build_arp_reply(req: &ArpRequest, reply_mac: [u8; 6]) -> Vec<u8> {
    let mut out = Vec::with_capacity(42);
    out.extend_from_slice(&req.sender_mac);
    out.extend_from_slice(&reply_mac);
    out.extend_from_slice(&0x0806u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0x0800u16.to_be_bytes());
    out.push(6);
    out.push(4);
    out.extend_from_slice(&2u16.to_be_bytes()); // reply
    out.extend_from_slice(&reply_mac);
    out.extend_from_slice(&req.target_ip);
    out.extend_from_slice(&req.sender_mac);
    out.extend_from_slice(&req.sender_ip);
    out
}

pub(crate) fn icmpv6_checksum(src: &[u8; 16], dst: &[u8; 16], payload: &[u8]) -> u16 {
    crate::wire::icmpv6_checksum(src, dst, payload)
}

fn nd_options_valid(payload: &[u8], start: usize) -> bool {
    let mut off = start;
    while off < payload.len() {
        if off + 2 > payload.len() { return false; }
        let units = payload[off + 1] as usize;
        if units == 0 || off + units * 8 > payload.len() { return false; }
        off += units * 8;
    }
    off == payload.len()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NdNeighborSolicitation {
    pub src_mac: Option<[u8; 6]>,
    pub src_ipv6: [u8; 16],
    pub target_ipv6: [u8; 16],
}

/// Parse an IPv6 Neighbor Solicitation (RFC 4861 §4.3/§7.1.1): hop limit 255,
/// `ICMPv6` type 135/code 0, checksum (RFC 4443 §2.3), link-local or unspecified
/// source (DAD per RFC 4862 §5.4.2), unicast target, and SLLAO option type 1.
#[must_use] pub fn parse_nd_ns(frame: &[u8]) -> Option<NdNeighborSolicitation> {
    if frame.len() < 14 + 40 + 24 || u16::from_be_bytes([frame[12], frame[13]]) != 0x86dd {
        return None;
    }
    let eth_src: [u8; 6] = frame[6..12].try_into().ok()?;
    if eth_src == [0; 6] || (eth_src[0] & 1) != 0 {
        return None;
    }
    let ip = &frame[14..];
    if ip[0] >> 4 != 6 || ip[6] != 58 || ip[7] != 255 {
        return None;
    }
    let plen = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    if plen < 24 || ip.len() < 40 + plen {
        return None;
    }
    let icmp = &ip[40..40 + plen];
    if icmp[0] != 135 || icmp[1] != 0 {
        return None;
    }
    let mut src_ipv6 = [0u8; 16];
    src_ipv6.copy_from_slice(&ip[8..24]);
    // RFC 4861: NS source is either the sender's address or unspecified (DAD).
    if src_ipv6 != [0u8; 16] && !(src_ipv6[0] == 0xfe && (src_ipv6[1] & 0xc0) == 0x80) {
        return None;
    }
    let dst_ipv6: [u8; 16] = ip[24..40].try_into().ok()?;
    if icmpv6_checksum(&src_ipv6, &dst_ipv6, icmp) != 0 {
        return None;
    }
    if !nd_options_valid(icmp, 24) {
        return None;
    }
    let mut target_ipv6 = [0u8; 16];
    target_ipv6.copy_from_slice(&icmp[8..24]);
    if target_ipv6[0] == 0xff {
        return None; // target must be unicast
    }
    let dad = src_ipv6 == [0u8; 16];
    if dad {
        // RFC 4861 §4.3/§6.1.1 + RFC 4862 §5.4.2: DAD NS targets the
        // solicited-node multicast address and carries no SLLAO.
        let mut want = [0u8; 16];
        want[0] = 0xff;
        want[1] = 0x02;
        want[11] = 0x01;
        want[12] = 0xff;
        want[13..16].copy_from_slice(&target_ipv6[13..16]);
        if dst_ipv6 != want {
            return None;
        }
    }
    let mut src_mac = None;
    let mut off = 24;
    while off + 2 <= icmp.len() {
        let typ = icmp[off];
        let units = icmp[off + 1] as usize;
        if typ == 1 {
            if units != 1 || dad || src_mac.is_some() {
                return None;
            }
            let mut m = [0u8; 6];
            m.copy_from_slice(&icmp[off + 2..off + 8]);
            src_mac = Some(m);
        }
        off += units * 8;
    }
    Some(NdNeighborSolicitation { src_mac, src_ipv6, target_ipv6 })
}

/// Build a `ProxyND` Neighbor Advertisement preserving the target's real
/// MAC/IPv6 identity. RFC 4861 §4.4/§7.2.4/§7.2.8: type 136, Solicited set
/// only when the NS source is not unspecified (DAD uses Solicited=0 and the
/// all-nodes multicast destination), Override=0 for proxy advertisements, and
/// target link-layer address option type 2.
#[must_use] pub fn build_nd_na(
    target_ipv6: &[u8; 16],
    target_mac: [u8; 6],
    requester_ipv6: &[u8; 16],
    requester_mac: [u8; 6],
) -> Vec<u8> {
    let multicast = requester_ipv6[0] == 0xff;
    let mut icmp = vec![0u8; 24 + 8];
    icmp[0] = 136; // Neighbor Advertisement
    icmp[1] = 0;
    icmp[4] = if multicast { 0x00 } else { 0x40 }; // Solicited only; proxy Override=0
    icmp[8..24].copy_from_slice(target_ipv6);
    icmp[24] = 2; // target link-layer address
    icmp[25] = 1;
    icmp[26..32].copy_from_slice(&target_mac);
    let csum = icmpv6_checksum(target_ipv6, requester_ipv6, &icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());

    let mut out = Vec::with_capacity(14 + 40 + icmp.len());
    if multicast {
        out.extend_from_slice(&[0x33, 0x33, requester_ipv6[12], requester_ipv6[13], requester_ipv6[14], requester_ipv6[15]]);
    } else {
        out.extend_from_slice(&requester_mac);
    }
    out.extend_from_slice(&target_mac);
    out.extend_from_slice(&0x86ddu16.to_be_bytes());
    out.extend_from_slice(&[0x60, 0, 0, 0]);
    out.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    out.push(58);
    out.push(255);
    out.extend_from_slice(target_ipv6);
    out.extend_from_slice(requester_ipv6);
    out.extend_from_slice(&icmp);
    out
}

// ---------------------------------------------------------------------------
// DHCPv4 / DHCPv6 inspection helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpV4Message {
    pub op: u8,
    pub xid: u32,
    pub client_mac: [u8; 6],
    pub ciaddr: [u8; 4],
    pub yiaddr: [u8; 4],
    pub msg_type: Option<u8>,
    /// Option 55 parameter request list (device fingerprint).
    pub option55: Vec<u8>,
    /// Option 60 vendor class identifier.
    pub vendor_class: Option<String>,
    /// Option 12 hostname.
    pub hostname: Option<String>,
    /// Option 61 client identifier type byte.
    pub client_id_type: Option<u8>,
    /// Option 57 maximum DHCP message size.
    pub max_msg_size: Option<u16>,
    /// Option codes in wire order (including pad and end marker), used for
    /// Huginn-Muninn / Satori DHCP option-order signatures.
    pub option_order: Vec<u8>,
}

/// Parse a DHCPv4/BOOTP frame (RFC 2131 §2/§4.1, RFC 2132 §2 option format):
/// UDP 67/68, BOOTP magic cookie 99.130.83.99, and options 53/55/60/12/61/57.
#[must_use] pub fn parse_dhcpv4(frame: &[u8]) -> Option<DhcpV4Message> {
    if frame.len() < 14 + 20 + 8 + 240 || u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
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
    let udp = &ip[ihl..];
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    if !((sport == 68 && dport == 67) || (sport == 67 && dport == 68)) {
        return None;
    }
    let bootp = &udp[8..];
    if bootp.len() < 240 || bootp[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut client_mac = [0u8; 6];
    client_mac.copy_from_slice(&bootp[28..34]);
    let mut ciaddr = [0u8; 4];
    ciaddr.copy_from_slice(&bootp[12..16]);
    let mut yiaddr = [0u8; 4];
    yiaddr.copy_from_slice(&bootp[16..20]);
    let mut msg_type = None;
    let mut option55 = Vec::new();
    let mut vendor_class = None;
    let mut hostname = None;
    let mut client_id_type = None;
    let mut max_msg_size = None;
    let mut option_order = Vec::new();
    let mut off = 240;
    while off < bootp.len() {
        let code = bootp[off];
        if option_order.len() < 128 { option_order.push(code); }
        if code == 255 {
            break;
        }
        if code == 0 {
            off += 1;
            continue;
        }
        if off + 2 > bootp.len() {
            break;
        }
        let len = bootp[off + 1] as usize;
        if off + 2 + len > bootp.len() {
            break;
        }
        let val = &bootp[off + 2..off + 2 + len];
        match code {
            53 if len == 1 => msg_type = Some(val[0]),
            55 => option55 = val.to_vec(),
            60 => vendor_class = Some(String::from_utf8_lossy(val).trim_matches('\0').to_string()),
            12 => hostname = Some(String::from_utf8_lossy(val).trim_matches('\0').to_string()),
            61 if len >= 1 => client_id_type = Some(val[0]),
            57 if len == 2 => max_msg_size = Some(u16::from_be_bytes([val[0], val[1]])),
            _ => {}
        }
        off += 2 + len;
    }
    Some(DhcpV4Message {
        op: bootp[0],
        xid: u32::from_be_bytes([bootp[4], bootp[5], bootp[6], bootp[7]]),
        client_mac,
        ciaddr,
        yiaddr,
        msg_type,
        option55,
        vendor_class,
        hostname,
        client_id_type,
        max_msg_size,
        option_order,
    })
}

/// Extract the link-layer MAC from a `DHCPv6` Client Identifier DUID.
/// Supports DUID-LLT (type 1, RFC 8415 §11.2) and DUID-LL (type 3, §11.4)
/// with Ethernet hardware type 1 (client-id option 1, §21.2).
#[must_use] pub fn dhcpv6_client_mac(cid: &[u8]) -> Option<[u8; 6]> {
    if cid.len() >= 14 && u16::from_be_bytes([cid[0], cid[1]]) == 1
        && u16::from_be_bytes([cid[2], cid[3]]) == 1
    {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&cid[8..14]);
        return Some(mac);
    }
    if cid.len() >= 10 && u16::from_be_bytes([cid[0], cid[1]]) == 3
        && u16::from_be_bytes([cid[2], cid[3]]) == 1
    {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&cid[4..10]);
        return Some(mac);
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpV6Message {
    pub msg_type: u8,
    pub xid: [u8; 3],
    pub client_id: Option<Vec<u8>>,
    /// DUID type from option 1 (first two bytes).
    pub duid_type: Option<u16>,
    /// Option 6 Option Request Option (requested option codes).
    pub oro: Vec<u16>,
    /// Option 15 User Class raw payload.
    pub user_class: Option<Vec<u8>>,
    /// Option 16 Vendor Class: IANA enterprise number + data.
    pub vendor_class: Option<(u32, Vec<u8>)>,
    /// Option 39 Client FQDN (best-effort text).
    pub fqdn: Option<String>,
    /// Option codes in wire order (for Huginn-Muninn / Satori `DHCPv6` signatures).
    pub option_order: Vec<u16>,
    /// Server reported `NoAddrsAvail` (status code 2), top-level or inside
    /// `IA_NA/IA_PD`.
    pub no_addrs_avail: bool,
}

fn dhcpv6_status_code(opts: &[u8]) -> Option<u16> {
    let mut off = 0usize;
    while off + 4 <= opts.len() {
        let code = u16::from_be_bytes([opts[off], opts[off + 1]]);
        let len = u16::from_be_bytes([opts[off + 2], opts[off + 3]]) as usize;
        if off + 4 + len > opts.len() {
            break;
        }
        if code == 13 && len >= 2 {
            return Some(u16::from_be_bytes([opts[off + 4], opts[off + 5]]));
        }
        off += 4 + len;
    }
    None
}

/// Parse a `DHCPv6` message (RFC 8415 §8/§9, UDP 546/547): message type/XID,
/// Client Identifier option 1 (DUID §11), ORO option 6, User Class 15,
/// Vendor Class 16, Client FQDN 39, and Status Code `13/IA_NA` `3/IA_PD` 25.
#[must_use] pub fn parse_dhcpv6(frame: &[u8]) -> Option<DhcpV6Message> {
    if frame.len() < 14 + 40 + 8 + 4 || u16::from_be_bytes([frame[12], frame[13]]) != 0x86dd {
        return None;
    }
    let ip = &frame[14..];
    if ip[0] >> 4 != 6 || ip[6] != 17 {
        return None;
    }
    let udp = &ip[40..];
    if udp.len() < 8 + 4 {
        return None;
    }
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    if !((sport == 546 && dport == 547) || (sport == 547 && dport == 546)) {
        return None;
    }
    let msg = &udp[8..];
    let msg_type = msg[0];
    let xid = [msg[1], msg[2], msg[3]];
    let mut client_id = None;
    let mut duid_type = None;
    let mut oro = Vec::new();
    let mut user_class = None;
    let mut vendor_class = None;
    let mut fqdn = None;
    let mut option_order = Vec::new();
    let mut no_addrs_avail = false;
    let mut off = 4;
    while off + 4 <= msg.len() {
        let code = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let len = u16::from_be_bytes([msg[off + 2], msg[off + 3]]) as usize;
        if off + 4 + len > msg.len() {
            break;
        }
        if option_order.len() < 64 { option_order.push(code); }
        let opt = &msg[off + 4..off + 4 + len];
        match code {
            1 => {
                client_id = Some(opt.to_vec());
                if opt.len() >= 2 { duid_type = Some(u16::from_be_bytes([opt[0], opt[1]])); }
            }
            6 if len % 2 == 0 => {
                oro = opt.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            }
            15 => user_class = Some(opt.to_vec()),
            16 if len >= 4 => {
                vendor_class = Some((u32::from_be_bytes([opt[0], opt[1], opt[2], opt[3]]), opt[4..].to_vec()));
            }
            39 if len >= 1 => {
                let domain = &opt[1..];
                let mut s = String::new();
                let mut i = 0;
                while i < domain.len() {
                    let l = domain[i] as usize;
                    if l == 0 || i + 1 + l > domain.len() { break; }
                    if !s.is_empty() { s.push('.'); }
                    s.push_str(&String::from_utf8_lossy(&domain[i + 1..i + 1 + l]));
                    i += 1 + l;
                }
                if !s.is_empty() { fqdn = Some(s); }
            }
            13 if len >= 2 => {
                if u16::from_be_bytes([opt[0], opt[1]]) == 2 { no_addrs_avail = true; }
            }
            3 | 25 => {
                if let Some(st) = dhcpv6_status_code(opt) {
                    if st == 2 { no_addrs_avail = true; }
                }
            }
            _ => {}
        }
        off += 4 + len;
    }
    Some(DhcpV6Message { msg_type, xid, client_id, duid_type, oro, user_class, vendor_class, fqdn, option_order, no_addrs_avail })
}

// ---------------------------------------------------------------------------
// Per-client RA relay scheduling
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct RaRelayScheduler {
    clients: HashMap<[u8; 6], (u16, u64)>,
    interval_ms: u64,
}

impl RaRelayScheduler {
    #[must_use] pub fn new(interval_ms: u64) -> Self {
        Self { clients: HashMap::new(), interval_ms: interval_ms.max(1) }
    }

    pub fn register(&mut self, client_mac: [u8; 6], vlan: u16, now_ms: u64) {
        self.clients.insert(client_mac, (vlan, now_ms));
    }

    pub fn ensure_registered(&mut self, client_mac: [u8; 6], vlan: u16, now_ms: u64) {
        match self.clients.get_mut(&client_mac) {
            Some(entry) => {
                if entry.0 != vlan {
                    entry.0 = vlan;
                    entry.1 = now_ms;
                }
            }
            None => {
                self.clients.insert(client_mac, (vlan, now_ms));
            }
        }
    }

    pub fn remove(&mut self, client_mac: &[u8; 6]) {
        self.clients.remove(client_mac);
    }

    /// Return due (`client_mac`, vlan, exact unicast RA frame) triples and reschedule.
    pub fn poll(&mut self, now_ms: u64, cache: &RaCache) -> Vec<([u8; 6], u16, Vec<u8>)> {
        let mut due = Vec::new();
        let interval = self.interval_ms;
        for (mac, (vlan, next_due)) in &mut self.clients {
            if *next_due <= now_ms {
                if let Some(entries) = cache.by_vlan.get(vlan) {
                    for entry in entries.iter().filter(|e| !e.is_expired(now_ms)) {
                        due.push((*mac, *vlan, entry.unicast_frame_for(*mac)));
                    }
                }
                *next_due = now_ms.saturating_add(interval);
            }
        }
        due
    }
}

// ---------------------------------------------------------------------------
// Upstream health / graceful upstream takeover
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamDecision {
    /// Client owner has healthy upstream: proxy/forward locally.
    Local,
    /// Client owner upstream is unhealthy: use this healthy controller over EVPN.
    ForwardVia(String),
    /// No healthy upstream controller exists.
    Unavailable,
}

/// Parse the IPv4 default gateway from `/proc/net/route`.
#[must_use] pub fn parse_default_gateway_v4(table: &str) -> Option<std::net::Ipv4Addr> {
    for line in table.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        if f[1] != "00000000" || f[7] != "00000000" {
            continue;
        }
        let raw = u32::from_str_radix(f[2], 16).ok()?;
        return Some(std::net::Ipv4Addr::from(raw.swap_bytes()));
    }
    None
}

/// Parse the IPv6 default gateway from `/proc/net/ipv6_route`.
#[must_use] pub fn parse_default_gateway_v6(table: &str) -> Option<[u8; 16]> {
    for line in table.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        if f[0] != "00000000000000000000000000000000" || f[1] != "00" {
            continue;
        }
        let gw = f[4];
        if gw.len() != 32 || gw.bytes().all(|b| b == b'0') {
            continue;
        }
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = u8::from_str_radix(&gw[i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(out);
    }
    None
}

#[must_use] pub fn evaluate_uplink_health(
    carrier_up: bool,
    has_gateway: bool,
    gateway_reachable: bool,
) -> bool {
    carrier_up && has_gateway && gateway_reachable
}

#[must_use] pub fn choose_upstream_proxy(
    owner: &str,
    controllers: &[String],
    upstream_healthy: &HashMap<String, bool, impl std::hash::BuildHasher>,
) -> UpstreamDecision {
    if upstream_healthy.get(owner).copied().unwrap_or(true) {
        return UpstreamDecision::Local;
    }
    controllers
        .iter()
        .filter(|c| c.as_str() != owner && upstream_healthy.get(*c).copied().unwrap_or(false))
        .min()
        .map_or(UpstreamDecision::Unavailable, |c| UpstreamDecision::ForwardVia(c.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_hash_matches_l2tun_fnv_vectors() {
        assert_eq!(mac_hash_index(&[0x02, 0, 0, 0, 0, 1]), 0);
        assert_eq!(mac_hash_index(&[0x02, 0, 0, 0, 0, 2]), 1);
        assert_eq!(mac_hash_index(&[0x02, 0, 0, 0, 0, 0x10]), 1);
        let pair = vec!["controller0".to_string(), "controller1".to_string()];
        assert_eq!(select_owner(&pair, "02:00:00:00:00:01").unwrap(), "controller0");
        assert_eq!(select_owner(&pair, "02:00:00:00:00:02").unwrap(), "controller1");
    }

    #[test]
    fn pairs_are_balanced_and_limited_to_two_tunnels() {
        let ctrls: Vec<String> = (0..10).map(|i| format!("controller{i}")).collect();
        let aps: Vec<String> = (0..400).map(|i| format!("ap{i:03}")).collect();
        let pairs = assign_controller_pairs(&ctrls, &aps).unwrap();
        assert_eq!(pairs.len(), 400);
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for pair in pairs.values() {
            assert_eq!(pair.len(), 2);
            assert_ne!(pair[0], pair[1]);
            for c in pair {
                *counts.entry(c.as_str()).or_default() += 1;
            }
        }
        let min = *counts.values().min().unwrap();
        let max = *counts.values().max().unwrap();
        assert!(max - min <= 2, "unbalanced terminations: {min}..{max}");
        let single = assign_controller_pairs(&["controller0".to_string()], &aps).unwrap();
        assert_eq!(single["ap000"].len(), 1);
    }

    #[test]
    fn unknown_unicast_policy_drops_unknown_and_allows_known_unicast() {
        let known: HashSet<[u8; 6]> = [[0x02, 0, 0, 0, 0, 1]].into_iter().collect();
        assert!(should_deliver_l2([0x02, 0, 0, 0, 0, 1], &known));
        assert!(!should_deliver_l2([0x02, 0, 0, 0, 0, 2], &known));
        assert!(!should_deliver_l2([0xff; 6], &known));
        assert!(!should_deliver_l2([0x33, 0x33, 0, 0, 0, 1], &known));
    }

    fn finish_icmpv6(f: &mut [u8]) {
        let ip = &mut f[14..];
        let src: [u8; 16] = ip[8..24].try_into().unwrap();
        let dst: [u8; 16] = ip[24..40].try_into().unwrap();
        let len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
        let icmp = &mut ip[40..40 + len];
        icmp[2] = 0; icmp[3] = 0;
        let csum = icmpv6_checksum(&src, &dst, icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    }

    fn make_ra(router_lifetime: u16) -> Vec<u8> {
        let mut f = vec![0u8; 14 + 40 + 16];
        f[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xaa]); // dst (all-nodes-ish)
        f[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xbb]); // router MAC
        f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let ip = &mut f[14..];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&16u16.to_be_bytes());
        ip[6] = 58;
        ip[7] = 255;
        ip[8..24].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip[24..40].copy_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let icmp = &mut ip[40..];
        icmp[0] = 134;
        icmp[1] = 0;
        icmp[4] = 64;
        icmp[6..8].copy_from_slice(&router_lifetime.to_be_bytes());
        icmp[15] = 0x42;
        finish_icmpv6(&mut f);
        f
    }

    #[test]
    fn ra_cache_preserves_exact_copy_and_expires() {
        let frame = make_ra(1800);
        let entry = parse_ra_frame(&frame, 100, 1000).unwrap();
        assert_eq!(entry.router_lifetime_s, 1800);
        assert_eq!(entry.router_mac, [0x02, 0, 0, 0, 0, 0xbb]);
        let out = entry.unicast_frame_for([0x02, 0, 0, 0, 0, 0x11]);
        assert_eq!(&out[0..6], &[0x02, 0, 0, 0, 0, 0x11]);
        assert_eq!(&out[6..12], &entry.router_mac);
        assert_eq!(&out[14..], &frame[14..]);
        let mut cache = RaCache::default();
        cache.update(entry.clone());
        assert_eq!(cache.for_vlan(100, 1000).len(), 1);
        assert!(cache.for_vlan(100, 1000 + 1800 * 1000 + 1).is_empty());
        cache.prune(1000 + 1800 * 1000 + 1);
        assert!(cache.for_vlan(100, 1000 + 1800 * 1000 + 1).is_empty());
    }

    #[test]
    fn proxyarp_reply_is_unicast_and_preserves_target_mac() {
        let mut req = vec![0u8; 42];
        req[0..6].copy_from_slice(&[0xff; 6]);
        req[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        req[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        req[14..16].copy_from_slice(&1u16.to_be_bytes());
        req[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        req[18] = 6;
        req[19] = 4;
        req[20..22].copy_from_slice(&1u16.to_be_bytes());
        req[22..28].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        req[28..32].copy_from_slice(&[10, 0, 0, 1]);
        req[38..42].copy_from_slice(&[10, 0, 0, 99]);
        let parsed = parse_arp_request(&req).unwrap();
        assert_eq!(parsed.target_ip, [10, 0, 0, 99]);
        let client_mac = [0x02, 0, 0, 0, 0, 0x99];
        let reply = build_arp_reply(&parsed, client_mac);
        assert_eq!(&reply[0..6], &parsed.sender_mac);
        assert_eq!(&reply[6..12], &client_mac);
        assert_eq!(&reply[22..28], &client_mac);
        assert_eq!(&reply[28..32], &[10, 0, 0, 99]);
        assert_eq!(&reply[38..42], &[10, 0, 0, 1]);
    }

    #[test]
    fn proxynd_ns_parse_and_na_checksum() {
        let target = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];
        let requester = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let req_mac = [0x02, 0, 0, 0, 0, 1];
        let mut ns = Vec::new();
        ns.extend_from_slice(&[0x33, 0x33, 0xff, 0, 0, 0x99]);
        ns.extend_from_slice(&req_mac);
        ns.extend_from_slice(&0x86ddu16.to_be_bytes());
        ns.extend_from_slice(&[0x60, 0, 0, 0]);
        ns.extend_from_slice(&32u16.to_be_bytes());
        ns.push(58);
        ns.push(255);
        ns.extend_from_slice(&requester);
        ns.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 0x99]);
        ns.push(135);
        ns.push(0);
        ns.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        ns.extend_from_slice(&target);
        ns.extend_from_slice(&[1, 1]);
        ns.extend_from_slice(&req_mac);
        finish_icmpv6(&mut ns);
        let parsed = parse_nd_ns(&ns).unwrap();
        assert_eq!(parsed.target_ipv6, target);
        assert_eq!(parsed.src_mac, Some(req_mac));
        let target_mac = [0x02, 0, 0, 0, 0, 0x99];
        let na = build_nd_na(&target, target_mac, &requester, req_mac);
        assert_eq!(&na[0..6], &req_mac);
        assert_eq!(&na[6..12], &target_mac);
        assert_eq!(na[54], 136);
        assert_eq!(na[54 + 4], 0x40, "solicited proxy NA: Solicited=1, Override=0");
        assert_eq!(&na[62..78], &target);
        // Verify checksum over pseudo-header + ICMPv6.
        let ip = &na[14..];
        let mut zero = ip[40..].to_vec();
        zero[2] = 0;
        zero[3] = 0;
        let csum = icmpv6_checksum(&target, &requester, &zero);
        assert_eq!(csum, u16::from_be_bytes([ip[42], ip[43]]));

        // DAD NS: unspecified source, solicited-node multicast destination,
        // no SLLAO. Proxy NA uses Solicited=0, Override=0 and all-nodes.
        let mut dad = Vec::new();
        dad.extend_from_slice(&[0x33, 0x33, 0xff, 0, 0, 0x99]);
        dad.extend_from_slice(&req_mac);
        dad.extend_from_slice(&0x86ddu16.to_be_bytes());
        dad.extend_from_slice(&[0x60, 0, 0, 0]);
        dad.extend_from_slice(&24u16.to_be_bytes());
        dad.push(58);
        dad.push(255);
        dad.extend_from_slice(&[0u8; 16]);
        dad.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 0x99]);
        dad.push(135);
        dad.push(0);
        dad.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        dad.extend_from_slice(&target);
        finish_icmpv6(&mut dad);
        let parsed = parse_nd_ns(&dad).expect("valid DAD NS");
        assert_eq!(parsed.src_mac, None);
        let all_nodes = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let na = build_nd_na(&target, target_mac, &all_nodes, req_mac);
        assert_eq!(&na[0..6], &[0x33, 0x33, 0, 0, 0, 1]);
        assert_eq!(na[54 + 4], 0x00, "DAD NA: Solicited=0, Override=0");
        assert_eq!(&na[14 + 24..14 + 40], &all_nodes);
        // DAD NS with an SLLAO or wrong destination is invalid.
        let mut bad = dad.clone();
        let plen = 32u16;
        bad[14 + 4..14 + 6].copy_from_slice(&plen.to_be_bytes());
        bad.extend_from_slice(&[1, 1]);
        bad.extend_from_slice(&req_mac);
        finish_icmpv6(&mut bad);
        assert!(parse_nd_ns(&bad).is_none());
        let mut bad = dad.clone();
        bad[14 + 24 + 15] = 0x98; // wrong solicited-node suffix
        finish_icmpv6(&mut bad);
        assert!(parse_nd_ns(&bad).is_none());
    }

    #[test]
    fn ra_and_ns_validation_rejects_forged_frames() {
        let good = make_ra(1800);
        assert!(parse_ra_frame(&good, 100, 1000).is_some());
        let mut bad = good.clone();
        bad[14 + 7] = 64; // wrong hop limit
        assert!(parse_ra_frame(&bad, 100, 1000).is_none());
        let mut bad = good.clone();
        bad[14 + 8] = 0x20; // non-link-local source
        finish_icmpv6(&mut bad);
        assert!(parse_ra_frame(&bad, 100, 1000).is_none());
        let mut bad = good.clone();
        bad[14 + 42] ^= 0xff; // corrupt ICMPv6 checksum
        assert!(parse_ra_frame(&bad, 100, 1000).is_none());
        let mut bad = good.clone();
        bad.extend_from_slice(&[1, 0]); // zero-length option
        let len = u16::from_be_bytes([bad[14 + 4], bad[14 + 5]]) + 2;
        bad[14 + 4..14 + 6].copy_from_slice(&len.to_be_bytes());
        finish_icmpv6(&mut bad);
        assert!(parse_ra_frame(&bad, 100, 1000).is_none());

        let target = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];
        let requester = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let req_mac = [0x02, 0, 0, 0, 0, 1];
        let mut ns = Vec::new();
        ns.extend_from_slice(&[0x33, 0x33, 0xff, 0, 0, 0x99]);
        ns.extend_from_slice(&req_mac);
        ns.extend_from_slice(&0x86ddu16.to_be_bytes());
        ns.extend_from_slice(&[0x60, 0, 0, 0]);
        ns.extend_from_slice(&32u16.to_be_bytes());
        ns.push(58); ns.push(255);
        ns.extend_from_slice(&requester);
        ns.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 0x99]);
        ns.push(135); ns.push(0);
        ns.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        ns.extend_from_slice(&target);
        ns.extend_from_slice(&[1, 1]);
        ns.extend_from_slice(&req_mac);
        finish_icmpv6(&mut ns);
        assert!(parse_nd_ns(&ns).is_some());
        let mut bad = ns.clone();
        bad[14 + 7] = 1;
        assert!(parse_nd_ns(&bad).is_none());
        let mut bad = ns.clone();
        bad[14 + 42] ^= 0xff;
        assert!(parse_nd_ns(&bad).is_none());
        let mut bad = ns.clone();
        bad[14 + 40 + 8..14 + 40 + 24].copy_from_slice(&[0xff; 16]);
        finish_icmpv6(&mut bad);
        assert!(parse_nd_ns(&bad).is_none());
        let mut bad = ns.clone();
        bad.extend_from_slice(&[1, 0]);
        let len = u16::from_be_bytes([bad[14 + 4], bad[14 + 5]]) + 2;
        bad[14 + 4..14 + 6].copy_from_slice(&len.to_be_bytes());
        finish_icmpv6(&mut bad);
        assert!(parse_nd_ns(&bad).is_none());
    }

    #[test]
    fn dhcpv4_and_dhcpv6_parsing() {
        let mut f = vec![0u8; 14 + 20 + 8 + 240 + 4];
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut f[14..];
        ip[0] = 0x45;
        ip[9] = 17;
        let udp = &mut ip[20..];
        udp[0..2].copy_from_slice(&68u16.to_be_bytes());
        udp[2..4].copy_from_slice(&67u16.to_be_bytes());
        let bootp = &mut udp[8..];
        bootp[0] = 1;
        bootp[4..8].copy_from_slice(&0x1234_5678_u32.to_be_bytes());
        bootp[28..34].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        bootp[240] = 53;
        bootp[241] = 1;
        bootp[242] = 1; // DISCOVER
        bootp[243] = 255;
        let d = parse_dhcpv4(&f).unwrap();
        assert_eq!(d.msg_type, Some(1));
        assert_eq!(d.xid, 0x1234_5678);
        assert_eq!(d.client_mac, [0x02, 0, 0, 0, 0, 2]);

        let mut f6 = vec![0u8; 14 + 40 + 8 + 4 + 4 + 4];
        f6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let ip6 = &mut f6[14..];
        ip6[0] = 0x60;
        ip6[6] = 17;
        let udp6 = &mut ip6[40..];
        udp6[0..2].copy_from_slice(&546u16.to_be_bytes());
        udp6[2..4].copy_from_slice(&547u16.to_be_bytes());
        let msg = &mut udp6[8..];
        msg[0] = 1; // Solicit
        msg[1..4].copy_from_slice(&[1, 2, 3]);
        msg[4..6].copy_from_slice(&1u16.to_be_bytes()); // client-id
        msg[6..8].copy_from_slice(&2u16.to_be_bytes());
        msg[8..10].copy_from_slice(&[0xaa, 0xbb]);
        let d6 = parse_dhcpv6(&f6).unwrap();
        assert_eq!(d6.msg_type, 1);
        assert_eq!(d6.xid, [1, 2, 3]);
        assert_eq!(d6.client_id, Some(vec![0xaa, 0xbb]));
        assert!(!d6.no_addrs_avail);
    }

    #[test]
    fn dhcp_fingerprint_options_are_parsed() {
        let mut f = vec![0u8; 14 + 20 + 8 + 240 + 64];
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut f[14..];
        ip[0] = 0x45; ip[9] = 17;
        let udp = &mut ip[20..];
        udp[0..2].copy_from_slice(&68u16.to_be_bytes());
        udp[2..4].copy_from_slice(&67u16.to_be_bytes());
        let bootp = &mut udp[8..];
        bootp[0] = 1;
        bootp[28..34].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        let opts: &[u8] = &[
            53, 1, 1,
            55, 3, 1, 3, 6,
            60, 12, b'a', b'n', b'd', b'r', b'o', b'i', b'd', b'-', b'd', b'h', b'c', b'p',
            12, 4, b'h', b'o', b's', b't',
            255,
        ];
        bootp[240..240 + opts.len()].copy_from_slice(opts);
        let d = parse_dhcpv4(&f).unwrap();
        assert_eq!(d.option55, vec![1, 3, 6]);
        assert_eq!(d.vendor_class.as_deref(), Some("android-dhcp"));
        assert_eq!(d.hostname.as_deref(), Some("host"));

        let mut f6 = vec![0u8; 14 + 40 + 8 + 34];
        f6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let ip6 = &mut f6[14..];
        ip6[0] = 0x60; ip6[6] = 17;
        let udp6 = &mut ip6[40..];
        udp6[0..2].copy_from_slice(&546u16.to_be_bytes());
        udp6[2..4].copy_from_slice(&547u16.to_be_bytes());
        let msg = &mut udp6[8..];
        msg[0] = 1;
        let mut off = 4usize;
        // client-id DUID-LLT
        msg[off..off + 2].copy_from_slice(&1u16.to_be_bytes());
        msg[off + 2..off + 4].copy_from_slice(&6u16.to_be_bytes());
        msg[off + 4..off + 10].copy_from_slice(&[0, 3, 0, 1, 0xaa, 0xbb]);
        off += 10;
        // ORO 6, 23
        msg[off..off + 2].copy_from_slice(&6u16.to_be_bytes());
        msg[off + 2..off + 4].copy_from_slice(&4u16.to_be_bytes());
        msg[off + 4..off + 6].copy_from_slice(&6u16.to_be_bytes());
        msg[off + 6..off + 8].copy_from_slice(&23u16.to_be_bytes());
        off += 8;
        // vendor class enterprise 311 + "MSFT"
        msg[off..off + 2].copy_from_slice(&16u16.to_be_bytes());
        msg[off + 2..off + 4].copy_from_slice(&8u16.to_be_bytes());
        msg[off + 4..off + 8].copy_from_slice(&311u32.to_be_bytes());
        msg[off + 8..off + 12].copy_from_slice(b"MSFT");
        let d6 = parse_dhcpv6(&f6).unwrap();
        assert_eq!(d6.duid_type, Some(3));
        assert_eq!(d6.oro, vec![6, 23]);
        assert_eq!(d6.vendor_class, Some((311, b"MSFT".to_vec())));
    }

    #[test]
    fn dhcpv6_detects_no_addrs_avail_top_level_and_nested() {
        fn frame(extra_opts: &[u8]) -> Vec<u8> {
            let mut msg = vec![7, 0x12, 0x34, 0x56];
            msg.extend_from_slice(&[0, 1, 0, 2, 0xaa, 0xbb]); // client-id
            msg.extend_from_slice(extra_opts);
            let mut f = vec![0u8; 14 + 40 + 8];
            f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
            let ip6 = &mut f[14..];
            ip6[0] = 0x60;
            ip6[6] = 17;
            let udp6 = &mut ip6[40..];
            udp6[0..2].copy_from_slice(&547u16.to_be_bytes());
            udp6[2..4].copy_from_slice(&546u16.to_be_bytes());
            let udp_len = (8 + msg.len()) as u16;
            udp6[4..6].copy_from_slice(&udp_len.to_be_bytes());
            f.extend_from_slice(&msg);
            f
        }
        // Top-level Status Code NoAddrsAvail.
        let d = parse_dhcpv6(&frame(&[0, 13, 0, 2, 0, 2])).unwrap();
        assert!(d.no_addrs_avail);
        // Nested Status Code NoAddrsAvail inside IA_NA.
        let mut ia = vec![0u8; 12];
        ia.extend_from_slice(&[0, 13, 0, 2, 0, 2]);
        let mut opts = vec![0, 3];
        opts.extend_from_slice(&(ia.len() as u16).to_be_bytes());
        opts.extend_from_slice(&ia);
        let d = parse_dhcpv6(&frame(&opts)).unwrap();
        assert!(d.no_addrs_avail);
        // Success status does not flag no lease.
        let d = parse_dhcpv6(&frame(&[0, 13, 0, 2, 0, 0])).unwrap();
        assert!(!d.no_addrs_avail);
    }

    #[test]
    fn takeover_announcements_preserve_client_identity_and_checksum() {
        let mac = [0x02, 0, 0, 0, 0, 0x11];
        let ip4 = [10, 255, 5, 42];
        let g = build_garp(mac, ip4);
        assert_eq!(g.len(), 42);
        assert_eq!(&g[0..6], &[0xff; 6]);
        assert_eq!(&g[6..12], &mac);
        assert_eq!(&g[12..14], &0x0806u16.to_be_bytes());
        assert_eq!(u16::from_be_bytes([g[14 + 6], g[14 + 7]]), 1);
        assert_eq!(&g[14 + 8..14 + 14], &mac);
        assert_eq!(&g[14 + 14..14 + 18], &ip4);
        assert_eq!(&g[14 + 24..14 + 28], &ip4);

        let ip6 = [0x2a, 0x10, 0x37, 0x81, 0x3e, 0xc7, 0, 5,
                   0, 0, 0, 0xff, 0xfe, 0, 0, 0x11];
        let na = build_unsolicited_na(mac, ip6);
        assert_eq!(&na[0..6], &[0x33, 0x33, 0, 0, 0, 1]);
        assert_eq!(&na[6..12], &mac);
        assert_eq!(&na[12..14], &0x86ddu16.to_be_bytes());
        let ip = &na[14..];
        assert_eq!(&ip[8..24], &ip6);
        assert_eq!(&ip[24..40], &[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(ip[6], 58);
        assert_eq!(ip[7], 255);
        let icmp = &ip[40..];
        assert_eq!(icmp[0], 136);
        assert_eq!(icmp[4], 0x20);
        assert_eq!(&icmp[8..24], &ip6);
        assert_eq!(&icmp[26..32], &mac);
        // Recompute checksum over the finished payload: complement is zero.
        let mut copy = icmp.to_vec();
        let stored = u16::from_be_bytes([copy[2], copy[3]]);
        copy[2] = 0;
        copy[3] = 0;
        assert_eq!(icmpv6_checksum(&ip6, &[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], &copy), stored);
    }

    #[test]
    fn router_solicitation_is_valid_and_not_an_ra() {
        let f = build_router_solicitation([0x02, 0, 0, 0, 0, 0xaa]);
        assert_eq!(f.len(), 62);
        assert_eq!(&f[0..6], &[0x33, 0x33, 0, 0, 0, 2]);
        assert_eq!(&f[12..14], &0x86ddu16.to_be_bytes());
        assert_eq!(f[14 + 6], 58);
        assert_eq!(f[14 + 7], 255);
        assert_eq!(f[14 + 40], 133);
        let mut zero = f[14 + 40..].to_vec();
        zero[2] = 0;
        zero[3] = 0;
        let src = [0u8; 16];
        let dst = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let csum = icmpv6_checksum(&src, &dst, &zero);
        assert_eq!(u16::from_be_bytes([f[14 + 42], f[14 + 43]]), csum);
    }

    #[test]
    fn ra_relay_scheduler_uses_cached_exact_copy_per_client() {
        let frame = make_ra(1800);
        let entry = parse_ra_frame(&frame, 100, 1000).unwrap();
        let mut cache = RaCache::default();
        cache.update(entry);
        let mut sched = RaRelayScheduler::new(5000);
        sched.register([0x02, 0, 0, 0, 0, 1], 100, 1000);
        assert!(sched.poll(1000, &cache).len() == 1);
        assert!(sched.poll(1001, &cache).is_empty());
        let due = sched.poll(6000, &cache);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0, [0x02, 0, 0, 0, 0, 1]);
        assert_eq!(&due[0].2[14..], &frame[14..]);
        sched.remove(&[0x02, 0, 0, 0, 0, 1]);
        assert!(sched.poll(20000, &cache).is_empty());
    }

    #[test]
    fn ra_scheduler_updates_vlan_for_reused_client_mac() {
        let f100 = make_ra(1800);
        let mut f102 = f100.clone();
        f102[14 + 40 + 15] ^= 0x5a;
        finish_icmpv6(&mut f102);
        let mut cache = RaCache::default();
        cache.update(parse_ra_frame(&f100, 100, 1000).unwrap());
        cache.update(parse_ra_frame(&f102, 102, 1000).unwrap());
        let mut sched = RaRelayScheduler::new(1000);
        let mac = [0x02, 0, 0, 0, 0, 0x44];
        sched.register(mac, 102, 1000);
        sched.ensure_registered(mac, 100, 2000);
        let due = sched.poll(3000, &cache);
        assert_eq!(due.len(), 1);
        assert_eq!(&due[0].2[14..], &f100[14..], "must switch to the current VLAN's RA");
    }

    #[test]
    fn ha_edge_cases_are_deterministic_and_strict() {
        let ctrls: Vec<String> = vec!["controller1".into(), "controller0".into()];
        let aps: Vec<String> = vec!["ap2".into(), "ap1".into()];
        let a = assign_controller_pairs(&ctrls, &aps).unwrap();
        let b = assign_controller_pairs(&ctrls, &aps).unwrap();
        assert_eq!(a, b);
        assert_eq!(a["ap1"], vec!["controller0", "controller1"]);
        assert_eq!(
            select_owner(&["controller0".to_string()], "02:00:00:00:00:02").unwrap(),
            "controller0"
        );
        assert!(select_owner(&[], "02:00:00:00:00:02").is_err());
        assert!(parse_mac("not-a-mac").is_err());
        assert!(parse_arp_request(&[0u8; 10]).is_none());
        assert!(parse_nd_ns(&[0u8; 10]).is_none());
        assert_eq!(
            dhcpv6_client_mac(&[0, 1, 0, 1, 0, 0, 0, 0, 0x02, 0, 0, 0, 0, 0x10]),
            Some([0x02, 0, 0, 0, 0, 0x10])
        );
        assert_eq!(
            dhcpv6_client_mac(&[0, 3, 0, 1, 0x02, 0, 0, 0, 0, 0x11]),
            Some([0x02, 0, 0, 0, 0, 0x11])
        );
        assert!(parse_dhcpv4(&[0u8; 10]).is_none());
        assert!(parse_dhcpv6(&[0u8; 10]).is_none());
    }

    #[test]
    fn ra_cache_keeps_multiple_real_routers_and_scheduler_handles_missing_cache() {
        let mut cache = RaCache::default();
        let f1 = make_ra(1800);
        let mut f2 = f1.clone();
        f2[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xcc]);
        f2[14 + 8 + 15] = 0x43;
        finish_icmpv6(&mut f2);
        let e1 = parse_ra_frame(&f1, 100, 1000).unwrap();
        let e2 = parse_ra_frame(&f2, 100, 1000).unwrap();
        cache.update(e1);
        cache.update(e2);
        assert_eq!(cache.for_vlan(100, 1000).len(), 2);
        let mut sched = RaRelayScheduler::new(1000);
        sched.register([0x02, 0, 0, 0, 0, 1], 999, 1000);
        assert!(sched.poll(2000, &cache).is_empty());
        assert!(sched.poll(2001, &cache).is_empty());
        sched.register([0x02, 0, 0, 0, 0, 1], 100, 2001);
        let due = sched.poll(3001, &cache);
        assert_eq!(due.len(), 2, "every cached real router RA must be relayed");
        assert_ne!(due[0].2, due[1].2);
    }

    #[test]
    fn default_gateway_and_uplink_health_parsing() {
        let v4 = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t00000000\t0105FF0A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        assert_eq!(parse_default_gateway_v4(v4), Some(std::net::Ipv4Addr::new(10, 255, 5, 1)));
        assert_eq!(parse_default_gateway_v4("Iface\tDestination\n"), None);
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000001 00000400 00000000 00000000 00000003 eth0\n";
        assert_eq!(parse_default_gateway_v6(v6), Some([0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]));
        assert!(evaluate_uplink_health(true, true, true));
        assert!(!evaluate_uplink_health(false, true, true));
        assert!(!evaluate_uplink_health(true, false, true));
        assert!(!evaluate_uplink_health(true, true, false));
    }

    #[test]
    fn upstream_takeover_selects_healthy_controller() {
        let ctrls = vec!["controller0".to_string(), "controller1".to_string()];
        let mut health = HashMap::new();
        health.insert("controller0".to_string(), true);
        health.insert("controller1".to_string(), true);
        assert_eq!(
            choose_upstream_proxy("controller0", &ctrls, &health),
            UpstreamDecision::Local
        );
        health.insert("controller0".to_string(), false);
        assert_eq!(
            choose_upstream_proxy("controller0", &ctrls, &health),
            UpstreamDecision::ForwardVia("controller1".to_string())
        );
        health.insert("controller1".to_string(), false);
        assert_eq!(
            choose_upstream_proxy("controller0", &ctrls, &health),
            UpstreamDecision::Unavailable
        );
    }
}

//! High-availability primitives for the locked HA/failover/high-density design.
//!
//! This module holds pure, testable pieces shared by the controller and the
//! AP tunnel fast path:
//! - deterministic controller-pair assignment (up to 10 controllers, 2 per AP);
//! - source-MAC owner selection matching `ap/l2tun`'s FNV-1a hash;
//! - exact-copy Router Advertisement cache/unicast relay helpers;
//! - L2 destination classification for unknown-unicast drop policy.

use std::collections::{HashMap, HashSet};

pub const MAX_CONTROLLERS: usize = 10;

/// FNV-1a 32-bit hash over a 6-byte source MAC, matching `l2tun_select_peer()`.
pub fn mac_hash_index(mac: &[u8; 6]) -> usize {
    let mut h: u32 = 2166136261;
    for b in mac {
        h = (h ^ (*b as u32)).wrapping_mul(16777619);
    }
    (h & 1) as usize
}

pub fn parse_mac(mac: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC '{mac}'"));
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return Err(format!("invalid MAC '{mac}'"));
        }
        out[i] = u8::from_str_radix(p, 16).map_err(|_| format!("invalid MAC '{mac}'"))?;
    }
    Ok(out)
}

/// Select the active owner for a client source MAC from an AP's controller pair.
/// Pair order must be identical on the AP and all controllers.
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

pub fn classify_l2_dst(mac: [u8; 6]) -> L2DstClass {
    if mac == [0xff; 6] {
        L2DstClass::Broadcast
    } else if mac[0] & 1 != 0 {
        L2DstClass::Multicast
    } else {
        L2DstClass::Unicast
    }
}

/// Locked policy: unknown unicast must be dropped, never flooded to wireless.
pub fn should_deliver_l2(
    dst: [u8; 6],
    known_macs: &HashSet<[u8; 6]>,
) -> bool {
    match classify_l2_dst(dst) {
        L2DstClass::Unicast => known_macs.contains(&dst),
        // Broadcast/multicast delivery is handled by explicit protocol
        // proxies (ProxyARP/ND, DHCP, RA copies, mDNS whitelist), not here.
        L2DstClass::Broadcast | L2DstClass::Multicast => false,
    }
}

/// Cached genuine Router Advertisement for one VLAN/router.
#[derive(Debug, Clone)]
pub struct RaCacheEntry {
    pub vlan: u16,
    pub router_mac: [u8; 6],
    pub router_ipv6: [u8; 16],
    /// Raw IPv6 packet (IPv6 header + ICMPv6 RA payload), preserved byte-for-byte.
    pub ipv6_packet: Vec<u8>,
    pub router_lifetime_s: u16,
    pub received_ms: u64,
}

impl RaCacheEntry {
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.router_lifetime_s > 0
            && now_ms.saturating_sub(self.received_ms) > (self.router_lifetime_s as u64) * 1000
    }

    /// Build an exact L2-unicast copy of the real RA: only the Ethernet
    /// destination changes to the client MAC; router MAC/IPv6 and RA payload
    /// (including checksum) are unchanged.
    pub fn unicast_frame_for(&self, client_mac: [u8; 6]) -> Vec<u8> {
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
pub fn parse_ra_frame(frame: &[u8], vlan: u16, now_ms: u64) -> Option<RaCacheEntry> {
    if frame.len() < 14 + 40 + 16 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x86dd {
        return None;
    }
    let ip = &frame[14..];
    if ip[0] >> 4 != 6 || ip[6] != 58 {
        return None;
    }
    let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    if payload_len < 16 || ip.len() < 40 + payload_len {
        return None;
    }
    let icmp = &ip[40..40 + payload_len];
    if icmp[0] != 134 || icmp[1] != 0 {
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

    pub fn for_vlan(&self, vlan: u16, now_ms: u64) -> Vec<RaCacheEntry> {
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
}

//! Client-role ACL compiler and packet evaluator.
//!
//! Roles are declared in fleet.kdl (`client-role`) and assigned by RADIUS
//! Filter-Id. Rules are compiled once and evaluated on the plaintext packet
//! in the controller data plane (split-MAC Rust path and, for routed/tunneled
//! traffic, via generated nftables bridge rules).

use crate::wire::{DHCPV4_CLIENT_PORT, DHCPV4_SERVER_PORT, DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT, ETH_ETHERTYPE_OFFSET, ETH_HDR_LEN, ETH_P_ARP, ETH_P_IPV4, ETH_P_IPV6, ICMPV4_TYPE_DEST_UNREACHABLE, ICMPV4_TYPE_ECHO_REPLY, ICMPV4_TYPE_PARAM_PROBLEM, ICMPV4_TYPE_TIME_EXCEEDED, ICMPV6_ND_TYPE_MAX, ICMPV6_ND_TYPE_MIN, ICMPV6_TYPE_DEST_UNREACHABLE, ICMPV6_TYPE_PARAM_PROBLEM, ICMP_HDR_LEN, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, IPV4_DST_OFFSET, IPV4_FRAG_OFFSET_MASK, IPV4_FRAG_OFFSET_OFFSET, IPV4_MIN_HDR_LEN, IPV4_PROTO_OFFSET, IPV4_SRC_OFFSET, IPV4_TOTAL_LEN_OFFSET, IPV4_VERSION, IPV6_ADDR_LEN, IPV6_DST_OFFSET, IPV6_HDR_LEN, IPV6_NEXT_HEADER_OFFSET, IPV6_PAYLOAD_LEN_OFFSET, IPV6_SRC_OFFSET, IPV6_VERSION, IPV6_VERSION_SHIFT, MDNS_PORT, TCP_FLAG_ACK, TCP_FLAG_SYN, TCP_HDR_LEN, UDP_HDR_LEN, VLAN_TAG_LEN, ipv4_ihl, is_vlan_ethertype};
use crate::{StateKey, StateStore};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, OnceLock};

pub const ACL_NONE: &str = "none";
// Protocol references: IPv4 header/extension parsing RFC 791 §3.1,
// IPv6 header/extension headers RFC 8200 §3/§4, TCP/UDP/ICMP/ICMPv6
// protocol numbers and port rules (RFC 768, RFC 793, RFC 792, RFC 4443 §2),
// DHCPv4/DHCPv6 and mDNS port exceptions (RFC 2131 §4.1, RFC 8415 §7.2,
// RFC 6762 §5/§18), and Ethernet/ARP (RFC 826).
pub const ACL_OUTBOUND_ONLY: &str = "outbound-only";
pub const ACL_DEFAULT_DENY: &str = "default-deny";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseAcl {
    None,
    OutboundOnly,
    DefaultDeny,
}

impl BaseAcl {
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | ACL_NONE => Ok(BaseAcl::None),
            ACL_OUTBOUND_ONLY => Ok(BaseAcl::OutboundOnly),
            ACL_DEFAULT_DENY => Ok(BaseAcl::DefaultDeny),
            other => Err(format!("unknown base-acl '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cidr {
    V4 { net: u32, mask: u32, bits: u8 },
    V6 { net: u128, mask: u128, bits: u8 },
}

impl Cidr {
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr, bits) = s.trim().split_once('/').ok_or_else(|| format!("invalid prefix '{s}' (expected CIDR)"))?;
        let bits: u8 = bits.parse().map_err(|_| format!("invalid prefix '{s}': bad prefix length"))?;
        let addr: IpAddr = addr.parse().map_err(|_| format!("invalid prefix '{s}': bad address"))?;
        match addr {
            IpAddr::V4(v4) => {
                if u32::from(bits) > u32::BITS { return Err(format!("invalid prefix '{s}': prefix length > {}", u32::BITS)); }
                let mask = if bits == 0 { 0 } else { u32::MAX << (u32::BITS - u32::from(bits)) };
                Ok(Cidr::V4 { net: u32::from(v4) & mask, mask, bits })
            }
            IpAddr::V6(v6) => {
                if u32::from(bits) > u128::BITS { return Err(format!("invalid prefix '{s}': prefix length > {}", u128::BITS)); }
                let mask = if bits == 0 { 0 } else { u128::MAX << (u128::BITS - u32::from(bits)) };
                Ok(Cidr::V6 { net: u128::from(v6) & mask, mask, bits })
            }
        }
    }
    #[must_use] pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Cidr::V4 { net, mask, .. }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Cidr::V6 { net, mask, .. }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            _ => false,
        }
    }
    #[must_use] pub fn is_v4(&self) -> bool { matches!(self, Cidr::V4 { .. }) }
    #[must_use] pub fn key(&self) -> String {
        match self {
            Cidr::V4 { net, bits, .. } => format!("{}/{}", Ipv4Addr::from(*net), bits),
            Cidr::V6 { net, bits, .. } => format!("{}/{}", Ipv6Addr::from(*net), bits),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub source_prefixes: Vec<Cidr>,
    pub destination_prefixes: Vec<Cidr>,
    pub protocol: Option<u8>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub accept: bool,
    pub prefix_only: bool,
}

#[derive(Debug, Clone)]
pub struct CompiledAcl {
    pub base: BaseAcl,
    pub rules: Vec<CompiledRule>,
    /// Fast path: exactly one accept-only prefix-only rule (common site-local case).
    pub single_prefix_accept: Option<Vec<Cidr>>,
}

impl CompiledAcl {
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn compile(cfg: &crate::fleet::ClientRoleConfig) -> Result<Self, String> {
        let base = BaseAcl::parse(&cfg.base_acl)?;
        let mut rules = Vec::with_capacity(cfg.rules.len());
        for r in &cfg.rules {
            let mut src = Vec::new();
            for p in &r.source_prefixes {
                src.push(Cidr::parse(p)?);
            }
            let mut dst = Vec::new();
            for p in &r.destination_prefixes {
                dst.push(Cidr::parse(p)?);
            }
            let protocol = match r.protocol.as_deref().map(str::to_ascii_lowercase).as_deref() {
                None | Some("any" | "") => None,
                Some("tcp") => Some(6),
                Some("udp") => Some(17),
                Some("icmp") => Some(1),
                Some("icmpv6" | "icmp6") => Some(58),
                Some(other) => return Err(format!("unknown protocol '{other}'")),
            };
            let accept = match r.action.to_ascii_lowercase().as_str() {
                "accept" | "allow" => true,
                "drop" | "deny" => false,
                other => return Err(format!("unknown action '{other}'")),
            };
            let prefix_only = protocol.is_none()
                && r.source_port.is_none()
                && r.destination_port.is_none()
                && dst.is_empty();
            rules.push(CompiledRule {
                source_prefixes: src,
                destination_prefixes: dst,
                protocol,
                source_port: r.source_port,
                destination_port: r.destination_port,
                accept,
                prefix_only,
            });
        }
        let single_prefix_accept = if base == BaseAcl::OutboundOnly
            && rules.len() == 1 && rules[0].prefix_only && rules[0].accept
            && rules[0].source_prefixes.len() == 1 && !rules[0].source_prefixes.is_empty()
        {
            Some(rules[0].source_prefixes.clone())
        } else {
            None
        };
        Ok(Self { base, rules, single_prefix_accept })
    }

    #[must_use] pub fn is_restricted(&self) -> bool {
        self.base != BaseAcl::None || !self.rules.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct PacketInfo {
    pub is_ip: bool,
    pub is_ipv6: bool,
    pub is_arp: bool,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub proto: u8,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: u8,
    pub icmp_type: Option<u8>,
    pub nonfirst_fragment: bool,
    pub l4_truncated: bool,
}

impl PacketInfo {
    /// Parse an Ethernet frame into ACL match fields, including IPv4/IPv6
    /// extension headers and transport ports (RFC 791 §3.1, RFC 8200 §3/§4,
    /// RFC 768, RFC 793, RFC 792, RFC 4443 §2). Returns None for malformed or
    /// unsupported (e.g. fragmented non-first) packets.
    #[must_use] pub fn parse(frame: &[u8]) -> Option<Self> {
        const MAX_VLAN_TAGS: usize = 8;
        const ETH_P_QINQ_ALT: u16 = 0x9200;
        const IPV6_NH_HOP_BY_HOP: u8 = 0;
        const IPV6_NH_ROUTING: u8 = 43;
        const IPV6_NH_FRAGMENT: u8 = 44;
        const IPV6_NH_AH: u8 = 51;
        const IPV6_NH_DEST_OPTS: u8 = 60;
        const MAX_IPV6_EXT_HEADERS: usize = 16;
        const IPV6_EXT_HDR_UNIT: usize = 8;
        const IPV6_FRAG_HDR_LEN: usize = 8;
        const IPV6_AH_UNIT_BYTES: usize = 4;
        const IPV6_AH_UNIT_BYTES_MINUS_2: usize = 2;
        if frame.len() < ETH_HDR_LEN {
            return None;
        }
        let mut off = ETH_ETHERTYPE_OFFSET;
        let mut ethertype = u16::from_be_bytes([frame[off], frame[off + 1]]);
        off += 2;
        // 802.1Q / 802.1ad tags (bounded stack; malformed/too deep is non-IP)
        let mut tags = 0usize;
        while is_vlan_ethertype(ethertype) || ethertype == ETH_P_QINQ_ALT {
            if tags >= MAX_VLAN_TAGS || frame.len() < off + VLAN_TAG_LEN { return None; }
            ethertype = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
            off += VLAN_TAG_LEN;
            tags += 1;
        }
        if ethertype == ETH_P_ARP {
            return Some(PacketInfo {
                is_ip: false, is_ipv6: false, is_arp: true,
                src: None, dst: None, proto: 0, src_port: None, dst_port: None,
                tcp_flags: 0, icmp_type: None, nonfirst_fragment: false, l4_truncated: false,
            });
        }
        if ethertype == ETH_P_IPV4 {
            if frame.len() < off + IPV4_MIN_HDR_LEN { return None; }
            if (frame[off] >> 4) != IPV4_VERSION { return None; }
            let ihl = ipv4_ihl(frame[off]);
            if ihl < IPV4_MIN_HDR_LEN || frame.len() < off + ihl { return None; }
            let total_len = u16::from_be_bytes([
                frame[off + IPV4_TOTAL_LEN_OFFSET],
                frame[off + IPV4_TOTAL_LEN_OFFSET + 1],
            ]) as usize;
            let end = (off + total_len).min(frame.len());
            let frag_off = u16::from_be_bytes([
                frame[off + IPV4_FRAG_OFFSET_OFFSET],
                frame[off + IPV4_FRAG_OFFSET_OFFSET + 1],
            ]) & IPV4_FRAG_OFFSET_MASK;
            let proto = frame[off + IPV4_PROTO_OFFSET];
            let src = IpAddr::V4(Ipv4Addr::new(
                frame[off + IPV4_SRC_OFFSET],
                frame[off + IPV4_SRC_OFFSET + 1],
                frame[off + IPV4_SRC_OFFSET + 2],
                frame[off + IPV4_SRC_OFFSET + 3],
            ));
            let dst = IpAddr::V4(Ipv4Addr::new(
                frame[off + IPV4_DST_OFFSET],
                frame[off + IPV4_DST_OFFSET + 1],
                frame[off + IPV4_DST_OFFSET + 2],
                frame[off + IPV4_DST_OFFSET + 3],
            ));
            let l4 = off + ihl;
            let (src_port, dst_port, tcp_flags, icmp_type, l4_truncated) = parse_l4(proto, frame, l4, end, frag_off != 0);
            return Some(PacketInfo {
                is_ip: true, is_ipv6: false, is_arp: false,
                src: Some(src), dst: Some(dst), proto,
                src_port, dst_port, tcp_flags, icmp_type,
                nonfirst_fragment: frag_off != 0, l4_truncated,
            });
        }
        if ethertype == ETH_P_IPV6 {
            if frame.len() < off + IPV6_HDR_LEN { return None; }
            if (frame[off] >> IPV6_VERSION_SHIFT) != IPV6_VERSION { return None; }
            let payload_len = u16::from_be_bytes([
                frame[off + IPV6_PAYLOAD_LEN_OFFSET],
                frame[off + IPV6_PAYLOAD_LEN_OFFSET + 1],
            ]) as usize;
            let end = (off + IPV6_HDR_LEN + payload_len).min(frame.len());
            let mut next = frame[off + IPV6_NEXT_HEADER_OFFSET];
            let mut l4 = off + IPV6_HDR_LEN;
            let mut frag_nonfirst = false;
            let mut l4_truncated = false;
            let mut hops = 0usize;
            while hops < MAX_IPV6_EXT_HEADERS {
                hops += 1;
                match next {
                    IPV6_NH_HOP_BY_HOP | IPV6_NH_ROUTING | IPV6_NH_DEST_OPTS => {
                        if l4 + 2 > end { return None; }
                        let hlen = (frame[l4 + 1] as usize + 1) * IPV6_EXT_HDR_UNIT;
                        if l4 + hlen > end { return None; }
                        next = frame[l4];
                        l4 += hlen;
                    }
                    IPV6_NH_FRAGMENT => {
                        if l4 + IPV6_FRAG_HDR_LEN > end { return None; }
                        let fo = u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]) >> 3;
                        if fo != 0 { frag_nonfirst = true; }
                        next = frame[l4];
                        l4 += IPV6_FRAG_HDR_LEN;
                    }
                    IPV6_NH_AH => {
                        if l4 + 2 > end { return None; }
                        let hlen = (frame[l4 + 1] as usize + IPV6_AH_UNIT_BYTES_MINUS_2)
                            * IPV6_AH_UNIT_BYTES;
                        if l4 + hlen > end { return None; }
                        next = frame[l4];
                        l4 += hlen;
                    }
                    _ => break,
                }
            }
            if hops >= MAX_IPV6_EXT_HEADERS
                && matches!(next, IPV6_NH_HOP_BY_HOP | IPV6_NH_ROUTING | IPV6_NH_FRAGMENT | IPV6_NH_AH | IPV6_NH_DEST_OPTS)
            {
                l4_truncated = true;
            }
            let mut src_b = [0u8; IPV6_ADDR_LEN];
            let mut dst_b = [0u8; IPV6_ADDR_LEN];
            src_b.copy_from_slice(&frame[off + IPV6_SRC_OFFSET..off + IPV6_SRC_OFFSET + IPV6_ADDR_LEN]);
            dst_b.copy_from_slice(&frame[off + IPV6_DST_OFFSET..off + IPV6_DST_OFFSET + IPV6_ADDR_LEN]);
            let src = IpAddr::V6(Ipv6Addr::from(src_b));
            let dst = IpAddr::V6(Ipv6Addr::from(dst_b));
            let (src_port, dst_port, tcp_flags, icmp_type, l4_truncated2) = parse_l4(next, frame, l4, end, frag_nonfirst);
            return Some(PacketInfo {
                is_ip: true, is_ipv6: true, is_arp: false,
                src: Some(src), dst: Some(dst), proto: next,
                src_port, dst_port, tcp_flags, icmp_type,
                nonfirst_fragment: frag_nonfirst, l4_truncated: l4_truncated || l4_truncated2,
            });
        }
        Some(PacketInfo {
            is_ip: false, is_ipv6: false, is_arp: false,
            src: None, dst: None, proto: 0, src_port: None, dst_port: None,
            tcp_flags: 0, icmp_type: None, nonfirst_fragment: false, l4_truncated: false,
        })
    }
}

/// Extract transport ports/flags/ICMP type from IPv4/IPv6 payload
/// (RFC 768 UDP header, RFC 793 TCP header, RFC 792/4443 ICMP/ICMPv6).
fn parse_l4(proto: u8, frame: &[u8], l4: usize, end: usize, nonfirst_fragment: bool) -> (Option<u16>, Option<u16>, u8, Option<u8>, bool) {
    if nonfirst_fragment {
        return (None, None, 0, None, false);
    }
    const TCP_FLAGS_OFFSET: usize = 13;
    match proto {
        IPPROTO_TCP => {
            if l4 + TCP_HDR_LEN > end { return (None, None, 0, None, true); }
            let sp = u16::from_be_bytes([frame[l4], frame[l4 + 1]]);
            let dp = u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]);
            (Some(sp), Some(dp), frame[l4 + TCP_FLAGS_OFFSET], None, false)
        }
        IPPROTO_UDP => {
            if l4 + UDP_HDR_LEN > end { return (None, None, 0, None, true); }
            let sp = u16::from_be_bytes([frame[l4], frame[l4 + 1]]);
            let dp = u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]);
            (Some(sp), Some(dp), 0, None, false)
        }
        IPPROTO_ICMP | IPPROTO_ICMPV6 => {
            if l4 + ICMP_HDR_LEN > end { return (None, None, 0, None, true); }
            (None, None, 0, Some(frame[l4]), false)
        }
        _ => (None, None, 0, None, false),
    }
}

/// UDP ports/ranges blocked from unsolicited inbound traffic in
/// outbound-only mode (from the operator's service-port list).
const BLOCKED_UDP_RANGES: &[(u16, u16)] = &[
    (111, 111), (137, 138), (389, 389), (623, 623), (635, 635), (2049, 2049),
    (4044, 4049), (662, 662), (875, 875), (892, 892), (32769, 32769), (32803, 32803),
    (49152, 65535), (1900, 1900), (3283, 3283), (5353, 5353), (11211, 11211),
    (161, 162), (1433, 1434), (3389, 3389), (3702, 3702), (5355, 5355),
    (69, 69), (67, 68), (546, 547),
];

const UDP_BITS_PER_WORD: usize = u64::BITS as usize;
const UDP_BITMAP_WORDS: usize = (u16::MAX as usize + 1) / UDP_BITS_PER_WORD;
const EPHEMERAL_PORT_MIN: u16 = 1025;
const MAX_WELL_KNOWN_PORT: u16 = EPHEMERAL_PORT_MIN - 1;

fn blocked_udp_bitmap() -> &'static [u64; UDP_BITMAP_WORDS] {
    static BITMAP: OnceLock<[u64; UDP_BITMAP_WORDS]> = OnceLock::new();
    BITMAP.get_or_init(|| {
        let mut bm = [0u64; UDP_BITMAP_WORDS];
        for &(lo, hi) in BLOCKED_UDP_RANGES {
            for p in lo..=hi {
                bm[(p as usize) / UDP_BITS_PER_WORD] |= 1u64 << ((p as usize) % UDP_BITS_PER_WORD);
            }
        }
        bm
    })
}

#[inline]
#[must_use] pub fn blocked_udp_port(port: u16) -> bool {
    (blocked_udp_bitmap()[(port as usize) / UDP_BITS_PER_WORD]
        >> ((port as usize) % UDP_BITS_PER_WORD))
        & 1
        != 0
}

/// Complement of blocked UDP ports in 1025..=65535, as inclusive ranges.
#[must_use] pub fn allowed_ephemeral_udp_ranges() -> Vec<(u16, u16)> {
    let mut out = Vec::new();
    let mut start = u32::from(EPHEMERAL_PORT_MIN);
    let mut blocked: Vec<(u32, u32)> = BLOCKED_UDP_RANGES.iter()
        .map(|&(a, b)| (u32::from(a), u32::from(b)))
        .filter(|&(_, b)| b >= u32::from(EPHEMERAL_PORT_MIN))
        .map(|(a, b)| (a.max(u32::from(EPHEMERAL_PORT_MIN)), b))
        .collect();
    blocked.sort_unstable();
    for (a, b) in blocked {
        if a > start {
            out.push((start as u16, (a - 1) as u16));
        }
        if b + 1 > start {
            start = b + 1;
        }
        if start > u32::from(u16::MAX) { break; }
    }
    if u16::try_from(start).is_ok() {
        out.push((start as u16, u16::MAX));
    }
    out
}

#[inline]
fn icmp_control(proto: u8, icmp_type: Option<u8>) -> bool {
    match proto {
        IPPROTO_ICMPV6 => matches!(icmp_type, Some(t) if
            (ICMPV6_TYPE_DEST_UNREACHABLE..=ICMPV6_TYPE_PARAM_PROBLEM).contains(&t)
                || (ICMPV6_ND_TYPE_MIN..=ICMPV6_ND_TYPE_MAX).contains(&t)),
        IPPROTO_ICMP => matches!(
            icmp_type,
            Some(ICMPV4_TYPE_ECHO_REPLY
                | ICMPV4_TYPE_DEST_UNREACHABLE
                | ICMPV4_TYPE_TIME_EXCEEDED
                | ICMPV4_TYPE_PARAM_PROBLEM)
        ),
        _ => false,
    }
}

#[inline]
fn tcp_syn_only(flags: u8) -> bool {
    (flags & TCP_FLAG_SYN) != 0 && (flags & TCP_FLAG_ACK) == 0
}

fn rule_matches(rule: &CompiledRule, pkt: &PacketInfo) -> bool {
    if let Some(proto) = rule.protocol {
        if pkt.proto != proto { return false; }
    }
    if let Some(port) = rule.source_port {
        if pkt.src_port != Some(port) { return false; }
    }
    if let Some(port) = rule.destination_port {
        if pkt.dst_port != Some(port) { return false; }
    }
    if !rule.source_prefixes.is_empty() {
        let Some(src) = pkt.src else { return false; };
        if !rule.source_prefixes.iter().any(|p| p.contains(src)) { return false; }
    }
    if !rule.destination_prefixes.is_empty() {
        let Some(dst) = pkt.dst else { return false; };
        if !rule.destination_prefixes.iter().any(|p| p.contains(dst)) { return false; }
    }
    true
}

/// Match a packet in the return direction of a rule: destination/source
/// prefixes and ports are swapped.
fn rule_matches_reverse(rule: &CompiledRule, pkt: &PacketInfo) -> bool {
    if let Some(proto) = rule.protocol {
        if pkt.proto != proto { return false; }
    }
    if let Some(port) = rule.destination_port {
        if pkt.src_port != Some(port) { return false; }
    }
    if let Some(port) = rule.source_port {
        if pkt.dst_port != Some(port) { return false; }
    }
    if !rule.destination_prefixes.is_empty() {
        let Some(src) = pkt.src else { return false; };
        if !rule.destination_prefixes.iter().any(|p| p.contains(src)) { return false; }
    }
    if !rule.source_prefixes.is_empty() {
        let Some(dst) = pkt.dst else { return false; };
        if !rule.source_prefixes.iter().any(|p| p.contains(dst)) { return false; }
    }
    true
}

impl CompiledAcl {
    /// Whether a frame from/to the client is allowed. `inbound` means the
    /// network -> client direction.
    #[inline]
    #[must_use] pub fn allow_frame(&self, frame: &[u8], inbound: bool) -> bool {
        let Some(pkt) = PacketInfo::parse(frame) else {
            return !self.is_restricted();
        };
        self.allow_packet(&pkt, inbound)
    }

    #[inline]
    fn allow_default_deny(&self, pkt: &PacketInfo) -> bool {
        // All non-IP frames (ARP, EAPOL, LLDP, ...) pass.
        if !pkt.is_ip {
            return true;
        }
        // Bidirectional allowlist: rules match forward and reverse. For TCP
        // the reverse match is return traffic and cannot open a new connection
        // with a SYN-only packet.
        for rule in &self.rules {
            if rule_matches(rule, pkt) {
                return rule.accept;
            }
            if rule_matches_reverse(rule, pkt) {
                if !rule.accept {
                    return false;
                }
                if pkt.proto == IPPROTO_TCP && tcp_syn_only(pkt.tcp_flags) {
                    continue;
                }
                return true;
            }
        }
        // Proxy/control traffic is never blocked by the default-deny base:
        // ICMP errors/replies, ICMPv6 ND/RS/RA/MLD, DHCPv4/v6 both directions,
        // and mDNS UDP/5353 both directions.
        if icmp_control(pkt.proto, pkt.icmp_type) {
            return true;
        }
        if pkt.proto == IPPROTO_UDP {
            if matches!(
                (pkt.src_port, pkt.dst_port),
                (Some(DHCPV4_SERVER_PORT), Some(DHCPV4_CLIENT_PORT))
                    | (Some(DHCPV4_CLIENT_PORT), Some(DHCPV4_SERVER_PORT))
                    | (Some(DHCPV6_SERVER_PORT), Some(DHCPV6_CLIENT_PORT))
                    | (Some(DHCPV6_CLIENT_PORT), Some(DHCPV6_SERVER_PORT))
            ) {
                return true;
            }
            if pkt.src_port == Some(MDNS_PORT) || pkt.dst_port == Some(MDNS_PORT) {
                return true;
            }
        }
        false
    }

    #[inline]
    #[must_use] pub fn allow_packet(&self, pkt: &PacketInfo, inbound: bool) -> bool {
        if self.base == BaseAcl::DefaultDeny {
            return self.allow_default_deny(pkt);
        }
        // Rules are inbound exceptions (first match wins).
        if inbound {
            if let Some(prefixes) = &self.single_prefix_accept {
                if let Some(src) = pkt.src {
                    if prefixes.iter().any(|p| p.contains(src)) {
                        return true;
                    }
                }
            } else {
                for rule in &self.rules {
                    if rule_matches(rule, pkt) {
                        return rule.accept;
                    }
                }
            }
        }
        if !pkt.is_ip {
            if pkt.is_arp { return true; }
            if self.base != BaseAcl::OutboundOnly { return true; }
            return !inbound;
        }
        // Essential control traffic is never broken by the base ACL.
        if icmp_control(pkt.proto, pkt.icmp_type) {
            return true;
        }
        if self.base != BaseAcl::OutboundOnly {
            return true;
        }
        if !inbound {
            return true;
        }
        // Non-first fragments have no ports/flags; fail closed for the
        // stateless port/flag checks (prefix-only exceptions already matched).
        if pkt.nonfirst_fragment || pkt.l4_truncated {
            return false;
        }
        // DHCPv4/v6 client replies.
        if pkt.proto == IPPROTO_UDP {
            match (pkt.src_port, pkt.dst_port) {
                (Some(DHCPV4_SERVER_PORT), Some(DHCPV4_CLIENT_PORT))
                | (Some(DHCPV6_SERVER_PORT), Some(DHCPV6_CLIENT_PORT)) => return true,
                _ => {}
            }
            if let Some(port) = pkt.dst_port {
                if port > MAX_WELL_KNOWN_PORT && !blocked_udp_port(port) {
                    return true;
                }
            }
            return false;
        }
        if pkt.proto == IPPROTO_TCP {
            // No inbound TCP SYN without ACK (new inbound connections).
            return !tcp_syn_only(pkt.tcp_flags);
        }
        if pkt.proto == IPPROTO_ICMP || pkt.proto == IPPROTO_ICMPV6 {
            return true;
        }
        false
    }
}

/// Per-dataplane compiled role cache, invalidated when role assignments or
/// role definitions change.
pub struct AclCache {
    seq: u64,
    compiled_roles: HashMap<String, Arc<CompiledAcl>>,
    policies: HashMap<[u8; 6], Arc<CompiledAcl>>,
}

impl Default for AclCache {
    fn default() -> Self { Self::new() }
}

impl AclCache {
    #[must_use] pub fn new() -> Self {
        Self { seq: u64::MAX, compiled_roles: HashMap::new(), policies: HashMap::new() }
    }

    pub fn set_snapshot(&mut self, roles: &[(String, crate::fleet::ClientRoleConfig)], clients: &[(String, String)]) {
        self.policies.clear();
        self.compiled_roles.clear();
        for (name, cfg) in roles {
            if let Ok(c) = CompiledAcl::compile(cfg) {
                if c.is_restricted() {
                    self.compiled_roles.insert(name.clone(), Arc::new(c));
                }
            }
        }
        for (client, role) in clients {
            if let (Some(mac), Some(policy)) =
                (crate::splitmac::parse_mac(client), self.compiled_roles.get(role))
            {
                self.policies.insert(mac, policy.clone());
            }
        }
    }

    /// Apply per-client role changes without rebuilding the 80k-client map.
    pub fn apply_delta(&mut self, clients: &[(String, Option<String>)]) {
        for (client, role) in clients {
            let Some(mac) = crate::splitmac::parse_mac(client) else { continue };
            match role.as_deref().and_then(|r| self.compiled_roles.get(r)) {
                Some(policy) => {
                    self.policies.insert(mac, policy.clone());
                }
                None => {
                    self.policies.remove(&mac);
                }
            }
        }
    }

    pub fn sync(&mut self, store: &StateStore, at: u64) {
        let seq = store.acl_mutation_seq();
        if seq == self.seq { return; }
        self.seq = seq;
        let mut roles: Vec<(String, crate::fleet::ClientRoleConfig)> = Vec::new();
        for (client, field, value) in store.control_prefix_entries("client-role:", at) {
            if field == "config" {
                if let Some(name) = client.strip_prefix("client-role:") {
                    if let Ok(cfg) = serde_json::from_value::<crate::fleet::ClientRoleConfig>(value) {
                        roles.push((name.to_string(), cfg));
                    }
                }
            }
        }
        let clients: Vec<(String, String)> = store
            .client_field_snapshot("client_role", at)
            .into_iter()
            .filter_map(|u| {
                let StateKey::UserField { client, .. } = u.key else { return None };
                u.value.as_str().map(|role| (client, role.to_string()))
            })
            .collect();
        self.set_snapshot(&roles, &clients);
    }

    #[inline]
    #[must_use] pub fn allows_local(&self, client: &[u8; 6], frame: &[u8], inbound: bool) -> bool {
        if self.policies.is_empty() {
            return true;
        }
        match self.policies.get(client) {
            Some(policy) => policy.allow_frame(frame, inbound),
            None => true,
        }
    }

    #[inline]
    pub fn allows(&mut self, store: &StateStore, client: &[u8; 6], frame: &[u8], inbound: bool, at: u64) -> bool {
        if store.acl_mutation_seq() != self.seq {
            self.sync(store, at);
        }
        self.allows_local(client, frame, inbound)
    }
}

/// Load a role config JSON value from state (used by RADIUS auth paths).
pub fn role_config(store: &StateStore, name: &str, at: u64) -> Option<crate::fleet::ClientRoleConfig> {
    let v = store.get(
        &StateKey::UserField { client: format!("client-role:{name}"), field: "config".into() },
        at,
    )?;
    if v.is_null() { return None; }
    serde_json::from_value(v).ok()
}

pub fn role_exists(store: &StateStore, name: &str, at: u64) -> bool {
    role_config(store, name, at).is_some()
}

/// Validate a RADIUS-selected role against the profile dynamic-VLAN policy
/// and return its VLAN override (if any). Unknown roles fail closed.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn validate_role_for_policy(
    store: &StateStore,
    name: &str,
    policy: Option<&crate::fleet::DynamicVlanPolicy>,
    at: u64,
) -> Result<Option<u16>, String> {
    let cfg = role_config(store, name, at).ok_or_else(|| format!("unknown client-role '{name}'"))?;
    // Ensure the ACL itself compiles (config validation also does this).
    CompiledAcl::compile(&cfg).map_err(|e| format!("client-role '{name}': {e}"))?;
    if let Some(vid) = cfg.vlan {
        let ok = match policy {
            Some(p) if p.dynamic_vlan && p.allowed.contains(&vid) => true,
            Some(p) if p.static_vlan == Some(vid) => true,
            _ => false,
        };
        if !ok {
            return Err(format!("client-role '{name}': vlan {vid} not allowed for this profile"));
        }
        Ok(Some(vid))
    } else {
        Ok(None)
    }
}

/// Effective tunnel mode for a client from its AP profile state.
pub fn client_tunnel_mode(store: &StateStore, client: &str, at: u64) -> Option<String> {
    let ap = store.get(&StateKey::UserField { client: client.to_string(), field: "ap".into() }, at)?
        .as_str()?.to_string();
    let iface = store.get(&StateKey::UserField { client: client.to_string(), field: "iface".into() }, at)?
        .as_str()?.to_string();
    for (_field, value) in store.ap_user_fields(&ap, "profile:", at) {
        let matches = value.get("ifname").and_then(|v| v.as_str()) == Some(iface.as_str())
            || value.get("ifaces").and_then(|v| v.as_str()) == Some(iface.as_str());
        if matches {
            return value.get("tunnel_mode").and_then(|v| v.as_str()).map(String::from);
        }
    }
    None
}

/// Generate a bridge-family nftables ruleset for restricted clients.
/// `ap_filter`: if set, only clients associated with that AP (for AP-side
/// local-breakout enforcement); otherwise all non-split-MAC clients (controller).
pub fn nft_ruleset(store: &StateStore, at: u64, ap_filter: Option<&str>) -> Option<String> {
    let snap = store.snapshot(at);
    let mut roles: HashMap<String, crate::fleet::ClientRoleConfig> = HashMap::new();
    let mut role_compiled: HashSet<String> = HashSet::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if field == "config" {
                if let Some(name) = client.strip_prefix("client-role:") {
                    if let Ok(cfg) = serde_json::from_value::<crate::fleet::ClientRoleConfig>(u.value.clone()) {
                        if let Ok(compiled) = CompiledAcl::compile(&cfg) {
                            if compiled.is_restricted() {
                                role_compiled.insert(name.to_string());
                                roles.insert(name.to_string(), cfg);
                            }
                        }
                    }
                }
            }
        }
    }
    if roles.is_empty() { return None; }
    let mut clients: Vec<(String, String)> = Vec::new(); // (mac, role)
    let mut ap_of: HashMap<String, String> = HashMap::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if field == "ap" {
                if let Some(ap) = u.value.as_str() {
                    ap_of.insert(client.clone(), ap.to_string());
                }
            }
        }
    }
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if field == "client_role" {
                let Some(role) = u.value.as_str() else { continue };
                if !role_compiled.contains(role) { continue; }
                let Some(macb) = crate::splitmac::parse_mac(client) else { continue };
                let mode = client_tunnel_mode(store, client, at);
                if let Some(ap) = ap_filter {
                    if ap_of.get(client).map(std::string::String::as_str) != Some(ap) { continue; }
                    if mode.as_deref() != Some("local-breakout") { continue; }
                } else {
                    if crate::splitmac::client_is_splitmac(store, client, at) { continue; }
                    if mode.as_deref() == Some("local-breakout") { continue; }
                }
                clients.push((crate::splitmac::mac_str(&macb), role.to_string()));
            }
        }
    }
    if clients.is_empty() { return None; }
    clients.sort();
    clients.dedup();

    const NFT_NON_IP_ACCEPT: &str = "        ether type != ip ether type != ip6 accept\n";
    const NFT_ARP_ACCEPT: &str = "        ether type arp accept\n";
    const NFT_ICMPV6_CONTROL_ACCEPT: &str =
        "        icmpv6 type { 1, 2, 3, 4, 130, 131, 132, 133, 134, 135, 136 } accept\n";
    const NFT_ICMP_CONTROL_ACCEPT: &str = "        icmp type { 0, 3, 11, 12 } accept\n";
    const NFT_DHCPV4_REPLY_ACCEPT: &str = "        udp sport 67 udp dport 68 accept\n";
    const NFT_DHCPV4_REQUEST_ACCEPT: &str = "        udp sport 68 udp dport 67 accept\n";
    const NFT_DHCPV6_REPLY_ACCEPT: &str = "        udp sport 547 udp dport 546 accept\n";
    const NFT_DHCPV6_REQUEST_ACCEPT: &str = "        udp sport 546 udp dport 547 accept\n";
    const NFT_MDNS_SPORT_ACCEPT: &str = "        udp sport 5353 accept\n";
    const NFT_MDNS_DPORT_ACCEPT: &str = "        udp dport 5353 accept\n";
    const NFT_DROP: &str = "        drop\n";
    const NFT_ACCEPT: &str = "        accept\n";
    const NFT_OUTBOUND_ONLY_TAIL: &str = "        ip frag-off & 0x1fff != 0 drop\n        tcp flags & (syn|ack) == syn drop\n        meta l4proto tcp accept\n        udp dport @allowed_ephemeral_udp accept\n        meta l4proto icmp accept\n        meta l4proto icmpv6 accept\n        drop\n";
    let mut out = String::new();
    out.push_str("table bridge wavetail_acl {\n");
    out.push_str("    set allowed_ephemeral_udp {\n        type inet_service\n        flags interval\n        elements = { ");
    let ranges = allowed_ephemeral_udp_ranges();
    let elems: Vec<String> = ranges.iter().map(|(a, b)| if a == b { format!("{a}") } else { format!("{a}-{b}") }).collect();
    out.push_str(&elems.join(", "));
    out.push_str(" }\n    }\n");

    let mut role_names: Vec<&String> = roles.keys().collect();
    role_names.sort();
    let mut role_chain_names: HashMap<String, (String, String)> = HashMap::new();
    let mut all_sets = String::new();
    let mut all_chains = String::new();
    for (idx, role_name) in role_names.into_iter().enumerate() {
        let cfg = &roles[role_name];
        let base = cfg.base_acl.trim().to_ascii_lowercase();
        let in_chain = format!("role_{idx}_in");
        let out_chain = format!("role_{idx}_out");
        role_chain_names.insert(role_name.clone(), (in_chain.clone(), out_chain.clone()));
        let deny_base = base == ACL_DEFAULT_DENY;
        let mut body = String::new();
        if base != ACL_OUTBOUND_ONLY && base != ACL_NONE && !deny_base {
            body.push_str("        drop\n");
        } else if base == ACL_NONE && cfg.rules.is_empty() {
            body.push_str("        accept\n");
        } else {
            for (ri, rule) in cfg.rules.iter().enumerate() {
                let src4: Vec<String> = rule.source_prefixes.iter().filter_map(|p| Cidr::parse(p).ok()).filter(Cidr::is_v4).map(|c| c.key()).collect();
                let src6: Vec<String> = rule.source_prefixes.iter().filter_map(|p| Cidr::parse(p).ok()).filter(|c| !c.is_v4()).map(|c| c.key()).collect();
                let dst4: Vec<String> = rule.destination_prefixes.iter().filter_map(|p| Cidr::parse(p).ok()).filter(Cidr::is_v4).map(|c| c.key()).collect();
                let dst6: Vec<String> = rule.destination_prefixes.iter().filter_map(|p| Cidr::parse(p).ok()).filter(|c| !c.is_v4()).map(|c| c.key()).collect();
                let set4 = format!("r{idx}_r{ri}_s4");
                let set6 = format!("r{idx}_r{ri}_s6");
                let dset4 = format!("r{idx}_r{ri}_d4");
                let dset6 = format!("r{idx}_r{ri}_d6");
                if !src4.is_empty() { all_sets.push_str(&format!("    set {set4} {{\n        type ipv4_addr\n        flags interval\n        elements = {{ {} }}\n    }}\n", src4.join(", "))); }
                if !src6.is_empty() { all_sets.push_str(&format!("    set {set6} {{\n        type ipv6_addr\n        flags interval\n        elements = {{ {} }}\n    }}\n", src6.join(", "))); }
                if !dst4.is_empty() { all_sets.push_str(&format!("    set {dset4} {{\n        type ipv4_addr\n        flags interval\n        elements = {{ {} }}\n    }}\n", dst4.join(", "))); }
                if !dst6.is_empty() { all_sets.push_str(&format!("    set {dset6} {{\n        type ipv6_addr\n        flags interval\n        elements = {{ {} }}\n    }}\n", dst6.join(", "))); }
                let proto = match rule.protocol.as_deref().map(str::to_ascii_lowercase).as_deref() {
                    Some("tcp") => Some("tcp"),
                    Some("udp") => Some("udp"),
                    Some("icmp") => Some("icmp"),
                    Some("icmpv6" | "icmp6") => Some("icmpv6"),
                    _ => None,
                };
                let verdict = match rule.action.to_ascii_lowercase().as_str() { "drop" | "deny" => "drop", _ => "accept" };
                let add_rule = |fam4: bool, reverse: bool, body: &mut String| {
                    let (src_set, dst_set, has_src, has_dst) = if reverse {
                        (
                            if fam4 { dset4.as_str() } else { dset6.as_str() },
                            if fam4 { set4.as_str() } else { set6.as_str() },
                            if fam4 { !dst4.is_empty() } else { !dst6.is_empty() },
                            if fam4 { !src4.is_empty() } else { !src6.is_empty() },
                        )
                    } else {
                        (
                            if fam4 { set4.as_str() } else { set6.as_str() },
                            if fam4 { dset4.as_str() } else { dset6.as_str() },
                            if fam4 { !src4.is_empty() } else { !src6.is_empty() },
                            if fam4 { !dst4.is_empty() } else { !dst6.is_empty() },
                        )
                    };
                    let mut parts = Vec::new();
                    if has_src { parts.push(format!("{} saddr @{src_set}", if fam4 { "ip" } else { "ip6" })); }
                    if has_dst { parts.push(format!("{} daddr @{dst_set}", if fam4 { "ip" } else { "ip6" })); }
                    if let Some(p) = proto {
                        if p == "icmp" && !fam4 { return; }
                        if p == "icmpv6" && fam4 { return; }
                        if (p == "tcp" || p == "udp") && (rule.source_port.is_some() || rule.destination_port.is_some()) {
                            // tcp/udp port expressions imply the protocol.
                        } else {
                            parts.push(format!("meta l4proto {p}"));
                        }
                    }
                    let (sp, dp) = if reverse {
                        (rule.destination_port, rule.source_port)
                    } else {
                        (rule.source_port, rule.destination_port)
                    };
                    if let Some(port) = sp { parts.push(format!("{} sport {port}", proto.unwrap_or("th"))); }
                    if let Some(port) = dp { parts.push(format!("{} dport {port}", proto.unwrap_or("th"))); }
                    if parts.is_empty() { return; }
                    if reverse && verdict == "accept" && proto == Some("tcp") {
                        parts.push("tcp flags & (syn|ack) != syn".into());
                    }
                    body.push_str(&format!("        {} {verdict}\n", parts.join(" ")));
                };
                let src4_possible = !src4.is_empty() || rule.source_prefixes.is_empty();
                let dst4_possible = !dst4.is_empty() || rule.destination_prefixes.is_empty();
                let src6_possible = !src6.is_empty() || rule.source_prefixes.is_empty();
                let dst6_possible = !dst6.is_empty() || rule.destination_prefixes.is_empty();
                if src4_possible && dst4_possible {
                    add_rule(true, false, &mut body);
                }
                if src6_possible && dst6_possible {
                    add_rule(false, false, &mut body);
                }
                if deny_base {
                    let rev_src4_possible = !dst4.is_empty() || rule.destination_prefixes.is_empty();
                    let rev_dst4_possible = !src4.is_empty() || rule.source_prefixes.is_empty();
                    let rev_src6_possible = !dst6.is_empty() || rule.destination_prefixes.is_empty();
                    let rev_dst6_possible = !src6.is_empty() || rule.source_prefixes.is_empty();
                    if rev_src4_possible && rev_dst4_possible {
                        add_rule(true, true, &mut body);
                    }
                    if rev_src6_possible && rev_dst6_possible {
                        add_rule(false, true, &mut body);
                    }
                }
            }
            if deny_base {
                body.push_str(NFT_NON_IP_ACCEPT);
            }
            body.push_str(NFT_ARP_ACCEPT);
            body.push_str(NFT_ICMPV6_CONTROL_ACCEPT);
            body.push_str(NFT_ICMP_CONTROL_ACCEPT);
            body.push_str(NFT_DHCPV4_REPLY_ACCEPT);
            if deny_base {
                body.push_str(NFT_DHCPV4_REQUEST_ACCEPT);
            }
            body.push_str(NFT_DHCPV6_REPLY_ACCEPT);
            if deny_base {
                body.push_str(NFT_DHCPV6_REQUEST_ACCEPT);
                body.push_str(NFT_MDNS_SPORT_ACCEPT);
                body.push_str(NFT_MDNS_DPORT_ACCEPT);
                body.push_str(NFT_DROP);
            } else if base == ACL_OUTBOUND_ONLY {
                body.push_str(NFT_OUTBOUND_ONLY_TAIL);
            } else {
                body.push_str(NFT_ACCEPT);
            }
        }
        all_chains.push_str(&format!("    chain {in_chain} {{\n{body}    }}\n"));
        if deny_base {
            all_chains.push_str(&format!("    chain {out_chain} {{\n{body}    }}\n"));
        } else {
            all_chains.push_str(&format!("    chain {out_chain} {{\n        accept\n    }}\n"));
        }
    }
    out.push_str(&all_sets);
    out.push_str(&all_chains);
    out.push_str("    map role_in {\n        type ether_addr : verdict\n        elements = {\n");
    for (mac, role) in &clients {
        if let Some((_, cout)) = role_chain_names.get(role) {
            out.push_str(&format!("            {mac} : goto {cout},\n"));
        }
    }
    out.push_str("        }\n    }\n");
    out.push_str("    map role_out {\n        type ether_addr : verdict\n        elements = {\n");
    for (mac, role) in &clients {
        if let Some((cin, _)) = role_chain_names.get(role) {
            out.push_str(&format!("            {mac} : goto {cin},\n"));
        }
    }
    out.push_str("        }\n    }\n");
    out.push_str("    chain ingress {\n        type filter hook prerouting priority -150; policy accept;\n        ether saddr vmap @role_in\n    }\n");
    out.push_str("    chain egress {\n        type filter hook postrouting priority 150; policy accept;\n        ether daddr vmap @role_out\n    }\n");
    out.push_str("}\n");
    Some(out)
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn apply_nft_ruleset(ruleset: Option<&str>) -> Result<(), String> {
    use std::io::Write;
    let mut cmd = std::process::Command::new("nft");
    if let Some(text) = ruleset {
        cmd.args(["-f", "-"]);
        let mut child = cmd.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).spawn().map_err(|e| format!("nft spawn: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let mut script = String::from("table bridge wavetail_acl\ndelete table bridge wavetail_acl\n");
            script.push_str(text);
            stdin.write_all(script.as_bytes()).map_err(|e| format!("nft stdin: {e}"))?;
        }
        let out = child.wait_with_output().map_err(|e| format!("nft wait: {e}"))?;
        if !out.status.success() {
            return Err(format!("nft failed: {}", String::from_utf8_lossy(&out.stderr)));
        }
        Ok(())
    } else {
        // Best-effort remove our table; absent table is not an error.
        cmd.args(["-f", "-"]);
        let mut child = cmd.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().map_err(|e| format!("nft spawn: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(b"table bridge wavetail_acl\ndelete table bridge wavetail_acl\n");
        }
        let _ = child.wait();
        Ok(())
    }
}

/// Keep bridge hairpin disabled on controller tunnel ports: tunnel ports are
/// shared across APs/controllers and hairpinning broadcast/multicast there
/// creates a packet loop. Client-side ports (AP wifi / split0) do the hairpin.
pub fn ensure_controller_tunnel_hairpins() {
    let Ok(rd) = std::fs::read_dir("/sys/class/net") else { return; };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !(name.starts_with("vxlan") || (name.starts_with("gre") && name != "gre0" && name != "gretap0")) {
            continue;
        }
        let p = format!("/sys/class/net/{name}/brport/hairpin_mode");
        if std::path::Path::new(&p).exists() {
            let _ = std::fs::write(&p, "0\n");
        }
    }
}

/// Reconcile the controller-side bridge ACL table from current state.
/// No-op table removal when no restricted non-split clients exist.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn reconcile_controller_nft(store: &StateStore, at: u64) -> Result<(), String> {
    enum LastRuleset {
        Unset,
        None,
        Some(String),
    }
    static LAST: OnceLock<Mutex<LastRuleset>> = OnceLock::new();
    ensure_controller_tunnel_hairpins();
    let rs = nft_ruleset(store, at, None);
    let last = LAST.get_or_init(|| Mutex::new(LastRuleset::Unset));
    {
        let guard = last.lock().unwrap();
        match &*guard {
            LastRuleset::Some(prev) if Some(prev) == rs.as_ref() => return Ok(()),
            LastRuleset::None if rs.is_none() => return Ok(()),
            _ => {}
        }
    }
    apply_nft_ruleset(rs.as_deref())?;
    *last.lock().unwrap() = match rs {
        Some(rs) => LastRuleset::Some(rs),
        None => LastRuleset::None,
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet::{ClientAclRuleConfig, ClientRoleConfig};

    fn eth_ipv4(src: [u8;4], dst: [u8;4], proto: u8, sp: u16, dp: u16, flags: u8) -> Vec<u8> {
        let mut f = vec![0u8; 14 + 20 + 20];
        f[0..6].copy_from_slice(&[0,0,0,0,0,1]);
        f[6..12].copy_from_slice(&[0,0,0,0,0,2]);
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut f[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&40u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = proto;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        let l4 = &mut f[34..];
        if proto == 6 {
            l4[0..2].copy_from_slice(&sp.to_be_bytes());
            l4[2..4].copy_from_slice(&dp.to_be_bytes());
            l4[12] = 0x50;
            l4[13] = flags;
        } else if proto == 17 {
            l4[0..2].copy_from_slice(&sp.to_be_bytes());
            l4[2..4].copy_from_slice(&dp.to_be_bytes());
        }
        f
    }

    #[test]
    fn outbound_only_allows_responses_and_blocks_inbound_syn() {
        let acl = CompiledAcl::compile(&ClientRoleConfig { base_acl: ACL_OUTBOUND_ONLY.into(), vlan: None, rules: vec![] }).unwrap();
        // outbound always allowed
        assert!(acl.allow_frame(&eth_ipv4([10,0,0,5],[1,1,1,1],6,12345,443,0x02), false));
        // inbound SYN without ACK blocked
        assert!(!acl.allow_frame(&eth_ipv4([1,1,1,1],[10,0,0,5],6,443,12345,0x02), true));
        // inbound SYN+ACK allowed
        assert!(acl.allow_frame(&eth_ipv4([1,1,1,1],[10,0,0,5],6,443,12345,0x12), true));
        // inbound UDP to ephemeral port allowed
        assert!(acl.allow_frame(&eth_ipv4([1,1,1,1],[10,0,0,5],17,53,40000,0), true));
        // inbound UDP to blocked service port 5353 blocked
        assert!(!acl.allow_frame(&eth_ipv4([1,1,1,1],[10,0,0,5],17,5353,5353,0), true));
    }

    #[test]
    fn mixed_family_rule_matches_only_same_family() {
        let cfg = ClientRoleConfig {
            base_acl: ACL_OUTBOUND_ONLY.into(), vlan: None,
            rules: vec![ClientAclRuleConfig {
                name: "both".into(),
                source_prefixes: vec!["192.0.2.1/32".into(), "2001:db8:2::1/128".into()],
                destination_prefixes: vec![], protocol: None,
                source_port: None, destination_port: None, action: "accept".into(),
            }],
        };
        let acl = CompiledAcl::compile(&cfg).unwrap();
        // Inbound SYN from v4/v6 source is accepted by the mixed-prefix rule.
        assert!(acl.allow_frame(&eth_ipv4([192,0,2,1],[10,0,0,5],6,50000,22,0x02), true));
        assert!(!acl.allow_frame(&eth_ipv4([192,0,2,2],[10,0,0,5],6,50000,22,0x02), true));
    }

    #[test]
    fn prefix_rule_and_management_rule() {
        let acl = CompiledAcl::compile(&ClientRoleConfig {
            base_acl: ACL_OUTBOUND_ONLY.into(), vlan: None,
            rules: vec![
                ClientAclRuleConfig {
                    name: "winrm".into(),
                    source_prefixes: vec!["192.0.2.1/32".into()],
                    destination_prefixes: vec![],
                    protocol: Some("tcp".into()),
                    source_port: None,
                    destination_port: Some(5986),
                    action: "accept".into(),
                },
                ClientAclRuleConfig {
                    name: "site".into(),
                    source_prefixes: vec!["10.0.5.0/24".into()],
                    destination_prefixes: vec![],
                    protocol: None,
                    source_port: None,
                    destination_port: None,
                    action: "accept".into(),
                },
            ],
        }).unwrap();
        // winrm from 192.0.2.1 tcp/5986
        assert!(acl.allow_frame(&eth_ipv4([192,0,2,1],[10,0,0,5],6,50000,5986,0x02), true));
        // same host other port SYN blocked
        assert!(!acl.allow_frame(&eth_ipv4([192,0,2,1],[10,0,0,5],6,50000,22,0x02), true));
        // site host any protocol allowed (inbound SYN too)
        assert!(acl.allow_frame(&eth_ipv4([10,0,5,9],[10,0,0,5],6,50000,22,0x02), true));
    }

    #[test]
    fn controller_tunnel_ports_do_not_enable_hairpin() {
        let src = include_str!("acl.rs");
        assert!(src.contains("brport/hairpin_mode"), "hairpin cleanup missing");
        assert!(src.contains("write(&p, \"0\\n\")"), "tunnel hairpin must be disabled");
        assert!(!src.contains("write(&p, \"1\\n\")"), "tunnel hairpin must not be enabled");
    }

    #[test]
    fn nft_ruleset_emits_both_families_for_mixed_source_prefixes() {
        let store = StateStore::new("acl-nft-mixed");
        let role = ClientRoleConfig {
            base_acl: ACL_OUTBOUND_ONLY.into(), vlan: None,
            rules: vec![ClientAclRuleConfig {
                name: "both".into(),
                source_prefixes: vec!["192.0.2.1/32".into(), "2001:db8:2::1/128".into()],
                destination_prefixes: vec![], protocol: None,
                source_port: None, destination_port: None, action: "accept".into(),
            }],
        };
        store.set_local(StateKey::UserField { client: "client-role:managed".into(), field: "config".into() }, serde_json::to_value(&role).unwrap(), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:ff".into(), field: "client_role".into() }, serde_json::json!("managed"), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:ff".into(), field: "ap".into() }, serde_json::json!("ap1"), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:ff".into(), field: "iface".into() }, serde_json::json!("w5v102"), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "profile:w5v102".into() }, serde_json::json!({"ifname":"w5v102","splitmac":false,"tunnel_mode":"vxlan"}), None);
        let txt = nft_ruleset(&store, crate::now_ms(), None).expect("ruleset");
        assert!(txt.contains("ip saddr @"), "{txt}");
        assert!(txt.contains("ip6 saddr @"), "{txt}");
    }

    #[test]
    fn nft_ruleset_is_none_without_restricted_clients() {
        let store = StateStore::new("acl-nft-none");
        assert!(nft_ruleset(&store, crate::now_ms(), None).is_none());
        let role = ClientRoleConfig { base_acl: ACL_NONE.into(), vlan: None, rules: vec![] };
        store.set_local(StateKey::UserField { client: "client-role:open".into(), field: "config".into() }, serde_json::to_value(&role).unwrap(), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:ff".into(), field: "client_role".into() }, serde_json::json!("open"), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:ff".into(), field: "ap".into() }, serde_json::json!("ap1"), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:ff".into(), field: "iface".into() }, serde_json::json!("w5v102"), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "profile:w5v102".into() }, serde_json::json!({"ifname":"w5v102","splitmac":false,"tunnel_mode":"vxlan"}), None);
        assert!(nft_ruleset(&store, crate::now_ms(), None).is_none());
    }

    #[test]
    fn acl_cache_syncs_role_assignments_and_expiry() {
        let store = StateStore::new("acl-cache");
        let role = ClientRoleConfig {
            base_acl: ACL_OUTBOUND_ONLY.into(), vlan: None,
            rules: vec![ClientAclRuleConfig {
                name: "winrm".into(), source_prefixes: vec!["192.0.2.1/32".into()],
                destination_prefixes: vec![], protocol: Some("tcp".into()),
                source_port: None, destination_port: Some(5986), action: "accept".into(),
            }],
        };
        store.set_local(StateKey::UserField { client: "client-role:managed".into(), field: "config".into() }, serde_json::to_value(&role).unwrap(), None);
        let mac = [0x02, 0, 0, 0, 0, 1];
        let mac_s = crate::splitmac::mac_str(&mac);
        let inbound_syn = eth_ipv4([192,0,2,1],[10,0,0,5],6,50000,22,0x02);
        let mut cache = AclCache::new();
        // No role: everything allowed.
        assert!(cache.allows(&store, &mac, &inbound_syn, true, crate::now_ms()));
        // Assign role: inbound SYN not from winrm port 5986 is blocked.
        store.set_local(StateKey::UserField { client: mac_s.clone(), field: "client_role".into() }, serde_json::json!("managed"), None);
        assert!(!cache.allows(&store, &mac, &inbound_syn, true, crate::now_ms()));
        // Clearing the role restores allow.
        store.set_local(StateKey::UserField { client: mac_s, field: "client_role".into() }, serde_json::Value::Null, None);
        assert!(cache.allows(&store, &mac, &inbound_syn, true, crate::now_ms()));
    }

    #[test]
    fn nft_ruleset_filters_local_breakout_per_ap() {
        let store = StateStore::new("acl-nft-ap");
        let role = ClientRoleConfig { base_acl: ACL_OUTBOUND_ONLY.into(), vlan: None, rules: vec![] };
        store.set_local(StateKey::UserField { client: "client-role:managed".into(), field: "config".into() }, serde_json::to_value(&role).unwrap(), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:01".into(), field: "client_role".into() }, serde_json::json!("managed"), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:01".into(), field: "ap".into() }, serde_json::json!("ap1"), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:01".into(), field: "iface".into() }, serde_json::json!("w5v5"), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "profile:w5v5".into() }, serde_json::json!({"ifname":"w5v5","splitmac":false,"tunnel_mode":"local-breakout"}), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:02".into(), field: "client_role".into() }, serde_json::json!("managed"), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:02".into(), field: "ap".into() }, serde_json::json!("ap1"), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:02".into(), field: "iface".into() }, serde_json::json!("w5v102"), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "profile:w5v102".into() }, serde_json::json!({"ifname":"w5v102","splitmac":false,"tunnel_mode":"vxlan"}), None);
        let ap = nft_ruleset(&store, crate::now_ms(), Some("ap1")).expect("ap ruleset");
        assert!(ap.contains("aa:bb:cc:dd:ee:01"), "{ap}");
        assert!(!ap.contains("aa:bb:cc:dd:ee:02"), "{ap}");
        let ctl = nft_ruleset(&store, crate::now_ms(), None).expect("controller ruleset");
        assert!(ctl.contains("aa:bb:cc:dd:ee:02"), "{ctl}");
        assert!(!ctl.contains("aa:bb:cc:dd:ee:01"), "{ctl}");
    }

    #[test]
    fn default_deny_blocks_all_but_proxy_and_non_ip_traffic() {
        let acl = CompiledAcl::compile(&ClientRoleConfig {
            base_acl: ACL_DEFAULT_DENY.into(), vlan: None, rules: vec![],
        }).unwrap();
        // Non-IP frames (EAPOL) and ARP pass both directions.
        let mut eapol = vec![0u8; 60];
        eapol[12..14].copy_from_slice(&0x888eu16.to_be_bytes());
        assert!(acl.allow_frame(&eapol, false));
        assert!(acl.allow_frame(&eapol, true));
        let mut arp = vec![0u8; 42];
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        assert!(acl.allow_frame(&arp, false));
        assert!(acl.allow_frame(&arp, true));
        // DHCPv4/v6 both directions and mDNS UDP/5353 pass.
        assert!(acl.allow_frame(&eth_ipv4([10,0,0,5],[255,255,255,255],17,68,67,0), false));
        assert!(acl.allow_frame(&eth_ipv4([10,0,0,1],[10,0,0,5],17,67,68,0), true));
        assert!(acl.allow_frame(&eth_ipv4([10,0,0,5],[10,0,0,1],17,546,547,0), false));
        assert!(acl.allow_frame(&eth_ipv4([10,0,0,1],[10,0,0,5],17,547,546,0), true));
        assert!(acl.allow_frame(&eth_ipv4([10,0,0,5],[224,0,0,251],17,5353,5353,0), false));
        assert!(acl.allow_frame(&eth_ipv4([224,0,0,251],[10,0,0,5],17,5353,5353,0), true));
        // Everything else is blocked by default, both directions.
        assert!(!acl.allow_frame(&eth_ipv4([10,0,0,5],[10,0,5,9],6,12345,443,0x02), false));
        assert!(!acl.allow_frame(&eth_ipv4([10,0,5,9],[10,0,0,5],6,443,12345,0x12), true));
        assert!(!acl.allow_frame(&eth_ipv4([10,0,0,5],[10,0,5,9],17,40000,53,0), false));
    }

    #[test]
    fn default_deny_rules_are_bidirectional_with_tcp_return_direction() {
        let acl = CompiledAcl::compile(&ClientRoleConfig {
            base_acl: ACL_DEFAULT_DENY.into(), vlan: None,
            rules: vec![
                ClientAclRuleConfig {
                    name: "https".into(),
                    source_prefixes: vec![],
                    destination_prefixes: vec!["10.0.5.0/24".into()],
                    protocol: Some("tcp".into()),
                    source_port: None,
                    destination_port: Some(443),
                    action: "accept".into(),
                },
                ClientAclRuleConfig {
                    name: "winrm".into(),
                    source_prefixes: vec!["192.0.2.1/32".into()],
                    destination_prefixes: vec![],
                    protocol: Some("tcp".into()),
                    source_port: None,
                    destination_port: Some(5986),
                    action: "accept".into(),
                },
            ],
        }).unwrap();
        // Outbound HTTPS SYN matches forward; return SYN+ACK matches reverse.
        assert!(acl.allow_frame(&eth_ipv4([10,0,0,5],[10,0,5,9],6,12345,443,0x02), false));
        assert!(acl.allow_frame(&eth_ipv4([10,0,5,9],[10,0,0,5],6,443,12345,0x12), true));
        // Reverse direction cannot open a new connection with SYN-only.
        assert!(!acl.allow_frame(&eth_ipv4([10,0,5,9],[10,0,0,5],6,443,12345,0x02), true));
        // Inbound winrm SYN matches forward; return traffic matches reverse.
        assert!(acl.allow_frame(&eth_ipv4([192,0,2,1],[10,0,0,5],6,55555,5986,0x02), true));
        assert!(acl.allow_frame(&eth_ipv4([10,0,0,5],[192,0,2,1],6,5986,55555,0x12), false));
        assert!(!acl.allow_frame(&eth_ipv4([10,0,0,5],[192,0,2,1],6,5986,55555,0x02), false));
        // Unlisted destinations/ports are still blocked.
        assert!(!acl.allow_frame(&eth_ipv4([10,0,0,5],[10,0,6,9],6,12345,443,0x02), false));
        assert!(!acl.allow_frame(&eth_ipv4([192,0,2,1],[10,0,0,5],6,55555,22,0x02), true));
    }

    #[test]
    fn default_deny_nft_ruleset_is_bidirectional_and_exempts_proxies() {
        let store = StateStore::new("acl-nft-default-deny");
        let role = ClientRoleConfig {
            base_acl: ACL_DEFAULT_DENY.into(), vlan: None,
            rules: vec![ClientAclRuleConfig {
                name: "https".into(), source_prefixes: vec![], destination_prefixes: vec!["10.0.5.0/24".into()],
                protocol: Some("tcp".into()), source_port: None, destination_port: Some(443), action: "accept".into(),
            }],
        };
        store.set_local(StateKey::UserField { client: "client-role:locked".into(), field: "config".into() }, serde_json::to_value(&role).unwrap(), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:ff".into(), field: "client_role".into() }, serde_json::json!("locked"), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:ff".into(), field: "ap".into() }, serde_json::json!("ap1"), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:ff".into(), field: "iface".into() }, serde_json::json!("w5v102"), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "profile:w5v102".into() }, serde_json::json!({"ifname":"w5v102","splitmac":false,"tunnel_mode":"vxlan"}), None);
        let txt = nft_ruleset(&store, crate::now_ms(), None).expect("ruleset");
        assert_eq!(txt.matches("chain role_0_in").count(), 1, "{txt}");
        assert_eq!(txt.matches("chain role_0_out").count(), 1, "{txt}");
        assert_eq!(txt.matches("udp sport 68 udp dport 67 accept").count(), 2, "{txt}");
        assert_eq!(txt.matches("udp dport 5353 accept").count(), 2, "{txt}");
        assert_eq!(txt.matches("ether type != ip ether type != ip6 accept").count(), 2, "{txt}");
        assert!(txt.contains("ip daddr @r0_r0_d4 tcp dport 443 accept"), "{txt}");
        assert!(txt.contains("ip saddr @r0_r0_d4 tcp sport 443 tcp flags & (syn|ack) != syn accept"), "{txt}");
        assert_eq!(txt.matches("        drop\n").count(), 2, "{txt}");
    }

    #[test]
    fn nft_ruleset_contains_role_map_and_chains() {
        let store = StateStore::new("acl-nft");
        let role = ClientRoleConfig { base_acl: ACL_OUTBOUND_ONLY.into(), vlan: Some(105), rules: vec![ClientAclRuleConfig {
            name: "winrm".into(), source_prefixes: vec!["192.0.2.1/32".into()], destination_prefixes: vec![],
            protocol: Some("tcp".into()), source_port: None, destination_port: Some(5986), action: "accept".into(),
        }]};
        store.set_local(StateKey::UserField { client: "client-role:managed".into(), field: "config".into() }, serde_json::to_value(&role).unwrap(), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:ff".into(), field: "client_role".into() }, serde_json::json!("managed"), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:ff".into(), field: "ap".into() }, serde_json::json!("ap1"), None);
        store.set_local(StateKey::UserField { client: "aa:bb:cc:dd:ee:ff".into(), field: "iface".into() }, serde_json::json!("w5v102"), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "profile:w5v102".into() }, serde_json::json!({"ifname":"w5v102","splitmac":false,"tunnel_mode":"vxlan"}), None);
        let txt = nft_ruleset(&store, crate::now_ms(), None).expect("ruleset");
        eprintln!("{txt}");
        assert!(txt.contains("table bridge wavetail_acl"), "{txt}");
        assert!(txt.contains("map role_out") && txt.contains("aa:bb:cc:dd:ee:ff : goto role_0_in"), "{txt}");
        assert!(txt.contains("map role_in") && txt.contains("aa:bb:cc:dd:ee:ff : goto role_0_out"), "{txt}");
        assert!(txt.contains("tcp dport 5986"), "{txt}");
        assert!(txt.contains("tcp flags & (syn|ack) == syn drop"), "{txt}");
        assert!(txt.contains("meta l4proto tcp accept"), "{txt}");
        assert!(txt.contains("ether saddr vmap @role_in"), "{txt}");
    }
}

//! Shared Ethernet/IPv4/IPv6/TCP/UDP wire constants and checksum helpers.
//!
//! Keeping these in one place prevents the ACL evaluator, dataplane, split-MAC,
//! proxy and probe parsers from drifting apart. All helpers are tiny and
//! inlined so they cost nothing on the hot paths.
//!
//! Protocol references: Ethernet II/802.1Q/802.1ad frame layout (IEEE 802.3/
//! 802.1Q, `EtherTypes`), IPv4 header/checksum RFC 791 §3.1, IPv6 header
//! RFC 8200 §3/§8.1, UDP checksum RFC 768, `ICMPv6` checksum RFC 4443 §2.3,
//! and the one's-complement checksum algorithm RFC 1071.

/// Constant-time byte-slice equality for MACs, signatures and tokens.
#[inline]
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

pub const ETH_ALEN: usize = 6;
pub const ETH_HDR_LEN: usize = 14;
pub const ETH_ETHERTYPE_OFFSET: usize = 12;
pub const ETH_VLAN_TCI_OFFSET: usize = 14;
pub const ETH_TAGGED_HDR_LEN: usize = 18;
pub const ETH_P_IPV4: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86dd;
pub const ETH_P_ARP: u16 = 0x0806;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88a8;
pub const ETH_P_QINQ: u16 = 0x9100;
pub const VLAN_TAG_LEN: usize = 4;
pub const VLAN_VID_MASK: u16 = 0x0fff;
pub const MAC_MULTICAST_BIT: u8 = 0x01;
pub const BROADCAST_MAC: [u8; ETH_ALEN] = [0xff; ETH_ALEN];
pub const ZERO_MAC: [u8; ETH_ALEN] = [0; ETH_ALEN];

pub const IPV4_MIN_HDR_LEN: usize = 20;
pub const IPV4_VERSION: u8 = 4;
pub const IPV4_IHL_MASK: u8 = 0x0f;
pub const IPV4_IHL_WORD_BYTES: usize = 4;
pub const IPV4_FRAG_OFFSET_MASK: u16 = 0x1fff;
pub const IPV4_FRAGMENT_MASK: u16 = 0x3fff;
pub const IPV4_TOTAL_LEN_OFFSET: usize = 2;
pub const IPV4_FRAG_OFFSET_OFFSET: usize = 6;
pub const IPV4_PROTO_OFFSET: usize = 9;
pub const IPV4_SRC_OFFSET: usize = 12;
pub const IPV4_DST_OFFSET: usize = 16;

pub const IPV6_HDR_LEN: usize = 40;
pub const IPV6_VERSION: u8 = 6;
pub const IPV6_VERSION_SHIFT: u8 = 4;
pub const IPV6_PAYLOAD_LEN_OFFSET: usize = 4;
pub const IPV6_ADDR_LEN: usize = 16;
pub const IPV6_NEXT_HEADER_OFFSET: usize = 6;
pub const IPV6_HOP_LIMIT_OFFSET: usize = 7;
pub const IPV6_SRC_OFFSET: usize = 8;
pub const IPV6_DST_OFFSET: usize = 24;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;

pub const TCP_HDR_LEN: usize = 20;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_ACK: u8 = 0x10;
pub const UDP_HDR_LEN: usize = 8;
pub const ICMP_HDR_LEN: usize = 2;

pub const DHCPV4_SERVER_PORT: u16 = 67;
pub const DHCPV4_CLIENT_PORT: u16 = 68;
pub const DHCPV6_SERVER_PORT: u16 = 547;
pub const DHCPV6_CLIENT_PORT: u16 = 546;
pub const MDNS_PORT: u16 = 5353;
pub const FNV1A_OFFSET_BASIS: u32 = 2_166_136_261;
pub const FNV1A_PRIME: u32 = 16_777_619;

pub const ICMPV4_TYPE_ECHO_REPLY: u8 = 0;
pub const ICMPV4_TYPE_DEST_UNREACHABLE: u8 = 3;
pub const ICMPV4_TYPE_TIME_EXCEEDED: u8 = 11;
pub const ICMPV4_TYPE_PARAM_PROBLEM: u8 = 12;

pub const ICMPV6_TYPE_DEST_UNREACHABLE: u8 = 1;
pub const ICMPV6_TYPE_PACKET_TOO_BIG: u8 = 2;
pub const ICMPV6_TYPE_TIME_EXCEEDED: u8 = 3;
pub const ICMPV6_TYPE_PARAM_PROBLEM: u8 = 4;
pub const ICMPV6_TYPE_MLD_QUERY: u8 = 130;
pub const ICMPV6_TYPE_MLD_REPORT: u8 = 131;
pub const ICMPV6_TYPE_MLD_DONE: u8 = 132;
pub const ICMPV6_TYPE_RS: u8 = 133;
pub const ICMPV6_TYPE_RA: u8 = 134;
pub const ICMPV6_TYPE_NS: u8 = 135;
pub const ICMPV6_TYPE_NA: u8 = 136;
pub const ICMPV6_ND_TYPE_MIN: u8 = ICMPV6_TYPE_MLD_QUERY;
pub const ICMPV6_ND_TYPE_MAX: u8 = ICMPV6_TYPE_NA;

#[inline]
#[must_use] pub fn is_vlan_ethertype(et: u16) -> bool {
    et == ETH_P_8021Q || et == ETH_P_8021AD || et == ETH_P_QINQ
}

#[inline]
#[must_use] pub fn ipv4_ihl(byte: u8) -> usize {
    ((byte & IPV4_IHL_MASK) as usize) * IPV4_IHL_WORD_BYTES
}

/// One's-complement sum of big-endian 16-bit words (RFC 1071 §1).
#[inline]
#[must_use] pub fn checksum_sum(mut sum: u32, bytes: &[u8]) -> u32 {
    let mut chunks = bytes.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += u32::from(b) << 8;
    }
    sum
}

#[inline]
#[must_use] pub fn checksum_fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// IPv4 header checksum (RFC 791 §3.1, RFC 1071).
#[inline]
#[must_use] pub fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    checksum_fold(checksum_sum(0, hdr))
}

#[inline]
#[must_use] pub fn ipv4_header_checksum_valid(hdr: &[u8]) -> bool {
    checksum_fold(checksum_sum(0, hdr)) == 0
}

#[inline]
fn udp_checksum_with_pseudo(pseudo_sum: u32, udp: &[u8]) -> u16 {
    let mut sum = pseudo_sum;
    let len = udp.len() as u32;
    sum += (len >> 16) & 0xffff;
    sum += len & 0xffff;
    sum += u32::from(IPPROTO_UDP);
    let c = checksum_fold(checksum_sum(sum, udp));
    if c == 0 { 0xffff } else { c }
}

/// UDP over IPv4 checksum with IPv4 pseudo-header (RFC 768, RFC 1071).
#[inline]
#[must_use] pub fn udp_checksum_v4(src: [u8; 4], dst: [u8; 4], udp: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in [src.as_slice(), dst.as_slice()] {
        for w in chunk.chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
    }
    udp_checksum_with_pseudo(sum, udp)
}

/// UDP over IPv6 checksum with IPv6 pseudo-header (RFC 8200 §8.1, RFC 768).
#[inline]
#[must_use] pub fn udp_checksum_v6(src: &[u8; 16], dst: &[u8; 16], udp: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in [src.as_slice(), dst.as_slice()] {
        for w in chunk.chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
    }
    udp_checksum_with_pseudo(sum, udp)
}

/// `ICMPv6` checksum with IPv6 pseudo-header (RFC 4443 §2.3, RFC 8200 §8.1).
#[inline]
#[must_use] pub fn icmpv6_checksum(src: &[u8; 16], dst: &[u8; 16], payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in [src.as_slice(), dst.as_slice()] {
        for w in chunk.chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
    }
    let len = payload.len() as u32;
    sum += (len >> 16) & 0xffff;
    sum += len & 0xffff;
    sum += u32::from(IPPROTO_ICMPV6);
    checksum_fold(checksum_sum(sum, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_helpers_match_reference_vectors() {
        // IPv4 header checksum is self-verifying (fold of header with checksum
        // field included is zero).
        let mut hdr = [
            0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
            0xac, 0x10, 0x0a, 0x63, 0xac, 0x10, 0x0a, 0x0c,
        ];
        let csum = ipv4_header_checksum(&hdr);
        hdr[10..12].copy_from_slice(&csum.to_be_bytes());
        assert!(ipv4_header_checksum_valid(&hdr));

        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53u16.to_be_bytes());
        udp[4..6].copy_from_slice(&8u16.to_be_bytes());
        let c = udp_checksum_v4(src, dst, &udp);
        assert_ne!(c, 0);
        udp[6..8].copy_from_slice(&c.to_be_bytes());
        let mut sum = 0u32;
        for chunk in [src.as_slice(), dst.as_slice()] {
            sum = checksum_sum(sum, chunk);
        }
        sum += 8;
        sum += u32::from(IPPROTO_UDP);
        assert_eq!(checksum_fold(checksum_sum(sum, &udp)), 0);
    }
}

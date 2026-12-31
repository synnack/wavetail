//! Split-MAC data plane: raw encrypted 802.11 frames between the AP's
//! `wavetail` netdev and the controller, with the controller owning CCMP/GCMP.
//!
//! Wire format on the GRE tunnel: an Ethernet frame with `EtherType`
//! `WAVETAIL_ETH_P` whose payload is a complete 802.11 MPDU (header +
//! CCMP/GCMP header + ciphertext + MIC). The AP does no pairwise crypto.
//!
//! Protocol references: 802.11-2020 §9.2.4.1.3 (Type/Subtype/Protected),
//! §9.2.4.1.4 (ToDS/FromDS), §9.2.4.3 (Address fields), §9.2.4.4 (Sequence
//! Control), §9.2.4.5 (`QoS` Control/TID/A-MSDU present), §9.2.4.6 (HT
//! Control), §9.3.2.1 (Data frame format/LLC-SNAP), §9.3.2.2 (A-MSDU),
//! §12.5.3 (CCMP), §12.5.5 (GCMP), and RFC 3610/4106 for CCM/GCM.

use crate::ptk;
use crate::wire::{ETH_ALEN, ETH_ETHERTYPE_OFFSET, ETH_HDR_LEN, IPV4_MIN_HDR_LEN, IPV6_HDR_LEN, UDP_HDR_LEN};
use crate::{StateKey, StateStore};

const IEEE80211_HDR_LEN: usize = 24;
const IEEE80211_QOS_CTL_LEN: usize = 2;
const IEEE80211_HT_CTL_LEN: usize = 4; // 802.11-2020 §9.2.4.6 / Figure 9-2
const IEEE80211_ADDR_LEN: usize = ETH_ALEN;
const IEEE80211_ADDR1_OFFSET: usize = 4;
const IEEE80211_ADDR2_OFFSET: usize = 10;
const IEEE80211_ADDR3_OFFSET: usize = 16;
const IEEE80211_FC_TYPE_MASK: u16 = 0x000c;
const IEEE80211_FC_TYPE_DATA: u16 = 0x0008;
const IEEE80211_FC_SUBTYPE_QOS: u16 = 0x0080;
const IEEE80211_FC_TO_DS: u16 = 0x0100;
const IEEE80211_FC_FROM_DS: u16 = 0x0200;
pub(crate) const IEEE80211_FC_PROTECTED: u16 = 0x4000;
const IEEE80211_FC_ORDER: u16 = 0x8000;
const IEEE80211_QOS_TID_MASK: u16 = 0x000f;
const IEEE80211_QOS_AMSDU_PRESENT: u16 = 0x0080;
const LLC_SNAP_PREFIX: [u8; 3] = [0xaa, 0xaa, 0x03];
const LLC_SNAP_LEN: usize = 8;
const AMSDU_SUBFRAME_HDR_LEN: usize = 14;
const AMSDU_ALIGN: usize = 4;
const CCMP_HDR_LEN: usize = 8;
const CCMP_MIC_LEN: usize = 8;
const GCMP_MIC_LEN: usize = 16;
const AMSDU_STACK_BUF: usize = 2048;
pub const REASM_TTL_MS: u64 = 2000;
const REASM_BITMAP_WORD_BITS: usize = u64::BITS as usize;
const FRAG_ID_OFFSET: usize = 2;
const FRAG_FLOW_OFFSET: usize = 4;
const FRAG_OFF_OFFSET: usize = 6;
const FRAG_TOTAL_OFFSET: usize = 8;
const WG_WORST_OVERHEAD: u32 = 80;
const IPSEC_OVERHEAD: u32 = 40;
const MIN_RAW_CHUNK: usize = 256;
const RAW_CHUNK_UDP_OVERHEAD: u32 = UDP_HDR_LEN as u32;
/// Linux ip6gretap inserts an 8-byte Tunnel Encapsulation Limit destination
/// options header (RFC 2473) on IPv6 outer packets when encaplimit is set
/// (the default is 4), in addition to the IPv6 header and GRE key header.
const IPV6_TNL_ENCAP_LIMIT_OPT_LEN: u32 = 8;

/// Locally-administered `EtherType` for raw 802.11 frames (must match the
/// AP mt76 `WAVETAIL_ETH_P` and `ap/tunnel-setup.sh`).
pub const WAVETAIL_ETH_P: u16 = 0x88B5;

/// Large raw frames (A-MSDU) are chunked by the AP RX hook with this
/// 10-byte header so each tunnel packet fits the AP underlay MTU. Bytes 4..5
/// carry a 16-bit client flow/shard hash.
pub const FRAG_MAGIC: [u8; 2] = [0x57, 0x43]; // "WC"
pub const FRAG_HDR_LEN: usize = 10;
pub const MAX_RAW_CHUNK: usize = 1900;
pub const MAX_RAW_FRAME: usize = 16384;

/// Maximum raw 802.11 payload per 0x88B5 frame so the l2tun GRE packet fits
/// the configured underlay MTU, including GRE/Ethernet/chunk headers and
/// transport protection overhead. This formula must match tunnel-setup.sh.
#[must_use] pub fn raw_chunk_size(mtu: u32, ipsec: bool, wireguard: bool, outer_v6: bool) -> usize {
    let ip_hdr = if outer_v6 { IPV6_HDR_LEN } else { IPV4_MIN_HDR_LEN } as u32;
    let encap_opt = if outer_v6 { IPV6_TNL_ENCAP_LIMIT_OPT_LEN } else { 0 };
    let base = ip_hdr + encap_opt + RAW_CHUNK_UDP_OVERHEAD + ETH_HDR_LEN as u32 + FRAG_HDR_LEN as u32;
    let protection = if wireguard {
        // Match ap_transport::wireguard's worst-case MTU when a WG interface
        // has any IPv6 peer.
        WG_WORST_OVERHEAD
    } else if ipsec {
        IPSEC_OVERHEAD
    } else {
        0
    };
    (mtu.saturating_sub(base + protection) as usize).clamp(MIN_RAW_CHUNK, MAX_RAW_CHUNK)
}

/// Split a raw 802.11 MPDU into WC-header chunks. Frames that fit pass through.
#[must_use] pub fn chunk_raw_80211(raw: &[u8], chunk_size: usize, id: u16) -> Vec<Vec<u8>> {
    let chunk_size = chunk_size.clamp(1, MAX_RAW_CHUNK);
    if raw.len() <= chunk_size || raw.len() > MAX_RAW_FRAME {
        return vec![raw.to_vec()];
    }
    let total = raw.len() as u16;
    let mut out = Vec::with_capacity(raw.len().div_ceil(chunk_size));
    let mut pos = 0usize;
    while pos < raw.len() {
        let end = (pos + chunk_size).min(raw.len());
        let chunk = &raw[pos..end];
        let mut frame = Vec::with_capacity(FRAG_HDR_LEN + chunk.len());
        frame.extend_from_slice(&FRAG_MAGIC);
        frame.extend_from_slice(&id.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&(pos as u16).to_be_bytes());
        frame.extend_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(chunk);
        out.push(frame);
        pos = end;
    }
    out
}

#[must_use] pub fn is_chunked(payload: &[u8]) -> bool {
    payload.len() >= FRAG_HDR_LEN && payload[0..2] == FRAG_MAGIC
}

struct PartialFrame {
    total: usize,
    data: Vec<u8>,
    got: Vec<u64>,
    received: usize,
    last_ms: u64,
}

const MAX_PARTIAL_FRAMES: usize = 64;
type ReasmKey = (u32, u16, u16);

/// Reassembles chunked raw 802.11 frames from the AP. Small frames pass
/// through unchanged. Scope separates ingress interfaces; flow+id separate
/// concurrent AP radios/workers.
#[derive(Default)]
pub struct ChunkReassembler {
    partial: std::collections::HashMap<ReasmKey, PartialFrame>,
}

impl ChunkReassembler {
    #[must_use] pub fn new() -> Self {
        Self::default()
    }

    pub fn expire(&mut self, now_ms: u64, ttl_ms: u64) {
        self.partial.retain(|_, p| now_ms.saturating_sub(p.last_ms) <= ttl_ms);
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn push(&mut self, payload: &[u8], now_ms: u64) -> Result<Option<Vec<u8>>, String> {
        self.push_scoped(0, payload, now_ms)
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn push_scoped(&mut self, scope: u32, payload: &[u8], now_ms: u64)
        -> Result<Option<Vec<u8>>, String>
    {
        if !is_chunked(payload) {
            return Ok(Some(payload.to_vec()));
        }
        let id = u16::from_be_bytes([payload[FRAG_ID_OFFSET], payload[FRAG_ID_OFFSET + 1]]);
        let flow = u16::from_be_bytes([payload[FRAG_FLOW_OFFSET], payload[FRAG_FLOW_OFFSET + 1]]);
        let off = u16::from_be_bytes([payload[FRAG_OFF_OFFSET], payload[FRAG_OFF_OFFSET + 1]]) as usize;
        let total = u16::from_be_bytes([payload[FRAG_TOTAL_OFFSET], payload[FRAG_TOTAL_OFFSET + 1]]) as usize;
        let chunk = &payload[FRAG_HDR_LEN..];
        if total == 0 || total > MAX_RAW_FRAME || off + chunk.len() > total || chunk.is_empty() {
            return Err("bad chunk header".into());
        }
        let key = (scope, flow, id);
        if off == 0 {
            let reset = self.partial.get(&key).is_some_and(|p| {
                p.total != total
                    || ((p.got[0] & 1) != 0 && p.data[..chunk.len()] != chunk[..])
            });
            if reset {
                self.partial.remove(&key);
            }
        }
        if !self.partial.contains_key(&key) {
            if self.partial.len() >= MAX_PARTIAL_FRAMES {
                self.expire(now_ms, REASM_TTL_MS);
                if self.partial.len() >= MAX_PARTIAL_FRAMES {
                    if let Some(oldest) = self.partial.iter()
                        .min_by_key(|(_, p)| p.last_ms).map(|(k, _)| *k)
                    {
                        self.partial.remove(&oldest);
                    }
                }
            }
            self.partial.insert(key, PartialFrame {
                total,
                data: vec![0u8; total],
                got: vec![0u64; total.div_ceil(REASM_BITMAP_WORD_BITS)],
                received: 0,
                last_ms: now_ms,
            });
        }
        let p = self.partial.get_mut(&key).unwrap();
        if p.total != total {
            *p = PartialFrame {
                total,
                data: vec![0u8; total],
                got: vec![0u64; total.div_ceil(REASM_BITMAP_WORD_BITS)],
                received: 0,
                last_ms: now_ms,
            };
        }
        let end = off + chunk.len();
        p.data[off..end].copy_from_slice(chunk);
        let mut w = off / REASM_BITMAP_WORD_BITS;
        let last_w = (end.saturating_sub(1)) / REASM_BITMAP_WORD_BITS;
        while w <= last_w {
            let base = w * REASM_BITMAP_WORD_BITS;
            let lo = off.saturating_sub(base);
            let hi = (end - base).min(REASM_BITMAP_WORD_BITS);
            let mask = if hi == REASM_BITMAP_WORD_BITS {
                !0u64 << lo
            } else {
                ((1u64 << hi) - 1) & (!0u64 << lo)
            };
            let new_bits = mask & !p.got[w];
            p.received += new_bits.count_ones() as usize;
            p.got[w] |= mask;
            w += 1;
        }
        p.last_ms = now_ms;
        if p.received == p.total {
            let done = self.partial.remove(&key).unwrap();
            Ok(Some(done.data))
        } else {
            Ok(None)
        }
    }
}

#[must_use] pub fn mac_str(m: &[u8; 6]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(17);
    for (i, b) in m.iter().enumerate() {
        if i != 0 {
            out.push(':');
        }
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

#[must_use] pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; ETH_ALEN];
    let mut n = 0;
    for p in s.split(':') {
        if n >= ETH_ALEN || p.len() != 2 {
            return None;
        }
        out[n] = u8::from_str_radix(p, 16).ok()?;
        n += 1;
    }
    (n == ETH_ALEN).then_some(out)
}

#[derive(Clone, Debug)]
pub struct TkEntry {
    pub tk: [u8; 16],
    pub aa: [u8; 6],
    pub suite: String,
    pub tk_hex: String,
}

/// Encryption/crypto mode selected once when a client is cached in the
/// dataplane. The hot path dispatches on this enum (jump table) and never
/// inspects encryption strings or store state per packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoKind {
    Open,
    Ccmp,
    Gcmp,
}

/// Single per-client dataplane crypto cache entry: encryption kind + TK +
/// BSSID/AA. This is intentionally small and Copy so the uplink/downlink hot
/// paths can copy it out of their `HashMap` without refcount or allocation.
#[derive(Clone, Copy, Debug)]
pub struct ClientCrypto {
    pub kind: CryptoKind,
    pub tk: [u8; 16],
    pub aa: [u8; 6],
    /// Effective per-client VLAN (RADIUS dynamic VLAN or static profile VLAN);
    /// 0 means unknown (dataplane falls back to the split-MAC default PVID).
    pub vlan: u16,
    pub expires_at_ms: u64,
    /// Maximum raw 802.11 chunk size for this client's AP underlay MTU.
    pub raw_chunk_size: u16,
}

impl ClientCrypto {
    #[must_use] pub fn from_tk_entry(entry: &TkEntry, expires_at_ms: u64) -> Self {
        let kind = match entry.suite.as_str() {
            "gcmp" => CryptoKind::Gcmp,
            _ => CryptoKind::Ccmp,
        };
        Self {
            kind,
            tk: entry.tk,
            aa: entry.aa,
            vlan: 0,
            expires_at_ms,
            raw_chunk_size: MAX_RAW_CHUNK as u16,
        }
    }

    #[must_use] pub fn open(bssid: [u8; 6], expires_at_ms: u64) -> Self {
        Self {
            kind: CryptoKind::Open,
            tk: [0u8; 16],
            aa: bssid,
            vlan: 0,
            expires_at_ms,
            raw_chunk_size: MAX_RAW_CHUNK as u16,
        }
    }

    #[inline]
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn decrypt_uplink(
        &self,
        raw: &[u8],
    ) -> Result<ParsedUplink, String> {
        match self.kind {
            CryptoKind::Open => {
                if raw.len() < 10 || raw[4..10] != self.aa {
                    return Err("open BSSID mismatch".into());
                }
                let (frames, client, tid) = parse_unprotected_uplink(raw)?;
                Ok((frames, client, tid, 0))
            }
            CryptoKind::Ccmp => decrypt_uplink_frames_with_tk(raw, &self.tk, CryptoKind::Ccmp),
            CryptoKind::Gcmp => decrypt_uplink_frames_with_tk(raw, &self.tk, CryptoKind::Gcmp),
        }
    }
}


type ParsedUplink = (Vec<Vec<u8>>, [u8; 6], u8, u64);
type ParsedUplinkDetailed = (Vec<Vec<u8>>, [u8; 6], u8, u64, String);
type ParsedUnprotected = (Vec<Vec<u8>>, [u8; 6], u8);

fn parse_tk_update(v: &serde_json::Value, expires_at_ms: u64) -> Option<ClientCrypto> {
    let entry = parse_tk_value(v)?;
    Some(ClientCrypto::from_tk_entry(&entry, expires_at_ms))
}

/// Whether a client's associated BSS is split-MAC (controller-encrypted).
/// Normal hostapd-authenticated BSSes keep their own hardware PN counters on
/// the AP, so the controller must not also emit raw downlink frames for those
/// clients: two independent PN spaces for one TK make the client drop one
/// path as a replay. Unknown/legacy state without association or profile
/// information is treated as split-MAC to preserve existing behavior.
pub fn client_is_splitmac(store: &StateStore, client: &str, at_ms: u64) -> bool {
    let get_str = |field: &str| {
        store
            .get(
                &StateKey::UserField { client: client.to_string(), field: field.into() },
                at_ms,
            )
            .and_then(|v| v.as_str().map(String::from))
    };
    let (Some(iface), Some(ap)) = (get_str("iface"), get_str("ap")) else {
        return true;
    };
    match store.ap_profile_by_iface(&ap, &iface, at_ms) {
        Some(value) => value.get("splitmac").and_then(serde_json::Value::as_bool).unwrap_or(false),
        None => true,
    }
}

/// Effective IPv6 MTU of the controller's local underlay endpoint for an AP.
/// Router advertisements may clamp the IPv6 MTU below the Ethernet device
/// MTU (e.g. 1500 on a 2030 jumbo port), and an outer IPv6 tunnel packet
/// larger than that is dropped before the AP can reassemble the raw chunks.
fn local_ipv6_mtu(store: &StateStore, ap_key: &str, at_ms: u64) -> Option<u32> {
    let key = format!("local_endpoint:{}", store.controller_id());
    let local = store
        .get(&StateKey::UserField { client: ap_key.to_string(), field: key }, at_ms)
        .or_else(|| {
            store.get(
                &StateKey::UserField {
                    client: ap_key.to_string(),
                    field: "local_endpoint".into(),
                },
                at_ms,
            )
        })
        .and_then(|v| v.as_str().map(str::to_owned))?;
    let addr: std::net::Ipv6Addr = local.parse().ok()?;
    let mut hex = String::with_capacity(32);
    for byte in addr.octets() {
        use std::fmt::Write as _;
        write!(&mut hex, "{byte:02x}").ok()?;
    }
    let table = std::fs::read_to_string("/proc/net/if_inet6").ok()?;
    let ifname = table.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let addr_hex = fields.next()?;
        let _ifindex = fields.next()?;
        let _prefix = fields.next()?;
        let _scope = fields.next()?;
        let _flags = fields.next()?;
        let name = fields.next()?;
        addr_hex.eq_ignore_ascii_case(&hex).then(|| name.to_string())
    })?;
    let mtu = std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{ifname}/mtu")).ok()?;
    mtu.trim().parse::<u32>().ok().filter(|v| *v >= 1280)
}

fn raw_chunk_for_client(store: &StateStore, client: &str, at_ms: u64) -> u16 {
    // Worker shards mirror this field from the supervisor's crypto snapshot.
    if let Some(v) = store
        .get(
            &StateKey::UserField { client: client.to_string(), field: "raw_chunk_size".into() },
            at_ms,
        )
        .and_then(|v| v.as_u64())
        .filter(|v| *v > 0)
    {
        return v.min(MAX_RAW_CHUNK as u64) as u16;
    }
    let Some(ap) = store
        .get(
            &StateKey::UserField { client: client.to_string(), field: "ap".into() },
            at_ms,
        )
        .and_then(|v| v.as_str().map(str::to_owned))
    else {
        return MAX_RAW_CHUNK as u16;
    };
    let ap_key = format!("ap:{ap}");
    let fleet = store
        .get(&StateKey::UserField { client: ap_key.clone(), field: "fleet".into() }, at_ms)
        .unwrap_or(serde_json::Value::Null);
    let fleet_mtu = fleet.get("mtu").and_then(serde_json::Value::as_u64).unwrap_or(u64::from(crate::DEFAULT_AP_MTU)) as u32;
    let link_mtu = store
        .get(&StateKey::UserField { client: ap_key.clone(), field: "link".into() }, at_ms)
        .and_then(|v| v.get("mtu").and_then(serde_json::Value::as_u64))
        .filter(|v| *v > 0)
        .map(|v| v as u32);
    let mtu = link_mtu.map_or(fleet_mtu, |v| fleet_mtu.min(v));
    let ipsec = fleet.get("ap_ipsec").and_then(serde_json::Value::as_bool).unwrap_or(false);
    let wireguard = fleet.get("ap_wireguard").and_then(serde_json::Value::as_bool).unwrap_or(false);
    let outer_v6 = store
        .get(&StateKey::UserField { client: ap_key.clone(), field: "endpoint".into() }, at_ms)
        .and_then(|v| v.as_str().and_then(|s| s.parse::<std::net::IpAddr>().ok()))
        .is_some_and(|a| a.is_ipv6());
    let mtu = if outer_v6 {
        local_ipv6_mtu(store, &ap_key, at_ms).map_or(mtu, |v6| mtu.min(v6))
    } else {
        mtu
    };
    raw_chunk_size(mtu, ipsec, wireguard, outer_v6) as u16
}

/// Load one client's dataplane crypto entry from state. Used only on a cache
/// miss/invalidation, never on the per-packet hot path.
pub fn load_client_crypto(store: &StateStore, client: &str, at_ms: u64) -> Option<ClientCrypto> {
    let raw_chunk_size = raw_chunk_for_client(store, client, at_ms);
    let vlan = store
        .get(
            &StateKey::UserField { client: client.to_string(), field: "vlan".into() },
            at_ms,
        )
        .and_then(|v| v.as_u64())
        .filter(|n| (1..=u64::from(crate::VLAN_ID_MAX)).contains(n))
        .map_or(0, |n| n as u16);
    let tk_key = StateKey::UserField { client: client.to_string(), field: "tk".into() };
    if let Some(u) = store.get_update(&tk_key, at_ms) {
        if let Some(mut c) = parse_tk_update(&u.value, u.expires_at_ms.unwrap_or(u64::MAX)) {
            c.vlan = vlan;
            c.raw_chunk_size = raw_chunk_size;
            return Some(c);
        }
    }
    let open_key =
        StateKey::UserField { client: client.to_string(), field: "open_bss".into() };
    if let Some(u) = store.get_update(&open_key, at_ms) {
        if let Some(open) = parse_open_value(&u.value) {
            let mut c = ClientCrypto::open(open.bssid, u.expires_at_ms.unwrap_or(u64::MAX));
            c.vlan = vlan;
            c.raw_chunk_size = raw_chunk_size;
            return Some(c);
        }
    }
    None
}

/// Snapshot all live dataplane crypto entries into one map. Used when state
/// changes (new TK/open association/rekey) so broadcast/multicast downlink
/// can iterate the cache instead of scanning state per packet.
pub fn list_clients_crypto(store: &StateStore, at_ms: u64) -> Vec<([u8; 6], ClientCrypto)> {
    let mut out: std::collections::HashMap<[u8; 6], ClientCrypto> =
        std::collections::HashMap::new();
    let mut vlans: std::collections::HashMap<[u8; 6], u16> = std::collections::HashMap::new();
    for update in store.client_field_snapshot("vlan", at_ms) {
        let StateKey::UserField { client, .. } = update.key else { continue };
        let Some(mac) = parse_mac(&client) else { continue };
        if let Some(v) = update.value.as_u64() {
            if (1..=u64::from(crate::VLAN_ID_MAX)).contains(&v) {
                vlans.insert(mac, v as u16);
            }
        }
    }
    for update in store.client_field_snapshot("tk", at_ms) {
        let StateKey::UserField { client, .. } = update.key else { continue };
        let Some(mac) = parse_mac(&client) else { continue };
        let expires = update.expires_at_ms.unwrap_or(u64::MAX);
        if let Some(c) = parse_tk_update(&update.value, expires) {
            out.insert(mac, c);
        }
    }
    for update in store.client_field_snapshot("open_bss", at_ms) {
        let StateKey::UserField { client, .. } = update.key else { continue };
        let Some(mac) = parse_mac(&client) else { continue };
        let expires = update.expires_at_ms.unwrap_or(u64::MAX);
        if let Some(open) = parse_open_value(&update.value) {
            out.entry(mac).or_insert_with(|| ClientCrypto::open(open.bssid, expires));
        }
    }
    for (mac, c) in &mut out {
        if let Some(v) = vlans.get(mac) {
            c.vlan = *v;
        }
        c.raw_chunk_size = raw_chunk_for_client(store, &mac_str(mac), at_ms);
    }
    out.into_iter().collect()
}

fn parse_tk_value(v: &serde_json::Value) -> Option<TkEntry> {
    if !v.get("kck_verified").and_then(serde_json::Value::as_bool).unwrap_or(false) {
        return None;
    }
    let tk_hex = v.get("tk")?.as_str()?.to_string();
    let tk_bytes = crate::dp_protocol::hex_decode(&tk_hex)?;
    let tk: [u8; 16] = tk_bytes.try_into().ok()?;
    let aa = parse_mac(v.get("aa")?.as_str()?)?;
    let suite = v.get("suite").and_then(|x| x.as_str()).unwrap_or("ccmp").to_string();
    Some(TkEntry { tk, aa, suite, tk_hex })
}

/// Look up the controller-derived TK for a client MAC.
pub fn lookup_tk(store: &StateStore, client: &str, at_ms: u64) -> Option<TkEntry> {
    let key = StateKey::UserField { client: client.to_string(), field: "tk".into() };
    let v = store.get(&key, at_ms)?;
    parse_tk_value(&v)
}

/// List every live client with a verified TK. Used to replicate
/// broadcast/multicast downlink frames as per-client unicast MPDUs.
pub fn list_tks(store: &StateStore, at_ms: u64) -> Vec<(String, TkEntry)> {
    let mut out = Vec::new();
    for update in store.client_field_snapshot("tk", at_ms) {
        if let StateKey::UserField { client, .. } = update.key {
            if let Some(entry) = parse_tk_value(&update.value) {
                out.push((client, entry));
            }
        }
    }
    out
}

/// Association marker for a client on an open (unencrypted) raw split-MAC
/// BSS. The controller dataplane needs the BSSID (AA) to build unprotected
/// 802.11 frames; there is no TK for these clients.
#[derive(Clone, Debug)]
pub struct OpenEntry {
    pub bssid: [u8; 6],
}

fn parse_open_value(v: &serde_json::Value) -> Option<OpenEntry> {
    let bssid = parse_mac(v.get("bssid")?.as_str()?)?;
    Some(OpenEntry { bssid })
}

pub fn lookup_open(store: &StateStore, client: &str, at_ms: u64) -> Option<OpenEntry> {
    let key = StateKey::UserField { client: client.to_string(), field: "open_bss".into() };
    let v = store.get(&key, at_ms)?;
    parse_open_value(&v)
}

pub fn list_open(store: &StateStore, at_ms: u64) -> Vec<(String, OpenEntry)> {
    let mut out = Vec::new();
    for update in store.client_field_snapshot("open_bss", at_ms) {
        if let StateKey::UserField { client, .. } = update.key {
            if parse_mac(&client).is_none() {
                continue;
            }
            if let Some(entry) = parse_open_value(&update.value) {
                out.push((client, entry));
            }
        }
    }
    out
}

/// Wrap a raw 802.11 MPDU (802.11-2020 §9.3.2.1.1) in the split-MAC Ethernet
/// frame (custom `EtherType` 0x88B5). Destination is
/// broadcast so the AP bridge floods it to the wavetail netdev (and never
/// loops back to the GRE ingress port).
#[must_use] pub fn wrap_raw_80211(frame: &[u8], src: &[u8; 6]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + frame.len());
    out.extend_from_slice(&[0xff; 6]);
    out.extend_from_slice(src);
    out.extend_from_slice(&WAVETAIL_ETH_P.to_be_bytes());
    out.extend_from_slice(frame);
    out
}

/// Strip the split-MAC Ethernet header; returns the raw 802.11 frame.
#[must_use] pub fn unwrap_raw_80211(eth: &[u8]) -> Option<&[u8]> {
    if eth.len() < 14 || u16::from_be_bytes([eth[12], eth[13]]) != WAVETAIL_ETH_P {
        return None;
    }
    Some(&eth[14..])
}

fn is_qos(fc: u16) -> bool {
    (fc & IEEE80211_FC_TYPE_MASK) == IEEE80211_FC_TYPE_DATA
        && (fc & IEEE80211_FC_SUBTYPE_QOS) != 0
}

/// Extract the client MAC from an uplink raw 802.11 data frame
/// (802.11-2020 §9.2.4.1.4 ToDS/FromDS address mapping, §9.2.4.3).
#[must_use] pub fn uplink_client_mac(raw: &[u8]) -> Option<[u8; 6]> {
    if raw.len() < IEEE80211_HDR_LEN {
        return None;
    }
    let fc = u16::from_le_bytes([raw[0], raw[1]]);
    if (fc & IEEE80211_FC_TYPE_MASK) != IEEE80211_FC_TYPE_DATA || fc & IEEE80211_FC_PROTECTED == 0 {
        return None;
    }
    let to_ds = fc & IEEE80211_FC_TO_DS != 0;
    let from_ds = fc & IEEE80211_FC_FROM_DS != 0;
    if to_ds && from_ds {
        return None;
    }
    if to_ds {
        Some(raw[IEEE80211_ADDR2_OFFSET..IEEE80211_ADDR2_OFFSET + IEEE80211_ADDR_LEN].try_into().ok()?)
    } else if from_ds {
        Some(raw[IEEE80211_ADDR1_OFFSET..IEEE80211_ADDR1_OFFSET + IEEE80211_ADDR_LEN].try_into().ok()?)
    } else {
        None
    }
}

/// Split an A-MSDU into Ethernet frames (802.11-2020 §9.3.2.2: 6-byte DA/SA,
/// 2-byte length, LLC/SNAP payload, 4-byte subframe padding).
#[inline]
fn split_amsdu_subframes(plaintext: &[u8], frames: &mut Vec<Vec<u8>>) -> Result<(), String> {
    let mut off = 0usize;
    while off + AMSDU_SUBFRAME_HDR_LEN <= plaintext.len() {
        let len = u16::from_be_bytes([
            plaintext[off + AMSDU_SUBFRAME_HDR_LEN - 2],
            plaintext[off + AMSDU_SUBFRAME_HDR_LEN - 1],
        ]) as usize;
        let end = off
            .checked_add(AMSDU_SUBFRAME_HDR_LEN)
            .and_then(|x| x.checked_add(len))
            .ok_or("bad A-MSDU subframe")?;
        if end > plaintext.len() {
            return Err("bad A-MSDU subframe".into());
        }
        let sub = &plaintext[off + AMSDU_SUBFRAME_HDR_LEN..end];
        if sub.len() < LLC_SNAP_LEN {
            return Err("short A-MSDU payload".into());
        }
        let mut eth = Vec::with_capacity(ETH_HDR_LEN + sub.len() - LLC_SNAP_LEN);
        eth.extend_from_slice(&plaintext[off..off + ETH_ALEN]);
        eth.extend_from_slice(&plaintext[off + ETH_ALEN..off + 2 * ETH_ALEN]);
        eth.extend_from_slice(&sub[6..8]);
        eth.extend_from_slice(&sub[8..]);
        frames.push(eth);
        off = (end + AMSDU_ALIGN - 1) & !(AMSDU_ALIGN - 1);
    }
    Ok(())
}

/// Decrypt an uplink raw 802.11 frame using a known TK entry
/// (802.11-2020 §12.5.3.4 CCMP/§12.5.5.4 GCMP decapsulation).
/// Returns (`ethernet_frames`, `client_mac`, tid, pn).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn decrypt_uplink_frames_with_entry(
    raw: &[u8],
    entry: &TkEntry,
) -> Result<ParsedUplink, String> {
    let kind = match entry.suite.as_str() {
        "ccmp" => CryptoKind::Ccmp,
        "gcmp" => CryptoKind::Gcmp,
        other => return Err(format!("unsupported suite {other}")),
    };
    decrypt_uplink_frames_with_tk(raw, &entry.tk, kind)
}

/// Hot-path protected uplink decrypt. `kind` is already resolved in the
/// per-client cache; no suite string parsing or state lookup happens here.
/// Parses QoS/ToDS/FromDS/Protected fields per 802.11-2020 §9.2.4.1.3-§9.2.4.5
/// and calls the CCMP/GCMP decapsulation (§12.5.3.4/§12.5.5.4).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn decrypt_uplink_frames_with_tk(
    raw: &[u8],
    tk: &[u8; 16],
    kind: CryptoKind,
) -> Result<ParsedUplink, String> {
    if raw.len() < IEEE80211_HDR_LEN {
        return Err("short 802.11 frame".into());
    }
    let fc = u16::from_le_bytes([raw[0], raw[1]]);
    if (fc & IEEE80211_FC_TYPE_MASK) != IEEE80211_FC_TYPE_DATA {
        return Err("not a data frame".into());
    }
    if fc & IEEE80211_FC_PROTECTED == 0 {
        return Err("not protected".into());
    }
    let to_ds = fc & IEEE80211_FC_TO_DS != 0;
    let from_ds = fc & IEEE80211_FC_FROM_DS != 0;
    if to_ds && from_ds {
        return Err("4-address not supported".into());
    }
    let qos = is_qos(fc);
    let mut hdr_len = IEEE80211_HDR_LEN + if qos { IEEE80211_QOS_CTL_LEN } else { 0 };
    if qos && fc & IEEE80211_FC_ORDER != 0 {
        hdr_len += IEEE80211_HT_CTL_LEN;
    }
    if raw.len() < hdr_len {
        return Err("short header".into());
    }
    let a1 = &raw[IEEE80211_ADDR1_OFFSET..IEEE80211_ADDR1_OFFSET + IEEE80211_ADDR_LEN];
    let a2 = &raw[IEEE80211_ADDR2_OFFSET..IEEE80211_ADDR2_OFFSET + IEEE80211_ADDR_LEN];
    let a3 = &raw[IEEE80211_ADDR3_OFFSET..IEEE80211_ADDR3_OFFSET + IEEE80211_ADDR_LEN];
    let client: [u8; 6] = if to_ds {
        a2.try_into().unwrap()
    } else if from_ds {
        a1.try_into().unwrap()
    } else {
        return Err("not a DS frame".into());
    };
    let qos_ctl = if qos {
        u16::from_le_bytes([raw[IEEE80211_HDR_LEN], raw[IEEE80211_HDR_LEN + 1]])
    } else {
        0
    };
    let tid = if qos { (qos_ctl & IEEE80211_QOS_TID_MASK) as u8 } else { 0 };

    let amsdu = qos && (qos_ctl & IEEE80211_QOS_AMSDU_PRESENT) != 0;
    let mic_len = match kind {
        CryptoKind::Ccmp => CCMP_MIC_LEN,
        CryptoKind::Gcmp => GCMP_MIC_LEN,
        CryptoKind::Open => return Err("open kind on protected path".into()),
    };
    let ct_len = raw
        .len()
        .checked_sub(hdr_len + CCMP_HDR_LEN + mic_len)
        .ok_or("short protected frame")?;
    if !amsdu {
        let mut eth = vec![0u8; ETH_ALEN + ct_len];
        let pn = match kind {
            CryptoKind::Ccmp => ptk::ccmp_decrypt_pn_into(tk, raw, &mut eth[ETH_ALEN..]),
            CryptoKind::Gcmp => ptk::gcmp_decrypt_pn_into(tk, raw, &mut eth[ETH_ALEN..]),
            CryptoKind::Open => unreachable!(),
        }
        .map_err(std::string::ToString::to_string)?;
        if eth[ETH_ALEN..ETH_ALEN + LLC_SNAP_PREFIX.len()] != LLC_SNAP_PREFIX {
            return Err("not LLC/SNAP".into());
        }
        if to_ds {
            eth[0..ETH_ALEN].copy_from_slice(a3);
            eth[ETH_ALEN..2 * ETH_ALEN].copy_from_slice(a2);
        } else {
            eth[0..ETH_ALEN].copy_from_slice(a1);
            eth[ETH_ALEN..2 * ETH_ALEN].copy_from_slice(a3);
        }
        return Ok((vec![eth], client, tid, pn));
    }
    let mut stack_buf = [0u8; AMSDU_STACK_BUF];
    let mut heap_buf;
    let plaintext: &mut [u8] = if ct_len <= stack_buf.len() {
        &mut stack_buf[..ct_len]
    } else {
        heap_buf = vec![0u8; ct_len];
        &mut heap_buf[..]
    };
    let pn = match kind {
        CryptoKind::Ccmp => ptk::ccmp_decrypt_pn_into(tk, raw, plaintext),
        CryptoKind::Gcmp => ptk::gcmp_decrypt_pn_into(tk, raw, plaintext),
        CryptoKind::Open => unreachable!(),
    }
    .map_err(std::string::ToString::to_string)?;

    let mut frames = Vec::with_capacity(4);
    if amsdu {
        split_amsdu_subframes(plaintext, &mut frames)?;
    } else {
        if plaintext.len() < LLC_SNAP_LEN {
            return Err("short LLC payload".into());
        }
        if plaintext[0..LLC_SNAP_PREFIX.len()] != LLC_SNAP_PREFIX {
            return Err("not LLC/SNAP".into());
        }
        let mut eth = Vec::with_capacity(ETH_HDR_LEN + plaintext.len() - LLC_SNAP_LEN);
        if to_ds {
            eth.extend_from_slice(a3);
            eth.extend_from_slice(a2);
        } else {
            eth.extend_from_slice(a1);
            eth.extend_from_slice(a3);
        }
        eth.extend_from_slice(&plaintext[6..8]);
        eth.extend_from_slice(&plaintext[8..]);
        frames.push(eth);
    }
    Ok((frames, client, tid, pn))
}

struct UplinkSingleMeta {
    client: [u8; 6],
    tid: u8,
    to_ds: bool,
    a1: [u8; 6],
    a2: [u8; 6],
    a3: [u8; 6],
    ct_len: usize,
}

fn parse_uplink_single(raw: &[u8], kind: CryptoKind) -> Result<Option<UplinkSingleMeta>, String> {
    if raw.len() < IEEE80211_HDR_LEN {
        return Err("short 802.11 frame".into());
    }
    let fc = u16::from_le_bytes([raw[0], raw[1]]);
    if (fc & IEEE80211_FC_TYPE_MASK) != IEEE80211_FC_TYPE_DATA {
        return Err("not a data frame".into());
    }
    if fc & IEEE80211_FC_PROTECTED == 0 {
        return Err("not protected".into());
    }
    let to_ds = fc & IEEE80211_FC_TO_DS != 0;
    let from_ds = fc & IEEE80211_FC_FROM_DS != 0;
    if to_ds && from_ds {
        return Err("4-address not supported".into());
    }
    let qos = is_qos(fc);
    let mut hdr_len = IEEE80211_HDR_LEN + if qos { IEEE80211_QOS_CTL_LEN } else { 0 };
    if qos && fc & IEEE80211_FC_ORDER != 0 {
        hdr_len += IEEE80211_HT_CTL_LEN;
    }
    if raw.len() < hdr_len {
        return Err("short header".into());
    }
    let qos_ctl = if qos {
        u16::from_le_bytes([raw[IEEE80211_HDR_LEN], raw[IEEE80211_HDR_LEN + 1]])
    } else {
        0
    };
    if qos && (qos_ctl & IEEE80211_QOS_AMSDU_PRESENT) != 0 {
        return Ok(None);
    }
    let a1: [u8; 6] = raw[IEEE80211_ADDR1_OFFSET..IEEE80211_ADDR1_OFFSET + IEEE80211_ADDR_LEN]
        .try_into()
        .unwrap();
    let a2: [u8; 6] = raw[IEEE80211_ADDR2_OFFSET..IEEE80211_ADDR2_OFFSET + IEEE80211_ADDR_LEN]
        .try_into()
        .unwrap();
    let a3: [u8; 6] = raw[IEEE80211_ADDR3_OFFSET..IEEE80211_ADDR3_OFFSET + IEEE80211_ADDR_LEN]
        .try_into()
        .unwrap();
    let client: [u8; 6] = if to_ds {
        a2
    } else if from_ds {
        a1
    } else {
        return Err("not a DS frame".into());
    };
    let tid = if qos { (qos_ctl & IEEE80211_QOS_TID_MASK) as u8 } else { 0 };
    let mic_len = match kind {
        CryptoKind::Ccmp => CCMP_MIC_LEN,
        CryptoKind::Gcmp => GCMP_MIC_LEN,
        CryptoKind::Open => return Err("open kind on protected path".into()),
    };
    let ct_len = raw
        .len()
        .checked_sub(hdr_len + CCMP_HDR_LEN + mic_len)
        .ok_or("short protected frame")?;
    Ok(Some(UplinkSingleMeta { client, tid, to_ds, a1, a2, a3, ct_len }))
}

/// Fast single-frame protected uplink decrypt into a reusable Ethernet buffer.
/// Returns `Ok(None)` for A-MSDU frames (caller uses the general path).
/// # Errors
///
/// Returns an error when the protected frame is malformed or authentication fails.
pub fn decrypt_uplink_single_into(
    raw: &[u8],
    tk: &[u8; 16],
    kind: CryptoKind,
    eth_out: &mut Vec<u8>,
) -> Result<Option<([u8; 6], u8, u64)>, String> {
    let Some(meta) = parse_uplink_single(raw, kind)? else {
        return Ok(None);
    };
    eth_out.clear();
    eth_out.resize(ETH_ALEN + meta.ct_len, 0);
    let pn = match kind {
        CryptoKind::Ccmp => ptk::ccmp_decrypt_pn_into(tk, raw, &mut eth_out[ETH_ALEN..]),
        CryptoKind::Gcmp => ptk::gcmp_decrypt_pn_into(tk, raw, &mut eth_out[ETH_ALEN..]),
        CryptoKind::Open => unreachable!(),
    }
    .map_err(std::string::ToString::to_string)?;
    if eth_out.len() < ETH_ALEN + LLC_SNAP_PREFIX.len()
        || eth_out[ETH_ALEN..ETH_ALEN + LLC_SNAP_PREFIX.len()] != LLC_SNAP_PREFIX
    {
        return Err("not LLC/SNAP".into());
    }
    if meta.to_ds {
        eth_out[0..ETH_ALEN].copy_from_slice(&meta.a3);
        eth_out[ETH_ALEN..2 * ETH_ALEN].copy_from_slice(&meta.a2);
    } else {
        eth_out[0..ETH_ALEN].copy_from_slice(&meta.a1);
        eth_out[ETH_ALEN..2 * ETH_ALEN].copy_from_slice(&meta.a3);
    }
    Ok(Some((meta.client, meta.tid, pn)))
}

type UplinkBatchDecrypted = [([u8; 6], u8, u64); 4];

/// Fast four-frame CCMP uplink decrypt for one client into reusable Ethernet
/// buffers. Returns `Ok(None)` when the batch must fall back to the general
/// single-frame path (non-CCMP, A-MSDU, or mixed clients).
/// # Errors
///
/// Returns an error when a frame is malformed or authentication fails.
pub fn decrypt_uplink_batch4_into(
    raws: &[&[u8]; 4],
    tk: &[u8; 16],
    kind: CryptoKind,
    eth_outs: &mut [Vec<u8>; 4],
) -> Result<Option<UplinkBatchDecrypted>, String> {
    if kind != CryptoKind::Ccmp {
        return Ok(None);
    }
    let mut metas_vec = Vec::with_capacity(4);
    for raw in raws {
        match parse_uplink_single(raw, kind)? {
            Some(meta) => metas_vec.push(meta),
            None => return Ok(None),
        }
    }
    let Ok(metas) = <Vec<UplinkSingleMeta> as TryInto<[UplinkSingleMeta; 4]>>::try_into(metas_vec) else {
        unreachable!("four parsed uplink frames");
    };
    let client = metas[0].client;
    if metas.iter().any(|m| m.client != client) {
        return Ok(None);
    }
    for j in 0..4 {
        eth_outs[j].clear();
        eth_outs[j].resize(ETH_ALEN + metas[j].ct_len, 0);
    }
    let pns = {
        let (o0, rest) = eth_outs.split_at_mut(1);
        let (o1, rest) = rest.split_at_mut(1);
        let (o2, o3) = rest.split_at_mut(1);
        let mut outs: [&mut [u8]; 4] = [
            &mut o0[0][ETH_ALEN..],
            &mut o1[0][ETH_ALEN..],
            &mut o2[0][ETH_ALEN..],
            &mut o3[0][ETH_ALEN..],
        ];
        ptk::ccmp_decrypt_batch4_into(tk, raws, &mut outs)
            .map_err(std::string::ToString::to_string)?
    };
    let mut out_meta = [([0u8; 6], 0u8, 0u64); 4];
    for j in 0..4 {
        if eth_outs[j].len() < ETH_ALEN + LLC_SNAP_PREFIX.len()
            || eth_outs[j][ETH_ALEN..ETH_ALEN + LLC_SNAP_PREFIX.len()] != LLC_SNAP_PREFIX
        {
            return Err("not LLC/SNAP".into());
        }
        if metas[j].to_ds {
            eth_outs[j][0..ETH_ALEN].copy_from_slice(&metas[j].a3);
            eth_outs[j][ETH_ALEN..2 * ETH_ALEN].copy_from_slice(&metas[j].a2);
        } else {
            eth_outs[j][0..ETH_ALEN].copy_from_slice(&metas[j].a1);
            eth_outs[j][ETH_ALEN..2 * ETH_ALEN].copy_from_slice(&metas[j].a3);
        }
        out_meta[j] = (metas[j].client, metas[j].tid, pns[j]);
    }
    Ok(Some(out_meta))
}

/// Decrypt an uplink raw 802.11 frame into one or more Ethernet frames.
/// Returns (`ethernet_frames`, `client_mac`, tid, pn, `tk_hex`).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn decrypt_uplink_frames(
    store: &StateStore,
    raw: &[u8],
    at_ms: u64,
) -> Result<ParsedUplinkDetailed, String> {
    let client = uplink_client_mac(raw).ok_or("short 802.11 frame")?;
    let client_s = mac_str(&client);
    let entry = lookup_tk(store, &client_s, at_ms).ok_or("no TK for client")?;
    let (frames, client, tid, pn) = decrypt_uplink_frames_with_entry(raw, &entry)?;
    Ok((frames, client, tid, pn, entry.tk_hex))
}

/// Convert an unprotected uplink 802.11 data MPDU (open BSS) into Ethernet
/// frame(s). Returns (frames, `client_mac`, tid). 802.11-2020 §9.2.4.1.3
/// Protected bit, §9.2.4.1.4 `ToDS`, §9.2.4.5 `QoS` Control, §9.2.4.6 HT Control,
/// §9.3.2.1.4 LLC/SNAP, §9.3.2.2 A-MSDU.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn parse_unprotected_uplink(raw: &[u8]) -> Result<ParsedUnprotected, String> {
    if raw.len() < IEEE80211_HDR_LEN {
        return Err("short 802.11 frame".into());
    }
    let fc = u16::from_le_bytes([raw[0], raw[1]]);
    if (fc & IEEE80211_FC_TYPE_MASK) != IEEE80211_FC_TYPE_DATA {
        return Err("not a data frame".into());
    }
    if fc & IEEE80211_FC_PROTECTED != 0 {
        return Err("protected frame on open path".into());
    }
    let to_ds = fc & IEEE80211_FC_TO_DS != 0;
    let from_ds = fc & IEEE80211_FC_FROM_DS != 0;
    if !to_ds || from_ds {
        return Err("unexpected direction on open uplink".into());
    }
    let qos = is_qos(fc);
    let mut hdr_len = IEEE80211_HDR_LEN + if qos { IEEE80211_QOS_CTL_LEN } else { 0 };
    if qos && fc & IEEE80211_FC_ORDER != 0 {
        hdr_len += IEEE80211_HT_CTL_LEN;
    }
    if raw.len() < hdr_len {
        return Err("short header".into());
    }
    let a2 = &raw[IEEE80211_ADDR2_OFFSET..IEEE80211_ADDR2_OFFSET + IEEE80211_ADDR_LEN];
    let a3 = &raw[IEEE80211_ADDR3_OFFSET..IEEE80211_ADDR3_OFFSET + IEEE80211_ADDR_LEN];
    let client: [u8; 6] = a2.try_into().unwrap();
    let qos_ctl = if qos {
        u16::from_le_bytes([raw[IEEE80211_HDR_LEN], raw[IEEE80211_HDR_LEN + 1]])
    } else {
        0
    };
    let tid = if qos { (qos_ctl & IEEE80211_QOS_TID_MASK) as u8 } else { 0 };
    let amsdu = qos && (qos_ctl & IEEE80211_QOS_AMSDU_PRESENT) != 0;
    let plaintext = &raw[hdr_len..];
    let mut frames = Vec::with_capacity(4);
    if amsdu {
        split_amsdu_subframes(plaintext, &mut frames)?;
    } else {
        if plaintext.len() < LLC_SNAP_LEN {
            return Err("short LLC payload".into());
        }
        if plaintext[0..LLC_SNAP_PREFIX.len()] != LLC_SNAP_PREFIX {
            return Err("not LLC/SNAP".into());
        }
        let mut eth = Vec::with_capacity(ETH_HDR_LEN + plaintext.len() - LLC_SNAP_LEN);
        eth.extend_from_slice(a3);
        eth.extend_from_slice(a2);
        eth.extend_from_slice(&plaintext[6..8]);
        eth.extend_from_slice(&plaintext[8..]);
        frames.push(eth);
    }
    Ok((frames, client, tid))
}

/// If `raw` is an unprotected uplink data frame from a client whose
/// association is on an open BSS, and the frame's BSSID matches that open
/// BSS, decode it to Ethernet. Returns None when the frame is not eligible
/// for the open path (the caller should try the protected/TK path).
pub fn decode_open_uplink(
    store: &StateStore,
    raw: &[u8],
    at_ms: u64,
) -> Option<Result<ParsedUnprotected, String>> {
    if raw.len() < IEEE80211_HDR_LEN {
        return None;
    }
    let fc = u16::from_le_bytes([raw[0], raw[1]]);
    if (fc & IEEE80211_FC_TYPE_MASK) != IEEE80211_FC_TYPE_DATA || fc & IEEE80211_FC_PROTECTED != 0 {
        return None;
    }
    let to_ds = fc & IEEE80211_FC_TO_DS != 0;
    let from_ds = fc & IEEE80211_FC_FROM_DS != 0;
    if to_ds && from_ds {
        return None;
    }
    let client: [u8; 6] = if to_ds {
        raw[IEEE80211_ADDR2_OFFSET..IEEE80211_ADDR2_OFFSET + IEEE80211_ADDR_LEN].try_into().ok()?
    } else if from_ds {
        raw[IEEE80211_ADDR1_OFFSET..IEEE80211_ADDR1_OFFSET + IEEE80211_ADDR_LEN].try_into().ok()?
    } else {
        return None;
    };
    let open = lookup_open(store, &mac_str(&client), at_ms)?;
    if raw[IEEE80211_ADDR1_OFFSET..IEEE80211_ADDR1_OFFSET + IEEE80211_ADDR_LEN] != open.bssid {
        return None;
    }
    Some(parse_unprotected_uplink(raw))
}

/// Build an unprotected downlink `QoS` 802.11 MPDU for an open BSS client
/// (802.11-2020 §9.3.2.1.1 `FromDS` data frame, §9.2.4.5 `QoS` Control,
/// §9.3.2.1.4 LLC/SNAP).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn encrypt_downlink_open(
    bssid: &[u8; 6],
    client: &[u8; 6],
    eth: &[u8],
    sc: u16,
    tid: u8,
) -> Result<Vec<u8>, String> {
    if eth.len() < ETH_HDR_LEN {
        return Err("short ethernet frame".into());
    }
    let src: [u8; 6] = eth[ETH_ALEN..2 * ETH_ALEN].try_into().unwrap();
    Ok(crate::ptk::build_downlink_frame_open_qos(
        bssid, client, &src, sc, tid, &eth[12..],
    ))
}

/// Hot-path downlink encrypt using the per-client crypto cache entry.
/// Dispatches once on the cached `CryptoKind`; no store lookup or suite string
/// parsing is performed per packet. Frame construction per 802.11-2020
/// §9.3.2.1.1/§9.2.4.5 and §12.5.3.3 CCMP / §12.5.5.3 GCMP encapsulation.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn encrypt_downlink_for_crypto(
    crypto: &ClientCrypto,
    client: &[u8; 6],
    eth: &[u8],
    pn: u64,
    sc: u16,
    tid: u8,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(34 + 6 + eth.len().saturating_sub(12) + 16);
    encrypt_downlink_for_crypto_into(crypto, client, eth, pn, sc, tid, &mut out)?;
    Ok(out)
}

/// Reuse-buffer variant of [`encrypt_downlink_for_crypto`] for the dataplane
/// hot path (no per-frame heap allocation when `out` retains capacity).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn encrypt_downlink_for_crypto_into(
    crypto: &ClientCrypto,
    client: &[u8; 6],
    eth: &[u8],
    pn: u64,
    sc: u16,
    tid: u8,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    out.clear();
    append_downlink_for_crypto_into(crypto, client, eth, pn, sc, tid, out)
}

/// Append a freshly built downlink MPDU to `out` (used by the dataplane to
/// write the 0x88B5 wrapper header and encrypted frame into one buffer).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn append_downlink_for_crypto_into(
    crypto: &ClientCrypto,
    client: &[u8; 6],
    eth: &[u8],
    pn: u64,
    sc: u16,
    tid: u8,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if eth.len() < ETH_HDR_LEN {
        return Err("short ethernet frame".into());
    }
    let src: [u8; 6] = eth[ETH_ALEN..2 * ETH_ALEN].try_into().unwrap();
    let body = &eth[ETH_ETHERTYPE_OFFSET..];
    match crypto.kind {
        CryptoKind::Open => {
            ptk::write_downlink_frame_open_qos_into(
                &crypto.aa, client, &src, sc, tid, body, out,
            );
            Ok(())
        }
        CryptoKind::Ccmp => {
            ptk::write_downlink_frame_qos_into(
                &crypto.tk, pn, &crypto.aa, client, &src, client, sc, tid, body, out,
            );
            Ok(())
        }
        CryptoKind::Gcmp => {
            ptk::write_downlink_frame_gcmp_qos_into(
                &crypto.tk, pn, &crypto.aa, client, &src, client, sc, tid, body, out,
            );
            Ok(())
        }
    }
}

/// Append four downlink MPDUs for one client to their output buffers.
/// CCMP uses the four-way batch encryptor to hide AES-NI CBC-MAC latency.
/// # Errors
///
/// Returns an error when any frame is too short or encryption fails.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn append_downlink_batch_for_crypto_into(
    crypto: &ClientCrypto,
    client: &[u8; 6],
    eths: &[&[u8]; 4],
    pns: &[u64; 4],
    scs: &[u16; 4],
    tid: u8,
    out: &mut [Vec<u8>; 4],
) -> Result<(), String> {
    for eth in eths {
        if eth.len() < ETH_HDR_LEN {
            return Err("short ethernet frame".into());
        }
    }
    if crypto.kind != CryptoKind::Ccmp {
        for j in 0..4 {
            append_downlink_for_crypto_into(
                crypto, client, eths[j], pns[j], scs[j], tid, &mut out[j],
            )?;
        }
        return Ok(());
    }
    let src0: [u8; 6] = eths[0][ETH_ALEN..2 * ETH_ALEN].try_into().unwrap();
    let src1: [u8; 6] = eths[1][ETH_ALEN..2 * ETH_ALEN].try_into().unwrap();
    let src2: [u8; 6] = eths[2][ETH_ALEN..2 * ETH_ALEN].try_into().unwrap();
    let src3: [u8; 6] = eths[3][ETH_ALEN..2 * ETH_ALEN].try_into().unwrap();
    let frames = [
        ptk::CcmpDownlinkBatchFrame {
            tk: &crypto.tk,
            pn: pns[0],
            bssid: &crypto.aa,
            sta: client,
            src: src0,
            sc: scs[0],
            tid,
            payload: &eths[0][ETH_ETHERTYPE_OFFSET..],
        },
        ptk::CcmpDownlinkBatchFrame {
            tk: &crypto.tk,
            pn: pns[1],
            bssid: &crypto.aa,
            sta: client,
            src: src1,
            sc: scs[1],
            tid,
            payload: &eths[1][ETH_ETHERTYPE_OFFSET..],
        },
        ptk::CcmpDownlinkBatchFrame {
            tk: &crypto.tk,
            pn: pns[2],
            bssid: &crypto.aa,
            sta: client,
            src: src2,
            sc: scs[2],
            tid,
            payload: &eths[2][ETH_ETHERTYPE_OFFSET..],
        },
        ptk::CcmpDownlinkBatchFrame {
            tk: &crypto.tk,
            pn: pns[3],
            bssid: &crypto.aa,
            sta: client,
            src: src3,
            sc: scs[3],
            tid,
            payload: &eths[3][ETH_ETHERTYPE_OFFSET..],
        },
    ];
    ptk::write_downlink_ccmp_batch_qos_into(&frames, out);
    Ok(())
}

/// Hot-path A-MSDU encrypt using the per-client crypto cache entry.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn encrypt_downlink_amsdu_for_crypto(
    crypto: &ClientCrypto,
    eths: &[&[u8]],
    pn: u64,
    sc: u16,
    tid: u8,
) -> Result<Vec<u8>, String> {
    if eths.len() < 2 {
        return Err("A-MSDU needs at least two subframes".into());
    }
    let first = eths[0];
    if first.len() < ETH_HDR_LEN {
        return Err("short ethernet frame".into());
    }
    let dst: [u8; 6] = first[0..ETH_ALEN].try_into().unwrap();
    let src: [u8; 6] = first[ETH_ALEN..2 * ETH_ALEN].try_into().unwrap();
    let suite = match crypto.kind {
        CryptoKind::Ccmp => "ccmp",
        CryptoKind::Gcmp => "gcmp",
        CryptoKind::Open => return Err("open kind does not use A-MSDU".into()),
    };
    ptk::build_downlink_frame_amsdu_eths_qos(
        &crypto.tk,
        pn,
        &crypto.aa,
        &dst,
        &src,
        sc,
        tid,
        eths,
        suite,
    )
}

/// Encrypt an Ethernet frame for downlink to a specific client using its TK.
/// `sc` is the full 16-bit 802.11 Sequence Control field (sequence << 4,
/// 802.11-2020 §9.2.4.4); `tid` is the `QoS` TID (§9.2.4.5). Returns the raw
/// 802.11 MPDU.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn encrypt_downlink_for_entry(
    entry: &TkEntry,
    eth: &[u8],
    pn: u64,
    sc: u16,
    tid: u8,
) -> Result<Vec<u8>, String> {
    if eth.len() < ETH_HDR_LEN {
        return Err("short ethernet frame".into());
    }
    let dst: [u8; 6] = eth[0..ETH_ALEN].try_into().unwrap();
    encrypt_downlink_for_client(entry, &dst, eth, pn, sc, tid)
}

/// Encrypt a downlink Ethernet frame with the client's pairwise TK, forcing
/// the 802.11 receiver address (addr1) to the client MAC. This is used for
/// broadcast/multicast replication: each client gets a unicast MPDU with its
/// own PTK instead of a group-addressed GTK frame (the raw split-MAC AP TX
/// path looks up the station by addr1).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn encrypt_downlink_for_client(
    entry: &TkEntry,
    client: &[u8; 6],
    eth: &[u8],
    pn: u64,
    sc: u16,
    tid: u8,
) -> Result<Vec<u8>, String> {
    if eth.len() < ETH_HDR_LEN {
        return Err("short ethernet frame".into());
    }
    let src: [u8; 6] = eth[ETH_ALEN..2 * ETH_ALEN].try_into().unwrap();
    let body = &eth[ETH_ETHERTYPE_OFFSET..]; // ethertype + payload
    match entry.suite.as_str() {
        "ccmp" => Ok(ptk::build_downlink_frame_qos(
            &entry.tk, pn, &entry.aa, client, &src, client, sc, tid, body,
        )),
        "gcmp" => Ok(ptk::build_downlink_frame_gcmp_qos(
            &entry.tk, pn, &entry.aa, client, &src, client, sc, tid, body,
        )),
        other => Err(format!("unsupported suite {other}")),
    }
}

/// Encrypt several Ethernet frames for the same client into one A-MSDU
/// MPDU (802.11-2020 §9.3.2.2, §12.5.3.3/§12.5.5.3). Returns the raw MPDU.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn encrypt_downlink_amsdu_for_entry(
    entry: &TkEntry,
    eths: &[&[u8]],
    pn: u64,
    sc: u16,
    tid: u8,
) -> Result<Vec<u8>, String> {
    if eths.len() < 2 {
        return Err("A-MSDU needs at least two subframes".into());
    }
    let first = eths[0];
    if first.len() < ETH_HDR_LEN {
        return Err("short ethernet frame".into());
    }
    let dst: [u8; 6] = first[0..ETH_ALEN].try_into().unwrap();
    let src: [u8; 6] = first[ETH_ALEN..2 * ETH_ALEN].try_into().unwrap();
    ptk::build_downlink_frame_amsdu_eths_qos(
        &entry.tk,
        pn,
        &entry.aa,
        &dst,
        &src,
        sc,
        tid,
        eths,
        &entry.suite,
    )
}
/// Encrypt an Ethernet frame for downlink to a client. Returns the raw
/// 802.11 MPDU (the caller wraps it with `wrap_raw_80211`).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn encrypt_downlink_frame(
    store: &StateStore,
    eth: &[u8],
    pn: u64,
    sc: u16,
    tid: u8,
    at_ms: u64,
) -> Result<Vec<u8>, String> {
    if eth.len() < ETH_HDR_LEN {
        return Err("short ethernet frame".into());
    }
    let dst: [u8; 6] = eth[0..ETH_ALEN].try_into().unwrap();
    let dst_s = mac_str(&dst);
    let entry = lookup_tk(store, &dst_s, at_ms).ok_or("no TK for client")?;
    encrypt_downlink_for_entry(&entry, eth, pn, sc, tid)
}

#[cfg(test)]
mod tests {
    #[test]
    fn mac_str_formats_lowercase_hex_with_colons() {
        assert_eq!(super::mac_str(&[0x02, 0x0a, 0xff, 0x10, 0x00, 0xab]), "02:0a:ff:10:00:ab");
        let s = super::mac_str(&[0x02, 0x0a, 0xff, 0x10, 0x00, 0xab]);
        assert_eq!(super::parse_mac(&s), Some([0x02, 0x0a, 0xff, 0x10, 0x00, 0xab]));
    }

    use super::*;
    use crate::ptk::store_tk;
    use crate::StateStore;

    fn setup(tk: &[u8; 16], client: &str, aa: &str) -> StateStore {
        let store = StateStore::new("test");
        ptk::store_tk(&store, client, aa, "wavetail-lab-5g", true, tk, &[0x22u8; 16], "ccmp");
        store
    }

    #[test]
    fn wrap_unwrap_roundtrip() {
        let raw = vec![0x88, 0x42, 1, 2, 3];
        let src = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let w = wrap_raw_80211(&raw, &src);
        assert_eq!(unwrap_raw_80211(&w), Some(raw.as_slice()));
        let mut bad = w.clone();
        bad[12] = 0x08;
        assert!(unwrap_raw_80211(&bad).is_none());
    }

    #[test]
    fn decrypt_uplink_single_msdu() {
        let tk = [0x12u8; 16];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let da = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let store = setup(&tk, &mac_str(&client), &mac_str(&bssid));
        let now = crate::now_ms();

        let ip_payload = b"\x08\x00hello-uplink";
        let mut body = vec![0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];
        body.extend_from_slice(ip_payload);
        let fc: u16 = 0x4188;
        let enc = ptk::ccmp_encrypt_fc(&tk, fc, 42, &client, 0, &bssid, &da, 0, &body);
        let mut raw = Vec::new();
        raw.extend_from_slice(&fc.to_le_bytes());
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&bssid); // A1
        raw.extend_from_slice(&client); // A2
        raw.extend_from_slice(&da); // A3
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&enc);

        let (frames, c, tid, pn, tk_hex) = decrypt_uplink_frames(&store, &raw, now).unwrap();
        assert_eq!(c, client);
        assert_eq!(tid, 0);
        assert_eq!(pn, 42);
        assert_eq!(tk_hex.len(), 32);
        assert_eq!(frames.len(), 1);
        let eth = &frames[0];
        assert_eq!(&eth[0..6], &da);
        assert_eq!(&eth[6..12], &client);
        assert_eq!(&eth[12..14], &[0x08, 0x00]);
        assert_eq!(&eth[14..], b"hello-uplink");
    }

    #[test]
    fn decrypt_uplink_batch4_matches_single() {
        let tk = [0x12u8; 16];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let src = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let payload_lens = [0usize, 1, 15, 1510];
        let mut raws: Vec<Vec<u8>> = Vec::new();
        for (j, &len) in payload_lens.iter().enumerate() {
            let mut payload = vec![0x08, 0x00];
            payload.extend((0..len).map(|i| (i * 5 + j) as u8));
            raws.push(ptk::build_downlink_frame_qos(
                &tk,
                j as u64 + 1,
                &bssid,
                &client,
                &src,
                &client,
                0x10,
                0,
                &payload,
            ));
        }
        let raw_refs: [&[u8]; 4] = [&raws[0], &raws[1], &raws[2], &raws[3]];
        let mut batch_outs = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        let results = decrypt_uplink_batch4_into(
            &raw_refs,
            &tk,
            CryptoKind::Ccmp,
            &mut batch_outs,
        )
        .unwrap()
        .unwrap();
        for j in 0..4 {
            let mut single = Vec::new();
            let (client_s, tid_s, pn_s) =
                decrypt_uplink_single_into(raw_refs[j], &tk, CryptoKind::Ccmp, &mut single)
                    .unwrap()
                    .unwrap();
            assert_eq!(batch_outs[j], single);
            assert_eq!(results[j], (client_s, tid_s, pn_s));
        }
        let mut bad = raws[2].clone();
        bad[40] ^= 0x80;
        let bad_refs: [&[u8]; 4] = [&raws[0], &raws[1], &bad, &raws[3]];
        let mut bad_outs = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        assert!(decrypt_uplink_batch4_into(
            &bad_refs,
            &tk,
            CryptoKind::Ccmp,
            &mut bad_outs,
        )
        .is_err());
    }

    #[test]
    fn encrypt_downlink_then_decrypt() {
        let tk = [0x34u8; 16];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x12];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let src = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
        let store = setup(&tk, &mac_str(&client), &mac_str(&bssid));
        let now = crate::now_ms();

        let mut eth = Vec::new();
        eth.extend_from_slice(&client);
        eth.extend_from_slice(&src);
        eth.extend_from_slice(&[0x08, 0x00]);
        eth.extend_from_slice(b"hello-downlink");
        let raw = encrypt_downlink_frame(&store, &eth, 7, 0, 0, now).unwrap();
        assert_eq!(&raw[0..2], &0x4288u16.to_le_bytes());
        assert_eq!(&raw[4..10], &client);
        assert_eq!(&raw[10..16], &bssid);
        assert_eq!(&raw[16..22], &src);
        let pt = ptk::ccmp_decrypt(&tk, &raw).unwrap();
        assert_eq!(&pt[0..6], &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        assert_eq!(&pt[6..8], &[0x08, 0x00]);
        assert_eq!(&pt[8..], b"hello-downlink");
    }

    #[test]
    fn downlink_seq_and_tid_are_in_aad() {
        let tk = [0x35u8; 16];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x13];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let src = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x03];
        let store = setup(&tk, &mac_str(&client), &mac_str(&bssid));
        let now = crate::now_ms();
        let mut eth = Vec::new();
        eth.extend_from_slice(&client);
        eth.extend_from_slice(&src);
        eth.extend_from_slice(&[0x08, 0x00]);
        eth.extend_from_slice(b"seq-test");
        let sc: u16 = 0x0123 << 4;
        let raw = encrypt_downlink_frame(&store, &eth, 9, sc, 3, now).unwrap();
        assert_eq!(&raw[22..24], &sc.to_le_bytes());
        assert_eq!(&raw[24..26], &[3, 0]);
        let pt = ptk::ccmp_decrypt(&tk, &raw).unwrap();
        assert_eq!(&pt[8..], b"seq-test");
    }

    #[test]
    fn decrypt_uplink_amsdu_padding() {
        let tk = [0x41u8; 16];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x13];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let da = [0x22, 0x61, 0x3d, 0xee, 0x68, 0xb0];
        let store = setup(&tk, &mac_str(&client), &mac_str(&bssid));
        let now = crate::now_ms();

        let llc = [0xAAu8, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
        let mut sub1 = Vec::new();
        sub1.extend_from_slice(&da);
        sub1.extend_from_slice(&client);
        sub1.extend_from_slice(&((llc.len() + 3) as u16).to_be_bytes());
        sub1.extend_from_slice(&llc);
        sub1.extend_from_slice(b"one");
        while sub1.len() % 4 != 0 {
            sub1.push(0);
        }
        let mut sub2 = Vec::new();
        sub2.extend_from_slice(&da);
        sub2.extend_from_slice(&client);
        sub2.extend_from_slice(&((llc.len() + 3) as u16).to_be_bytes());
        sub2.extend_from_slice(&llc);
        sub2.extend_from_slice(b"two");
        let mut plaintext = sub1;
        plaintext.extend_from_slice(&sub2);

        let fc: u16 = 0x4188;
        let seq: u16 = 0x0120;
        let qos_ctl: u16 = 0x0080; // A-MSDU present, TID 0
        let enc = ptk::ccmp_encrypt_fc(&tk, fc, 5, &client, 0, &bssid, &da, seq, &plaintext);
        let mut raw = Vec::new();
        raw.extend_from_slice(&fc.to_le_bytes());
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&bssid);
        raw.extend_from_slice(&client);
        raw.extend_from_slice(&da);
        raw.extend_from_slice(&seq.to_le_bytes());
        raw.extend_from_slice(&qos_ctl.to_le_bytes());
        raw.extend_from_slice(&enc);

        let (frames, c, tid, pn, _) = decrypt_uplink_frames(&store, &raw, now).unwrap();
        assert_eq!(c, client);
        assert_eq!(tid, 0);
        assert_eq!(pn, 5);
        assert_eq!(frames.len(), 2);
        assert_eq!(&frames[0][0..6], &da);
        assert_eq!(&frames[0][6..12], &client);
        assert_eq!(&frames[0][12..14], &[0x08, 0x00]);
        assert_eq!(&frames[0][14..], b"one");
        assert_eq!(&frames[1][14..], b"two");
    }

    #[test]
    fn dynamic_chunk_size_covers_remote_underlay_and_reassembles() {
        assert_eq!(raw_chunk_size(1492, false, false, false), 1440);
        assert_eq!(raw_chunk_size(1492, false, false, true), 1412);
        assert_eq!(raw_chunk_size(1492, true, false, false), 1400);
        assert_eq!(raw_chunk_size(1492, false, true, false), 1360);
        assert_eq!(raw_chunk_size(1492, false, true, true), 1332);
        assert_eq!(raw_chunk_size(2030, false, false, false), 1900);
        // An IPv6 underlay clamped to 1500 by router advertisements must
        // leave room for IPv6 (40), the tunnel encap-limit DSTOPT option
        // (8), GRE key header (8), inner Ethernet (14) and chunk header
        // (10) = 80 bytes.
        assert_eq!(raw_chunk_size(1500, false, false, true), 1420);

        let inline = vec![0x88u8; 1900];
        assert_eq!(chunk_raw_80211(&inline, 1900, 1), vec![inline.clone()]);
        let full: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        let chunks = chunk_raw_80211(&full, 1340, 77);
        assert_eq!(chunks.len(), 4);
        let mut r = ChunkReassembler::new();
        let mut done = None;
        for (i, chunk) in chunks.iter().enumerate() {
            assert!(is_chunked(chunk));
            done = r.push(chunk, i as u64 + 1).unwrap();
        }
        assert_eq!(done.unwrap(), full);
    }

    #[test]
    fn chunk_reassembler_scopes_senders_and_caps_partials() {
        let full: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
        let chunks = chunk_raw_80211(&full, 1340, 7);
        let mut r = ChunkReassembler::new();
        assert!(r.push_scoped(1, &chunks[0], 1).unwrap().is_none());
        assert!(r.push_scoped(2, &chunks[0], 1).unwrap().is_none());
        let mut a = None;
        for chunk in &chunks[1..] {
            if let Some(done) = r.push_scoped(1, chunk, 2).unwrap() { a = Some(done); }
        }
        let mut b = None;
        for chunk in &chunks[1..] {
            if let Some(done) = r.push_scoped(2, chunk, 3).unwrap() { b = Some(done); }
        }
        assert_eq!(a.unwrap(), full);
        assert_eq!(b.unwrap(), full);

        // A new frame reusing an ID/total must not merge stale chunks.
        let mut other = full.clone();
        other[0] ^= 0xff;
        let chunks2 = chunk_raw_80211(&other, 1340, 7);
        let mut r = ChunkReassembler::new();
        r.push_scoped(1, &chunks[0], 1).unwrap();
        r.push_scoped(1, &chunks[1], 2).unwrap();
        r.push_scoped(1, &chunks2[0], 3).unwrap();
        let mut done = None;
        for chunk in &chunks2[1..] {
            if let Some(v) = r.push_scoped(1, chunk, 4).unwrap() { done = Some(v); }
        }
        assert_eq!(done.unwrap(), other);

        for id in 0..100u16 {
            let mut hdr = vec![0x57, 0x43, (id >> 8) as u8, id as u8, 0, 0, 0, 0, 0, 0x20];
            hdr.extend_from_slice(&[0u8; 16]);
            r.push_scoped(9, &hdr, 10).unwrap();
        }
        assert!(r.partial.len() <= MAX_PARTIAL_FRAMES);
    }

    #[test]
    fn client_crypto_uses_ap_underlay_chunk_size() {
        let store = StateStore::new("chunk-client");
        let client = "02:00:00:00:00:21";
        let now = crate::now_ms();
        store.set_local(
            StateKey::UserField { client: client.into(), field: "ap".into() },
            serde_json::json!("ap1"),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
            serde_json::json!("192.0.2.1"),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({"mtu": 1492, "ap_ipsec": false, "ap_wireguard": false}),
            None,
        );
        crate::ptk::store_tk(&store, client, "6e:63:f8:51:d9:52", "s", true, &[1; 16], &[2; 16], "ccmp");
        let c = load_client_crypto(&store, client, now).unwrap();
        assert_eq!(c.raw_chunk_size, 1440);
    }

    #[test]
    fn chunk_reassembler_roundtrip_and_passthrough() {
        let mut r = ChunkReassembler::new();
        // Small frame passes through unchanged.
        let small = vec![0x88, 0x41, 1, 2, 3];
        assert_eq!(r.push(&small, 0).unwrap(), Some(small.clone()));
        // 3000-byte frame split into two chunks (1900 + 1100).
        let full: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
        let mut c0 = vec![0x57, 0x43, 0, 7, 0, 0, 0, 0, 0x0b, 0xb8];
        c0.extend_from_slice(&full[..1900]);
        let mut c1 = vec![0x57, 0x43, 0, 7, 0, 0, 0x07, 0x6c, 0x0b, 0xb8];
        c1.extend_from_slice(&full[1900..]);
        assert_eq!(r.push(&c0, 1).unwrap(), None);
        assert_eq!(r.push(&c1, 2).unwrap(), Some(full));
        // Out-of-order chunks also reassemble.
        let mut a = vec![0x57, 0x43, 0, 9, 0, 0, 0x00, 0x02, 0x00, 0x04];
        a.extend_from_slice(&[3, 4]);
        let mut b = vec![0x57, 0x43, 0, 9, 0, 0, 0x00, 0x00, 0x00, 0x04];
        b.extend_from_slice(&[1, 2]);
        assert_eq!(r.push(&a, 3).unwrap(), None);
        assert_eq!(r.push(&b, 4).unwrap(), Some(vec![1, 2, 3, 4]));
    }

    #[test]
    fn chunk_reassembler_keys_on_wide_flow_hash() {
        let full: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
        let chunks = chunk_raw_80211(&full, 1900, 7);
        let mut first = chunks[0].clone();
        first[4] = 0x12;
        first[5] = 0x34;
        let mut other_flow = chunks[1].clone();
        other_flow[4] = 0x56;
        other_flow[5] = 0x78;
        let mut same_flow = chunks[1].clone();
        same_flow[4] = 0x12;
        same_flow[5] = 0x34;
        let mut r = ChunkReassembler::new();
        assert!(r.push(&first, 1).unwrap().is_none());
        assert!(r.push(&other_flow, 2).unwrap().is_none());
        assert_eq!(r.push(&same_flow, 3).unwrap(), Some(full));
    }

    #[test]
    fn list_tks_returns_verified_entries_only() {
        let tk = [0x36u8; 16];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x14];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let store = setup(&tk, &mac_str(&client), &mac_str(&bssid));
        let now = crate::now_ms();
        // An unverified entry must not be used for downlink.
        ptk::store_tk(
            &store,
            "02:00:00:00:00:15",
            &mac_str(&bssid),
            "wavetail-lab-5g",
            false,
            &[0x37u8; 16],
            &[0x27u8; 16],
            "ccmp",
        );
        let tks = list_tks(&store, now);
        assert_eq!(tks.len(), 1);
        assert_eq!(tks[0].0, mac_str(&client));
    }

    #[test]
    fn uplink_client_mac_and_entry_decrypt_match() {
        let tk = [0x51u8; 16];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let da = [0x22, 0x61, 0x3d, 0xee, 0x68, 0xb0];
        let store = setup(&tk, &mac_str(&client), &mac_str(&bssid));
        let now = crate::now_ms();
        let body = b"\xaa\xaa\x03\x00\x00\x00\x08\x00hello";
        let fc: u16 = 0x4188;
        let enc = ptk::ccmp_encrypt_fc(&tk, fc, 3, &client, 0, &bssid, &da, 0, body);
        let mut raw = Vec::new();
        raw.extend_from_slice(&fc.to_le_bytes());
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&bssid);
        raw.extend_from_slice(&client);
        raw.extend_from_slice(&da);
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&enc);
        assert_eq!(uplink_client_mac(&raw), Some(client));
        let entry = lookup_tk(&store, &mac_str(&client), now).unwrap();
        let (frames, c, tid, pn) = decrypt_uplink_frames_with_entry(&raw, &entry).unwrap();
        assert_eq!(c, client);
        assert_eq!(tid, 0);
        assert_eq!(pn, 3);
        assert_eq!(frames.len(), 1);
    }

    #[test]
    fn gcmp_splitmac_downlink_uplink_roundtrip() {
        let tk = [0x42u8; 16];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let src = [0x22, 0x61, 0x3d, 0xee, 0x68, 0xb0];
        let entry = TkEntry { tk, aa: bssid, suite: "gcmp".into(), tk_hex: "42".repeat(16) };
        let mut eth = Vec::new();
        eth.extend_from_slice(&client);
        eth.extend_from_slice(&src);
        eth.extend_from_slice(&[0x08, 0x00]);
        eth.extend_from_slice(b"gcmp-payload");
        let raw = encrypt_downlink_for_entry(&entry, &eth, 7, 0x20, 0).unwrap();
        let (frames, c, tid, pn) = decrypt_uplink_frames_with_entry(&raw, &entry).unwrap();
        assert_eq!(frames, vec![eth]);
        assert_eq!(c, client);
        assert_eq!(tid, 0);
        assert_eq!(pn, 7);
    }

    #[test]
    fn encrypt_downlink_amsdu_roundtrip() {
        let tk = [0x42u8; 16];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let src = [0x22, 0x61, 0x3d, 0xee, 0x68, 0xb0];
        let entry = TkEntry {
            tk,
            aa: bssid,
            suite: "ccmp".into(),
            tk_hex: "42".repeat(16),
        };
        let mut f1 = Vec::new();
        f1.extend_from_slice(&client);
        f1.extend_from_slice(&src);
        f1.extend_from_slice(&[0x08, 0x00]);
        f1.extend_from_slice(b"ack-one");
        let mut f2 = Vec::new();
        f2.extend_from_slice(&client);
        f2.extend_from_slice(&src);
        f2.extend_from_slice(&[0x08, 0x00]);
        f2.extend_from_slice(b"ack-two");
        let raw = encrypt_downlink_amsdu_for_entry(&entry, &[&f1, &f2], 9, 0x120, 0).unwrap();
        let qos_ctl = u16::from_le_bytes([raw[24], raw[25]]);
        assert_eq!(qos_ctl & 0x0080, 0x0080);
        let pt = ptk::ccmp_decrypt(&tk, &raw).unwrap();
        let mut off = 0usize;
        let mut got = Vec::new();
        while off + 14 <= pt.len() {
            let len = u16::from_be_bytes([pt[off + 12], pt[off + 13]]) as usize;
            let sub = &pt[off + 14..off + 14 + len];
            assert_eq!(&sub[..6], &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
            got.push(sub[6..].to_vec());
            off += (14 + len + 3) & !3;
        }
        assert_eq!(got.len(), 2);
        assert_eq!(&got[0][..2], &[0x08, 0x00]);
        assert_eq!(&got[0][2..], b"ack-one");
        assert_eq!(&got[1][2..], b"ack-two");
    }

    #[test]
    fn multicast_replication_forces_unicast_addr1_with_client_tk() {
        let tk = [0x43u8; 16];
        let client = [0x02, 0x00, 0x00, 0x00, 0x00, 0x31];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let src = [0x22, 0x61, 0x3d, 0xee, 0x68, 0xb0];
        let entry = TkEntry {
            tk,
            aa: bssid,
            suite: "ccmp".into(),
            tk_hex: "43".repeat(16),
        };
        // Original Ethernet frame is broadcast; replication must still build
        // a unicast 802.11 MPDU addressed to the client and encrypted with
        // that client's pairwise TK.
        let mut bcast = Vec::new();
        bcast.extend_from_slice(&[0xff; 6]);
        bcast.extend_from_slice(&src);
        bcast.extend_from_slice(&[0x08, 0x00]);
        bcast.extend_from_slice(b"broadcast-payload");
        let raw = encrypt_downlink_for_client(&entry, &client, &bcast, 17, 0x210, 0).unwrap();
        assert_eq!(&raw[4..10], &client, "addr1 must be the unicast client");
        assert_eq!(&raw[10..16], &bssid);
        let pt = ptk::ccmp_decrypt(&tk, &raw).unwrap();
        assert!(pt.ends_with(b"broadcast-payload"));
    }

    #[test]
    fn open_uplink_plain_and_amsdu_to_ethernet() {
        let bssid = [0x02, 0, 0, 0, 0, 0xa1];
        let client = [0x02, 0, 0, 0, 0, 0x77];
        let da = [0x02, 0, 0, 0, 0, 0x99];
        let mut raw = Vec::new();
        raw.extend_from_slice(&0x0188u16.to_le_bytes()); // ToDS QoS data, unprotected
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&bssid);
        raw.extend_from_slice(&client);
        raw.extend_from_slice(&da);
        raw.extend_from_slice(&[0, 0]); // seq
        raw.extend_from_slice(&[0, 0]); // qos ctl
        raw.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
        raw.extend_from_slice(b"hello");
        let (frames, got_client, tid) = parse_unprotected_uplink(&raw).unwrap();
        assert_eq!(got_client, client);
        assert_eq!(tid, 0);
        assert_eq!(frames.len(), 1);
        assert_eq!(&frames[0][0..6], &da);
        assert_eq!(&frames[0][6..12], &client);
        assert_eq!(&frames[0][12..14], &[0x08, 0x00]);
        assert_eq!(&frames[0][14..], b"hello");

        // A-MSDU with two subframes.
        let mut raw = Vec::new();
        raw.extend_from_slice(&0x0188u16.to_le_bytes());
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&bssid);
        raw.extend_from_slice(&client);
        raw.extend_from_slice(&da);
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&0x0080u16.to_le_bytes()); // QoS A-MSDU Present
        for body in [b"one".as_slice(), b"two".as_slice()] {
            let start = raw.len();
            let sub_len = 8 + body.len();
            raw.extend_from_slice(&da);
            raw.extend_from_slice(&client);
            raw.extend_from_slice(&(sub_len as u16).to_be_bytes());
            raw.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
            raw.extend_from_slice(body);
            while (raw.len() - start) % 4 != 0 {
                raw.push(0);
            }
        }
        let (frames, _, _) = parse_unprotected_uplink(&raw).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(&frames[0][14..], b"one");
        assert_eq!(&frames[1][14..], b"two");
        assert!(parse_unprotected_uplink(&{
            let mut f = raw.clone();
            f[1] |= 0x40; // protected bit set
            f
        })
        .is_err());
    }

    #[test]
    fn open_uplink_is_scoped_to_open_client_and_its_bssid() {
        fn open_uplink(client: impl std::borrow::Borrow<[u8; 6]>, bssid: impl std::borrow::Borrow<[u8; 6]>, payload: &[u8]) -> Vec<u8> {
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
            let mut raw = Vec::new();
            raw.extend_from_slice(&0x0188u16.to_le_bytes()); // ToDS QoS data, unprotected
            raw.extend_from_slice(&[0, 0]);
            raw.extend_from_slice(bssid);
            raw.extend_from_slice(client);
            raw.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x99]); // DA
            raw.extend_from_slice(&[0, 0]); // seq
            raw.extend_from_slice(&[0, 0]); // qos ctl
            raw.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
            raw.extend_from_slice(payload);
            raw
        }
        let store = StateStore::new("open-scope");
        let now = crate::now_ms();
        let open_bssid = [0x02, 0, 0, 0, 0, 0x10];
        let owe_bssid = [0x02, 0, 0, 0, 0, 0x20];
        let open_client = [0x02, 0, 0, 0, 0, 0x01];
        let other_client = [0x02, 0, 0, 0, 0, 0x02];
        let encrypted_client = [0x02, 0, 0, 0, 0, 0x03];

        // An open client is accepted only on its own open BSSID.
        store.set_local(
            StateKey::UserField { client: mac_str(&open_client), field: "open_bss".into() },
            serde_json::json!({"bssid": mac_str(&open_bssid)}),
            Some(now + 60_000),
        );
        let raw = open_uplink(open_client, open_bssid, b"open-ok");
        let (frames, got_client, _) = decode_open_uplink(&store, &raw, now)
            .expect("open client on its open BSS")
            .unwrap();
        assert_eq!(got_client, open_client);
        assert_eq!(&frames[0][14..], b"open-ok");

        // Same client on the hidden OWE BSSID in the same VLAN is not open.
        let raw = open_uplink(open_client, owe_bssid, b"wrong-bssid");
        assert!(decode_open_uplink(&store, &raw, now).is_none());
        assert!(decrypt_uplink_frames(&store, &raw, now).is_err());

        // Another client on the same VLAN/AP is not open just because some
        // other client on the VLAN has an open marker.
        let raw = open_uplink(other_client, open_bssid, b"other-client");
        assert!(decode_open_uplink(&store, &raw, now).is_none());
        assert!(decrypt_uplink_frames(&store, &raw, now).is_err());

        // An encrypted station with a TK has no open marker and its
        // unprotected data frame is rejected by the protected path.
        store_tk(
            &store,
            &mac_str(&encrypted_client),
            &mac_str(&owe_bssid),
            "trans-testOWE",
            true,
            &[0x44u8; 16],
            &[0x22u8; 16],
            "ccmp",
        );
        let raw = open_uplink(encrypted_client, owe_bssid, b"plaintext-from-encrypted");
        assert!(decode_open_uplink(&store, &raw, now).is_none());
        let crypto = load_client_crypto(&store, &mac_str(&encrypted_client), now).unwrap();
        assert_eq!(crypto.kind, CryptoKind::Ccmp);
        assert_eq!(crypto.decrypt_uplink(&raw).unwrap_err(), "not protected");

        // Storing a TK clears any previous open marker for that client.
        store.set_local(
            StateKey::UserField { client: mac_str(&encrypted_client), field: "open_bss".into() },
            serde_json::json!({"bssid": mac_str(&open_bssid)}),
            Some(now + 60_000),
        );
        assert!(lookup_open(&store, &mac_str(&encrypted_client), now).is_some());
        store_tk(
            &store,
            &mac_str(&encrypted_client),
            &mac_str(&owe_bssid),
            "trans-testOWE",
            true,
            &[0x44u8; 16],
            &[0x22u8; 16],
            "ccmp",
        );
        assert!(lookup_open(&store, &mac_str(&encrypted_client), now).is_none());
        let raw = open_uplink(encrypted_client, open_bssid, b"stale-open-marker");
        assert!(decode_open_uplink(&store, &raw, now).is_none());
    }

    #[test]
    fn protected_and_open_qos_uplink_skip_four_octet_ht_control() {
        let tk = [0x7au8; 16];
        let bssid = [0x02, 0, 0, 0, 0, 0xb1];
        let client = [0x02, 0, 0, 0, 0, 0x61];
        let da = [0x02, 0, 0, 0, 0, 0x99];
        let body = b"\xaa\xaa\x03\x00\x00\x00\x08\x00htc-ok";

        // Protected CCMP QoS Data with +HTC: HT Control is 4 octets.
        let fc: u16 = 0x4188 | 0x8000;
        let enc = ptk::ccmp_encrypt_fc(&tk, fc, 3, &client, 1, &bssid, &da, 0, body);
        let mut raw = Vec::new();
        raw.extend_from_slice(&fc.to_le_bytes());
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&bssid);
        raw.extend_from_slice(&client);
        raw.extend_from_slice(&da);
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&1u16.to_le_bytes());
        raw.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        raw.extend_from_slice(&enc);
        let (frames, got_client, tid, _pn) =
            decrypt_uplink_frames_with_tk(&raw, &tk, CryptoKind::Ccmp).unwrap();
        assert_eq!(got_client, client);
        assert_eq!(tid, 1);
        assert_eq!(&frames[0][14..], b"htc-ok");
        let mut eth_out = Vec::new();
        let meta = decrypt_uplink_single_into(&raw, &tk, CryptoKind::Ccmp, &mut eth_out)
            .unwrap()
            .expect("single frame");
        assert_eq!(meta.0, client);
        assert_eq!(&eth_out[14..], b"htc-ok");

        // Unprotected open-BSS QoS Data with +HTC also has a 4-octet field.
        let fc_open: u16 = 0x0188 | 0x8000;
        let mut open = Vec::new();
        open.extend_from_slice(&fc_open.to_le_bytes());
        open.extend_from_slice(&[0, 0]);
        open.extend_from_slice(&bssid);
        open.extend_from_slice(&client);
        open.extend_from_slice(&da);
        open.extend_from_slice(&[0, 0]);
        open.extend_from_slice(&0u16.to_le_bytes());
        open.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        open.extend_from_slice(body);
        let (frames, got, tid) = parse_unprotected_uplink(&open).unwrap();
        assert_eq!(got, client);
        assert_eq!(tid, 0);
        assert_eq!(&frames[0][14..], b"htc-ok");
    }

    #[test]
    fn unified_client_crypto_selects_kind_and_enforces_open_scope() {
        let store = StateStore::new("crypto-kind");
        let now = crate::now_ms();
        let client = [0x02, 0, 0, 0, 0, 0x31];
        let bssid = [0x02, 0, 0, 0, 0, 0x41];
        let wrong_bssid = [0x02, 0, 0, 0, 0, 0x42];
        let cstr = mac_str(&client);
        let bstr = mac_str(&bssid);

        // An open association loads as the Open crypto kind and carries the
        // BSSID as its AA.
        store.set_local(
            StateKey::UserField { client: cstr.clone(), field: "open_bss".into() },
            serde_json::json!({"bssid": bstr}),
            Some(now + 60_000),
        );
        let open = load_client_crypto(&store, &cstr, now).expect("open crypto");
        assert_eq!(open.kind, CryptoKind::Open);
        assert_eq!(open.aa, bssid);
        assert_eq!(list_clients_crypto(&store, now).len(), 1);

        fn unprotected(client: impl std::borrow::Borrow<[u8; 6]>, bssid: impl std::borrow::Borrow<[u8; 6]>, payload: &[u8]) -> Vec<u8> {
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
            let mut raw = Vec::new();
            raw.extend_from_slice(&0x0188u16.to_le_bytes());
            raw.extend_from_slice(&[0, 0]);
            raw.extend_from_slice(bssid);
            raw.extend_from_slice(client);
            raw.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x99]);
            raw.extend_from_slice(&[0, 0]); // seq
            raw.extend_from_slice(&[0, 0]); // qos ctl
            raw.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
            raw.extend_from_slice(payload);
            raw
        }
        let raw = unprotected(client, bssid, b"ok");
        let (frames, got, _tid, _pn) = open.decrypt_uplink(&raw).unwrap();
        assert_eq!(got, client);
        assert_eq!(&frames[0][14..], b"ok");
        assert_eq!(
            open.decrypt_uplink(&unprotected(client, wrong_bssid, b"x")).unwrap_err(),
            "open BSSID mismatch"
        );

        // A TK replaces the open marker and selects CCMP/GCMP by suite.
        store_tk(
            &store,
            &cstr,
            &bstr,
            "s",
            true,
            &[0x11u8; 16],
            &[0x22u8; 16],
            "ccmp",
        );
        let ccmp = load_client_crypto(&store, &cstr, now).expect("ccmp crypto");
        assert_eq!(ccmp.kind, CryptoKind::Ccmp);
        assert_eq!(
            ccmp.decrypt_uplink(&raw).unwrap_err(),
            "not protected"
        );
        store_tk(
            &store,
            &cstr,
            &bstr,
            "s",
            true,
            &[0x11u8; 16],
            &[0x22u8; 16],
            "gcmp",
        );
        let gcmp = load_client_crypto(&store, &cstr, now).expect("gcmp crypto");
        assert_eq!(gcmp.kind, CryptoKind::Gcmp);
        assert_eq!(gcmp.decrypt_uplink(&raw).unwrap_err(), "not protected");

        // list_clients_crypto has one entry per client (TK wins over any
        // stale open marker).
        let all = list_clients_crypto(&store, now);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].0, client);
        assert_eq!(all[0].1.kind, CryptoKind::Gcmp);
    }

    #[test]
    fn open_downlink_is_unprotected_and_open_markers_are_listed() {
        let bssid = [0x02, 0, 0, 0, 0, 0xa1];
        let client = [0x02, 0, 0, 0, 0, 0x77];
        let src = [0x22, 0x61, 0x3d, 0xee, 0x68, 0xb0];
        let mut eth = Vec::new();
        eth.extend_from_slice(&client);
        eth.extend_from_slice(&src);
        eth.extend_from_slice(&[0x08, 0x00]);
        eth.extend_from_slice(b"payload");
        let raw = encrypt_downlink_open(&bssid, &client, &eth, 0x120, 0).unwrap();
        assert_eq!(u16::from_le_bytes([raw[0], raw[1]]), 0x0288, "FromDS QoS unprotected");
        assert_eq!(&raw[4..10], &client);
        assert_eq!(&raw[10..16], &bssid);
        assert_eq!(&raw[16..22], &src);
        assert_eq!(&raw[26..34], &[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
        assert_eq!(&raw[34..], b"payload");

        let store = StateStore::new("open-test");
        let now = crate::now_ms();
        store.set_local(
            StateKey::UserField { client: mac_str(&client), field: "open_bss".into() },
            serde_json::json!({"bssid": mac_str(&bssid)}),
            Some(now + 60_000),
        );
        assert_eq!(lookup_open(&store, &mac_str(&client), now).unwrap().bssid, bssid);
        assert_eq!(list_open(&store, now).len(), 1);
        assert!(lookup_open(&store, &mac_str(&client), now + 120_000).is_none());
    }
}


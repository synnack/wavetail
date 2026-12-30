//! 802.11k neighbor-report computation.
//!
//! The controller knows every AP's BSS inventory (iface → BSSID/SSID/
//! op-class/channel, reported by the agent) and the floorplan placement
//! graph. It derives, per BSS, the same-SSID neighbors that a client could
//! roam to, and ships the list in the agent desired state so the AP can
//! populate hostapd's neighbor DB (`rrm_nr_set`) — the 11k Neighbor Report
//! and RNR data must come from the controller, not from AP discovery over
//! an L3/NAT underlay.
//!
//! Geometry reuses the RF planner's neighbor rule: colocated floors count
//! neighbors within 20 m, adjacent storeys within 10 m (see
//! `rf::ap_is_neighbor`).
//!
//! Protocol references: 802.11-2020 §9.4.2.36 (Neighbor Report element and
//! optional Wide Bandwidth Channel subelement), Table 9-173, §11.10.10
//! (neighbor report request/response), and §9.4.2.37 (RCPI).

use crate::{StateKey, StateStore};
use serde::Serialize;
use std::collections::HashMap;

/// One reported BSS of an AP.
#[derive(Debug, Clone, PartialEq)]
pub struct BssEntry {
    pub iface: String,
    pub bssid: String,
    pub ssid: String,
    pub op_class: u32,
    pub channel: u32,
}

/// One desired neighbor-report entry for a BSS.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NeighborEntry {
    pub bssid: String,
    pub ssid: String,
    pub op_class: u32,
    pub channel: u32,
    /// Phy mode hint for hostapd ("n"/"ac"/"ax"/"be"), from the neighbor's
    /// profile htmode. Empty when unknown.
    pub mode: String,
    /// Raw htmode of the neighbor ("HE80", "VHT40", ...), for the wide
    /// bandwidth subelement. Empty when unknown.
    pub htmode: String,
}

/// Store the BSS inventory an AP reported about itself. Replaces the
/// previous snapshot wholesale; entries expire so a dead AP's BSSes drop
/// out of neighbor reports.
pub fn set_ap_bss(store: &StateStore, ap: &str, bsses: &[BssEntry]) {
    let mut obj = serde_json::Map::new();
    for b in bsses {
        obj.insert(
            b.iface.clone(),
            serde_json::json!({
                "bssid": b.bssid,
                "ssid": b.ssid,
                "op_class": b.op_class,
                "channel": b.channel,
            }),
        );
    }
    let expires = Some(crate::now_ms() + crate::DAY_MS);
    store.set_local(
        StateKey::UserField { client: format!("ap:{ap}"), field: "bss".into() },
        serde_json::Value::Object(obj),
        expires,
    );
}

fn valid_bssid(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

fn parse_bss_map(v: &serde_json::Value) -> Vec<BssEntry> {
    let Some(obj) = v.as_object() else { return Vec::new() };
    obj.iter()
        .filter_map(|(iface, e)| {
            let bssid = e.get("bssid").and_then(|v| v.as_str())?.to_string();
            if !valid_bssid(&bssid) { return None; }
            Some(BssEntry {
                iface: iface.clone(),
                bssid,
                ssid: e.get("ssid").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                op_class: e.get("op_class").and_then(serde_json::Value::as_u64).unwrap_or(0) as u32,
                channel: e.get("channel").and_then(serde_json::Value::as_u64).unwrap_or(0) as u32,
            })
        })
        .collect()
}

/// The BSS inventory stored for one AP.
pub fn ap_bss(store: &StateStore, ap: &str, at: u64) -> Vec<BssEntry> {
    store
        .ap_field_get(ap, "bss", at)
        .map(|v| parse_bss_map(&v))
        .unwrap_or_default()
}

/// Every AP's stored BSS inventory: (ap name, entries).
pub fn all_ap_bss(store: &StateStore, at: u64) -> Vec<(String, Vec<BssEntry>)> {
    let mut out = Vec::new();
    for name in store.ap_names() {
        let entries = ap_bss(store, &name, at);
        if !entries.is_empty() {
            out.push((name, entries));
        }
    }
    out
}

/// Operating class → band. 81-84 are 2.4 GHz; 115-130 5 GHz (sub 131);
/// 131-136 and 137+ are 6 GHz. Unknown classes map to 5g so that steering
/// never assumes a narrower band than the client can see.
#[must_use] pub fn op_class_band(oc: u32) -> &'static str {
    match oc {
        81..=84 => "2g",
        131..=136 | 137.. => "6g",
        _ => "5g",
    }
}

/// Band preference rank for steer gating: never steer a client to a band
/// below the one it is observed on (2g < 5g < 6g).
#[must_use] pub fn band_rank(band: &str) -> u8 {
    match band {
        "6g" => 2,
        "5g" => 1,
        _ => 0,
    }
}

/// Channel width in MHz from a profile htmode token ("HE80" -> 80).
/// None when the token carries no width digits.
#[must_use] pub fn htmode_width_mhz(htmode: &str) -> Option<u32> {
    let digits: String = htmode
        .trim_start_matches(|c: char| !c.is_ascii_digit())
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    match digits.parse::<u32>() {
        Ok(w @ (20 | 40 | 80 | 160 | 320)) => Some(w),
        _ => None,
    }
}

/// htmode prefix → hostapd neighbor-report phy mode token.
#[must_use] pub fn mode_from_htmode(htmode: &str) -> String {    if htmode.starts_with("EHT") {
        "be".into()
    } else if htmode.starts_with("HE") {
        "ax".into()
    } else if htmode.starts_with("VHT") {
        "ac".into()
    } else if htmode.starts_with("HT") {
        "n".into()
    } else {
        String::new()
    }
}

/// Per-iface htmode of an AP, from its resolved profiles. Keyed by the
/// profile's `ifname` (the BSS netdev, e.g. "w5v100") — that is the name
/// the agent's BSS inventory reports, NOT the profile map key (the UCI
/// iface, e.g. "`wavetail_5g_100`").
pub fn ap_htmodes(store: &StateStore, ap: &str, at: u64) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (field, value) in store.ap_user_fields(ap, "profile:", at) {
        if let Some(h) = value.get("htmode").and_then(|v| v.as_str()) {
            let key = value
                .get("ifname")
                .and_then(|v| v.as_str())
                .unwrap_or(field.strip_prefix("profile:").unwrap_or(""));
            out.insert(key.to_string(), h.to_string());
        }
    }
    out
}

/// RF-neighbor test on floorplan positions (mirrors `rf::ap_is_neighbor`).
fn is_neighbor(
    a: (&str, f64, f64),
    b: (&str, f64, f64),
    floor_z: &HashMap<String, f64, impl std::hash::BuildHasher>,
) -> bool {
    let dz = (floor_z.get(a.0).copied().unwrap_or(0.0)
        - floor_z.get(b.0).copied().unwrap_or(0.0))
        .abs();
    let dxy = ((a.1 - b.1).powi(2) + (a.2 - b.2).powi(2)).sqrt();
    if dz < 1.0 {
        dxy <= 20.0
    } else if dz <= 4.5 {
        dxy <= 10.0
    } else {
        false
    }
}

/// The desired neighbor-report map for one AP: iface → same-SSID neighbor
/// entries, geometry-filtered to RF neighbors. The AP's own BSSes are
/// excluded; neighbors without a reported channel or `op_class` are skipped
/// (a neighbor entry without a channel is worse than none).
pub fn desired_neighbors(
    store: &StateStore,
    ap: &str,
    positions: &HashMap<String, (String, f64, f64), impl std::hash::BuildHasher>, // ap → (floor, x, y)
    floor_z: &HashMap<String, f64, impl std::hash::BuildHasher>,
    at: u64,
) -> HashMap<String, Vec<NeighborEntry>> {
    let Some(&(ref my_floor, mx, my)) = positions.get(ap) else {
        return HashMap::new();
    };
    let mut by_ssid: HashMap<String, Vec<NeighborEntry>> = HashMap::new();
    let my_bsses = ap_bss(store, ap, at);
    // Every distinct AP name that has a stored bss map.
    for other in store.ap_names() {
        if other == ap {
            continue;
        }
        let other_bss = ap_bss(store, &other, at);
        if other_bss.is_empty() {
            continue;
        }
        let Some(&(ref o_floor, ox, oy)) = positions.get(other.as_str()) else { continue };
        if !is_neighbor((my_floor, mx, my), (o_floor, ox, oy), floor_z) {
            continue;
        }
        let o_htmodes = ap_htmodes(store, &other, at);
        for b in other_bss {
            if b.channel == 0 || b.op_class == 0 || b.bssid.is_empty() {
                continue;
            }
            // Skip entries identical to one of our own BSSes (repeater-ish
            // setups reporting the same BSSID twice).
            if my_bsses.iter().any(|m| m.bssid.eq_ignore_ascii_case(&b.bssid)) {
                continue;
            }
            by_ssid.entry(b.ssid.clone()).or_default().push({
                let ht = o_htmodes.get(&b.iface).cloned().unwrap_or_default();
                NeighborEntry {
                    bssid: b.bssid,
                    ssid: b.ssid,
                    op_class: b.op_class,
                    channel: b.channel,
                    mode: mode_from_htmode(&ht),
                    htmode: ht,
                }
            });
        }
    }
    // Emit per own iface, matched by SSID; an iface with no same-SSID
    // neighbors gets no entry at all.
    let mut out: HashMap<String, Vec<NeighborEntry>> = HashMap::new();
    for mine in &my_bsses {
        if let Some(list) = by_ssid.get(&mine.ssid) {
            if !list.is_empty() {
                out.insert(mine.iface.clone(), list.clone());
            }
        }
    }
    out
}

/// Desired neighbor-report map as sent to the AP: the same entries as
/// [`desired_neighbors`], with the prebuilt Neighbor Report element hex that
/// hostapd's `rrm_nr_set` expects.
pub fn desired_neighbors_json(
    store: &StateStore,
    ap: &str,
    positions: &HashMap<String, (String, f64, f64), impl std::hash::BuildHasher>,
    floor_z: &HashMap<String, f64, impl std::hash::BuildHasher>,
    at: u64,
) -> HashMap<String, Vec<serde_json::Value>> {
    desired_neighbors(store, ap, positions, floor_z, at)
        .into_iter()
        .map(|(iface, list)| {
            let entries = list
                .into_iter()
                .map(|e| {
                    let report = neighbor_report_hex(&e);
                    serde_json::json!({
                        "bssid": e.bssid,
                        "ssid": e.ssid,
                        "op_class": e.op_class,
                        "channel": e.channel,
                        "mode": e.mode,
                        "htmode": e.htmode,
                        "neighbor_report": report,
                    })
                })
                .collect();
            (iface, entries)
        })
        .collect()
}

/// htmode suffix → NR chan-width enum (hostapd `enum nr_chan_width`).
fn nr_chan_width(htmode: &str) -> u8 {
    if htmode.contains("160") {
        NR_CHAN_WIDTH_160
    } else if htmode.contains("80") && !htmode.contains("20") {
        NR_CHAN_WIDTH_80
    } else if htmode.contains("40") {
        NR_CHAN_WIDTH_40
    } else {
        NR_CHAN_WIDTH_20
    }
}

/// Center frequency segment 0 for 80/160 MHz (5 GHz channels).
const NR_CHAN_WIDTH_20: u8 = 0;
const NR_CHAN_WIDTH_40: u8 = 1;
const NR_CHAN_WIDTH_80: u8 = 2;
const NR_CHAN_WIDTH_160: u8 = 3;
const NR_WIDE_BW_CHAN_SUBELEM: u8 = 6;
const NR_WIDE_BW_CHAN_LEN: u8 = 3;
const NEIGHBOR_REPORT_MAX_LEN: usize = 18;

fn center_chan_5g(chan: u8, width: u8) -> u8 {
    if width == NR_CHAN_WIDTH_80 {
        match chan {
            36..=48 => 42,
            52..=64 => 58,
            100..=112 => 106,
            116..=128 => 122,
            132..=144 => 138,
            149..=161 => 155,
            _ => 0,
        }
    } else if width == NR_CHAN_WIDTH_160 {
        match chan {
            36..=64 => 50,
            100..=128 => 114,
            _ => 0,
        }
    } else {
        0
    }
}

/// Phy-type / capability derivation mirroring hostapd: HE and EHT have no
/// dedicated Neighbor Report phy type — `ieee80211_get_phy_type()` only
/// knows VHT/HT/freq, and `OpenWrt` maps HE/EHT htmodes to ieee80211ax
/// (not ieee80211ac), so ax/be on 2.4 GHz report HT(7) and on 5/6 GHz
/// the VHT phy type is used only for plain ac. We mirror the observable
/// hostapd behavior for the modes our profiles emit.
fn phy_type_and_info(mode: &str, chan: u8) -> (u8, u32) {
    let is_2g = (1..=14).contains(&chan);
    let ht = matches!(mode, "n" | "ac" | "ax" | "be");
    let vht = mode == "ac";
    let he = matches!(mode, "ax" | "be");
    let eht = mode == "be";
    let mut info: u32 = 0x3 | 0x4 | 0x8 | 0x80; // reachable|security|key|RRM
    if ht {
        info |= 1 << 11;
    }
    if vht {
        info |= 1 << 12;
    }
    if he {
        info |= 1 << 14;
    }
    if eht {
        info |= 1 << 21;
    }
    let phy = if vht {
        9
    } else if ht {
        7
    } else if is_2g {
        6 // ERP
    } else {
        4 // OFDM (a)
    };
    (phy, info)
}

/// Neighbor Report element body as hostapd's ubus `rrm_nr_set` expects it:
/// hex, no IE id/length header — BSSID(6) + BSSID info(le32) + op-class +
/// channel + phy type, plus the Wide Bandwidth Channel subelement (id 6)
/// for >=80 MHz, exactly like `hostapd_neighbor_set_own_report()`.
/// Layout per 802.11-2020 §9.4.2.36/Figure 9-336 and Table 9-173.
#[must_use] pub fn neighbor_report_hex(e: &NeighborEntry) -> String {
    if !valid_bssid(&e.bssid) { return String::new(); }
    let mut mac = [0u8; 6];
    let parts = e.bssid.split(':');
    for (i, p) in parts.take(6).enumerate() {
        mac[i] = u8::from_str_radix(p, 16).unwrap_or(0);
    }
    let chan = e.channel.min(255) as u8;
    let (phy, info) = phy_type_and_info(&e.mode, chan);
    let mut out = Vec::with_capacity(NEIGHBOR_REPORT_MAX_LEN);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&info.to_le_bytes());
    out.push(e.op_class.min(255) as u8);
    out.push(chan);
    out.push(phy);
    let width = nr_chan_width(&e.htmode);
    if width >= NR_CHAN_WIDTH_80 && !((1..=14).contains(&chan)) {
        out.push(NR_WIDE_BW_CHAN_SUBELEM);
        out.push(NR_WIDE_BW_CHAN_LEN);
        out.push(width);
        out.push(center_chan_5g(chan, width));
        out.push(0); // center freq segment 1
    }
    crate::dp_protocol::hex_encode(&out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with_two_aps() -> StateStore {
        let store = StateStore::new("t");
        // ap-a: one 5g BSS, ap-b: same SSID one floor below, ap-c: same
        // SSID but on a far-away floor (not an RF neighbor).
        set_ap_bss(
            &store,
            "a",
            &[BssEntry {
                iface: "wlan0".into(),
                bssid: "02:00:00:00:00:01".into(),
                ssid: "net".into(),
                op_class: 128,
                channel: 36,
            }],
        );
        set_ap_bss(
            &store,
            "b",
            &[BssEntry {
                iface: "wlan0".into(),
                bssid: "02:00:00:00:00:02".into(),
                ssid: "net".into(),
                op_class: 128,
                channel: 100,
            }],
        );
        set_ap_bss(
            &store,
            "c",
            &[BssEntry {
                iface: "wlan0".into(),
                bssid: "02:00:00:00:00:03".into(),
                ssid: "net".into(),
                op_class: 128,
                channel: 36,
            }],
        );
        store
    }

    type Positions = HashMap<String, (String, f64, f64)>;

    fn positions() -> (Positions, HashMap<String, f64>) {
        let mut pos = HashMap::new();
        pos.insert("a".to_string(), ("1".to_string(), 0.0, 0.0));
        pos.insert("b".to_string(), ("1".to_string(), 5.0, 0.0));
        pos.insert("c".to_string(), ("9".to_string(), 0.0, 0.0));
        let mut z = HashMap::new();
        z.insert("1".to_string(), 3.0);
        z.insert("9".to_string(), 30.0);
        (pos, z)
    }

    #[test]
    fn htmode_lookup_keys_by_netdev_not_profile_name() {
        // The inventory reports the BSS netdev (w5v100); the profile state is
        // keyed by the UCI iface (wavetail_5g_100). The neighbor report must
        // bridge the two via the profile's `ifname` value.
        let store = StateStore::new("ht");
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:wavetail_5g_100".into() },
            serde_json::json!({"ifname": "w5v100", "htmode": "HE80"}),
            None,
        );
        let hm = ap_htmodes(&store, "ap1", crate::now_ms());
        assert_eq!(hm.get("w5v100").map(String::as_str), Some("HE80"));
        assert!(!hm.contains_key("wavetail_5g_100"), "UCI iface key must not leak");
    }

    #[test]
    fn neighbors_same_ssid_and_geometry_only() {
        let store = store_with_two_aps();
        let (pos, z) = positions();
        let now = crate::now_ms();
        let n = desired_neighbors(&store, "a", &pos, &z, now);
        let list = n.get("wlan0").expect("a must have a neighbor entry");
        assert_eq!(list.len(), 1, "only b is an RF neighbor: {list:?}");
        assert_eq!(list[0].bssid, "02:00:00:00:00:02");
        assert_eq!(list[0].channel, 100);
    }

    #[test]
    fn bss_roundtrip_and_replacement() {
        let store = store_with_two_aps();
        let now = crate::now_ms();
        assert_eq!(ap_bss(&store, "a", now).len(), 1);
        // Re-report drops removed ifaces.
        set_ap_bss(&store, "a", &[]);
        assert!(ap_bss(&store, "a", now).is_empty());
    }

    #[test]
    fn unconfigured_ap_gets_nothing() {
        let store = store_with_two_aps();
        let (pos, z) = positions();
        let n = desired_neighbors(&store, "ghost", &pos, &z, crate::now_ms());
        assert!(n.is_empty());
    }

    #[test]
    fn band_and_width_classification() {
        assert_eq!(op_class_band(81), "2g");
        assert_eq!(op_class_band(84), "2g");
        assert_eq!(op_class_band(115), "5g");
        assert_eq!(op_class_band(128), "5g");
        assert_eq!(op_class_band(130), "5g");
        assert_eq!(op_class_band(131), "6g");
        assert_eq!(op_class_band(136), "6g");
        assert_eq!(op_class_band(137), "6g");
        assert_eq!(op_class_band(200), "6g");
        assert_eq!(band_rank("2g"), 0);
        assert!(band_rank("5g") > band_rank("2g"));
        assert!(band_rank("6g") > band_rank("5g"));
        assert_eq!(htmode_width_mhz("HE80"), Some(80));
        assert_eq!(htmode_width_mhz("EHT160"), Some(160));
        assert_eq!(htmode_width_mhz("HT20"), Some(20));
        assert_eq!(htmode_width_mhz("VHT320"), Some(320));
        assert_eq!(htmode_width_mhz("HE"), None);
        assert_eq!(htmode_width_mhz(""), None);
        assert_eq!(htmode_width_mhz("HE40+"), Some(40));
    }

    #[test]
    fn malformed_bss_inventory_is_rejected() {
        let store = StateStore::new("bad-bss");
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "bss".into() },
            serde_json::json!({
                "wlan0": {"bssid": "not-a-mac", "ssid": "x", "op_class": 128, "channel": 36},
                "wlan1": {"bssid": "02:00:00:00:00:01", "ssid": "x", "op_class": 128, "channel": 36}
            }),
            None,
        );
        let bss = ap_bss(&store, "ap1", crate::now_ms());
        assert_eq!(bss.len(), 1);
        assert_eq!(bss[0].bssid, "02:00:00:00:00:01");
        let e = NeighborEntry {
            bssid: "not-a-mac".into(), ssid: "x".into(), op_class: 128, channel: 36,
            mode: "ax".into(), htmode: "HE80".into(),
        };
        assert!(neighbor_report_hex(&e).is_empty());
    }

    #[test]
    fn mode_from_htmode_tokens() {
        assert_eq!(mode_from_htmode("HE80"), "ax");
        assert_eq!(mode_from_htmode("EHT80"), "be");
        assert_eq!(mode_from_htmode("VHT80"), "ac");
        assert_eq!(mode_from_htmode("HT20"), "n");
        assert_eq!(mode_from_htmode(""), "");
    }

    #[test]
    fn neighbor_report_hex_matches_hostapd_layout() {
        let e = NeighborEntry {
            bssid: "02:00:00:00:00:02".into(),
            ssid: "net".into(),
            op_class: 128,
            channel: 36,
            mode: "ax".into(),
            htmode: "HE80".into(),
        };
        // 02..02 | info le32 | 128 | 36 | phy | (80MHz wide-bw subelem)
        let hex = neighbor_report_hex(&e);
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(&bytes[..6], &[0x02, 0, 0, 0, 0, 0x02]);
        // ht+he bits, reachable/security/key/rm
        let info = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        assert_eq!(info & 0x800, 0x800, "HT bit");
        assert_eq!(info & 0x4000, 0x4000, "HE bit");
        assert_eq!(info & 0x3, 0x3, "reachable");
        assert_eq!(bytes[10], 128);
        assert_eq!(bytes[11], 36);
        // HE on 5G: hostapd yields HT phy type (no ieee80211ac flag for HE)
        assert_eq!(bytes[12], 7);
        // wide-bw subelement for HE80: id 6, len 3, width 2(80), ccfs 42
        assert_eq!(bytes[13], 6);
        assert_eq!(bytes[14], 3);
        assert_eq!(bytes[15], 2);
        assert_eq!(bytes[16], 42);
        assert_eq!(hex.len() % 2, 0);

        // 5 GHz channel 132 is the 80 MHz center of 132..144 (channel 138).
        let e132 = NeighborEntry { channel: 132, op_class: 128, mode: "ax".into(), htmode: "HE80".into(), ..e.clone() };
        let h132 = neighbor_report_hex(&e132);
        let b132: Vec<u8> = (0..h132.len()).step_by(2).map(|i| u8::from_str_radix(&h132[i..i + 2], 16).unwrap()).collect();
        assert_eq!(b132[16], 138, "80 MHz center channel for 132..144 must be 138");

        // 2.4 GHz HE: HT phy, no wide-bw subelement
        let e24 = NeighborEntry { channel: 6, op_class: 81, mode: "ax".into(), htmode: "HE20".into(), ..e.clone() };
        let h24 = neighbor_report_hex(&e24);
        let b24: Vec<u8> = (0..h24.len()).step_by(2).map(|i| u8::from_str_radix(&h24[i..i + 2], 16).unwrap()).collect();
        assert_eq!(b24.len(), 13);
        assert_eq!(b24[12], 7);

        // plain VHT gets phy 9 + VHT capability bit
        let vac = NeighborEntry { channel: 36, mode: "ac".into(), htmode: "VHT80".into(), ..e.clone() };
        let hac = neighbor_report_hex(&vac);
        let bac: Vec<u8> = (0..hac.len()).step_by(2).map(|i| u8::from_str_radix(&hac[i..i + 2], 16).unwrap()).collect();
        assert_eq!(bac[12], 9);
        let iac = u32::from_le_bytes([bac[6], bac[7], bac[8], bac[9]]);
        assert_eq!(iac & 0x1000, 0x1000);
    }
}

#[cfg(test)]
mod desired_json_tests {
    use super::*;

    #[test]
    fn desired_neighbors_json_carries_hostapd_report_hex() {
        let store = StateStore::new("t");
        set_ap_bss(&store, "a", &[BssEntry {
            iface: "wlan0".into(),
            bssid: "02:00:00:00:00:01".into(),
            ssid: "net".into(),
            op_class: 128,
            channel: 36,
        }]);
        set_ap_bss(&store, "b", &[BssEntry {
            iface: "wlan1".into(),
            bssid: "02:00:00:00:00:02".into(),
            ssid: "net".into(),
            op_class: 128,
            channel: 100,
        }]);
        let mut pos = HashMap::new();
        pos.insert("a".into(), ("0".into(), 0.0, 0.0));
        pos.insert("b".into(), ("0".into(), 1.0, 0.0));
        let z = HashMap::new();
        let j = desired_neighbors_json(&store, "a", &pos, &z, crate::now_ms());
        let list = j.get("wlan0").expect("neighbor list");
        assert_eq!(list.len(), 1);
        let report = list[0]["neighbor_report"].as_str().expect("report hex");
        assert!(report.len() >= 26 && report.len() % 2 == 0, "{report}");
        assert!(report.starts_with("020000000002"), "{report}");
        assert_eq!(list[0]["bssid"], "02:00:00:00:00:02");
    }
}

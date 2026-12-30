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
    /// The BSS's phy advertises 802.11mc/11az ranging responder support.
    pub ftm_responder: bool,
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
    /// Neighbor advertises FTM/NGP responder support (Neighbor Report
    /// BSSID Information bit 13, 802.11-2020 §9.4.2.36 Figure 9-337).
    pub ftm_responder: bool,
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
                "ftm_responder": b.ftm_responder,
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
                ftm_responder: e.get("ftm_responder").and_then(serde_json::Value::as_bool).unwrap_or(false),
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
/// entries. Same-AP BSSes on other bands/channels are always included (the
/// client can roam between bands without an off-channel scan); other APs are
/// geometry-filtered to RF neighbors (see `rf::ap_is_neighbor`). The
/// reporting BSS itself is excluded; entries without a reported channel or
/// `op_class` are skipped (a neighbor entry without a channel is worse than
/// none).
pub fn desired_neighbors(
    store: &StateStore,
    ap: &str,
    positions: &HashMap<String, (String, f64, f64), impl std::hash::BuildHasher>, // ap → (floor, x, y)
    floor_z: &HashMap<String, f64, impl std::hash::BuildHasher>,
    at: u64,
) -> HashMap<String, Vec<NeighborEntry>> {
    let my_bsses = ap_bss(store, ap, at);
    if my_bsses.is_empty() {
        return HashMap::new();
    }
    let my_htmodes = ap_htmodes(store, ap, at);
    // Other APs need floorplan positions; same-AP BSSes do not.
    let mut other_by_ssid: HashMap<String, Vec<NeighborEntry>> = HashMap::new();
    if let Some((my_floor, mx, my)) = positions.get(ap) {
        for other in store.ap_names() {
            if other == ap {
                continue;
            }
            let other_bss = ap_bss(store, &other, at);
            if other_bss.is_empty() {
                continue;
            }
            let Some((o_floor, ox, oy)) = positions.get(other.as_str()) else { continue };
            if !is_neighbor(
                (my_floor.as_str(), *mx, *my),
                (o_floor.as_str(), *ox, *oy),
                floor_z,
            ) {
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
                let ht = o_htmodes.get(&b.iface).cloned().unwrap_or_default();
                other_by_ssid.entry(b.ssid.clone()).or_default().push(NeighborEntry {
                    bssid: b.bssid,
                    ssid: b.ssid,
                    op_class: b.op_class,
                    channel: b.channel,
                    mode: mode_from_htmode(&ht),
                    htmode: ht,
                    ftm_responder: b.ftm_responder,
                });
            }
        }
    }
    // Emit per own iface, matched by SSID. Same-AP BSSes are always visible to
    // the client's scan/roam logic; other APs only within RF neighbor range.
    let mut out: HashMap<String, Vec<NeighborEntry>> = HashMap::new();
    for mine in &my_bsses {
        if mine.channel == 0 || mine.op_class == 0 || mine.bssid.is_empty() {
            continue;
        }
        let mut list: Vec<NeighborEntry> = Vec::new();
        for b in &my_bsses {
            if b.bssid.eq_ignore_ascii_case(&mine.bssid)
                || b.ssid != mine.ssid
                || b.channel == 0
                || b.op_class == 0
                || b.bssid.is_empty()
            {
                continue;
            }
            let ht = my_htmodes.get(&b.iface).cloned().unwrap_or_default();
            list.push(NeighborEntry {
                bssid: b.bssid.clone(),
                ssid: b.ssid.clone(),
                op_class: b.op_class,
                channel: b.channel,
                mode: mode_from_htmode(&ht),
                htmode: ht,
                ftm_responder: b.ftm_responder,
            });
        }
        if let Some(others) = other_by_ssid.get(&mine.ssid) {
            for entry in others {
                if !list.iter().any(|e| e.bssid.eq_ignore_ascii_case(&entry.bssid)) {
                    list.push(entry.clone());
                }
            }
        }
        list.sort_by(|a, b| a.bssid.cmp(&b.bssid));
        if !list.is_empty() {
            out.insert(mine.iface.clone(), list);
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
                        "ftm_responder": e.ftm_responder,
                        "neighbor_report": report,
                    })
                })
                .collect();
            (iface, entries)
        })
        .collect()
}

/// Maximum responders in one 802.11k FTM Range Request. Hostapd's
/// `RRM_RANGE_REQ_MAX_RESPONDERS` is 16 and the minimum-AP field caps at 15.
pub const MAX_RANGE_RESPONDERS: usize = 15;

/// FTM/NGP responders to include in a locate request for one BSS: the BSS
/// itself (if its phy supports responder mode) followed by same-SSID
/// neighbor BSSes that advertise responder support. The order is stable and
/// capped at [`MAX_RANGE_RESPONDERS`].
pub fn range_responders_for(
    store: &StateStore,
    ap: &str,
    iface: &str,
    positions: &HashMap<String, (String, f64, f64), impl std::hash::BuildHasher>,
    floor_z: &HashMap<String, f64, impl std::hash::BuildHasher>,
    at: u64,
) -> Vec<String> {
    if iface.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    if let Some(own) = ap_bss(store, ap, at)
        .into_iter()
        .find(|b| b.iface == iface && b.ftm_responder && !b.bssid.is_empty())
    {
        out.push(own.bssid);
    }
    if let Some(list) = desired_neighbors(store, ap, positions, floor_z, at).get(iface) {
        for entry in list {
            if !entry.ftm_responder || entry.bssid.is_empty() {
                continue;
            }
            if !out.iter().any(|b| b.eq_ignore_ascii_case(&entry.bssid)) {
                out.push(entry.bssid.clone());
            }
        }
    }
    out.truncate(MAX_RANGE_RESPONDERS);
    out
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

const NR_CHAN_WIDTH_20: u8 = 0;
const NR_CHAN_WIDTH_40: u8 = 1;
const NR_CHAN_WIDTH_80: u8 = 2;
const NR_CHAN_WIDTH_160: u8 = 3;
/// Optional subelement IDs from 802.11-2020 Table 9-173.
const NR_BSS_TRANSITION_CANDIDATE_SUBELEM: u8 = 3;
const NR_BSS_TRANSITION_CANDIDATE_LEN: u8 = 1;
const NR_WIDE_BW_CHAN_SUBELEM: u8 = 6;
const NR_WIDE_BW_CHAN_LEN: u8 = 3;
const NEIGHBOR_REPORT_MAX_LEN: usize = 21;

/// Maximum number of BSS transition candidates carried in one BTM Request.
/// Matches the agent's fixed candidate buffer and the agent-bus schema.
pub const MAX_BTM_CANDIDATES: usize = 8;

/// Center frequency segment 0 channel number for 40/80/160 MHz, per band.
/// 2.4 GHz and 6 GHz channel numbering overlap at channels 1–14, so the band
/// comes from the Operating Class rather than the channel number. 6 GHz
/// center indices follow the OpenWrt/802.11 6 GHz channelization (40 MHz:
/// primary ±2; 80 MHz blocks 1+16k → +6; 160 MHz blocks 1+32k → +14).
fn nr_center_chan(op_class: u32, htmode: &str, chan: u8, width: u8) -> u8 {
    if chan == 0 {
        return 0;
    }
    let band = op_class_band(op_class);
    match width {
        NR_CHAN_WIDTH_40 => match band {
            "2g" => {
                if htmode.contains("40+") {
                    chan.saturating_add(2)
                } else if htmode.contains("40-") {
                    chan.saturating_sub(2)
                } else if chan < 7 {
                    chan.saturating_add(2)
                } else {
                    chan.saturating_sub(2)
                }
            }
            "5g" => {
                if (chan / 4) % 2 == 1 { chan.saturating_add(2) } else { chan.saturating_sub(2) }
            }
            "6g" => {
                if (chan / 4) % 2 == 0 { chan.saturating_add(2) } else { chan.saturating_sub(2) }
            }
            _ => 0,
        },
        NR_CHAN_WIDTH_80 => match band {
            "5g" => match chan {
                36..=48 => 42,
                52..=64 => 58,
                100..=112 => 106,
                116..=128 => 122,
                132..=144 => 138,
                149..=161 => 155,
                _ => 0,
            },
            "6g" => {
                let base = ((chan.saturating_sub(1)) / 16) * 16 + 1;
                let center = base.saturating_add(6);
                if center <= 233 { center } else { 0 }
            }
            _ => 0,
        },
        NR_CHAN_WIDTH_160 => match band {
            "5g" => match chan {
                36..=64 => 50,
                100..=128 => 114,
                149..=177 => 163,
                _ => 0,
            },
            "6g" => {
                let base = ((chan.saturating_sub(1)) / 32) * 32 + 1;
                let center = base.saturating_add(14);
                if center <= 233 { center } else { 0 }
            }
            _ => 0,
        },
        _ => 0,
    }
}

/// Phy-type / capability derivation mirroring hostapd's
/// `hostapd_neighbor_set_own_report()` from the `OpenWrt` hostapd config
/// that our profiles generate:
///
/// - 2.4 GHz: `ieee80211n=1` for HT/VHT/HE/EHT, `ieee80211ac` is not set.
/// - 5 GHz: `ieee80211n=1`, `ieee80211ac=1` for VHT/HE/EHT (not plain HT).
/// - 6 GHz: `ieee80211n=0`, `ieee80211ac=0`; HE/EHT only.
///
/// `ieee80211_get_phy_type()` therefore reports VHT(9) whenever VHT is
/// enabled, HT(7) for HT, ERP(6) for legacy 2.4 GHz and OFDM(4) otherwise
/// (including 6 GHz HE/EHT).
fn phy_type_and_info(e: &NeighborEntry) -> (u8, u32) {
    let band = op_class_band(e.op_class);
    let htmode = e.htmode.as_str();
    let mode = e.mode.as_str();
    let modern = htmode.starts_with("HT")
        || htmode.starts_with("VHT")
        || htmode.starts_with("HE")
        || htmode.starts_with("EHT")
        || matches!(mode, "n" | "ac" | "ax" | "be");
    let vht_mode = htmode.starts_with("VHT")
        || htmode.starts_with("HE")
        || htmode.starts_with("EHT")
        || matches!(mode, "ac" | "ax" | "be");
    let he = htmode.starts_with("HE")
        || htmode.starts_with("EHT")
        || matches!(mode, "ax" | "be");
    let eht = htmode.starts_with("EHT") || mode == "be";
    let ht = band != "6g" && modern;
    let vht = band == "5g" && vht_mode;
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
    if e.ftm_responder {
        info |= 1 << 13;
    }
    if eht {
        info |= 1 << 21;
    }
    let phy = if vht {
        9
    } else if ht {
        7
    } else if band == "2g" {
        6 // ERP
    } else {
        4 // OFDM (a)
    };
    (phy, info)
}

fn neighbor_report_bytes(e: &NeighborEntry, preference: Option<u8>) -> Vec<u8> {
    if !valid_bssid(&e.bssid) {
        return Vec::new();
    }
    let mut mac = [0u8; 6];
    let parts = e.bssid.split(':');
    for (i, p) in parts.take(6).enumerate() {
        mac[i] = u8::from_str_radix(p, 16).unwrap_or(0);
    }
    let chan = e.channel.min(255) as u8;
    let (phy, info) = phy_type_and_info(e);
    let width = nr_chan_width(&e.htmode);
    let center = nr_center_chan(e.op_class, &e.htmode, chan, width);
    let mut out = Vec::with_capacity(NEIGHBOR_REPORT_MAX_LEN);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&info.to_le_bytes());
    out.push(e.op_class.min(255) as u8);
    out.push(chan);
    out.push(phy);
    if let Some(pref) = preference {
        // BSS Transition Candidate Preference subelement (802.11-2020
        // Table 9-173 ID 3, §9.4.2.36; preference semantics §11.21.7.3).
        out.push(NR_BSS_TRANSITION_CANDIDATE_SUBELEM);
        out.push(NR_BSS_TRANSITION_CANDIDATE_LEN);
        out.push(pref);
    }
    out.push(NR_WIDE_BW_CHAN_SUBELEM);
    out.push(NR_WIDE_BW_CHAN_LEN);
    out.push(width);
    out.push(center);
    out.push(0); // center freq segment 1
    out
}

/// Neighbor Report element body as hostapd's ubus `rrm_nr_set` expects it:
/// hex, no IE id/length header — BSSID(6) + BSSID info(le32) + op-class +
/// channel + phy type, plus the Wide Bandwidth Channel subelement (id 6),
/// exactly like `hostapd_neighbor_set_own_report()`.
/// Layout per 802.11-2020 §9.4.2.36/Figure 9-336 and Table 9-173.
/// No BSS Transition Candidate Preference subelement: preference belongs in
/// BTM Request candidate entries, not in the 11k neighbor database.
#[must_use] pub fn neighbor_report_hex(e: &NeighborEntry) -> String {
    crate::dp_protocol::hex_encode(&neighbor_report_bytes(e, None))
}

/// Neighbor Report element body for a BTM Request candidate list entry,
/// including the BSS Transition Candidate Preference subelement (ID 3,
/// length 1, preference 1–255 with 255 most preferred; 802.11-2020
/// §9.4.2.36 Table 9-173 and §11.21.7.3).
#[must_use] pub fn neighbor_report_hex_with_preference(e: &NeighborEntry, preference: u8) -> String {
    crate::dp_protocol::hex_encode(&neighbor_report_bytes(e, Some(preference)))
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
                ftm_responder: false,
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
                ftm_responder: false,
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
                ftm_responder: false,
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
    fn same_ap_same_ssid_neighbors_are_included_without_floorplan() {
        let store = StateStore::new("same-ap");
        set_ap_bss(
            &store,
            "a",
            &[
                BssEntry {
                    iface: "w2".into(),
                    bssid: "02:00:00:00:00:11".into(),
                    ssid: "net".into(),
                    op_class: 81,
                    channel: 6,
                    ftm_responder: false,
                },
                BssEntry {
                    iface: "w5".into(),
                    bssid: "02:00:00:00:00:12".into(),
                    ssid: "net".into(),
                    op_class: 128,
                    channel: 36,
                    ftm_responder: false,
                },
                BssEntry {
                    iface: "w6".into(),
                    bssid: "02:00:00:00:00:13".into(),
                    ssid: "net".into(),
                    op_class: 134,
                    channel: 49,
                    ftm_responder: false,
                },
                BssEntry {
                    iface: "wg".into(),
                    bssid: "02:00:00:00:00:14".into(),
                    ssid: "guest".into(),
                    op_class: 81,
                    channel: 11,
                    ftm_responder: false,
                },
            ],
        );
        // No floorplan placement at all: same-AP BSSes still must be reported.
        let n = desired_neighbors(
            &store,
            "a",
            &HashMap::new(),
            &HashMap::new(),
            crate::now_ms(),
        );
        let w2: Vec<&str> = n.get("w2").unwrap().iter().map(|e| e.bssid.as_str()).collect();
        assert_eq!(w2, vec!["02:00:00:00:00:12", "02:00:00:00:00:13"]);
        let w5: Vec<&str> = n.get("w5").unwrap().iter().map(|e| e.bssid.as_str()).collect();
        assert_eq!(w5, vec!["02:00:00:00:00:11", "02:00:00:00:00:13"]);
        let w6: Vec<&str> = n.get("w6").unwrap().iter().map(|e| e.bssid.as_str()).collect();
        assert_eq!(w6, vec!["02:00:00:00:00:11", "02:00:00:00:00:12"]);
        assert!(!n.contains_key("wg"), "no same-SSID neighbor for guest");
        // The reporting BSS never reports itself.
        for (iface, entries) in &n {
            let self_bssid = match iface.as_str() {
                "w2" => "02:00:00:00:00:11",
                "w5" => "02:00:00:00:00:12",
                "w6" => "02:00:00:00:00:13",
                other => panic!("unexpected iface {other}"),
            };
            assert!(entries.iter().all(|e| e.bssid != self_bssid));
        }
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
            ftm_responder: false,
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

    fn hex_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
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
            ftm_responder: false,
        };
        // 02..02 | info le32 | 128 | 36 | phy | wide-bw subelem
        let hex = neighbor_report_hex(&e);
        let bytes = hex_bytes(&hex);
        assert_eq!(&bytes[..6], &[0x02, 0, 0, 0, 0, 0x02]);
        // 5 GHz HE has ieee80211n=1 and ieee80211ac=1 in OpenWrt hostapd:
        // HT + VHT + HE bits, reachable/security/key/rm.
        let info = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        assert_eq!(info & 0x800, 0x800, "HT bit");
        assert_eq!(info & 0x1000, 0x1000, "VHT bit");
        assert_eq!(info & 0x4000, 0x4000, "HE bit");
        assert_eq!(info & 0x3, 0x3, "reachable");
        assert_eq!(bytes[10], 128);
        assert_eq!(bytes[11], 36);
        // VHT-enabled 5 GHz uses phy type VHT(9).
        assert_eq!(bytes[12], 9);
        // wide-bw subelement for HE80: id 6, len 3, width 2(80), ccfs 42
        assert_eq!(&bytes[13..], &[6, 3, 2, 42, 0]);
        assert_eq!(hex.len() % 2, 0);

        // 5 GHz channel 132 is the 80 MHz center of 132..144 (channel 138).
        let e132 = NeighborEntry { channel: 132, op_class: 128, mode: "ax".into(), htmode: "HE80".into(), ftm_responder: false, ..e.clone() };
        let b132 = hex_bytes(&neighbor_report_hex(&e132));
        assert_eq!(b132[16], 138, "80 MHz center channel for 132..144 must be 138");

        // 2.4 GHz HE: HT + HE (no VHT on 2.4 GHz), HT phy, 20 MHz wide-bw
        // subelement (width 0, center 0) as hostapd emits for its own BSS.
        let e24 = NeighborEntry { channel: 6, op_class: 81, mode: "ax".into(), htmode: "HE20".into(), ftm_responder: false, ..e.clone() };
        let b24 = hex_bytes(&neighbor_report_hex(&e24));
        assert_eq!(b24.len(), 18);
        assert_eq!(b24[12], 7);
        let i24 = u32::from_le_bytes([b24[6], b24[7], b24[8], b24[9]]);
        assert_eq!(i24 & 0x800, 0x800, "HT bit");
        assert_eq!(i24 & 0x1000, 0, "no VHT bit on 2.4 GHz");
        assert_eq!(i24 & 0x4000, 0x4000, "HE bit");
        assert_eq!(&b24[13..], &[6, 3, 0, 0, 0]);

        // 2.4 GHz 40 MHz center honours explicit HT40+/HT40- signs.
        let e24_40m = NeighborEntry {
            channel: 5, op_class: 83, mode: "n".into(), htmode: "HT40-".into(), ftm_responder: false, ..e.clone()
        };
        let b40m = hex_bytes(&neighbor_report_hex(&e24_40m));
        assert_eq!(&b40m[13..], &[6, 3, 1, 3, 0]);
        let e24_40p = NeighborEntry { htmode: "HT40+".into(), ftm_responder: false, ..e24_40m.clone() };
        let b40p = hex_bytes(&neighbor_report_hex(&e24_40p));
        assert_eq!(&b40p[13..], &[6, 3, 1, 7, 0]);

        // plain VHT gets phy 9 + VHT capability bit
        let vac = NeighborEntry { channel: 36, mode: "ac".into(), htmode: "VHT80".into(), ftm_responder: false, ..e.clone() };
        let bac = hex_bytes(&neighbor_report_hex(&vac));
        assert_eq!(bac[12], 9);
        let iac = u32::from_le_bytes([bac[6], bac[7], bac[8], bac[9]]);
        assert_eq!(iac & 0x1000, 0x1000);

        // BTM candidate entry carries the preference subelement (id 3,
        // len 1, pref) before the wide-BW subelement (§9.4.2.36 Table 9-173).
        let pref_hex = neighbor_report_hex_with_preference(&e, 255);
        let pref = hex_bytes(&pref_hex);
        assert_eq!(&pref[13..], &[3, 1, 255, 6, 3, 2, 42, 0]);
        assert_eq!(pref.len(), 21);
    }

    #[test]
    fn neighbor_report_6ghz_band_and_center_channels() {
        let base = NeighborEntry {
            bssid: "88:f3:d5:4f:32:64".into(),
            ssid: "net-6g".into(),
            op_class: 134,
            channel: 49,
            mode: "be".into(),
            htmode: "EHT160".into(),
            ftm_responder: false,
        };
        let bytes = hex_bytes(&neighbor_report_hex(&base));
        let info = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        assert_eq!(info & 0x800, 0, "6 GHz has no HT capability bit");
        assert_eq!(info & 0x1000, 0, "6 GHz has no VHT capability bit");
        assert_eq!(info & 0x4000, 0x4000, "HE bit");
        assert_eq!(info & (1 << 21), 1 << 21, "EHT bit");
        assert_eq!(bytes[10], 134);
        assert_eq!(bytes[11], 49);
        assert_eq!(bytes[12], 4, "6 GHz HE/EHT phy type is OFDM(4)");
        // 160 MHz block channels 33..61 has center channel 47.
        assert_eq!(&bytes[13..], &[6, 3, 3, 47, 0]);

        // HE160 (no EHT) on 6 GHz keeps HE only.
        let he160 = NeighborEntry { mode: "ax".into(), htmode: "HE160".into(), ftm_responder: false, ..base.clone() };
        let b = hex_bytes(&neighbor_report_hex(&he160));
        let i = u32::from_le_bytes([b[6], b[7], b[8], b[9]]);
        assert_eq!(i & 0x4000, 0x4000);
        assert_eq!(i & (1 << 21), 0);
        assert_eq!(&b[13..], &[6, 3, 3, 47, 0]);

        // 6 GHz channel 5 overlaps the 2.4 GHz channel range: band comes from
        // op_class (131), so it must not be classified as 2.4 GHz ERP.
        let ch5 = NeighborEntry {
            channel: 5,
            op_class: 131,
            mode: "ax".into(),
            htmode: "HE20".into(),
            ftm_responder: false, ..base.clone()
        };
        let b5 = hex_bytes(&neighbor_report_hex(&ch5));
        assert_eq!(b5[12], 4);
        let i5 = u32::from_le_bytes([b5[6], b5[7], b5[8], b5[9]]);
        assert_eq!(i5 & 0x800, 0);
        assert_eq!(i5 & 0x1000, 0);
        assert_eq!(&b5[13..], &[6, 3, 0, 0, 0]);

        // EHT20 on 6 GHz carries HE+EHT and no HT/VHT capability bits.
        let eht20 = NeighborEntry { mode: "be".into(), htmode: "EHT20".into(), ftm_responder: false, ..ch5 };
        let b20 = hex_bytes(&neighbor_report_hex(&eht20));
        assert_eq!(b20[12], 4);
        let i20 = u32::from_le_bytes([b20[6], b20[7], b20[8], b20[9]]);
        assert_eq!(i20 & 0x800, 0);
        assert_eq!(i20 & 0x1000, 0);
        assert_eq!(i20 & 0x4000, 0x4000);
        assert_eq!(i20 & (1 << 21), 1 << 21);
        assert_eq!(&b20[13..], &[6, 3, 0, 0, 0]);

        // 6 GHz 80 MHz block 49..61 center 55.
        let e80 = NeighborEntry { op_class: 133, channel: 49, mode: "be".into(), htmode: "EHT80".into(), ftm_responder: false, ..base };
        let b80 = hex_bytes(&neighbor_report_hex(&e80));
        assert_eq!(&b80[13..], &[6, 3, 2, 55, 0]);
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
            ftm_responder: false,
        }]);
        set_ap_bss(&store, "b", &[BssEntry {
            iface: "wlan1".into(),
            bssid: "02:00:00:00:00:02".into(),
            ssid: "net".into(),
            op_class: 128,
            channel: 100,
            ftm_responder: false,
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

    #[test]
    fn ftm_responder_sets_neighbor_bit_and_filters_range_responders() {
        let store = StateStore::new("t");
        set_ap_bss(&store, "a", &[BssEntry {
            iface: "w6v5".into(), bssid: "02:00:00:00:00:01".into(), ssid: "net".into(),
            op_class: 134, channel: 5, ftm_responder: true,
        }]);
        set_ap_bss(&store, "b", &[BssEntry {
            iface: "w6v5".into(), bssid: "02:00:00:00:00:02".into(), ssid: "net".into(),
            op_class: 134, channel: 5, ftm_responder: true,
        }]);
        set_ap_bss(&store, "c", &[BssEntry {
            iface: "w6v5".into(), bssid: "02:00:00:00:00:03".into(), ssid: "net".into(),
            op_class: 134, channel: 5, ftm_responder: false,
        }]);
        let mut pos = HashMap::new();
        pos.insert("a".into(), ("0".into(), 0.0, 0.0));
        pos.insert("b".into(), ("0".into(), 1.0, 0.0));
        pos.insert("c".into(), ("0".into(), 2.0, 0.0));
        let z = HashMap::new();
        let now = crate::now_ms();
        let responders = range_responders_for(&store, "a", "w6v5", &pos, &z, now);
        assert_eq!(responders, vec!["02:00:00:00:00:01", "02:00:00:00:00:02"]);
        let e = NeighborEntry {
            bssid: "02:00:00:00:00:02".into(), ssid: "net".into(), op_class: 134,
            channel: 5, mode: "be".into(), htmode: "EHT160".into(), ftm_responder: true,
        };
        let bytes = neighbor_report_hex(&e);
        let b: Vec<u8> = (0..bytes.len()).step_by(2)
            .map(|i| u8::from_str_radix(&bytes[i..i + 2], 16).unwrap()).collect();
        let info = u32::from_le_bytes([b[6], b[7], b[8], b[9]]);
        assert_eq!(info & (1 << 13), 1 << 13, "FTM bit 13 set: {info:#x}");
    }
}

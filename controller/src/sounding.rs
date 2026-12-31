//! Active AP-to-AP CSI sounding plan.
//!
//! Each AP radio that participates in floor verification gets one
//! deterministic sounding station interface (802.11 client vif) associated
//! to the next AP radio in a cycle. The peer AP can then transmit `QoS Data`
//! frames from its BSSID to that associated station, giving every other AP
//! on the same channel real over-the-air 802.11 `QoS Data` frames to measure
//! with `mt76 CSI` (IEEE 802.11-2020 §9.2.4.1.3 / §9.2.4.5, type Data subtype
//! `QoS Data`). The cycle gives every radio an associated sounding station
//! without requiring real clients.

use std::collections::{BTreeMap, HashMap};

type RadioKey = (String, u32, u32);
type SoundingCandidate = (BssEntry, String, String, bool);

use crate::neighbor::{self, BssEntry};

/// One AP radio's active sounding configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoundingLink {
    pub ap: String,
    pub band: String,
    pub op_class: u32,
    pub channel: u32,
    pub frequency_mhz: u32,
    /// Local AP BSS interface used to transmit downlink `QoS Data` frames.
    pub ifname: String,
    /// Local AP BSSID (transmitter address of the sounding frames).
    pub local_bssid: String,
    /// Peer AP BSSID the local sounding station associates to.
    pub peer_ap: String,
    pub peer_bssid: String,
    pub ssid: String,
    pub key: String,
    /// Deterministic MAC of this AP radio's sounding station.
    pub sta_mac: String,
    /// Deterministic MAC of the peer sounding station associated to this
    /// AP's local BSS (downlink transmit destination).
    pub target_sta_mac: String,
}

/// Convert an operating class + channel number to the 20 MHz channel centre
/// frequency in MHz. Returns `None` for invalid channel numbers.
#[must_use]
pub fn channel_frequency_mhz(op_class: u32, channel: u32) -> Option<u32> {
    match neighbor::op_class_band(op_class) {
        "2g" => match channel {
            1..=13 => Some(2407 + 5 * channel),
            14 => Some(2484),
            _ => None,
        },
        "5g" => (32..=177).contains(&channel).then_some(5000 + 5 * channel),
        "6g" => (1..=233).contains(&channel).then_some(5950 + 5 * channel),
        _ => None,
    }
}

/// Deterministic locally administered unicast MAC for a sounding station on
/// `sta_ap` associated to `peer_ap` on a radio. The `02:57:54` prefix is
/// reserved for sounding stations so logs and station dumps can identify
/// them.
#[must_use]
pub fn sounding_sta_mac(
    sta_ap: &str,
    peer_ap: &str,
    op_class: u32,
    channel: u32,
) -> String {
    let key = format!("{sta_ap}|{peer_ap}|{op_class}|{channel}");
    let mut h: u64 = 1_469_598_103_934_665_603;
    for b in key.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(1_099_511_628_211);
    }
    let b0 = (h & 0xff) as u8;
    let b1 = ((h >> 8) & 0xff) as u8;
    let b2 = ((h >> 16) & 0xff) as u8;
    format!("02:57:54:{b0:02x}:{b1:02x}:{b2:02x}")
}

fn psk_profiles(
    store: &crate::StateStore,
    ap: &str,
    at: u64,
) -> HashMap<String, (String, String, bool)> {
    let mut out = HashMap::new();
    for (field, v) in store.ap_user_fields(ap, "profile:", at) {
        let Some(iface) = field.strip_prefix("profile:") else { continue };
        let ssid = v.get("ssid").and_then(serde_json::Value::as_str).unwrap_or("");
        let key = v.get("key").and_then(serde_json::Value::as_str).unwrap_or("");
        let enc = v.get("encryption").and_then(serde_json::Value::as_str).unwrap_or("");
        let controller_handshake = v
            .get("controller_handshake")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let netdev = v
            .get("ifname")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(iface);
        if !ssid.is_empty() && !key.is_empty() && crate::encryption::is_psk(enc) {
            out.insert(
                netdev.to_string(),
                (ssid.to_string(), key.to_string(), controller_handshake),
            );
        }
    }
    out
}

/// Build the active sounding links for all placed AP radios on a floor.
/// Radios without a WPA2-PSK BSS, or radios without at least one peer on
/// the same op-class/channel, are omitted.
#[must_use]
pub fn floor_sounding_links(
    store: &crate::StateStore,
    floor: &str,
    at: u64,
) -> Vec<SoundingLink> {
    let placements = crate::ui::ap_placements_snapshot(store, at);
    let all_bss = neighbor::all_ap_bss(store, at);
    let mut profile_cache: HashMap<String, HashMap<String, (String, String, bool)>> =
        HashMap::new();
    // (floor, op_class, channel) -> (ap -> chosen PSK BSS)
    let mut radios: BTreeMap<RadioKey, BTreeMap<String, SoundingCandidate>> =
        BTreeMap::new();
    for (ap, bsses) in &all_bss {
        let Some((fl, _)) = placements.get(ap) else { continue };
        if fl != floor {
            continue;
        }
        let profiles = profile_cache
            .entry(ap.clone())
            .or_insert_with(|| psk_profiles(store, ap, at));
        for b in bsses {
            if b.bssid.is_empty() || b.channel == 0 || b.op_class == 0 {
                continue;
            }
            let Some((ssid, key, controller_handshake)) = profiles.get(&b.iface) else {
                continue;
            };
            let slot = radios
                .entry((fl.clone(), b.op_class, b.channel))
                .or_default()
                .entry(ap.clone());
            let candidate = (b.clone(), ssid.clone(), key.clone(), *controller_handshake);
            slot.and_modify(|cur| {
                let better = (!candidate.3 && cur.3) ||
                    (candidate.3 == cur.3 &&
                        candidate.0.bssid.to_ascii_lowercase() <
                            cur.0.bssid.to_ascii_lowercase());
                if better {
                    *cur = candidate.clone();
                }
            })
            .or_insert(candidate);
        }
    }
    let mut links = Vec::new();
    for ((_, op_class, channel), group) in radios {
        let Some(frequency_mhz) = channel_frequency_mhz(op_class, channel) else { continue };
        let members: Vec<(&String, &SoundingCandidate)> = group.iter().collect();
        if members.len() < 2 {
            continue;
        }
        for (idx, (ap, (local, _, _, _))) in members.iter().enumerate() {
            let prev_ap = members[(idx + members.len() - 1) % members.len()].0;
            // One sounding station per peer AP on this radio. Every peer
            // BSSID then exists in this AP's firmware station table (so mt76
            // emits CSI for frames transmitted by that peer), and every peer
            // AP's station table contains this AP's BSSID.
            for (peer_idx, (peer_ap, (peer, peer_ssid, peer_key, _))) in
                members.iter().enumerate()
            {
                if peer_idx == idx {
                    continue;
                }
                links.push(SoundingLink {
                    ap: (*ap).clone(),
                    band: neighbor::op_class_band(op_class).to_string(),
                    op_class,
                    channel,
                    frequency_mhz,
                    ifname: local.iface.clone(),
                    local_bssid: local.bssid.to_ascii_lowercase(),
                    peer_ap: (*peer_ap).clone(),
                    peer_bssid: peer.bssid.to_ascii_lowercase(),
                    ssid: peer_ssid.clone(),
                    key: peer_key.clone(),
                    sta_mac: sounding_sta_mac(ap, peer_ap, op_class, channel),
                    target_sta_mac: sounding_sta_mac(prev_ap, ap, op_class, channel),
                });
            }
        }
    }
    links.sort_by(|a, b| {
        a.ap
            .cmp(&b.ap)
            .then_with(|| a.op_class.cmp(&b.op_class))
            .then_with(|| a.channel.cmp(&b.channel))
            .then_with(|| a.peer_ap.cmp(&b.peer_ap))
    });
    links
}

/// Sounding links for one AP.
#[must_use]
pub fn ap_sounding_links(store: &crate::StateStore, ap: &str, at: u64) -> Vec<SoundingLink> {
    let Some((floor, _)) = crate::ui::ap_placements_snapshot(store, at).get(ap).cloned() else {
        return Vec::new();
    };
    let mut links: Vec<SoundingLink> = floor_sounding_links(store, &floor, at)
        .into_iter()
        .filter(|l| l.ap == ap)
        .collect();
    links.truncate(16);
    links
}

/// Representative BSSID per AP radio for floor verification. When a
/// sounding link exists, its local BSSID is used so the verify target is
/// the BSSID that actually transmits active sounding frames.
#[must_use]
pub fn verify_representative_bssids(
    store: &crate::StateStore,
    floor: &str,
    at: u64,
) -> HashMap<(String, u32, u32), String> {
    let placements = crate::ui::ap_placements_snapshot(store, at);
    let mut radios: HashMap<(String, u32, u32), String> = HashMap::new();
    for (ap, bsses) in neighbor::all_ap_bss(store, at) {
        if placements.get(&ap).is_none_or(|(fl, _)| fl != floor) {
            continue;
        }
        for b in bsses {
            if b.bssid.is_empty() || b.channel == 0 || b.op_class == 0 {
                continue;
            }
            let key = (ap.clone(), b.op_class, b.channel);
            let bssid = b.bssid.to_ascii_lowercase();
            radios
                .entry(key)
                .and_modify(|cur| {
                    if bssid < *cur {
                        cur.clone_from(&bssid);
                    }
                })
                .or_insert(bssid);
        }
    }
    for link in floor_sounding_links(store, floor, at) {
        radios.insert(
            (link.ap, link.op_class, link.channel),
            link.local_bssid,
        );
    }
    radios
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StateKey;

    #[test]
    fn channel_frequencies_cover_all_bands() {
        assert_eq!(channel_frequency_mhz(81, 1), Some(2412));
        assert_eq!(channel_frequency_mhz(81, 14), Some(2484));
        assert_eq!(channel_frequency_mhz(115, 36), Some(5180));
        assert_eq!(channel_frequency_mhz(131, 5), Some(5975));
        assert_eq!(channel_frequency_mhz(81, 0), None);
        assert_eq!(channel_frequency_mhz(115, 20), None);
    }

    #[test]
    fn sounding_sta_mac_is_deterministic_and_distinct() {
        let a = sounding_sta_mac("ap1", "ap2", 115, 36);
        assert_eq!(a, sounding_sta_mac("ap1", "ap2", 115, 36));
        assert!(a.starts_with("02:57:54:"));
        assert_ne!(a, sounding_sta_mac("ap2", "ap1", 115, 36));
        assert_ne!(a, sounding_sta_mac("ap1", "ap3", 115, 36));
        assert_ne!(a, sounding_sta_mac("ap1", "ap2", 81, 1));
    }

    fn seed_radio(store: &crate::StateStore, ap: &str, iface: &str, bssid: &str, ssid: &str, key: &str) {
        store.set_local(
            StateKey::UserField { client: format!("ap:{ap}"), field: format!("profile:{iface}") },
            serde_json::json!({"ifname": iface, "ssid": ssid, "encryption": "wpa2-psk", "key": key}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: format!("ap:{ap}"), field: "bss".into() },
            serde_json::json!({ iface: { "bssid": bssid, "ssid": ssid, "op_class": 115, "channel": 36 } }),
            None,
        );
        store.set_local(
            StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
            serde_json::json!({"floor": "0", "position": "1000,1000"}),
            None,
        );
    }

    #[test]
    fn floor_sounding_links_form_bidirectional_cycle() {
        let store = crate::StateStore::new("sounding-cycle");
        seed_radio(&store, "a", "w5a", "02:00:00:00:00:01", "lab", "secret");
        seed_radio(&store, "b", "w5b", "02:00:00:00:00:02", "lab", "secret");
        let now = crate::now_ms();
        let links = floor_sounding_links(&store, "0", now);
        assert_eq!(links.len(), 2);
        let a = links.iter().find(|l| l.ap == "a").unwrap();
        let b = links.iter().find(|l| l.ap == "b").unwrap();
        assert_eq!(a.peer_bssid, "02:00:00:00:00:02");
        assert_eq!(b.peer_bssid, "02:00:00:00:00:01");
        assert_eq!(a.target_sta_mac, b.sta_mac);
        assert_eq!(b.target_sta_mac, a.sta_mac);
        assert_eq!(a.local_bssid, "02:00:00:00:00:01");
        assert_eq!(a.frequency_mhz, 5180);
        let reps = verify_representative_bssids(&store, "0", now);
        assert_eq!(reps.get(&("a".into(), 115, 36)).map(String::as_str), Some("02:00:00:00:00:01"));
    }

    #[test]
    fn sounding_profile_lookup_uses_netdev_ifname_not_uci_suffix() {
        let store = crate::StateStore::new("sounding-netdev");
        store.set_local(
            StateKey::UserField { client: "ap:a".into(), field: "profile:wavetail_5g_102".into() },
            serde_json::json!({
                "ifname": "w5v102", "ifaces": "wavetail_5g_102",
                "ssid": "lab", "encryption": "wpa2-psk", "key": "secret"
            }),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:a".into(), field: "bss".into() },
            serde_json::json!({
                "w5v102": {"bssid": "02:00:00:00:00:01", "ssid": "lab",
                           "op_class": 115, "channel": 36}
            }),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:a".into(), field: "fleet".into() },
            serde_json::json!({"floor": "0", "position": "1000,1000"}),
            None,
        );
        seed_radio(&store, "b", "w5b", "02:00:00:00:00:02", "lab", "secret");
        let links = floor_sounding_links(&store, "0", crate::now_ms());
        let a = links.iter().find(|l| l.ap == "a").expect("a sounding link");
        assert_eq!(a.ifname, "w5v102");
        assert_eq!(a.local_bssid, "02:00:00:00:00:01");
    }

    #[test]
    fn floor_sounding_links_full_mesh_per_radio() {
        let store = crate::StateStore::new("sounding-mesh");
        seed_radio(&store, "a", "w5a", "02:00:00:00:00:01", "lab", "secret");
        seed_radio(&store, "b", "w5b", "02:00:00:00:00:02", "lab", "secret");
        seed_radio(&store, "c", "w5c", "02:00:00:00:00:03", "lab", "secret");
        let links = floor_sounding_links(&store, "0", crate::now_ms());
        assert_eq!(links.len(), 6, "3 APs x 2 peers on one radio");
        let a_links: Vec<_> = links.iter().filter(|l| l.ap == "a").collect();
        assert_eq!(a_links.len(), 2);
        assert!(a_links.iter().all(|l| l.local_bssid == "02:00:00:00:00:01"));
        assert!(a_links.iter().any(|l| l.peer_ap == "b"));
        assert!(a_links.iter().any(|l| l.peer_ap == "c"));
        assert_ne!(a_links[0].sta_mac, a_links[1].sta_mac);
        // Every link's downlink target is a sounding station associated to
        // its local BSS (here the predecessor in sorted AP order).
        assert!(a_links.iter().all(|l| l.target_sta_mac == sounding_sta_mac("c", "a", 115, 36)));
    }

    #[test]
    fn verify_representative_bssids_prefers_sounding_bssid() {
        let store = crate::StateStore::new("sounding-rep");
        seed_radio(&store, "a", "w5a", "02:00:00:00:00:01", "lab", "secret");
        seed_radio(&store, "b", "w5b", "02:00:00:00:00:02", "lab", "secret");
        // Add a lexicographically smaller BSS on a with no PSK profile; the
        // sounding plan must still choose the PSK BSSID and verify must
        // target that transmitting BSSID.
        store.set_local(
            StateKey::UserField { client: "ap:a".into(), field: "bss".into() },
            serde_json::json!({
                "w5a": {"bssid": "02:00:00:00:00:01", "ssid": "lab", "op_class": 115, "channel": 36},
                "w5a_eap": {"bssid": "02:00:00:00:00:00", "ssid": "corp", "op_class": 115, "channel": 36}
            }),
            None,
        );
        let reps = verify_representative_bssids(&store, "0", crate::now_ms());
        assert_eq!(reps.get(&("a".into(), 115, 36)).map(String::as_str), Some("02:00:00:00:00:01"));
    }
}

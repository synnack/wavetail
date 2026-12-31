//! 802.11r Fast BSS Transition coordination.
//!
//! The controller is the key distributor for FT: it pre-installs per-target
//! PMKSA entries on all same-SSID neighbor BSSes (and serves on-demand
//! lookups) so hostapd can derive PMK-R1 locally from the controller-provided
//! PMKSA. No AP-side RRB peer lists or RRB keys are configured.
//!
//! The controller supplies each AP with:
//! - a consistent mobility domain per SSID,
//! - an R0KH-ID (`nas_identifier`) per BSS (shared for controller-handshake
//!   BSSes, per-BSS otherwise),
//! - the L2 interface (`ft_iface`, the overlay bridge) hostapd uses for its
//!   (passive) FT RRB socket.
//!
//! Neighbor sets are recomputed from the floorplan (and the same-AP other
//! radios) on every association and whenever an AP reports its BSS MAC map.
//!
//! Protocol references: 802.11-2020 §9.4.2.46 (Mobility Domain element),
//! §12.7.1.6 (FT key hierarchy), §13.4 (FT initial mobility domain
//! association), and §9.4.2.47 (FTE) for the R0KH/R1KH identifiers.

use crate::splitmac::parse_mac;
use crate::{StateKey, StateStore};
use ring::digest;
use std::collections::HashMap;
use std::sync::Arc;

const FLOOR_HEIGHT_M: f64 = 3.6;
const SAME_FLOOR_MAX_Z_DELTA_M: f64 = 1.0;
const ADJACENT_FLOOR_MAX_Z_DELTA_M: f64 = 4.5;
const SAME_FLOOR_MAX_XY_M: f64 = 20.0;
const ADJACENT_FLOOR_MAX_XY_M: f64 = 10.0;
const FT_PEER_CACHE_TTL_MS: u64 = 23 * 3600 * 1000;
const R0KH_ID_MAX_LEN: usize = 48;
const FT_R0KH_PREFIX: &str = "wavetail-";
const FT_IFACE_LOCAL: &str = "br-lan";
const FT_IFACE_OVERLAY: &str = "br100";
const FT_PEER_FIELDS: [&str; 3] = ["mobility_domain", "r0kh_id", "ft_iface"];

fn hex_encode(b: &[u8]) -> String {
    crate::dp_protocol::hex_encode(b)
}

/// Mobility domain: deterministic 2-byte ID shared by every AP serving the
/// same SSID (802.11-2020 §9.4.2.46 Mobility Domain element MDID).
#[must_use] pub fn mobility_domain(ssid: &str) -> [u8; 2] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"wavetail-ft-mdid:");
    ctx.update(ssid.as_bytes());
    let d = ctx.finish();
    [d.as_ref()[0], d.as_ref()[1]]
}

#[must_use] pub fn mobility_domain_hex(ssid: &str) -> String {
    hex_encode(&mobility_domain(ssid))
}

/// Shared R0KH-ID for controller-handshake FT BSSes of one SSID
/// (802.11-2020 §12.7.1.6.3 R0KH-ID input to the PMK-R0 KDF). Hostapd
/// derives PMK-R0 from the `XXKey` and this ID on each target BSS, so no
/// neighbor AP key preprovisioning or RRB exchange is needed.
#[must_use] pub fn controller_handshake_r0kh_id(ssid: &str) -> String {
    format!("{FT_R0KH_PREFIX}{}", mobility_domain_hex(ssid))
}

/// R0KH-ID (`nas_identifier`) for one BSS. Must be 1..=48 octets and unique
/// per BSS (hostapd's recommendation; 802.11-2020 §12.7.1.6.3).
#[must_use] pub fn r0kh_id(ap_cn: &str, iface: &str) -> String {
    let mut s = format!("{ap_cn}-{iface}");
    if s.len() > R0KH_ID_MAX_LEN {
        s.truncate(R0KH_ID_MAX_LEN);
    }
    s
}

fn ft_iface_for_tunnel_mode(tunnel_mode: &str) -> &'static str {
    if tunnel_mode == "local-breakout" {
        FT_IFACE_LOCAL
    } else {
        FT_IFACE_OVERLAY
    }
}

pub(crate) type ProfileTargets = Vec<(String, String, [u8; 6], ProfileInfo)>;
pub(crate) type ProfileTargetResult = (Arc<ProfileInfo>, Arc<ProfileTargets>);

#[derive(Clone, Debug)]
pub(crate) struct ProfileInfo {
    pub ssid: String,
    pub profile_name: String,
    pub tunnel_mode: String,
    pub encryption: String,
    pub key: String,
    pub radius_server: String,
    pub radius_secret: String,
    pub radius_port: Option<u16>,
    pub radius_transport: String,
    pub radius_ca: String,
    pub radius_cert: String,
    pub radius_key: String,
    pub radius_server_name: Option<String>,
    pub ft: bool,
    pub okc: bool,
    pub controller_handshake: bool,
    /// Effective mobility domain hex: explicit `mobility-domain` on the
    /// profile if set, else the SSID-derived default.
    pub md_hex: String,
    /// Cached dynamic/static VLAN policy from the same profile JSON.
    pub dynamic_vlan: Option<crate::fleet::DynamicVlanPolicy>,
}

impl ProfileInfo {
    /// Split-MAC is derived from the tunnel mode, not stored as a profile
    /// field: gre-raw-crypted hands all 802.11 crypto to the controller.
    #[must_use]
    pub fn is_splitmac(&self) -> bool {
        self.tunnel_mode == "gre-raw-crypted"
    }
}

/// Controller-handshake BSSes whose AP still does 802.11 crypto need the
/// agent to relay EAP/EAPOL frames and install the controller-derived PTK.
#[must_use]
pub(crate) fn is_agent_relayed(profile: &ProfileInfo) -> bool {
    profile.controller_handshake && !profile.is_splitmac() && !profile.tunnel_mode.is_empty()
}

fn profile_from_value(v: &serde_json::Value) -> Option<ProfileInfo> {
    let ssid = v.get("ssid")?.as_str()?.to_string();
    Some(ProfileInfo {
        ssid,
        profile_name: v
            .get("profile_name")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        tunnel_mode: v
            .get("tunnel_mode")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        encryption: v
            .get("encryption")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        key: v
            .get("key")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        radius_server: v
            .get("radius_server")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        radius_secret: v
            .get("radius_secret")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        radius_port: v.get("radius_port").and_then(serde_json::Value::as_u64).map(|p| p as u16),
        radius_transport: v
            .get("radius_transport")
            .and_then(|x| x.as_str())
            .unwrap_or("udp")
            .to_string(),
        radius_ca: v.get("radius_ca").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        radius_cert: v.get("radius_cert").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        radius_key: v.get("radius_key").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        radius_server_name: v.get("radius_server_name").and_then(|x| x.as_str()).map(String::from),
        ft: v.get("ft").and_then(serde_json::Value::as_bool).unwrap_or(false),
        okc: v.get("okc").and_then(serde_json::Value::as_bool).unwrap_or(false),
        controller_handshake: v
            .get("controller_handshake")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        md_hex: v
            .get("mobility_domain")
            .and_then(|x| x.as_str())
            .map_or_else(
                || mobility_domain_hex(v.get("ssid").and_then(|x| x.as_str()).unwrap_or("")),
                std::string::ToString::to_string,
            ),
        dynamic_vlan: crate::fleet::profile_dynamic_vlan_policy(v),
    })
}

pub(crate) fn profile_for(store: &StateStore, ap_cn: &str, iface: &str, at: u64) -> Option<Arc<ProfileInfo>> {
    let seq = store.config_mutation_seq();
    if let Ok(guard) = store.ft_profile_cache.lock() {
        if let Some((s, map)) = guard.as_ref() {
            if *s == seq {
                if let Some(v) = map.get(ap_cn).and_then(|m| m.get(iface)) {
                    return v.clone();
                }
            }
        }
    }
    let value = find_profile(store, ap_cn, iface, at).map(Arc::new);
    if let Ok(mut guard) = store.ft_profile_cache.lock() {
        if guard.as_ref().is_none_or(|(s, _)| *s != seq) {
            *guard = Some((seq, std::collections::HashMap::new()));
        }
        if let Some((_, map)) = guard.as_mut() {
            map.entry(ap_cn.to_string())
                .or_default()
                .insert(iface.to_string(), value.clone());
        }
    }
    value
}

fn find_profile(store: &StateStore, ap_cn: &str, iface: &str, at: u64) -> Option<ProfileInfo> {
    if let Some(value) = store.ap_profile_by_iface(ap_cn, iface, at) {
        return profile_from_value(&value);
    }
    // Match ptk::find_ap_profile_details: phyN-apM falls back to
    // default_radioN, then to any profile whose ifname/ifaces matches.
    let want = iface
        .strip_prefix("phy")
        .and_then(|rest| rest.split('-').next())
        .map(|n| format!("default_radio{n}"));
    if let Some(want) = want {
        if let Some(value) = store.ap_profile_by_iface(ap_cn, &want, at) {
            return profile_from_value(&value);
        }
    }
    for (_field, value) in store.ap_user_fields(ap_cn, "profile:", at) {
        let matches = value.get("ifname").and_then(|v| v.as_str()) == Some(iface)
            || value.get("ifaces").and_then(|v| v.as_str()) == Some(iface);
        if matches {
            if let Some(p) = profile_from_value(&value) {
                return Some(p);
            }
        }
    }
    None
}

fn profiles_for_ap(store: &StateStore, ap_cn: &str, at: u64) -> Vec<(String, ProfileInfo)> {
    let mut out = Vec::new();
    for (_field, value) in store.ap_user_fields(ap_cn, "profile:", at) {
        let Some(iface) = value.get("ifname").and_then(|v| v.as_str()) else {
            continue;
        };
        if let Some(p) = profile_from_value(&value) {
            out.push((iface.to_string(), p));
        }
    }
    out
}

fn bss_map_for_ap(store: &StateStore, ap_cn: &str, at: u64) -> HashMap<String, [u8; 6]> {
    let mut out = HashMap::new();
    let key = StateKey::UserField {
        client: format!("ap:{ap_cn}"),
        field: "bss_map".into(),
    };
    if let Some(v) = store.get(&key, at) {
        if let Some(obj) = v.as_object() {
            for (ifname, mac) in obj {
                if let Some(m) = mac.as_str().and_then(parse_mac) {
                    out.insert(ifname.clone(), m);
                }
            }
        }
    }
    out
}

/// BSSID for an AP interface, from the agent-reported BSS MAC map or the
/// controller-handshake registry.
pub(crate) fn bssid_for(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    at: u64,
) -> Option<[u8; 6]> {
    if let Some(mac) = store.ap_field_str_in_map(ap_cn, "bss_map", iface, at) {
        if let Some(b) = parse_mac(&mac) {
            return Some(b);
        }
    }
    store
        .ap_field_str_in_map(ap_cn, "keyed_bss", iface, at)
        .and_then(|m| parse_mac(&m))
}

fn same_profile(a: &ProfileInfo, b: &ProfileInfo) -> bool {
    if !a.profile_name.is_empty() && !b.profile_name.is_empty() {
        a.profile_name == b.profile_name
    } else {
        a.ssid == b.ssid
    }
}

fn floor_number(fp: &crate::rf::Floorplan) -> f64 {
    if let Ok(n) = fp.floor.trim().parse::<f64>() { return n; }
    let digits: String = fp
        .floor
        .chars()
        .rev()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    digits.parse().unwrap_or(0.0)
}

/// Load AP positions from floorplan placements, with fleet floor/position as
/// fallback (same rule as the RF/UI planner).
fn ap_positions(store: &StateStore, at: u64) -> HashMap<String, (String, f64, f64, f64)> {
    let floors = crate::rf::load_floorplans(store, at);
    let floor_z: HashMap<String, f64> = floors
        .iter()
        .map(|f| (f.floor.clone(), floor_number(f) * FLOOR_HEIGHT_M))
        .collect();
    let mut out = HashMap::new();
    for fp in &floors {
        let z = floor_z.get(&fp.floor).copied().unwrap_or(0.0);
        for p in &fp.ap_placements {
            out.insert(p.ap.clone(), (fp.floor.clone(), p.x, p.y, z));
        }
    }
    for ap in store.ap_names() {
        if out.contains_key(&ap) {
            continue;
        }
        let Some(value) = store.get(
            &StateKey::UserField {
                client: format!("ap:{ap}"),
                field: "fleet".into(),
            },
            at,
        ) else {
            continue;
        };
        let floor = value.get("floor").and_then(|v| v.as_str()).unwrap_or("");
        if floor.is_empty() {
            continue;
        }
        let pos = value.get("position").and_then(|v| v.as_str()).unwrap_or("");
        let parts: Vec<&str> = pos
            .split([',', ' '])
            .filter(|s| !s.is_empty())
            .collect();
        if parts.len() < 2 {
            continue;
        }
        let (Ok(x), Ok(y)) = (parts[0].parse::<f64>(), parts[1].parse::<f64>()) else {
            continue;
        };
        let (x, y) = (x / 1000.0, y / 1000.0);
        let z = floor_z
            .get(floor)
            .copied()
            .unwrap_or_else(|| floor.parse::<f64>().unwrap_or(0.0) * FLOOR_HEIGHT_M);
        out.insert(ap, (floor.to_string(), x, y, z));
    }
    out
}

fn are_neighbors(a: &(String, f64, f64, f64), b: &(String, f64, f64, f64)) -> bool {
    let dx = a.1 - b.1;
    let dy = a.2 - b.2;
    let dxy = (dx * dx + dy * dy).sqrt();
    let dz = (a.3 - b.3).abs();
    if dz < SAME_FLOOR_MAX_Z_DELTA_M {
        dxy <= SAME_FLOOR_MAX_XY_M
    } else if dz <= ADJACENT_FLOOR_MAX_Z_DELTA_M {
        dxy <= ADJACENT_FLOOR_MAX_XY_M
    } else {
        false
    }
}

/// Cached floorplan AP positions for neighbor computation.
pub(crate) struct TopologyCache {
    seq: u64,
    computed_at: u64,
    valid_until: Option<u64>,
    positions: HashMap<String, (String, f64, f64, f64)>,
}

fn neighbors_from_positions(
    pos: &HashMap<String, (String, f64, f64, f64)>,
    ap_cn: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(anchor) = pos.get(ap_cn) {
        for (name, p) in pos {
            if name == ap_cn {
                continue;
            }
            if are_neighbors(anchor, p) {
                out.push(name.clone());
            }
        }
    }
    out.sort();
    out
}

/// Floorplan neighbors of an AP (excluding itself), matching the RF planner's
/// neighbor rule (same floor <=20 m, adjacent floor <=10 m).
pub fn neighbor_aps(store: &StateStore, ap_cn: &str, at: u64) -> Vec<String> {
    let seq = store.config_mutation_seq();
    if let Ok(guard) = store.topology_cache.lock() {
        if let Some(c) = guard.as_ref() {
            if c.seq == seq
                && at >= c.computed_at
                && c.valid_until.is_none_or(|v| at < v)
            {
                return neighbors_from_positions(&c.positions, ap_cn);
            }
        }
    }
    let pos = ap_positions(store, at);
    let valid_until = store.topology_min_expiry(at);
    let out = neighbors_from_positions(&pos, ap_cn);
    if let Ok(mut guard) = store.topology_cache.lock() {
        if store.config_mutation_seq() == seq {
            *guard = Some(TopologyCache {
                seq,
                computed_at: at,
                valid_until,
                positions: pos,
            });
        }
    }
    out
}

type TargetCache = Option<(
    u64,
    std::collections::HashMap<String, std::collections::HashMap<String, Option<Arc<ProfileTargetResult>>>>,
)>;

enum CachedTarget {
    Negative,
    Hit(Arc<ProfileTargetResult>),
}

fn target_cache_get(
    cache: &std::sync::Mutex<TargetCache>,
    seq: u64,
    ap: &str,
    iface: &str,
) -> Option<CachedTarget> {
    let guard = cache.lock().ok()?;
    let (s, map) = guard.as_ref()?;
    if *s != seq {
        return None;
    }
    Some(match map.get(ap)?.get(iface)?.clone() {
        Some(r) => CachedTarget::Hit(r),
        None => CachedTarget::Negative,
    })
}

fn target_cache_put(
    cache: &std::sync::Mutex<TargetCache>,
    seq: u64,
    ap: &str,
    iface: &str,
    value: Option<&Arc<ProfileTargetResult>>,
) {
    let Ok(mut guard) = cache.lock() else { return };
    if guard.as_ref().is_none_or(|(s, _)| *s != seq) {
        *guard = Some((seq, std::collections::HashMap::new()));
    }
    if let Some((_, map)) = guard.as_mut() {
        map.entry(ap.to_string())
            .or_default()
            .insert(iface.to_string(), value.cloned());
    }
}

/// Resolve the anchor profile and same-SSID target BSSes (floorplan neighbors
/// plus other radios on the same AP) for OKC PMKSA distribution.
pub(crate) fn okc_targets(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    at: u64,
) -> Option<ProfileTargetResult> {
    let seq = store.config_mutation_seq();
    if let Some(hit) = target_cache_get(&store.okc_target_cache, seq, ap_cn, iface) {
        return match hit {
            CachedTarget::Negative => None,
            CachedTarget::Hit(r) => Some((r.0.clone(), r.1.clone())),
        };
    }
    let result = (|| {
        let profile = Arc::new(find_profile(store, ap_cn, iface, at)?);
        if !profile.okc || profile.controller_handshake {
            return None;
        }
        let neighbors = neighbor_aps(store, ap_cn, at);
        let neighbor_set: std::collections::HashSet<&str> =
            neighbors.iter().map(std::string::String::as_str).collect();
        let all_aps = store.ap_names();
        let mut targets = Vec::new();
        for peer_ap in all_aps {
            if peer_ap != ap_cn && !neighbor_set.contains(peer_ap.as_str()) {
                continue;
            }
            let map = bss_map_for_ap(store, &peer_ap, at);
            for (peer_iface, peer_prof) in profiles_for_ap(store, &peer_ap, at) {
                if !peer_prof.okc || peer_prof.controller_handshake
                    || peer_prof.is_splitmac() || !same_profile(&profile, &peer_prof) {
                    continue;
                }
                if peer_ap == ap_cn && peer_iface == iface {
                    continue;
                }
                let Some(bssid) = map.get(&peer_iface).copied() else {
                    continue;
                };
                targets.push((peer_ap.clone(), peer_iface, bssid, peer_prof));
            }
        }
        Some((profile, Arc::new(targets)))
    })();
    let cached = result.as_ref().map(|(p, t)| Arc::new((p.clone(), t.clone())));
    target_cache_put(&store.okc_target_cache, seq, ap_cn, iface, cached.as_ref());
    result
}

/// All FT-capable BSSes in the same SSID/profile as the anchor. Used to
/// preload the controller-held XXKey/PMKSA into hostapd so a target AP can
/// derive PMK-R1 locally without RRB peers.
pub(crate) fn ft_targets(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    at: u64,
) -> Option<ProfileTargetResult> {
    let seq = store.config_mutation_seq();
    if let Some(hit) = target_cache_get(&store.keyed_target_cache, seq, ap_cn, iface) {
        return match hit {
            CachedTarget::Negative => None,
            CachedTarget::Hit(r) => Some((r.0.clone(), r.1.clone())),
        };
    }
    let result = (|| {
        let profile = Arc::new(find_profile(store, ap_cn, iface, at)?);
        if !profile.ft {
            return None;
        }
        let neighbors = neighbor_aps(store, ap_cn, at);
        let neighbor_set: std::collections::HashSet<&str> =
            neighbors.iter().map(std::string::String::as_str).collect();
        let all_aps = store.ap_names();
        let mut targets = Vec::new();
        for peer_ap in all_aps {
            if peer_ap != ap_cn && !neighbor_set.contains(peer_ap.as_str()) {
                continue;
            }
            let map = bss_map_for_ap(store, &peer_ap, at);
            for (peer_iface, peer_prof) in profiles_for_ap(store, &peer_ap, at) {
                if !peer_prof.ft || peer_prof.is_splitmac()
                    || !same_profile(&profile, &peer_prof) {
                    continue;
                }
                let Some(bssid) = map.get(&peer_iface).copied() else {
                    continue;
                };
                targets.push((peer_ap.clone(), peer_iface, bssid, peer_prof));
            }
        }
        Some((profile, Arc::new(targets)))
    })();
    let cached = result.as_ref().map(|(p, t)| Arc::new((p.clone(), t.clone())));
    target_cache_put(&store.keyed_target_cache, seq, ap_cn, iface, cached.as_ref());
    result
}

/// Build the hostapd FT identifier configuration for one BSS, or None when
/// the profile is not FT-enabled / does not support FT.
pub fn ft_peer_config(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    at: u64,
) -> Option<serde_json::Value> {
    let profile = find_profile(store, ap_cn, iface, at)?;
    if !profile.ft || !crate::encryption::supports_ft(&profile.encryption) {
        return None;
    }
    let md = profile.md_hex.clone();
    let r0kh = if profile.controller_handshake {
        // Controller-handshake FT: all BSSes of the SSID share one R0KH-ID so
        // the target can derive the same PMK-R0 from the controller-held
        // XXKey/PMKSA.
        if profile.md_hex == mobility_domain_hex(&profile.ssid) {
            controller_handshake_r0kh_id(&profile.ssid)
        } else {
            format!("{FT_R0KH_PREFIX}{}", profile.md_hex)
        }
    } else {
        r0kh_id(ap_cn, iface)
    };
    let ft_iface = ft_iface_for_tunnel_mode(&profile.tunnel_mode);
    Some(serde_json::json!({
        "mobility_domain": md,
        "r0kh_id": r0kh,
        "ft_iface": ft_iface,
    }))
}

/// Insert the current FT peer configuration into a resolved desired-state
/// profile object. Non-FT profiles get no FT fields.
pub fn apply_profile_peers(
    store: &StateStore,
    ap_cn: &str,
    profile: &mut serde_json::Value,
    at: u64,
) {
    let Some(obj) = profile.as_object_mut() else {
        return;
    };
    let iface = obj.get("ifname").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let cfg = if iface.is_empty() {
        None
    } else {
        ft_peer_config(store, ap_cn, &iface, at)
    };
    match cfg {
        Some(cfg) => {
            for field in FT_PEER_FIELDS {
                if let Some(v) = cfg.get(field) {
                    obj.insert(field.to_string(), v.clone());
                }
            }
        }
        None => {
            for field in FT_PEER_FIELDS {
                obj.remove(field);
            }
        }
    }
}

/// Recompute and store the peer configuration for all FT profiles of an AP.
/// Returns true if any stored value changed.
pub fn refresh_peers_for_ap(store: &StateStore, ap_cn: &str, at: u64) -> bool {
    let mut changed = false;
    let profiles = profiles_for_ap(store, ap_cn, at);
    let mut expected_fields = std::collections::HashSet::new();
    for (iface, _) in &profiles {
        expected_fields.insert(format!("ft_peer:{iface}"));
    }
    for (iface, _) in &profiles {
        let key = StateKey::UserField {
            client: format!("ap:{ap_cn}"),
            field: format!("ft_peer:{iface}"),
        };
        match ft_peer_config(store, ap_cn, iface, at) {
            Some(cfg) => {
                let prev = store.get(&key, at);
                if prev.as_ref() != Some(&cfg) {
                    changed = true;
                    store.set_local(key, cfg, Some(at + crate::DAY_MS));
                }
            }
            None => {
                if store.get(&key, at).is_some() {
                    changed = true;
                    store.set_local(key, serde_json::Value::Null, Some(at));
                }
            }
        }
    }
    // Drop stale ft_peer fields (profile removed / iface renamed).
    for key in store.ap_user_field_keys("ft_peer:", at) {
        let StateKey::UserField { client, field } = &key else {
            continue;
        };
        if client != &format!("ap:{ap_cn}") || expected_fields.contains(field) {
            continue;
        }
        changed = true;
        store.set_local(key, serde_json::Value::Null, Some(at));
    }
    changed
}

/// Called on every association report: reevaluate the anchor AP's floorplan
/// neighbors and refresh the RRB peer configuration on the anchor and its
/// neighbors (hostapd pushes PMK-R1 to the configured R1KH list on 4WH).
pub fn on_client_assoc(
    store: &StateStore,
    ap_cn: &str,
    _iface: &str,
    _client_s: &str,
    _new_assoc: bool,
    at: u64,
) {
    let seq = store.config_mutation_seq();
    let mut aps = vec![ap_cn.to_string()];
    aps.extend(neighbor_aps(store, ap_cn, at));
    if let Ok(cache) = store.ft_peer_cache.lock() {
        let fresh = aps.iter().all(|ap| {
            cache
                .get(ap)
                .is_some_and(|(s, t)| *s == seq && at < t.saturating_add(FT_PEER_CACHE_TTL_MS))
        });
        if fresh {
            return;
        }
    }
    for ap in aps {
        refresh_peers_for_ap(store, &ap, at);
        if let Ok(mut cache) = store.ft_peer_cache.lock() {
            cache.insert(ap, (seq, at));
        }
    }
}

/// Recompute peers for an AP and its floorplan neighbors after its BSS MAC
/// map changes.
pub fn recompute_for_ap(store: &StateStore, ap_cn: &str, at: u64) {
    on_client_assoc(store, ap_cn, "", "", false, at);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> StateStore {
        StateStore::new("ft-test")
    }

    fn profile(store: &StateStore, ap: &str, iface: &str, ssid: &str, enc: &str, ft: bool, keyed: bool) {
        store.set_local(
            StateKey::UserField {
                client: format!("ap:{ap}"),
                field: format!("profile:default_{iface}"),
            },
            serde_json::json!({
                "ifaces": "default_radio0",
                "ifname": iface,
                "profile_name": ssid,
                "ssid": ssid,
                "encryption": enc,
                "key": "k",
                "ft": ft,
                "controller_handshake": keyed,
            }),
            None,
        );
    }

    fn bss(store: &StateStore, ap: &str, iface: &str, mac: &str) {
        let key = StateKey::UserField {
            client: format!("ap:{ap}"),
            field: "bss_map".into(),
        };
        let mut map = store
            .get(&key, crate::now_ms())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        map.insert(iface.into(), serde_json::json!(mac));
        store.set_local(key, serde_json::Value::Object(map), None);
    }

    fn place(store: &StateStore, floor: &str, _z: f64, ap: &str, x: f64, y: f64) {
        let fp_key = crate::rf::floorplan_key(floor);
        let mut fp = store
            .get(&fp_key, crate::now_ms())
            .and_then(|v| serde_json::from_value::<crate::rf::Floorplan>(v).ok())
            .unwrap_or(crate::rf::Floorplan {
                floor: floor.into(),
                site: "s".into(),
                holes: vec![],
                name: floor.into(),
                width_m: 100.0,
                height_m: 100.0,
                image_svg: None,
                background: None,
                walls: vec![],
                ap_placements: vec![],
                areas: Vec::new(),
                default_wall_profile: None,
                default_wall_attenuation_db: 3.0,
                floor_attenuation_db: 12.0,
            });
        fp.ap_placements.push(crate::rf::ApPlacement {
            ap: ap.into(),
            x,
            y,
            height_m: 3.0,
            facing_deg: None,
            azimuth_deg: None,
            elevation_deg: None,
            tx_power_dbm: None,
            antenna_gain_dbi: None, antenna_profile: None,
        });
        crate::rf::save_floorplan(store, &fp).unwrap();
    }

    #[test]
    fn fleet_position_fallback_uses_millimetres() {
        let s = store();
        s.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({"floor": "1", "position": "3000,4000"}),
            None,
        );
        let pos = ap_positions(&s, crate::now_ms());
        let (floor, x, y, _) = pos.get("ap1").expect("fleet fallback position");
        assert_eq!(floor, "1");
        assert!((x - 3.0).abs() < 1e-9, "x={x}");
        assert!((y - 4.0).abs() < 1e-9, "y={y}");
    }

    #[test]
    fn ft_ids_are_deterministic() {
        assert_eq!(mobility_domain_hex("s"), mobility_domain_hex("s"));
        assert_ne!(mobility_domain_hex("s1"), mobility_domain_hex("s2"));
        assert_eq!(r0kh_id("ap1", "w2v5"), "ap1-w2v5");
        assert_ne!(r0kh_id("ap1", "w2v5"), r0kh_id("ap1", "w5v5"));
    }

    #[test]
    fn peer_config_targets_floorplan_neighbors_only() {
        let s = store();
        profile(&s, "ap1", "w2v5", "ssid", "psk2", true, false);
        profile(&s, "ap2", "w2v5", "ssid", "psk2", true, false);
        profile(&s, "ap3", "w2v5", "ssid", "psk2", true, false);
        profile(&s, "far", "w2v5", "ssid", "psk2", true, false);
        profile(&s, "otherssid", "w2v5", "other", "psk2", true, false);
        bss(&s, "ap1", "w2v5", "02:00:00:00:01:01");
        bss(&s, "ap2", "w2v5", "02:00:00:00:01:02");
        bss(&s, "ap3", "w2v5", "02:00:00:00:01:03");
        bss(&s, "far", "w2v5", "02:00:00:00:01:04");
        bss(&s, "otherssid", "w2v5", "02:00:00:00:01:05");
        place(&s, "1", 0.0, "ap1", 10.0, 10.0);
        place(&s, "1", 0.0, "ap2", 16.0, 10.0);
        place(&s, "1", 0.0, "ap3", 4.0, 10.0);
        place(&s, "1", 0.0, "far", 70.0, 10.0);
        place(&s, "1", 0.0, "otherssid", 12.0, 10.0);
        // Seed fleet entries so the AP list is known.
        for ap in ["ap1", "ap2", "ap3", "far", "otherssid"] {
            s.set_local(
                StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
                serde_json::json!({}),
                None,
            );
        }
        let now = crate::now_ms();
        let cfg = ft_peer_config(&s, "ap1", "w2v5", now).expect("ft config");
        assert_eq!(cfg["mobility_domain"], mobility_domain_hex("ssid"));
        assert_eq!(cfg["r0kh_id"], "ap1-w2v5");
        assert_eq!(cfg["ft_iface"], "br100");
        assert!(cfg.get("rrb_key").is_none(), "no RRB key material on AP");
        assert!(cfg.get("r0kh").is_none(), "no RRB peer list on AP");
        assert!(cfg.get("r1kh").is_none(), "no RRB peer list on AP");
        let (_, targets) = ft_targets(&s, "ap1", "w2v5", now).expect("ft targets");
        let mut names: Vec<String> = targets
            .iter()
            .map(|(ap, iface, _, _)| format!("{ap}/{iface}"))
            .collect();
        names.sort();
        assert_eq!(names, vec!["ap1/w2v5", "ap2/w2v5", "ap3/w2v5"]);
        assert!(!names.iter().any(|n| n.contains("far")), "far AP is not a neighbor");
        assert!(!names.iter().any(|n| n.contains("otherssid")));
    }

    #[test]
    fn agent_relay_applies_only_to_non_split_controller_handshake() {
        let s = StateStore::new("relay-profile-test");
        let set = |iface: &str, tunnel: &str, ctrl: bool| {
            s.set_local(
                StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: format!("profile:{iface}"),
                },
                serde_json::json!({
                    "ifaces": iface,
                    "ifname": iface,
                    "ssid": "ssid",
                    "encryption": "wpa2",
                    "key": "",
                    "tunnel_mode": tunnel,
                    "controller_handshake": ctrl,
                }),
                None,
            );
        };
        set("local", "local-breakout", true);
        set("vxlan", "vxlan", true);
        set("raw", "gre-raw-crypted", true);
        set("ap", "local-breakout", false);
        let at = crate::now_ms();
        assert!(is_agent_relayed(&profile_for(&s, "ap1", "local", at).unwrap()));
        assert!(is_agent_relayed(&profile_for(&s, "ap1", "vxlan", at).unwrap()));
        assert!(!is_agent_relayed(&profile_for(&s, "ap1", "raw", at).unwrap()));
        assert!(!is_agent_relayed(&profile_for(&s, "ap1", "ap", at).unwrap()));
    }

    #[test]
    fn controller_handshake_ft_uses_shared_r0kh_and_non_ft_gets_none() {
        let s = store();
        profile(&s, "ap1", "w2v5", "ssid", "psk2", true, true);
        profile(&s, "ap1b", "w5v5", "ssid2", "psk2", false, false);
        bss(&s, "ap1", "w2v5", "02:00:00:00:02:01");
        bss(&s, "ap1b", "w5v5", "02:00:00:00:02:02");
        let now = crate::now_ms();
        let cfg = ft_peer_config(&s, "ap1", "w2v5", now).expect("controller-handshake ft config");
        assert_eq!(cfg["r0kh_id"], controller_handshake_r0kh_id("ssid"));
        assert_eq!(cfg["mobility_domain"], mobility_domain_hex("ssid"));
        assert!(cfg.get("rrb_key").is_none(), "no key material in controller-handshake mode");
        assert!(cfg.get("r0kh").is_none(), "no RRB peers in controller-handshake mode");
        assert!(cfg.get("r1kh").is_none(), "no RRB peers in controller-handshake mode");
        assert!(ft_peer_config(&s, "ap1b", "w5v5", now).is_none());
    }

    #[test]
    fn association_refreshes_peer_config_state() {
        let s = store();
        profile(&s, "ap1", "w2v5", "ssid", "sae", true, false);
        profile(&s, "ap2", "w2v5", "ssid", "sae", true, false);
        bss(&s, "ap1", "w2v5", "02:00:00:00:03:01");
        bss(&s, "ap2", "w2v5", "02:00:00:00:03:02");
        place(&s, "1", 0.0, "ap1", 1.0, 1.0);
        place(&s, "1", 0.0, "ap2", 2.0, 1.0);
        for ap in ["ap1", "ap2"] {
            s.set_local(
                StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
                serde_json::json!({}),
                None,
            );
        }
        let now = crate::now_ms();
        on_client_assoc(&s, "ap1", "w2v5", "02:00:00:00:00:30", true, now);
        let v = s
            .get(
                &StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: "ft_peer:w2v5".into(),
                },
                now,
            )
            .expect("anchor ft_peer state refreshed on association");
        assert_eq!(v["r0kh_id"], "ap1-w2v5");
        assert_eq!(v["ft_iface"], "br100");
        assert!(v.get("r1kh").is_none(), "no RRB peers in FT config");
        assert!(s
            .get(
                &StateKey::UserField {
                    client: "ap:ap2".into(),
                    field: "ft_peer:w2v5".into(),
                },
                now,
            )
            .is_some(),
            "neighbor peer config also refreshed");
    }

    #[test]
    fn association_refresh_stays_cheap_with_many_clients() {
        let s = store();
        profile(&s, "ap1", "w2v5", "ssid", "sae", true, false);
        profile(&s, "ap2", "w2v5", "ssid", "sae", true, false);
        bss(&s, "ap1", "w2v5", "02:00:00:00:03:01");
        bss(&s, "ap2", "w2v5", "02:00:00:00:03:02");
        place(&s, "1", 0.0, "ap1", 1.0, 1.0);
        place(&s, "1", 0.0, "ap2", 2.0, 1.0);
        for ap in ["ap1", "ap2"] {
            s.set_local(
                StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
                serde_json::json!({}),
                None,
            );
        }
        let now = crate::now_ms();
        // Populate a full 1024-client state map with several fields each;
        // association refresh must not clone or scan any of it.
        for i in 0..1024u32 {
            let mac = format!("02:aa:bb:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
            for (field, value) in [
                ("ap", serde_json::json!("ap1")),
                ("last_seen", serde_json::json!(now)),
                ("rx_octets", serde_json::json!(i)),
                ("tx_octets", serde_json::json!(i)),
            ] {
                s.set_local(
                    StateKey::UserField { client: mac.clone(), field: field.into() },
                    value,
                    None,
                );
            }
        }
        let start = std::time::Instant::now();
        for i in 0..100u32 {
            let mac = format!("02:aa:bb:00:00:{i:02x}");
            on_client_assoc(&s, "ap1", "w2v5", &mac, true, now);
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "100 association refreshes with 1024 clients took {elapsed:?} (full-state snapshot regression?)"
        );
    }

    #[test]
    fn neighbor_cache_invalidates_when_floorplan_moves() {
        let s = store();
        profile(&s, "ap1", "w2v5", "ssid", "sae", true, false);
        profile(&s, "ap2", "w2v5", "ssid", "sae", true, false);
        bss(&s, "ap1", "w2v5", "02:00:00:00:04:01");
        bss(&s, "ap2", "w2v5", "02:00:00:00:04:02");
        place(&s, "1", 0.0, "ap1", 1.0, 1.0);
        place(&s, "1", 0.0, "ap2", 2.0, 1.0);
        let now = crate::now_ms();
        assert_eq!(neighbor_aps(&s, "ap1", now), vec!["ap2".to_string()]);
        // Move ap2 out of range; a cached topology must not keep stale peers.
        place(&s, "1", 0.0, "ap2", 80.0, 1.0);
        assert!(neighbor_aps(&s, "ap1", now).is_empty());
        // Moving it back must restore the neighbor relation immediately.
        place(&s, "1", 0.0, "ap2", 3.0, 1.0);
        assert_eq!(neighbor_aps(&s, "ap1", now), vec!["ap2".to_string()]);
    }

    #[test]
    fn neighbor_cache_honours_floorplan_expiry() {
        let s = store();
        profile(&s, "ap1", "w2v5", "ssid", "sae", true, false);
        profile(&s, "ap2", "w2v5", "ssid", "sae", true, false);
        bss(&s, "ap1", "w2v5", "02:00:00:00:05:01");
        bss(&s, "ap2", "w2v5", "02:00:00:00:05:02");
        let now = crate::now_ms();
        let fp = crate::rf::Floorplan {
            floor: "1".into(),
            site: "s".into(),
            holes: vec![],
            name: "1".into(),
            width_m: 100.0,
            height_m: 100.0,
            image_svg: None,
            background: None,
            walls: vec![],
            ap_placements: vec![
                crate::rf::ApPlacement {
                    ap: "ap1".into(), x: 1.0, y: 1.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: None, elevation_deg: None,
                    tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None,
                },
                crate::rf::ApPlacement {
                    ap: "ap2".into(), x: 2.0, y: 1.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: None, elevation_deg: None,
                    tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None,
                },
            ],
            areas: Vec::new(),
            default_wall_profile: None,
            default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0,
        };
        s.set_local(
            StateKey::UserField { client: "floorplan:1".into(), field: "config".into() },
            serde_json::to_value(&fp).unwrap(),
            Some(now + 1000),
        );
        assert_eq!(neighbor_aps(&s, "ap1", now), vec!["ap2".to_string()]);
        assert!(neighbor_aps(&s, "ap1", now + 1000).is_empty(),
            "expired floorplan must not keep cached neighbors");
    }
}

use crate::{StateKey, StateStore};
use kdl::{KdlDocument, KdlEntry, KdlNode, KdlValue};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Default RFC 8949 `ipv6-only-preferred` (30 min) for DHCPv4-only clients
/// on a v6-mostly network, when the fleet does not declare one.
pub const DEFAULT_V6_ONLY_PREFERRED_S: u32 = 1800;
/// Default TCP port for syslog-over-TLS (RFC 6514 obsoletes 6514; the
/// deployed fleet uses this port for the vector listener).
pub const DEFAULT_SYSLOG_TLS_PORT: u32 = 6514;

/// Single source of truth for the `WiFi` fleet.
/// Contains only operator-declared configuration — hardware facts come from the APs.
/// Resolution order (highest wins): AP → AP group → site default.
#[derive(Debug)]
pub struct FleetConfig {
    pub sites: HashMap<String, Site>,
    pub syslog: Option<SyslogConfig>,
    pub ui_users: HashMap<String, UiUserConfig>,
    pub api_keys: HashMap<String, ApiKeyConfig>,
    pub radio_profiles: HashMap<String, RadioProfileConfig>,
    pub radius_profiles: HashMap<String, RadiusProfileConfig>,
    pub ssid_profiles: HashMap<String, SsidProfileConfig>,
    pub vlans: HashMap<String, VlanConfig>,
    pub groups: HashMap<String, GroupConfig>,
    /// Named coverage areas (logical zones) APs can be assigned to.
    pub areas: HashMap<String, AreaConfig>,
    /// Approved mDNS devices and the client lookup areas where they are allowed.
    pub mdns_devices: HashMap<String, MdnsDeviceConfig>,
    /// Operator MAC blacklist entries (canonical lowercase MAC -> reason).
    pub blacklist: HashMap<String, BlacklistConfig>,
    /// Named client policy roles assigned by RADIUS Filter-Id.
    pub client_roles: HashMap<String, ClientRoleConfig>,
    pub aps: Vec<ApConfig>,
    /// Floorplan geometry (walls, area polygons, AP placements) staged in
    /// fleet.kdl so floorplan edits participate in the candidate/commit flow.
    pub floorplans: HashMap<String, crate::rf::Floorplan>,
}

/// A controller physical interface attached to a VLAN in br100.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerPortBinding {
    pub port: String,
    pub tagged: bool,
}

/// Controller-side routed interface for a VLAN. Subnet .1 / `::1` is the
/// virtual gateway; controller internal addresses start at .2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedInterfaceConfig {
    pub subnet_ipv4: Option<String>,
    pub subnet_ipv6: Option<String>,
    /// None = auto (enabled when the matching subnet is configured).
    pub dhcp: Option<bool>,
    /// RFC 8925 IPv6-Only Preferred option value in seconds.
    pub ipv6_only_preferred: Option<u32>,
    /// External `DHCPv4` servers for L3 relay on this routed interface.
    pub dhcp_relay: Vec<String>,
    /// None = auto (enabled when the matching subnet is configured).
    pub router_advertisements: Option<bool>,
    /// Overrides site name-servers when present.
    pub name_servers: Option<Vec<String>>,
}

impl RoutedInterfaceConfig {
    #[must_use] pub fn dhcp_enabled(&self) -> bool {
        self.dhcp.unwrap_or(self.subnet_ipv4.is_some() || self.subnet_ipv6.is_some())
    }
    #[must_use] pub fn router_advertisements_enabled(&self) -> bool {
        self.router_advertisements.unwrap_or(self.subnet_ipv6.is_some())
    }
    #[must_use] pub fn v6_only_preferred_seconds(&self) -> Option<u32> {
        if let Some(secs) = self.ipv6_only_preferred {
            return Some(secs);
        }
        if self.subnet_ipv4.is_none() && self.subnet_ipv6.is_some() {
            Some(DEFAULT_V6_ONLY_PREFERRED_S)
        } else {
            None
        }
    }
}

/// A VLAN-scoped forwarding domain. The VNI is an explicit EVPN/VXLAN fabric
/// identifier, never derived from the VLAN ID.
#[derive(Debug, Clone)]
pub struct VlanConfig {
    /// IEEE 802.1Q VLAN id; the map key in FleetConfig.vlans is the unique
    /// human-friendly VLAN name.
    pub vlan_id: u16,
    pub vni: Option<u32>,
    /// Controller physical port edges for this VLAN.
    pub controller_ports: Vec<ControllerPortBinding>,
    /// Optional controller routed interface.
    pub routed_interface: Option<RoutedInterfaceConfig>,
    /// Legacy global tunnel mode (AP-side tunnel mode is on the SSID profile).
    pub tunnel_mode: Option<String>,
}

#[derive(Debug)]
pub struct Site {
    pub name: String,
    pub country: Option<String>,
    /// Optional external/internal domain used by active DNS/internet probes.
    pub probe_domain: Option<String>,
    /// Site-level DNS servers inherited by routed interfaces.
    pub name_servers: Vec<String>,
}

/// Browser UI account stored in fleet.kdl (settable via wavetail). The
/// password is stored as an Argon2id hash (legacy PBKDF2 accepted), never plaintext.
#[derive(Debug, Clone)]
pub struct SyslogConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub ca: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub facility: String,
}

#[derive(Debug, Clone)]
pub struct UiUserConfig {
    pub password_hash: String,
    pub role: String,
    pub disabled: bool,
}

/// Bearer API key for automation/MCP clients, stored in fleet.kdl. The
/// secret is a plaintext long-lived bearer token in fleet.kdl (legacy key-hash entries remain accepted); the role gates
/// the key to redacted-viewer, full-viewer, basic-operations or admin access.
#[derive(Debug, Clone)]
pub struct ApiKeyConfig {
    /// Plaintext bearer token stored in fleet.kdl (used directly per request).
    pub key: String,
    /// Legacy PBKDF2-hashed key, accepted for existing deployments.
    pub key_hash: Option<String>,
    pub role: String,
}

#[derive(Debug, Clone, Default)]
pub struct RadioProfileConfig {
    pub htmode: Option<String>,
    pub txpower: Option<i32>,
    pub channel: Option<u32>,
    /// Minimum legacy rate floor (Mbps).
    pub min_rate: Option<u32>,
    /// Basic rate set floor (Mbps).
    pub basic_rate: Option<u32>,
    /// Channel width in MHz (20/40/80/160/320).
    pub channel_width: Option<u32>,
    /// HE/EHT OFDMA enabled (default true when unset).
    pub ofdma: Option<bool>,
    /// MU-MIMO beamformer enabled (default true when unset).
    pub mu_mimo: Option<bool>,
    /// Airtime fairness enabled.
    pub airtime_fairness: Option<bool>,
    /// Beacon interval in TU (default 100).
    pub beacon_interval: Option<u32>,
    /// Radio-level DTIM period override (default 5 when unset).
    pub dtim_period: Option<u32>,
}

/// Shared RADIUS upstream definition referenced by SSID profiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadiusProfileConfig {
    pub server: String,
    pub port: Option<u16>,
    pub secret: String,
    /// "udp" (default) or "radsec".
    pub transport: String,
    /// RadSec client CA/certificate/key paths (independent of the controller PKI).
    pub ca: String,
    pub cert: String,
    pub key: String,
    /// Optional TLS verification name when it differs from `server`.
    pub server_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SsidProfileConfig {
    pub ssid: String,
    pub encryption: String,
    /// How client traffic reaches the network:
    ///   "local-breakout" — AP bridges directly (default)
    ///   "vxlan" — plain VXLAN to controller (AP decrypts)
    ///   "gre-decrypted" — GRE to controller (AP decrypts)
    ///   "gre-raw-crypted" — GRE to controller (raw encrypted 802.11)
    pub tunnel_mode: String,
    pub dtim_period: Option<u32>,
    pub key: String,
    /// RADIUS server (and shared secret) the controller uses as NAS for this
    /// enterprise SSID's EAP relay.
    pub radius_server: String,
    pub radius_secret: String,
    pub radius_profile: Option<String>,
    pub radius_port: Option<u16>,
    pub radius_transport: String,
    /// Default VLAN for this SSID/profile.
    pub vlan: Option<u16>,
    /// Honor RADIUS Tunnel-Private-Group-ID (dynamic VLAN).
    pub dynamic_vlan: bool,
    /// Enable 802.11r Fast BSS Transition (FT-EAP/FT-PSK/FT-SAE). The
    /// controller distributes mobility domain/R0KH/R1KH peers so hostapd's
    /// built-in FT RRB pushes PMK-R1 to floorplan neighbors.
    pub ft: bool,
    /// Enable Opportunistic Key Caching (PMKSA distribution to neighbor APs).
    pub okc: bool,
    /// Client-to-client isolation inside the BSS. Off by default; must be
    /// explicitly requested and applies identically to every tunnel mode.
    pub client_isolation: bool,
    /// Explicit mobility domain (2-octet MDID, 4 hex digits). Overrides the
    /// SSID-derived default. Set the same value on neighboring organizations'
    /// profiles to form one mobility domain spanning infrastructures
    /// (e.g. eduroam neighbors on a science park) — then their R0KH-IDs are
    /// also exchanged, so roams across organizations use FT instead of
    /// full auth.
    pub mobility_domain: Option<String>,
    /// Per-client or named private PSKs for WPA2-PSK / WPA3-SAE profiles.
    pub private_psks: Vec<PrivatePskConfig>,
}

/// A private PSK entry: optional MAC binding, passphrase, and optional
/// VLAN/client-role policy selected when the entry is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivatePskConfig {
    pub name: String,
    pub mac: Option<String>,
    pub key: String,
    pub vlan: Option<u16>,
    pub client_role: Option<String>,
}

/// Dynamic VLAN policy resolved from a profile: whether RADIUS may assign a
/// VLAN, the declared-VLAN allowlist for this profile's data path, and the
/// static fallback VLAN used when Access-Accept carries no tunnel attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicVlanPolicy {
    pub dynamic_vlan: bool,
    pub allowed: Vec<u16>,
    pub static_vlan: Option<u16>,
}

#[must_use] pub fn effective_vlan_mode(vc: &VlanConfig) -> &str {
    match vc.tunnel_mode.as_deref() {
        Some(m) if !m.is_empty() => m,
        _ => "local-breakout",
    }
}

pub fn effective_profile_mode(fleet: &FleetConfig, profile: &SsidProfileConfig) -> String {
    if !profile.tunnel_mode.is_empty() {
        return profile.tunnel_mode.clone();
    }
    profile
        .vlan
        .and_then(|vid| fleet.vlans.values().find(|vc| vc.vlan_id == vid))
        .map_or("local-breakout", effective_vlan_mode)
        .to_string()
}

/// Declared `vlans {}` entries compatible with a profile's data path.
#[must_use] pub fn dynamic_vlan_allowlist(fleet: &FleetConfig, _profile: &SsidProfileConfig) -> Vec<u16> {
    let mut out: Vec<u16> = fleet.vlans.values().map(|vc| vc.vlan_id).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Effective VLAN for a private PSK: a client-role VLAN overrides the
/// entry's own VLAN, mirroring RADIUS Filter-Id handling.
#[must_use] pub fn effective_private_psk_vlan(fleet: &FleetConfig, ppsk: &PrivatePskConfig) -> Option<u16> {
    ppsk.client_role
        .as_ref()
        .and_then(|role| fleet.client_roles.get(role))
        .and_then(|role| role.vlan)
        .or(ppsk.vlan)
}

/// Decode the `private_psks` array from a profile state JSON value.
#[must_use] pub fn profile_private_psks(value: &serde_json::Value) -> Vec<PrivatePskConfig> {
    let Some(arr) = value.get("private_psks").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|e| {
            let name = e.get("name").and_then(|v| v.as_str())?.to_string();
            let key = e.get("key").and_then(|v| v.as_str())?.to_string();
            let mac = e.get("mac").and_then(|v| v.as_str()).map(str::to_ascii_lowercase);
            let vlan = e.get("vlan").and_then(serde_json::Value::as_u64).and_then(|n| u16::try_from(n).ok());
            let client_role = e.get("client_role").and_then(|v| v.as_str()).map(String::from);
            Some(PrivatePskConfig { name, mac, key, vlan, client_role })
        })
        .collect()
}

/// Match a profile state entry against an agent-reported Linux interface
/// name, including the `phyN-apM` → `default_radioN` fallback.
/// Private PSKs configured for the AP profile bound to `iface`.
pub fn private_psks_for_iface(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    at: u64,
) -> Vec<PrivatePskConfig> {
    store
        .ap_profile_by_iface(ap_cn, iface, at)
        .map(|value| profile_private_psks(&value))
        .unwrap_or_default()
}

#[must_use] pub fn private_psk_for_mac<'a>(
    psks: &'a [PrivatePskConfig],
    mac: &str,
) -> Option<&'a PrivatePskConfig> {
    let want = mac.to_ascii_lowercase();
    psks.iter().find(|p| p.mac.as_deref() == Some(want.as_str()))
}

/// PPSK entries that may authenticate `mac`: its MAC-bound entry (if any)
/// plus every unbound entry.
#[must_use] pub fn eligible_private_psks<'a>(
    psks: &'a [PrivatePskConfig],
    mac: &str,
) -> Vec<&'a PrivatePskConfig> {
    let want = mac.to_ascii_lowercase();
    psks.iter()
        .filter(|p| match &p.mac {
            Some(m) => m.eq_ignore_ascii_case(&want),
            None => true,
        })
        .collect()
}

#[must_use] pub fn private_psk_by_name<'a>(
    psks: &'a [PrivatePskConfig],
    name: &str,
) -> Option<&'a PrivatePskConfig> {
    psks.iter().find(|p| p.name == name)
}

#[must_use] pub fn profile_dynamic_vlan_policy(v: &serde_json::Value) -> Option<DynamicVlanPolicy> {
    let obj = v.as_object()?;
    let dynamic_vlan = obj.get("dynamic_vlan").and_then(serde_json::Value::as_bool).unwrap_or(false);
    let allowed = obj
        .get("dynamic_vlans")
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_u64)
                .filter(|n| (1..=u64::from(crate::VLAN_ID_MAX)).contains(n))
                .map(|n| n as u16)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let static_vlan = obj
        .get("vlan")
        .and_then(serde_json::Value::as_u64)
        .filter(|n| (1..=u64::from(crate::VLAN_ID_MAX)).contains(n))
        .map(|n| n as u16);
    Some(DynamicVlanPolicy { dynamic_vlan, allowed, static_vlan })
}

pub fn dynamic_vlan_policy_for_profile(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    at: u64,
) -> Option<DynamicVlanPolicy> {
    store
        .ap_profile_by_iface(ap_cn, iface, at)
        .and_then(|value| profile_dynamic_vlan_policy(&value))
}

/// Resolve the dynamic-VLAN policy for a RADIUS Access-Accept arriving from
/// an AP-authenticated BSS: match the Called-Station-Id BSSID against the
/// AP BSS maps first, then fall back to the SSID if unambiguous.
pub fn dynamic_vlan_policy_for_bss(
    store: &StateStore,
    bssid: Option<[u8; 6]>,
    ssid: Option<&str>,
    at: u64,
) -> Option<DynamicVlanPolicy> {
    if let Some(bssid) = bssid {
        let want = crate::splitmac::mac_str(&bssid);
        for ap in store.ap_names() {
            let mut iface: Option<String> = None;
            if let Some(v) = store.get(
                &StateKey::UserField { client: format!("ap:{ap}"), field: "bss".into() },
                at,
            ) {
                if let Some(obj) = v.as_object() {
                    for (ifn, e) in obj {
                        if e.get("bssid")
                            .and_then(|m| m.as_str())
                            .is_some_and(|m| m.eq_ignore_ascii_case(&want))
                        {
                            iface = Some(ifn.clone());
                            break;
                        }
                    }
                }
            }
            if iface.is_none() {
                for field in ["bss_map", "keyed_bss"] {
                    if let Some(v) = store.get(
                        &StateKey::UserField {
                            client: format!("ap:{ap}"),
                            field: field.into(),
                        },
                        at,
                    ) {
                        if let Some(obj) = v.as_object() {
                            for (ifn, m) in obj {
                                if m.as_str()
                                    .is_some_and(|s| s.eq_ignore_ascii_case(&want))
                                {
                                    iface = Some(ifn.clone());
                                    break;
                                }
                            }
                        }
                    }
                    if iface.is_some() {
                        break;
                    }
                }
            }
            if let Some(ifn) = iface {
                if let Some(p) = dynamic_vlan_policy_for_profile(store, &ap, &ifn, at) {
                    return Some(p);
                }
            }
        }
    }
    let ssid = ssid?;
    let mut policies: Vec<DynamicVlanPolicy> = Vec::new();
    for ap in store.ap_names() {
        for (_field, value) in store.ap_user_fields(&ap, "profile:", at) {
            if value.get("ssid").and_then(|v| v.as_str()) != Some(ssid) {
                continue;
            }
            if let Some(p) = profile_dynamic_vlan_policy(&value) {
                if !policies.contains(&p) {
                    policies.push(p);
                }
            }
        }
    }
    if policies.len() == 1 {
        return Some(policies[0].clone());
    }
    None
}

/// AP group: per-band SSID profile assignment + shared AP policy.
/// `band_2g` / `band_5g` / `band_6g` name the SSID profile for radios of that band.
/// AP-level settings in a group are defaults; per-AP settings override them.
#[derive(Debug)]
pub struct GroupConfig {
    /// Ordered SSID profiles per radio band.
    pub profiles_2g: Vec<String>,
    pub profiles_5g: Vec<String>,
    pub profiles_6g: Vec<String>,
    pub radio_profile_2g: Option<String>,
    pub radio_profile_5g: Option<String>,
    pub radio_profile_6g: Option<String>,
    /// Optional per-band allowed channel lists for the RF planner.
    pub allowed_channels_2g: Vec<u32>,
    pub allowed_channels_5g: Vec<u32>,
    pub allowed_channels_6g: Vec<u32>,
    pub site: Option<String>,
    pub country: Option<String>,
    pub ap_ipsec: Option<bool>,
    pub ap_wireguard: Option<bool>,
    pub mtu: Option<u32>,
    pub uci: std::collections::HashMap<String, String>,
    pub mdns_wireless_to_wired: Option<bool>,
    pub mdns_wired_2g: Option<bool>,
    pub mdns_wired_5g: Option<bool>,
    pub mdns_wired_6g: Option<bool>,
    pub mdns_wireless_2g: Option<bool>,
    pub mdns_wireless_5g: Option<bool>,
    pub mdns_wireless_6g: Option<bool>,
    /// 11k beacon-report policy overrides (client sampling).
    pub beacon_snr_dbm: Option<i32>,
    pub beacon_report_interval_s: Option<u32>,
    pub beacon_all_clients: Option<bool>,
    /// 11v BTM steering (on-channel beacon-table decisions only).
    pub steer_btm: Option<bool>,
}

/// A named coverage area; purely organizational (grouping/reporting).
#[derive(Debug, Clone)]
pub struct AreaConfig {
    pub description: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MdnsDeviceConfig {
    pub mac: String,
    /// The single VLAN this entry lives on. The same MAC on another VLAN is
    /// a separate mDNS identity with its own entry.
    pub vlan: Option<u16>,
    /// Empty = global (published to every AP).
    pub lookup_areas: Vec<String>,
    pub services: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct BlacklistConfig {
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientRoleConfig {
    /// Base ACL: "none", "outbound-only", or "default-deny".
    pub base_acl: String,
    /// Optional VLAN override (stronger than RADIUS dynamic VLAN/profile VLAN).
    pub vlan: Option<u16>,
    pub rules: Vec<ClientAclRuleConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientAclRuleConfig {
    pub name: String,
    pub source_prefixes: Vec<String>,
    pub destination_prefixes: Vec<String>,
    pub protocol: Option<String>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub action: String,
}

#[derive(Debug)]
pub struct ApConfig {
    pub name: String,
    pub groups: Vec<String>,
    /// Per-AP overrides; None inherits from the AP group.
    pub profiles_2g: Option<Vec<String>>,
    pub profiles_5g: Option<Vec<String>>,
    pub profiles_6g: Option<Vec<String>>,
    pub radio_profile_2g: Option<String>,
    pub radio_profile_5g: Option<String>,
    pub radio_profile_6g: Option<String>,
    pub radio_overrides_2g: Option<RadioProfileConfig>,
    pub radio_overrides_5g: Option<RadioProfileConfig>,
    pub radio_overrides_6g: Option<RadioProfileConfig>,
    pub site: Option<String>,
    pub country: Option<String>,
    pub ap_ipsec: Option<bool>,
    pub ap_wireguard: Option<bool>,
    pub mtu: Option<u32>,
    pub uci: std::collections::HashMap<String, String>,
    pub floor: Option<String>,
    pub position: Option<String>,
    pub height: Option<f64>,
    pub facing: Option<f64>,
    pub azimuth: Option<f64>,
    pub elevation: Option<f64>,
    pub tx_power_dbm: Option<f64>,
    pub antenna_gain_dbi: Option<f64>,
    pub antenna_profile: Option<String>,
    pub mdns_wireless_to_wired: Option<bool>,
    pub mdns_wired_2g: Option<bool>,
    pub mdns_wired_5g: Option<bool>,
    pub mdns_wired_6g: Option<bool>,
    pub mdns_wireless_2g: Option<bool>,
    pub mdns_wireless_5g: Option<bool>,
    pub mdns_wireless_6g: Option<bool>,
    /// 11k beacon-report policy overrides (client sampling).
    pub beacon_snr_dbm: Option<i32>,
    pub beacon_report_interval_s: Option<u32>,
    pub beacon_all_clients: Option<bool>,
    /// 11v BTM steering (on-channel beacon-table decisions only).
    pub steer_btm: Option<bool>,
    /// Coverage area this AP serves (declared in the areas block).
    pub area: Option<String>,
    /// Per-band CSI/CFR bearing calibration (band -> calibration).
    pub bearing_calibrations: HashMap<String, crate::rf::BearingCalibration>,
}

#[derive(Debug, Clone)]
pub struct Binding {
    pub iface: String,
    pub profile: String,
    pub device: Option<String>,
    pub ifname: Option<String>,
    pub band: Option<String>,
    pub bss_index: Option<u32>,
    pub htmode: Option<String>,
    pub txpower: Option<i32>,
    pub channel: Option<u32>,
    pub min_rate: Option<u32>,
    pub basic_rate: Option<u32>,
    pub channel_width: Option<u32>,
    pub allowed_channels: Vec<u32>,
    pub ofdma: Option<bool>,
    pub mu_mimo: Option<bool>,
    pub airtime_fairness: Option<bool>,
    pub beacon_interval: Option<u32>,
    pub dtim_period: Option<u32>,
    /// True for the hidden OWE half of an open+enhanced-open transition pair.
    pub hidden_ssid: bool,
    /// Companion BSS ifname for OWE transition mode (both directions).
    pub owe_transition_ifname: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedAp {
    pub name: String,
    pub country: String,
    pub floor: Option<String>,
    pub position: Option<String>,
    pub height: Option<f64>,
    pub facing: Option<f64>,
    /// iface → `profile_name` for each resolved BSS
    pub bindings: Vec<Binding>,
}

fn htmode_for_width(band: &str, width: u32) -> Option<String> {
    let prefix = match band {
        "6g" => if width >= 320 { "EHT" } else { "HE" },
        "5g" | "2g" => "HE",
        _ => return None,
    };
    match width {
        20 | 40 | 80 | 160 | 320 => Some(format!("{prefix}{width}")),
        _ => None,
    }
}

/// Resolve one AP's effective config.
/// `discovered_radios` comes from the AP's own report (`ap_info` state),
/// not from the fleet file. Each radio has a band, and we map
/// band → group's `band_Ng` profile → interface name.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn effective_site<'a>(fleet: &'a FleetConfig, ap: &ApConfig) -> Result<&'a Site, String> {
    let mut site_name: Option<String> = None;
    for gname in &ap.groups {
        let g = fleet.groups.get(gname)
            .ok_or_else(|| format!("ap '{}': unknown ap-group '{gname}'", ap.name))?;
        if let Some(s) = &g.site { site_name = Some(s.clone()); }
    }
    if let Some(s) = &ap.site { site_name = Some(s.clone()); }
    if let Some(name) = site_name {
        fleet.sites.get(&name)
            .ok_or_else(|| format!("ap '{}': unknown site '{}'", ap.name, name))
    } else if fleet.sites.len() == 1 {
        Ok(fleet.sites.values().next().unwrap())
    } else {
        Err(format!("ap '{}': site required", ap.name))
    }
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn effective_country(fleet: &FleetConfig, ap: &ApConfig) -> Result<String, String> {
    let site = effective_site(fleet, ap)?;
    let mut country = site.country.clone().unwrap_or_default();
    if country.trim().is_empty() {
        for gname in &ap.groups {
            if let Some(g) = fleet.groups.get(gname) {
                if let Some(c) = &g.country { country.clone_from(c); }
            }
        }
        if let Some(c) = &ap.country { country.clone_from(c); }
    }
    if country.trim().is_empty() {
        return Err(format!("ap '{}': country required (set on site '{}')", ap.name, site.name));
    }
    Ok(country)
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn resolve_ap(
    fleet: &FleetConfig,
    ap: &ApConfig,
    discovered_radios: &[(String, String, String)], // (phy, band, uci_section)
) -> Result<ResolvedAp, String> {
    let country = effective_country(fleet, ap)?;
    let mut bindings: Vec<Binding> = Vec::new();

    for (phy, band, uci_section) in discovered_radios {
        // Prefer the stable UCI radio section suffix over the phy index:
        // phys renumber across module reloads, radio0/radio1 do not.
        let radio_idx = uci_section.strip_prefix("radio")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| phy.strip_prefix("phy").unwrap_or(phy));
        // Prefer the AP-reported uci section (stable across phy renumbering);
        // fall back to radio{phy index} for older agents that don't send it.
        let uci_device: String = if uci_section.is_empty() {
            format!("radio{radio_idx}")
        } else {
            uci_section.clone()
        };
        let band_tag = match band.as_str() {
            "2g" => "2g",
            "5g" => "5g",
            "6g" => "6g",
            _ => "xx",
        };
        let band_short = match band.as_str() {
            "2g" => "2",
            "5g" => "5",
            "6g" => "6",
            _ => "x",
        };
        // Group defaults, then per-AP radio override.
        let mut list: Vec<String> = Vec::new();
        let mut radio_profile_name: Option<String> = None;
        let mut allowed_channels: Vec<u32> = Vec::new();
        for group_name in &ap.groups {
            let group = fleet
                .groups
                .get(group_name)
                .ok_or_else(|| format!("ap '{}': unknown ap-group '{group_name}'", ap.name))?;
            let gl = match band.as_str() {
                "2g" => &group.profiles_2g,
                "5g" => &group.profiles_5g,
                "6g" => &group.profiles_6g,
                _ => continue,
            };
            if !gl.is_empty() {
                list.clone_from(gl);
            }
            let grp = match band.as_str() {
                "2g" => &group.radio_profile_2g,
                "5g" => &group.radio_profile_5g,
                "6g" => &group.radio_profile_6g,
                _ => &None,
            };
            if grp.is_some() {
                radio_profile_name.clone_from(grp);
            }
            let ga = match band.as_str() {
                "2g" => &group.allowed_channels_2g,
                "5g" => &group.allowed_channels_5g,
                "6g" => &group.allowed_channels_6g,
                _ => &Vec::new(),
            };
            allowed_channels.clone_from(ga);
        }
        let ap_override = match band.as_str() {
            "2g" => &ap.profiles_2g,
            "5g" => &ap.profiles_5g,
            "6g" => &ap.profiles_6g,
            _ => &None,
        };
        if let Some(v) = ap_override {
            list.clone_from(v);
        }
        let ap_rp = match band.as_str() {
            "2g" => &ap.radio_profile_2g,
            "5g" => &ap.radio_profile_5g,
            "6g" => &ap.radio_profile_6g,
            _ => &None,
        };
        if ap_rp.is_some() {
            radio_profile_name.clone_from(ap_rp);
        }
        let radio_cfg = match &radio_profile_name {
            Some(name) => Some(fleet.radio_profiles.get(name).ok_or_else(|| {
                format!(
                    "ap '{}': radio '{band}' references unknown radio-profile '{name}'",
                    ap.name
                )
            })?),
            None => None,
        };
        let ov = match band.as_str() {
            "2g" => ap.radio_overrides_2g.as_ref(),
            "5g" => ap.radio_overrides_5g.as_ref(),
            "6g" => ap.radio_overrides_6g.as_ref(),
            _ => None,
        };
        let mut htmode = ov.and_then(|o| o.htmode.clone()).or_else(|| radio_cfg.and_then(|r| r.htmode.clone()));
        let txpower = ov.and_then(|o| o.txpower).or_else(|| radio_cfg.and_then(|r| r.txpower));
        let channel = ov.and_then(|o| o.channel).or_else(|| radio_cfg.and_then(|r| r.channel));
        let min_rate = ov.and_then(|o| o.min_rate).or_else(|| radio_cfg.and_then(|r| r.min_rate));
        let basic_rate = ov.and_then(|o| o.basic_rate).or_else(|| radio_cfg.and_then(|r| r.basic_rate));
        let channel_width = ov.and_then(|o| o.channel_width).or_else(|| radio_cfg.and_then(|r| r.channel_width));
        let ofdma = ov.and_then(|o| o.ofdma).or_else(|| radio_cfg.and_then(|r| r.ofdma));
        let mu_mimo = ov.and_then(|o| o.mu_mimo).or_else(|| radio_cfg.and_then(|r| r.mu_mimo));
        let airtime_fairness = ov.and_then(|o| o.airtime_fairness).or_else(|| radio_cfg.and_then(|r| r.airtime_fairness));
        let beacon_interval = ov.and_then(|o| o.beacon_interval).or_else(|| radio_cfg.and_then(|r| r.beacon_interval));
        let dtim_period = Some(
            ov.and_then(|o| o.dtim_period)
                .or_else(|| radio_cfg.and_then(|r| r.dtim_period))
                .unwrap_or(5),
        );
        if htmode.is_none() {
            if let Some(w) = channel_width {
                htmode = htmode_for_width(band, w);
            }
        }
        if list.is_empty() {
            continue;
        }
        if list.len() == 1 {
            let profile_name = &list[0];
            let profile_cfg = fleet
                .ssid_profiles
                .get(profile_name)
                .ok_or_else(|| format!("ap '{}': radio '{band}' references unknown ssid-profile '{profile_name}'", ap.name))?;
            if profile_cfg.vlan.is_none() && !crate::encryption::is_transition(&profile_cfg.encryption) {
                let iface = format!("default_radio{radio_idx}");
                bindings.push(Binding {
                    iface,
                    profile: profile_name.clone(),
                    device: Some(uci_device.clone()),
                    ifname: Some(format!("{phy}-ap0")),
                    band: Some(band.clone()),
                    bss_index: None,
                    htmode: htmode.clone(),
                    txpower,
                    channel,
                    min_rate,
                    basic_rate,
                    channel_width,
                    allowed_channels: allowed_channels.clone(),
                    ofdma,
                    mu_mimo,
                    airtime_fairness,
                    beacon_interval,
                    dtim_period,
                    hidden_ssid: false,
                    owe_transition_ifname: None,
                });
                continue;
            }
        }
        for (idx, profile_name) in list.iter().enumerate() {
            let profile_cfg = fleet
                .ssid_profiles
                .get(profile_name)
                .ok_or_else(|| format!("ap '{}': radio '{band}' references unknown ssid-profile '{profile_name}'", ap.name))?;
            let is_transition = crate::encryption::is_transition(&profile_cfg.encryption);
            let (base_ifname, base_iface) = if let Some(vlan) = profile_cfg.vlan {
                (format!("w{band_short}v{vlan}"), format!("wavetail_{band_tag}_{vlan}"))
            } else if is_transition {
                (
                    format!("w{band_short}v0"),
                    format!("default_radio{radio_idx}"),
                )
            } else {
                return Err(format!(
                    "ssid-profile '{profile_name}': vlan is required when multiple SSIDs share a radio"
                ));
            };
            let mut suffix = 0u32;
            let (ifname, iface) = loop {
                let (candidate_ifname, candidate_iface) = if suffix == 0 {
                    (base_ifname.clone(), base_iface.clone())
                } else {
                    (
                        format!("{base_ifname}_{suffix}"),
                        format!("{base_iface}_{suffix}"),
                    )
                };
                if !bindings
                    .iter()
                    .any(|b| b.iface == candidate_iface || b.ifname.as_deref() == Some(candidate_ifname.as_str()))
                {
                    break (candidate_ifname, candidate_iface);
                }
                suffix += 1;
            };
            let (hidden_ifname, hidden_iface, hidden_transition) = if is_transition {
                let base_hidden_ifname = format!("{ifname}_owe");
                let base_hidden_iface = format!("{iface}_owe");
                let mut hsuffix = 0u32;
                loop {
                    let (candidate_ifname, candidate_iface) = if hsuffix == 0 {
                        (base_hidden_ifname.clone(), base_hidden_iface.clone())
                    } else {
                        (
                            format!("{base_hidden_ifname}_{hsuffix}"),
                            format!("{base_hidden_iface}_{hsuffix}"),
                        )
                    };
                    if !bindings
                        .iter()
                        .any(|b| b.iface == candidate_iface || b.ifname.as_deref() == Some(candidate_ifname.as_str()))
                        && candidate_iface != iface
                        && candidate_ifname != ifname
                    {
                        break (Some(candidate_ifname), Some(candidate_iface), true);
                    }
                    hsuffix += 1;
                }
            } else {
                (None, None, false)
            };
            bindings.push(Binding {
                iface,
                profile: profile_name.clone(),
                device: Some(uci_device.clone()),
                ifname: Some(ifname.clone()),
                band: Some(band.clone()),
                bss_index: Some(idx as u32),
                htmode: htmode.clone(),
                txpower,
                channel,
                min_rate,
                basic_rate,
                channel_width,
                allowed_channels: allowed_channels.clone(),
                ofdma,
                mu_mimo,
                airtime_fairness,
                beacon_interval,
                dtim_period,
                hidden_ssid: false,
                owe_transition_ifname: hidden_ifname.clone(),
            });
            if hidden_transition {
                let hidden_ifname = hidden_ifname.expect("transition hidden ifname");
                let hidden_iface = hidden_iface.expect("transition hidden iface");
                bindings.push(Binding {
                    iface: hidden_iface,
                    profile: profile_name.clone(),
                    device: Some(uci_device.clone()),
                    ifname: Some(hidden_ifname),
                    band: Some(band.clone()),
                    bss_index: Some(idx as u32),
                    htmode: htmode.clone(),
                    txpower,
                    channel,
                    min_rate,
                    basic_rate,
                    channel_width,
                    allowed_channels: allowed_channels.clone(),
                    ofdma,
                    mu_mimo,
                    airtime_fairness,
                    beacon_interval,
                    dtim_period,
                    hidden_ssid: true,
                    owe_transition_ifname: Some(ifname),
                });
            }
        }
    }

    Ok(ResolvedAp {
        name: ap.name.clone(),
        country,
        floor: ap.floor.clone(),
        position: ap.position.clone(),
        height: ap.height,
        facing: ap.facing,
        bindings,
    })
}

fn kdl_value_string(v: &KdlValue) -> Option<String> {
    match v {
        KdlValue::String(s) => Some(s.clone()),
        KdlValue::Integer(i) => Some(i.to_string()),
        KdlValue::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn node_field_value<'a>(node: &'a KdlNode, names: &[&str]) -> Option<&'a KdlValue> {
    let children = node.children()?;
    for name in names {
        if let Some(child) = children.nodes().iter().find(|n| n.name().value() == *name) {
            if let Some(v) = child.get(0) {
                return Some(v);
            }
        }
    }
    None
}

fn node_field_string(node: &KdlNode, names: &[&str]) -> Option<String> {
    node_field_value(node, names).and_then(kdl_value_string)
}

fn node_field_u32(node: &KdlNode, names: &[&str]) -> Result<Option<u32>, String> {
    let Some(v) = node_field_value(node, names) else {
        return Ok(None);
    };
    match v {
        KdlValue::Integer(i) if *i >= 0 && *i <= i128::from(u32::MAX) => Ok(Some(*i as u32)),
        KdlValue::String(s) => s
            .parse::<u32>()
            .map(Some)
            .map_err(|_| format!("node '{}': invalid integer '{s}'", node.name().value())),
        _ => Err(format!("node '{}': expected integer", node.name().value())),
    }
}

fn node_field_i32(node: &KdlNode, names: &[&str]) -> Result<Option<i32>, String> {
    let Some(v) = node_field_value(node, names) else {
        return Ok(None);
    };
    match v {
        KdlValue::Integer(i) if *i >= i128::from(i32::MIN) && *i <= i128::from(i32::MAX) => Ok(Some(*i as i32)),
        KdlValue::String(s) => s
            .parse::<i32>()
            .map(Some)
            .map_err(|_| format!("node '{}': invalid integer '{s}'", node.name().value())),
        _ => Err(format!("node '{}': expected integer", node.name().value())),
    }
}

fn parse_radio_profile_node(node: &KdlNode) -> Result<(String, RadioProfileConfig), String> {
    let name = node_arg_string(node, 0).ok_or("radio-profile missing name argument")?;
    let htmode = node_field_string(node, &["htmode"]);
    let txpower = node_field_i32(node, &["txpower"])?;
    let channel = node_field_u32(node, &["channel"])?;
    let min_rate = node_field_u32(node, &["min-rate"])?;
    let basic_rate = node_field_u32(node, &["basic-rate"])?;
    let channel_width = node_field_u32(node, &["channel-width"])?;
    let ofdma = node_field_bool(node, &["ofdma"])?;
    let mu_mimo = node_field_bool(node, &["mu-mimo"])?;
    let airtime_fairness = node_field_bool(node, &["airtime-fairness"])?;
    let beacon_interval = node_field_u32(node, &["beacon-interval"])?;
    let dtim_period = node_field_u32(node, &["dtim-period"])?;
    if let Some(children) = node.children() {
        for child in children.nodes() {
            match child.name().value() {
                "htmode" | "txpower" | "channel" | "min-rate" | "basic-rate"
                | "channel-width" | "ofdma" | "mu-mimo" | "airtime-fairness"
                | "beacon-interval" | "dtim-period" => {}
                other => return Err(format!("radio-profile '{name}': unknown child node '{other}'")),
            }
        }
    }
    Ok((name, RadioProfileConfig {
        htmode, txpower, channel, min_rate, basic_rate, channel_width,
        ofdma, mu_mimo, airtime_fairness, beacon_interval, dtim_period,
    }))
}

fn parse_bool_value(node: &KdlNode, v: &KdlValue) -> Result<bool, String> {
    match v {
        KdlValue::Bool(b) => Ok(*b),
        KdlValue::String(s) => match s.as_str() {
            "enable" | "enabled" | "true" => Ok(true),
            "disable" | "disabled" | "false" => Ok(false),
            _ => Err(format!("node '{}': invalid boolean '{s}' (use enable/disable)", node.name().value())),
        },
        _ => Err(format!("node '{}': expected enable/disable", node.name().value())),
    }
}

fn node_field_bool(node: &KdlNode, names: &[&str]) -> Result<Option<bool>, String> {
    let Some(v) = node_field_value(node, names) else {
        return Ok(None);
    };
    parse_bool_value(node, v).map(Some)
}

fn node_arg_bool(node: &KdlNode, idx: usize) -> Result<Option<bool>, String> {
    let Some(v) = node.get(idx) else {
        return Ok(None);
    };
    parse_bool_value(node, v).map(Some)
}

fn node_arg_string(node: &KdlNode, idx: usize) -> Option<String> {
    node.get(idx).and_then(kdl_value_string)
}

fn node_arg_u32(node: &KdlNode, idx: usize) -> Result<Option<u32>, String> {
    let Some(v) = node.get(idx) else {
        return Ok(None);
    };
    match v {
        KdlValue::Integer(i) if *i >= 0 && *i <= i128::from(u32::MAX) => Ok(Some(*i as u32)),
        KdlValue::String(s) => s
            .parse::<u32>()
            .map(Some)
            .map_err(|_| format!("node '{}': invalid integer '{s}'", node.name().value())),
        _ => Err(format!("node '{}': expected integer", node.name().value())),
    }
}

fn node_args_u32(node: &KdlNode) -> Result<Vec<u32>, String> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while let Some(v) = node.get(idx) {
        match v {
            KdlValue::Integer(i) if *i >= 0 && *i <= i128::from(u32::MAX) => out.push(*i as u32),
            KdlValue::String(s) => {
                for part in s.split(|c: char| c == ',' || c.is_whitespace()).filter(|x| !x.is_empty()) {
                    out.push(part.parse::<u32>().map_err(|_| format!("node '{}': invalid channel '{}'", node.name().value(), part))?);
                }
            }
            _ => return Err(format!("node '{}': expected channel number", node.name().value())),
        }
        idx += 1;
    }
    Ok(out)
}

fn canonical_tunnel_mode(mode: &str) -> String {
    match mode {
        "local_breakout" => "local-breakout".into(),
        "gre" => "gre-raw-crypted".into(),
        "gre-plain" => "gre-decrypted".into(),
        other => other.into(),
    }
}

fn parse_private_psk_node(
    node: &KdlNode,
    profile: &str,
    vlans: &HashMap<String, VlanConfig>,
) -> Result<PrivatePskConfig, String> {
    let name = node_arg_string(node, 0)
        .ok_or_else(|| format!("ssid-profile '{profile}': private-psk missing name"))?;
    if name.is_empty()
        || name.len() > 24
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!(
            "ssid-profile '{profile}': private-psk name '{name}' must be 1..24 chars of letters, digits, '_', '-', '.'"
        ));
    }
    let mac = match node_field_string(node, &["mac"]) {
        Some(raw) => {
            let parsed = crate::ha::parse_mac(&raw)
                .map_err(|e| format!("ssid-profile '{profile}': private-psk '{name}': {e}"))?;
            if parsed == [0u8; 6] || parsed == [0xffu8; 6] {
                return Err(format!(
                    "ssid-profile '{profile}': private-psk '{name}': mac must not be a wildcard address"
                ));
            }
            Some(format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                parsed[0], parsed[1], parsed[2], parsed[3], parsed[4], parsed[5]
            ))
        }
        None => None,
    };
    let key = node_field_string(node, &["key"])
        .ok_or_else(|| format!("ssid-profile '{profile}': private-psk '{name}': key required"))?;
    let vlan = match node_field_string(node, &["vlan"]) {
        None => None,
        Some(raw) => {
            let raw = raw.trim();
            if let Some(vc) = vlans.get(raw) {
                Some(vc.vlan_id)
            } else if let Ok(id) = raw.parse::<u16>() {
                Some(id)
            } else {
                return Err(format!(
                    "ssid-profile '{profile}': private-psk '{name}': unknown vlan '{raw}'"
                ));
            }
        }
    };
    let client_role = node_field_string(node, &["client-role"]).filter(|s| !s.trim().is_empty());
    if let Some(children) = node.children() {
        for child in children.nodes() {
            match child.name().value() {
                "mac" | "key" | "vlan" | "client-role" => {}
                other => {
                    return Err(format!(
                        "ssid-profile '{profile}': private-psk '{name}': unknown child node '{other}'"
                    ))
                }
            }
        }
    }
    Ok(PrivatePskConfig { name, mac, key, vlan, client_role })
}

fn parse_profile_node(
    node: &KdlNode,
    vlans: &HashMap<String, VlanConfig>,
) -> Result<(String, SsidProfileConfig), String> {
    let name = node_arg_string(node, 0).ok_or("profile missing name argument")?;
    let ssid = node_field_string(node, &["ssid"]).unwrap_or_default();
    let raw_encryption = node_field_string(node, &["encryption"]).unwrap_or_default();
    let encryption = crate::encryption::canonical(&raw_encryption)
        .map(String::from)
        .unwrap_or(raw_encryption);
    let tunnel_mode = canonical_tunnel_mode(
        &node_field_string(node, &["tunnel-mode"]).unwrap_or_default(),
    );
    let dtim_period = node_field_u32(node, &["dtim-period"])?;
    let key = node_field_string(node, &["key"]).unwrap_or_default();
    let radius_server = node_field_string(node, &["radius-server"]).unwrap_or_default();
    let radius_secret = node_field_string(node, &["radius-secret"]).unwrap_or_default();
    let radius_profile = node_field_string(node, &["radius-profile"]);
    let vlan = match node_field_string(node, &["vlan"]) {
        None => None,
        Some(raw) => {
            let raw = raw.trim();
            if let Some(vc) = vlans.get(raw) {
                Some(vc.vlan_id)
            } else if let Ok(id) = raw.parse::<u16>() {
                // Numeric references remain accepted for compatibility; the
                // declared name is the canonical key.
                Some(id)
            } else {
                return Err(format!("profile '{name}': unknown vlan '{raw}'"));
            }
        }
    };
    let dynamic_vlan = node_field_bool(node, &["dynamic-vlan"])?.unwrap_or(false);
    // FT and OKC are shipped on by default; explicit `ft disable` /
    // `okc disable` remain as debugging overrides.
    let ft = node_field_bool(node, &["ft", "ieee80211r"])?.unwrap_or(true);
    let okc = node_field_bool(node, &["okc"])?.unwrap_or(true);
    let client_isolation = node_field_bool(node, &["client-isolation"])?.unwrap_or(false);
    let mobility_domain = node_field_string(node, &["mobility-domain"]);
    if let Some(md) = &mobility_domain {
        let hex_ok = md.len() == 4 && md.chars().all(|c| c.is_ascii_hexdigit());
        if !hex_ok {
            return Err(format!(
                "ssid-profile '{name}': mobility-domain must be exactly 4 hex digits (got '{md}')"
            ));
        }
    }
    let mut private_psks = Vec::new();
    let mut ppsk_names = HashSet::new();
    let mut ppsk_macs = HashSet::new();
    if let Some(children) = node.children() {
        for child in children.nodes() {
            match child.name().value() {
                "ssid" | "encryption" | "tunnel-mode" | "dtim-period" | "key"
                | "radius-server" | "radius-secret" | "radius-profile"
                | "vlan" | "dynamic-vlan"
                | "ft" | "ieee80211r" | "okc" | "client-isolation"
                | "mobility-domain" => {}
                "private-psk" => {
                    let ppsk = parse_private_psk_node(child, &name, vlans)?;
                    if !ppsk_names.insert(ppsk.name.clone()) {
                        return Err(format!(
                            "ssid-profile '{name}': duplicate private-psk '{}'", ppsk.name
                        ));
                    }
                    if let Some(mac) = &ppsk.mac {
                        if !ppsk_macs.insert(mac.clone()) {
                            return Err(format!(
                                "ssid-profile '{name}': duplicate private-psk MAC '{mac}'"
                            ));
                        }
                    }
                    private_psks.push(ppsk);
                }
                other => {
                    return Err(format!(
                        "ssid-profile '{name}': unknown child node '{other}'"
                    ))
                }
            }
        }
    }
    Ok((
        name,
        SsidProfileConfig {
            ssid,
            encryption,
            tunnel_mode,
            dtim_period,
            key,
            radius_server,
            radius_secret,
            radius_profile,
            radius_port: None,
            radius_transport: "udp".into(),
            vlan,
            dynamic_vlan,
            ft,
            okc,
            client_isolation,
            mobility_domain,
            private_psks,
        },
    ))
}

fn parse_routed_interface(node: &KdlNode) -> Result<RoutedInterfaceConfig, String> {
    let mut subnet_ipv4 = None;
    let mut subnet_ipv6 = None;
    let mut dhcp = None;
    let mut ipv6_only_preferred = None;
    let mut dhcp_relay = Vec::new();
    let mut router_advertisements = None;
    let mut name_servers = Vec::new();
    if let Some(children) = node.children() {
        for child in children.nodes() {
            match child.name().value() {
                "subnet-ipv4" => {
                    subnet_ipv4 = Some(node_arg_string(child, 0).ok_or("routed-interface: subnet-ipv4 requires CIDR")?);
                }
                "subnet-ipv6" => {
                    subnet_ipv6 = Some(node_arg_string(child, 0).ok_or("routed-interface: subnet-ipv6 requires CIDR")?);
                }
                "dhcp" => dhcp = Some(node_arg_bool(child, 0)?.ok_or("routed-interface: dhcp requires enable/disable")?),
                "ipv6-only-preferred" => {
                    ipv6_only_preferred = Some(node_arg_u32(child, 0)?.ok_or("routed-interface: ipv6-only-preferred requires seconds")?);
                }
                "dhcp-relay" => {
                    dhcp_relay.push(node_arg_string(child, 0).ok_or("routed-interface: dhcp-relay requires an IPv4 server address")?);
                }
                "router-advertisements" | "ra" => router_advertisements = Some(node_arg_bool(child, 0)?.ok_or("routed-interface: router-advertisements requires enable/disable")?),
                "name-server" => {
                    name_servers.push(node_arg_string(child, 0).ok_or("routed-interface: name-server requires an address")?);
                }
                other => return Err(format!("routed-interface: unknown child node '{other}'")),
            }
        }
    }
    Ok(RoutedInterfaceConfig {
        subnet_ipv4,
        subnet_ipv6,
        dhcp,
        ipv6_only_preferred,
        dhcp_relay,
        router_advertisements,
        name_servers: if name_servers.is_empty() { None } else { Some(name_servers) },
    })
}

pub(crate) fn validate_vlan_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("name must not be empty".into());
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(format!("invalid name '{name}' (use letters, digits, '_' or '-')"));
    }
    if name.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("invalid name '{name}' (must not be purely numeric)"));
    }
    Ok(())
}

fn parse_vlan_node(node: &KdlNode) -> Result<(String, VlanConfig), String> {
    let name = node_arg_string(node, 0).ok_or("vlan missing name argument")?;
    validate_vlan_name(&name).map_err(|e| format!("vlan '{name}': {e}"))?;
    let vlan_id = node_field_u32(node, &["vlan-id"])?
        .ok_or_else(|| format!("vlan '{name}': vlan-id required"))?;
    if !(1..=u32::from(crate::VLAN_ID_MAX)).contains(&vlan_id) {
        return Err(format!("vlan '{name}': vlan-id {vlan_id} out of range (1..=4094)"));
    }
    let vni = node_field_u32(node, &["vni"])?;
    let legacy_tunnel_mode = node_field_string(node, &["tunnel-mode"])
        .map(|m| canonical_tunnel_mode(&m))
        .filter(|m| !m.is_empty());
    let mut controller_ports: Vec<ControllerPortBinding> = Vec::new();
    let mut routed_interface: Option<RoutedInterfaceConfig> = None;
    if let Some(children) = node.children() {
        for child in children.nodes() {
            match child.name().value() {
                "vlan-id" | "vni" | "tunnel-mode" | "tagged" | "subnet" => {}
                "controller-port" => {
                    let port = node_arg_string(child, 0)
                        .ok_or("vlan: controller-port requires an interface name")?;
                    let tagged = match node_arg_string(child, 1).as_deref() {
                        Some("tagged") => true,
                        Some("untagged") | None => false,
                        Some(other) => return Err(format!("vlan '{name}': controller-port tagging must be tagged or untagged, got '{other}'")),
                    };
                    controller_ports.push(ControllerPortBinding { port, tagged });
                }
                "routed-interface" => {
                    if routed_interface.is_some() {
                        return Err(format!("vlan '{name}': duplicate routed-interface"));
                    }
                    routed_interface = Some(parse_routed_interface(child)?);
                }
                other => return Err(format!("vlan '{name}': unknown child node '{other}'")),
            }
        }
    }
    Ok((
        name,
        VlanConfig {
            vlan_id: vlan_id as u16,
            vni,
            controller_ports,
            routed_interface,
            tunnel_mode: legacy_tunnel_mode,
        },
    ))
}

struct ParsedRadios {
    profiles_2g: Option<Vec<String>>,
    profiles_5g: Option<Vec<String>>,
    profiles_6g: Option<Vec<String>>,
    radio_profile_2g: Option<String>,
    radio_profile_5g: Option<String>,
    radio_profile_6g: Option<String>,
    overrides_2g: Option<RadioProfileConfig>,
    overrides_5g: Option<RadioProfileConfig>,
    overrides_6g: Option<RadioProfileConfig>,
    allowed_2g: Option<Vec<u32>>,
    allowed_5g: Option<Vec<u32>>,
    allowed_6g: Option<Vec<u32>>,
    mdns_wired_2g: Option<bool>,
    mdns_wired_5g: Option<bool>,
    mdns_wired_6g: Option<bool>,
    mdns_wireless_2g: Option<bool>,
    mdns_wireless_5g: Option<bool>,
    mdns_wireless_6g: Option<bool>,
}

fn parse_radio_nodes(node: &KdlNode, owner: &str) -> Result<ParsedRadios, String> {
    let mut out = ParsedRadios {
        profiles_2g: None,
        profiles_5g: None,
        profiles_6g: None,
        radio_profile_2g: None,
        radio_profile_5g: None,
        radio_profile_6g: None,
        overrides_2g: None,
        overrides_5g: None,
        overrides_6g: None,
        allowed_2g: None,
        allowed_5g: None,
        allowed_6g: None,
        mdns_wired_2g: None,
        mdns_wired_5g: None,
        mdns_wired_6g: None,
        mdns_wireless_2g: None,
        mdns_wireless_5g: None,
        mdns_wireless_6g: None,
    };
    if let Some(children) = node.children() {
        for child in children.nodes() {
            if child.name().value() != "radio" {
                continue;
            }
            let band = node_arg_string(child, 0)
                .ok_or_else(|| format!("{owner}: radio requires band argument"))?;
            let mut list = Vec::new();
            let mut saw_ssid = false;
            let mut radio_profile = None;
            let mut allowed_channels: Option<Vec<u32>> = None;
            let mut overrides: Option<RadioProfileConfig> = None;
            let mut mdns_wired = None;
            let mut mdns_wireless = None;
            if let Some(rchildren) = child.children() {
                for snode in rchildren.nodes() {
                    match snode.name().value() {
                        "ssid" => {
                            let sname = node_arg_string(snode, 0)
                                .ok_or_else(|| format!("{owner}: radio '{band}': ssid missing name"))?;
                            saw_ssid = true;
                            list.push(sname);
                        }
                        "radio-profile" => {
                            let rp = node_arg_string(snode, 0).ok_or_else(|| {
                                format!("{owner}: radio '{band}': radio-profile missing name")
                            })?;
                            radio_profile = Some(rp);
                        }
                        "allowed-channels" => {
                            if !owner.starts_with("ap-group") {
                                return Err(format!("{owner}: radio '{band}': allowed-channels is only valid on ap-group"));
                            }
                            allowed_channels = Some(node_args_u32(snode)?);
                        }
                        "htmode" | "txpower" | "channel" | "min-rate" | "basic-rate"
                        | "channel-width" | "ofdma" | "mu-mimo" | "airtime-fairness"
                        | "beacon-interval" | "dtim-period" => {
                            if owner.starts_with("ap-group") {
                                return Err(format!("{owner}: radio '{band}': '{0}' override is only valid on ap", snode.name().value()));
                            }
                            let o = overrides.get_or_insert_with(RadioProfileConfig::default);
                            match snode.name().value() {
                                "htmode" => o.htmode = node_arg_string(snode, 0),
                                "txpower" => o.txpower = match snode.get(0) {
                                    Some(KdlValue::Integer(i)) => Some(i32::try_from(*i).map_err(|_| format!("{owner}: txpower out of range"))?),
                                    Some(KdlValue::String(s)) => Some(s.parse::<i32>().map_err(|_| format!("{owner}: invalid txpower '{s}'"))?),
                                    Some(_) => return Err(format!("{owner}: invalid txpower")),
                                    None => None,
                                },
                                "channel" => o.channel = node_arg_u32(snode, 0)?,
                                "min-rate" => o.min_rate = node_arg_u32(snode, 0)?,
                                "basic-rate" => o.basic_rate = node_arg_u32(snode, 0)?,
                                "channel-width" => o.channel_width = node_arg_u32(snode, 0)?,
                                "ofdma" => o.ofdma = node_arg_bool(snode, 0)?,
                                "mu-mimo" => o.mu_mimo = node_arg_bool(snode, 0)?,
                                "airtime-fairness" => o.airtime_fairness = node_arg_bool(snode, 0)?,
                                "beacon-interval" => o.beacon_interval = node_arg_u32(snode, 0)?,
                                "dtim-period" => o.dtim_period = node_arg_u32(snode, 0)?,
                                _ => {}
                            }
                        }
                        "mdns-wired-to-wireless" => {
                            mdns_wired = node_arg_bool(snode, 0)?;
                        }
                        "mdns-wireless-to-wireless" => {
                            mdns_wireless = node_arg_bool(snode, 0)?;
                        }
                        other => {
                            return Err(format!(
                                "{owner}: radio '{band}': unknown child '{other}'"
                            ))
                        }
                    }
                }
            }
            match band.as_str() {
                "2g" => {
                    if saw_ssid { out.profiles_2g = Some(list); }
                    out.radio_profile_2g = radio_profile;
                    out.overrides_2g = overrides;
                    out.allowed_2g = allowed_channels;
                    out.mdns_wired_2g = mdns_wired;
                    out.mdns_wireless_2g = mdns_wireless;
                }
                "5g" => {
                    if saw_ssid { out.profiles_5g = Some(list); }
                    out.radio_profile_5g = radio_profile;
                    out.overrides_5g = overrides;
                    out.allowed_5g = allowed_channels;
                    out.mdns_wired_5g = mdns_wired;
                    out.mdns_wireless_5g = mdns_wireless;
                }
                "6g" => {
                    if saw_ssid { out.profiles_6g = Some(list); }
                    out.radio_profile_6g = radio_profile;
                    out.overrides_6g = overrides;
                    out.allowed_6g = allowed_channels;
                    out.mdns_wired_6g = mdns_wired;
                    out.mdns_wireless_6g = mdns_wireless;
                }
                other => return Err(format!("{owner}: unknown radio band '{other}'")),
            }
        }
    }
    Ok(out)
}

fn parse_group_node(node: &KdlNode) -> Result<(String, GroupConfig), String> {
    let name = node_arg_string(node, 0).ok_or("ap-group missing name argument")?;
    let owner = format!("ap-group '{name}'");
    let radios = parse_radio_nodes(node, &owner)?;
    let mut group = GroupConfig {
        profiles_2g: radios.profiles_2g.unwrap_or_default(),
        profiles_5g: radios.profiles_5g.unwrap_or_default(),
        profiles_6g: radios.profiles_6g.unwrap_or_default(),
        radio_profile_2g: radios.radio_profile_2g,
        radio_profile_5g: radios.radio_profile_5g,
        radio_profile_6g: radios.radio_profile_6g,
        allowed_channels_2g: radios.allowed_2g.unwrap_or_default(),
        allowed_channels_5g: radios.allowed_5g.unwrap_or_default(),
        allowed_channels_6g: radios.allowed_6g.unwrap_or_default(),
        site: node_field_string(node, &["site"]),
        country: node_field_string(node, &["country"]),
        ap_ipsec: node_field_bool(node, &["ap-ipsec"])?,
        ap_wireguard: node_field_bool(node, &["ap-wireguard"])?,
        mtu: node_field_u32(node, &["mtu"])?,
        uci: HashMap::new(),
        mdns_wireless_to_wired: node_field_bool(node, &["mdns-wireless-to-wired"])?,
        mdns_wired_2g: radios.mdns_wired_2g,
        mdns_wired_5g: radios.mdns_wired_5g,
        mdns_wired_6g: radios.mdns_wired_6g,
        mdns_wireless_2g: radios.mdns_wireless_2g,
        mdns_wireless_5g: radios.mdns_wireless_5g,
        mdns_wireless_6g: radios.mdns_wireless_6g,
        beacon_snr_dbm: node_field_i32(node, &["beacon-snr-dbm"]).ok().flatten(),
        beacon_report_interval_s: node_field_u32(node, &["beacon-report-interval"])?,
        beacon_all_clients: node_field_bool(node, &["beacon-all-clients"])?,
        steer_btm: node_field_bool(node, &["steer-btm"])?,
    };
    if let Some(children) = node.children() {
        for child in children.nodes() {
            match child.name().value() {
                "uci" => {
                    let k = node_arg_string(child, 0).ok_or("uci node missing key")?;
                    let v = node_arg_string(child, 1).unwrap_or_default();
                    group.uci.insert(k, v);
                }
                "radio" | "ap-ipsec" | "ap-wireguard" | "mtu" | "country" | "site" | "mdns-wireless-to-wired"
                | "beacon-snr-dbm" | "beacon-report-interval" | "beacon-all-clients" | "steer-btm" => {}
                other => return Err(format!("{owner}: unknown child node '{other}'")),
            }
        }
    }
    Ok((name, group))
}

fn parse_ap_node(node: &KdlNode) -> Result<ApConfig, String> {
    let name = node_arg_string(node, 0).ok_or("ap missing name argument")?;
    let ap_ipsec = node_field_bool(node, &["ap-ipsec"])?;
    let mtu = node_field_u32(node, &["mtu"])?;
    let floor = node_field_string(node, &["floor"]);
    let position = node_field_string(node, &["position"]);
    let height = node_field_value(node, &["height"]).and_then(|v| match v {
        KdlValue::Float(f) => Some(*f),
        KdlValue::Integer(i) => Some(*i as f64),
        KdlValue::String(s) => s.parse::<f64>().ok(),
        _ => None,
    });
    let parse_f64_field = |names: &[&str]| -> Option<f64> {
        node_field_value(node, names).and_then(|v| match v {
            KdlValue::Float(f) => Some(*f),
            KdlValue::Integer(i) => Some(*i as f64),
            KdlValue::String(s) => s.parse::<f64>().ok(),
            _ => None,
        })
    };
    let facing = parse_f64_field(&["facing"]);
    let azimuth = parse_f64_field(&["azimuth"]);
    let elevation = parse_f64_field(&["elevation"]);
    let tx_power_dbm = parse_f64_field(&["txpower"]);
    let antenna_gain_dbi = parse_f64_field(&["antenna-gain"]);
    let antenna_profile = node_field_string(node, &["antenna-profile"]);
    let area = node_field_string(node, &["area"]);
    let radios = parse_radio_nodes(node, &format!("ap '{name}'"))?;
    let mut groups = Vec::new();
    let mut uci = HashMap::new();
    let mut bearing_calibrations = HashMap::new();
    if let Some(children) = node.children() {
        for child in children.nodes() {
            match child.name().value() {
                "ap-group" => {
                    if let Some(g) = node_arg_string(child, 0) {
                        groups.push(g);
                    }
                }
                "uci" => {
                    let k = node_arg_string(child, 0).ok_or("uci node missing key")?;
                    let v = node_arg_string(child, 1).unwrap_or_default();
                    uci.insert(k, v);
                }
                "bearing" => {
                    let band = node_arg_string(child, 0)
                        .ok_or_else(|| format!("ap '{name}': bearing missing band"))?;
                    if !matches!(band.as_str(), "2g" | "5g" | "6g") {
                        return Err(format!("ap '{name}': bearing: unknown band '{band}'"));
                    }
                    if let Some(c) = child.children() {
                        for prop in c.nodes() {
                            match prop.name().value() {
                                "antenna-spacing-mm" | "phase-offset-deg"
                                | "bearing-offset-deg" => {}
                                other => {
                                    return Err(format!(
                                        "ap '{name}': bearing '{band}': unknown child '{other}'"
                                    ));
                                }
                            }
                        }
                    }
                    let spacing = node_field_f64(child, &["antenna-spacing-mm"])?
                        .ok_or_else(|| format!(
                            "ap '{name}': bearing '{band}': antenna-spacing-mm required"
                        ))?;
                    let calibration = crate::rf::BearingCalibration {
                        antenna_spacing_mm: spacing,
                        phase_offset_deg: node_field_f64(child, &["phase-offset-deg"])?
                            .unwrap_or(0.0),
                        bearing_offset_deg: node_field_f64(child, &["bearing-offset-deg"])?
                            .unwrap_or(0.0),
                    };
                    calibration.validate(&format!("ap '{name}': bearing '{band}'"))?;
                    if bearing_calibrations.insert(band, calibration).is_some() {
                        return Err(format!("ap '{name}': duplicate bearing band"));
                    }
                }
                // mgmt-ip is silently ignored: AP endpoints come from the
                // authenticated agent connection. Older hand-written
                // configs may still carry the node.
                "radio" | "mgmt-ip" | "ap-ipsec" | "ap-wireguard" | "mtu" | "floor" | "position"
                | "height" | "facing" | "azimuth" | "elevation" | "txpower" | "antenna-gain"
                | "antenna-profile" | "country" | "site" | "mdns-wireless-to-wired"
                | "beacon-snr-dbm" | "beacon-report-interval" | "beacon-all-clients" | "steer-btm"
                | "area" => {}
                other => return Err(format!("ap '{name}': unknown child node '{other}'")),
            }
        }
    }
    Ok(ApConfig {
        name,
        groups,
        profiles_2g: radios.profiles_2g,
        profiles_5g: radios.profiles_5g,
        profiles_6g: radios.profiles_6g,
        radio_profile_2g: radios.radio_profile_2g,
        radio_profile_5g: radios.radio_profile_5g,
        radio_profile_6g: radios.radio_profile_6g,
        radio_overrides_2g: radios.overrides_2g,
        radio_overrides_5g: radios.overrides_5g,
        radio_overrides_6g: radios.overrides_6g,
        site: node_field_string(node, &["site"]),
        country: node_field_string(node, &["country"]),
        ap_ipsec,
        ap_wireguard: node_field_bool(node, &["ap-wireguard"])?,
        mtu,
        uci,
        floor,
        position,
        height,
        facing,
        azimuth,
        elevation,
        tx_power_dbm,
        antenna_gain_dbi,
        antenna_profile,
        mdns_wireless_to_wired: node_field_bool(node, &["mdns-wireless-to-wired"])?,
        mdns_wired_2g: radios.mdns_wired_2g,
        mdns_wired_5g: radios.mdns_wired_5g,
        mdns_wired_6g: radios.mdns_wired_6g,
        mdns_wireless_2g: radios.mdns_wireless_2g,
        mdns_wireless_5g: radios.mdns_wireless_5g,
        mdns_wireless_6g: radios.mdns_wireless_6g,
        beacon_snr_dbm: node_field_i32(node, &["beacon-snr-dbm"]).ok().flatten(),
        beacon_report_interval_s: node_field_u32(node, &["beacon-report-interval"])?,
        beacon_all_clients: node_field_bool(node, &["beacon-all-clients"])?,
        steer_btm: node_field_bool(node, &["steer-btm"])?,
        area,
        bearing_calibrations,
    })
}

fn parse_client_role_node(node: &KdlNode) -> Result<(String, ClientRoleConfig), String> {
    let name = node_arg_string(node, 0).ok_or("client-role missing name argument")?;
    if name.trim().is_empty() {
        return Err("client-role name must not be empty".into());
    }
    let base_acl = node_field_string(node, &["base-acl"]).unwrap_or_else(|| "outbound-only".into());
    let vlan = node_field_u32(node, &["vlan"])?.map(|v| {
        if !(1..=u32::from(crate::VLAN_ID_MAX)).contains(&v) { return Err(format!("client-role '{name}': vlan {v} out of range")); }
        Ok(v as u16)
    }).transpose()?;
    let mut rules = Vec::new();
    if let Some(children) = node.children() {
        for child in children.nodes() {
            match child.name().value() {
                "base-acl" | "vlan" => {}
                "acl" => {
                    if let Some(acl_children) = child.children() {
                        for rule_node in acl_children.nodes() {
                            if rule_node.name().value() != "rule" {
                                return Err(format!("client-role '{name}': acl unknown child '{}'", rule_node.name().value()));
                            }
                            let rule_name = node_arg_string(rule_node, 0)
                                .ok_or_else(|| format!("client-role '{name}': rule missing name"))?;
                            let mut source_prefixes = Vec::new();
                            let mut destination_prefixes = Vec::new();
                            let mut protocol = None;
                            let mut source_port = None;
                            let mut destination_port = None;
                            let mut action = "accept".to_string();
                            if let Some(rc) = rule_node.children() {
                                for f in rc.nodes() {
                                    match f.name().value() {
                                        "source-prefix" => {
                                            let p = node_arg_string(f, 0).ok_or_else(|| format!("client-role '{name}': rule '{rule_name}': source-prefix requires CIDR"))?;
                                            source_prefixes.push(p);
                                        }
                                        "destination-prefix" => {
                                            let p = node_arg_string(f, 0).ok_or_else(|| format!("client-role '{name}': rule '{rule_name}': destination-prefix requires CIDR"))?;
                                            destination_prefixes.push(p);
                                        }
                                        "protocol" => {
                                            protocol = Some(node_arg_string(f, 0).ok_or_else(|| format!("client-role '{name}': rule '{rule_name}': protocol requires value"))?);
                                        }
                                        "source-port" => {
                                            let v = node_arg_u32(f, 0)?.ok_or_else(|| format!("client-role '{name}': rule '{rule_name}': source-port requires port"))?;
                                            if v > 65535 { return Err(format!("client-role '{name}': rule '{rule_name}': source-port {v} out of range")); }
                                            source_port = Some(v as u16);
                                        }
                                        "destination-port" => {
                                            let v = node_arg_u32(f, 0)?.ok_or_else(|| format!("client-role '{name}': rule '{rule_name}': destination-port requires port"))?;
                                            if v > 65535 { return Err(format!("client-role '{name}': rule '{rule_name}': destination-port {v} out of range")); }
                                            destination_port = Some(v as u16);
                                        }
                                        "action" => {
                                            action = node_arg_string(f, 0).ok_or_else(|| format!("client-role '{name}': rule '{rule_name}': action requires value"))?;
                                        }
                                        other => return Err(format!("client-role '{name}': rule '{rule_name}': unknown child '{other}'")),
                                    }
                                }
                            }
                            rules.push(ClientAclRuleConfig {
                                name: rule_name,
                                source_prefixes,
                                destination_prefixes,
                                protocol,
                                source_port,
                                destination_port,
                                action,
                            });
                        }
                    }
                }
                other => return Err(format!("client-role '{name}': unknown child node '{other}'")),
            }
        }
    }
    Ok((name, ClientRoleConfig { base_acl, vlan, rules }))
}

/// Parse the KDL fleet configuration format (hierarchical child statements).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn parse_kdl(text: &str) -> Result<FleetConfig, String> {
    let doc: KdlDocument = text.parse().map_err(|e| format!("KDL parse: {e}"))?;
    let mut sites: HashMap<String, Site> = HashMap::new();
    let mut syslog: Option<SyslogConfig> = None;
    let mut ssid_profiles = HashMap::new();
    let mut ui_users = HashMap::new();
    let mut root_ui_user_nodes = Vec::new();
    let mut api_keys = HashMap::new();
    let mut root_api_key_nodes = Vec::new();
    let mut radio_profiles = HashMap::new();
    let mut radius_profiles = HashMap::new();
    let mut vlans = HashMap::new();
    let mut groups = HashMap::new();
    let mut areas: HashMap<String, AreaConfig> = HashMap::new();
    let mut mdns_devices: HashMap<String, MdnsDeviceConfig> = HashMap::new();
    let mut root_mdns_device_nodes = Vec::new();
    let mut blacklist: HashMap<String, BlacklistConfig> = HashMap::new();
    let mut client_roles: HashMap<String, ClientRoleConfig> = HashMap::new();
    let mut floorplans: HashMap<String, crate::rf::Floorplan> = HashMap::new();
    let mut root_client_role_nodes = Vec::new();
    let mut aps = Vec::new();
    let mut root_ap_nodes = Vec::new();
    let mut root_profile_nodes = Vec::new();
    let mut root_radio_profile_nodes = Vec::new();
    let mut root_group_nodes = Vec::new();
    let mut root_vlan_nodes = Vec::new();

    for node in doc.nodes() {
        match node.name().value() {
            "site" => {
                let name = node_arg_string(node, 0).ok_or("site missing name")?;
                if sites.contains_key(&name) {
                    return Err(format!("duplicate site '{name}'"));
                }
                let country = node_field_string(node, &["country"]);
                let probe_domain = node_field_string(node, &["probe-domain"]);
                let mut name_servers = Vec::new();
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        match child.name().value() {
                            "country" | "probe-domain" => {}
                            "name-server" => {
                                let ns = node_arg_string(child, 0)
                                    .ok_or("site: name-server requires an address")?;
                                name_servers.push(ns);
                            }
                            other => return Err(format!("site: unknown child node '{other}'")),
                        }
                    }
                }
                sites.insert(name.clone(), Site { name, country, probe_domain, name_servers });
            }
            "syslog" => {
                if syslog.is_some() { return Err("duplicate syslog node".into()); }
                let enabled = node_field_bool(node, &["enabled"])?.unwrap_or(true);
                let host = node_field_string(node, &["host"]).unwrap_or_default();
                let port_u32 = node_field_u32(node, &["port"])?.unwrap_or(DEFAULT_SYSLOG_TLS_PORT);
                let port = u16::try_from(port_u32)
                    .map_err(|_| format!("syslog: port {port_u32} out of range"))?;
                let ca = node_field_string(node, &["ca"]);
                let cert = node_field_string(node, &["cert"]);
                let key = node_field_string(node, &["key"]);
                let facility = node_field_string(node, &["facility"]).unwrap_or_else(|| "local0".into());
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        match child.name().value() {
                            "enabled" | "host" | "port" | "ca" | "cert" | "key" | "facility" => {}
                            other => return Err(format!("syslog: unknown child node '{other}'")),
                        }
                    }
                }
                syslog = Some(SyslogConfig { enabled, host, port, ca, cert, key, facility });
            }
            "areas" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() != "area" {
                            return Err(format!("areas: unknown child node '{}'", child.name().value()));
                        }
                        let name = node_arg_string(child, 0)
                            .ok_or("area missing name argument")?;
                        if name.trim().is_empty() {
                            return Err("area name must not be empty".into());
                        }
                        if areas.contains_key(&name) {
                            return Err(format!("duplicate area '{name}'"));
                        }
                        let description = node_field_string(child, &["description"]);
                        if let Some(gc) = child.children() {
                            for g in gc.nodes() {
                                match g.name().value() {
                                    "description" => {}
                                    other => return Err(format!("area '{name}': unknown child node '{other}'")),
                                }
                            }
                        }
                        areas.insert(name, AreaConfig { description });
                    }
                }
            }
            "floorplan" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() != "floor" {
                            return Err(format!("floorplan: unknown child node '{}'", child.name().value()));
                        }
                        let (id, fp) = parse_floor_node(child)?;
                        if floorplans.contains_key(&id) {
                            return Err(format!("duplicate floor '{id}'"));
                        }
                        floorplans.insert(id, fp);
                    }
                }
            }
            "floorplans" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() == "floor" {
                            let (id, fp) = parse_floor_node(child)?;
                            if floorplans.contains_key(&id) {
                                return Err(format!("duplicate floor '{id}'"));
                            }
                            floorplans.insert(id, fp);
                            continue;
                        }
                        if child.name().value() != "floorplan" {
                            return Err(format!("floorplans: unknown child node '{}'", child.name().value()));
                        }
                        let id = node_arg_string(child, 0)
                            .ok_or("floorplan missing id argument")?;
                        if id.trim().is_empty() {
                            return Err("floorplan id must not be empty".into());
                        }
                        if floorplans.contains_key(&id) {
                            return Err(format!("duplicate floorplan '{id}'"));
                        }
                        let json = child.children()
                            .and_then(|c| c.nodes().iter().find(|n| n.name().value() == "json"))
                            .and_then(|n| node_arg_string(n, 0))
                            .ok_or_else(|| format!("floorplan '{id}': json value required"))?;
                        let mut fp: crate::rf::Floorplan = serde_json::from_str(&json)
                            .map_err(|e| format!("floorplan '{id}': invalid JSON: {e}"))?;
                        fp.floor.clone_from(&id);
                        fp.validate().map_err(|e| format!("floorplan '{id}': {e}"))?;
                        floorplans.insert(id, fp);
                    }
                }
            }
            "ui-users" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() == "ui-user" {
                            root_ui_user_nodes.push(child);
                        } else {
                            return Err(format!("ui-users: unknown child '{}'", child.name().value()));
                        }
                    }
                }
            }
            "ui-user" => root_ui_user_nodes.push(node),
            "api-keys" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() == "api-key" {
                            root_api_key_nodes.push(child);
                        } else {
                            return Err(format!("api-keys: unknown child '{}'", child.name().value()));
                        }
                    }
                }
            }
            "radio-profiles" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() == "radio-profile" {
                            root_radio_profile_nodes.push(child);
                        } else {
                            return Err(format!("radio-profiles: unknown child '{}'", child.name().value()));
                        }
                    }
                }
            }
            "radius-profiles" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() != "radius-profile" {
                            return Err(format!("radius-profiles: unknown child node '{}'", child.name().value()));
                        }
                        let name = node_arg_string(child, 0)
                            .ok_or("radius-profile missing name argument")?;
                        if name.trim().is_empty() {
                            return Err("radius-profile name must not be empty".into());
                        }
                        if radius_profiles.contains_key(&name) {
                            return Err(format!("duplicate radius-profile '{name}'"));
                        }
                        let server = node_field_string(child, &["server"]).unwrap_or_default();
                        let secret = node_field_string(child, &["secret"]).unwrap_or_default();
                        let port = match node_field_u32(child, &["port"])? {
                            None => None,
                            Some(p) => Some(u16::try_from(p)
                                .map_err(|_| format!("radius-profile '{name}': port {p} out of range"))?),
                        };
                        let ca = node_field_string(child, &["ca"]).unwrap_or_default();
                        let cert = node_field_string(child, &["cert"]).unwrap_or_default();
                        let key = node_field_string(child, &["key"]).unwrap_or_default();
                        let server_name = node_field_string(child, &["server-name"]);
                        let transport = node_field_string(child, &["transport"])
                            .unwrap_or_else(|| "udp".into())
                            .to_ascii_lowercase();
                        if transport != "udp" && transport != "radsec" {
                            return Err(format!(
                                "radius-profile '{name}': transport must be 'udp' or 'radsec'"
                            ));
                        }
                        if let Some(children) = child.children() {
                            for prop in children.nodes() {
                                match prop.name().value() {
                                    "server" | "port" | "secret" | "transport"
                                    | "ca" | "cert" | "key" | "server-name" => {}
                                    other => return Err(format!(
                                        "radius-profile '{name}': unknown child node '{other}'"
                                    )),
                                }
                            }
                        }
                        if server.trim().is_empty() || secret.is_empty() {
                            return Err(format!(
                                "radius-profile '{name}': server and secret are required"
                            ));
                        }
                        if cert.trim().is_empty() != key.trim().is_empty() {
                            return Err(format!(
                                "radius-profile '{name}': cert and key must both be provided"
                            ));
                        }
                        radius_profiles.insert(name, RadiusProfileConfig {
                            server, port, secret, transport, ca, cert, key, server_name,
                        });
                    }
                }
            }
            "ssid-profiles" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() == "ssid-profile" {
                            root_profile_nodes.push(child);
                        } else {
                            return Err(format!("ssid-profiles: unknown child '{}'", child.name().value()));
                        }
                    }
                }
            }
            "vlans" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() == "vlan" {
                            root_vlan_nodes.push(child);
                        } else {
                            return Err(format!("vlans: unknown child '{}'", child.name().value()));
                        }
                    }
                }
            }
            "ap-groups" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() == "ap-group" {
                            root_group_nodes.push(child);
                        } else {
                            return Err(format!("ap-groups: unknown child '{}'", child.name().value()));
                        }
                    }
                }
            }
            "mdns-devices" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() == "mdns-device" {
                            root_mdns_device_nodes.push(child);
                        } else {
                            return Err(format!("mdns-devices: unknown child '{}'", child.name().value()));
                        }
                    }
                }
            }
            "mdns-device" => root_mdns_device_nodes.push(node),
            "client-roles" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() == "client-role" {
                            root_client_role_nodes.push(child);
                        } else {
                            return Err(format!("client-roles: unknown child '{}'", child.name().value()));
                        }
                    }
                }
            }
            "client-role" => root_client_role_nodes.push(node),
            "blacklist" => {
                let raw_mac = node_arg_string(node, 0)
                    .ok_or("blacklist entry missing MAC argument")?;
                let parsed = crate::ha::parse_mac(&raw_mac)
                    .map_err(|e| format!("blacklist '{raw_mac}': {e}"))?;
                let mac = format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    parsed[0], parsed[1], parsed[2], parsed[3], parsed[4], parsed[5]);
                let reason = node_field_string(node, &["reason"])
                    .map(|r| r.trim().to_string())
                    .filter(|r| !r.is_empty());
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        match child.name().value() {
                            "reason" => {}
                            other => return Err(format!("blacklist '{mac}': unknown child node '{other}'")),
                        }
                    }
                }
                if blacklist.insert(mac.clone(), BlacklistConfig { reason }).is_some() {
                    return Err(format!("duplicate blacklist entry '{mac}'"));
                }
            }
            "ap" => root_ap_nodes.push(node),
            "api-key" => root_api_key_nodes.push(node),
            "ssid-profile" => root_profile_nodes.push(node),
            "radio-profile" => root_radio_profile_nodes.push(node),
            "vlan" => root_vlan_nodes.push(node),
            "ap-group" => root_group_nodes.push(node),
            other => return Err(format!("unknown top-level node '{other}'")),
        }
    }
    if sites.is_empty() { return Err("missing site node".into()); }
    for node in root_ui_user_nodes {
        let name = node_arg_string(node, 0).ok_or("ui-user missing name argument")?;
        let password_hash = node_field_string(node, &["password-hash"]).unwrap_or_default();
        let role = node_field_string(node, &["role"])
            .ok_or_else(|| format!("ui-user '{name}': role is required"))?;
        let disabled = node_field_bool(node, &["disabled"])?.unwrap_or(false);
        if let Some(children) = node.children() {
            for child in children.nodes() {
                match child.name().value() {
                    "password-hash" | "role" | "disabled" => {}
                    other => return Err(format!("ui-user '{name}': unknown child node '{other}'")),
                }
            }
        }
        if ui_users.insert(name.clone(), UiUserConfig { password_hash, role, disabled }).is_some() {
            return Err(format!("duplicate ui-user '{name}'"));
        }
    }
    for node in root_api_key_nodes {
        let name = node_arg_string(node, 0).ok_or("api-key missing name argument")?;
        let key = node_field_string(node, &["key"]).unwrap_or_default();
        let key_hash = node_field_string(node, &["key-hash"]).filter(|h| !h.is_empty());
        let role = node_field_string(node, &["role"]).unwrap_or_else(|| "redacted-viewer".into());
        if let Some(children) = node.children() {
            for child in children.nodes() {
                match child.name().value() {
                    "key" | "key-hash" | "role" => {}
                    other => return Err(format!("api-key '{name}': unknown child node '{other}'")),
                }
            }
        }
        if api_keys.insert(name.clone(), ApiKeyConfig { key, key_hash, role }).is_some() {
            return Err(format!("duplicate api-key '{name}'"));
        }
    }
    for node in root_radio_profile_nodes {
        let (name, rp) = parse_radio_profile_node(node)?;
        if radio_profiles.insert(name.clone(), rp).is_some() {
            return Err(format!("duplicate radio-profile '{name}'"));
        }
    }
    let mut vlan_ids: HashMap<u16, String> = HashMap::new();
    for node in root_vlan_nodes {
        let (name, v) = parse_vlan_node(node)?;
        if let Some(other) = vlan_ids.insert(v.vlan_id, name.clone()) {
            return Err(format!(
                "duplicate vlan-id {} (vlans '{other}' and '{name}')",
                v.vlan_id
            ));
        }
        if vlans.insert(name.clone(), v).is_some() {
            return Err(format!("duplicate vlan '{name}'"));
        }
    }
    for node in root_profile_nodes {
        let (name, p) = parse_profile_node(node, &vlans)?;
        if ssid_profiles.insert(name.clone(), p).is_some() {
            return Err(format!("duplicate ssid-profile '{name}'"));
        }
    }
    for node in root_group_nodes {
        let (name, g) = parse_group_node(node)?;
        if groups.insert(name.clone(), g).is_some() {
            return Err(format!("duplicate group '{name}'"));
        }
    }
    for node in root_mdns_device_nodes {
        let name = node_arg_string(node, 0).ok_or("mdns-device missing name argument")?;
        if name.trim().is_empty() {
            return Err("mdns-device name must not be empty".into());
        }
        let mut mac: Option<String> = None;
        let mut lookup_areas: Vec<String> = Vec::new();
        let mut services: Vec<String> = Vec::new();
        let mut vlan: Option<u16> = None;
        if let Some(children) = node.children() {
            for child in children.nodes() {
                match child.name().value() {
                    "mac" => {
                        if mac.is_some() { return Err(format!("mdns-device '{name}': duplicate mac")); }
                        let raw = node_arg_string(child, 0).ok_or_else(|| format!("mdns-device '{name}': mac value required"))?;
                        let parsed = crate::ha::parse_mac(&raw).map_err(|e| format!("mdns-device '{name}': {e}"))?;
                        mac = Some(format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                            parsed[0], parsed[1], parsed[2], parsed[3], parsed[4], parsed[5]));
                    }
                    "lookup-area" => {
                        let a = node_arg_string(child, 0).ok_or_else(|| format!("mdns-device '{name}': lookup-area value required"))?;
                        if a.trim().is_empty() { return Err(format!("mdns-device '{name}': lookup-area must not be empty")); }
                        lookup_areas.push(a);
                    }
                    "service" => {
                        let s = node_arg_string(child, 0).ok_or_else(|| format!("mdns-device '{name}': service value required"))?;
                        services.push(crate::mdns::canonical_service(&s).map_err(|e| format!("mdns-device '{name}': {e}"))?);
                    }
                    "vlan" => {
                        // One VLAN per entry: the same MAC on another VLAN is
                        // a different mDNS identity and gets its own entry,
                        // with its own lookup areas.
                        if vlan.is_some() { return Err(format!("mdns-device '{name}': duplicate vlan (one entry per device + vlan)")); }
                        let v: u16 = node_arg_string(child, 0)
                            .ok_or_else(|| format!("mdns-device '{name}': vlan value required"))?
                            .parse()
                            .map_err(|_| format!("mdns-device '{name}': invalid vlan"))?;
                        if !(1..=crate::VLAN_ID_MAX).contains(&v) {
                            return Err(format!("mdns-device '{name}': vlan {v} out of range"));
                        }
                        vlan = Some(v);
                    }
                    other => return Err(format!("mdns-device '{name}': unknown child node '{other}'")),
                }
            }
        }
        let mac = mac.ok_or_else(|| format!("mdns-device '{name}': mac required"))?;
        lookup_areas.sort();
        lookup_areas.dedup();
        services.sort();
        services.dedup();
        if mdns_devices.insert(name.clone(), MdnsDeviceConfig { mac, vlan, lookup_areas, services }).is_some() {
            return Err(format!("duplicate mdns-device '{name}'"));
        }
    }
    for node in root_client_role_nodes {
        let (name, role) = parse_client_role_node(node)?;
        if client_roles.insert(name.clone(), role).is_some() {
            return Err(format!("duplicate client-role '{name}'"));
        }
    }
    for node in root_ap_nodes {
        aps.push(parse_ap_node(node)?);
    }
    // Real AP positions live on the `ap` nodes; floorplan placement entries
    // are only kept for unprovisioned/planned APs.
    let configured_aps: HashSet<String> = aps.iter().map(|a| a.name.clone()).collect();
    for fp in floorplans.values_mut() {
        fp.ap_placements.retain(|p| !configured_aps.contains(&p.ap));
        for ap in &aps {
            if ap.floor.as_deref() != Some(fp.floor.as_str()) { continue; }
            let Some(pos) = ap.position.as_deref() else { continue; };
            let parts: Vec<&str> = pos.split([',', ' ']).filter(|s| !s.is_empty()).collect();
            if parts.len() < 2 { continue; }
            let (Ok(x), Ok(y)) = (parts[0].parse::<f64>(), parts[1].parse::<f64>()) else { continue; };
            fp.ap_placements.push(crate::rf::ApPlacement {
                ap: ap.name.clone(),
                x: crate::rf::mm_to_m(x),
                y: crate::rf::mm_to_m(y),
                height_m: crate::rf::mm_to_m(ap.height.unwrap_or(3000.0)),
                facing_deg: ap.facing,
                azimuth_deg: ap.azimuth.or(ap.facing),
                elevation_deg: ap.elevation,
                tx_power_dbm: ap.tx_power_dbm,
                antenna_gain_dbi: ap.antenna_gain_dbi,
                antenna_profile: ap.antenna_profile.clone(),
            });
        }
        fp.validate().map_err(|e| format!("floor '{}': {e}", fp.floor))?;
    }
    Ok(FleetConfig { sites, syslog, ui_users, api_keys, radio_profiles, radius_profiles, ssid_profiles, vlans, groups, areas, mdns_devices, blacklist, client_roles, aps, floorplans })
}

fn push_stmt(doc: &mut KdlDocument, name: &str, value: KdlValue) {
    let mut n = KdlNode::new(name);
    n.push(KdlEntry::new(value));
    doc.nodes_mut().push(n);
}

fn push_stmt_str(doc: &mut KdlDocument, name: &str, value: &str) {
    push_stmt(doc, name, KdlValue::from(value));
}

fn push_stmt_opt_str(doc: &mut KdlDocument, name: &str, value: Option<&String>) {
    if let Some(v) = value {
        push_stmt_str(doc, name, v);
    }
}

fn push_stmt_opt_u32(doc: &mut KdlDocument, name: &str, value: Option<u32>) {
    if let Some(v) = value {
        push_stmt(doc, name, KdlValue::from(i128::from(v)));
    }
}

fn push_stmt_opt_i32(doc: &mut KdlDocument, name: &str, value: Option<i32>) {
    if let Some(v) = value {
        push_stmt(doc, name, KdlValue::from(i128::from(v)));
    }
}

fn push_stmt_bool(doc: &mut KdlDocument, name: &str, value: bool) {
    push_stmt_str(doc, name, if value { "enable" } else { "disable" });
}

fn kdl_f64(v: &KdlValue) -> Option<f64> {
    match v {
        KdlValue::Float(f) => Some(*f),
        KdlValue::Integer(i) => Some(*i as f64),
        KdlValue::String(s) => s.parse::<f64>().ok(),
        _ => None,
    }
}

fn node_field_f64(node: &KdlNode, names: &[&str]) -> Result<Option<f64>, String> {
    let Some(v) = node_field_value(node, names) else { return Ok(None); };
    kdl_f64(v).map(Some).ok_or_else(|| format!("node '{}': expected number", node.name().value()))
}

fn node_args_pair_mm(node: &KdlNode) -> Result<(f64, f64), String> {
    let x = node.get(0).and_then(kdl_f64)
        .ok_or_else(|| format!("node '{}': expected x y in mm", node.name().value()))?;
    let y = node.get(1).and_then(kdl_f64)
        .ok_or_else(|| format!("node '{}': expected x y in mm", node.name().value()))?;
    Ok((crate::rf::mm_to_m(x), crate::rf::mm_to_m(y)))
}

fn push_pair_mm(doc: &mut KdlDocument, name: &str, x: f64, y: f64) {
    let mut n = KdlNode::new(name);
    n.push(KdlEntry::new(KdlValue::from(i128::from(crate::rf::m_to_mm(x)))));
    n.push(KdlEntry::new(KdlValue::from(i128::from(crate::rf::m_to_mm(y)))));
    doc.nodes_mut().push(n);
}

fn push_stmt_f64(doc: &mut KdlDocument, name: &str, value: f64) {
    push_stmt(doc, name, KdlValue::from(value));
}

fn push_stmt_opt_f64(doc: &mut KdlDocument, name: &str, value: Option<f64>) {
    if let Some(v) = value { push_stmt_f64(doc, name, v); }
}

/// Apply hierarchical KDL formatting to a floorplan subtree.
///
/// Mirrors `config::push_kdl_child`: every node carries its trailing newline,
/// so only the first child of a document gets a leading newline. Subsequent
/// siblings start with indentation alone; adding another leading newline
/// would produce blank lines between every statement.
pub(crate) fn format_kdl_node_tree(node: &mut KdlNode, leading: &str) {
    if let Some(fmt) = node.format_mut() {
        fmt.leading = leading.to_string();
        fmt.before_children = " ".into();
        fmt.trailing = "\n".into();
    }
    let parent_indent = leading.strip_prefix('\n').unwrap_or(leading).to_string();
    let child_indent = format!("{parent_indent}    ");
    if let Some(children) = node.children_mut().as_mut() {
        if let Some(cf) = children.format_mut() {
            cf.leading.clear();
            cf.trailing.clone_from(&parent_indent);
        } else {
            children.set_format(kdl::KdlDocumentFormat {
                leading: String::new(),
                trailing: parent_indent,
            });
        }
        for (idx, child) in children.nodes_mut().iter_mut().enumerate() {
            let child_leading = if idx == 0 {
                format!("\n{child_indent}")
            } else {
                child_indent.clone()
            };
            format_kdl_node_tree(child, &child_leading);
        }
    }
}

/// Serialize one floorplan record as structured KDL under `floorplan { floor "..." { ... } }`.
/// AP placements for configured APs live on the `ap` nodes and are not duplicated.
pub(crate) fn floorplan_to_kdl_node(
    id: &str,
    fp: &crate::rf::Floorplan,
    fleet_aps: &HashSet<String>,
) -> KdlNode {
    let mut n = KdlNode::new("floor");
    n.push(KdlEntry::new(KdlValue::from(id)));
    let mut cc = KdlDocument::new();
    if !fp.name.is_empty() { push_stmt_str(&mut cc, "name", &fp.name); }
    if !fp.site.is_empty() { push_stmt_str(&mut cc, "site", &fp.site); }
    push_stmt(&mut cc, "width-mm", KdlValue::from(i128::from(crate::rf::m_to_mm(fp.width_m))));
    push_stmt(&mut cc, "height-mm", KdlValue::from(i128::from(crate::rf::m_to_mm(fp.height_m))));
    push_stmt_opt_str(&mut cc, "background", fp.background.as_ref());
    push_stmt_opt_str(&mut cc, "default-wall-profile", fp.default_wall_profile.as_ref());
    push_stmt_f64(&mut cc, "default-wall-attenuation-db", fp.default_wall_attenuation_db);
    push_stmt_f64(&mut cc, "floor-attenuation-db", fp.floor_attenuation_db);
    for w in &fp.walls {
        let mut wn = KdlNode::new("wall");
        wn.push(KdlEntry::new(KdlValue::from(w.id.as_str())));
        let mut wc = KdlDocument::new();
        push_pair_mm(&mut wc, "start", w.start.x, w.start.y);
        push_pair_mm(&mut wc, "end", w.end.x, w.end.y);
        push_stmt_opt_str(&mut wc, "profile", w.profile.as_ref());
        push_stmt_opt_f64(&mut wc, "attenuation-db", w.attenuation_db);
        wn.set_children(wc);
        cc.nodes_mut().push(wn);
    }
    for h in &fp.holes {
        let mut hn = KdlNode::new("hole");
        let mut hc = KdlDocument::new();
        for pt in &h.points { push_pair_mm(&mut hc, "point", pt.x, pt.y); }
        hn.set_children(hc);
        cc.nodes_mut().push(hn);
    }
    for a in &fp.areas {
        let mut an = KdlNode::new("area");
        an.push(KdlEntry::new(KdlValue::from(a.area.as_str())));
        let mut ac = KdlDocument::new();
        for pt in &a.points { push_pair_mm(&mut ac, "point", pt.x, pt.y); }
        an.set_children(ac);
        cc.nodes_mut().push(an);
    }
    for p in &fp.ap_placements {
        if fleet_aps.contains(&p.ap) { continue; }
        let mut apn = KdlNode::new("ap");
        apn.push(KdlEntry::new(KdlValue::from(p.ap.as_str())));
        let mut apc = KdlDocument::new();
        push_pair_mm(&mut apc, "position", p.x, p.y);
        push_stmt(&mut apc, "height-mm", KdlValue::from(i128::from(crate::rf::m_to_mm(p.height_m))));
        push_stmt_opt_f64(&mut apc, "facing-deg", p.facing_deg);
        push_stmt_opt_f64(&mut apc, "azimuth-deg", p.azimuth_deg);
        push_stmt_opt_f64(&mut apc, "elevation-deg", p.elevation_deg);
        push_stmt_opt_f64(&mut apc, "tx-power-dbm", p.tx_power_dbm);
        push_stmt_opt_f64(&mut apc, "antenna-gain-dbi", p.antenna_gain_dbi);
        push_stmt_opt_str(&mut apc, "antenna-profile", p.antenna_profile.as_ref());
        apn.set_children(apc);
        cc.nodes_mut().push(apn);
    }
    n.set_children(cc);
    n
}

fn parse_floor_node(node: &KdlNode) -> Result<(String, crate::rf::Floorplan), String> {
    let id = node_arg_string(node, 0).ok_or("floor missing id argument")?;
    if id.trim().is_empty() { return Err("floor id must not be empty".into()); }
    let width_mm = node_field_f64(node, &["width-mm"])?
        .ok_or_else(|| format!("floor '{id}': width-mm required"))?;
    let height_mm = node_field_f64(node, &["height-mm"])?
        .ok_or_else(|| format!("floor '{id}': height-mm required"))?;
    let background = node_field_string(node, &["background"]);
    let mut fp = crate::rf::Floorplan {
        floor: id.clone(),
        site: node_field_string(node, &["site"]).unwrap_or_default(),
        holes: Vec::new(),
        name: node_field_string(node, &["name"]).unwrap_or_else(|| id.clone()),
        width_m: crate::rf::mm_to_m(width_mm),
        height_m: crate::rf::mm_to_m(height_mm),
        image_svg: background.as_deref().and_then(crate::floorplan_import::read_svg_background),
        background,
        walls: Vec::new(),
        ap_placements: Vec::new(),
        areas: Vec::new(),
        default_wall_profile: node_field_string(node, &["default-wall-profile"]),
        default_wall_attenuation_db: node_field_f64(node, &["default-wall-attenuation-db"])?.unwrap_or(0.0),
        floor_attenuation_db: node_field_f64(node, &["floor-attenuation-db"])?.unwrap_or(0.0),
    };
    if let Some(children) = node.children() {
        for child in children.nodes() {
            match child.name().value() {
                "name" | "site" | "width-mm" | "height-mm" | "background"
                | "default-wall-profile" | "default-wall-attenuation-db" | "floor-attenuation-db" => {}
                "wall" => {
                    let wid = node_arg_string(child, 0).ok_or_else(|| format!("floor '{id}': wall missing id"))?;
                    let mut start = None;
                    let mut end = None;
                    if let Some(wc) = child.children() {
                        for f in wc.nodes() {
                            match f.name().value() {
                                "start" => start = Some(node_args_pair_mm(f)?),
                                "end" => end = Some(node_args_pair_mm(f)?),
                                "profile" | "attenuation-db" => {}
                                other => return Err(format!("floor '{id}': wall '{wid}': unknown child '{other}'")),
                            }
                        }
                    }
                    let (sx, sy) = start.ok_or_else(|| format!("floor '{id}': wall '{wid}' missing start"))?;
                    let (ex, ey) = end.ok_or_else(|| format!("floor '{id}': wall '{wid}' missing end"))?;
                    fp.walls.push(crate::rf::Wall {
                        id: wid,
                        start: crate::rf::Point2 { x: sx, y: sy },
                        end: crate::rf::Point2 { x: ex, y: ey },
                        profile: node_field_string(child, &["profile"]),
                        attenuation_db: node_field_f64(child, &["attenuation-db"])?,
                    });
                }
                "hole" => {
                    let mut points = Vec::new();
                    if let Some(hc) = child.children() {
                        for f in hc.nodes() {
                            if f.name().value() != "point" {
                                return Err(format!("floor '{id}': hole: unknown child '{}'", f.name().value()));
                            }
                            let (x, y) = node_args_pair_mm(f)?;
                            points.push(crate::rf::Point2 { x, y });
                        }
                    }
                    fp.holes.push(crate::rf::FloorHole { points });
                }
                "area" => {
                    let area = node_arg_string(child, 0).ok_or_else(|| format!("floor '{id}': area missing name"))?;
                    let mut points = Vec::new();
                    if let Some(ac) = child.children() {
                        for f in ac.nodes() {
                            if f.name().value() != "point" {
                                return Err(format!("floor '{id}': area '{area}': unknown child '{}'", f.name().value()));
                            }
                            let (x, y) = node_args_pair_mm(f)?;
                            points.push(crate::rf::Point2 { x, y });
                        }
                    }
                    fp.areas.push(crate::rf::AreaPolygon { area, points });
                }
                "ap" => {
                    let ap = node_arg_string(child, 0).ok_or_else(|| format!("floor '{id}': ap missing name"))?;
                    let pos_node = child.children().and_then(|c| c.nodes().iter().find(|n| n.name().value() == "position"))
                        .ok_or_else(|| format!("floor '{id}': ap '{ap}' missing position"))?;
                    let (x, y) = node_args_pair_mm(pos_node)?;
                    if let Some(ac) = child.children() {
                        for f in ac.nodes() {
                            match f.name().value() {
                                "position" | "height-mm" | "facing-deg" | "azimuth-deg" | "elevation-deg"
                                | "tx-power-dbm" | "antenna-gain-dbi" | "antenna-profile" => {}
                                other => return Err(format!("floor '{id}': ap '{ap}': unknown child '{other}'")),
                            }
                        }
                    }
                    fp.ap_placements.push(crate::rf::ApPlacement {
                        ap,
                        x, y,
                        height_m: crate::rf::mm_to_m(node_field_f64(child, &["height-mm"])?.unwrap_or(3000.0)),
                        facing_deg: node_field_f64(child, &["facing-deg"])?,
                        azimuth_deg: node_field_f64(child, &["azimuth-deg"])?,
                        elevation_deg: node_field_f64(child, &["elevation-deg"])?,
                        tx_power_dbm: node_field_f64(child, &["tx-power-dbm"])?,
                        antenna_gain_dbi: node_field_f64(child, &["antenna-gain-dbi"])?,
                        antenna_profile: node_field_string(child, &["antenna-profile"]),
                    });
                }
                other => return Err(format!("floor '{id}': unknown child node '{other}'")),
            }
        }
    }
    fp.validate().map_err(|e| format!("floor '{id}': {e}"))?;
    Ok((id, fp))
}

/// Render a `FleetConfig` to the KDL fleet configuration format.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn render_kdl(fleet: &FleetConfig) -> Result<String, String> {
    let mut doc = KdlDocument::new();
    let mut site_names: Vec<&String> = fleet.sites.keys().collect();
    site_names.sort();
    for name in site_names {
        let s = &fleet.sites[name];
        let mut site = KdlNode::new("site");
        site.push(KdlEntry::new(KdlValue::from(s.name.as_str())));
        let mut sc = KdlDocument::new();
        push_stmt_opt_str(&mut sc, "country", s.country.as_ref());
        push_stmt_opt_str(&mut sc, "probe-domain", s.probe_domain.as_ref());
        for ns in &s.name_servers {
            push_stmt_str(&mut sc, "name-server", ns);
        }
        if !sc.nodes().is_empty() { site.set_children(sc); }
        doc.nodes_mut().push(site);
    }

    if !fleet.areas.is_empty() {
        let mut names: Vec<&String> = fleet.areas.keys().collect();
        names.sort();
        let mut areas_node = KdlNode::new("areas");
        let mut ac = KdlDocument::new();
        for name in names {
            let mut n = KdlNode::new("area");
            n.push(KdlEntry::new(KdlValue::from(name.as_str())));
            let mut cc = KdlDocument::new();
            if let Some(d) = &fleet.areas[name].description {
                push_stmt_str(&mut cc, "description", d);
            }
            if !cc.nodes().is_empty() {
                n.set_children(cc);
            }
            ac.nodes_mut().push(n);
        }
        areas_node.set_children(ac);
        doc.nodes_mut().push(areas_node);
    }

    if !fleet.floorplans.is_empty() {
        let mut names: Vec<&String> = fleet.floorplans.keys().collect();
        names.sort();
        let mut cont = KdlNode::new("floorplan");
        if let Some(fmt) = cont.format_mut() {
            fmt.leading = "\n".into();
            fmt.before_children = " ".into();
            fmt.trailing = "\n".into();
        }
        let mut cd = KdlDocument::new();
        let ap_names: HashSet<String> = fleet.aps.iter().map(|a| a.name.clone()).collect();
        for (idx, floor) in names.into_iter().enumerate() {
            let mut n = floorplan_to_kdl_node(floor, &fleet.floorplans[floor], &ap_names);
            let leading = if idx == 0 { "\n    " } else { "    " };
            format_kdl_node_tree(&mut n, leading);
            cd.nodes_mut().push(n);
        }
        cont.set_children(cd);
        doc.nodes_mut().push(cont);
    }


    if !fleet.mdns_devices.is_empty() {
        let mut names: Vec<&String> = fleet.mdns_devices.keys().collect();
        names.sort();
        let mut root = KdlNode::new("mdns-devices");
        let mut rc = KdlDocument::new();
        for name in names {
            let d = &fleet.mdns_devices[name];
            let mut n = KdlNode::new("mdns-device");
            n.push(KdlEntry::new(KdlValue::from(name.as_str())));
            let mut cc = KdlDocument::new();
            push_stmt_str(&mut cc, "mac", &d.mac);
            for a in &d.lookup_areas { push_stmt_str(&mut cc, "lookup-area", a); }
            for svc in &d.services { push_stmt_str(&mut cc, "service", svc); }
            if let Some(v) = d.vlan { push_stmt_str(&mut cc, "vlan", &v.to_string()); }
            n.set_children(cc);
            rc.nodes_mut().push(n);
        }
        root.set_children(rc);
        doc.nodes_mut().push(root);
    }

    if !fleet.client_roles.is_empty() {
        let mut names: Vec<&String> = fleet.client_roles.keys().collect();
        names.sort();
        for name in names {
            let r = &fleet.client_roles[name];
            let mut n = KdlNode::new("client-role");
            n.push(KdlEntry::new(KdlValue::from(name.as_str())));
            let mut rc = KdlDocument::new();
            push_stmt_str(&mut rc, "base-acl", &r.base_acl);
            if let Some(vid) = r.vlan {
                push_stmt(&mut rc, "vlan", KdlValue::from(i128::from(vid)));
            }
            if !r.rules.is_empty() {
                let mut acl = KdlNode::new("acl");
                let mut ac = KdlDocument::new();
                for rule in &r.rules {
                    let mut rn = KdlNode::new("rule");
                    rn.push(KdlEntry::new(KdlValue::from(rule.name.as_str())));
                    let mut rnc = KdlDocument::new();
                    for p in &rule.source_prefixes { push_stmt_str(&mut rnc, "source-prefix", p); }
                    for p in &rule.destination_prefixes { push_stmt_str(&mut rnc, "destination-prefix", p); }
                    if let Some(proto) = &rule.protocol { push_stmt_str(&mut rnc, "protocol", proto); }
                    if let Some(port) = rule.source_port { push_stmt(&mut rnc, "source-port", KdlValue::from(i128::from(port))); }
                    if let Some(port) = rule.destination_port { push_stmt(&mut rnc, "destination-port", KdlValue::from(i128::from(port))); }
                    push_stmt_str(&mut rnc, "action", &rule.action);
                    rn.set_children(rnc);
                    ac.nodes_mut().push(rn);
                }
                acl.set_children(ac);
                rc.nodes_mut().push(acl);
            }
            n.set_children(rc);
            doc.nodes_mut().push(n);
        }
    }

    if !fleet.blacklist.is_empty() {
        let mut macs: Vec<&String> = fleet.blacklist.keys().collect();
        macs.sort();
        for mac in macs {
            let b = &fleet.blacklist[mac];
            let mut n = KdlNode::new("blacklist");
            n.push(KdlEntry::new(KdlValue::from(mac.as_str())));
            if let Some(reason) = &b.reason {
                let mut cc = KdlDocument::new();
                push_stmt_str(&mut cc, "reason", reason);
                n.set_children(cc);
            }
            doc.nodes_mut().push(n);
        }
    }

    if let Some(sl) = &fleet.syslog {
        let mut n = KdlNode::new("syslog");
        let mut c = KdlDocument::new();
        push_stmt_bool(&mut c, "enabled", sl.enabled);
        push_stmt_str(&mut c, "host", &sl.host);
        push_stmt(&mut c, "port", KdlValue::from(i128::from(sl.port)));
        push_stmt_opt_str(&mut c, "ca", sl.ca.as_ref());
        push_stmt_opt_str(&mut c, "cert", sl.cert.as_ref());
        push_stmt_opt_str(&mut c, "key", sl.key.as_ref());
        push_stmt_str(&mut c, "facility", &sl.facility);
        n.set_children(c);
        doc.nodes_mut().push(n);
    }

    if !fleet.ui_users.is_empty() {
        let mut users = KdlNode::new("ui-users");
        let mut names: Vec<&String> = fleet.ui_users.keys().collect();
        names.sort();
        let mut children = KdlDocument::new();
        for name in names {
            let u = &fleet.ui_users[name];
            let mut n = KdlNode::new("ui-user");
            n.push(KdlEntry::new(KdlValue::from(name.as_str())));
            let mut uc = KdlDocument::new();
            push_stmt_str(&mut uc, "password-hash", &u.password_hash);
            push_stmt_str(&mut uc, "role", &u.role);
            if u.disabled { push_stmt_bool(&mut uc, "disabled", true); }
            n.set_children(uc);
            children.nodes_mut().push(n);
        }
        users.set_children(children);
        doc.nodes_mut().push(users);
    }

    if !fleet.api_keys.is_empty() {
        let mut keys = KdlNode::new("api-keys");
        let mut names: Vec<&String> = fleet.api_keys.keys().collect();
        names.sort();
        let mut children = KdlDocument::new();
        for name in names {
            let k = &fleet.api_keys[name];
            let mut n = KdlNode::new("api-key");
            n.push(KdlEntry::new(KdlValue::from(name.as_str())));
            let mut kc = KdlDocument::new();
            if !k.key.is_empty() {
                push_stmt_str(&mut kc, "key", &k.key);
            } else if let Some(h) = &k.key_hash {
                push_stmt_str(&mut kc, "key-hash", h);
            }
            push_stmt_str(&mut kc, "role", &k.role);
            n.set_children(kc);
            children.nodes_mut().push(n);
        }
        keys.set_children(children);
        doc.nodes_mut().push(keys);
    }

    if !fleet.vlans.is_empty() {
        let mut vlans = KdlNode::new("vlans");
        let mut names: Vec<&String> = fleet.vlans.keys().collect();
        names.sort_by(|a, b| {
            fleet.vlans[*a].vlan_id.cmp(&fleet.vlans[*b].vlan_id).then(a.cmp(b))
        });
        let mut children = KdlDocument::new();
        for name in names {
            let vc = &fleet.vlans[name];
            let mut n = KdlNode::new("vlan");
            n.push(KdlEntry::new(KdlValue::from(name.as_str())));
            let mut vc_children = KdlDocument::new();
            push_stmt(&mut vc_children, "vlan-id", KdlValue::from(i128::from(vc.vlan_id)));
            push_stmt_opt_u32(&mut vc_children, "vni", vc.vni);
            if let Some(mode) = &vc.tunnel_mode {
                if !mode.is_empty() {
                    push_stmt_str(&mut vc_children, "tunnel-mode", mode);
                }
            }
            for cp in &vc.controller_ports {
                let mut cp_node = KdlNode::new("controller-port");
                cp_node.push(KdlEntry::new(KdlValue::from(cp.port.as_str())));
                cp_node.push(KdlEntry::new(KdlValue::from(if cp.tagged { "tagged" } else { "untagged" })));
                vc_children.nodes_mut().push(cp_node);
            }
            if let Some(ri) = &vc.routed_interface {
                let mut rn = KdlNode::new("routed-interface");
                let mut rc = KdlDocument::new();
                push_stmt_opt_str(&mut rc, "subnet-ipv4", ri.subnet_ipv4.as_ref());
                push_stmt_opt_str(&mut rc, "subnet-ipv6", ri.subnet_ipv6.as_ref());
                if let Some(v) = ri.dhcp { push_stmt_bool(&mut rc, "dhcp", v); }
                if let Some(secs) = ri.ipv6_only_preferred {
                    push_stmt(&mut rc, "ipv6-only-preferred", KdlValue::from(i128::from(secs)));
                }
                for server in &ri.dhcp_relay {
                    push_stmt_str(&mut rc, "dhcp-relay", server);
                }
                if let Some(v) = ri.router_advertisements { push_stmt_bool(&mut rc, "router-advertisements", v); }
                if let Some(ns) = &ri.name_servers {
                    for s in ns { push_stmt_str(&mut rc, "name-server", s); }
                }
                rn.set_children(rc);
                vc_children.nodes_mut().push(rn);
            }
            n.set_children(vc_children);
            children.nodes_mut().push(n);
        }
        vlans.set_children(children);
        doc.nodes_mut().push(vlans);
    }

    if !fleet.radio_profiles.is_empty() {
        let mut rps = KdlNode::new("radio-profiles");
        let mut names: Vec<&String> = fleet.radio_profiles.keys().collect();
        names.sort();
        let mut children = KdlDocument::new();
        for name in names {
            let rp = &fleet.radio_profiles[name];
            let mut n = KdlNode::new("radio-profile");
            n.push(KdlEntry::new(KdlValue::from(name.as_str())));
            let mut pc = KdlDocument::new();
            push_stmt_opt_str(&mut pc, "htmode", rp.htmode.as_ref());
            if let Some(t) = rp.txpower {
                push_stmt(&mut pc, "txpower", KdlValue::from(i128::from(t)));
            }
            push_stmt_opt_u32(&mut pc, "channel", rp.channel);
            push_stmt_opt_u32(&mut pc, "min-rate", rp.min_rate);
            push_stmt_opt_u32(&mut pc, "basic-rate", rp.basic_rate);
            push_stmt_opt_u32(&mut pc, "channel-width", rp.channel_width);
            if let Some(v) = rp.ofdma { push_stmt_bool(&mut pc, "ofdma", v); }
            if let Some(v) = rp.mu_mimo { push_stmt_bool(&mut pc, "mu-mimo", v); }
            if let Some(v) = rp.airtime_fairness { push_stmt_bool(&mut pc, "airtime-fairness", v); }
            push_stmt_opt_u32(&mut pc, "beacon-interval", rp.beacon_interval);
            push_stmt_opt_u32(&mut pc, "dtim-period", rp.dtim_period);
            n.set_children(pc);
            children.nodes_mut().push(n);
        }
        rps.set_children(children);
        doc.nodes_mut().push(rps);
    }

    if !fleet.radius_profiles.is_empty() {
        let mut rps = KdlNode::new("radius-profiles");
        let mut names: Vec<&String> = fleet.radius_profiles.keys().collect();
        names.sort();
        let mut children = KdlDocument::new();
        for name in names {
            let rp = &fleet.radius_profiles[name];
            let mut n = KdlNode::new("radius-profile");
            n.push(KdlEntry::new(KdlValue::from(name.as_str())));
            let mut pc = KdlDocument::new();
            push_stmt_str(&mut pc, "server", &rp.server);
            if let Some(port) = rp.port {
                push_stmt_opt_u32(&mut pc, "port", Some(u32::from(port)));
            }
            push_stmt_str(&mut pc, "secret", &rp.secret);
            if rp.transport != "udp" {
                push_stmt_str(&mut pc, "transport", &rp.transport);
            }
            if !rp.ca.is_empty() {
                push_stmt_str(&mut pc, "ca", &rp.ca);
            }
            if !rp.cert.is_empty() {
                push_stmt_str(&mut pc, "cert", &rp.cert);
            }
            if !rp.key.is_empty() {
                push_stmt_str(&mut pc, "key", &rp.key);
            }
            if let Some(sn) = &rp.server_name {
                push_stmt_str(&mut pc, "server-name", sn);
            }
            n.set_children(pc);
            children.nodes_mut().push(n);
        }
        rps.set_children(children);
        doc.nodes_mut().push(rps);
    }

    if !fleet.ssid_profiles.is_empty() {
        let mut profiles = KdlNode::new("ssid-profiles");
        let mut names: Vec<&String> = fleet.ssid_profiles.keys().collect();
        names.sort();
        let mut children = KdlDocument::new();
        for name in names {
            let p = &fleet.ssid_profiles[name];
            let mut n = KdlNode::new("ssid-profile");
            n.push(KdlEntry::new(KdlValue::from(name.as_str())));
            let mut pc = KdlDocument::new();
            push_stmt_str(&mut pc, "ssid", &p.ssid);
            push_stmt_str(&mut pc, "encryption", &p.encryption);
            if !p.tunnel_mode.is_empty() {
                push_stmt_str(&mut pc, "tunnel-mode", &p.tunnel_mode);
            }
            push_stmt_opt_u32(&mut pc, "dtim-period", p.dtim_period);
            if !p.key.is_empty() {
                push_stmt_str(&mut pc, "key", &p.key);
            }
            if let Some(rp) = &p.radius_profile {
                push_stmt_str(&mut pc, "radius-profile", rp);
            } else if !p.radius_server.is_empty() {
                push_stmt_str(&mut pc, "radius-server", &p.radius_server);
                push_stmt_str(&mut pc, "radius-secret", &p.radius_secret);
            }
            if let Some(vid) = p.vlan {
                if let Some(name) = fleet
                    .vlans
                    .iter()
                    .find(|(_, vc)| vc.vlan_id == vid)
                    .map(|(name, _)| name)
                {
                    push_stmt_str(&mut pc, "vlan", name);
                } else {
                    push_stmt_opt_u32(&mut pc, "vlan", Some(u32::from(vid)));
                }
            }
            if p.dynamic_vlan {
                push_stmt_bool(&mut pc, "dynamic-vlan", true);
            }
            if !p.ft {
                push_stmt_bool(&mut pc, "ft", false);
            }
            if let Some(md) = &p.mobility_domain {
                push_stmt_str(&mut pc, "mobility-domain", md);
            }
            if !p.okc {
                push_stmt_bool(&mut pc, "okc", false);
            }
            if p.client_isolation {
                push_stmt_bool(&mut pc, "client-isolation", true);
            }
            for ppsk in &p.private_psks {
                let mut pn = KdlNode::new("private-psk");
                pn.push(KdlEntry::new(KdlValue::from(ppsk.name.as_str())));
                let mut pkc = KdlDocument::new();
                if let Some(mac) = &ppsk.mac {
                    push_stmt_str(&mut pkc, "mac", mac);
                }
                push_stmt_str(&mut pkc, "key", &ppsk.key);
                if let Some(vid) = ppsk.vlan {
                    if let Some(name) = fleet
                        .vlans
                        .iter()
                        .find(|(_, vc)| vc.vlan_id == vid)
                        .map(|(name, _)| name)
                    {
                        push_stmt_str(&mut pkc, "vlan", name);
                    } else {
                        push_stmt_opt_u32(&mut pkc, "vlan", Some(u32::from(vid)));
                    }
                }
                if let Some(role) = &ppsk.client_role {
                    push_stmt_str(&mut pkc, "client-role", role);
                }
                pn.set_children(pkc);
                pc.nodes_mut().push(pn);
            }
            n.set_children(pc);
            children.nodes_mut().push(n);
        }
        profiles.set_children(children);
        doc.nodes_mut().push(profiles);
    }

    if !fleet.groups.is_empty() {
        let mut groups = KdlNode::new("ap-groups");
        let mut names: Vec<&String> = fleet.groups.keys().collect();
        names.sort();
        let mut children = KdlDocument::new();
        for name in names {
            let g = &fleet.groups[name];
            let mut n = KdlNode::new("ap-group");
            n.push(KdlEntry::new(KdlValue::from(name.as_str())));
            let mut gc = KdlDocument::new();
            push_stmt_opt_str(&mut gc, "site", g.site.as_ref());
            push_stmt_opt_str(&mut gc, "country", g.country.as_ref());
            if let Some(v) = g.ap_ipsec {
                push_stmt_bool(&mut gc, "ap-ipsec", v);
            }
            if let Some(v) = g.ap_wireguard {
                push_stmt_bool(&mut gc, "ap-wireguard", v);
            }
            push_stmt_opt_u32(&mut gc, "mtu", g.mtu);
            push_stmt_opt_i32(&mut gc, "beacon-snr-dbm", g.beacon_snr_dbm);
            push_stmt_opt_u32(&mut gc, "beacon-report-interval", g.beacon_report_interval_s);
            if let Some(v) = g.beacon_all_clients { push_stmt_bool(&mut gc, "beacon-all-clients", v); }
            if let Some(v) = g.steer_btm { push_stmt_bool(&mut gc, "steer-btm", v); }
            let mut g_uci_keys: Vec<&String> = g.uci.keys().collect();
            g_uci_keys.sort();
            for k in g_uci_keys {
                let mut un = KdlNode::new("uci");
                un.push(KdlEntry::new(KdlValue::from(k.as_str())));
                un.push(KdlEntry::new(KdlValue::from(g.uci[k].as_str())));
                gc.nodes_mut().push(un);
            }
            for (band, list, rp, allowed) in [
                ("2g", &g.profiles_2g, &g.radio_profile_2g, &g.allowed_channels_2g),
                ("5g", &g.profiles_5g, &g.radio_profile_5g, &g.allowed_channels_5g),
                ("6g", &g.profiles_6g, &g.radio_profile_6g, &g.allowed_channels_6g),
            ] {
                if !list.is_empty() || rp.is_some() || !allowed.is_empty() {
                    let mut rn = KdlNode::new("radio");
                    rn.push(KdlEntry::new(KdlValue::from(band)));
                    let mut rc = KdlDocument::new();
                    for p in list {
                        let mut ssid = KdlNode::new("ssid");
                        ssid.push(KdlEntry::new(KdlValue::from(p.as_str())));
                        rc.nodes_mut().push(ssid);
                    }
                    if let Some(rp) = rp {
                        let mut rpn = KdlNode::new("radio-profile");
                        rpn.push(KdlEntry::new(KdlValue::from(rp.as_str())));
                        rc.nodes_mut().push(rpn);
                    }
                    if !allowed.is_empty() {
                        let mut an = KdlNode::new("allowed-channels");
                        for ch in allowed { an.push(KdlEntry::new(KdlValue::from(i128::from(*ch)))); }
                        rc.nodes_mut().push(an);
                    }
                    rn.set_children(rc);
                    gc.nodes_mut().push(rn);
                }
            }
            if !gc.nodes().is_empty() {
                n.set_children(gc);
            }
            children.nodes_mut().push(n);
        }
        groups.set_children(children);
        doc.nodes_mut().push(groups);
    }

    for ap in &fleet.aps {
        let mut n = KdlNode::new("ap");
        n.push(KdlEntry::new(KdlValue::from(ap.name.as_str())));
        let mut ac = KdlDocument::new();
        push_stmt_opt_str(&mut ac, "site", ap.site.as_ref());
        push_stmt_opt_str(&mut ac, "country", ap.country.as_ref());
        if let Some(v) = ap.ap_ipsec {
            push_stmt_bool(&mut ac, "ap-ipsec", v);
        }
        if let Some(v) = ap.ap_wireguard {
            push_stmt_bool(&mut ac, "ap-wireguard", v);
        }
        push_stmt_opt_u32(&mut ac, "mtu", ap.mtu);
        push_stmt_opt_i32(&mut ac, "beacon-snr-dbm", ap.beacon_snr_dbm);
        push_stmt_opt_u32(&mut ac, "beacon-report-interval", ap.beacon_report_interval_s);
        if let Some(v) = ap.beacon_all_clients { push_stmt_bool(&mut ac, "beacon-all-clients", v); }
        if let Some(v) = ap.steer_btm { push_stmt_bool(&mut ac, "steer-btm", v); }
        push_stmt_opt_str(&mut ac, "area", ap.area.as_ref());
        push_stmt_opt_str(&mut ac, "floor", ap.floor.as_ref());
        push_stmt_opt_str(&mut ac, "position", ap.position.as_ref());
        if let Some(v) = ap.height {
            // Height is validated millimetres; render whole values as integers.
            let value = if v.fract() == 0.0 { KdlValue::Integer(v as i128) } else { KdlValue::Float(v) };
            push_stmt(&mut ac, "height", value);
        }
        if let Some(v) = ap.facing { push_stmt(&mut ac, "facing", KdlValue::Float(v)); }
        if let Some(v) = ap.azimuth { push_stmt(&mut ac, "azimuth", KdlValue::Float(v)); }
        if let Some(v) = ap.elevation { push_stmt(&mut ac, "elevation", KdlValue::Float(v)); }
        if let Some(v) = ap.tx_power_dbm { push_stmt(&mut ac, "txpower", KdlValue::Float(v)); }
        if let Some(v) = ap.antenna_gain_dbi { push_stmt(&mut ac, "antenna-gain", KdlValue::Float(v)); }
        if let Some(v) = &ap.antenna_profile { push_stmt_str(&mut ac, "antenna-profile", v); }
        let mut bands: Vec<&String> = ap.bearing_calibrations.keys().collect();
        bands.sort();
        for band in bands {
            let cal = &ap.bearing_calibrations[band];
            let mut bn = KdlNode::new("bearing");
            bn.push(KdlEntry::new(KdlValue::from(band.as_str())));
            let mut bc = KdlDocument::new();
            push_stmt(&mut bc, "antenna-spacing-mm", KdlValue::Float(cal.antenna_spacing_mm));
            if cal.phase_offset_deg != 0.0 {
                push_stmt(&mut bc, "phase-offset-deg", KdlValue::Float(cal.phase_offset_deg));
            }
            if cal.bearing_offset_deg != 0.0 {
                push_stmt(&mut bc, "bearing-offset-deg", KdlValue::Float(cal.bearing_offset_deg));
            }
            bn.set_children(bc);
            ac.nodes_mut().push(bn);
        }
        for g in &ap.groups {
            push_stmt_str(&mut ac, "ap-group", g);
        }
        for (band, list_opt, rp_opt, ov) in [
            ("2g", &ap.profiles_2g, &ap.radio_profile_2g, &ap.radio_overrides_2g),
            ("5g", &ap.profiles_5g, &ap.radio_profile_5g, &ap.radio_overrides_5g),
            ("6g", &ap.profiles_6g, &ap.radio_profile_6g, &ap.radio_overrides_6g),
        ] {
            if list_opt.is_some() || rp_opt.is_some() || ov.is_some() {
                let mut rn = KdlNode::new("radio");
                rn.push(KdlEntry::new(KdlValue::from(band)));
                let mut rc = KdlDocument::new();
                if let Some(list) = list_opt {
                    for p in list {
                        let mut ssid = KdlNode::new("ssid");
                        ssid.push(KdlEntry::new(KdlValue::from(p.as_str())));
                        rc.nodes_mut().push(ssid);
                    }
                }
                if let Some(rp) = rp_opt {
                    let mut rpn = KdlNode::new("radio-profile");
                    rpn.push(KdlEntry::new(KdlValue::from(rp.as_str())));
                    rc.nodes_mut().push(rpn);
                }
                if let Some(o) = ov {
                    push_stmt_opt_str(&mut rc, "htmode", o.htmode.as_ref());
                    if let Some(v) = o.channel { push_stmt(&mut rc, "channel", KdlValue::from(i128::from(v))); }
                    if let Some(v) = o.txpower { push_stmt(&mut rc, "txpower", KdlValue::from(i128::from(v))); }
                    push_stmt_opt_u32(&mut rc, "channel-width", o.channel_width);
                    push_stmt_opt_u32(&mut rc, "min-rate", o.min_rate);
                    push_stmt_opt_u32(&mut rc, "basic-rate", o.basic_rate);
                    if let Some(v) = o.ofdma { push_stmt_bool(&mut rc, "ofdma", v); }
                    if let Some(v) = o.mu_mimo { push_stmt_bool(&mut rc, "mu-mimo", v); }
                    if let Some(v) = o.airtime_fairness { push_stmt_bool(&mut rc, "airtime-fairness", v); }
                    push_stmt_opt_u32(&mut rc, "beacon-interval", o.beacon_interval);
                    push_stmt_opt_u32(&mut rc, "dtim-period", o.dtim_period);
                }
                rn.set_children(rc);
                ac.nodes_mut().push(rn);
            }
        }
        let mut uci_keys: Vec<&String> = ap.uci.keys().collect();
        uci_keys.sort();
        for k in uci_keys {
            let mut un = KdlNode::new("uci");
            un.push(KdlEntry::new(KdlValue::from(k.as_str())));
            un.push(KdlEntry::new(KdlValue::from(ap.uci[k].as_str())));
            ac.nodes_mut().push(un);
        }
        n.set_children(ac);
        doc.nodes_mut().push(n);
    }
    doc.autoformat();
    Ok(doc.to_string())
}

/// Load fleet.kdl and populate the state store.
/// Hardware state (radios, driver, channel) is NOT declared here —
/// it comes from the AP's `ap_info` push. This function stores the
/// fleet config and resolves profiles using any `ap_info` already
/// present in the store.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn load_fleet(path: &str, store: &Arc<StateStore>) -> Result<usize, String> {
    let text = tokio::fs::read_to_string(path)
        .await
        .map_err(|e| format!("fleet file {path}: {e}"))?;
    let fleet = parse_kdl(&text).map_err(|e| format!("fleet parse: {e}"))?;
    apply_fleet(&fleet, store)
}

fn effective_radio_profile_name(
    fleet: &FleetConfig,
    ap: &ApConfig,
    band: &str,
) -> Result<Option<String>, String> {
    let mut name: Option<String> = None;
    for gname in &ap.groups {
        let g = fleet
            .groups
            .get(gname)
            .ok_or_else(|| format!("ap '{}': unknown ap-group '{gname}'", ap.name))?;
        let grp = match band {
            "2g" => &g.radio_profile_2g,
            "5g" => &g.radio_profile_5g,
            "6g" => &g.radio_profile_6g,
            _ => &None,
        };
        if grp.is_some() {
            name.clone_from(grp);
        }
    }
    let ap_rp = match band {
        "2g" => &ap.radio_profile_2g,
        "5g" => &ap.radio_profile_5g,
        "6g" => &ap.radio_profile_6g,
        _ => &None,
    };
    if ap_rp.is_some() {
        name.clone_from(ap_rp);
    }
    if let Some(n) = &name {
        if !fleet.radio_profiles.contains_key(n) {
            return Err(format!(
                "ap '{}': radio '{band}' references unknown radio-profile '{n}'",
                ap.name
            ));
        }
    }
    Ok(name)
}

pub(crate) fn ap_transport(fleet: &FleetConfig, ap: &ApConfig) -> Result<(bool, bool), String> {
    let groups = || ap.groups.iter().filter_map(|name| fleet.groups.get(name));
    let ipsec = ap.ap_ipsec.or_else(|| groups().rev().find_map(|g| g.ap_ipsec)).unwrap_or(false);
    let wg = ap.ap_wireguard.or_else(|| groups().rev().find_map(|g| g.ap_wireguard)).unwrap_or(false);
    if ipsec && wg {
        return Err(format!("ap '{}': ap-ipsec and ap-wireguard cannot both be enabled", ap.name));
    }
    Ok((ipsec, wg))
}

/// Warn when a tunnel-mode AP is configured below the l2tun minimum MTU.
/// l2tun bypasses IP output and does not fragment outer packets; raw
/// split-MAC chunks are 1900 bytes before tunnel/encryption headers.
pub fn mtu_warnings(fleet: &FleetConfig) -> Vec<String> {
    let mut out = Vec::new();
    for ap in &fleet.aps {
        let Ok((_, mtu, _)) = effective_ap_settings(fleet, ap) else { continue };
        if mtu >= crate::splitmac::MAX_RAW_CHUNK as u32 {
            continue;
        }
        let mut names: Vec<&str> = Vec::new();
        for band in 0..3 {
            let mut list: &[String] = &[];
            for group_name in &ap.groups {
                let Some(group) = fleet.groups.get(group_name) else { continue };
                let gl = match band {
                    0 => &group.profiles_2g,
                    1 => &group.profiles_5g,
                    _ => &group.profiles_6g,
                };
                if !gl.is_empty() {
                    list = gl;
                }
            }
            let override_list = match band {
                0 => &ap.profiles_2g,
                1 => &ap.profiles_5g,
                _ => &ap.profiles_6g,
            };
            if let Some(v) = override_list {
                list = v;
            }
            names.extend(list.iter().map(String::as_str));
        }
        for name in names {
            let Some(profile) = fleet.ssid_profiles.get(name) else { continue };
            let mode = effective_profile_mode(fleet, profile);
            if mode != "local-breakout" && !mode.is_empty() {
                out.push(format!(
                    "ap '{}': mtu {} with tunnel mode {} requires outer fragmentation/reassembly (performance impact); l2tun requires >={} and does not fragment outer packets",
                    ap.name, mtu, mode, crate::splitmac::MAX_RAW_CHUNK
                ));
                break;
            }
        }
    }
    out
}

fn effective_ap_settings(
    fleet: &FleetConfig,
    ap: &ApConfig,
) -> Result<(String, u32, HashMap<String, String>), String> {
    let country = effective_country(fleet, ap)?;
    let mut mtu = 2030u32;
    let mut uci: HashMap<String, String> = HashMap::new();
    for gname in &ap.groups {
        let g = fleet
            .groups
            .get(gname)
            .ok_or_else(|| format!("ap '{}': unknown ap-group '{gname}'", ap.name))?;
        if let Some(v) = g.mtu {
            mtu = v;
        }
        for (k, v) in &g.uci {
            uci.insert(k.clone(), v.clone());
        }
    }
    if let Some(v) = ap.mtu {
        mtu = v;
    }
    for (k, v) in &ap.uci {
        uci.insert(k.clone(), v.clone());
    }
    Ok((country, mtu, uci))
}

/// Apply an already-parsed fleet config to the derived per-AP state. This does
/// not touch the canonical active-config record; callers (config manager) own
/// that. Hardware facts still come from `ap_info` in the store.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn apply_fleet(fleet: &FleetConfig, store: &StateStore) -> Result<usize, String> {
    {
        let now = crate::now_ms();
        let controllers: Vec<String> = store.get(
            &StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            now,
        ).and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
        for warning in crate::managed_dhcp::fleet_warnings(fleet, controllers.len().max(1)) {
            eprintln!("fleet warning: {warning}");
        }
        for warning in mtu_warnings(fleet) {
            eprintln!("fleet warning: {warning}");
        }
    }

    // Publish floorplan geometry from config into state for UI/RF/proxy use.
    // Peer controllers may not have the background asset on local disk yet;
    // hydrate it from replicated state before overwriting the floorplan entry.
    let now = crate::now_ms();
    for (floor, fp) in &fleet.floorplans {
        let mut fp = fp.clone();
        crate::floorplan_import::hydrate_floorplan_background(store, &mut fp, now);
        store.set_local(
            StateKey::UserField {
                client: format!("floorplan:{floor}"),
                field: "config".into(),
            },
            serde_json::to_value(&fp).map_err(|e| format!("floorplan '{floor}': {e}"))?,
            None,
        );
    }

    // Reconcile the declarative blacklist with runtime enforcement state.
    {
        let desired: HashMap<String, Option<String>> = fleet
            .blacklist
            .iter()
            .map(|(mac, b)| (mac.clone(), b.reason.clone()))
            .collect();
        crate::users::sync_config_blacklist(store, &desired, crate::now_ms())?;
    }

    // Publish client-role definitions for the dataplane/proxy. Remove stale
    // role definitions no longer present in the active config.
    {
        let now = crate::now_ms();
        for (name, role) in &fleet.client_roles {
            store.set_local(
                StateKey::UserField { client: format!("client-role:{name}"), field: "config".into() },
                serde_json::to_value(role).map_err(|e| format!("client-role '{name}': {e}"))?,
                None,
            );
        }
        let existing: Vec<String> = store.snapshot(now).into_iter().filter_map(|u| {
            match u.key {
                StateKey::UserField { client, field } if field == "config" => {
                    client.strip_prefix("client-role:").map(std::string::ToString::to_string)
                }
                _ => None,
            }
        }).collect();
        for name in existing {
            if !fleet.client_roles.contains_key(&name) {
                store.set_local(
                    StateKey::UserField { client: format!("client-role:{name}"), field: "config".into() },
                    serde_json::Value::Null,
                    None,
                );
            }
        }
    }

    // Compute deterministic AP -> controller-pair assignment when the
    // controller topology is known. Each AP gets at most two tunnels,
    // balanced across up to 10 controllers.
    let controllers: Vec<String> = store
        .get(
            &StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            crate::now_ms(),
        )
        .and_then(|v| {
            v.as_array().map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(std::string::ToString::to_string))
                    .collect()
            })
        })
        .unwrap_or_default();
    if !controllers.is_empty() {
        let ap_names: Vec<String> = fleet.aps.iter().map(|a| a.name.clone()).collect();
        let pairs = crate::ha::assign_controller_pairs(&controllers, &ap_names)?;
        for (ap, pair) in pairs {
            store.set_local(
                StateKey::UserField { client: format!("ap:{ap}"), field: "pair".into() },
                serde_json::json!(pair),
                None,
            );
        }
    }
    for (name, site) in &fleet.sites {
        store.set_local(
            StateKey::UserField { client: format!("site:{name}"), field: "probe_domain".into() },
            serde_json::json!(site.probe_domain),
            None,
        );
        store.set_local(
            StateKey::UserField { client: format!("site:{name}"), field: "name_servers".into() },
            serde_json::json!(site.name_servers),
            None,
        );
    }
    // Per-profile tunnel mode is authoritative; when every profile bound to
    // a VLAN agrees on one mode, publish it into vlan:<vid>.config so the
    // controller's EVPN/FDB planning knows the data path (vxlan/gre/local).
    let mut vlan_profile_modes: std::collections::BTreeMap<u16, Option<String>> =
        std::collections::BTreeMap::new();
    for profile in fleet.ssid_profiles.values() {
        let Some(vid) = profile.vlan else { continue };
        let mode = effective_profile_mode(fleet, profile);
        match vlan_profile_modes.get_mut(&vid) {
            None => {
                vlan_profile_modes.insert(vid, Some(mode));
            }
            Some(slot) => {
                if slot.as_deref() != Some(mode.as_str()) {
                    *slot = None;
                }
            }
        }
    }
    let site_name_servers: Vec<String> = {
        let mut sets: Vec<Vec<String>> = fleet.sites.values().map(|s| s.name_servers.clone()).collect();
        sets.sort();
        sets.dedup();
        if sets.len() == 1 { sets.into_iter().next().unwrap_or_default() } else { Vec::new() }
    };
    for (vlan_name, vc) in &fleet.vlans {
        let vid = vc.vlan_id;
        if vid == 0 {
            return Err(format!("vlan '{vlan_name}': invalid VLAN id 0"));
        }
        let routed = vc.routed_interface.as_ref().map(|ri| {
            let effective_ns = ri.name_servers.clone().unwrap_or_else(|| site_name_servers.clone());
            serde_json::json!({
                "subnet_ipv4": ri.subnet_ipv4,
                "subnet_ipv6": ri.subnet_ipv6,
                "dhcp": ri.dhcp_enabled(),
                "ipv6_only_preferred": ri.v6_only_preferred_seconds(),
                "dhcp_relay": ri.dhcp_relay,
                "router_advertisements": ri.router_advertisements_enabled(),
                "name_servers": effective_ns,
            })
        });
        let controller_ports: Vec<serde_json::Value> = vc.controller_ports.iter().map(|cp| {
            serde_json::json!({"port": cp.port, "tagged": cp.tagged})
        }).collect();
        let mut vlan_state = serde_json::Map::new();
        vlan_state.insert("vlan".into(), serde_json::json!(vid));
        vlan_state.insert("name".into(), serde_json::json!(vlan_name));
        vlan_state.insert("vni".into(), serde_json::json!(vc.vni));
        vlan_state.insert("controller_ports".into(), serde_json::json!(controller_ports));
        vlan_state.insert("routed_interface".into(), serde_json::json!(routed));
        let vlan_mode = vlan_profile_modes
            .get(&vid)
            .and_then(std::clone::Clone::clone)
            .or_else(|| vc.tunnel_mode.clone().filter(|m| !m.is_empty()));
        if let Some(mode) = vlan_mode {
            vlan_state.insert("tunnel_mode".into(), serde_json::json!(mode));
        }
        store.set_local(
            StateKey::UserField { client: format!("vlan:{vid}"), field: "config".into() },
            serde_json::Value::Object(vlan_state),
            None,
        );
    }
    for ap in &fleet.aps {
        let client = format!("ap:{}", ap.name);
        let now = crate::now_ms();


        // Discover radios from ap_info state (pushed by the AP or Ansible).
        // If not yet discovered, we still store the fleet entry but can't
        // resolve profiles until the AP reports in.
        let discovered_radios: Vec<(String, String, String)> = store
            .get(&StateKey::UserField { client: client.clone(), field: "ap_info".into() }, now)
            .and_then(|v| {
                v["radios"].as_array().map(|arr| {
                    arr.iter()
                        .filter_map(|r| {
                            let phy = r["phy"].as_str()?.to_string();
                            let band = r["band"].as_str().unwrap_or("").to_string();
                            // The uci wifi-device section (radio0/radio1) — phys
                            // renumber across module reloads, sections don't.
                            let uci_section = r["uci_section"].as_str().unwrap_or("").to_string();
                            Some((phy, band, uci_section))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .unwrap_or_default();

        let (eff_country, eff_mtu, eff_uci) = effective_ap_settings(fleet, ap)?;
        let (eff_ipsec, eff_wireguard) = ap_transport(fleet, ap)?;
        let min_rate_2g = effective_radio_profile_name(fleet, ap, "2g")?
            .and_then(|n| fleet.radio_profiles.get(&n))
            .and_then(|r| r.min_rate);
        let min_rate_5g = effective_radio_profile_name(fleet, ap, "5g")?
            .and_then(|n| fleet.radio_profiles.get(&n))
            .and_then(|r| r.min_rate);
        let basic_rate_2g = effective_radio_profile_name(fleet, ap, "2g")?
            .and_then(|n| fleet.radio_profiles.get(&n))
            .and_then(|r| r.basic_rate);
        let basic_rate_5g = effective_radio_profile_name(fleet, ap, "5g")?
            .and_then(|n| fleet.radio_profiles.get(&n))
            .and_then(|r| r.basic_rate);
        // 11k beacon-report policy: group default, per-AP override.
        let mut eff_beacon_snr: Option<i32> = None;
        let mut eff_beacon_interval: Option<u32> = None;
        let mut eff_beacon_all: Option<bool> = None;
        let mut eff_steer: Option<bool> = None;
        for group_name in &ap.groups {
            if let Some(g) = fleet.groups.get(group_name) {
                if g.beacon_snr_dbm.is_some() { eff_beacon_snr = g.beacon_snr_dbm; }
                if g.beacon_report_interval_s.is_some() { eff_beacon_interval = g.beacon_report_interval_s; }
                if g.beacon_all_clients.is_some() { eff_beacon_all = g.beacon_all_clients; }
                if g.steer_btm.is_some() { eff_steer = g.steer_btm; }
            }
        }
        if ap.beacon_snr_dbm.is_some() { eff_beacon_snr = ap.beacon_snr_dbm; }
        if ap.beacon_report_interval_s.is_some() { eff_beacon_interval = ap.beacon_report_interval_s; }
        if ap.beacon_all_clients.is_some() { eff_beacon_all = ap.beacon_all_clients; }
        if ap.steer_btm.is_some() { eff_steer = ap.steer_btm; }
        let mut eff_mdns_w2wired = None;
        let mut eff_mdns_wired = [None, None, None];
        let mut eff_mdns_wireless = [None, None, None];
        for group_name in &ap.groups {
            if let Some(g) = fleet.groups.get(group_name) {
                if let Some(v) = g.mdns_wireless_to_wired { eff_mdns_w2wired = Some(v); }
                if let Some(v) = g.mdns_wired_2g { eff_mdns_wired[0] = Some(v); }
                if let Some(v) = g.mdns_wired_5g { eff_mdns_wired[1] = Some(v); }
                if let Some(v) = g.mdns_wired_6g { eff_mdns_wired[2] = Some(v); }
                if let Some(v) = g.mdns_wireless_2g { eff_mdns_wireless[0] = Some(v); }
                if let Some(v) = g.mdns_wireless_5g { eff_mdns_wireless[1] = Some(v); }
                if let Some(v) = g.mdns_wireless_6g { eff_mdns_wireless[2] = Some(v); }
            }
        }
        if let Some(v) = ap.mdns_wireless_to_wired { eff_mdns_w2wired = Some(v); }
        if let Some(v) = ap.mdns_wired_2g { eff_mdns_wired[0] = Some(v); }
        if let Some(v) = ap.mdns_wired_5g { eff_mdns_wired[1] = Some(v); }
        if let Some(v) = ap.mdns_wired_6g { eff_mdns_wired[2] = Some(v); }
        if let Some(v) = ap.mdns_wireless_2g { eff_mdns_wireless[0] = Some(v); }
        if let Some(v) = ap.mdns_wireless_5g { eff_mdns_wireless[1] = Some(v); }
        if let Some(v) = ap.mdns_wireless_6g { eff_mdns_wireless[2] = Some(v); }
        let mdns_whitelist_active = !fleet.mdns_devices.is_empty();
        let mut ap_mdns_devices: Vec<serde_json::Value> = Vec::new();
        if let Some(area) = &ap.area {
            let mut devs: Vec<&MdnsDeviceConfig> = fleet
                .mdns_devices
                .values()
                .filter(|d| {
                    // An entry with no lookup areas is global: published to
                    // every AP (the UI consent dialog warns campus-wide
                    // exposure before staging one).
                    d.lookup_areas.is_empty() || d.lookup_areas.iter().any(|a| a == area)
                })
                .collect();
            devs.sort_by(|a, b| a.mac.cmp(&b.mac));
            for d in devs {
                // The entry's single VLAN, as a one-element list for the AP
                // policy record; a legacy entry (no vlan) emits an empty
                // list = unrestricted.
                let dev_vlans: Vec<u16> = d.vlan.into_iter().collect();
                ap_mdns_devices.push(serde_json::json!({
                    "mac": d.mac,
                    "services": d.services,
                    "vlans": dev_vlans,
                }));
            }
        }
        // VLANs this AP serves, from its resolved SSID profile bindings —
        // the per-AP VLAN-to-area map the mDNS UI uses to pre-check the
        // consent dialog for the VLANs a device was observed on. Computed
        // before the entry because json! does not accept block expressions.
        let resolved_for_vlans = resolve_ap(fleet, ap, &discovered_radios)
            .map_err(|e| format!("ap {}: {e}", ap.name))?;
        let mut served_vlans: Vec<u64> = Vec::new();
        for b in &resolved_for_vlans.bindings {
            if let Some(p) = fleet.ssid_profiles.get(&b.profile) {
                if let Some(v) = p.vlan {
                    let v = u64::from(v);
                    if !served_vlans.contains(&v) { served_vlans.push(v); }
                }
            }
        }
        served_vlans.sort_unstable();
        served_vlans.dedup();

        // Store the fleet-level AP record (identity + effective policy, not hardware)
        let ap_entry = serde_json::json!({
            "groups": ap.groups,
            "country": eff_country,
            "ap_ipsec": eff_ipsec,
            "ap_wireguard": eff_wireguard,
            "mtu": eff_mtu,
            "min_rate_2g": min_rate_2g,
            "min_rate_5g": min_rate_5g,
            "basic_rate_2g": basic_rate_2g,
            "basic_rate_5g": basic_rate_5g,
            "beacon_snr_dbm": eff_beacon_snr,
            "beacon_report_interval_s": eff_beacon_interval,
            "beacon_all_clients": eff_beacon_all,
            "steer_btm": eff_steer.unwrap_or(true),
            "area": ap.area,
            "served_vlans": served_vlans,
            "uci": eff_uci,
            "mdns_wireless_to_wired": eff_mdns_w2wired.unwrap_or(false),
            "mdns_wired_to_wireless": {
                "2g": eff_mdns_wired[0].unwrap_or(false),
                "5g": eff_mdns_wired[1].unwrap_or(false),
                "6g": eff_mdns_wired[2].unwrap_or(false),
            },
            "mdns_wireless_to_wireless": {
                "2g": eff_mdns_wireless[0].unwrap_or(false),
                "5g": eff_mdns_wireless[1].unwrap_or(false),
                "6g": eff_mdns_wireless[2].unwrap_or(false),
            },
            "mdns_whitelist_active": mdns_whitelist_active,
            "mdns_devices": ap_mdns_devices,
            "mdns_device_macs": fleet.mdns_devices.values().map(|d| d.mac.clone()).collect::<Vec<_>>(),
            "floor": ap.floor,
            "position": ap.position,
            "height": ap.height,
            "facing": ap.facing,
            "azimuth": ap.azimuth,
            "elevation": ap.elevation,
            "txpower": ap.tx_power_dbm,
            "antenna_gain": ap.antenna_gain_dbi,
            "antenna_profile": ap.antenna_profile,
            "bearing_calibrations": ap.bearing_calibrations,
            "floorplan_assigned": ap.floor.is_some() || ap.position.is_some(),
        });
        store.set_local(
            StateKey::UserField { client: client.clone(), field: "fleet".into() },
            ap_entry,
            None,
        );

        // Resolve and store per-interface profiles
        let resolved = resolved_for_vlans;
        let keep_ifaces: std::collections::HashSet<&str> =
            resolved.bindings.iter().map(|b| b.iface.as_str()).collect();
        let stale_profiles: Vec<StateKey> = store
            .ap_user_fields(&ap.name, "profile:", now)
            .into_iter()
            .filter_map(|(field, _)| {
                let iface = field.strip_prefix("profile:")?;
                if keep_ifaces.contains(iface) {
                    None
                } else {
                    Some(StateKey::UserField { client: client.clone(), field })
                }
            })
            .collect();
        for key in stale_profiles {
            store.set_local(key, serde_json::Value::Null, Some(now));
        }
        for binding in &resolved.bindings {
            let Some(profile_cfg) = fleet.ssid_profiles.get(&binding.profile) else {
                return Err(format!(
                    "ap {}: binding '{}'→'{}' references unknown ssid-profile",
                    resolved.name, binding.iface, binding.profile
                ));            };
            let mut p = serde_json::Map::new();
            let is_transition = crate::encryption::is_transition(&profile_cfg.encryption);
            let effective_encryption: &str = if binding.hidden_ssid {
                "enhanced-open"
            } else if is_transition {
                "open"
            } else {
                profile_cfg.encryption.as_str()
            };
            let effective_ssid = if binding.hidden_ssid {
                format!("{}OWE", profile_cfg.ssid)
            } else {
                profile_cfg.ssid.clone()
            };
            p.insert("ifaces".into(), serde_json::json!(binding.iface));
            p.insert("profile_name".into(), serde_json::json!(binding.profile));
            p.insert("ssid".into(), serde_json::json!(effective_ssid));
            p.insert("encryption".into(), serde_json::json!(effective_encryption));
            if let Some(companion) = &binding.owe_transition_ifname {
                p.insert("owe_transition_ifname".into(), serde_json::json!(companion));
            }
            if binding.hidden_ssid {
                p.insert("hidden_ssid".into(), serde_json::json!(true));
                p.insert("transition_role".into(), serde_json::json!("owe"));
            } else if is_transition {
                p.insert("transition_role".into(), serde_json::json!("open"));
            }
            let effective_mode = effective_profile_mode(fleet, profile_cfg);
            if let Some(vid) = profile_cfg.vlan {
                let vc = fleet.vlans.values().find(|vc| vc.vlan_id == vid).ok_or_else(|| format!("ap {}: ssid-profile '{}' references unknown vlan {vid}", resolved.name, binding.profile))?;
                p.insert("vlan".into(), serde_json::json!(vid));
                p.insert("tunnel_mode".into(), serde_json::json!(effective_mode));
                if let Some(vni) = vc.vni { p.insert("vni".into(), serde_json::json!(vni)); }
            } else {
                p.insert("tunnel_mode".into(), serde_json::json!(effective_mode));
            }
            let ppsk_vlan = profile_cfg
                .private_psks
                .iter()
                .any(|p| effective_private_psk_vlan(fleet, p).is_some());
            if profile_cfg.dynamic_vlan || ppsk_vlan {
                p.insert("dynamic_vlan".into(), serde_json::json!(true));
                let allowed = dynamic_vlan_allowlist(fleet, profile_cfg);
                if !allowed.is_empty() {
                    p.insert("dynamic_vlans".into(), serde_json::json!(allowed));
                }
            }
            if !profile_cfg.private_psks.is_empty() {
                let arr: Vec<serde_json::Value> = profile_cfg
                    .private_psks
                    .iter()
                    .map(|ppsk| {
                        let mut o = serde_json::Map::new();
                        o.insert("name".into(), serde_json::json!(ppsk.name));
                        if let Some(mac) = &ppsk.mac {
                            o.insert("mac".into(), serde_json::json!(mac));
                        }
                        o.insert("key".into(), serde_json::json!(ppsk.key));
                        if let Some(vid) = effective_private_psk_vlan(fleet, ppsk) {
                            o.insert("vlan".into(), serde_json::json!(vid));
                        }
                        if let Some(role) = &ppsk.client_role {
                            o.insert("client_role".into(), serde_json::json!(role));
                        }
                        serde_json::Value::Object(o)
                    })
                    .collect();
                p.insert("private_psks".into(), serde_json::json!(arr));
            }
            if profile_cfg.client_isolation {
                p.insert("client_isolation".into(), serde_json::json!(true));
            }
            // Controller handshake is derived, never a fleet knob:
            // - split-MAC (gre-raw-crypted) always runs the handshake on the
            //   controller because the AP holds no data keys;
            // - enterprise profiles need the controller as EAP NAS because
            //   wpad-openssl cannot speak RadSec to the controller and the
            //   legacy AP RADIUS path is gone.
            if effective_mode == "gre-raw-crypted"
                || crate::encryption::is_enterprise(effective_encryption)
            {
                p.insert("controller_handshake".into(), serde_json::json!(true));
            }
            if profile_cfg.ft && crate::encryption::supports_ft(effective_encryption) {
                p.insert("ft".into(), serde_json::json!(true));
                p.insert(
                    "mobility_domain".into(),
                    serde_json::json!(profile_cfg.mobility_domain.clone().unwrap_or_else(|| {
                        crate::ft::mobility_domain_hex(&effective_ssid)
                    })),
                );
            }
            if profile_cfg.okc || profile_cfg.ft {
                p.insert("okc".into(), serde_json::json!(true));
            }
            if let Some(dev) = &binding.device { p.insert("device".into(), serde_json::json!(dev)); }
            if let Some(ifn) = &binding.ifname { p.insert("ifname".into(), serde_json::json!(ifn)); }
            if let Some(band) = &binding.band { p.insert("band".into(), serde_json::json!(band)); }
            if let Some(idx) = binding.bss_index { p.insert("bss_index".into(), serde_json::json!(idx)); }
            if !binding.allowed_channels.is_empty() { p.insert("allowed_channels".into(), serde_json::json!(binding.allowed_channels)); }
            // Always emit key (empty string for enterprise/open profiles) so
            // consumers that require the field do not skip the profile.
            let effective_key = if is_transition { "" } else { profile_cfg.key.as_str() };
            p.insert("key".into(), serde_json::json!(effective_key));
            let (radius_server, radius_secret, radius_port, radius_transport,
                 radius_ca, radius_cert, radius_key, radius_server_name) =
                if let Some(rp_name) = &profile_cfg.radius_profile {
                    let rp = fleet.radius_profiles.get(rp_name).ok_or_else(|| format!(
                        "ap {}: ssid-profile '{}': unknown radius-profile '{rp_name}'",
                        resolved.name, binding.profile
                    ))?;
                    (
                        rp.server.as_str(), rp.secret.as_str(), rp.port,
                        rp.transport.as_str(), rp.ca.as_str(), rp.cert.as_str(),
                        rp.key.as_str(), rp.server_name.as_deref(),
                    )
                } else {
                    (profile_cfg.radius_server.as_str(), profile_cfg.radius_secret.as_str(),
                     None, "udp", "", "", "", None)
                };
            if !radius_server.is_empty() {
                p.insert("radius_server".into(), serde_json::json!(radius_server));
                p.insert("radius_secret".into(), serde_json::json!(radius_secret));
                if let Some(port) = radius_port {
                    p.insert("radius_port".into(), serde_json::json!(port));
                }
                p.insert("radius_transport".into(), serde_json::json!(radius_transport));
                if !radius_ca.is_empty() {
                    p.insert("radius_ca".into(), serde_json::json!(radius_ca));
                }
                if !radius_cert.is_empty() {
                    p.insert("radius_cert".into(), serde_json::json!(radius_cert));
                }
                if !radius_key.is_empty() {
                    p.insert("radius_key".into(), serde_json::json!(radius_key));
                }
                if let Some(sn) = radius_server_name {
                    p.insert("radius_server_name".into(), serde_json::json!(sn));
                }
            }
            p.insert("country".into(), serde_json::json!(resolved.country));
            if let Some(hm) = &binding.htmode {
                p.insert("htmode".into(), serde_json::json!(hm));
            }
            if let Some(tp) = binding.txpower {
                p.insert("txpower".into(), serde_json::json!(tp));
            }
            if let Some(ch) = binding.channel {
                p.insert("channel".into(), serde_json::json!(ch));
            }
            if let Some(mr) = binding.min_rate {
                p.insert("min_rate".into(), serde_json::json!(mr));
            }
            if let Some(br) = binding.basic_rate {
                p.insert("basic_rate".into(), serde_json::json!(br));
            }
            if let Some(cw) = binding.channel_width {
                p.insert("channel_width".into(), serde_json::json!(cw));
            }
            if let Some(v) = binding.ofdma {
                p.insert("ofdma".into(), serde_json::json!(v));
            }
            if let Some(v) = binding.mu_mimo {
                p.insert("mu_mimo".into(), serde_json::json!(v));
            }
            if let Some(v) = binding.airtime_fairness {
                p.insert("airtime_fairness".into(), serde_json::json!(v));
            }
            if let Some(v) = binding.beacon_interval {
                p.insert("beacon_interval".into(), serde_json::json!(v));
            }
            if let Some(d) = binding.dtim_period.or(profile_cfg.dtim_period) {
                p.insert("dtim_period".into(), serde_json::json!(d.to_string()));
            }
            p.insert("enabled".into(), serde_json::json!(true));
            store.set_local(
                StateKey::UserField { client: client.clone(), field: format!("profile:{}", binding.iface) },
                serde_json::Value::Object(p),
                None,
            );
        }

        let binding_names: Vec<&str> = resolved.bindings.iter().map(|b| b.profile.as_str()).collect();
        if !binding_names.is_empty() {
            store.set_local(
                StateKey::UserField { client: client.clone(), field: "profile_names".into() },
                serde_json::json!(binding_names),
                None,
            );
        }
    }
    Ok(fleet.aps.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    // fleet.kdl declares only identity + policy; radios come from ap_info state
    const SAMPLE: &str = r#"site "lab" {
}

ssid-profiles {
    ssid-profile "lab-psk" {
        ssid "lab-ssid"
        encryption "psk2"
        key "hunter2"
    }
    ssid-profile "lab-eap" {
        ssid "eap-ssid"
        encryption "wpa2"
        tunnel-mode "ipsec"
    }
}

ap-groups {
    ap-group "default" {
        country "NL"
        radio "2g" {
            ssid "lab-psk"
        }
        radio "5g" {
            ssid "lab-psk"
        }
    }
}

ap "test-ap" {
    ap-group "default"
}
"#;

    fn seed_ap_info(store: &Arc<StateStore>) {
        // Simulate what the AP pushes: hardware facts, not config
        store.set_local(
            StateKey::UserField { client: "ap:test-ap".into(), field: "ap_info".into() },
            serde_json::json!({
                "model": "Test Model",
                "board": "test,board",
                "arch": "aarch64",
                "mem_kb": 239_540,
                "radios": [
                    {"phy": "phy0", "driver": "mt798x-wmac", "band": "2g"},
                    {"phy": "phy1", "driver": "mt798x-wmac", "band": "5g"}
                ],
                "mgmt_ip": "10.0.0.1"
            }),
            None,
        );
    }

    #[test]
    fn syslog_config_parses_renders_and_validates() {
        let kdl = SAMPLE.replace("site \"lab\" {\n}", "site \"lab\" {\n}\nsyslog {\n    enabled enable\n    host \"logs.example.net\"\n    port 6514\n    ca \"/etc/wavetail/pki/ca.crt\"\n    cert \"/etc/wavetail/pki/controller.crt\"\n    key \"/etc/wavetail/pki/controller.key\"\n    facility \"local0\"\n}");
        let fleet = parse_kdl(&kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let sl = fleet.syslog.as_ref().unwrap();
        assert_eq!(sl.host, "logs.example.net");
        assert_eq!(sl.port, 6514);
        assert_eq!(sl.facility, "local0");
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("syslog"));
        assert!(rendered.contains("logs.example.net"));
        let bad = kdl.replace("facility \"local0\"", "facility \"nope\"");
        let fleet = parse_kdl(&bad).unwrap();
        assert!(crate::config::validate_fleet(&fleet).unwrap_err().contains("facility"));
        let no_host = kdl.replace("host \"logs.example.net\"", "host \"\"");
        let fleet = parse_kdl(&no_host).unwrap();
        assert!(crate::config::validate_fleet(&fleet).unwrap_err().contains("host required"));
    }

    #[test]
    fn api_keys_parse_render_validate_and_roundtrip() {
        let kdl = r#"site "lab" {
}
api-keys {
    api-key "mcp" {
        key "plain-secret-token"
        role "redacted-viewer+basic-operations"
    }
}
api-key "probe" {
    key-hash "pbkdf2-sha256$100000$cc$dd"
    role "full-viewer"
}
api-key "defaulted" {
    key "default-secret"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        assert_eq!(fleet.api_keys["mcp"].key, "plain-secret-token");
        assert_eq!(fleet.api_keys["mcp"].role, "redacted-viewer+basic-operations");
        assert_eq!(fleet.api_keys["probe"].key_hash.as_deref(), Some("pbkdf2-sha256$100000$cc$dd"));
        assert_eq!(fleet.api_keys["probe"].role, "full-viewer");
        assert_eq!(fleet.api_keys["defaulted"].role, "redacted-viewer");
        let out = render_kdl(&fleet).unwrap();
        let reparsed = parse_kdl(&out).unwrap();
        assert_eq!(reparsed.api_keys["mcp"].key, "plain-secret-token");
        assert_eq!(reparsed.api_keys["probe"].key_hash.as_deref(), Some("pbkdf2-sha256$100000$cc$dd"));
        assert_eq!(reparsed.api_keys["probe"].role, "full-viewer");
        assert_eq!(reparsed.api_keys["defaulted"].role, "redacted-viewer");
        // Validation: bad role and malformed legacy hash are rejected.
        let bad_role = kdl.replace("role \"redacted-viewer+basic-operations\"", "role \"superuser\"");
        assert!(crate::config::validate_fleet(&parse_kdl(&bad_role).unwrap()).is_err());
        let bad_hash = kdl.replace("pbkdf2-sha256$100000$cc$dd", "secret");
        assert!(crate::config::validate_fleet(&parse_kdl(&bad_hash).unwrap()).is_err());
        let dup = kdl.replace("api-key \"probe\"", "api-key \"mcp\"");
        assert!(parse_kdl(&dup).is_err());
    }

    #[test]
    fn ui_users_parse_render_and_validate_from_fleet() {
        let kdl = r#"site "lab" {
}
ui-users {
    ui-user "admin" {
        password-hash "pbkdf2-sha256$100000$aa$bb"
        role "admin"
    }
}
ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
    }
}
ap-groups {
    ap-group "g" {
        country "NL"
        radio "2g" {
            ssid "p"
        }
    }
}
ap "a" {
    ap-group "g"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        assert_eq!(fleet.ui_users["admin"].role, "admin");
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("ui-user"), "{rendered}");
        assert!(rendered.contains("password-hash"), "{rendered}");
        let parsed2 = parse_kdl(&rendered).unwrap();
        assert_eq!(parsed2.ui_users["admin"].password_hash, "pbkdf2-sha256$100000$aa$bb");
        let bad_role = kdl.replace("role \"admin\"", "role \"superuser\"");
        let bad = parse_kdl(&bad_role).unwrap();
        assert!(crate::config::validate_fleet(&bad).unwrap_err().contains("invalid role"));
        let missing_role = kdl.replace("        role \"admin\"\n", "");
        assert!(parse_kdl(&missing_role).unwrap_err().contains("role is required"));
        let bad_hash = kdl.replace("pbkdf2-sha256$100000$aa$bb", "plaintext");
        let bad = parse_kdl(&bad_hash).unwrap();
        assert!(crate::config::validate_fleet(&bad).unwrap_err().contains("password-hash"));
    }

    #[test]
    fn mgmt_ip_node_is_ignored_but_accepted() {
        let legacy = SAMPLE.replace(
            "ap \"test-ap\" {\n    ap-group \"default\"",
            "ap \"test-ap\" {\n    mgmt-ip \"10.0.0.1\"\n    ap-group \"default\"",
        );
        let fleet = parse_kdl(&legacy).unwrap();
        assert_eq!(fleet.aps[0].name, "test-ap");
    }

    #[test]
    fn resolution_uses_discovered_radios() {
        let fleet: FleetConfig = parse_kdl(SAMPLE).unwrap();
        let ap = fleet.aps.first().unwrap();
        let discovered = vec![
            ("phy0".to_string(), "2g".to_string(), String::new()),
            ("phy1".to_string(), "5g".to_string(), String::new()),
        ];
        let resolved = resolve_ap(&fleet, ap, &discovered).unwrap();

        // band_2g=lab-psk → default_radio0 gets lab-psk
        let psk = resolved.bindings.iter().find(|b| b.iface == "default_radio0").unwrap();
        assert_eq!(psk.profile, "lab-psk");
        assert_eq!(resolved.bindings.len(), 2);
    }

    const MULTI_SAMPLE: &str = r#"site "lab" {
    name-server "10.0.0.53"
}

vlans {
    vlan vlan5 {
        vlan-id 5
    }
    vlan vlan100 {
        vlan-id 100
        vni 5000
        routed-interface {
            subnet-ipv4 "10.0.100.0/24"
        }
    }
    vlan vlan102 {
        vlan-id 102
        routed-interface {
            subnet-ipv4 "10.0.102.0/24"
        }
    }
}

ssid-profiles {
    ssid-profile "local-2g" {
        ssid "local-2g"
        encryption "psk2"
        key "public-psk"
        vlan 5
    }
    ssid-profile "gre-2g" {
        ssid "gre-2g"
        encryption "psk2"
        key "public-psk"
        vlan 102
        tunnel-mode gre-raw-crypted
    }
    ssid-profile "vxlan-5g" {
        ssid "vxlan-5g"
        encryption "psk2"
        key "public-psk"
        vlan 100
        tunnel-mode vxlan
    }
    ssid-profile "gre-5g" {
        ssid "gre-5g"
        encryption "wpa2-enterprise"
        key "public-psk"
        radius-server "10.0.0.44"
        radius-secret "wavetail-ap-secret"
        vlan 102
        tunnel-mode gre-raw-crypted
        dynamic-vlan enable
    }
}

ap-groups {
    ap-group "multi" {
        country "NL"
        radio "2g" {
            ssid "local-2g"
            ssid "gre-2g"
        }
        radio "5g" {
            ssid "vxlan-5g"
            ssid "gre-5g"
        }
    }
}

ap "test-ap" {
    ap-group "multi"
}
"#;

    #[test]
    fn ap_group_settings_are_defaults_and_ap_overrides() {
        let kdl = r#"site "lab" {
}

ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
    }
}

ap-groups {
    ap-group "g" {
        country "NL"
        radio "2g" {
            ssid "p"
        }
        radio "5g" {
            ssid "p"
        }
        mtu 1650
        ap-ipsec enable
        uci "system.led_blue.default" "0"
    }
}

ap "a1" {
    ap-group "g"
}

ap "a2" {
    ap-group "g"
    mtu 9000
    ap-ipsec disable
    uci "system.led_blue.default" "1"
}

ap "a3" {
    country "NL"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let store = Arc::new(StateStore::new("test"));
        apply_fleet(&fleet, &store).unwrap();
        let now = crate::now_ms();
        let a1 = store
            .get(&StateKey::UserField { client: "ap:a1".into(), field: "fleet".into() }, now)
            .unwrap();
        assert_eq!(a1["mtu"], 1650);
        assert_eq!(a1["ap_ipsec"], true);
        assert_eq!(a1["ap_wireguard"], false);
        assert_eq!(a1["uci"]["system.led_blue.default"], "0");
        let a2 = store
            .get(&StateKey::UserField { client: "ap:a2".into(), field: "fleet".into() }, now)
            .unwrap();
        assert_eq!(a2["mtu"], 9000);
        assert_eq!(a2["ap_ipsec"], false);
        assert_eq!(a2["uci"]["system.led_blue.default"], "1");
        let a3 = store
            .get(&StateKey::UserField { client: "ap:a3".into(), field: "fleet".into() }, now)
            .unwrap();
        assert_eq!(a3["mtu"], 2030, "unconfigured AP MTU must default to the 2030 underlay");

        let both = kdl.replace("ap-ipsec disable", "ap-wireguard enable");
        let conflict = parse_kdl(&both).unwrap();
        assert!(crate::config::validate_fleet(&conflict).unwrap_err().contains("ap-wireguard"));
        let text = kdl.replace("ap-ipsec enable", "ap-wireguard enable")
            .replace("ap-ipsec disable", "ap-wireguard disable\n    ap-ipsec enable");
        let fleet = parse_kdl(&text).unwrap();
        let fleet = parse_kdl(&render_kdl(&fleet).unwrap()).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        assert_eq!(ap_transport(&fleet, &fleet.aps[0]).unwrap(), (false, true));
        assert_eq!(ap_transport(&fleet, &fleet.aps[1]).unwrap(), (true, false));
        let text = crate::config::set_config_path(&text, "ap.a2.ap-wireguard", "true").unwrap();
        assert!(crate::config::validate_fleet(&parse_kdl(&text).unwrap()).is_err());
    }

    #[test]
    fn mtu_warnings_cover_tunnel_mode_below_l2tun_minimum() {
        let kdl = r#"site "lab" {
}

ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
        tunnel-mode "vxlan"
    }
}

ap-groups {
    ap-group "g" {
        country "NL"
        radio "2g" {
            ssid "p"
        }
        radio "5g" {
            ssid "p"
        }
        mtu 1500
    }
}

ap "a1" {
    ap-group "g"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let warnings = mtu_warnings(&fleet);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("1500"), "{warnings:?}");
        assert!(warnings[0].contains("reassembly"), "{warnings:?}");
        assert!(warnings[0].contains("1900"), "{warnings:?}");

        let ok = parse_kdl(&kdl.replace("mtu 1500", "mtu 2030")).unwrap();
        assert!(mtu_warnings(&ok).is_empty());
        let local = parse_kdl(&kdl.replace("tunnel-mode \"vxlan\"", "tunnel-mode \"local-breakout\"")).unwrap();
        assert!(mtu_warnings(&local).is_empty());
    }

    #[test]
    fn apply_fleet_assigns_balanced_controller_pairs() {
        let fleet = parse_kdl(SAMPLE).unwrap();
        let store = Arc::new(StateStore::new("test"));
        store.set_local(
            StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        apply_fleet(&fleet, &store).unwrap();
        let pair = store
            .get(
                &StateKey::UserField { client: "ap:test-ap".into(), field: "pair".into() },
                crate::now_ms(),
            )
            .unwrap();
        assert_eq!(pair, serde_json::json!(["controller0", "controller1"]));
    }

    #[test]
    fn radio_profiles_and_country_resolve_with_ap_overrides() {
        let kdl = r#"site "lab" {
}

radio-profiles {
    radio-profile "rp2" {
        htmode "HE40"
        txpower 18
        channel 6
        min-rate 12
        basic-rate 12
    }
    radio-profile "rp5" {
        htmode "HE80"
        txpower 20
        channel 36
        min-rate 24
        basic-rate 24
    }
    radio-profile "rp5-ap" {
        htmode "HE160"
        channel 100
    }
}

ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
    }
}

ap-groups {
    ap-group "g" {
        country "NL"
        radio "2g" {
            ssid "p"
            radio-profile "rp2"
        }
        radio "5g" {
            ssid "p"
            radio-profile "rp5"
        }
    }
}

ap "a1" {
    ap-group "g"
}

ap "a2" {
    ap-group "g"
    country "DE"
    radio "5g" {
        radio-profile "rp5-ap"
    }
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let discovered = vec![
            ("phy0".to_string(), "2g".to_string(), String::new()),
            ("phy1".to_string(), "5g".to_string(), String::new()),
        ];
        let a1 = fleet.aps.iter().find(|a| a.name == "a1").unwrap();
        let r1 = resolve_ap(&fleet, a1, &discovered).unwrap();
        assert_eq!(r1.country, "NL");
        let b2 = r1.bindings.iter().find(|b| b.iface == "default_radio0").unwrap();
        assert_eq!(b2.htmode.as_deref(), Some("HE40"));
        assert_eq!(b2.txpower, Some(18));
        assert_eq!(b2.channel, Some(6));
        assert_eq!(b2.min_rate, Some(12));
        assert_eq!(b2.basic_rate, Some(12));
        let b5 = r1.bindings.iter().find(|b| b.iface == "default_radio1").unwrap();
        assert_eq!(b5.htmode.as_deref(), Some("HE80"));
        assert_eq!(b5.txpower, Some(20));
        assert_eq!(b5.channel, Some(36));

        let a2 = fleet.aps.iter().find(|a| a.name == "a2").unwrap();
        let r2 = resolve_ap(&fleet, a2, &discovered).unwrap();
        assert_eq!(r2.country, "DE");
        let a2_5g = r2.bindings.iter().find(|b| b.iface == "default_radio1").unwrap();
        assert_eq!(a2_5g.htmode.as_deref(), Some("HE160"));
        assert_eq!(a2_5g.channel, Some(100));
        assert_eq!(a2_5g.txpower, None);

        let store = Arc::new(StateStore::new("test"));
        for (name, phy0, phy1) in [("a1", "phy0", "phy1"), ("a2", "phy0", "phy1")] {
            store.set_local(
                StateKey::UserField { client: format!("ap:{name}"), field: "ap_info".into() },
                serde_json::json!({"radios":[
                    {"phy": phy0, "band": "2g"},
                    {"phy": phy1, "band": "5g"}
                ]}),
                None,
            );
        }
        apply_fleet(&fleet, &store).unwrap();
        let now = crate::now_ms();
        let a1_entry = store
            .get(&StateKey::UserField { client: "ap:a1".into(), field: "fleet".into() }, now)
            .unwrap();
        assert_eq!(a1_entry["country"], "NL");
        assert_eq!(a1_entry["min_rate_2g"], 12);
        assert_eq!(a1_entry["min_rate_5g"], 24);
        assert_eq!(a1_entry["basic_rate_2g"], 12);
        assert_eq!(a1_entry["basic_rate_5g"], 24);
        let a2_entry = store
            .get(&StateKey::UserField { client: "ap:a2".into(), field: "fleet".into() }, now)
            .unwrap();
        assert_eq!(a2_entry["country"], "DE");

        let missing_country = kdl.replace("country \"NL\"\n", "");
        let fleet = parse_kdl(&missing_country).unwrap();
        assert!(crate::config::validate_fleet(&fleet)
            .unwrap_err()
            .contains("country required"));
        let bad_rp = kdl.replace("radio-profile \"rp2\" {", "radio-profile \"rp2x\" {");
        let fleet = parse_kdl(&bad_rp).unwrap();
        assert!(crate::config::validate_fleet(&fleet)
            .unwrap_err()
            .contains("unknown radio-profile"));
    }

    #[test]
    fn extended_radio_profile_fields_resolve_render_and_validate() {
        let kdl = r#"site "lab" {
}
radio-profiles {
    radio-profile "modern" {
        channel-width 80
        txpower 17
        channel 36
        min-rate 12
        basic-rate 12
        ofdma enable
        mu-mimo disable
        airtime-fairness enable
        beacon-interval 100
        dtim-period 3
    }
}
ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
    }
}
ap-groups {
    ap-group "g" {
        country "NL"
        radio "2g" {
            ssid "p"
            radio-profile "modern"
        }
        radio "5g" {
            ssid "p"
            radio-profile "modern"
        }
    }
}
ap "a1" {
    ap-group "g"
    floor "1"
    position "2500,4500"
    height 3200
    facing 135
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let ap = fleet.aps.iter().find(|a| a.name == "a1").unwrap();
        assert_eq!(ap.height, Some(3200.0));
        assert_eq!(ap.facing, Some(135.0));
        let discovered = vec![("phy0".into(), "2g".into(), String::new()), ("phy1".into(), "5g".into(), String::new())];
        let resolved = resolve_ap(&fleet, ap, &discovered).unwrap();
        assert_eq!(resolved.height, Some(3200.0));
        assert_eq!(resolved.facing, Some(135.0));
        let b = resolved.bindings.iter().find(|b| b.iface == "default_radio1").unwrap();
        assert_eq!(b.htmode.as_deref(), Some("HE80"));
        assert_eq!(b.channel_width, Some(80));
        assert_eq!(b.ofdma, Some(true));
        assert_eq!(b.mu_mimo, Some(false));
        assert_eq!(b.airtime_fairness, Some(true));
        assert_eq!(b.beacon_interval, Some(100));
        assert_eq!(b.dtim_period, Some(3));
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("channel-width 80"), "{rendered}");
        assert!(rendered.contains("airtime-fairness enable"), "{rendered}");
        assert!(rendered.contains("height 3200\n"), "{rendered}");
        // Height is millimetres; the old metre range would reject a normal
        // ceiling mount height, and an out-of-range value is rejected.
        let too_tall = kdl.replace("height 3200", "height 200001");
        let tall_fleet = parse_kdl(&too_tall).unwrap();
        assert!(crate::config::validate_fleet(&tall_fleet).unwrap_err().contains("height out of range"));
        let store = Arc::new(StateStore::new("test"));
        seed_ap_info(&store);
        // ap_info names test-ap; just check direct apply on a1 by injecting ap_info
        store.set_local(
            StateKey::UserField { client: "ap:a1".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[{"phy":"phy0","band":"2g"},{"phy":"phy1","band":"5g"}]}),
            None,
        );
        apply_fleet(&fleet, &store).unwrap();
        let now = crate::now_ms();
        let p5 = store.get(&StateKey::UserField { client: "ap:a1".into(), field: "profile:default_radio1".into() }, now).unwrap();
        assert_eq!(p5["channel_width"], 80);
        assert_eq!(p5["ofdma"], true);
        assert_eq!(p5["mu_mimo"], false);
        assert_eq!(p5["airtime_fairness"], true);
        assert_eq!(p5["beacon_interval"], 100);
        assert_eq!(p5["dtim_period"], "3");
        let fl = store.get(&StateKey::UserField { client: "ap:a1".into(), field: "fleet".into() }, now).unwrap();
        assert_eq!(fl["height"], 3200.0);
        assert_eq!(fl["facing"], 135.0);
        // validation rejects 802.11b rates and bad widths
        let bad_rate = kdl.replace("min-rate 12", "min-rate 1");
        let bad = parse_kdl(&bad_rate).unwrap();
        assert!(crate::config::validate_fleet(&bad).unwrap_err().contains("no 802.11b"));
        let bad_width = kdl.replace("channel-width 80", "channel-width 60");
        let bad = parse_kdl(&bad_width).unwrap();
        assert!(crate::config::validate_fleet(&bad).unwrap_err().contains("channel-width"));
    }

    #[test]
    fn mdns_devices_parse_render_validate_and_resolve() {
        let kdl = r#"site "lab" {
    country "NL"
}
areas {
    area "lobby"
    area "warehouse"
}
mdns-devices {
    mdns-device "printer" {
        mac "AA:BB:CC:DD:EE:FF"
        lookup-area "lobby"
        service "_IPP._TCP.local"
    }
}
ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
    }
}
ap-groups {
    ap-group "g" {
        radio "5g" {
            ssid "p"
        }
    }
}
ap "test-ap" {
    ap-group "g"
    area "lobby"
}
ap "other-ap" {
    ap-group "g"
    area "warehouse"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let d = &fleet.mdns_devices["printer"];
        assert_eq!(d.mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(d.lookup_areas, vec!["lobby"]);
        assert_eq!(d.services, vec!["_ipp._tcp"]);
        // No vlan statement in the source: unbound (legacy entry), renders
        // back without a vlan line. New entries from the UI always carry
        // exactly one vlan.
        assert!(d.vlan.is_none());
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("mdns-devices {"), "{rendered}");
        assert!(rendered.contains("lookup-area lobby"), "{rendered}");
        assert!(rendered.contains("service _ipp._tcp"), "{rendered}");
        assert!(!rendered.contains("vlan "), "{rendered}");
        let reparsed = parse_kdl(&rendered).unwrap();
        crate::config::validate_fleet(&reparsed).unwrap();
        assert_eq!(reparsed.mdns_devices["printer"].mac, "aa:bb:cc:dd:ee:ff");

        let store = Arc::new(StateStore::new("test"));
        seed_ap_info(&store);
        apply_fleet(&fleet, &store).unwrap();
        let now = crate::now_ms();
        let ap1 = store.get(&StateKey::UserField { client: "ap:test-ap".into(), field: "fleet".into() }, now).unwrap();
        assert_eq!(ap1["mdns_whitelist_active"], serde_json::json!(true));
        assert_eq!(ap1["mdns_devices"][0]["mac"], "aa:bb:cc:dd:ee:ff");
        assert_eq!(ap1["mdns_devices"][0]["services"], serde_json::json!(["_ipp._tcp"]));
        assert_eq!(ap1["mdns_device_macs"], serde_json::json!(["aa:bb:cc:dd:ee:ff"]));
        let ap2 = store.get(&StateKey::UserField { client: "ap:other-ap".into(), field: "fleet".into() }, now).unwrap();
        assert_eq!(ap2["mdns_devices"], serde_json::json!([]));

        // A global entry (no lookup-area lines) is published to every AP.
        let global_kdl = kdl.replace("        lookup-area \"lobby\"\n", "");
        let global_fleet = parse_kdl(&global_kdl).unwrap();
        assert!(global_fleet.mdns_devices["printer"].lookup_areas.is_empty());
        let global_store = Arc::new(StateStore::new("test-global"));
        seed_ap_info(&global_store);
        apply_fleet(&global_fleet, &global_store).unwrap();
        for ap in ["test-ap", "other-ap"] {
            let rec = global_store.get(
                &StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
                crate::now_ms(),
            ).unwrap();
            assert_eq!(rec["mdns_devices"][0]["mac"], "aa:bb:cc:dd:ee:ff", "{ap}");
        }
        // served_vlans: the AP's resolved SSID profile VLANs, exposed for the
        // UI's area/VLAN pre-check map. test-ap serves none (profile "p" has
        // no vlan), which is also a valid map entry.
        let _ = ap1["served_vlans"].as_array().expect("served_vlans present");

        // Service list is optional at parse time: a device may be whitelisted
        // before it announces anything. It becomes reachable only once both
        // lookup areas and services exist.
        let no_service = parse_kdl(&kdl.replace("        service \"_IPP._TCP.local\"\n", "")).unwrap();
        assert!(no_service.mdns_devices["printer"].services.is_empty());
        // Lookup area is mandatory and must exist.
        let bad_area = parse_kdl(&kdl.replace("lookup-area \"lobby\"", "lookup-area \"nowhere\"")).unwrap();
        assert!(crate::config::validate_fleet(&bad_area).unwrap_err().contains("unknown lookup-area"));
        // Duplicate (MAC, VLAN) pairs are rejected; the same MAC on a
        // different VLAN is a separate identity and must be accepted.
        let dup_mac = parse_kdl(&kdl.replace(
            "mdns-device \"printer\" {",
            "mdns-device \"printer2\" {\n        mac \"AA:BB:CC:DD:EE:FF\"\n        lookup-area \"lobby\"\n        service \"_http._tcp\"\n    }\n    mdns-device \"printer\" {",
        )).unwrap();
        assert!(crate::config::validate_fleet(&dup_mac).unwrap_err().contains("duplicate MAC"));
        let two_vlans = kdl.replace(
            "mdns-device \"printer\" {",
            "mdns-device \"printer-v105\" {\n        mac \"AA:BB:CC:DD:EE:FF\"\n        vlan 105\n        lookup-area \"warehouse\"\n        service \"_http._tcp\"\n    }\n    mdns-device \"printer\" {",
        ).replace("        lookup-area \"lobby\"\n        service \"_IPP._TCP.local\"", "        vlan 5\n        lookup-area \"lobby\"\n        service \"_IPP._TCP.local\"");
        let two_fleet = parse_kdl(&two_vlans).unwrap();
        crate::config::validate_fleet(&two_fleet).unwrap();
        assert_eq!(two_fleet.mdns_devices["printer"].vlan, Some(5));
        assert_eq!(two_fleet.mdns_devices["printer-v105"].vlan, Some(105));
    }

    #[test]
    fn areas_parse_render_validate_and_assign() {
        let kdl = r#"site "lab" {
    country "NL"
}
areas {
    area "lobby" {
        description "front desk"
    }
    area "warehouse"
}
ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
    }
}
ap-groups {
    ap-group "g" {
        site "lab"
        radio "2g" {
            ssid "p"
        }
        radio "5g" {
            ssid "p"
        }
    }
}
ap "test-ap" {
    ap-group "g"
    area "lobby"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        assert_eq!(fleet.areas["lobby"].description.as_deref(), Some("front desk"));
        assert!(fleet.areas["warehouse"].description.is_none());
        let ap = fleet.aps.iter().find(|a| a.name == "test-ap").unwrap();
        assert_eq!(ap.area.as_deref(), Some("lobby"));
        // Roundtrip: rendered KDL carries the areas block and the ap area.
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("areas {"), "{rendered}");
        assert!(rendered.contains("area lobby"), "{rendered}");
        assert!(rendered.contains("description"), "{rendered}");
        assert!(rendered.contains("area lobby") && rendered.contains("ap test-ap"), "{rendered}");
        let reparsed = parse_kdl(&rendered).unwrap();
        assert!(reparsed.areas.contains_key("lobby"));
        assert_eq!(
            reparsed.aps.iter().find(|a| a.name == "test-ap").unwrap().area.as_deref(),
            Some("lobby")
        );
        // Unknown area reference fails validation.
        let bad = parse_kdl(kdl.replace("area \"lobby\" {", "area \"nowhere\" {").as_str()).unwrap();
        let err = crate::config::validate_fleet(&bad).unwrap_err();
        assert!(err.contains("unknown area"), "{err}");
        // Duplicate area names rejected.
        let dup = parse_kdl(kdl.replace("area \"warehouse\"", "area \"lobby\"").as_str()).unwrap_err();
        assert!(dup.contains("duplicate area"), "{dup}");
        // apply_fleet exposes the area in the per-AP fleet entry.
        let store = Arc::new(StateStore::new("test"));
        seed_ap_info(&store);
        apply_fleet(&fleet, &store).unwrap();
        let fl = store
            .get(
                &StateKey::UserField { client: "ap:test-ap".into(), field: "fleet".into() },
                crate::now_ms(),
            )
            .unwrap();
        assert_eq!(fl["area"], "lobby");
    }

    #[test]
    fn cross_org_mobility_domain_uses_configured_mdid() {
        // Two organizations, different SSIDs and profile names, sharing one
        // configured MDID (the science-park case): the self MD is the
        // configured one and no AP-side RRB peer lists/keys are emitted.
        let kdl = r#"site "lab" {
}
vlans {
    vlan vlan5 {
        vlan-id 5
    }
}
ssid-profiles {
    ssid-profile "ours" {
        ssid "our-ssid"
        encryption "wpa2"
        vlan 5
        mobility-domain "ab01"
    }
    ssid-profile "theirs" {
        ssid "eduroam"
        encryption "wpa2"
        mobility-domain "ab01"
    }
}
ap-groups {
    ap-group "g" {
        site "lab"
        country "NL"
        radio "5g" {
            ssid "ours"
        }
    }
}
ap "test-ap" {
    ap-group "g"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        // Parse-side: both profiles expose the configured MD.
        assert_eq!(fleet.ssid_profiles["ours"].mobility_domain.as_deref(), Some("ab01"));
        // Store the peer AP's BSS so the R0KH list can resolve it.
        let store = Arc::new(StateStore::new("test"));
        seed_ap_info(&store);
        apply_fleet(&fleet, &store).unwrap();
        store.set_local(
            StateKey::UserField { client: "ap:neighbor".into(), field: "bss_map".into() },
            serde_json::json!({"w5v6": "02:00:00:00:30:02"}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:neighbor".into(), field: "profile:w5v6".into() },
            serde_json::json!({"ifname": "w5v6", "ifaces": "w5v6", "profile_name": "theirs",
                               "ssid": "eduroam", "encryption": "wpa2", "key": "",
                               "ft": true, "mobility_domain": "ab01"}),
            None,
        );
        let cfg = crate::ft::ft_peer_config(&store, "test-ap", "w5v5", crate::now_ms()).expect("FT config");
        assert_eq!(cfg["mobility_domain"], "ab01", "self MD is the configured one");
        assert_eq!(cfg["r0kh_id"], "wavetail-ab01", "controller-handshake enterprise uses the configured MD R0KH-ID");
        assert_eq!(cfg["ft_iface"], "br-lan");
        assert!(cfg.get("rrb_key").is_none(), "no RRB key material on AP");
        assert!(cfg.get("r0kh").is_none(), "no RRB peer list on AP");
        assert!(cfg.get("r1kh").is_none(), "no RRB peer list on AP");
        // Roundtrip: rendered KDL carries the explicit MD and re-parses.
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("mobility-domain ab01") || rendered.contains("mobility-domain \"ab01\""), "{rendered}");
        let reparsed = parse_kdl(&rendered).unwrap();
        assert_eq!(reparsed.ssid_profiles["ours"].mobility_domain.as_deref(), Some("ab01"));
        // Bad MD rejected: wrong length / non-hex.
        let bad = parse_kdl(kdl.replace("mobility-domain \"ab01\"", "mobility-domain \"ab012\"").as_str());
        assert!(bad.is_err());
        let bad = parse_kdl(kdl.replace("mobility-domain \"ab01\"", "mobility-domain \"zz01\"").as_str());
        assert!(bad.is_err());
    }

    #[test]
    fn beacon_policy_group_default_ap_override_resolve_render() {
        let kdl = r#"site "lab" {
    country "NL"
}
ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
    }
}
ap-groups {
    ap-group "g" {
        site "lab"
        beacon-snr-dbm -75
        beacon-report-interval 300
        beacon-all-clients enable
        radio "2g" {
            ssid "p"
        }
        radio "5g" {
            ssid "p"
        }
    }
}
ap "test-ap" {
    ap-group "g"
    beacon-report-interval 120
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let a1 = fleet.aps.iter().find(|a| a.name == "test-ap").unwrap();
        // Raw parse: per-AP override present, group fields on the group.
        assert_eq!(a1.beacon_report_interval_s, Some(120));
        assert_eq!(a1.beacon_snr_dbm, None);
        assert_eq!(fleet.groups["g"].beacon_snr_dbm, Some(-75));
        assert_eq!(fleet.groups["g"].beacon_all_clients, Some(true));
        // Effective fleet entry: ap override for the interval, group
        // defaults for the rest.
        let store = Arc::new(StateStore::new("test"));
        seed_ap_info(&store);
        apply_fleet(&fleet, &store).unwrap();
        let fl = store
            .get(
                &StateKey::UserField { client: "ap:test-ap".into(), field: "fleet".into() },
                crate::now_ms(),
            )
            .unwrap();
        assert_eq!(fl["beacon_report_interval_s"], 120);
        assert_eq!(fl["beacon_snr_dbm"], -75);
        assert_eq!(fl["beacon_all_clients"], true);
        // Roundtrip: rendered KDL carries the policy and re-parses intact.
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("beacon-snr-dbm -75"), "{rendered}");
        assert!(rendered.contains("beacon-report-interval 300"), "{rendered}");
        assert!(rendered.contains("beacon-report-interval 120"), "{rendered}");
        assert!(rendered.contains("beacon-all-clients enable"), "{rendered}");
        let reparsed = parse_kdl(&rendered).unwrap();
        assert_eq!(reparsed.groups["g"].beacon_snr_dbm, Some(-75));
        assert_eq!(reparsed.groups["g"].beacon_report_interval_s, Some(300));
        assert_eq!(
            reparsed
                .aps
                .iter()
                .find(|a| a.name == "test-ap")
                .unwrap()
                .beacon_report_interval_s,
            Some(120)
        );
    }

    #[test]
    fn ap_group_allowed_channels_resolve_render_and_validate() {
        let kdl = r#"site "lab" {
}
radio-profiles {
    radio-profile "r2" {
        htmode "HE40"
    }
    radio-profile "r5" {
        htmode "HE80"
    }
}
ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
    }
}
ap-groups {
    ap-group "g" {
        country "NL"
        radio "2g" {
            ssid "p"
            radio-profile "r2"
            allowed-channels 1 5 9 13
        }
        radio "5g" {
            ssid "p"
            radio-profile "r5"
            allowed-channels 36 40 44 48 52 56 60 64
        }
    }
}
ap "a1" {
    ap-group "g"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let group = fleet.groups.get("g").unwrap();
        assert_eq!(group.allowed_channels_2g, vec![1, 5, 9, 13]);
        assert_eq!(group.allowed_channels_5g, vec![36, 40, 44, 48, 52, 56, 60, 64]);
        let ap = fleet.aps.iter().find(|a| a.name == "a1").unwrap();
        let discovered = vec![("phy0".into(), "2g".into(), String::new()), ("phy1".into(), "5g".into(), String::new())];
        let resolved = resolve_ap(&fleet, ap, &discovered).unwrap();
        let b2 = resolved.bindings.iter().find(|b| b.iface == "default_radio0").unwrap();
        assert_eq!(b2.allowed_channels, vec![1, 5, 9, 13]);
        let b5 = resolved.bindings.iter().find(|b| b.iface == "default_radio1").unwrap();
        assert_eq!(b5.allowed_channels, vec![36, 40, 44, 48, 52, 56, 60, 64]);
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("allowed-channels 1 5 9 13"), "{rendered}");
        assert!(rendered.contains("allowed-channels 36 40 44 48 52 56 60 64"), "{rendered}");
        // Validation rejects a channel that is not valid for the band.
        let bad = kdl.replace("allowed-channels 36 40", "allowed-channels 36 999");
        let bad = parse_kdl(&bad).unwrap();
        assert!(crate::config::validate_fleet(&bad).unwrap_err().contains("invalid allowed channel"));
        let ap_level = kdl.replace("ap \"a1\" {\n    ap-group \"g\"\n}", "ap \"a1\" {\n    ap-group \"g\"\n    radio \"2g\" {\n        allowed-channels 1\n    }\n}");
        assert!(parse_kdl(&ap_level).unwrap_err().contains("only valid on ap-group"));
        // Resolved profile state exposes the allowed list to the RF planner.
        let store = Arc::new(StateStore::new("test"));
        store.set_local(
            StateKey::UserField { client: "ap:a1".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[{"phy":"phy0","band":"2g"},{"phy":"phy1","band":"5g"}]}),
            None,
        );
        apply_fleet(&fleet, &store).unwrap();
        let now = crate::now_ms();
        let p5 = store.get(&StateKey::UserField { client: "ap:a1".into(), field: "profile:default_radio1".into() }, now).unwrap();
        assert_eq!(p5["band"], "5g");
        assert_eq!(p5["allowed_channels"], serde_json::json!([36, 40, 44, 48, 52, 56, 60, 64]));
        assert_eq!(p5["htmode"], "HE80");
    }

    #[test]
    fn site_country_and_per_ap_radio_overrides_resolve_render() {
        let kdl = r#"site "lab" {
    country "NL"
}
radio-profiles {
    radio-profile "rp5" {
        htmode "HE80"
        channel 36
        txpower 20
    }
}
ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
    }
}
ap-groups {
    ap-group "g" {
        site "lab"
        radio "5g" {
            ssid "p"
            radio-profile "rp5"
        }
    }
}
ap "a1" {
    site "lab"
    ap-group "g"
    radio "5g" {
        radio-profile "rp5"
        channel 52
        txpower 14
    }
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        if let Err(e) = crate::config::validate_fleet(&fleet) { panic!("validate: {e}"); }
        assert_eq!(fleet.sites.get("lab").unwrap().country.as_deref(), Some("NL"));
        let ap = fleet.aps.iter().find(|a| a.name == "a1").unwrap();
        assert_eq!(ap.site.as_deref(), Some("lab"));
        let discovered = vec![("phy1".into(), "5g".into(), String::new())];
        let resolved = resolve_ap(&fleet, ap, &discovered).unwrap();
        assert_eq!(resolved.country, "NL");
        let b = resolved.bindings.iter().find(|b| b.iface == "default_radio1").unwrap();
        assert_eq!(b.channel, Some(52));
        assert_eq!(b.txpower, Some(14));
        assert_eq!(b.htmode.as_deref(), Some("HE80"));
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("country \"NL\"") || rendered.contains("country NL"), "{rendered}");
        assert!(rendered.contains("channel 52"), "{rendered}");
        assert!(rendered.contains("txpower 14"), "{rendered}");
        assert!(!rendered.contains("auto-"), "{rendered}");
        let bad_site = kdl.replace("    site \"lab\"", "    site \"nope\"");
        let bad = parse_kdl(&bad_site).unwrap();
        assert!(crate::config::validate_fleet(&bad).unwrap_err().contains("unknown site"));
    }

    #[test]
    fn render_uses_radio_ssid_blocks() {
        let fleet = parse_kdl(MULTI_SAMPLE).unwrap();
        let out = render_kdl(&fleet).unwrap();
        assert!(out.contains("radio \"2g\" {"), "{out}");
        assert!(out.contains("ssid local-2g"), "{out}");
        assert!(out.contains("radio \"5g\" {"), "{out}");
        assert!(!out.contains("profiles-2g"), "{out}");
    }

    #[test]
    fn multi_profile_resolution_uses_per_band_bss_names() {
        let fleet: FleetConfig = parse_kdl(MULTI_SAMPLE).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let ap = fleet.aps.first().unwrap();
        let discovered = vec![
            ("phy0".to_string(), "2g".to_string(), String::new()),
            ("phy1".to_string(), "5g".to_string(), String::new()),
        ];
        let resolved = resolve_ap(&fleet, ap, &discovered).unwrap();
        assert_eq!(resolved.bindings.len(), 4);

        let local2 = resolved
            .bindings
            .iter()
            .find(|b| b.iface == "wavetail_2g_5")
            .unwrap();
        assert_eq!(local2.profile, "local-2g");
        assert_eq!(local2.ifname.as_deref(), Some("w2v5"));
        assert_eq!(local2.device.as_deref(), Some("radio0"));
        assert_eq!(local2.band.as_deref(), Some("2g"));
        assert_eq!(local2.bss_index, Some(0));

        let gre5 = resolved
            .bindings
            .iter()
            .find(|b| b.iface == "wavetail_5g_102")
            .unwrap();
        assert_eq!(gre5.profile, "gre-5g");
        assert_eq!(gre5.ifname.as_deref(), Some("w5v102"));
        assert_eq!(gre5.device.as_deref(), Some("radio1"));
        assert_eq!(gre5.band.as_deref(), Some("5g"));
        assert_eq!(gre5.bss_index, Some(1));
    }

    #[test]
    fn apply_fleet_publishes_vlan_state_and_profile_vlan_fields() {
        let fleet: FleetConfig = parse_kdl(MULTI_SAMPLE).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let store = Arc::new(StateStore::new("test"));
        seed_ap_info(&store);
        apply_fleet(&fleet, &store).unwrap();
        let now = crate::now_ms();

        let v100 = store
            .get(
                &StateKey::UserField { client: "vlan:100".into(), field: "config".into() },
                now,
            )
            .unwrap();
        assert_eq!(v100["vlan"], 100);
        assert_eq!(v100["vni"], 5000, "VNI must come from fleet.toml, not VLAN id");
        assert_eq!(v100["routed_interface"]["subnet_ipv4"], "10.0.100.0/24");
        assert_eq!(v100["routed_interface"]["dhcp"], true);
        assert_eq!(v100["tunnel_mode"], "vxlan");
        let v102 = store
            .get(
                &StateKey::UserField { client: "vlan:102".into(), field: "config".into() },
                now,
            )
            .unwrap();
        assert_eq!(v102["tunnel_mode"], "gre-raw-crypted");

        let gre5 = store
            .get(
                &StateKey::UserField {
                    client: "ap:test-ap".into(),
                    field: "profile:wavetail_5g_102".into(),
                },
                now,
            )
            .unwrap();
        assert_eq!(gre5["ssid"], "gre-5g");
        assert_eq!(gre5["vlan"], 102);
        assert_eq!(gre5["tunnel_mode"], "gre-raw-crypted");
        assert_eq!(gre5["dynamic_vlan"], true);
        assert_eq!(gre5["dynamic_vlans"], serde_json::json!([5, 100, 102]));
        assert_eq!(gre5["ifname"], "w5v102");
        assert_eq!(gre5["device"], "radio1");
        assert_eq!(gre5["band"], "5g");
        assert_eq!(gre5["bss_index"], 1);
    }

    #[test]
    fn vlan_names_parse_resolve_render_and_validate() {
        let kdl = r#"site "lab" {
}
vlans {
    vlan office {
        vlan-id 100
        vni 5000
    }
    vlan guest {
        vlan-id 105
    }
}
ssid-profiles {
    ssid-profile "corp" {
        ssid "corp"
        encryption "psk2"
        key "k"
        vlan office
    }
    ssid-profile "guest" {
        ssid "guest"
        encryption "psk2"
        key "k"
        vlan guest
    }
}
ap-groups {
    ap-group "default" {
        country "NL"
        radio "5g" {
            ssid "corp"
        }
    }
}
ap "test-ap" {
    ap-group "default"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        assert_eq!(fleet.vlans["office"].vlan_id, 100);
        assert_eq!(fleet.vlans["guest"].vlan_id, 105);
        assert_eq!(fleet.ssid_profiles["corp"].vlan, Some(100));
        assert_eq!(fleet.ssid_profiles["guest"].vlan, Some(105));
        crate::config::validate_fleet(&fleet).unwrap();
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("vlan office") || rendered.contains("vlan \"office\""), "{rendered}");
        assert!(rendered.contains("vlan-id 100"), "{rendered}");
        let reparsed = parse_kdl(&rendered).unwrap();
        assert_eq!(reparsed.vlans["office"].vlan_id, 100);
        assert_eq!(reparsed.ssid_profiles["corp"].vlan, Some(100));

        let duplicate = kdl.replace("vlan guest {", "vlan office {");
        assert!(parse_kdl(&duplicate).unwrap_err().contains("duplicate vlan"));
        let dup_id = kdl.replace("vlan-id 105", "vlan-id 100");
        assert!(parse_kdl(&dup_id).unwrap_err().contains("duplicate vlan-id"));
        let missing_id = kdl.replace("        vlan-id 105\n", "");
        assert!(parse_kdl(&missing_id).unwrap_err().contains("vlan-id required"));
        let unknown = kdl.replace("        vlan office\n", "        vlan missing\n");
        assert!(parse_kdl(&unknown).unwrap_err().contains("unknown vlan 'missing'"));
    }

    #[test]
    fn vlan_controller_port_parses_renders_and_publishes_state() {
        let kdl = r#"site "lab" {
}
vlans {
    vlan vlan102 {
        vlan-id 102
        tunnel-mode "gre-raw-crypted"
        subnet "10.255.102.0/24"
    }
    vlan vlan105 {
        vlan-id 105
        tunnel-mode "local-breakout"
        tagged disable
        controller-port "eth1"
    }
}
ssid-profiles {
    ssid-profile "dyn" {
        ssid "dyn"
        encryption "wpa2-enterprise"
        key "k"
        radius-server "10.0.0.44"
        radius-secret "s"
        vlan 102
        dynamic-vlan enable
    }
}
ap-groups {
    ap-group "default" {
        country "NL"
        radio "5g" {
            ssid "dyn"
        }
    }
}
ap "test-ap" {
    ap-group "default"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        assert_eq!(fleet.vlans["vlan105"].controller_ports, vec![ControllerPortBinding { port: "eth1".into(), tagged: false }]);
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("controller-port eth1 untagged"), "{rendered}");
        assert_eq!(parse_kdl(&rendered).unwrap().vlans["vlan105"].controller_ports, fleet.vlans["vlan105"].controller_ports);
        assert_eq!(
            crate::fleet::dynamic_vlan_allowlist(&fleet, &fleet.ssid_profiles["dyn"]),
            vec![102, 105],
            "controller-attached local-breakout VLAN is reachable from keyed BSS"
        );
        let store = Arc::new(StateStore::new("test"));
        seed_ap_info(&store);
        apply_fleet(&fleet, &store).unwrap();
        let v105 = store
            .get(
                &StateKey::UserField { client: "vlan:105".into(), field: "config".into() },
                crate::now_ms(),
            )
            .unwrap();
        assert_eq!(v105["controller_ports"], serde_json::json!([{"port":"eth1","tagged":false}]));
    }

    #[test]
    fn dynamic_vlan_allowlist_keeps_only_fallback_local_breakout() {
        let kdl = r#"site "lab" {
}
vlans {
    vlan vlan5 {
        vlan-id 5
        tunnel-mode "local-breakout"
    }
    vlan vlan6 {
        vlan-id 6
        tunnel-mode "local-breakout"
    }
    vlan vlan100 {
        vlan-id 100
        tunnel-mode "vxlan"
        vni 5000
    }
}
ssid-profiles {
    ssid-profile "dyn" {
        ssid "dyn"
        encryption "wpa2-enterprise"
        key "k"
        radius-server "10.0.0.44"
        radius-secret "s"
        vlan 5
        dynamic-vlan enable
    }
}
ap-groups {
    ap-group "default" {
        country "NL"
        radio "5g" {
            ssid "dyn"
        }
    }
}
ap "test-ap" {
    ap-group "default"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        assert_eq!(
            crate::fleet::dynamic_vlan_allowlist(&fleet, &fleet.ssid_profiles["dyn"]),
            vec![5, 6, 100]
        );
    }

    #[test]
    fn dynamic_vlan_profile_publishes_declared_allowlist() {
        let kdl = r#"site "lab" {
}
vlans {
    vlan vlan5 {
        vlan-id 5
        tunnel-mode "local-breakout"
    }
    vlan vlan100 {
        vlan-id 100
        tunnel-mode "vxlan"
        vni 5000
    }
    vlan vlan102 {
        vlan-id 102
        tunnel-mode "gre-raw-crypted"
    }
    vlan vlan103 {
        vlan-id 103
        tunnel-mode "vxlan"
        vni 5103
    }
}
ssid-profiles {
    ssid-profile "dyn" {
        ssid "dyn"
        encryption "wpa2-enterprise"
        key "k"
        radius-server "10.0.0.44"
        radius-secret "s"
        vlan 102
        dynamic-vlan enable
    }
}
ap-groups {
    ap-group "default" {
        country "NL"
        radio "5g" {
            ssid "dyn"
        }
    }
}
ap "test-ap" {
    ap-group "default"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let store = Arc::new(StateStore::new("test"));
        seed_ap_info(&store);
        apply_fleet(&fleet, &store).unwrap();
        let now = crate::now_ms();
        let p = store
            .get(
                &StateKey::UserField {
                    client: "ap:test-ap".into(),
                    field: "profile:wavetail_5g_102".into(),
                },
                now,
            )
            .unwrap();
        assert_eq!(p["dynamic_vlan"], true);
        assert_eq!(p["dynamic_vlans"], serde_json::json!([5, 100, 102, 103]));
        assert_eq!(
            crate::fleet::dynamic_vlan_allowlist(&fleet, &fleet.ssid_profiles["dyn"]),
            vec![5, 100, 102, 103]
        );
    }

    #[test]
    fn ft_and_okc_default_on_and_debug_opt_out_renders() {
        let kdl = r#"site "lab" {
    country "NL"
}
ssid-profiles {
    ssid-profile "ft-psk" {
        ssid "ft-ssid"
        encryption "psk2"
        key "k"
    }
    ssid-profile "no-ft" {
        ssid "no-ft-ssid"
        encryption "psk2"
        key "k"
        ft disable
        okc disable
    }
}
ap-groups {
    ap-group "g" {
        site "lab"
        radio "2g" {
            ssid "ft-psk"
        }
    }
}
ap "ap1" {
    ap-group "g"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        assert!(fleet.ssid_profiles["ft-psk"].ft);
        assert!(fleet.ssid_profiles["ft-psk"].okc);
        assert!(!fleet.ssid_profiles["no-ft"].ft);
        assert!(!fleet.ssid_profiles["no-ft"].okc);
        let rendered = render_kdl(&fleet).unwrap();
        assert!(!rendered.contains("ft enable"), "{rendered}");
        assert!(!rendered.contains("okc enable"), "{rendered}");
        assert!(rendered.contains("ft disable"), "{rendered}");
        assert!(rendered.contains("okc disable"), "{rendered}");
        let store = Arc::new(StateStore::new("ft-fleet"));
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[{"phy":"phy0","band":"2g"}]}),
            None,
        );
        apply_fleet(&fleet, &store).unwrap();
        let prof = store
            .get(
                &StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: "profile:default_radio0".into(),
                },
                crate::now_ms(),
            )
            .unwrap();
        assert_eq!(prof["ft"], true);
        assert_eq!(prof["okc"], true);
        assert!(prof.get("client_isolation").is_none());
        assert!(prof.get("controller_handshake").is_none());
    }

    #[test]
    fn radius_profile_parse_render_and_resolve_into_ssid() {
        let kdl = r#"site "lab" {
}
radius-profiles {
    radius-profile "corp-radius" {
        server "127.0.0.1"
        port 2083
        secret "shared-secret"
        transport "radsec"
        ca "/etc/wavetail/radsec/ca.crt"
        cert "/etc/wavetail/radsec/client.crt"
        key "/etc/wavetail/radsec/client.key"
        server-name "radius.example.org"
    }
}
ssid-profiles {
    ssid-profile "corp" {
        ssid "corp"
        encryption "wpa2-enterprise"
        radius-profile "corp-radius"
        tunnel-mode "local-breakout"
    }
}
ap-groups {
    ap-group "default" {
        country "NL"
        radio "2g" {
            ssid "corp"
        }
        radio "5g" {
            ssid "corp"
        }
    }
}
ap "ap1" {
    ap-group "default"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        let rp = &fleet.radius_profiles["corp-radius"];
        assert_eq!(rp.server, "127.0.0.1");
        assert_eq!(rp.port, Some(2083));
        assert_eq!(rp.secret, "shared-secret");
        assert_eq!(rp.transport, "radsec");
        assert_eq!(rp.ca, "/etc/wavetail/radsec/ca.crt");
        assert_eq!(rp.cert, "/etc/wavetail/radsec/client.crt");
        assert_eq!(rp.key, "/etc/wavetail/radsec/client.key");
        assert_eq!(rp.server_name.as_deref(), Some("radius.example.org"));
        assert_eq!(fleet.ssid_profiles["corp"].radius_profile.as_deref(), Some("corp-radius"));
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("radius-profile") && rendered.contains("corp-radius"));
        assert!(rendered.contains("transport") && rendered.contains("radsec"));
        let reparsed = parse_kdl(&rendered).unwrap();
        assert_eq!(reparsed.radius_profiles["corp-radius"].port, Some(2083));
        assert_eq!(reparsed.radius_profiles["corp-radius"].transport, "radsec");

        let store = Arc::new(StateStore::new("test"));
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[
                {"phy":"phy0","band":"2g"},
                {"phy":"phy1","band":"5g"}
            ]}),
            None,
        );
        apply_fleet(&fleet, &store).unwrap();
        let profiles = store.ap_user_fields("ap1", "profile:", crate::now_ms());
        let prof = profiles
            .iter()
            .find_map(|(_, v)| (v.get("ssid").and_then(|s| s.as_str()) == Some("corp")).then_some(v))
            .expect("applied corp profile");
        assert_eq!(prof["radius_server"], "127.0.0.1");
        assert_eq!(prof["radius_secret"], "shared-secret");
        assert_eq!(prof["radius_port"], 2083);
        assert_eq!(prof["radius_transport"], "radsec");
        assert_eq!(prof["radius_ca"], "/etc/wavetail/radsec/ca.crt");
        assert_eq!(prof["radius_cert"], "/etc/wavetail/radsec/client.crt");
        assert_eq!(prof["radius_key"], "/etc/wavetail/radsec/client.key");
        assert_eq!(prof["radius_server_name"], "radius.example.org");
    }

    #[test]
    fn radius_server_and_secret_parse_render_and_apply() {
        let kdl = r#"site "lab" {
}
ssid-profiles {
    ssid-profile "corp" {
        ssid "corp"
        encryption "wpa2-enterprise"
        radius-server "radius.example.com"
        radius-secret "s3cret"
        tunnel-mode "local-breakout"
    }
}
ap-groups {
    ap-group "default" {
        country "NL"
        radio "2g" {
            ssid "corp"
        }
        radio "5g" {
            ssid "corp"
        }
    }
}
ap "ap1" {
    ap-group "default"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        let p = &fleet.ssid_profiles["corp"];
        assert_eq!(p.radius_server, "radius.example.com");
        assert_eq!(p.radius_secret, "s3cret");
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("radius-server") && rendered.contains("radius.example.com"));
        assert!(rendered.contains("radius-secret") && rendered.contains("s3cret"));
        let reparsed = parse_kdl(&rendered).unwrap();
        assert_eq!(reparsed.ssid_profiles["corp"].radius_server, "radius.example.com");
        assert_eq!(reparsed.ssid_profiles["corp"].radius_secret, "s3cret");

        let store = Arc::new(StateStore::new("test"));
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[
                {"phy":"phy0","band":"2g"},
                {"phy":"phy1","band":"5g"}
            ]}),
            None,
        );
        apply_fleet(&fleet, &store).unwrap();
        let profiles = store.ap_user_fields("ap1", "profile:", crate::now_ms());
        let prof = profiles
            .iter()
            .find_map(|(_, v)| (v.get("ssid").and_then(|s| s.as_str()) == Some("corp")).then_some(v))
            .expect("applied corp profile");
        assert_eq!(prof["radius_server"], "radius.example.com");
        assert_eq!(prof["radius_secret"], "s3cret");
    }

    #[test]
    fn gre_implies_controller_handshake_and_client_isolation_is_explicit() {
        let kdl = r#"site "lab" {
    country "NL"
}
vlans {
    vlan vlan5 {
        vlan-id 5
        tunnel-mode "local-breakout"
    }
    vlan vlan102 {
        vlan-id 102
        tunnel-mode "gre-raw-crypted"
        subnet "10.255.102.0/24"
    }
}
ssid-profiles {
    ssid-profile "raw" {
        ssid "raw-ssid"
        encryption "psk2"
        key "k"
        vlan 102
    }
    ssid-profile "isolated" {
        ssid "iso-ssid"
        encryption "psk2"
        key "k"
        vlan 5
        client-isolation enable
    }
}
ap-groups {
    ap-group "g" {
        site "lab"
        radio "2g" {
            ssid "raw"
            ssid "isolated"
        }
    }
}
ap "ap1" {
    ap-group "g"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        assert!(!fleet.ssid_profiles["raw"].client_isolation);
        assert!(fleet.ssid_profiles["isolated"].client_isolation);
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("client-isolation enable"), "{rendered}");
        assert!(!rendered.contains("controller-handshake"), "{rendered}");
        let store = Arc::new(StateStore::new("raw-fleet"));
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[{"phy":"phy0","band":"2g"}]}),
            None,
        );
        apply_fleet(&fleet, &store).unwrap();
        let raw = store
            .get(
                &StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: "profile:wavetail_2g_102".into(),
                },
                crate::now_ms(),
            )
            .unwrap();
        assert_eq!(raw["controller_handshake"], true);
        let iso = store
            .get(
                &StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: "profile:wavetail_2g_5".into(),
                },
                crate::now_ms(),
            )
            .unwrap();
        assert_eq!(iso["client_isolation"], true);
        assert!(iso.get("controller_handshake").is_none());
    }

    #[test]
    fn enterprise_profiles_cover_wpa2_wpa3_all_tunnel_modes() {
        let kdl = r#"site "lab" {
}

vlans {
    vlan vlan5 {
        vlan-id 5
        tunnel-mode "local-breakout"
        tagged disable
    }
    vlan vlan100 {
        vlan-id 100
        tunnel-mode "vxlan"
        vni 100
        subnet "10.0.100.0/24"
    }
    vlan vlan101 {
        vlan-id 101
        tunnel-mode "gre-decrypted"
        subnet "10.0.101.0/24"
    }
    vlan vlan102 {
        vlan-id 102
        tunnel-mode "gre-raw-crypted"
        subnet "10.0.102.0/24"
    }
}

ssid-profiles {
    ssid-profile "eap2-local" {
        ssid "eap2-local"
        encryption "wpa2"
        vlan 5
    }
    ssid-profile "eap3-vxlan" {
        ssid "eap3-vxlan"
        encryption "wpa3"
        vlan 100
    }
    ssid-profile "eap2-greplain" {
        ssid "eap2-greplain"
        encryption "wpa2"
        vlan 101
    }
    ssid-profile "eap3-gre" {
        ssid "eap3-gre"
        encryption "wpa3"
        vlan 102
    }
    ssid-profile "psk-2g" {
        ssid "psk-2g"
        encryption "psk2"
        key "k"
        vlan 5
    }
}

ap-groups {
    ap-group "g" {
        country "NL"
        radio "2g" {
            ssid "psk-2g"
        }
        radio "5g" {
            ssid "eap2-local"
            ssid "eap3-vxlan"
            ssid "eap2-greplain"
            ssid "eap3-gre"
        }
    }
}

ap "test-ap" {
    ap-group "g"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let store = Arc::new(StateStore::new("test"));
        store.set_local(
            StateKey::UserField { client: "ap:test-ap".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[
                {"phy":"phy0","band":"2g"},
                {"phy":"phy1","band":"5g"}
            ]}),
            None,
        );
        apply_fleet(&fleet, &store).unwrap();
        let now = crate::now_ms();
        for (ifname, enc, mode) in [
            ("w5v5", "wpa2-enterprise", "local-breakout"),
            ("w5v100", "wpa3-enterprise", "vxlan"),
            ("w5v101", "wpa2-enterprise", "gre-decrypted"),
            ("w5v102", "wpa3-enterprise", "gre-raw-crypted"),
        ] {
            let p = store
                .get(
                    &StateKey::UserField {
                        client: "ap:test-ap".into(),
                        field: format!("profile:wavetail_5g_{}", ifname.trim_start_matches("w5v")),
                    },
                    now,
                )
                .unwrap();
            assert_eq!(p["ifname"], ifname);
            assert_eq!(p["encryption"], enc);
            assert_eq!(p["tunnel_mode"], mode);
            assert_eq!(p["controller_handshake"], true);
            assert_eq!(p["key"], "");
            assert!(p.get("splitmac").is_none());
            assert!(p.get("auth_server").is_none());
        }
    }

    #[test]
    fn dev_fleet_defines_modes_and_enterprise_per_radio() {
        let text = include_str!("../../tests/fixtures/fleet.kdl");
        let fleet: FleetConfig = parse_kdl(text).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let group = fleet.groups.get("dev-multimode").unwrap();
        assert_eq!(group.profiles_2g.len(), 8);
        assert_eq!(group.profiles_5g.len(), 8);
        let modes: std::collections::HashSet<String> = group
            .profiles_5g
            .iter()
            .map(|name| {
                let p = fleet.ssid_profiles.get(name).unwrap();
                crate::fleet::effective_profile_mode(&fleet, p)
            })
            .collect();
        for mode in ["local-breakout", "vxlan", "gre-decrypted", "gre-raw-crypted"] {
            assert!(modes.contains(mode), "missing mode {mode}");
        }
        assert_eq!(fleet.vlans.get("vlan100").unwrap().vni, Some(100));
        for (name, vlan, ssid) in [
            ("dev-eap-local-2g", 5, "wavetail-eap-local-2g"),
            ("dev-eap-gre-2g", 102, "wavetail-eap-gre-2g"),
            ("dev-eap-local-5g", 5, "wavetail-eap-local-5g"),
            ("dev-eap-gre-5g", 102, "wavetail-eap-gre-5g"),
        ] {
            let p = fleet.ssid_profiles.get(name).unwrap();
            assert_eq!(p.ssid, ssid);
            assert_eq!(p.encryption, "wpa3-enterprise");
            assert_eq!(p.vlan, Some(vlan));
        }
        for (name, vlan, ssid) in [
            ("dev-eap2-local-2g", 5, "wavetail-eap2-local-2g"),
            ("dev-eap2-gre-2g", 102, "wavetail-eap2-gre-2g"),
            ("dev-eap2-local-5g", 5, "wavetail-eap2-local-5g"),
            ("dev-eap2-gre-5g", 102, "wavetail-eap2-gre-5g"),
        ] {
            let p = fleet.ssid_profiles.get(name).unwrap();
            assert_eq!(p.ssid, ssid);
            assert_eq!(p.encryption, "wpa2-enterprise");
            assert_eq!(p.vlan, Some(vlan));
        }
        assert!(!fleet.ssid_profiles.contains_key("lab-eap"));
        let default = fleet.groups.get("default").unwrap();
        assert_eq!(default.profiles_2g.len(), 1);
        assert_eq!(default.profiles_5g.len(), 1);

        let ap = fleet.aps.iter().find(|a| a.name == "ap1").unwrap();
        let discovered = vec![
            ("phy0".to_string(), "2g".to_string(), String::new()),
            ("phy1".to_string(), "5g".to_string(), String::new()),
        ];
        let resolved = resolve_ap(&fleet, ap, &discovered).unwrap();
        assert_eq!(resolved.bindings.len(), 16);
        let local_eap = resolved
            .bindings
            .iter()
            .find(|b| b.profile == "dev-eap-local-2g")
            .unwrap();
        assert_eq!(local_eap.iface, "wavetail_2g_5_1");
        assert_eq!(local_eap.ifname.as_deref(), Some("w2v5_1"));
        let gre_eap = resolved
            .bindings
            .iter()
            .find(|b| b.profile == "dev-eap-gre-2g")
            .unwrap();
        assert_eq!(gre_eap.iface, "wavetail_2g_102_1");
        assert_eq!(gre_eap.ifname.as_deref(), Some("w2v102_1"));
        let eap2_local = resolved
            .bindings
            .iter()
            .find(|b| b.profile == "dev-eap2-local-2g")
            .unwrap();
        assert_eq!(eap2_local.iface, "wavetail_2g_5_2");
        assert_eq!(eap2_local.ifname.as_deref(), Some("w2v5_2"));
        let eap2_gre = resolved
            .bindings
            .iter()
            .find(|b| b.profile == "dev-eap2-gre-2g")
            .unwrap();
        assert_eq!(eap2_gre.iface, "wavetail_2g_102_2");
        assert_eq!(eap2_gre.ifname.as_deref(), Some("w2v102_2"));
        let unique_ifaces: std::collections::HashSet<&str> =
            resolved.bindings.iter().map(|b| b.iface.as_str()).collect();
        assert_eq!(unique_ifaces.len(), 16);

        let store = Arc::new(StateStore::new("test"));
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[
                {"phy":"phy0","band":"2g"},
                {"phy":"phy1","band":"5g"}
            ]}),
            None,
        );
        apply_fleet(&fleet, &store).unwrap();
        let now = crate::now_ms();
        let eap = store
            .get(
                &StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: "profile:wavetail_2g_5_1".into(),
                },
                now,
            )
            .unwrap();
        assert_eq!(eap["ssid"], "wavetail-eap-local-2g");
        assert_eq!(eap["encryption"], "wpa3-enterprise");
        assert_eq!(eap["key"], "");
        assert_eq!(eap["controller_handshake"], true);
        assert_eq!(eap["ifname"], "w2v5_1");
        assert_eq!(eap["tunnel_mode"], "local-breakout");
        let eap_gre = store
            .get(
                &StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: "profile:wavetail_2g_102_1".into(),
                },
                now,
            )
            .unwrap();
        assert_eq!(eap_gre["tunnel_mode"], "gre-raw-crypted");
        assert_eq!(eap_gre["controller_handshake"], true);
    }

    #[tokio::test]
    async fn fleet_load_with_preexisting_ap_info() {
        let dir = std::env::temp_dir().join(format!("fleet-hw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fleet.kdl");
        std::fs::write(&path, SAMPLE).unwrap();

        let store = Arc::new(StateStore::new("test"));
        seed_ap_info(&store);

        let n = load_fleet(path.to_str().unwrap(), &store).await.unwrap();
        assert_eq!(n, 1);

        let now = crate::now_ms();
        let psk = store.get(&StateKey::UserField { client: "ap:test-ap".into(), field: "profile:default_radio0".into() }, now).unwrap();
        assert_eq!(psk["ssid"], "lab-ssid");
        // fleet entry stored separately from ap_info
        let fleet_entry = store.get(&StateKey::UserField { client: "ap:test-ap".into(), field: "fleet".into() }, now).unwrap();
        assert_eq!(fleet_entry["groups"], serde_json::json!(["default"]));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fleet_load_expires_stale_profiles() {
        let dir = std::env::temp_dir().join(format!("fleet-stale-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fleet.kdl");
        std::fs::write(&path, SAMPLE).unwrap();

        let store = Arc::new(StateStore::new("test"));
        seed_ap_info(&store);
        let stale = StateKey::UserField {
            client: "ap:test-ap".into(),
            field: "profile:stale_radio".into(),
        };
        store.set_local(stale.clone(), serde_json::json!({"ssid": "stale"}), None);

        let n = load_fleet(path.to_str().unwrap(), &store).await.unwrap();
        assert_eq!(n, 1);
        let now = crate::now_ms() + 10;
        assert!(store.get(&stale, now).is_none(), "stale profile must be expired");
        assert!(store
            .get(
                &StateKey::UserField { client: "ap:test-ap".into(), field: "profile:default_radio0".into() },
                now,
            )
            .is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fleet_load_parses_mdns_whitelist_policy() {
        let dir = std::env::temp_dir().join(format!("fleet-mdns-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fleet.kdl");
        let text = r#"site "lab" {
}
ssid-profiles {
    ssid-profile "lab-psk" {
        ssid "lab-ssid"
        encryption "psk2"
        key "k"
    }
}
ap-groups {
    ap-group "default" {
        country "NL"
        mdns-wireless-to-wired enable
        radio "2g" {
            ssid "lab-psk"
        }
        radio "5g" {
            ssid "lab-psk"
            mdns-wired-to-wireless enable
            mdns-wireless-to-wireless enable
        }
    }
}
ap "test-ap" {
    ap-group "default"
}
"#;
        std::fs::write(&path, text).unwrap();
        let store = Arc::new(StateStore::new("test"));
        seed_ap_info(&store);
        let n = load_fleet(path.to_str().unwrap(), &store).await.unwrap();
        assert_eq!(n, 1);
        let now = crate::now_ms();
        let fleet = store.get(
            &StateKey::UserField { client: "ap:test-ap".into(), field: "fleet".into() },
            now,
        ).unwrap();
        assert_eq!(fleet["mdns_wireless_to_wired"], serde_json::json!(true));
        assert_eq!(fleet["mdns_wired_to_wireless"]["2g"], serde_json::json!(false));
        assert_eq!(fleet["mdns_wired_to_wireless"]["5g"], serde_json::json!(true));
        assert_eq!(fleet["mdns_wireless_to_wireless"]["5g"], serde_json::json!(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fleet_load_without_ap_info_still_stores_identity() {
        let dir = std::env::temp_dir().join(format!("fleet-nohw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fleet.kdl");
        std::fs::write(&path, SAMPLE).unwrap();

        let store = Arc::new(StateStore::new("test"));
        let n = load_fleet(path.to_str().unwrap(), &store).await.unwrap();
        assert_eq!(n, 1);

        let now = crate::now_ms();
        let fleet_entry = store.get(&StateKey::UserField { client: "ap:test-ap".into(), field: "fleet".into() }, now).unwrap();
        assert_eq!(fleet_entry["groups"], serde_json::json!(["default"]));
        // No profiles resolved (no discovered radios)
        assert!(store.get(&StateKey::UserField { client: "ap:test-ap".into(), field: "profile:default_radio0".into() }, now).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn encryption_modes_canonicalize_render_and_resolve_open_profiles() {
        let kdl = r#"site "lab" {
}
ssid-profiles {
    ssid-profile "legacy-psk" {
        ssid "legacy-psk"
        encryption "psk2"
        key "k"
        tunnel-mode "vxlan"
    }
    ssid-profile "legacy-eap2" {
        ssid "legacy-eap2"
        encryption "wpa2"
        tunnel-mode "vxlan"
    }
    ssid-profile "legacy-eap3" {
        ssid "legacy-eap3"
        encryption "wpa3"
        tunnel-mode "vxlan"
    }
    ssid-profile "legacy-sae" {
        ssid "legacy-sae"
        encryption "sae"
        key "k"
        tunnel-mode "vxlan"
    }
    ssid-profile "open-raw" {
        ssid "open-raw"
        encryption "open"
        tunnel-mode "gre-raw-crypted"
    }
    ssid-profile "owe-raw" {
        ssid "owe-raw"
        encryption "owe"
        tunnel-mode "gre-raw-crypted"
    }
}
ap-groups {
    ap-group "default" {
        country "NL"
        radio "5g" {
            ssid "open-raw"
        }
    }
}
ap "test-ap" {
    ap-group "default"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let enc = |name: &str| fleet.ssid_profiles[name].encryption.as_str();
        assert_eq!(enc("legacy-psk"), "wpa2-psk");
        assert_eq!(enc("legacy-eap2"), "wpa2-enterprise");
        assert_eq!(enc("legacy-eap3"), "wpa3-enterprise");
        assert_eq!(enc("legacy-sae"), "wpa3-sae");
        assert_eq!(enc("open-raw"), "open");
        assert_eq!(enc("owe-raw"), "enhanced-open");
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("encryption wpa2-psk"), "{rendered}");
        assert!(rendered.contains("encryption enhanced-open"), "{rendered}");
        assert!(!rendered.contains("encryption psk2"), "{rendered}");

        let store = Arc::new(StateStore::new("test"));
        store.set_local(
            StateKey::UserField { client: "ap:test-ap".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[{"phy":"phy0","band":"2g"},{"phy":"phy1","band":"5g"}]}),
            None,
        );
        // Directly validate the two open profile desired-state mappings via a
        // group whose 5g list includes each profile in turn.
        for (profile, want_enc) in [("open-raw", "open"), ("owe-raw", "enhanced-open")] {
            let mut f = parse_kdl(kdl).unwrap();
            let g = f.groups.get_mut("default").unwrap();
            g.profiles_5g = vec![profile.into()];
            apply_fleet(&f, &store).unwrap();
            let now = crate::now_ms();
            let p = store
                .get(
                    &StateKey::UserField {
                        client: "ap:test-ap".into(),
                        field: "profile:default_radio1".into(),
                    },
                    now,
                )
                .unwrap_or_else(|| panic!("missing profile for {profile}"));
            assert_eq!(p["encryption"], want_enc);
            assert_eq!(p["controller_handshake"], true);
            assert_eq!(p["tunnel_mode"], "gre-raw-crypted");
            assert!(p.get("ft").is_none(), "{profile}: open/OWE have no FT AKM");
        }
    }

    #[test]
    fn encryption_validation_rejects_non_alias_public_owe_spellings() {
        for bad in ["public+owe", "public-owe", "bogus"] {
            let kdl = format!(r#"site "lab" {{
}}
ssid-profiles {{
    ssid-profile "p" {{
        ssid "p"
        encryption "{bad}"
        tunnel-mode "vxlan"
    }}
}}
"#);
            let fleet = parse_kdl(&kdl).unwrap();
            let err = crate::config::validate_fleet(&fleet).unwrap_err();
            assert!(err.contains("unknown encryption"), "{bad}: {err}");
        }
    }

    #[test]
    fn transition_mode_resolves_open_and_hidden_owe_pair() {
        let kdl = r#"site "lab" {
}
vlans {
    vlan vlan102 {
        vlan-id 102
        tunnel-mode "gre-raw-crypted"
    }
}
ssid-profiles {
    ssid-profile "trans" {
        ssid "trans"
        encryption "open+enhanced-open"
        vlan 102
    }
}
ap-groups {
    ap-group "default" {
        country "NL"
        radio "5g" {
            ssid "trans"
        }
    }
}
ap "test-ap" {
    ap-group "default"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        assert_eq!(fleet.ssid_profiles["trans"].encryption, "open+enhanced-open");
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("open+enhanced-open"), "{rendered}");
        let reparsed = parse_kdl(&rendered).unwrap();
        assert_eq!(reparsed.ssid_profiles["trans"].encryption, "open+enhanced-open");

        let store = Arc::new(StateStore::new("test"));
        store.set_local(
            StateKey::UserField { client: "ap:test-ap".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[{"phy":"phy0","band":"2g"},{"phy":"phy1","band":"5g"}]}),
            None,
        );
        apply_fleet(&fleet, &store).unwrap();
        let now = crate::now_ms();
        let get = |field: &str| {
            store
                .get(
                    &StateKey::UserField { client: "ap:test-ap".into(), field: field.into() },
                    now,
                )
                .unwrap_or_else(|| panic!("missing {field}"))
        };
        let open = get("profile:wavetail_5g_102");
        assert_eq!(open["ifname"], "w5v102");
        assert_eq!(open["ssid"], "trans");
        assert_eq!(open["encryption"], "open");
        assert_eq!(open["owe_transition_ifname"], "w5v102_owe");
        assert_eq!(open["transition_role"], "open");
        assert!(open.get("hidden_ssid").is_none());
        assert_eq!(open["controller_handshake"], true);
        assert!(open.get("ft").is_none());

        let owe = get("profile:wavetail_5g_102_owe");
        assert_eq!(owe["ifname"], "w5v102_owe");
        assert_eq!(owe["ssid"], "transOWE");
        assert_eq!(owe["encryption"], "enhanced-open");
        assert_eq!(owe["owe_transition_ifname"], "w5v102");
        assert_eq!(owe["hidden_ssid"], true);
        assert_eq!(owe["transition_role"], "owe");
        assert_eq!(owe["controller_handshake"], true);
        assert!(owe.get("ft").is_none());
    }

    #[test]
    fn transition_mode_rejects_overlong_hidden_ssid() {
        let kdl = r#"site "lab" {
}
ssid-profiles {
    ssid-profile "p" {
        ssid "012345678901234567890123456789"
        encryption "open+enhanced-open"
        tunnel-mode "vxlan"
    }
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        let err = crate::config::validate_fleet(&fleet).unwrap_err();
        assert!(err.contains("at most 29 bytes"), "{err}");
    }
    #[test]
    fn site_probe_domain_parses_and_renders() {
        let kdl = SAMPLE.replace("site \"lab\" {\n}", "site \"lab\" {\n    probe-domain \"probe.test\"\n}");
        let f = parse_kdl(&kdl).unwrap();
        assert_eq!(f.sites["lab"].probe_domain.as_deref(), Some("probe.test"));
        let rendered = render_kdl(&f).unwrap();
        assert!(rendered.contains("probe-domain") && rendered.contains("probe.test"), "{rendered}");
    }

}


#[cfg(test)]
mod blacklist_config_tests {
    use super::*;

    #[test]
    fn blacklist_parses_renders_validates_and_applies() {
        let kdl = r#"site "lab" {
}
blacklist "AA:BB:CC:DD:EE:FF" {
    reason "stolen"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        let mac = "aa:bb:cc:dd:ee:ff";
        assert_eq!(fleet.blacklist[mac].reason.as_deref(), Some("stolen"));
        crate::config::validate_fleet(&fleet).unwrap();
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("blacklist aa:bb:cc:dd:ee:ff"), "{rendered}");
        assert!(rendered.contains("stolen"), "{rendered}");
        let reparsed = parse_kdl(&rendered).unwrap();
        assert_eq!(reparsed.blacklist[mac].reason.as_deref(), Some("stolen"));

        let store = StateStore::new("controller0");
        apply_fleet(&fleet, &store).unwrap();
        let entry = crate::users::blacklist_entry_for(&store, mac, crate::now_ms()).unwrap();
        assert_eq!(entry.reason.as_deref(), Some("stolen"));
        assert_eq!(entry.added_by.as_deref(), Some("config"));
        assert!(crate::users::is_client_blacklisted(&store, mac, crate::now_ms()));

        // Removing the entry from config removes the runtime block.
        let without = parse_kdl("site \"lab\" {\n}\n").unwrap();
        apply_fleet(&without, &store).unwrap();
        assert!(!crate::users::is_client_blacklisted(&store, mac, crate::now_ms()));

        let bad = kdl.replace("AA:BB:CC:DD:EE:FF", "not-a-mac");
        assert!(parse_kdl(&bad).unwrap_err().contains("blacklist"));
        let dup = format!("{kdl}blacklist \"aa:bb:cc:dd:ee:ff\" {{\n}}\n");
        assert!(parse_kdl(&dup).unwrap_err().contains("duplicate blacklist"));
    }
}

#[cfg(test)]
mod client_role_config_tests {
    use super::*;

    const KDL: &str = r#"site "lab" {
}
vlans {
    vlan "guest" {
        vlan-id 105
    }
}
client-role "managed-windows" {
    base-acl "outbound-only"
    vlan 105
    acl {
        rule allow-winrm {
            source-prefix "192.0.2.1/32"
            source-prefix "2001:db8:2::1/128"
            protocol "tcp"
            destination-port 5986
            action "accept"
        }
    }
}
client-role "site-local" {
    base-acl "outbound-only"
    acl {
        rule allow-site {
            source-prefix "10.0.5.0/24"
            action "accept"
        }
    }
}
"#;

    #[test]
    fn client_roles_parse_render_validate_and_publish() {
        let fleet = parse_kdl(KDL).unwrap();
        assert_eq!(fleet.client_roles.len(), 2);
        let managed = &fleet.client_roles["managed-windows"];
        assert_eq!(managed.base_acl, "outbound-only");
        assert_eq!(managed.vlan, Some(105));
        assert_eq!(managed.rules.len(), 1);
        assert_eq!(managed.rules[0].destination_port, Some(5986));
        assert_eq!(managed.rules[0].source_prefixes.len(), 2);
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("client-role managed-windows"), "{rendered}");
        assert!(rendered.contains("source-prefix \"192.0.2.1/32\""), "{rendered}");
        let reparsed = parse_kdl(&rendered).unwrap();
        assert_eq!(reparsed.client_roles["managed-windows"], *managed);

        crate::config::validate_fleet(&fleet).unwrap();
        let store = StateStore::new("role-apply");
        apply_fleet(&fleet, &store).unwrap();
        let cfg = crate::acl::role_config(&store, "managed-windows", crate::now_ms()).unwrap();
        assert_eq!(cfg.vlan, Some(105));
        assert!(crate::acl::role_exists(&store, "site-local", crate::now_ms()));

        // Removing a role clears its published definition.
        let mut f2 = parse_kdl(KDL).unwrap();
        f2.client_roles.remove("site-local");
        apply_fleet(&f2, &store).unwrap();
        assert!(!crate::acl::role_exists(&store, "site-local", crate::now_ms()));
    }

    #[test]
    fn default_deny_client_role_validates_and_renders() {
        let kdl = KDL.replace("outbound-only", "default-deny");
        let fleet = parse_kdl(&kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("default-deny"), "{rendered}");
        let reparsed = parse_kdl(&rendered).unwrap();
        assert_eq!(reparsed.client_roles["managed-windows"].base_acl, "default-deny");
    }

    #[test]
    fn invalid_client_role_config_is_rejected() {
        for (needle, replacement) in [
            ("base-acl \"outbound-only\"", "base-acl \"site-only\""),
            ("vlan 105", "vlan 999"),
            ("192.0.2.1/32", "not-a-prefix"),
            ("destination-port 5986", "destination-port 0"),
            ("protocol \"tcp\"", "protocol \"sctp\""),
            ("action \"accept\"", "action \"bounce\""),
        ] {
            let bad = KDL.replacen(needle, replacement, 1);
            let fleet = parse_kdl(&bad).unwrap();
            let err = crate::config::validate_fleet(&fleet).unwrap_err();
            assert!(!err.is_empty(), "{needle}: {err}");
        }
    }
}

#[cfg(test)]
mod private_psk_config_tests {
    use super::*;

    const KDL: &str = r#"site "lab" {
    country "NL"
}
vlans {
    vlan "guest" {
        vlan-id 105
    }
    vlan "iot" {
        vlan-id 106
    }
}
client-role "iot-role" {
    base-acl "outbound-only"
    vlan 106
}
ssid-profiles {
    ssid-profile "corp" {
        ssid "Corp"
        encryption "wpa2-psk"
        key "shared-fallback-psk"
        vlan "guest"
        private-psk "alice-laptop" {
            mac "aa:bb:cc:dd:ee:ff"
            key "alice-unique-psk"
            vlan "guest"
            client-role "iot-role"
        }
        private-psk "named-guest" {
            key "guest-unique-psk"
        }
    }
}
ap-groups {
    ap-group "default" {
        site "lab"
        radio "2g" {
            ssid "corp"
        }
    }
}
ap "test-ap" {
    site "lab"
    ap-group "default"
}
"#;

    fn seed_ap_info(store: &Arc<StateStore>) {
        store.set_local(
            StateKey::UserField { client: "ap:test-ap".into(), field: "ap_info".into() },
            serde_json::json!({
                "model": "Test Model",
                "board": "test,board",
                "arch": "aarch64",
                "mem_kb": 239_540,
                "radios": [{"phy": "phy0", "driver": "mt798x-wmac", "band": "2g"}],
                "mgmt_ip": "10.0.0.1"
            }),
            None,
        );
    }

    #[test]
    fn private_psks_parse_render_validate_and_publish() {
        let fleet = parse_kdl(KDL).unwrap();
        let profile = &fleet.ssid_profiles["corp"];
        assert_eq!(profile.private_psks.len(), 2);
        let alice = &profile.private_psks[0];
        assert_eq!(alice.name, "alice-laptop");
        assert_eq!(alice.mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(alice.key, "alice-unique-psk");
        assert_eq!(alice.vlan, Some(105));
        assert_eq!(alice.client_role.as_deref(), Some("iot-role"));
        let unbound = &profile.private_psks[1];
        assert_eq!(unbound.name, "named-guest");
        assert_eq!(unbound.mac, None);
        assert_eq!(effective_private_psk_vlan(&fleet, alice), Some(106));

        crate::config::validate_fleet(&fleet).unwrap();
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("private-psk alice-laptop"), "{rendered}");
        assert!(rendered.contains("alice-unique-psk"), "{rendered}");
        assert!(rendered.contains("private-psk named-guest"), "{rendered}");
        let reparsed = parse_kdl(&rendered).unwrap();
        assert_eq!(reparsed.ssid_profiles["corp"].private_psks, profile.private_psks);

        let store = Arc::new(StateStore::new("ppsk-apply"));
        seed_ap_info(&store);
        apply_fleet(&fleet, &store).unwrap();
        let p = store
            .get(
                &StateKey::UserField { client: "ap:test-ap".into(), field: "profile:wavetail_2g_105".into() },
                crate::now_ms(),
            )
            .unwrap();
        assert_eq!(p["dynamic_vlan"], true);
        assert_eq!(p["dynamic_vlans"], serde_json::json!([105, 106]));
        let psks = profile_private_psks(&p);
        assert_eq!(psks.len(), 2);
        assert_eq!(psks[0].vlan, Some(106), "role VLAN must override the PPSK VLAN");
        assert_eq!(psks[1].mac, None);
        assert!(private_psk_for_mac(&psks, "AA:BB:CC:DD:EE:FF").is_some());
        assert_eq!(eligible_private_psks(&psks, "aa:bb:cc:dd:ee:ff").len(), 2);
        assert_eq!(eligible_private_psks(&psks, "02:00:00:00:00:99").len(), 1);
        assert_eq!(private_psk_by_name(&psks, "named-guest").unwrap().key, "guest-unique-psk");
    }

    #[test]
    fn ppsk_vlan_without_static_fallback_publishes_default_radio_with_ifname() {
        let kdl = r#"site "lab" {
    country "NL"
}
vlans {
    vlan "guest" {
        vlan-id 105
    }
}
ssid-profiles {
    ssid-profile "corp" {
        ssid "Corp"
        encryption "wpa2-psk"
        key "fallback-pass"
        private-psk "named-guest" {
            key "guest-unique-psk"
            vlan "guest"
        }
    }
}
ap-groups {
    ap-group "default" {
        site "lab"
        radio "2g" {
            ssid "corp"
        }
    }
}
ap "test-ap" {
    site "lab"
    ap-group "default"
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let store = Arc::new(StateStore::new("ppsk-no-fallback"));
        seed_ap_info(&store);
        apply_fleet(&fleet, &store).unwrap();
        let p = store
            .get(
                &StateKey::UserField { client: "ap:test-ap".into(), field: "profile:default_radio0".into() },
                crate::now_ms(),
            )
            .unwrap();
        assert_eq!(p["ifname"], "phy0-ap0");
        assert_eq!(p["device"], "radio0");
        assert_eq!(p["dynamic_vlan"], true);
        assert_eq!(p["dynamic_vlans"], serde_json::json!([105]));
        let psks = profile_private_psks(&p);
        assert_eq!(psks.len(), 1);
        assert_eq!(psks[0].vlan, Some(105));
    }

    #[test]
    fn invalid_private_psks_are_rejected() {
        for (needle, replacement) in [
            ("key \"alice-unique-psk\"", "key \"short\""),
            ("encryption \"wpa2-psk\"", "encryption \"open\""),
            ("client-role \"iot-role\"", "client-role \"missing-role\""),
            ("mac \"aa:bb:cc:dd:ee:ff\"", "mac \"not-a-mac\""),
            ("mac \"aa:bb:cc:dd:ee:ff\"", "mac \"00:00:00:00:00:00\""),
            ("vlan \"guest\"", "vlan \"missing-vlan\""),
        ] {
            let bad = KDL.replacen(needle, replacement, 1);
            let err = match parse_kdl(&bad) {
                Ok(fleet) => crate::config::validate_fleet(&fleet).unwrap_err(),
                Err(e) => e,
            };
            assert!(!err.is_empty(), "{needle}: {err}");
        }
        let dup_name = KDL.replace("private-psk \"named-guest\"", "private-psk \"alice-laptop\"");
        assert!(parse_kdl(&dup_name).unwrap_err().contains("duplicate private-psk"));
        let dup_mac = KDL.replace(
            "private-psk \"named-guest\" {\n            key \"guest-unique-psk\"",
            "private-psk \"named-guest\" {\n            mac \"aa:bb:cc:dd:ee:ff\"\n            key \"guest-unique-psk\"",
        );
        assert!(parse_kdl(&dup_mac).unwrap_err().contains("duplicate private-psk MAC"));
        let dup_key = KDL.replace("key \"guest-unique-psk\"", "key \"alice-unique-psk\"");
        let fleet = parse_kdl(&dup_key).unwrap();
        assert!(crate::config::validate_fleet(&fleet).unwrap_err().contains("duplicate private-psk key"));
        let fallback_key = KDL.replace("key \"guest-unique-psk\"", "key \"shared-fallback-psk\"");
        let fleet = parse_kdl(&fallback_key).unwrap();
        assert!(crate::config::validate_fleet(&fleet).unwrap_err().contains("differ from the fallback key"));
    }
    #[test]
    fn floorplan_kdl_is_structured_and_roundtrips() {
        let kdl = r#"site "lab" {
}
ap "ap1" {
    ap-group "g"
    floor "0"
    position "2000,5000"
    height 3000
    azimuth 15
}
floorplan {
    floor "0" {
        name "Ground"
        site "lab"
        width-mm 20000
        height-mm 10000
        background "abc.svg"
        default-wall-attenuation-db 6.0
        floor-attenuation-db 12.0
        wall "w1" {
            start 1000 1000
            end 5000 1000
            attenuation-db 3.0
        }
        hole {
            point 1000 1000
            point 2000 1000
            point 2000 2000
        }
        area "lobby" {
            point 0 0
            point 1000 0
            point 1000 1000
        }
        ap "planned-1" {
            position 3000 4000
            height-mm 3200
        }
    }
}
"#;
        let fleet = parse_kdl(kdl).unwrap();
        let fp = &fleet.floorplans["0"];
        assert_eq!(fp.walls.len(), 1);
        assert_eq!(fp.holes.len(), 1);
        assert_eq!(fp.areas.len(), 1);
        assert_eq!(fp.background.as_deref(), Some("abc.svg"));
        assert!(fp.ap_placements.iter().any(|p| p.ap == "ap1" && (p.x - 2.0).abs() < 1e-9 && p.azimuth_deg == Some(15.0)));
        assert!(fp.ap_placements.iter().any(|p| p.ap == "planned-1"));
        let rendered = render_kdl(&fleet).unwrap();
        assert!(rendered.contains("floorplan {\n    floor \"0\" {\n        name Ground\n"), "{rendered}");
        assert!(!rendered.contains("json \""), "{rendered}");
        assert!(!rendered.contains("z_mm"), "{rendered}");
        assert!(!rendered.contains("scale_mm_per_unit"), "{rendered}");
        assert_eq!(rendered.matches("ap ap1").count(), 1, "configured AP position must not be duplicated: {rendered}");
        assert!(rendered.contains("ap planned-1"), "{rendered}");
        let reparsed = parse_kdl(&rendered).unwrap();
        assert_eq!(reparsed.floorplans["0"].walls.len(), 1);
        let legacy = "site \"lab\" {\n}\nfloorplans {\n    floorplan \"1\" {\n        json \"{\\\"floor\\\":\\\"1\\\",\\\"width_mm\\\":1000,\\\"height_mm\\\":1000,\\\"scale_mm_per_unit\\\":1.0,\\\"z_mm\\\":0}\"\n    }\n}\n";
        let lf = parse_kdl(legacy).unwrap();
        assert_eq!(lf.floorplans["1"].width_m, 1.0);
    }
}

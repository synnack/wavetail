use crate::{StateKey, StateStore};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;

/// Single source of truth for the WiFi fleet.
/// Contains only operator-declared configuration — hardware facts come from the APs.
/// Resolution order (highest wins): AP → AP group → site default.
#[derive(Debug, Deserialize)]
pub struct FleetConfig {
    pub site: Site,
    #[serde(default)]
    pub profiles: HashMap<String, ProfileConfig>,
    #[serde(default)]
    pub vlans: HashMap<String, VlanConfig>,
    #[serde(default)]
    pub groups: HashMap<String, GroupConfig>,
    #[serde(default, rename = "ap")]
    pub aps: Vec<ApConfig>,
}

/// A VLAN-scoped forwarding domain and its tunnel settings. The VNI is an
/// explicit EVPN/VXLAN fabric identifier, never derived from the VLAN ID.
#[derive(Debug, Deserialize, Clone)]
pub struct VlanConfig {
    #[serde(default)]
    pub tunnel_mode: String,
    #[serde(default)]
    pub vni: Option<u32>,
    #[serde(default)]
    pub tagged: Option<bool>,
    /// Optional controller/AP data subnet (e.g. "10.255.101.0/24").
    #[serde(default)]
    pub subnet: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Site {
    pub name: String,
    pub country: String,
    /// Minimum legacy rate floor per band (Mbps). Everything below is removed
    /// from basic+supported rates; also implies no 11b DSSS when >= 12.
    /// Unset = leave the AP's defaults alone.
    #[serde(default)]
    pub min_rate_2g: Option<u32>,
    #[serde(default)]
    pub min_rate_5g: Option<u32>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ProfileConfig {
    pub ssid: String,
    pub encryption: String,
    /// How client traffic reaches the network:
    ///   "local_breakout" — AP bridges directly (default)
    ///   "vxlan" — plain VXLAN to controller (no IPsec)
    ///   "ipsec" — IPsec transport + VXLAN to controller
    #[serde(default)]
    pub tunnel_mode: String,
    #[serde(default)]
    pub htmode: String,
    #[serde(default)]
    pub dtim_period: Option<u32>,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub radius_server: String,
    #[serde(default)]
    pub radius_secret: String,
    /// Default VLAN for this SSID/profile.
    #[serde(default)]
    pub vlan: Option<u16>,
    /// Honor RADIUS Tunnel-Private-Group-ID (dynamic VLAN).
    #[serde(default)]
    pub dynamic_vlan: bool,
}

/// AP group: per-band profile assignment + shared policy.
/// band_2g / band_5g / band_6g name the profile for radios of that band.
/// The band of each radio is discovered from the AP, not declared here.
#[derive(Debug, Deserialize)]
pub struct GroupConfig {
    #[serde(default)]
    pub band_2g: Option<String>,
    #[serde(default)]
    pub band_5g: Option<String>,
    #[serde(default)]
    pub band_6g: Option<String>,
    /// Multi-SSID per radio: ordered profiles per band (each profile selects
    /// its VLAN; per-VLAN tunnel settings live in [vlans.<id>]).
    #[serde(default)]
    pub profiles_2g: Vec<String>,
    #[serde(default)]
    pub profiles_5g: Vec<String>,
    #[serde(default)]
    pub profiles_6g: Vec<String>,
    #[serde(default)]
    pub bindings: Vec<Binding>,
}

#[derive(Debug, Deserialize)]
pub struct ApConfig {
    pub name: String,
    pub mgmt_ip: String,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub ap_ipsec: bool,
    /// The AP's underlay (eth0) MTU. Sized for the worst-case tunnel
    /// overhead: client 1500 + VLAN tag 4 + VXLAN over IPv6 outer 70 +
    /// ESP ~38 → 1612 minimum. Defaults to 1500 (no tunnel overhead room).
    #[serde(default)]
    pub mtu: Option<u32>,
    /// Generic extra UCI settings applied by the agent (key=value, e.g.
    /// "system.led_blue.default"="0"). Hardware-specific by design — the
    /// controller just relays them; the AP applies what it knows.
    #[serde(default)]
    pub uci: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub floor: Option<String>,
    #[serde(default)]
    pub position: Option<String>,
    /// AP-specific overrides: bind a specific iface to a (possibly different) profile
    #[serde(default)]
    pub bindings: Vec<Binding>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Binding {
    pub iface: String,
    pub profile: String,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub ifname: Option<String>,
    #[serde(default)]
    pub band: Option<String>,
    #[serde(default)]
    pub bss_index: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ResolvedAp {
    pub name: String,
    pub mgmt_ip: String,
    pub country: String,
    pub floor: Option<String>,
    pub position: Option<String>,
    /// iface → profile_name for each resolved BSS
    pub bindings: Vec<Binding>,
}

/// Resolve one AP's effective config.
/// `discovered_radios` comes from the AP's own report (ap_info state),
/// not from the fleet file. Each radio has a band, and we map
/// band → group's band_Ng profile → interface name.
pub fn resolve_ap(
    fleet: &FleetConfig,
    ap: &ApConfig,
    discovered_radios: &[(String, String)], // (phy, band)
) -> Result<ResolvedAp, String> {
    let country = fleet.site.country.clone();

    // Resolve per-interface profile bindings:
    // 1. For each discovered radio, find its band → group's band_Ng profile
    let mut bindings: Vec<Binding> = Vec::new();

    for (phy, band) in discovered_radios {
        let radio_idx = phy.strip_prefix("phy").unwrap_or(phy);
        for group_name in &ap.groups {
            if let Some(group) = fleet.groups.get(group_name) {
                let multi: Vec<String> = match band.as_str() {
                    "2g" => group.profiles_2g.clone(),
                    "5g" => group.profiles_5g.clone(),
                    "6g" => group.profiles_6g.clone(),
                    _ => Vec::new(),
                };
                if !multi.is_empty() {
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
                    for (idx, profile_name) in multi.iter().enumerate() {
                        let Some(profile_cfg) = fleet.profiles.get(profile_name) else {
                            return Err(format!(
                                "group '{group_name}': profiles_{band} references unknown profile '{profile_name}'"
                            ));
                        };
                        let vlan = profile_cfg.vlan.ok_or_else(|| {
                            format!("profile '{profile_name}': vlan is required for multi-SSID profiles")
                        })?;
                        let ifname = format!("w{}v{}", band_short, vlan);
                        let iface = format!("wifictl_{}_{}", band_tag, vlan);
                        if !bindings.iter().any(|b| b.iface == iface) {
                            bindings.push(Binding {
                                iface,
                                profile: profile_name.clone(),
                                device: Some(format!("radio{}", radio_idx)),
                                ifname: Some(ifname),
                                band: Some(band.clone()),
                                bss_index: Some(idx as u32),
                            });
                        }
                    }
                } else {
                    let band_profile = match band.as_str() {
                        "2g" => group.band_2g.as_deref(),
                        "5g" => group.band_5g.as_deref(),
                        "6g" => group.band_6g.as_deref(),
                        _ => None,
                    };
                    if let Some(profile_name) = band_profile {
                        // phy index → OpenWrt uci wifi-iface section: phy0 → default_radio0
                        let iface = format!("default_radio{}", radio_idx);
                        if !ap.bindings.iter().any(|b| b.iface == iface) {
                            bindings.push(Binding {
                                iface,
                                profile: profile_name.to_string(),
                                device: None,
                                ifname: None,
                                band: None,
                                bss_index: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // 2. Group explicit bindings (e.g. dedicated eap_radio1)
    for group_name in &ap.groups {
        if let Some(group) = fleet.groups.get(group_name) {
            for pb in &group.bindings {
                if !bindings.iter().any(|b| b.iface == pb.iface) {
                    bindings.push(pb.clone());
                }
            }
        }
    }

    // 3. AP explicit bindings (highest priority)
    for pb in &ap.bindings {
        bindings.retain(|b| b.iface != pb.iface);
        bindings.push(pb.clone());
    }

    Ok(ResolvedAp {
        name: ap.name.clone(),
        mgmt_ip: ap.mgmt_ip.clone(),
        country,
        floor: ap.floor.clone(),
        position: ap.position.clone(),
        bindings,
    })
}

/// Load fleet.toml and populate the state store.
/// Hardware state (radios, driver, channel) is NOT declared here —
/// it comes from the AP's ap_info push. This function stores the
/// fleet config and resolves profiles using any ap_info already
/// present in the store.
pub async fn load_fleet(path: &str, store: &Arc<StateStore>) -> Result<usize, String> {
    let text = tokio::fs::read_to_string(path)
        .await
        .map_err(|e| format!("fleet file {}: {e}", path))?;
    let fleet: FleetConfig = toml::from_str(&text)
        .map_err(|e| format!("fleet parse: {e}"))?;
    apply_fleet(&fleet, store)
}

/// Apply an already-parsed fleet config to the derived per-AP state. This does
/// not touch the canonical active-config record; callers (config manager) own
/// that. Hardware facts still come from `ap_info` in the store.
pub fn apply_fleet(fleet: &FleetConfig, store: &Arc<StateStore>) -> Result<usize, String> {
    for (vid, vc) in &fleet.vlans {
        let _: u16 = vid.parse().map_err(|_| format!("vlan '{vid}': invalid VLAN id"))?;
        let mode = if vc.tunnel_mode.is_empty() { "local_breakout".to_string() } else { vc.tunnel_mode.clone() };
        store.set_local(
            StateKey::UserField { client: format!("vlan:{vid}"), field: "config".into() },
            serde_json::json!({
                "vlan": vid.parse::<u16>().unwrap_or(0),
                "tunnel_mode": mode,
                "vni": vc.vni,
                "tagged": vc.tagged.unwrap_or(false),
                "subnet": vc.subnet,
            }),
            None,
        );
    }
    for ap in &fleet.aps {
        let client = format!("ap:{}", ap.name);
        let now = crate::now_ms();

        // Discover radios from ap_info state (pushed by the AP or Ansible).
        // If not yet discovered, we still store the fleet entry but can't
        // resolve profiles until the AP reports in.
        let discovered_radios: Vec<(String, String)> = store
            .snapshot(now)
            .iter()
            .filter(|u| {
                matches!(&u.key, StateKey::UserField { client: c, field } if c == &client && field == "ap_info")
            })
            .filter_map(|u| {
                u.value["radios"].as_array().map(|arr| {
                    arr.iter()
                        .filter_map(|r| {
                            let phy = r["phy"].as_str()?.to_string();
                            let band = r["band"].as_str().unwrap_or("").to_string();
                            Some((phy, band))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .next()
            .unwrap_or_default();

        // Store the fleet-level AP record (identity + policy, not hardware)
        let ap_entry = serde_json::json!({
            "mgmt_ip": ap.mgmt_ip,
            "groups": ap.groups,
            "ap_ipsec": ap.ap_ipsec,
            "mtu": ap.mtu.unwrap_or(1500),
            "min_rate_2g": fleet.site.min_rate_2g,
            "min_rate_5g": fleet.site.min_rate_5g,
            "uci": ap.uci,
            "floor": ap.floor,
            "position": ap.position,
            "floorplan_assigned": ap.floor.is_some() || ap.position.is_some(),
        });
        store.set_local(
            StateKey::UserField { client: client.clone(), field: "fleet".into() },
            ap_entry,
            None,
        );

        // Resolve and store per-interface profiles
        let resolved = resolve_ap(&fleet, ap, &discovered_radios)
            .map_err(|e| format!("ap {}: {e}", ap.name))?;
        for binding in &resolved.bindings {
            let Some(profile_cfg) = fleet.profiles.get(&binding.profile) else {
                return Err(format!(
                    "ap {}: binding '{}'→'{}' references unknown profile",
                    resolved.name, binding.iface, binding.profile
                ));
            };
            let mut p = serde_json::Map::new();
            p.insert("ifaces".into(), serde_json::json!(binding.iface));
            p.insert("profile_name".into(), serde_json::json!(binding.profile));
            p.insert("ssid".into(), serde_json::json!(profile_cfg.ssid));
            p.insert("encryption".into(), serde_json::json!(profile_cfg.encryption));
            let mut effective_mode = if profile_cfg.tunnel_mode.is_empty() { "local_breakout".to_string() } else { profile_cfg.tunnel_mode.clone() };
            if let Some(vid) = profile_cfg.vlan {
                let vc = fleet.vlans.get(&vid.to_string()).ok_or_else(|| format!("ap {}: profile '{}' references unknown vlan {vid}", resolved.name, binding.profile))?;
                effective_mode = if vc.tunnel_mode.is_empty() { "local_breakout".to_string() } else { vc.tunnel_mode.clone() };
                p.insert("vlan".into(), serde_json::json!(vid));
                p.insert("tunnel_mode".into(), serde_json::json!(effective_mode));
                if let Some(vni) = vc.vni { p.insert("vni".into(), serde_json::json!(vni)); }
                p.insert("tagged".into(), serde_json::json!(vc.tagged.unwrap_or(false)));
                if let Some(subnet) = &vc.subnet { p.insert("subnet".into(), serde_json::json!(subnet)); }
                p.insert("splitmac".into(), serde_json::json!(effective_mode == "gre"));
            } else {
                p.insert("tunnel_mode".into(), serde_json::json!(effective_mode));
            }
            if profile_cfg.dynamic_vlan { p.insert("dynamic_vlan".into(), serde_json::json!(true)); }
            if let Some(dev) = &binding.device { p.insert("device".into(), serde_json::json!(dev)); }
            if let Some(ifn) = &binding.ifname { p.insert("ifname".into(), serde_json::json!(ifn)); }
            if let Some(band) = &binding.band { p.insert("band".into(), serde_json::json!(band)); }
            if let Some(idx) = binding.bss_index { p.insert("bss_index".into(), serde_json::json!(idx)); }
            if !profile_cfg.key.is_empty() {
                p.insert("key".into(), serde_json::json!(profile_cfg.key));
            }
            if !profile_cfg.radius_server.is_empty() {
                p.insert("radius_server".into(), serde_json::json!(profile_cfg.radius_server));
                p.insert("radius_secret".into(), serde_json::json!(profile_cfg.radius_secret));
            }
            p.insert("country".into(), serde_json::json!(resolved.country));
            if !profile_cfg.htmode.is_empty() {
                p.insert("htmode".into(), serde_json::json!(profile_cfg.htmode));
            }
            if let Some(d) = profile_cfg.dtim_period {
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

    // fleet.toml declares only identity + policy; radios come from ap_info state
    const SAMPLE: &str = r#"
[site]
name = "lab"
country = "NL"

[profiles.lab-psk]
ssid = "lab-ssid"
encryption = "psk2"
key = "hunter2"

[profiles.lab-eap]
ssid = "eap-ssid"
encryption = "wpa2"
tunnel_mode = "ipsec"
radius_server = "10.0.0.99"
radius_secret = "s3cret"

[groups.default]
band_2g = "lab-psk"
band_5g = "lab-psk"

[[groups.default.bindings]]
iface = "eap_radio1"
profile = "lab-eap"

[[ap]]
name = "test-ap"
mgmt_ip = "10.0.0.1"
groups = ["default"]
"#;

    fn seed_ap_info(store: &Arc<StateStore>) {
        // Simulate what the AP pushes: hardware facts, not config
        store.set_local(
            StateKey::UserField { client: "ap:test-ap".into(), field: "ap_info".into() },
            serde_json::json!({
                "model": "Test Model",
                "board": "test,board",
                "arch": "aarch64",
                "mem_kb": 239540,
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
    fn resolution_uses_discovered_radios() {
        let fleet: FleetConfig = toml::from_str(SAMPLE).unwrap();
        let ap = fleet.aps.first().unwrap();
        let discovered = vec![
            ("phy0".to_string(), "2g".to_string()),
            ("phy1".to_string(), "5g".to_string()),
        ];
        let resolved = resolve_ap(&fleet, ap, &discovered).unwrap();

        // band_2g=lab-psk → default_radio0 gets lab-psk
        let psk = resolved.bindings.iter().find(|b| b.iface == "default_radio0").unwrap();
        assert_eq!(psk.profile, "lab-psk");
        // eap_radio1 from group's explicit binding
        let eap = resolved.bindings.iter().find(|b| b.iface == "eap_radio1").unwrap();
        assert_eq!(eap.profile, "lab-eap");
    }

    const MULTI_SAMPLE: &str = r#"
[site]
name = "lab"
country = "NL"

[vlans.5]
tunnel_mode = "local_breakout"
tagged = false

[vlans.100]
tunnel_mode = "vxlan"
vni = 5000
subnet = "10.255.100.0/24"

[vlans.102]
tunnel_mode = "gre"
subnet = "10.255.102.0/24"

[profiles.local-2g]
ssid = "local-2g"
encryption = "psk2"
key = "public-psk"
vlan = 5

[profiles.gre-2g]
ssid = "gre-2g"
encryption = "psk2"
key = "public-psk"
vlan = 102

[profiles.vxlan-5g]
ssid = "vxlan-5g"
encryption = "psk2"
key = "public-psk"
vlan = 100

[profiles.gre-5g]
ssid = "gre-5g"
encryption = "psk2"
key = "public-psk"
vlan = 102
dynamic_vlan = true

[groups.multi]
profiles_2g = ["local-2g", "gre-2g"]
profiles_5g = ["vxlan-5g", "gre-5g"]

[[ap]]
name = "test-ap"
mgmt_ip = "10.0.0.1"
groups = ["multi"]
"#;

    #[test]
    fn multi_profile_resolution_uses_per_band_bss_names() {
        let fleet: FleetConfig = toml::from_str(MULTI_SAMPLE).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let ap = fleet.aps.first().unwrap();
        let discovered = vec![
            ("phy0".to_string(), "2g".to_string()),
            ("phy1".to_string(), "5g".to_string()),
        ];
        let resolved = resolve_ap(&fleet, ap, &discovered).unwrap();
        assert_eq!(resolved.bindings.len(), 4);

        let local2 = resolved
            .bindings
            .iter()
            .find(|b| b.iface == "wifictl_2g_5")
            .unwrap();
        assert_eq!(local2.profile, "local-2g");
        assert_eq!(local2.ifname.as_deref(), Some("w2v5"));
        assert_eq!(local2.device.as_deref(), Some("radio0"));
        assert_eq!(local2.band.as_deref(), Some("2g"));
        assert_eq!(local2.bss_index, Some(0));

        let gre5 = resolved
            .bindings
            .iter()
            .find(|b| b.iface == "wifictl_5g_102")
            .unwrap();
        assert_eq!(gre5.profile, "gre-5g");
        assert_eq!(gre5.ifname.as_deref(), Some("w5v102"));
        assert_eq!(gre5.device.as_deref(), Some("radio1"));
        assert_eq!(gre5.band.as_deref(), Some("5g"));
        assert_eq!(gre5.bss_index, Some(1));
    }

    #[test]
    fn apply_fleet_publishes_vlan_state_and_profile_vlan_fields() {
        let fleet: FleetConfig = toml::from_str(MULTI_SAMPLE).unwrap();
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
        assert_eq!(v100["tunnel_mode"], "vxlan");
        assert_eq!(v100["subnet"], "10.255.100.0/24");

        let gre5 = store
            .get(
                &StateKey::UserField {
                    client: "ap:test-ap".into(),
                    field: "profile:wifictl_5g_102".into(),
                },
                now,
            )
            .unwrap();
        assert_eq!(gre5["ssid"], "gre-5g");
        assert_eq!(gre5["vlan"], 102);
        assert_eq!(gre5["tunnel_mode"], "gre");
        assert_eq!(gre5["splitmac"], true);
        assert_eq!(gre5["dynamic_vlan"], true);
        assert_eq!(gre5["ifname"], "w5v102");
        assert_eq!(gre5["device"], "radio1");
        assert_eq!(gre5["band"], "5g");
        assert_eq!(gre5["bss_index"], 1);
    }

    #[test]
    fn dev_fleet_defines_four_modes_per_radio() {
        let text = include_str!("../../ansible/files/fleet.toml");
        let fleet: FleetConfig = toml::from_str(text).unwrap();
        crate::config::validate_fleet(&fleet).unwrap();
        let group = fleet.groups.get("dev-multimode").unwrap();
        assert_eq!(group.profiles_2g.len(), 4);
        assert_eq!(group.profiles_5g.len(), 4);
        let modes: std::collections::HashSet<String> = group
            .profiles_5g
            .iter()
            .map(|name| {
                let p = fleet.profiles.get(name).unwrap();
                let v = fleet.vlans.get(&p.vlan.unwrap().to_string()).unwrap();
                v.tunnel_mode.clone()
            })
            .collect();
        for mode in ["local_breakout", "vxlan", "gre-plain", "gre"] {
            assert!(modes.contains(mode), "missing mode {mode}");
        }
        assert_eq!(fleet.vlans.get("100").unwrap().vni, Some(100));
    }

    #[tokio::test]
    async fn fleet_load_with_preexisting_ap_info() {
        let dir = std::env::temp_dir().join(format!("fleet-hw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fleet.toml");
        std::fs::write(&path, SAMPLE).unwrap();

        let store = Arc::new(StateStore::new("test"));
        seed_ap_info(&store);

        let n = load_fleet(path.to_str().unwrap(), &store).await.unwrap();
        assert_eq!(n, 1);

        let now = crate::now_ms();
        let psk = store.get(&StateKey::UserField { client: "ap:test-ap".into(), field: "profile:default_radio0".into() }, now).unwrap();
        assert_eq!(psk["ssid"], "lab-ssid");
        let eap = store.get(&StateKey::UserField { client: "ap:test-ap".into(), field: "profile:eap_radio1".into() }, now).unwrap();
        assert_eq!(eap["tunnel_mode"], "ipsec");
        assert_eq!(eap["radius_server"], "10.0.0.99");
        // fleet entry stored separately from ap_info
        let fleet_entry = store.get(&StateKey::UserField { client: "ap:test-ap".into(), field: "fleet".into() }, now).unwrap();
        assert_eq!(fleet_entry["mgmt_ip"], "10.0.0.1");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fleet_load_without_ap_info_still_stores_identity() {
        let dir = std::env::temp_dir().join(format!("fleet-nohw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fleet.toml");
        std::fs::write(&path, SAMPLE).unwrap();

        let store = Arc::new(StateStore::new("test"));
        let n = load_fleet(path.to_str().unwrap(), &store).await.unwrap();
        assert_eq!(n, 1);

        let now = crate::now_ms();
        let fleet_entry = store.get(&StateKey::UserField { client: "ap:test-ap".into(), field: "fleet".into() }, now).unwrap();
        assert_eq!(fleet_entry["mgmt_ip"], "10.0.0.1");
        // No profiles resolved (no discovered radios)
        assert!(store.get(&StateKey::UserField { client: "ap:test-ap".into(), field: "profile:default_radio0".into() }, now).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

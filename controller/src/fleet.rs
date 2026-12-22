use crate::{StateKey, StateStore};
use kdl::{KdlDocument, KdlEntry, KdlNode, KdlValue};
use std::collections::HashMap;
use std::sync::Arc;

/// Single source of truth for the WiFi fleet.
/// Contains only operator-declared configuration — hardware facts come from the APs.
/// Resolution order (highest wins): AP → AP group → site default.
#[derive(Debug)]
pub struct FleetConfig {
    pub site: Site,
    pub profiles: HashMap<String, ProfileConfig>,
    pub vlans: HashMap<String, VlanConfig>,
    pub groups: HashMap<String, GroupConfig>,
    pub aps: Vec<ApConfig>,
}

/// A VLAN-scoped forwarding domain and its tunnel settings. The VNI is an
/// explicit EVPN/VXLAN fabric identifier, never derived from the VLAN ID.
#[derive(Debug, Clone)]
pub struct VlanConfig {
    pub tunnel_mode: String,
    pub vni: Option<u32>,
    pub tagged: Option<bool>,
    /// Optional controller/AP data subnet (e.g. "10.255.101.0/24").
    pub subnet: Option<String>,
}

#[derive(Debug)]
pub struct Site {
    pub name: String,
    pub country: String,
    /// Minimum legacy rate floor per band (Mbps). Everything below is removed
    /// from basic+supported rates; also implies no 11b DSSS when >= 12.
    /// Unset = leave the AP's defaults alone.
    pub min_rate_2g: Option<u32>,
    pub min_rate_5g: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ProfileConfig {
    pub ssid: String,
    pub encryption: String,
    /// How client traffic reaches the network:
    ///   "local_breakout" — AP bridges directly (default)
    ///   "vxlan" — plain VXLAN to controller (no IPsec)
    ///   "ipsec" — IPsec transport + VXLAN to controller
    pub tunnel_mode: String,
    pub htmode: String,
    pub dtim_period: Option<u32>,
    pub key: String,
    pub radius_server: String,
    pub radius_secret: String,
    /// Default VLAN for this SSID/profile.
    pub vlan: Option<u16>,
    /// Honor RADIUS Tunnel-Private-Group-ID (dynamic VLAN).
    pub dynamic_vlan: bool,
}

/// AP group: per-band SSID profile assignment + shared AP policy.
/// band_2g / band_5g / band_6g name the SSID profile for radios of that band.
/// AP-level settings in a group are defaults; per-AP settings override them.
#[derive(Debug)]
pub struct GroupConfig {
    pub band_2g: Option<String>,
    pub band_5g: Option<String>,
    pub band_6g: Option<String>,
    /// Multi-SSID per radio: ordered SSID profiles per band.
    pub profiles_2g: Vec<String>,
    pub profiles_5g: Vec<String>,
    pub profiles_6g: Vec<String>,
    pub bindings: Vec<Binding>,
    pub ap_ipsec: Option<bool>,
    pub mtu: Option<u32>,
    pub uci: std::collections::HashMap<String, String>,
}

#[derive(Debug)]
pub struct ApConfig {
    pub name: String,
    pub mgmt_ip: String,
    pub groups: Vec<String>,
    /// Per-AP overrides; None inherits from the AP group.
    pub ap_ipsec: Option<bool>,
    pub mtu: Option<u32>,
    pub uci: std::collections::HashMap<String, String>,
    pub floor: Option<String>,
    pub position: Option<String>,
    /// AP-specific overrides: bind a specific iface to a (possibly different) SSID profile
    pub bindings: Vec<Binding>,
}

#[derive(Debug, Clone)]
pub struct Binding {
    pub iface: String,
    pub profile: String,
    pub device: Option<String>,
    pub ifname: Option<String>,
    pub band: Option<String>,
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
        KdlValue::Integer(i) if *i >= 0 && *i <= u32::MAX as i128 => Ok(Some(*i as u32)),
        KdlValue::String(s) => s
            .parse::<u32>()
            .map(Some)
            .map_err(|_| format!("node '{}': invalid integer '{s}'", node.name().value())),
        _ => Err(format!("node '{}': expected integer", node.name().value())),
    }
}

fn node_field_bool(node: &KdlNode, names: &[&str]) -> Result<Option<bool>, String> {
    let Some(v) = node_field_value(node, names) else {
        return Ok(None);
    };
    match v {
        KdlValue::Bool(b) => Ok(Some(*b)),
        KdlValue::String(s) => match s.as_str() {
            "true" => Ok(Some(true)),
            "false" => Ok(Some(false)),
            _ => Err(format!("node '{}': invalid boolean '{s}'", node.name().value())),
        },
        _ => Err(format!("node '{}': expected boolean", node.name().value())),
    }
}

fn node_arg_string(node: &KdlNode, idx: usize) -> Option<String> {
    node.get(idx).and_then(kdl_value_string)
}

fn node_arg_u32(node: &KdlNode, idx: usize) -> Result<Option<u32>, String> {
    let Some(v) = node.get(idx) else {
        return Ok(None);
    };
    match v {
        KdlValue::Integer(i) if *i >= 0 && *i <= u32::MAX as i128 => Ok(Some(*i as u32)),
        KdlValue::String(s) => s
            .parse::<u32>()
            .map(Some)
            .map_err(|_| format!("node '{}': invalid integer '{s}'", node.name().value())),
        _ => Err(format!("node '{}': expected integer", node.name().value())),
    }
}

fn node_arg_strings(node: &KdlNode) -> Vec<String> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while let Some(v) = node.get(idx) {
        if let Some(s) = kdl_value_string(v) {
            out.push(s);
        }
        idx += 1;
    }
    out
}

fn parse_binding_node(node: &KdlNode) -> Result<Binding, String> {
    let iface = node_arg_string(node, 0).ok_or("binding missing iface")?;
    let profile = node_arg_string(node, 1)
        .or_else(|| node_field_string(node, &["profile"]))
        .ok_or("binding missing ssid profile")?;
    Ok(Binding {
        iface,
        profile,
        device: node_field_string(node, &["device"]),
        ifname: node_field_string(node, &["ifname"]),
        band: node_field_string(node, &["band"]),
        bss_index: node_field_u32(node, &["bss-index"])?,
    })
}

fn parse_profile_node(node: &KdlNode) -> Result<(String, ProfileConfig), String> {
    let name = node_arg_string(node, 0).ok_or("profile missing name argument")?;
    let ssid = node_field_string(node, &["ssid"]).unwrap_or_default();
    let encryption = node_field_string(node, &["encryption"]).unwrap_or_default();
    let tunnel_mode = node_field_string(node, &["tunnel-mode"]).unwrap_or_default();
    let htmode = node_field_string(node, &["htmode"]).unwrap_or_default();
    let dtim_period = node_field_u32(node, &["dtim-period"])?;
    let key = node_field_string(node, &["key"]).unwrap_or_default();
    let radius_server = node_field_string(node, &["radius-server"]).unwrap_or_default();
    let radius_secret = node_field_string(node, &["radius-secret"]).unwrap_or_default();
    let vlan = node_field_u32(node, &["vlan"])?.map(|v| v as u16);
    let dynamic_vlan = node_field_bool(node, &["dynamic-vlan"])?.unwrap_or(false);
    Ok((
        name,
        ProfileConfig {
            ssid,
            encryption,
            tunnel_mode,
            htmode,
            dtim_period,
            key,
            radius_server,
            radius_secret,
            vlan,
            dynamic_vlan,
        },
    ))
}

fn parse_vlan_node(node: &KdlNode) -> Result<(String, VlanConfig), String> {
    let id = node_arg_u32(node, 0)?.ok_or("vlan missing id argument")?;
    let tunnel_mode = node_field_string(node, &["tunnel-mode"]).unwrap_or_default();
    let vni = node_field_u32(node, &["vni"])?;
    let tagged = node_field_bool(node, &["tagged"])?;
    let subnet = node_field_string(node, &["subnet"]);
    Ok((
        id.to_string(),
        VlanConfig { tunnel_mode, vni, tagged, subnet },
    ))
}

fn parse_group_node(node: &KdlNode) -> Result<(String, GroupConfig), String> {
    let name = node_arg_string(node, 0).ok_or("group missing name argument")?;
    let mut group = GroupConfig {
        band_2g: node_field_string(node, &["band-2g"]),
        band_5g: node_field_string(node, &["band-5g"]),
        band_6g: node_field_string(node, &["band-6g"]),
        profiles_2g: Vec::new(),
        profiles_5g: Vec::new(),
        profiles_6g: Vec::new(),
        bindings: Vec::new(),
        ap_ipsec: node_field_bool(node, &["ap-ipsec"])?,
        mtu: node_field_u32(node, &["mtu"])?,
        uci: HashMap::new(),
    };
    if let Some(children) = node.children() {
        for child in children.nodes() {
            match child.name().value() {
                "radio" => {
                    let band = node_arg_string(child, 0)
                        .ok_or_else(|| format!("ap-group '{name}': radio requires band argument"))?;
                    let mut list = Vec::new();
                    if let Some(rchildren) = child.children() {
                        for snode in rchildren.nodes() {
                            if snode.name().value() != "ssid" {
                                return Err(format!(
                                    "ap-group '{name}': radio '{band}': unknown child '{}'",
                                    snode.name().value()
                                ));
                            }
                            let sname = node_arg_string(snode, 0)
                                .ok_or_else(|| format!("ap-group '{name}': radio '{band}': ssid missing name"))?;
                            list.push(sname);
                        }
                    }
                    match band.as_str() {
                        "2g" => group.profiles_2g = list,
                        "5g" => group.profiles_5g = list,
                        "6g" => group.profiles_6g = list,
                        other => return Err(format!("ap-group '{name}': unknown radio band '{other}'")),
                    }
                }
                "binding" => group.bindings.push(parse_binding_node(child)?),
                "uci" => {
                    let k = node_arg_string(child, 0).ok_or("uci node missing key")?;
                    let v = node_arg_string(child, 1).unwrap_or_default();
                    group.uci.insert(k, v);
                }
                "band-2g" | "band-5g" | "band-6g" | "ap-ipsec" | "mtu" => {}
                other => return Err(format!("ap-group '{name}': unknown child node '{other}'")),
            }
        }
    }
    Ok((name, group))
}

fn parse_ap_node(node: &KdlNode) -> Result<ApConfig, String> {
    let name = node_arg_string(node, 0).ok_or("ap missing name argument")?;
    let mgmt_ip = node_field_string(node, &["mgmt-ip"]).ok_or("ap missing mgmt-ip")?;
    let ap_ipsec = node_field_bool(node, &["ap-ipsec"])?;
    let mtu = node_field_u32(node, &["mtu"])?;
    let floor = node_field_string(node, &["floor"]);
    let position = node_field_string(node, &["position"]);
    let mut groups = Vec::new();
    let mut uci = HashMap::new();
    let mut bindings = Vec::new();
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
                "binding" => bindings.push(parse_binding_node(child)?),
                "mgmt-ip" | "ap-ipsec" | "mtu" | "floor" | "position" => {}
                other => return Err(format!("ap '{name}': unknown child node '{other}'")),
            }
        }
    }
    Ok(ApConfig {
        name,
        mgmt_ip,
        groups,
        ap_ipsec,
        mtu,
        uci,
        floor,
        position,
        bindings,
    })
}

/// Parse the KDL fleet configuration format (Juniper-style child statements).
pub fn parse_kdl(text: &str) -> Result<FleetConfig, String> {
    let doc: KdlDocument = text.parse().map_err(|e| format!("KDL parse: {e}"))?;
    let mut site: Option<Site> = None;
    let mut profiles = HashMap::new();
    let mut vlans = HashMap::new();
    let mut groups = HashMap::new();
    let mut aps = Vec::new();
    let mut root_ap_nodes = Vec::new();
    let mut root_profile_nodes = Vec::new();
    let mut root_group_nodes = Vec::new();
    let mut root_vlan_nodes = Vec::new();

    for node in doc.nodes() {
        match node.name().value() {
            "site" => {
                if site.is_some() {
                    return Err("duplicate site node".into());
                }
                let name = node_arg_string(node, 0).ok_or("site missing name")?;
                let country = node_field_string(node, &["country"]).ok_or("site missing country")?;
                let min_rate_2g = node_field_u32(node, &["min-rate-2g"])?;
                let min_rate_5g = node_field_u32(node, &["min-rate-5g"])?;
                site = Some(Site { name, country, min_rate_2g, min_rate_5g });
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
            "ap" => root_ap_nodes.push(node),
            "ssid-profile" => root_profile_nodes.push(node),
            "vlan" => root_vlan_nodes.push(node),
            "ap-group" => root_group_nodes.push(node),
            other => return Err(format!("unknown top-level node '{other}'")),
        }
    }
    let site = site.ok_or("missing site node")?;
    for node in root_profile_nodes {
        let (name, p) = parse_profile_node(node)?;
        if profiles.insert(name.clone(), p).is_some() {
            return Err(format!("duplicate profile '{name}'"));
        }
    }
    for node in root_vlan_nodes {
        let (id, v) = parse_vlan_node(node)?;
        if vlans.insert(id.clone(), v).is_some() {
            return Err(format!("duplicate vlan '{id}'"));
        }
    }
    for node in root_group_nodes {
        let (name, g) = parse_group_node(node)?;
        if groups.insert(name.clone(), g).is_some() {
            return Err(format!("duplicate group '{name}'"));
        }
    }
    for node in root_ap_nodes {
        aps.push(parse_ap_node(node)?);
    }
    Ok(FleetConfig { site, profiles, vlans, groups, aps })
}

fn push_stmt(doc: &mut KdlDocument, name: &str, value: KdlValue) {
    let mut n = KdlNode::new(name);
    n.push(KdlEntry::new(value));
    doc.nodes_mut().push(n);
}

fn push_stmt_str(doc: &mut KdlDocument, name: &str, value: &str) {
    push_stmt(doc, name, KdlValue::from(value));
}

fn push_stmt_opt_str(doc: &mut KdlDocument, name: &str, value: &Option<String>) {
    if let Some(v) = value {
        push_stmt_str(doc, name, v);
    }
}

fn push_stmt_opt_u32(doc: &mut KdlDocument, name: &str, value: Option<u32>) {
    if let Some(v) = value {
        push_stmt(doc, name, KdlValue::from(v as i128));
    }
}

fn push_stmt_bool(doc: &mut KdlDocument, name: &str, value: bool) {
    push_stmt(doc, name, KdlValue::from(value));
}

fn render_binding_node(b: &Binding) -> KdlNode {
    let mut n = KdlNode::new("binding");
    n.push(KdlEntry::new(KdlValue::from(b.iface.as_str())));
    n.push(KdlEntry::new(KdlValue::from(b.profile.as_str())));
    let mut children = KdlDocument::new();
    push_stmt_opt_str(&mut children, "device", &b.device);
    push_stmt_opt_str(&mut children, "ifname", &b.ifname);
    push_stmt_opt_str(&mut children, "band", &b.band);
    push_stmt_opt_u32(&mut children, "bss-index", b.bss_index);
    if !children.nodes().is_empty() {
        n.set_children(children);
    }
    n
}

/// Render a FleetConfig to the KDL fleet configuration format.
pub fn render_kdl(fleet: &FleetConfig) -> Result<String, String> {
    let mut doc = KdlDocument::new();
    let mut site = KdlNode::new("site");
    site.push(KdlEntry::new(KdlValue::from(fleet.site.name.as_str())));
    let mut sc = KdlDocument::new();
    push_stmt_str(&mut sc, "country", &fleet.site.country);
    push_stmt_opt_u32(&mut sc, "min-rate-2g", fleet.site.min_rate_2g);
    push_stmt_opt_u32(&mut sc, "min-rate-5g", fleet.site.min_rate_5g);
    site.set_children(sc);
    doc.nodes_mut().push(site);

    if !fleet.vlans.is_empty() {
        let mut vlans = KdlNode::new("vlans");
        let mut ids: Vec<u32> = fleet
            .vlans
            .keys()
            .filter_map(|k| k.parse::<u32>().ok())
            .collect();
        ids.sort_unstable();
        let mut children = KdlDocument::new();
        for id in ids {
            let vc = &fleet.vlans[&id.to_string()];
            let mut n = KdlNode::new("vlan");
            n.push(KdlEntry::new(KdlValue::from(id as i128)));
            let mut vc_children = KdlDocument::new();
            if !vc.tunnel_mode.is_empty() {
                push_stmt_str(&mut vc_children, "tunnel-mode", &vc.tunnel_mode);
            }
            push_stmt_opt_u32(&mut vc_children, "vni", vc.vni);
            if let Some(t) = vc.tagged {
                push_stmt_bool(&mut vc_children, "tagged", t);
            }
            push_stmt_opt_str(&mut vc_children, "subnet", &vc.subnet);
            n.set_children(vc_children);
            children.nodes_mut().push(n);
        }
        vlans.set_children(children);
        doc.nodes_mut().push(vlans);
    }

    if !fleet.profiles.is_empty() {
        let mut profiles = KdlNode::new("ssid-profiles");
        let mut names: Vec<&String> = fleet.profiles.keys().collect();
        names.sort();
        let mut children = KdlDocument::new();
        for name in names {
            let p = &fleet.profiles[name];
            let mut n = KdlNode::new("ssid-profile");
            n.push(KdlEntry::new(KdlValue::from(name.as_str())));
            let mut pc = KdlDocument::new();
            push_stmt_str(&mut pc, "ssid", &p.ssid);
            push_stmt_str(&mut pc, "encryption", &p.encryption);
            if !p.tunnel_mode.is_empty() {
                push_stmt_str(&mut pc, "tunnel-mode", &p.tunnel_mode);
            }
            if !p.htmode.is_empty() {
                push_stmt_str(&mut pc, "htmode", &p.htmode);
            }
            push_stmt_opt_u32(&mut pc, "dtim-period", p.dtim_period);
            if !p.key.is_empty() {
                push_stmt_str(&mut pc, "key", &p.key);
            }
            if !p.radius_server.is_empty() {
                push_stmt_str(&mut pc, "radius-server", &p.radius_server);
                push_stmt_str(&mut pc, "radius-secret", &p.radius_secret);
            }
            push_stmt_opt_u32(&mut pc, "vlan", p.vlan.map(|v| v as u32));
            if p.dynamic_vlan {
                push_stmt_bool(&mut pc, "dynamic-vlan", true);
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
            push_stmt_opt_str(&mut gc, "band-2g", &g.band_2g);
            push_stmt_opt_str(&mut gc, "band-5g", &g.band_5g);
            push_stmt_opt_str(&mut gc, "band-6g", &g.band_6g);
            if let Some(v) = g.ap_ipsec {
                push_stmt_bool(&mut gc, "ap-ipsec", v);
            }
            push_stmt_opt_u32(&mut gc, "mtu", g.mtu);
            let mut g_uci_keys: Vec<&String> = g.uci.keys().collect();
            g_uci_keys.sort();
            for k in g_uci_keys {
                let mut un = KdlNode::new("uci");
                un.push(KdlEntry::new(KdlValue::from(k.as_str())));
                un.push(KdlEntry::new(KdlValue::from(g.uci[k].as_str())));
                gc.nodes_mut().push(un);
            }
            for (band, list) in [
                ("2g", &g.profiles_2g),
                ("5g", &g.profiles_5g),
                ("6g", &g.profiles_6g),
            ] {
                if !list.is_empty() {
                    let mut rn = KdlNode::new("radio");
                    rn.push(KdlEntry::new(KdlValue::from(band)));
                    let mut rc = KdlDocument::new();
                    for p in list {
                        let mut ssid = KdlNode::new("ssid");
                        ssid.push(KdlEntry::new(KdlValue::from(p.as_str())));
                        rc.nodes_mut().push(ssid);
                    }
                    rn.set_children(rc);
                    gc.nodes_mut().push(rn);
                }
            }
            for b in &g.bindings {
                gc.nodes_mut().push(render_binding_node(b));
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
        push_stmt_str(&mut ac, "mgmt-ip", &ap.mgmt_ip);
        if let Some(v) = ap.ap_ipsec {
            push_stmt_bool(&mut ac, "ap-ipsec", v);
        }
        push_stmt_opt_u32(&mut ac, "mtu", ap.mtu);
        push_stmt_opt_str(&mut ac, "floor", &ap.floor);
        push_stmt_opt_str(&mut ac, "position", &ap.position);
        for g in &ap.groups {
            push_stmt_str(&mut ac, "ap-group", g);
        }
        let mut uci_keys: Vec<&String> = ap.uci.keys().collect();
        uci_keys.sort();
        for k in uci_keys {
            let mut un = KdlNode::new("uci");
            un.push(KdlEntry::new(KdlValue::from(k.as_str())));
            un.push(KdlEntry::new(KdlValue::from(ap.uci[k].as_str())));
            ac.nodes_mut().push(un);
        }
        for b in &ap.bindings {
            ac.nodes_mut().push(render_binding_node(b));
        }
        n.set_children(ac);
        doc.nodes_mut().push(n);
    }
    doc.autoformat();
    Ok(doc.to_string())
}

/// Load fleet.kdl and populate the state store.
/// Hardware state (radios, driver, channel) is NOT declared here —
/// it comes from the AP's ap_info push. This function stores the
/// fleet config and resolves profiles using any ap_info already
/// present in the store.
pub async fn load_fleet(path: &str, store: &Arc<StateStore>) -> Result<usize, String> {
    let text = tokio::fs::read_to_string(path)
        .await
        .map_err(|e| format!("fleet file {}: {e}", path))?;
    let fleet = parse_kdl(&text).map_err(|e| format!("fleet parse: {e}"))?;
    apply_fleet(&fleet, store)
}

fn effective_ap_settings(
    fleet: &FleetConfig,
    ap: &ApConfig,
) -> Result<(bool, u32, HashMap<String, String>), String> {
    let mut ap_ipsec = false;
    let mut mtu = 1500u32;
    let mut uci: HashMap<String, String> = HashMap::new();
    for gname in &ap.groups {
        let g = fleet
            .groups
            .get(gname)
            .ok_or_else(|| format!("ap '{}': unknown ap-group '{gname}'", ap.name))?;
        if let Some(v) = g.ap_ipsec {
            ap_ipsec = v;
        }
        if let Some(v) = g.mtu {
            mtu = v;
        }
        for (k, v) in &g.uci {
            uci.insert(k.clone(), v.clone());
        }
    }
    if let Some(v) = ap.ap_ipsec {
        ap_ipsec = v;
    }
    if let Some(v) = ap.mtu {
        mtu = v;
    }
    for (k, v) in &ap.uci {
        uci.insert(k.clone(), v.clone());
    }
    Ok((ap_ipsec, mtu, uci))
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

        let (eff_ipsec, eff_mtu, eff_uci) = effective_ap_settings(fleet, ap)?;
        // Store the fleet-level AP record (identity + effective policy, not hardware)
        let ap_entry = serde_json::json!({
            "mgmt_ip": ap.mgmt_ip,
            "groups": ap.groups,
            "ap_ipsec": eff_ipsec,
            "mtu": eff_mtu,
            "min_rate_2g": fleet.site.min_rate_2g,
            "min_rate_5g": fleet.site.min_rate_5g,
            "uci": eff_uci,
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

    // fleet.kdl declares only identity + policy; radios come from ap_info state
    const SAMPLE: &str = r#"site "lab" {
    country "NL"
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
        radius-server "10.0.0.99"
        radius-secret "s3cret"
    }
}

ap-groups {
    ap-group "default" {
        band-2g "lab-psk"
        band-5g "lab-psk"
        binding "eap_radio1" "lab-eap"
    }
}

ap "test-ap" {
    mgmt-ip "10.0.0.1"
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
        let fleet: FleetConfig = parse_kdl(SAMPLE).unwrap();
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

    const MULTI_SAMPLE: &str = r#"site "lab" {
    country "NL"
}

vlans {
    vlan 5 {
        tunnel-mode "local_breakout"
        tagged #false
    }
    vlan 100 {
        tunnel-mode "vxlan"
        vni 5000
        subnet "10.255.100.0/24"
    }
    vlan 102 {
        tunnel-mode "gre"
        subnet "10.255.102.0/24"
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
    }
    ssid-profile "vxlan-5g" {
        ssid "vxlan-5g"
        encryption "psk2"
        key "public-psk"
        vlan 100
    }
    ssid-profile "gre-5g" {
        ssid "gre-5g"
        encryption "psk2"
        key "public-psk"
        vlan 102
        dynamic-vlan #true
    }
}

ap-groups {
    ap-group "multi" {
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
    mgmt-ip "10.0.0.1"
    ap-group "multi"
}
"#;

    #[test]
    fn ap_group_settings_are_defaults_and_ap_overrides() {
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
        band-2g "p"
        band-5g "p"
        mtu 1650
        ap-ipsec #true
        uci "system.led_blue.default" "0"
        binding "eap_radio1" "p"
    }
}

ap "a1" {
    mgmt-ip "10.0.0.1"
    ap-group "g"
}

ap "a2" {
    mgmt-ip "10.0.0.2"
    ap-group "g"
    mtu 9000
    ap-ipsec #false
    uci "system.led_blue.default" "1"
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
        assert_eq!(a1["uci"]["system.led_blue.default"], "0");
        let a2 = store
            .get(&StateKey::UserField { client: "ap:a2".into(), field: "fleet".into() }, now)
            .unwrap();
        assert_eq!(a2["mtu"], 9000);
        assert_eq!(a2["ap_ipsec"], false);
        assert_eq!(a2["uci"]["system.led_blue.default"], "1");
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
        let text = include_str!("../../ansible/files/fleet.kdl");
        let fleet: FleetConfig = parse_kdl(text).unwrap();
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
        let path = dir.join("fleet.kdl");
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
        let path = dir.join("fleet.kdl");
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

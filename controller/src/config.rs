//! Configuration workflow for fleet.kdl.
//!
//! The active configuration is one document in the synced `StateStore`. There
//! are no revision/hash fields inside the config; git (optional) is the
//! commit journal/audit trail. Candidate config is local to the controller
//! where it was loaded.

use crate::fleet::{self, FleetConfig};
use kdl::{KdlDocument, KdlEntry, KdlNode, KdlValue};
use crate::{now_ms, StateKey, StateStore};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ACTIVE_CLIENT: &str = "fleet";
const ACTIVE_FIELD: &str = "active";
const CONFIRMED_FIELD: &str = "commit_confirmed";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitMode {
    Local,
    Upstream,
}

impl GitMode {
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "local" | "" => Ok(Self::Local),
            "upstream" => Ok(Self::Upstream),
            other => Err(format!("unknown git mode '{other}' (expected local or upstream)")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GitConfig {
    pub dir: Option<PathBuf>,
    pub mode: GitMode,
    pub remote: Option<String>,
    pub branch: String,
    pub push: bool,
    pub poll_s: u64,
}

impl Default for GitConfig {
    fn default() -> Self {
        Self {
            dir: None,
            mode: GitMode::Local,
            remote: None,
            branch: "main".to_string(),
            push: false,
            poll_s: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitOutcome {
    pub committed: bool,
    pub pushed: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConfirmedRollback {
    deadline_ms: u64,
    previous: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TickResult {
    pub active_changed: bool,
    pub rolled_back: bool,
    pub upstream_changed: bool,
}

fn active_key() -> StateKey {
    StateKey::UserField {
        client: ACTIVE_CLIENT.to_string(),
        field: ACTIVE_FIELD.to_string(),
    }
}

fn confirmed_key() -> StateKey {
    StateKey::UserField {
        client: ACTIVE_CLIENT.to_string(),
        field: CONFIRMED_FIELD.to_string(),
    }
}

fn parse_fleet_text(text: &str) -> Result<FleetConfig, String> {
    let fleet = fleet::parse_kdl(text).map_err(|e| format!("config parse: {e}"))?;
    validate_fleet(&fleet)?;
    Ok(fleet)
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn validate_fleet(fleet: &FleetConfig) -> Result<(), String> {
    if fleet.sites.is_empty() {
        return Err("site node required".into());
    }
    for (name, site) in &fleet.sites {
        if site.name.trim().is_empty() || name.trim().is_empty() {
            return Err("site.name must not be empty".into());
        }
        if let Some(c) = &site.country {
            if c.trim().is_empty() { return Err(format!("site '{name}': country must not be empty")); }
        }
        if let Some(d) = &site.probe_domain {
            if d.trim().is_empty() { return Err(format!("site '{name}': probe-domain must not be empty")); }
        }
    }
    for (name, area) in &fleet.areas {
        if name.trim().is_empty() {
            return Err("area name must not be empty".into());
        }
        if let Some(d) = &area.description {
            if d.trim().is_empty() {
                return Err(format!("area '{name}': description must not be empty"));
            }
        }
    }
    for (mac, entry) in &fleet.blacklist {
        if crate::ha::parse_mac(mac).is_err() {
            return Err(format!("blacklist '{mac}': invalid MAC"));
        }
        if let Some(reason) = &entry.reason {
            if reason.trim().is_empty() {
                return Err(format!("blacklist '{mac}': reason must not be empty"));
            }
            if reason.chars().count() > 256 {
                return Err(format!("blacklist '{mac}': reason too long"));
            }
        }
    }
    if fleet.client_roles.len() > 64 {
        return Err(format!("too many client-role definitions ({})", fleet.client_roles.len()));
    }
    for (name, role) in &fleet.client_roles {
        if role.rules.len() > 64 {
            return Err(format!("client-role '{name}': too many ACL rules ({})", role.rules.len()));
        }
        if name.trim().is_empty() {
            return Err("client-role name must not be empty".into());
        }
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
            return Err(format!("client-role '{name}': name may only contain letters, digits, '_', '-', '.'"));
        }
        crate::acl::BaseAcl::parse(&role.base_acl)
            .map_err(|e| format!("client-role '{name}': {e}"))?;
        if let Some(vid) = role.vlan {
            if vid == 0 || vid > 4094 {
                return Err(format!("client-role '{name}': vlan {vid} out of range"));
            }
            if !fleet.vlans.values().any(|vc| vc.vlan_id == vid) {
                return Err(format!("client-role '{name}': vlan {vid} is not declared in vlans"));
            }
        }
        let mut rule_names = HashSet::new();
        for rule in &role.rules {
            if rule.name.trim().is_empty() {
                return Err(format!("client-role '{name}': rule name must not be empty"));
            }
            if !rule_names.insert(rule.name.clone()) {
                return Err(format!("client-role '{name}': duplicate rule '{}'", rule.name));
            }
            if rule.source_prefixes.is_empty() && rule.destination_prefixes.is_empty() {
                return Err(format!("client-role '{name}': rule '{}': at least one prefix required", rule.name));
            }
            if rule.source_prefixes.len() + rule.destination_prefixes.len() > 64 {
                return Err(format!("client-role '{name}': rule '{}': too many prefixes", rule.name));
            }
            for p in rule.source_prefixes.iter().chain(rule.destination_prefixes.iter()) {
                crate::acl::Cidr::parse(p)
                    .map_err(|e| format!("client-role '{name}': rule '{}': {e}", rule.name))?;
            }
            if let Some(proto) = &rule.protocol {
                if !matches!(proto.to_ascii_lowercase().as_str(), "tcp" | "udp" | "icmp" | "icmpv6" | "icmp6" | "any") {
                    return Err(format!("client-role '{name}': rule '{}': unknown protocol '{proto}'", rule.name));
                }
            }
            if (rule.source_port.is_some() || rule.destination_port.is_some())
                && !matches!(rule.protocol.as_deref().map(str::to_ascii_lowercase).as_deref(), Some("tcp" | "udp"))
            {
                return Err(format!("client-role '{name}': rule '{}': port match requires protocol tcp or udp", rule.name));
            }
            if let Some(p) = rule.source_port {
                if p == 0 { return Err(format!("client-role '{name}': rule '{}': invalid source-port 0", rule.name)); }
            }
            if let Some(p) = rule.destination_port {
                if p == 0 { return Err(format!("client-role '{name}': rule '{}': invalid destination-port 0", rule.name)); }
            }
            if !matches!(rule.action.to_ascii_lowercase().as_str(), "accept" | "allow" | "drop" | "deny") {
                return Err(format!("client-role '{name}': rule '{}': unknown action '{}'", rule.name, rule.action));
            }
        }
        crate::acl::CompiledAcl::compile(role)
            .map_err(|e| format!("client-role '{name}': {e}"))?;
    }
    let mut mdns_macs: HashSet<String> = HashSet::new();
    for (name, d) in &fleet.mdns_devices {
        if name.trim().is_empty() {
            return Err("mdns-device name must not be empty".into());
        }
        if crate::ha::parse_mac(&d.mac).is_err() {
            return Err(format!("mdns-device '{name}': invalid mac '{}'", d.mac));
        }
        for a in &d.lookup_areas {
            if !fleet.areas.contains_key(a) {
                return Err(format!("mdns-device '{name}': unknown lookup-area '{a}'"));
            }
        }
        for svc in &d.services {
            crate::mdns::canonical_service(svc)
                .map_err(|e| format!("mdns-device '{name}': {e}"))?;
        }
        // One entry per (MAC, VLAN): the same MAC on two VLANs is two
        // separate mDNS identities, so the key includes the bound VLAN.
        // Entries without a VLAN are rejected by the parser.
        let key = match d.vlan {
            Some(v) => format!("{}@{v}", d.mac.to_ascii_lowercase()),
            None => d.mac.to_ascii_lowercase(),
        };
        if !mdns_macs.insert(key.clone()) {
            return Err(format!(
                "mdns-device '{name}': duplicate MAC '{}' for the same VLAN (one entry per device + vlan)",
                d.mac));
        }
    }
    let check_site_ref = |owner: &str, site: &Option<String>| -> Result<(), String> {
        if let Some(s) = site {
            if !fleet.sites.contains_key(s) {
                return Err(format!("{owner}: unknown site '{s}'"));
            }
        } else if fleet.sites.len() > 1 {
            return Err(format!("{owner}: site required when multiple sites are defined"));
        }
        Ok(())
    };
    for (name, site) in &fleet.sites {
        for ns in &site.name_servers {
            if ns.parse::<std::net::IpAddr>().is_err() {
                return Err(format!("site '{name}': invalid name-server '{ns}'"));
            }
        }
    }
    let allowed_modes = ["", "local-breakout", "vxlan", "gre-raw-crypted", "gre-decrypted", "ipsec", "ipsec+vxlan"];
    let mut port_untagged: std::collections::HashMap<String, u16> = std::collections::HashMap::new();
    let mut port_vlan_seen: std::collections::HashSet<(String, u16)> = std::collections::HashSet::new();
    let site_name_servers: Vec<Vec<String>> = fleet.sites.values().map(|s| s.name_servers.clone()).collect();
    for (vlan_name, vc) in &fleet.vlans {
        let id = vc.vlan_id;
        if id == 0 || id > 4094 {
            return Err(format!("vlan '{vlan_name}': VLAN id out of range"));
        }
        if let Some(mode) = &vc.tunnel_mode {
            if !allowed_modes.contains(&mode.as_str()) {
                return Err(format!("vlan '{vlan_name}': unknown tunnel_mode '{mode}'"));
            }
        }
        if let Some(vni) = vc.vni {
            if vni == 0 || vni > 0xff_ffff {
                return Err(format!("vlan '{vlan_name}': vni {vni} out of range"));
            }
        }
        for cp in &vc.controller_ports {
            let port = &cp.port;
            let valid_chars = !port.is_empty()
                && port.len() < 16
                && port.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
            let reserved = matches!(port.as_str(), "lo" | "eth0" | "br100" | "br-lan")
                || port.starts_with("vxlan")
                || port.starts_with("gre")
                || port.starts_with("l2tun")
                || port.starts_with("split")
                || port.starts_with("br-");
            if !valid_chars || reserved {
                return Err(format!(
                    "vlan '{vlan_name}': invalid controller-port '{port}' (use a physical interface such as eth1)"
                ));
            }
            if !port_vlan_seen.insert((port.clone(), id)) {
                return Err(format!("vlan '{vlan_name}': duplicate controller-port '{port}' binding"));
            }
            if !cp.tagged {
                if let Some(prev) = port_untagged.insert(port.clone(), id) {
                    return Err(format!(
                        "vlan '{vlan_name}': controller-port '{port}' is already the untagged access port for vlan {prev}"
                    ));
                }
            }
        }
        if let Some(ri) = &vc.routed_interface {
            if ri.dhcp == Some(true) && ri.subnet_ipv4.is_none() && ri.subnet_ipv6.is_none() {
                return Err(format!("vlan '{vlan_name}': dhcp enable requires subnet-ipv4 or subnet-ipv6"));
            }
            for server in &ri.dhcp_relay {
                if server.parse::<std::net::Ipv4Addr>().is_err() {
                    return Err(format!("vlan '{vlan_name}': invalid dhcp-relay '{server}'"));
                }
            }
            if !ri.dhcp_relay.is_empty() && ri.subnet_ipv4.is_none() {
                return Err(format!("vlan '{vlan_name}': dhcp-relay requires subnet-ipv4"));
            }
            if ri.ipv6_only_preferred.is_some() {
                if ri.subnet_ipv6.is_none() {
                    return Err(format!("vlan '{vlan_name}': ipv6-only-preferred requires subnet-ipv6"));
                }
                if !ri.dhcp_enabled() {
                    return Err(format!("vlan '{vlan_name}': ipv6-only-preferred requires dhcp enable"));
                }
                if !ri.dhcp_relay.is_empty() {
                    return Err(format!("vlan '{vlan_name}': ipv6-only-preferred is managed DHCP only; remove dhcp-relay"));
                }
            }
            if ri.router_advertisements == Some(true) && ri.subnet_ipv6.is_none() {
                return Err(format!("vlan '{vlan_name}': router-advertisements enable requires subnet-ipv6"));
            }
            if ri.subnet_ipv4.is_none() && ri.subnet_ipv6.is_none() {
                return Err(format!("vlan '{vlan_name}': routed-interface requires subnet-ipv4 and/or subnet-ipv6"));
            }
            if let Some(subnet) = &ri.subnet_ipv4 {
                let ok = subnet.split_once('/').is_some_and(|(a, p)| {
                    a.parse::<std::net::Ipv4Addr>().is_ok()
                        && p.parse::<u8>().map(|n| (1..=32).contains(&n)).unwrap_or(false)
                });
                if !ok {
                    return Err(format!("vlan '{vlan_name}': invalid subnet-ipv4 '{subnet}'"));
                }
            }
            if let Some(subnet) = &ri.subnet_ipv6 {
                let ok = subnet.split_once('/').is_some_and(|(a, p)| {
                    a.parse::<std::net::Ipv6Addr>().is_ok()
                        && p.parse::<u8>().map(|n| n <= 128).unwrap_or(false)
                });
                if !ok {
                    return Err(format!("vlan '{vlan_name}': invalid subnet-ipv6 '{subnet}'"));
                }
            }
            if let Some(ns_list) = &ri.name_servers {
                for ns in ns_list {
                    if ns.parse::<std::net::IpAddr>().is_err() {
                        return Err(format!("vlan '{vlan_name}': invalid name-server '{ns}'"));
                    }
                }
            }
            let effective_ns: Vec<String> = if let Some(ns) = &ri.name_servers {
                ns.clone()
            } else {
                let mut sets = site_name_servers.clone();
                sets.sort();
                sets.dedup();
                if sets.len() > 1 {
                    return Err(format!(
                        "vlan '{vlan_name}': multiple sites define different name-servers; set name-server in routed-interface"
                    ));
                }
                sets.into_iter().next().unwrap_or_default()
            };
            if ri.dhcp_enabled()
                && ri.subnet_ipv4.is_some()
                && !effective_ns.iter().any(|s| s.parse::<std::net::Ipv4Addr>().is_ok())
            {
                return Err(format!(
                    "vlan '{vlan_name}': routed-interface DHCP requires an IPv4 name-server (site or routed-interface)"
                ));
            }
            if ri.router_advertisements_enabled() && !effective_ns.iter().any(|s| s.parse::<std::net::Ipv6Addr>().is_ok()) {
                return Err(format!(
                    "vlan '{vlan_name}': routed-interface router-advertisements requires an IPv6 name-server (site or routed-interface)"
                ));
            }
        }
    }
    if let Some(sl) = &fleet.syslog {
        if sl.enabled && sl.host.trim().is_empty() {
            return Err("syslog: host required when enabled".into());
        }
        if sl.port == 0 { return Err("syslog: port out of range".into()); }
        let facilities = ["kern","user","mail","daemon","auth","syslog","lpr","news","uucp","cron","authpriv","ftp","local0","local1","local2","local3","local4","local5","local6","local7"];
        if !facilities.contains(&sl.facility.as_str()) {
            return Err(format!("syslog: unknown facility '{}'", sl.facility));
        }
    }
    for (name, u) in &fleet.ui_users {
        if name.trim().is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "._@-".contains(c)) {
            return Err(format!("ui-user '{name}': invalid username"));
        }
        if crate::auth::Role::parse(&u.role).is_err() {
            return Err(format!("ui-user '{name}': invalid role '{}'", u.role));
        }
        if !crate::auth::valid_password_hash(&u.password_hash) {
            return Err(format!("ui-user '{name}': password-hash must be argon2id or legacy pbkdf2-sha256"));
        }
    }
    for (name, k) in &fleet.api_keys {
        if name.trim().is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "._@-".contains(c)) {
            return Err(format!("api-key '{name}': invalid name"));
        }
        if crate::auth::Role::parse(&k.role).is_err() {
            return Err(format!(
                "api-key '{name}': role must be redacted-viewer, full-viewer, redacted-viewer+basic-operations or admin, not '{}'",
                k.role
            ));
        }
        let has_key = !k.key.trim().is_empty();
        let legacy = k.key_hash.as_deref().filter(|h| !h.is_empty());
        if !has_key && legacy.is_none() {
            return Err(format!("api-key '{name}': key is required"));
        }
        if let Some(h) = legacy {
            if !crate::auth::valid_password_hash(h) {
                return Err(format!("api-key '{name}': key-hash must be argon2id or legacy pbkdf2-sha256"));
            }
        }
    }
    for (name, rp) in &fleet.radio_profiles {
        if let Some(hm) = &rp.htmode {
            if hm.trim().is_empty() {
                return Err(format!("radio-profile '{name}': htmode must not be empty"));
            }
            let valid = ["HT", "VHT", "HE", "EHT"].iter().any(|p| hm.starts_with(p));
            if !valid {
                return Err(format!("radio-profile '{name}': invalid htmode '{hm}'"));
            }
        }
        if let Some(ch) = rp.channel {
            if ch == 0 || ch > 233 {
                return Err(format!("radio-profile '{name}': channel {ch} out of range"));
            }
        }
        if let Some(w) = rp.channel_width {
            if ![20, 40, 80, 160, 320].contains(&w) {
                return Err(format!("radio-profile '{name}': channel-width {w} must be 20/40/80/160/320"));
            }
        }
        if let Some(tp) = rp.txpower {
            if !(0..=33).contains(&tp) {
                return Err(format!("radio-profile '{name}': txpower {tp} out of range (0..33 dBm)"));
            }
        }
        for (label, rate) in [("min-rate", rp.min_rate), ("basic-rate", rp.basic_rate)] {
            if let Some(r) = rate {
                if ![6, 9, 12, 18, 24, 36, 48, 54].contains(&r) {
                    return Err(format!("radio-profile '{name}': {label} {r} invalid (no 802.11b rates; use 6..54 Mbps)"));
                }
            }
        }
        if let Some(b) = rp.beacon_interval {
            if !(20..=1000).contains(&b) {
                return Err(format!("radio-profile '{name}': beacon-interval {b} out of range"));
            }
        }
        if let Some(d) = rp.dtim_period {
            if !(1..=255).contains(&d) {
                return Err(format!("radio-profile '{name}': dtim-period {d} out of range"));
            }
        }
    }
    for ap in &fleet.aps {
        for (band, ov) in [
            ("2g", &ap.radio_overrides_2g),
            ("5g", &ap.radio_overrides_5g),
            ("6g", &ap.radio_overrides_6g),
        ] {
            let Some(rp) = ov else { continue; };
            let owner = format!("ap '{}' radio '{}'", ap.name, band);
            if let Some(hm) = &rp.htmode {
                if hm.trim().is_empty() || !["HT", "VHT", "HE", "EHT"].iter().any(|p| hm.starts_with(p)) {
                    return Err(format!("{owner}: invalid htmode '{hm}'"));
                }
            }
            if let Some(ch) = rp.channel {
                if ch == 0 || ch > 233 { return Err(format!("{owner}: channel {ch} out of range")); }
            }
            if let Some(w) = rp.channel_width {
                if ![20, 40, 80, 160, 320].contains(&w) {
                    return Err(format!("{owner}: channel-width {w} must be 20/40/80/160/320"));
                }
            }
            if let Some(tp) = rp.txpower {
                if !(0..=33).contains(&tp) { return Err(format!("{owner}: txpower {tp} out of range (0..33 dBm)")); }
            }
            for (label, rate) in [("min-rate", rp.min_rate), ("basic-rate", rp.basic_rate)] {
                if let Some(r) = rate {
                    if ![6, 9, 12, 18, 24, 36, 48, 54].contains(&r) {
                        return Err(format!("{owner}: {label} {r} invalid (no 802.11b rates; use 6..54 Mbps)"));
                    }
                }
            }
            if let Some(b) = rp.beacon_interval {
                if !(20..=1000).contains(&b) { return Err(format!("{owner}: beacon-interval {b} out of range")); }
            }
            if let Some(d) = rp.dtim_period {
                if !(1..=255).contains(&d) { return Err(format!("{owner}: dtim-period {d} out of range")); }
            }
        }
    }
    for (name, profile) in &fleet.ssid_profiles {
        if profile.ssid.is_empty() {
            return Err(format!("ssid-profile '{name}': ssid must not be empty"));
        }
        if profile.encryption.is_empty() {
            return Err(format!("ssid-profile '{name}': encryption must not be empty"));
        }
        if crate::encryption::canonical(&profile.encryption).is_none() {
            return Err(format!(
                "ssid-profile '{name}': unknown encryption '{}' (expected one of: {})",
                profile.encryption,
                crate::encryption::MODES.join(", ")
            ));
        }
        if crate::encryption::is_transition(&profile.encryption)
            && profile.ssid.len() > 29
        {
            return Err(format!(
                "ssid-profile '{name}': open+enhanced-open adds 'OWE' to the hidden SSID; base SSID must be at most 29 bytes"
            ));
        }
        if !allowed_modes.contains(&profile.tunnel_mode.as_str()) {
            return Err(format!("ssid-profile '{name}': unknown tunnel_mode '{}'", profile.tunnel_mode));
        }
        if let Some(vid) = profile.vlan {
            let Some(vc) = fleet.vlans.values().find(|vc| vc.vlan_id == vid) else {
                return Err(format!("ssid-profile '{name}': unknown vlan {vid}"));
            };
            let mode = crate::fleet::effective_profile_mode(fleet, profile);
            if mode == "vxlan" && vc.vni.is_none() {
                return Err(format!("ssid-profile '{name}': vxlan requires vlan {vid} to define vni"));
            }
        }
        let mut ppsk_names = HashSet::new();
        let mut ppsk_macs = HashSet::new();
        let mut ppsk_keys = HashSet::new();
        let mut ppsk_vlan = false;
        for ppsk in &profile.private_psks {
            if !crate::encryption::is_psk(&profile.encryption)
                && !crate::encryption::is_sae(&profile.encryption)
            {
                return Err(format!(
                    "ssid-profile '{name}': private-psk requires wpa2-psk or wpa3-sae encryption"
                ));
            }
            if !ppsk_names.insert(ppsk.name.clone()) {
                return Err(format!(
                    "ssid-profile '{name}': duplicate private-psk '{}'", ppsk.name
                ));
            }
            if let Some(mac) = &ppsk.mac {
                let parsed = crate::ha::parse_mac(mac).map_err(|_| {
                    format!(
                        "ssid-profile '{name}': private-psk '{}': invalid mac '{mac}'", ppsk.name
                    )
                })?;
                if parsed == [0u8; 6] || parsed == [0xffu8; 6] {
                    return Err(format!(
                        "ssid-profile '{name}': private-psk '{}': mac must not be a wildcard address",
                        ppsk.name
                    ));
                }
                if !ppsk_macs.insert(mac.to_ascii_lowercase()) {
                    return Err(format!(
                        "ssid-profile '{name}': duplicate private-psk MAC '{mac}'"
                    ));
                }
            }
            if ppsk.key.len() < 8 || ppsk.key.len() > 63 {
                return Err(format!(
                    "ssid-profile '{name}': private-psk '{}': key must be 8..63 characters",
                    ppsk.name
                ));
            }
            if ppsk.key.chars().any(|c| c == '|' || c.is_control()) {
                return Err(format!(
                    "ssid-profile '{name}': private-psk '{}': key contains invalid characters",
                    ppsk.name
                ));
            }
            if !ppsk_keys.insert(ppsk.key.clone()) {
                return Err(format!(
                    "ssid-profile '{name}': duplicate private-psk key for '{}'", ppsk.name
                ));
            }
            if !profile.key.is_empty() && ppsk.key == profile.key {
                return Err(format!(
                    "ssid-profile '{name}': private-psk '{}': key must differ from the fallback key",
                    ppsk.name
                ));
            }
            if let Some(role) = &ppsk.client_role {
                if !fleet.client_roles.contains_key(role) {
                    return Err(format!(
                        "ssid-profile '{name}': private-psk '{}': unknown client-role '{role}'",
                        ppsk.name
                    ));
                }
            }
            if let Some(vid) = crate::fleet::effective_private_psk_vlan(fleet, ppsk) {
                if !fleet.vlans.values().any(|vc| vc.vlan_id == vid) {
                    return Err(format!(
                        "ssid-profile '{name}': private-psk '{}': unknown vlan {vid}",
                        ppsk.name
                    ));
                }
                ppsk_vlan = true;
            }
        }
        if let Some(rp_name) = &profile.radius_profile {
            if !fleet.radius_profiles.contains_key(rp_name) {
                return Err(format!(
                    "ssid-profile '{name}': unknown radius-profile '{rp_name}'"
                ));
            }
        }
        if profile.dynamic_vlan || ppsk_vlan {
            let is_enterprise = crate::encryption::is_enterprise(&profile.encryption);
            let is_psk_sae = crate::encryption::is_psk(&profile.encryption)
                || crate::encryption::is_sae(&profile.encryption);
            if !is_enterprise && !is_psk_sae {
                return Err(format!(
                    "ssid-profile '{name}': dynamic-vlan requires an enterprise, wpa2-psk or wpa3-sae encryption mode"
                ));
            }
            let radius_ok = if let Some(rp_name) = &profile.radius_profile {
                if !fleet.radius_profiles.contains_key(rp_name) {
                    return Err(format!(
                        "ssid-profile '{name}': unknown radius-profile '{rp_name}'"
                    ));
                }
                true
            } else {
                !profile.radius_server.trim().is_empty() && !profile.radius_secret.is_empty()
            };
            if profile.dynamic_vlan && is_enterprise && !radius_ok {
                return Err(format!(
                    "ssid-profile '{name}': dynamic-vlan requires radius-server/radius-secret or radius-profile"
                ));
            }
            if profile.dynamic_vlan && profile.vlan.is_none() {
                return Err(format!(
                    "ssid-profile '{name}': dynamic-vlan requires a static fallback vlan"
                ));
            }
            let allowed = fleet::dynamic_vlan_allowlist(fleet, profile);
            if allowed.is_empty() {
                return Err(format!(
                    "ssid-profile '{name}': dynamic-vlan requires at least one declared vlan"
                ));
            }
            if crate::fleet::effective_profile_mode(fleet, profile) == "vxlan" {
                for id in &allowed {
                    if fleet
                        .vlans
                        .values()
                        .find(|v| v.vlan_id == *id)
                        .and_then(|v| v.vni)
                        .is_none()
                    {
                        return Err(format!(
                            "ssid-profile '{name}': vxlan dynamic-vlan requires vlan {id} to define vni"
                        ));
                    }
                }
            }
        }
    }
    let validate_radio_list = |owner: &str, band: &str, list: &[String]| -> Result<(), String> {
        for p in list {
            let Some(pc) = fleet.ssid_profiles.get(p) else {
                return Err(format!("{owner}: radio '{band}' references unknown ssid-profile '{p}'"));
            };
            if list.len() > 1 && pc.vlan.is_none() {
                return Err(format!("{owner}: radio '{band}': ssid-profile '{p}' needs vlan when multiple SSIDs share a radio"));
            }
        }
        Ok(())
    };
    let validate_radio_profile_ref = |owner: &str, band: &str, rp: &Option<String>| -> Result<(), String> {
        if let Some(name) = rp {
            if !fleet.radio_profiles.contains_key(name) {
                return Err(format!("{owner}: radio '{band}' references unknown radio-profile '{name}'"));
            }
        }
        Ok(())
    };
    for (group_name, group) in &fleet.groups {
        let owner = format!("ap-group '{group_name}'");
        if group.ap_ipsec == Some(true) && group.ap_wireguard == Some(true) {
            return Err(format!("{owner}: ap-ipsec and ap-wireguard cannot both be enabled"));
        }
        check_site_ref(&owner, &group.site)?;
        validate_radio_list(&owner, "2g", &group.profiles_2g)?;
        validate_radio_list(&owner, "5g", &group.profiles_5g)?;
        validate_radio_list(&owner, "6g", &group.profiles_6g)?;
        validate_radio_profile_ref(&owner, "2g", &group.radio_profile_2g)?;
        validate_radio_profile_ref(&owner, "5g", &group.radio_profile_5g)?;
        validate_radio_profile_ref(&owner, "6g", &group.radio_profile_6g)?;
        for (band, list) in [
            ("2g", &group.allowed_channels_2g),
            ("5g", &group.allowed_channels_5g),
            ("6g", &group.allowed_channels_6g),
        ] {
            for ch in list {
                if !crate::rf::valid_channel_number(band, *ch) {
                    return Err(format!("{owner}: radio '{band}': invalid allowed channel {ch}"));
                }
            }
        }
        if let Some(c) = &group.country {
            if c.trim().is_empty() {
                return Err(format!("{owner}: country must not be empty"));
            }
        }
    }
    let mut names = HashSet::new();
    for ap in &fleet.aps {
        if ap.name.trim().is_empty() {
            return Err("AP name must not be empty".into());
        }
        check_site_ref(&format!("ap '{}'", ap.name), &ap.site)?;
        if let Some(a) = &ap.area {
            if !fleet.areas.contains_key(a) {
                return Err(format!("AP '{}': unknown area '{}'", ap.name, a));
            }
        }
        if !names.insert(ap.name.clone()) {
            return Err(format!("duplicate AP name '{}'", ap.name));
        }
        for g in &ap.groups {
            if !fleet.groups.contains_key(g) {
                return Err(format!("AP '{}' references unknown ap-group '{g}'", ap.name));
            }
        }
        let owner = format!("ap '{}'", ap.name);
        crate::fleet::ap_transport(fleet, ap)?;
        if let Some(list) = &ap.profiles_2g { validate_radio_list(&owner, "2g", list)?; }
        if let Some(list) = &ap.profiles_5g { validate_radio_list(&owner, "5g", list)?; }
        if let Some(list) = &ap.profiles_6g { validate_radio_list(&owner, "6g", list)?; }
        validate_radio_profile_ref(&owner, "2g", &ap.radio_profile_2g)?;
        validate_radio_profile_ref(&owner, "5g", &ap.radio_profile_5g)?;
        validate_radio_profile_ref(&owner, "6g", &ap.radio_profile_6g)?;
        if let Some(c) = &ap.country {
            if c.trim().is_empty() {
                return Err(format!("AP '{}': country must not be empty", ap.name));
            }
        }
        if let Some(h) = ap.height {
            if !(h.is_finite() && (0.0..=200_000.0).contains(&h)) {
                return Err(format!("AP '{}': height out of range", ap.name));
            }
        }
        if let Some(f) = ap.facing {
            if !(f.is_finite() && (-360.0..=360.0).contains(&f)) {
                return Err(format!("AP '{}': facing out of range", ap.name));
            }
        }
        if let Some(a) = ap.azimuth {
            if !(a.is_finite() && (-360.0..=360.0).contains(&a)) {
                return Err(format!("AP '{}': azimuth out of range", ap.name));
            }
        }
        if let Some(e) = ap.elevation {
            if !(e.is_finite() && (-90.0..=90.0).contains(&e)) {
                return Err(format!("AP '{}': elevation out of range", ap.name));
            }
        }
        if let Some(t) = ap.tx_power_dbm {
            if !(t.is_finite() && (0.0..=33.0).contains(&t)) {
                return Err(format!("AP '{}': txpower out of range (0..33 dBm)", ap.name));
            }
        }
        if let Some(g) = ap.antenna_gain_dbi {
            if !(g.is_finite() && (-10.0..=30.0).contains(&g)) {
                return Err(format!("AP '{}': antenna-gain out of range", ap.name));
            }
        }
        if let Some(profile) = &ap.antenna_profile {
            let Some(parsed) = crate::rf::AntennaProfile::parse(profile) else {
                return Err(format!("AP '{}': unknown antenna-profile '{}'", ap.name, profile));
            };
            if parsed.is_directional() && ap.azimuth.or(ap.facing).is_none() {
                return Err(format!("AP '{}': antenna-profile '{}' requires azimuth or facing", ap.name, parsed.as_str()));
            }
        }
        for (band, calibration) in &ap.bearing_calibrations {
            if !matches!(band.as_str(), "2g" | "5g" | "6g") {
                return Err(format!("AP '{}': bearing: unknown band '{band}'", ap.name));
            }
            calibration.validate(&format!("AP '{}': bearing '{band}'", ap.name))?;
        }
        crate::fleet::effective_country(fleet, ap)?;
    }
    Ok(())
}

fn kdl_node_ident(node: &KdlNode) -> Option<String> {
    node.get(0).and_then(|v| match v {
        KdlValue::String(s) => Some(s.clone()),
        KdlValue::Integer(i) => Some(i.to_string()),
        _ => None,
    })
}

fn node_child_string(node: &KdlNode, child: &str) -> Option<String> {
    node.children()?
        .nodes()
        .iter()
        .find(|n| n.name().value() == child)?
        .get(0)
        .and_then(|v| match v {
            KdlValue::String(s) => Some(s.clone()),
            KdlValue::Integer(i) => Some(i.to_string()),
            _ => None,
        })
}

/// Resolve a VLAN reference in a CLI path. VLAN names are the canonical
/// key; numeric references resolve to an existing VLAN's name for
/// compatibility. New names are allowed when creating/editing a VLAN.
fn resolve_vlan_ident(doc: &KdlDocument, ident: &str, allow_new_name: bool) -> Result<String, String> {
    if let Some(vlans) = doc.get("vlans").and_then(|n| n.children()) {
        for node in vlans.nodes() {
            if node.name().value() == "vlan" && kdl_node_ident(node).as_deref() == Some(ident) {
                return Ok(ident.to_string());
            }
        }
        if let Ok(id) = ident.parse::<u16>() {
            for node in vlans.nodes() {
                if node.name().value() != "vlan" {
                    continue;
                }
                let vid = node_child_string(node, "vlan-id").and_then(|s| s.parse::<u16>().ok());
                if vid == Some(id) {
                    if let Some(name) = kdl_node_ident(node) {
                        return Ok(name);
                    }
                }
            }
            return Err(format!("unknown vlan '{ident}'"));
        }
    } else if ident.parse::<u16>().is_ok() {
        return Err(format!("unknown vlan '{ident}'"));
    }
    if allow_new_name {
        crate::fleet::validate_vlan_name(ident).map_err(|e| format!("vlan '{ident}': {e}"))?;
        Ok(ident.to_string())
    } else {
        Err(format!("unknown vlan '{ident}'"))
    }
}

fn merge_kdl_node(base: &mut KdlNode, overlay: &KdlNode) {
    for entry in overlay.entries() {
        if let Some(name) = entry.name() {
            let key = name.value().to_string();
            if let Some(base_entry) = base.entry_mut(key.as_str()) {
                let value = entry.value().clone();
                let repr = value.to_string();
                *base_entry.value_mut() = value;
                if let Some(fmt) = base_entry.format_mut() {
                    fmt.value_repr = repr;
                }
            } else {
                base.push(entry.clone());
            }
        }
    }
    if let Some(overlay_children) = overlay.children() {
        let base_children = base.children_mut().get_or_insert_with(KdlDocument::new);
        for overlay_child in overlay_children.nodes() {
            let same = base_children.nodes_mut().iter_mut().find(|b| {
                b.name() == overlay_child.name() && kdl_node_ident(b) == kdl_node_ident(overlay_child)
            });
            if let Some(base_child) = same {
                merge_kdl_node(base_child, overlay_child);
            } else {
                base_children.nodes_mut().push(overlay_child.clone());
            }
        }
    }
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn merge_config_text(base: &str, overlay: &str) -> Result<String, String> {
    let mut base_doc: KdlDocument = base.parse().map_err(|e| format!("candidate parse: {e}"))?;
    let overlay_doc: KdlDocument = overlay.parse().map_err(|e| format!("load parse: {e}"))?;
    for overlay_node in overlay_doc.nodes() {
        let same = base_doc.nodes_mut().iter_mut().find(|b| {
            b.name() == overlay_node.name() && kdl_node_ident(b) == kdl_node_ident(overlay_node)
        });
        if let Some(base_node) = same {
            merge_kdl_node(base_node, overlay_node);
        } else {
            base_doc.nodes_mut().push(overlay_node.clone());
        }
    }
    Ok(base_doc.to_string())
}

fn parse_kdl_path(path: &str) -> Result<Vec<String>, String> {
    let chars: Vec<char> = path.chars().collect();
    let mut segs = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' && i + 1 < chars.len() {
                i += 1;
                cur.push(chars[i]);
            } else {
                cur.push(c);
            }
            i += 1;
            continue;
        }
        match c {
            '"' | '\'' => {
                quote = Some(c);
                i += 1;
            }
            '.' => {
                if cur.is_empty() {
                    return Err("empty path segment".into());
                }
                segs.push(std::mem::take(&mut cur));
                i += 1;
            }
            '[' => return Err("KDL paths use node names/identifiers, not [index]".into()),
            _ => {
                cur.push(c);
                i += 1;
            }
        }
    }
    if quote.is_some() {
        return Err("unterminated quote in path".into());
    }
    if !cur.is_empty() {
        segs.push(cur);
    }
    if segs.is_empty() {
        return Err("empty path".into());
    }
    Ok(segs)
}

fn parse_kdl_value(raw: &str) -> KdlValue {
    let s = raw.trim();
    if s == "true" || s == "#true" || s == "enable" {
        return KdlValue::Bool(true);
    }
    if s == "false" || s == "#false" || s == "disable" {
        return KdlValue::Bool(false);
    }
    if s == "#null" || s == "null" {
        return KdlValue::Null;
    }
    if let Ok(i) = s.parse::<i128>() {
        return KdlValue::Integer(i);
    }
    if s.contains('.') {
        if let Ok(f) = s.parse::<f64>() {
            return KdlValue::Float(f);
        }
    }
    if s.starts_with('"') || s.starts_with('\'') {
        if let Ok(doc) = format!("v {s}").parse::<KdlDocument>() {
            if let Some(v) = doc.get("v").and_then(|n| n.get(0)) {
                return v.clone();
            }
        }
    }
    KdlValue::String(s.to_string())
}

fn coerce_kdl_value(prop: &str, raw: &str) -> Result<KdlValue, String> {
    let value = parse_kdl_value(raw);
    let string_props = [
        "name", "site", "country", "ssid", "encryption", "tunnel-mode", "htmode", "key",
        "radius-server", "radius-secret", "radius-profile", "server", "secret", "transport",
        "server-name",
        "floor", "position", "subnet", "controller-port",
        "name-server", "subnet-ipv4", "subnet-ipv6", "dhcp-relay",
        "antenna-profile",
        "password-hash", "key-hash", "role", "host", "ca", "cert", "key", "facility",
        "base-acl", "protocol", "action", "mac", "client-role", "json",
    ];
    let int_props = [
        "dtim-period", "vlan-id", "vni", "mtu", "bss-index", "txpower", "channel",
        "min-rate", "basic-rate", "channel-width", "beacon-interval", "port",
        "ipv6-only-preferred", "source-port", "destination-port",
    ];
    let bool_props = [
        "tagged", "dynamic-vlan", "ft", "okc", "client-isolation", "ap-ipsec", "ap-wireguard", "ofdma", "mu-mimo", "airtime-fairness",
        "disabled", "enabled", "dhcp", "router-advertisements",
    ];
    if string_props.contains(&prop) {
        match value {
            KdlValue::Integer(i) => Ok(KdlValue::String(i.to_string())),
            KdlValue::Bool(b) => Ok(KdlValue::String(b.to_string())),
            _ => Ok(value),
        }
    } else if prop == "vlan" {
        match value {
            KdlValue::Integer(_) => Ok(value),
            KdlValue::String(s) => {
                if s.trim().is_empty() {
                    return Err("property 'vlan': expected VLAN id or name".into());
                }
                if let Ok(i) = s.parse::<i128>() {
                    Ok(KdlValue::Integer(i))
                } else {
                    Ok(KdlValue::String(s))
                }
            }
            _ => Err("property 'vlan': expected VLAN id or name".into()),
        }
    } else if int_props.contains(&prop) {
        match value {
            KdlValue::Integer(_) => Ok(value),
            KdlValue::String(s) => s
                .parse::<i128>()
                .map(KdlValue::Integer)
                .map_err(|_| format!("property '{prop}': expected integer, got '{s}'")),
            _ => Err(format!("property '{prop}': expected integer")),
        }
    } else if bool_props.contains(&prop) {
        match value {
            KdlValue::Bool(b) => Ok(KdlValue::String(if b { "enable".into() } else { "disable".into() })),
            KdlValue::String(s) if matches!(s.as_str(), "enable" | "enabled" | "true") => Ok(KdlValue::String("enable".into())),
            KdlValue::String(s) if matches!(s.as_str(), "disable" | "disabled" | "false") => Ok(KdlValue::String("disable".into())),
            _ => Err(format!("property '{prop}': expected enable/disable")),
        }
    } else {
        Ok(value)
    }
}

fn set_kdl_arg(node: &mut KdlNode, idx: usize, value: KdlValue) {
    let repr = value.to_string();
    let mut cur = 0usize;
    for entry in node.entries_mut() {
        if entry.name().is_none() {
            if cur == idx {
                *entry.value_mut() = value;
                if let Some(fmt) = entry.format_mut() {
                    fmt.value_repr = repr;
                }
                return;
            }
            cur += 1;
        }
    }
    node.push(KdlEntry::new(value));
}

fn new_kdl_node(name: &str) -> KdlNode {
    let mut n = KdlNode::new(name);
    if let Some(fmt) = n.format_mut() {
        fmt.before_children = " ".into();
        fmt.trailing = "\n".into();
    }
    n
}

fn ensure_children(node: &mut KdlNode) -> &mut KdlDocument {
    let parent_indent = node
        .format()
        .map(|f| f.leading.strip_prefix('\n').unwrap_or(&f.leading).to_string())
        .unwrap_or_default();
    if node.children().is_none() {
        let mut d = KdlDocument::new();
        d.set_format(kdl::KdlDocumentFormat { leading: String::new(), trailing: parent_indent });
        node.set_children(d);
    } else if let Some(d) = node.children_mut().as_mut() {
        if d.format().is_none() {
            d.set_format(kdl::KdlDocumentFormat { leading: String::new(), trailing: parent_indent });
        }
    }
    node.children_mut().as_mut().unwrap()
}

fn push_kdl_child(children: &mut KdlDocument, mut node: KdlNode) {
    let leading = if children.format().is_none() {
        "    ".to_string()
    } else if let Some(prev) = children.nodes().last() {
        let pl = prev.format().map(|f| f.leading.clone()).unwrap_or_default();
        pl.strip_prefix('\n').unwrap_or(&pl).to_string()
    } else {
        if let Some(fmt) = children.format_mut() { fmt.leading.clear(); }
        let parent_indent = children.format().map(|f| f.trailing.clone()).unwrap_or_default();
        format!("\n{parent_indent}    ")
    };
    if let Some(fmt) = node.format_mut() {
        fmt.leading = leading;
        fmt.before_children = " ".into();
        fmt.trailing = "\n".into();
    }
    children.nodes_mut().push(node);
}
fn set_kdl_field(node: &mut KdlNode, prop: &str, raw: &str) -> Result<(), String> {
    let value = coerce_kdl_value(prop, raw)?;
    if let Some(children) = node.children_mut().as_mut() {
        if let Some(child) = children.nodes_mut().iter_mut().find(|n| n.name().value() == prop) {
            set_kdl_arg(child, 0, value);
            return Ok(());
        }
    }
    let mut child = new_kdl_node(prop);
    child.push(KdlEntry::new(value));
    let children = ensure_children(node);
    push_kdl_child(children, child);
    Ok(())
}

fn set_kdl_property(node: &mut KdlNode, prop: &str, raw: &str) -> Result<(), String> {
    set_kdl_field(node, prop, raw)
}

fn remove_kdl_property(node: &mut KdlNode, prop: &str) -> Result<(), String> {
    if let Some(children) = node.children_mut().as_mut() {
        let before = children.nodes().len();
        children.nodes_mut().retain(|n| n.name().value() != prop);
        if children.nodes().len() != before {
            return Ok(());
        }
    }
    Err(format!("field '{prop}' not found"))
}

fn find_container_node_mut<'a>(
    doc: &'a mut KdlDocument,
    container: &str,
    child_name: &str,
    ident: &str,
) -> Option<&'a mut KdlNode> {
    let cont = doc.get_mut(container)?;
    let children = cont.children_mut().get_or_insert_with(KdlDocument::new);
    children.nodes_mut().iter_mut().find(|n| {
        n.name().value() == child_name && kdl_node_ident(n).as_deref() == Some(ident)
    })
}

fn ensure_container_node<'a>(
    doc: &'a mut KdlDocument,
    container: &str,
    child_name: &str,
    ident: &str,
) -> &'a mut KdlNode {
    if doc.get(container).is_none() {
        let mut c = new_kdl_node(container);
        if let Some(fmt) = c.format_mut() {
            fmt.leading = "\n".into();
        }
        let _ = ensure_children(&mut c);
        doc.nodes_mut().push(c);
    }
    {
        let cont = doc.get_mut(container).unwrap();
        let children = ensure_children(cont);
        if !children.nodes().iter().any(|n| {
            n.name().value() == child_name && kdl_node_ident(n).as_deref() == Some(ident)
        }) {
            let mut n = new_kdl_node(child_name);
            n.push(KdlEntry::new(KdlValue::from(ident)));
            push_kdl_child(children, n);
        }
    }
    find_container_node_mut(doc, container, child_name, ident).unwrap()
}

fn ensure_root_ap<'a>(doc: &'a mut KdlDocument, name: &str) -> &'a mut KdlNode {
    if !doc.nodes().iter().any(|n| {
        n.name().value() == "ap" && kdl_node_ident(n).as_deref() == Some(name)
    }) {
        let mut n = new_kdl_node("ap");
        if let Some(fmt) = n.format_mut() {
            fmt.leading = "\n".into();
        }
        n.push(KdlEntry::new(KdlValue::from(name)));
        doc.nodes_mut().push(n);
    }
    doc.nodes_mut().iter_mut().find(|n| {
        n.name().value() == "ap" && kdl_node_ident(n).as_deref() == Some(name)
    }).unwrap()
}

fn set_kdl_path_inner(doc: &mut KdlDocument, segs: &[String], raw: &str) -> Result<(), String> {
    let Some(first) = segs.first().map(std::string::String::as_str) else {
        return Err("empty path".into());
    };
    match first {
        "client-role" => {
            if segs.len() < 2 {
                return Err("usage: set client-role <name> [base-acl|vlan|acl rule <rule> <field>] <value>".into());
            }
            let name = &segs[1];
            let node = if let Some(existing) = doc.nodes_mut().iter_mut().find(|n| {
                n.name().value() == "client-role"
                    && kdl_node_ident(n).as_deref() == Some(name.as_str())
            }) {
                existing
            } else {
                let mut n = new_kdl_node("client-role");
                n.push(KdlEntry::new(KdlValue::from(name.as_str())));
                doc.nodes_mut().push(n);
                doc.nodes_mut().last_mut().unwrap()
            };
            if segs.len() == 2 {
                return Ok(());
            }
            if segs[2] == "base-acl" || segs[2] == "vlan" {
                if segs.len() != 3 {
                    return Err(format!("usage: set client-role <name> {} <value>", segs[2]));
                }
                return set_kdl_property(node, &segs[2], raw);
            }
            if segs[2] == "acl" {
                // client-role.<name>.acl.rule.<rule>.<field>
                if segs.len() < 6 || segs[3] != "rule" {
                    return Err("usage: set client-role <name> acl rule <rule> <field> <value>".into());
                }
                let rule_name = &segs[4];
                let field = &segs[5];
                let children = ensure_children(node);
                let acl = if let Some(existing) = children.nodes_mut().iter_mut()
                    .find(|n| n.name().value() == "acl") {
                    existing
                } else {
                    let mut an = new_kdl_node("acl");
                    an.set_children(KdlDocument::new());
                    push_kdl_child(children, an);
                    children.nodes_mut().last_mut().unwrap()
                };
                let achildren = ensure_children(acl);
                let rule = if let Some(existing) = achildren.nodes_mut().iter_mut().find(|n| {
                    n.name().value() == "rule" && kdl_node_ident(n).as_deref() == Some(rule_name.as_str())
                }) {
                    existing
                } else {
                    let mut rn = new_kdl_node("rule");
                    rn.push(KdlEntry::new(KdlValue::from(rule_name.as_str())));
                    push_kdl_child(achildren, rn);
                    achildren.nodes_mut().last_mut().unwrap()
                };
                match field.as_str() {
                    "source-prefix" | "destination-prefix" => {
                        let p = raw.trim().trim_matches('"').trim_matches('\'').to_string();
                        crate::acl::Cidr::parse(&p)?;
                        let rchildren = ensure_children(rule);
                        if !rchildren.nodes().iter().any(|n| {
                            n.name().value() == field && n.get(0).and_then(|v| v.as_string()) == Some(p.as_str())
                        }) {
                            let mut pn = new_kdl_node(field);
                            pn.push(KdlEntry::new(KdlValue::from(p.as_str())));
                            push_kdl_child(rchildren, pn);
                        }
                        Ok(())
                    }
                    "source-port" | "destination-port" => {
                        let v: u32 = raw.trim().trim_matches('"').trim_matches('\'').parse()
                            .map_err(|_| format!("property '{field}': expected port 1..65535"))?;
                        if v == 0 || v > 65535 {
                            return Err(format!("property '{field}': port {v} out of range"));
                        }
                        set_kdl_property(rule, field, raw)
                    }
                    "protocol" | "action" => {
                        set_kdl_property(rule, field, raw)
                    }
                    other => Err(format!("client-role rule: unknown field '{other}'")),
                }
            } else {
                Err(format!("client-role: unknown property '{}'", segs[2]))
            }
        }
        "blacklist" => {
            if segs.len() < 2 || segs.len() > 3 {
                return Err("usage: set blacklist <mac> [reason <text>]".into());
            }
            let parsed = crate::ha::parse_mac(&segs[1])
                .map_err(|e| format!("blacklist '{}': {e}", segs[1]))?;
            let mac = format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                parsed[0], parsed[1], parsed[2], parsed[3], parsed[4], parsed[5]);
            let node = if let Some(existing) = doc.nodes_mut().iter_mut().find(|n| {
                n.name().value() == "blacklist"
                    && kdl_node_ident(n).is_some_and(|id| id.eq_ignore_ascii_case(&mac))
            }) {
                existing
            } else {
                let mut n = new_kdl_node("blacklist");
                n.push(KdlEntry::new(KdlValue::from(mac.as_str())));
                doc.nodes_mut().push(n);
                doc.nodes_mut().last_mut().unwrap()
            };
            if segs.len() == 2 {
                return Ok(());
            }
            if segs[2] != "reason" {
                return Err(format!("blacklist: unknown property '{}'", segs[2]));
            }
            let reason = raw.trim().trim_matches('"').trim_matches('\'').to_string();
            if reason.is_empty() {
                if let Some(children) = node.children_mut().as_mut() {
                    children.nodes_mut().retain(|n| n.name().value() != "reason");
                }
            } else {
                set_kdl_property(node, "reason", &reason)?;
            }
            Ok(())
        }
        "site" => {
            if segs.len() != 2 {
                return Err("usage: set site <property> <value>".into());
            }
            if doc.get("site").is_none() {
                return Err("missing site node".into());
            }
            let site = doc.get_mut("site").unwrap();
            match segs[1].as_str() {
                "name" => {
                    let value = KdlValue::String(raw.trim().trim_matches('"').trim_matches('\'').to_string());
                    set_kdl_arg(site, 0, value);
                    Ok(())
                }
                "country" => set_kdl_property(site, "country", raw),
                "probe-domain" => set_kdl_property(site, "probe-domain", raw),
                "name-server" => {
                    let addr = raw.trim().trim_matches('"').trim_matches('\'').to_string();
                    if addr.parse::<std::net::IpAddr>().is_err() {
                        return Err(format!("invalid name-server '{addr}'"));
                    }
                    let children = ensure_children(site);
                    if !children.nodes().iter().any(|n| {
                        n.name().value() == "name-server"
                            && n.get(0).and_then(|v| v.as_string()) == Some(addr.as_str())
                    }) {
                        let mut ns = new_kdl_node("name-server");
                        ns.push(KdlEntry::new(KdlValue::from(addr.as_str())));
                        push_kdl_child(children, ns);
                    }
                    Ok(())
                }
                other => Err(format!("usage: set site name|country|probe-domain|name-server <value> (unknown property '{other}')")),
            }
        }
        "ssid-profile" => {
            if segs.len() < 3 {
                return Err("usage: set ssid-profile <name> <property> <value>".into());
            }
            let node = ensure_container_node(doc, "ssid-profiles", "ssid-profile", &segs[1]);
            if segs[2] == "private-psk" {
                if segs.len() != 5 {
                    return Err("usage: set ssid-profile <name> private-psk <ppsk> <mac|key|vlan|client-role> <value>".into());
                }
                let ppsk_name = &segs[3];
                let field = &segs[4];
                if !matches!(field.as_str(), "mac" | "key" | "vlan" | "client-role") {
                    return Err(format!("private-psk: unknown property '{field}'"));
                }
                let children = ensure_children(node);
                let ppsk = if let Some(existing) = children.nodes_mut().iter_mut().find(|n| {
                    n.name().value() == "private-psk"
                        && kdl_node_ident(n).as_deref() == Some(ppsk_name.as_str())
                }) {
                    existing
                } else {
                    let mut pn = new_kdl_node("private-psk");
                    pn.push(KdlEntry::new(KdlValue::from(ppsk_name.as_str())));
                    push_kdl_child(children, pn);
                    children.nodes_mut().last_mut().unwrap()
                };
                return set_kdl_property(ppsk, field, raw);
            }
            if segs.len() != 3 {
                return Err("usage: set ssid-profile <name> <property> <value>".into());
            }
            set_kdl_property(node, &segs[2], raw)
        }
        "radio-profile" => {
            if segs.len() < 3 {
                return Err("usage: set radio-profile <name> <property> <value>".into());
            }
            let node = ensure_container_node(doc, "radio-profiles", "radio-profile", &segs[1]);
            set_kdl_property(node, &segs[2], raw)
        }
        "syslog" => {
            if segs.len() != 2 {
                return Err("usage: set syslog <property> <value>".into());
            }
            if doc.get("syslog").is_none() {
                let mut n = new_kdl_node("syslog");
                n.set_children(KdlDocument::new());
                doc.nodes_mut().push(n);
            }
            let node = doc.get_mut("syslog").unwrap();
            set_kdl_property(node, &segs[1], raw)
        }
        "ui-user" => {
            if segs.len() < 3 {
                return Err("usage: set ui-user <name> <property> <value>".into());
            }
            let node = ensure_container_node(doc, "ui-users", "ui-user", &segs[1]);
            set_kdl_property(node, &segs[2], raw)
        }
        "api-key" => {
            if segs.len() != 3 {
                return Err("usage: set api-key <name> <property> <value>".into());
            }
            if !["key", "key-hash", "role"].contains(&segs[2].as_str()) {
                return Err(format!("api-key: unknown property '{}'", segs[2]));
            }
            let node = ensure_container_node(doc, "api-keys", "api-key", &segs[1]);
            set_kdl_property(node, &segs[2], raw)
        }
        "floorplan" => {
            if segs.len() < 2 || segs.len() > 3 || (segs.len() == 3 && segs[2] != "json") {
                return Err("usage: set floorplan <id> [json] <json>".into());
            }
            let mut fp: crate::rf::Floorplan = serde_json::from_str(raw)
                .map_err(|e| format!("floorplan '{}': invalid JSON: {e}", segs[1]))?;
            fp.floor.clone_from(&segs[1]);
            fp.validate()?;
            let ap_names: HashSet<String> = doc.nodes().iter().filter_map(|n| {
                if n.name().value() == "ap" { kdl_node_ident(n) } else { None }
            }).collect();
            let new_node = crate::fleet::floorplan_to_kdl_node(&segs[1], &fp, &ap_names);
            let node = ensure_container_node(doc, "floorplan", "floor", &segs[1]);
            let fmt = node.format().cloned();
            *node = new_node;
            let leading = fmt.as_ref().map_or("\n    ".to_string(), |f| f.leading.clone());
            crate::fleet::format_kdl_node_tree(node, &leading);
            Ok(())
        }
        "area" => {
            if segs.len() == 2 {
                // Create (or touch) a bare area node.
                ensure_container_node(doc, "areas", "area", &segs[1]);
                return Ok(());
            }
            if segs.len() != 3 || segs[2] != "description" {
                return Err("usage: set area <name> [description <text>]".into());
            }
            let node = ensure_container_node(doc, "areas", "area", &segs[1]);
            set_kdl_property(node, "description", raw)
        }
        "mdns-device" => {
            // set mdns-device <name> mac <mac>
            // set mdns-device <name> lookup-area <area>   (append; idempotent)
            // set mdns-device <name> service <svc>        (append; idempotent)
            // set mdns-device <name> vlan <vlan>          (append; idempotent)
            if segs.len() != 3 {
                return Err("usage: set mdns-device <name> mac|lookup-area|service|vlan <value>".into());
            }
            let node = ensure_container_node(doc, "mdns-devices", "mdns-device", &segs[1]);
            match (segs[2].as_str(), raw) {
                ("mac", mac) => {
                    crate::ha::parse_mac(mac).map_err(|e| format!("mac '{mac}': {e}"))?;
                    set_kdl_property(node, "mac", mac)
                }
                (prop @ ("lookup-area" | "service" | "vlan"), value) => {
                    if prop == "service" {
                        crate::mdns::canonical_service(value)
                            .map_err(|e| format!("service '{value}': {e}"))?;
                    }
                    if prop == "vlan" {
                        let v: u16 = value.parse()
                            .map_err(|_| format!("mdns-device '{}': invalid vlan '{value}'", segs[1]))?;
                        if !(1..=4094).contains(&v) {
                            return Err(format!("mdns-device '{}': vlan {v} out of range", segs[1]));
                        }
                        // One VLAN per entry: the same MAC on another VLAN is
                        // a separate identity with its own entry name.
                        if let Some(existing) = node.children().and_then(|c| c.nodes().iter()
                            .find(|n| n.name().value() == "vlan")
                            .and_then(|n| n.get(0)).and_then(|v| v.as_string())) {
                            if existing != value {
                                return Err(format!(
                                    "mdns-device '{}': already bound to vlan {existing}; use a separate entry per device + vlan",
                                    segs[1]));
                            }
                        }
                    }
                    let children = ensure_children(node);
                    let duplicate = children.nodes().iter().any(|n| {
                        n.name().value() == prop
                            && n.get(0).and_then(|v| v.as_string()) == Some(value)
                    });
                    if !duplicate {
                        let mut n = new_kdl_node(prop);
                        n.push(KdlEntry::new(KdlValue::from(value)));
                        push_kdl_child(children, n);
                    }
                    Ok(())
                }
                (other, _) => Err(format!(
                    "usage: set mdns-device <name> mac|lookup-area|service|vlan <value> (unknown property '{other}')"
                )),
            }
        }
        "vlan" => {
            if segs.len() < 3 {
                return Err("usage: set vlan <name|id> <property> <value>".into());
            }
            let vlan_ident = resolve_vlan_ident(doc, &segs[1], true)?;
            let node = ensure_container_node(doc, "vlans", "vlan", &vlan_ident);
            if segs[2] == "routed-interface" {
                if segs.len() != 4 {
                    return Err("usage: set vlan <name|id> routed-interface <subnet-ipv4|subnet-ipv6|dhcp|ipv6-only-preferred|dhcp-relay|router-advertisements|name-server> <value>".into());
                }
                let children = ensure_children(node);
                let ri = if let Some(existing) = children.nodes_mut().iter_mut()
                    .find(|n| n.name().value() == "routed-interface") {
                    existing
                } else {
                    let mut rn = new_kdl_node("routed-interface");
                    rn.set_children(KdlDocument::new());
                    push_kdl_child(children, rn);
                    children.nodes_mut().last_mut().unwrap()
                };
                let prop = &segs[3];
                if !["subnet-ipv4", "subnet-ipv6", "dhcp", "ipv6-only-preferred", "dhcp-relay", "router-advertisements", "name-server"].contains(&prop.as_str()) {
                    return Err(format!("routed-interface: unknown property '{prop}'"));
                }
                if prop == "name-server" {
                    let addr = raw.trim().trim_matches('"').trim_matches('\'').to_string();
                    if addr.parse::<std::net::IpAddr>().is_err() {
                        return Err(format!("invalid name-server '{addr}'"));
                    }
                    let rchildren = ensure_children(ri);
                    if !rchildren.nodes().iter().any(|n| {
                        n.name().value() == "name-server"
                            && n.get(0).and_then(|v| v.as_string()) == Some(addr.as_str())
                    }) {
                        let mut ns = new_kdl_node("name-server");
                        ns.push(KdlEntry::new(KdlValue::from(addr.as_str())));
                        push_kdl_child(rchildren, ns);
                    }
                    return Ok(());
                }
                if prop == "dhcp-relay" {
                    let addr = raw.trim().trim_matches('"').trim_matches('\'').to_string();
                    if addr.parse::<std::net::Ipv4Addr>().is_err() {
                        return Err(format!("invalid dhcp-relay '{addr}'"));
                    }
                    let rchildren = ensure_children(ri);
                    if !rchildren.nodes().iter().any(|n| {
                        n.name().value() == "dhcp-relay"
                            && n.get(0).and_then(|v| v.as_string()) == Some(addr.as_str())
                    }) {
                        let mut ns = new_kdl_node("dhcp-relay");
                        ns.push(KdlEntry::new(KdlValue::from(addr.as_str())));
                        push_kdl_child(rchildren, ns);
                    }
                    return Ok(());
                }
                return set_kdl_property(ri, prop, raw);
            }
            if segs[2] == "controller-port" {
                if segs.len() != 4 {
                    return Err("usage: set vlan <name|id> controller-port <ifname> <tagged|untagged>".into());
                }
                let port = &segs[3];
                let tag = raw.trim();
                if !matches!(tag, "tagged" | "untagged") {
                    return Err("controller-port tagging must be tagged or untagged".into());
                }
                let children = ensure_children(node);
                if let Some(cp) = children.nodes_mut().iter_mut().find(|n| {
                    n.name().value() == "controller-port"
                        && n.get(0).and_then(|v| v.as_string()) == Some(port.as_str())
                }) {
                    set_kdl_arg(cp, 1, KdlValue::from(tag));
                } else {
                    let mut cp = new_kdl_node("controller-port");
                    cp.push(KdlEntry::new(KdlValue::from(port.as_str())));
                    cp.push(KdlEntry::new(KdlValue::from(tag)));
                    push_kdl_child(children, cp);
                }
                return Ok(());
            }
            set_kdl_property(node, &segs[2], raw)
        }
        "ap-group" => {
            if segs.len() < 3 {
                return Err("usage: set ap-group <name> <property> <value>".into());
            }
            if segs[2] == "uci" {
                if segs.len() < 4 {
                    return Err("usage: set ap-group <name> uci <key> <value>".into());
                }
                let node = ensure_container_node(doc, "ap-groups", "ap-group", &segs[1]);
                let key = segs[3..].join(".");
                let value = parse_kdl_value(raw);
                let value_str = match &value {
                    KdlValue::String(s) => s.clone(),
                    other => other.to_string(),
                };
                let children = ensure_children(node);
                if let Some(u) = children.nodes_mut().iter_mut().find(|n| {
                    n.name().value() == "uci" && n.get(0).and_then(|v| v.as_string()) == Some(key.as_str())
                }) {
                    set_kdl_arg(u, 1, KdlValue::from(value_str));
                } else {
                    let mut u = new_kdl_node("uci");
                    u.push(KdlEntry::new(KdlValue::from(key.as_str())));
                    u.push(KdlEntry::new(KdlValue::from(value_str)));
                    push_kdl_child(children, u);
                }
                return Ok(());
            }
            let node = ensure_container_node(doc, "ap-groups", "ap-group", &segs[1]);
            let prop = &segs[2];
            if prop == "radio" {
                if segs.len() < 4 {
                    return Err("usage: set ap-group <name> radio <2g|5g|6g> <comma-separated ssids>".into());
                }
                let band = &segs[3];
                if !matches!(band.as_str(), "2g" | "5g" | "6g") {
                    return Err(format!("unknown band '{band}'"));
                }
                let children = ensure_children(node);
                let existing = children.nodes_mut().iter_mut().find(|n| {
                    n.name().value() == "radio"
                        && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str())
                });
                let child = if let Some(c) = existing {
                    c.entries_mut().clear();
                    c.push(KdlEntry::new(KdlValue::from(band.as_str())));
                    c
                } else {
                    let mut c = new_kdl_node("radio");
                    c.push(KdlEntry::new(KdlValue::from(band.as_str())));
                    push_kdl_child(children, c);
                    children.nodes_mut().last_mut().unwrap()
                };
                let rchildren = ensure_children(child);
                if segs.len() == 5 && segs[4] == "ssid" {
                    let ssid = raw.trim().trim_matches('"').trim_matches('\'');
                    if !rchildren.nodes().iter().any(|n| {
                        n.name().value() == "ssid"
                            && n.get(0).and_then(|v| v.as_string()) == Some(ssid)
                    }) {
                        let mut sn = new_kdl_node("ssid");
                        sn.push(KdlEntry::new(KdlValue::from(ssid)));
                        push_kdl_child(rchildren, sn);
                    }
                    return Ok(());
                }
                if segs.len() == 5 && segs[4] == "radio-profile" {
                    let rp = raw.trim().trim_matches('"').trim_matches('\'');
                    if let Some(existing) = rchildren
                        .nodes_mut()
                        .iter_mut()
                        .find(|n| n.name().value() == "radio-profile")
                    {
                        set_kdl_arg(existing, 0, KdlValue::from(rp));
                    } else {
                        let mut rpn = new_kdl_node("radio-profile");
                        rpn.push(KdlEntry::new(KdlValue::from(rp)));
                        push_kdl_child(rchildren, rpn);
                    }
                    return Ok(());
                }
                if segs.len() == 5 && segs[4] == "allowed-channels" {
                    let vals: Vec<u32> = raw
                        .split(|c: char| c == ',' || c.is_whitespace())
                        .map(|s| s.trim().trim_matches('"').trim_matches('\''))
                        .filter(|s| !s.is_empty())
                        .map(|s| s.parse::<u32>().map_err(|_| format!("invalid channel '{s}'")))
                        .collect::<Result<Vec<_>, _>>()?;
                    for ch in &vals {
                        if !crate::rf::valid_channel_number(band, *ch) {
                            return Err(format!("invalid channel {ch} for band '{band}'"));
                        }
                    }
                    if vals.is_empty() {
                        rchildren.nodes_mut().retain(|n| n.name().value() != "allowed-channels");
                        return Ok(());
                    }
                    let mut an = new_kdl_node("allowed-channels");
                    for ch in vals { an.push(KdlEntry::new(KdlValue::from(i128::from(ch)))); }
                    if let Some(existing) = rchildren.nodes_mut().iter_mut().find(|n| n.name().value() == "allowed-channels") {
                        *existing = an;
                    } else {
                        push_kdl_child(rchildren, an);
                    }
                    return Ok(());
                }
                let values: Vec<String> = raw
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                rchildren.nodes_mut().retain(|n| n.name().value() != "ssid");
                for v in values {
                    let mut sn = new_kdl_node("ssid");
                    sn.push(KdlEntry::new(KdlValue::from(v.as_str())));
                    push_kdl_child(rchildren, sn);
                }
                Ok(())
            } else {
                set_kdl_property(node, prop, raw)
            }
        }
        "ap" => {
            if segs.len() < 3 {
                return Err("usage: set ap <name> <property> <value>".into());
            }
            if segs[2] == "uci" {
                if segs.len() < 4 {
                    return Err("usage: set ap <name> uci <key> <value>".into());
                }
                let ap = ensure_root_ap(doc, &segs[1]);
                let key = segs[3..].join(".");
                let value = parse_kdl_value(raw);
                let value_str = match &value {
                    KdlValue::String(s) => s.clone(),
                    other => other.to_string(),
                };
                let children = ensure_children(ap);
                if let Some(u) = children.nodes_mut().iter_mut().find(|n| {
                    n.name().value() == "uci" && n.get(0).and_then(|v| v.as_string()) == Some(key.as_str())
                }) {
                    set_kdl_arg(u, 1, KdlValue::from(value_str));
                } else {
                    let mut u = new_kdl_node("uci");
                    u.push(KdlEntry::new(KdlValue::from(key.as_str())));
                    u.push(KdlEntry::new(KdlValue::from(value_str)));
                    push_kdl_child(children, u);
                }
                let _ = &key;
                return Ok(());
            }
            if segs[2] == "bearing" {
                if segs.len() != 5 {
                    return Err(
                        "usage: set ap <name> bearing <2g|5g|6g> <antenna-spacing-mm|phase-offset-deg|bearing-offset-deg> <value>"
                            .into(),
                    );
                }
                let band = &segs[3];
                if !matches!(band.as_str(), "2g" | "5g" | "6g") {
                    return Err(format!("unknown band '{band}'"));
                }
                let prop = &segs[4];
                if !matches!(
                    prop.as_str(),
                    "antenna-spacing-mm" | "phase-offset-deg" | "bearing-offset-deg"
                ) {
                    return Err(format!("bearing: unknown property '{prop}'"));
                }
                let ap = ensure_root_ap(doc, &segs[1]);
                let children = ensure_children(ap);
                let existing = children.nodes_mut().iter_mut().find(|n| {
                    n.name().value() == "bearing"
                        && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str())
                });
                let child = if let Some(c) = existing {
                    c
                } else {
                    let mut c = new_kdl_node("bearing");
                    c.push(KdlEntry::new(KdlValue::from(band.as_str())));
                    push_kdl_child(children, c);
                    children.nodes_mut().last_mut().unwrap()
                };
                set_kdl_property(child, prop, raw)?;
                return Ok(());
            }
            let ap = ensure_root_ap(doc, &segs[1]);
            if segs[2] == "radio" {
                if segs.len() < 4 {
                    return Err("usage: set ap <name> radio <2g|5g|6g> <comma-separated ssids>".into());
                }
                let band = &segs[3];
                if !matches!(band.as_str(), "2g" | "5g" | "6g") {
                    return Err(format!("unknown band '{band}'"));
                }
                let ap = ensure_root_ap(doc, &segs[1]);
                let children = ensure_children(ap);
                let existing = children.nodes_mut().iter_mut().find(|n| {
                    n.name().value() == "radio"
                        && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str())
                });
                let child = if let Some(c) = existing {
                    c.entries_mut().clear();
                    c.push(KdlEntry::new(KdlValue::from(band.as_str())));
                    c
                } else {
                    let mut c = new_kdl_node("radio");
                    c.push(KdlEntry::new(KdlValue::from(band.as_str())));
                    push_kdl_child(children, c);
                    children.nodes_mut().last_mut().unwrap()
                };
                let rchildren = ensure_children(child);
                if segs.len() == 5 && segs[4] == "ssid" {
                    let ssid = raw.trim().trim_matches('"').trim_matches('\'');
                    if !rchildren.nodes().iter().any(|n| {
                        n.name().value() == "ssid"
                            && n.get(0).and_then(|v| v.as_string()) == Some(ssid)
                    }) {
                        let mut sn = new_kdl_node("ssid");
                        sn.push(KdlEntry::new(KdlValue::from(ssid)));
                        push_kdl_child(rchildren, sn);
                    }
                    return Ok(());
                }
                if segs.len() == 5 && segs[4] == "radio-profile" {
                    let rp = raw.trim().trim_matches('"').trim_matches('\'');
                    if let Some(existing) = rchildren
                        .nodes_mut()
                        .iter_mut()
                        .find(|n| n.name().value() == "radio-profile")
                    {
                        set_kdl_arg(existing, 0, KdlValue::from(rp));
                    } else {
                        let mut rpn = new_kdl_node("radio-profile");
                        rpn.push(KdlEntry::new(KdlValue::from(rp)));
                        push_kdl_child(rchildren, rpn);
                    }
                    return Ok(());
                }
                if segs.len() == 5 && matches!(segs[4].as_str(),
                    "htmode" | "txpower" | "channel" | "min-rate" | "basic-rate"
                    | "channel-width" | "ofdma" | "mu-mimo" | "airtime-fairness"
                    | "beacon-interval" | "dtim-period") {
                    let prop = segs[4].as_str();
                    let value = coerce_kdl_value(prop, raw)?;
                    if let Some(existing) = rchildren.nodes_mut().iter_mut().find(|n| n.name().value() == prop) {
                        set_kdl_arg(existing, 0, value);
                    } else {
                        let mut cn = new_kdl_node(prop);
                        cn.push(KdlEntry::new(value));
                        push_kdl_child(rchildren, cn);
                    }
                    return Ok(());
                }
                let values: Vec<String> = raw
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                rchildren.nodes_mut().retain(|n| n.name().value() != "ssid");
                for v in values {
                    let mut sn = new_kdl_node("ssid");
                    sn.push(KdlEntry::new(KdlValue::from(v.as_str())));
                    push_kdl_child(rchildren, sn);
                }
                return Ok(());
            }
            if segs[2] == "ap-group" {
                if segs.len() != 3 {
                    return Err("usage: set ap <name> ap-group <group>".into());
                }
                let group = raw.trim().trim_matches('"').trim_matches('\'');
                let children = ensure_children(ap);
                if !children.nodes().iter().any(|n| {
                    n.name().value() == "ap-group"
                        && n.get(0).and_then(|v| v.as_string()) == Some(group)
                }) {
                    let mut g = new_kdl_node("ap-group");
                    g.push(KdlEntry::new(KdlValue::from(group)));
                    push_kdl_child(children, g);
                }
                return Ok(());
            }
            set_kdl_property(ap, &segs[2], raw)
        }
        other => Err(format!("unknown config root '{other}'")),
    }
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn set_config_path(text: &str, path: &str, raw_value: &str) -> Result<String, String> {
    let mut doc: KdlDocument = text.parse().map_err(|e| format!("candidate parse: {e}"))?;
    let segs = parse_kdl_path(path)?;
    set_kdl_path_inner(&mut doc, &segs, raw_value)?;
    Ok(doc.to_string())
}

fn normalize_node_children(doc: &mut KdlDocument) {
    for node in doc.nodes_mut() {
        if let Some(children) = node.children_mut().as_mut() {
            if children.format().is_some() {
                if let Some(first) = children.nodes_mut().first_mut() {
                    if let Some(fmt) = first.format_mut() {
                        if !fmt.leading.starts_with('\n') {
                            fmt.leading.insert(0, '\n');
                        }
                    }
                }
            }
            normalize_node_children(children);
        }
    }
}

fn delete_kdl_path_inner(doc: &mut KdlDocument, segs: &[String]) -> Result<(), String> {
    let Some(first) = segs.first().map(std::string::String::as_str) else {
        return Err("empty path".into());
    };
    match first {
        "client-role" => {
            if segs.len() < 2 {
                return Err("usage: delete client-role <name> [base-acl|vlan|acl rule <rule>]".into());
            }
            let name = &segs[1];
            if segs.len() == 2 {
                let before = doc.nodes().len();
                doc.nodes_mut().retain(|n| {
                    !(n.name().value() == "client-role"
                        && kdl_node_ident(n).as_deref() == Some(name.as_str()))
                });
                if doc.nodes().len() == before {
                    return Err(format!("client-role '{name}' not found"));
                }
                return Ok(());
            }
            let node = doc.nodes_mut().iter_mut().find(|n| {
                n.name().value() == "client-role"
                    && kdl_node_ident(n).as_deref() == Some(name.as_str())
            }).ok_or_else(|| format!("client-role '{name}' not found"))?;
            if segs.len() == 3 && (segs[2] == "base-acl" || segs[2] == "vlan") {
                return remove_kdl_property(node, &segs[2]);
            }
            if segs.len() >= 4 && segs[2] == "acl" && segs[3] == "rule" {
                let children = node.children_mut().as_mut().ok_or("missing acl")?;
                let acl = children.nodes_mut().iter_mut().find(|n| n.name().value() == "acl")
                    .ok_or("missing acl")?;
                let achildren = acl.children_mut().as_mut().ok_or("missing acl rules")?;
                if segs.len() == 4 {
                    let before = achildren.nodes().len();
                    achildren.nodes_mut().retain(|n| n.name().value() != "rule");
                    if achildren.nodes().len() == before { return Err("no acl rules".into()); }
                    return Ok(());
                }
                let rule_name = &segs[4];
                let before = achildren.nodes().len();
                achildren.nodes_mut().retain(|n| {
                    !(n.name().value() == "rule" && kdl_node_ident(n).as_deref() == Some(rule_name.as_str()))
                });
                if achildren.nodes().len() == before {
                    return Err(format!("client-role '{name}': rule '{rule_name}' not found"));
                }
                return Ok(());
            }
            Err("usage: delete client-role <name> [base-acl|vlan|acl rule <rule>]".into())
        }
        "blacklist" => {
            if segs.len() < 2 || segs.len() > 3 {
                return Err("usage: delete blacklist <mac> [reason]".into());
            }
            let parsed = crate::ha::parse_mac(&segs[1])
                .map_err(|e| format!("blacklist '{}': {e}", segs[1]))?;
            let mac = format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                parsed[0], parsed[1], parsed[2], parsed[3], parsed[4], parsed[5]);
            if segs.len() == 3 {
                if segs[2] != "reason" {
                    return Err(format!("blacklist: unknown property '{}'", segs[2]));
                }
                let node = doc.nodes_mut().iter_mut().find(|n| {
                    n.name().value() == "blacklist"
                        && kdl_node_ident(n).is_some_and(|id| id.eq_ignore_ascii_case(&mac))
                }).ok_or_else(|| format!("blacklist '{mac}' not found"))?;
                return remove_kdl_property(node, "reason");
            }
            let before = doc.nodes().len();
            doc.nodes_mut().retain(|n| {
                !(n.name().value() == "blacklist"
                    && kdl_node_ident(n).is_some_and(|id| id.eq_ignore_ascii_case(&mac)))
            });
            if doc.nodes().len() == before {
                return Err(format!("blacklist '{mac}' not found"));
            }
            Ok(())
        }
        "site" => {
            if segs.len() < 2 {
                return Err("usage: delete site <property> [<value>]".into());
            }
            let site = doc.get_mut("site").ok_or("missing site node")?;
            if segs[1] == "name-server" && segs.len() >= 3 {
                let addr = segs[2..].join(".");
                let addr = addr.trim_matches('"').trim_matches('\'');
                let children = site.children_mut().as_mut().ok_or("no name-server entries")?;
                let before = children.nodes().len();
                children.nodes_mut().retain(|n| {
                    !(n.name().value() == "name-server"
                        && n.get(0).and_then(|v| v.as_string()) == Some(addr))
                });
                if children.nodes().len() == before {
                    return Err(format!("name-server '{addr}' not found"));
                }
                return Ok(());
            }
            remove_kdl_property(site, &segs[1])
        }
        "syslog" => {
            if segs.len() > 2 {
                return Err("usage: delete syslog [<property>]".into());
            }
            if segs.len() == 1 {
                let before = doc.nodes().len();
                doc.nodes_mut().retain(|n| n.name().value() != "syslog");
                if doc.nodes().len() == before {
                    return Err("missing syslog node".into());
                }
                return Ok(());
            }
            let node = doc.get_mut("syslog").ok_or("missing syslog node")?;
            remove_kdl_property(node, &segs[1])
        }
        "floorplan" => {
            if segs.len() != 2 {
                return Err("usage: delete floorplan <id>".into());
            }
            let mut removed = false;
            for (container, child) in [("floorplan", "floor"), ("floorplans", "floorplan")] {
                let Some(cont) = doc.get_mut(container) else { continue; };
                let Some(children) = cont.children_mut().as_mut() else { continue; };
                let before = children.nodes().len();
                children.nodes_mut().retain(|n| {
                    !(n.name().value() == child
                        && kdl_node_ident(n).as_deref() == Some(segs[1].as_str()))
                });
                if children.nodes().len() != before { removed = true; }
            }
            if !removed { return Err(format!("floorplan '{}' not found", segs[1])); }
            Ok(())
        }
        "area" => {
            if segs.len() < 2 || segs.len() > 3 {
                return Err("usage: delete area <name> [description]".into());
            }
            if segs.len() == 3 {
                let node = doc.get_mut("areas").ok_or("missing areas node")?;
                let children = node.children_mut().as_mut().ok_or("missing areas children")?;
                let target = children
                    .nodes_mut()
                    .iter_mut()
                    .find(|n| n.name().value() == "area" && kdl_node_ident(n).as_deref() == Some(segs[1].as_str()))
                    .ok_or_else(|| format!("area '{}' not found", segs[1]))?;
                return remove_kdl_property(target, "description");
            }
            let cont = doc.get_mut("areas").ok_or_else(|| "missing areas node".to_string())?;
            let children = cont.children_mut().as_mut().ok_or("missing areas children")?;
            let before = children.nodes().len();
            children.nodes_mut().retain(|n| {
                !(n.name().value() == "area" && kdl_node_ident(n).as_deref() == Some(segs[1].as_str()))
            });
            if children.nodes().len() == before {
                return Err(format!("area '{}' not found", segs[1]));
            }
            Ok(())
        }
        "mdns-device" => {
            // delete mdns-device <name>
            // delete mdns-device <name> <lookup-area|service> <value...>
            //   (the value is the remaining dot-joined path, e.g.
            //    mdns-device.printer-1.service._ipp._tcp)
            if segs.len() != 2 && segs.len() < 4 {
                return Err("usage: delete mdns-device <name> [<lookup-area|service> <value>]".into());
            }
            if segs.len() == 2 {
                let cont = doc.get_mut("mdns-devices").ok_or("missing mdns-devices node")?;
                let children = cont.children_mut().as_mut().ok_or("missing mdns-devices children")?;
                let before = children.nodes().len();
                children.nodes_mut().retain(|n| {
                    !(n.name().value() == "mdns-device"
                        && kdl_node_ident(n).as_deref() == Some(segs[1].as_str()))
                });
                if children.nodes().len() == before {
                    return Err(format!("mdns-device '{}' not found", segs[1]));
                }
                return Ok(());
            }
            let prop = segs[2].as_str();
            if prop != "lookup-area" && prop != "service" && prop != "vlan" {
                return Err("usage: delete mdns-device <name> lookup-area|service|vlan <value>".into());
            }
            let value = segs[3..].join(".");
            let node = find_container_node_mut(doc, "mdns-devices", "mdns-device", &segs[1])
                .ok_or_else(|| format!("mdns-device '{}' not found", segs[1]))?;
            let children = node.children_mut().as_mut().ok_or("no entries")?;
            let before = children.nodes().len();
            children.nodes_mut().retain(|n| {
                !(n.name().value() == prop
                    && n.get(0).and_then(|v| v.as_string()) == Some(value.as_str()))
            });
            if children.nodes().len() == before {
                return Err(format!("mdns-device '{}' has no {prop} '{}'", segs[1], value));
            }
            Ok(())
        }
        "ssid-profile" | "radio-profile" | "vlan" | "ap-group" | "ui-user" | "api-key" => {
            let (container, child) = match first {
                "ssid-profile" => ("ssid-profiles", "ssid-profile"),
                "radio-profile" => ("radio-profiles", "radio-profile"),
                "vlan" => ("vlans", "vlan"),
                "ui-user" => ("ui-users", "ui-user"),
                "api-key" => ("api-keys", "api-key"),
                _ => ("ap-groups", "ap-group"),
            };
            if segs.len() < 2 {
                return Err(format!("usage: delete {first} <name> [<property>]"));
            }
            let ident = if first == "vlan" {
                resolve_vlan_ident(doc, &segs[1], false)?
            } else {
                segs[1].clone()
            };
            if segs.len() == 2 {
                let cont = doc.get_mut(container).ok_or_else(|| format!("missing {container} node"))?;
                let children = cont.children_mut().as_mut().ok_or_else(|| format!("missing {container} children"))?;
                let before = children.nodes().len();
                children.nodes_mut().retain(|n| {
                    !(n.name().value() == child && kdl_node_ident(n).as_deref() == Some(ident.as_str()))
                });
                if children.nodes().len() == before {
                    return Err(format!("{first} '{ident}' not found"));
                }
                return Ok(());
            }
            if first == "ap-group" && segs[2] == "uci" {
                if segs.len() < 4 {
                    return Err("usage: delete ap-group <name> uci <key>".into());
                }
                let key = segs[3..].join(".");
                let node = find_container_node_mut(doc, container, child, &segs[1])
                    .ok_or_else(|| format!("ap-group '{}' not found", segs[1]))?;
                let children = node.children_mut().as_mut().ok_or("no uci entries")?;
                let before = children.nodes().len();
                children.nodes_mut().retain(|n| {
                    !(n.name().value() == "uci"
                        && n.get(0).and_then(|v| v.as_string()) == Some(key.as_str()))
                });
                if children.nodes().len() == before {
                    return Err(format!("uci '{key}' not found"));
                }
                return Ok(());
            }
            let node = find_container_node_mut(doc, container, child, &ident)
                .ok_or_else(|| format!("{first} '{ident}' not found"))?;
            if first == "ssid-profile" && segs.len() >= 4 && segs[2] == "private-psk" {
                let ppsk_name = &segs[3];
                let children = node.children_mut().as_mut().ok_or("no ssid-profile children")?;
                if segs.len() == 4 {
                    let before = children.nodes().len();
                    children.nodes_mut().retain(|n| {
                        !(n.name().value() == "private-psk"
                            && kdl_node_ident(n).as_deref() == Some(ppsk_name.as_str()))
                    });
                    if children.nodes().len() == before {
                        return Err(format!("private-psk '{ppsk_name}' not found"));
                    }
                    return Ok(());
                }
                if segs.len() != 5 {
                    return Err("usage: delete ssid-profile <name> private-psk <ppsk> [<property>]".into());
                }
                let ppsk = children.nodes_mut().iter_mut().find(|n| {
                    n.name().value() == "private-psk"
                        && kdl_node_ident(n).as_deref() == Some(ppsk_name.as_str())
                }).ok_or_else(|| format!("private-psk '{ppsk_name}' not found"))?;
                return remove_kdl_property(ppsk, &segs[4]);
            }
            if first == "vlan" && segs[2] == "routed-interface" {
                if segs.len() == 3 {
                    return remove_kdl_property(node, "routed-interface");
                }
                let children = node.children_mut().as_mut().ok_or("no routed-interface")?;
                let ri = children.nodes_mut().iter_mut()
                    .find(|n| n.name().value() == "routed-interface")
                    .ok_or("no routed-interface")?;
                if segs.len() >= 5 && segs[3] == "name-server" {
                    let addr = segs[4..].join(".");
                    let addr = addr.trim_matches('"').trim_matches('\'');
                    let rchildren = ri.children_mut().as_mut().ok_or("no name-server entries")?;
                    let before = rchildren.nodes().len();
                    rchildren.nodes_mut().retain(|n| {
                        !(n.name().value() == "name-server"
                            && n.get(0).and_then(|v| v.as_string()) == Some(addr))
                    });
                    if rchildren.nodes().len() == before {
                        return Err(format!("name-server '{addr}' not found"));
                    }
                    return Ok(());
                }
                if segs.len() != 4 {
                    return Err("usage: delete vlan <name|id> routed-interface [<property>]".into());
                }
                return remove_kdl_property(ri, &segs[3]);
            }
            if first == "vlan" && segs[2] == "controller-port" {
                if segs.len() != 4 {
                    return Err("usage: delete vlan <name|id> controller-port <ifname>".into());
                }
                let children = node.children_mut().as_mut().ok_or("no controller-port entries")?;
                let before = children.nodes().len();
                children.nodes_mut().retain(|n| {
                    !(n.name().value() == "controller-port"
                        && n.get(0).and_then(|v| v.as_string()) == Some(segs[3].as_str()))
                });
                if children.nodes().len() == before {
                    return Err(format!("controller-port '{}' not found", segs[3]));
                }
                return Ok(());
            }
            if segs.len() >= 3 && segs[2] == "radio" {
                if segs.len() < 4 {
                    return Err("usage: delete ap-group <name> radio <band>".into());
                }
                let band = &segs[3];
                let children = node.children_mut().as_mut().ok_or("no children")?;
                if segs.len() == 4 {
                    let before = children.nodes().len();
                    children.nodes_mut().retain(|n| {
                        !(n.name().value() == "radio"
                            && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str()))
                    });
                    if children.nodes().len() == before {
                        return Err(format!("radio '{band}' not found"));
                    }
                    return Ok(());
                }
                if segs.len() == 6 && segs[4] == "ssid" {
                    let radio = children.nodes_mut().iter_mut().find(|n| {
                        n.name().value() == "radio"
                            && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str())
                    }).ok_or_else(|| format!("radio '{band}' not found"))?;
                    let rchildren = radio.children_mut().as_mut().ok_or("no ssids")?;
                    let before = rchildren.nodes().len();
                    rchildren.nodes_mut().retain(|n| {
                        !(n.name().value() == "ssid"
                            && n.get(0).and_then(|v| v.as_string()) == Some(segs[5].as_str()))
                    });
                    if rchildren.nodes().len() == before {
                        return Err(format!("ssid '{}' not found", segs[5]));
                    }
                    return Ok(());
                }
                if segs.len() >= 5 && segs[4] == "radio-profile" {
                    let radio = children.nodes_mut().iter_mut().find(|n| {
                        n.name().value() == "radio"
                            && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str())
                    }).ok_or_else(|| format!("radio '{band}' not found"))?;
                    let rchildren = radio.children_mut().as_mut().ok_or("no radio-profile")?;
                    let before = rchildren.nodes().len();
                    rchildren.nodes_mut().retain(|n| {
                        !(n.name().value() == "radio-profile"
                            && (segs.len() == 5
                                || n.get(0).and_then(|v| v.as_string()) == Some(segs[5].as_str())))
                    });
                    if rchildren.nodes().len() == before {
                        return Err("radio-profile not found".into());
                    }
                    return Ok(());
                }
                if segs.len() == 5 && segs[4] == "allowed-channels" {
                    let radio = children.nodes_mut().iter_mut().find(|n| {
                        n.name().value() == "radio"
                            && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str())
                    }).ok_or_else(|| format!("radio '{band}' not found"))?;
                    let rchildren = radio.children_mut().as_mut().ok_or("no allowed-channels")?;
                    let before = rchildren.nodes().len();
                    rchildren.nodes_mut().retain(|n| n.name().value() != "allowed-channels");
                    if rchildren.nodes().len() == before {
                        return Err("allowed-channels not found".into());
                    }
                    return Ok(());
                }
                return Err("usage: delete ap-group <name> radio <band> [ssid <profile> | radio-profile [<name>] | allowed-channels]".into());
            }
            remove_kdl_property(node, &segs[2])
        }
        "ap" => {
            if segs.len() < 2 {
                return Err("usage: delete ap <name> [<property>]".into());
            }
            if segs.len() == 2 {
                let before = doc.nodes().len();
                doc.nodes_mut().retain(|n| {
                    !(n.name().value() == "ap" && kdl_node_ident(n).as_deref() == Some(segs[1].as_str()))
                });
                if doc.nodes().len() == before {
                    return Err(format!("ap '{}' not found", segs[1]));
                }
                return Ok(());
            }
            let ap = doc.nodes_mut().iter_mut().find(|n| {
                n.name().value() == "ap" && kdl_node_ident(n).as_deref() == Some(segs[1].as_str())
            }).ok_or_else(|| format!("ap '{}' not found", segs[1]))?;
            if segs[2] == "uci" {
                if segs.len() < 4 {
                    return Err("usage: delete ap <name> uci <key>".into());
                }
                let key = segs[3..].join(".");
                let children = ap.children_mut().as_mut().ok_or("no uci entries")?;
                let before = children.nodes().len();
                children.nodes_mut().retain(|n| {
                    !(n.name().value() == "uci"
                        && n.get(0).and_then(|v| v.as_string()) == Some(key.as_str()))
                });
                if children.nodes().len() == before {
                    return Err(format!("uci '{key}' not found"));
                }
                return Ok(());
            }
            if segs[2] == "bearing" {
                if segs.len() < 4 || segs.len() > 5 {
                    return Err("usage: delete ap <name> bearing <band> [property]".into());
                }
                let band = &segs[3];
                let children = ap.children_mut().as_mut().ok_or("no bearing entries")?;
                let before = children.nodes().len();
                if segs.len() == 4 {
                    children.nodes_mut().retain(|n| {
                        !(n.name().value() == "bearing"
                            && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str()))
                    });
                    if children.nodes().len() == before {
                        return Err(format!("bearing '{band}' not found"));
                    }
                    return Ok(());
                }
                let bearing = children.nodes_mut().iter_mut().find(|n| {
                    n.name().value() == "bearing"
                        && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str())
                }).ok_or_else(|| format!("bearing '{band}' not found"))?;
                remove_kdl_property(bearing, &segs[4])?;
                return Ok(());
            }
            if segs.len() >= 5 && segs[2] == "radio" {
                let band = &segs[3];
                let children = ap.children_mut().as_mut().ok_or("no children")?;
                let radio = children.nodes_mut().iter_mut().find(|n| {
                    n.name().value() == "radio" && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str())
                }).ok_or_else(|| format!("radio '{band}' not found"))?;
                let rchildren = radio.children_mut().as_mut().ok_or("no radio children")?;
                if segs.len() == 5 {
                    let before = rchildren.nodes().len();
                    rchildren.nodes_mut().retain(|n| n.name().value() != segs[4].as_str());
                    if rchildren.nodes().len() == before { return Err(format!("radio setting '{}' not found", segs[4])); }
                    return Ok(());
                }
            }
            if segs[2] == "radio" {
                if segs.len() < 4 {
                    return Err("usage: delete ap <name> radio <band>".into());
                }
                let band = &segs[3];
                let children = ap.children_mut().as_mut().ok_or("no radios")?;
                if segs.len() == 4 {
                    let before = children.nodes().len();
                    children.nodes_mut().retain(|n| {
                        !(n.name().value() == "radio"
                            && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str()))
                    });
                    if children.nodes().len() == before {
                        return Err(format!("radio '{band}' not found"));
                    }
                    return Ok(());
                }
                if segs.len() == 6 && segs[4] == "ssid" {
                    let radio = children.nodes_mut().iter_mut().find(|n| {
                        n.name().value() == "radio"
                            && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str())
                    }).ok_or_else(|| format!("radio '{band}' not found"))?;
                    let rchildren = radio.children_mut().as_mut().ok_or("no ssids")?;
                    let before = rchildren.nodes().len();
                    rchildren.nodes_mut().retain(|n| {
                        !(n.name().value() == "ssid"
                            && n.get(0).and_then(|v| v.as_string()) == Some(segs[5].as_str()))
                    });
                    if rchildren.nodes().len() == before {
                        return Err(format!("ssid '{}' not found", segs[5]));
                    }
                    return Ok(());
                }
                if segs.len() >= 5 && segs[4] == "radio-profile" {
                    let radio = children.nodes_mut().iter_mut().find(|n| {
                        n.name().value() == "radio"
                            && n.get(0).and_then(|v| v.as_string()) == Some(band.as_str())
                    }).ok_or_else(|| format!("radio '{band}' not found"))?;
                    let rchildren = radio.children_mut().as_mut().ok_or("no radio-profile")?;
                    let before = rchildren.nodes().len();
                    rchildren.nodes_mut().retain(|n| {
                        !(n.name().value() == "radio-profile"
                            && (segs.len() == 5
                                || n.get(0).and_then(|v| v.as_string()) == Some(segs[5].as_str())))
                    });
                    if rchildren.nodes().len() == before {
                        return Err("radio-profile not found".into());
                    }
                    return Ok(());
                }
                return Err("usage: delete ap <name> radio <band> [ssid <profile> | radio-profile [<name>]]".into());
            }
            if segs[2] == "ap-group" {
                let children = ap.children_mut().as_mut().ok_or("no ap-groups")?;
                if segs.len() == 3 {
                    children.nodes_mut().retain(|n| n.name().value() != "ap-group");
                    return Ok(());
                }
                if segs.len() == 4 {
                    let before = children.nodes().len();
                    children.nodes_mut().retain(|n| {
                        !(n.name().value() == "ap-group"
                            && n.get(0).and_then(|v| v.as_string()) == Some(segs[3].as_str()))
                    });
                    if children.nodes().len() == before {
                        return Err(format!("ap-group '{}' not found", segs[3]));
                    }
                    return Ok(());
                }
                return Err("usage: delete ap <name> ap-group [<group>]".into());
            }
            if segs.len() != 3 {
                return Err("usage: delete ap <name> <property>".into());
            }
            remove_kdl_property(ap, &segs[2])
        }
        other => Err(format!("unknown config root '{other}'")),
    }
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn delete_config_path(text: &str, path: &str) -> Result<String, String> {
    let mut doc: KdlDocument = text.parse().map_err(|e| format!("candidate parse: {e}"))?;
    let segs = parse_kdl_path(path)?;
    delete_kdl_path_inner(&mut doc, &segs)?;
    normalize_node_children(&mut doc);
    Ok(doc.to_string())
}


fn quote_set_token(s: &str) -> String {
    if s.is_empty()
        || s.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'' || c == '|')
    {
        let mut out = String::from("\"");
        for c in s.chars() {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
        out
    } else {
        s.to_string()
    }
}

fn kdl_value_set_repr(v: &KdlValue) -> String {
    match v {
        KdlValue::String(s) => quote_set_token(s),
        KdlValue::Bool(b) => if *b { "enable".into() } else { "disable".into() },
        KdlValue::Integer(i) => i.to_string(),
        KdlValue::Null => "null".to_string(),
        other @ KdlValue::Float(_) => other.to_string(),
    }
}

fn set_command_line(path: &[String], value: &str) -> String {
    let path: Vec<String> = path.iter().map(|p| quote_set_token(p)).collect();
    format!("set {} {}\n", path.join(" "), value)
}

fn emit_set_leaf(out: &mut String, parent: &[String], node: &KdlNode) -> Result<(), String> {
    let mut path = parent.to_vec();
    path.push(node.name().value().to_string());
    let mut args = Vec::new();
    let mut idx = 0usize;
    while let Some(v) = node.get(idx) {
        args.push(kdl_value_set_repr(v));
        idx += 1;
    }
    if args.is_empty() {
        if let Some(children) = node.children() {
            for child in children.nodes() {
                emit_set_leaf(out, &path, child)?;
            }
            return Ok(());
        }
        return Err(format!("node '{}' has no value for display set", node.name().value()));
    }
    if node.name().value() == "uci" && args.len() >= 2 {
        path.push(args[0].trim_matches('"').to_string());
        out.push_str(&set_command_line(&path, &args[1..].join(" ")));
    } else {
        out.push_str(&set_command_line(&path, &args.join(" ")));
    }
    Ok(())
}

/// Top-level KDL container holding nodes of a named configuration section.
fn section_container(root: &str) -> Option<&'static str> {
    match root {
        "vlan" => Some("vlans"),
        "ssid-profile" => Some("ssid-profiles"),
        "radio-profile" => Some("radio-profiles"),
        "ap-group" => Some("ap-groups"),
        "ui-user" => Some("ui-users"),
        "api-key" => Some("api-keys"),
        "area" => Some("areas"),
        "mdns-device" => Some("mdns-devices"),
        _ => None,
    }
}

/// Recursively keep only the child nodes matching a KDL path tail. A token
/// matches a child node name, or the node's identifying argument (for
/// example `radio "5g"` is selected with `radio 5g`). The matched node keeps
/// its original formatting and comments.
fn filter_node_tokens(node: &KdlNode, tokens: &[String]) -> Option<KdlNode> {
    if tokens.is_empty() {
        return Some(node.clone());
    }
    let children = node.children()?;
    let first = tokens[0].as_str();
    let mut selected_children = KdlDocument::new();
    let mut matched = false;
    for child in children.nodes() {
        let child_ident = kdl_node_ident(child);
        if child.name().value() == first {
            matched = true;
            let mut rest = &tokens[1..];
            if !rest.is_empty() && child_ident.as_deref() == Some(rest[0].as_str()) {
                rest = &rest[1..];
            }
            if let Some(selected) = filter_node_tokens(child, rest) {
                selected_children.nodes_mut().push(selected);
            }
        } else if child_ident.as_deref() == Some(first) {
            matched = true;
            if let Some(selected) = filter_node_tokens(child, &tokens[1..]) {
                selected_children.nodes_mut().push(selected);
            }
        }
    }
    if !matched || selected_children.nodes().is_empty() {
        return None;
    }
    let mut out = node.clone();
    out.set_children(selected_children);
    Some(out)
}

/// Return a sub-configuration of `text`: one top-level section (canonical
/// singular root name such as `vlan`, `ssid-profile` or `ap`), optionally
/// narrowed by an item name and/or a nested node path. Returns an error when
/// nothing matches so the CLI can report an unknown section/item.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn render_config_section(text: &str, root: &str, tokens: &[String]) -> Result<String, String> {
    let doc: KdlDocument = text.parse().map_err(|e| format!("config parse: {e}"))?;
    let container = section_container(root);
    let mut out = KdlDocument::new();
    for node in doc.nodes() {
        let node_name = node.name().value();
        if node_name == root {
            // Repeated root nodes (site, ap, syslog) and legacy flattened
            // section nodes (vlan, ssid-profile, ...).
            let ident = kdl_node_ident(node);
            if tokens.is_empty() {
                out.nodes_mut().push(node.clone());
                continue;
            }
            if let Some(name) = &ident {
                if name == &tokens[0] {
                    if let Some(selected) = filter_node_tokens(node, &tokens[1..]) {
                        out.nodes_mut().push(selected);
                    }
                }
            } else if let Some(selected) = filter_node_tokens(node, tokens) {
                out.nodes_mut().push(selected);
            }
        } else if let Some(container_name) = container {
            if node_name == container_name {
                let Some(children) = node.children() else { continue };
                if tokens.is_empty() {
                    out.nodes_mut().push(node.clone());
                    continue;
                }
                // Allow the singular child name to be repeated in the path
                // (`vlans vlan vlan100` as well as `vlan vlan100`).
                let tail = if tokens[0] == root { &tokens[1..] } else { tokens };
                if tail.is_empty() {
                    out.nodes_mut().push(node.clone());
                    continue;
                }
                let mut selected_children = KdlDocument::new();
                for child in children.nodes() {
                    if child.name().value() != root {
                        continue;
                    }
                    if kdl_node_ident(child).as_deref() == Some(tail[0].as_str()) {
                        if let Some(selected) = filter_node_tokens(child, &tail[1..]) {
                            selected_children.nodes_mut().push(selected);
                        }
                    }
                }
                if !selected_children.nodes().is_empty() {
                    let mut selected_node = node.clone();
                    selected_node.set_children(selected_children);
                    out.nodes_mut().push(selected_node);
                }
            }
        }
    }
    if out.nodes().is_empty() {
        let what = if tokens.is_empty() {
            root.to_string()
        } else {
            format!("{root} {}", tokens.join(" "))
        };
        return Err(format!("configuration section '{what}' not found"));
    }
    Ok(out.to_string())
}

/// Render a KDL configuration document as CLI `set` statements.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn render_set_commands(text: &str) -> Result<String, String> {
    let doc: KdlDocument = text.parse().map_err(|e| format!("config parse: {e}"))?;
    let mut out = String::new();
    for node in doc.nodes() {
        match node.name().value() {
            "site" => {
                if let Some(name) = kdl_node_ident(node) {
                    out.push_str(&set_command_line(
                        &["site".to_string(), "name".to_string()],
                        &quote_set_token(&name),
                    ));
                }
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        emit_set_leaf(&mut out, &["site".to_string()], child)?;
                    }
                }
            }
            "client-role" => {
                let Some(ident) = kdl_node_ident(node) else { continue };
                let base = vec!["client-role".to_string(), ident.clone()];
                if let Some(cs) = node.children() {
                    for c in cs.nodes() {
                        match c.name().value() {
                            "base-acl" | "vlan" => emit_set_leaf(&mut out, &base, c)?,
                            "acl" => {
                                if let Some(ac) = c.children() {
                                    for rn in ac.nodes() {
                                        if rn.name().value() != "rule" { continue; }
                                        let Some(rule_ident) = kdl_node_ident(rn) else { continue };
                                        let parent = vec!["client-role".to_string(), ident.clone(), "acl".into(), "rule".into(), rule_ident];
                                        if let Some(rc) = rn.children() {
                                            for f in rc.nodes() {
                                                emit_set_leaf(&mut out, &parent, f)?;
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            "blacklist" => {
                let Some(ident) = kdl_node_ident(node) else { continue };
                let reason = node.children().and_then(|cs| {
                    cs.nodes().iter().find(|n| n.name().value() == "reason")
                        .and_then(|n| n.get(0))
                        .map(kdl_value_set_repr)
                });
                if let Some(reason) = reason {
                    out.push_str(&set_command_line(
                        &["blacklist".to_string(), ident, "reason".to_string()],
                        &reason,
                    ));
                } else {
                    out.push_str(&format!(
                        "set blacklist {}\n",
                        quote_set_token(&ident),
                    ));
                }
            }
            "syslog" => {
                if let Some(cs) = node.children() {
                    for c in cs.nodes() { emit_set_leaf(&mut out, &["syslog".to_string()], c)?; }
                }
            }
            "ui-users" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() != "ui-user" { continue; }
                        let Some(ident) = kdl_node_ident(child) else { continue };
                        let parent = vec!["ui-user".to_string(), ident];
                        if let Some(cs) = child.children() {
                            for c in cs.nodes() { emit_set_leaf(&mut out, &parent, c)?; }
                        }
                    }
                }
            }
            "api-keys" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() != "api-key" { continue; }
                        let Some(ident) = kdl_node_ident(child) else { continue };
                        let parent = vec!["api-key".to_string(), ident];
                        if let Some(cs) = child.children() {
                            for c in cs.nodes() { emit_set_leaf(&mut out, &parent, c)?; }
                        }
                    }
                }
            }
            "ssid-profiles" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() != "ssid-profile" {
                            continue;
                        }
                        let Some(ident) = kdl_node_ident(child) else { continue };
                        let parent = vec!["ssid-profile".to_string(), ident];
                        if let Some(cs) = child.children() {
                            for c in cs.nodes() {
                                if c.name().value() == "private-psk" {
                                    let Some(ppsk_ident) = kdl_node_ident(c) else { continue };
                                    let ppsk_parent = vec![
                                        "ssid-profile".to_string(),
                                        parent[1].clone(),
                                        "private-psk".into(),
                                        ppsk_ident,
                                    ];
                                    if let Some(pc) = c.children() {
                                        for f in pc.nodes() {
                                            emit_set_leaf(&mut out, &ppsk_parent, f)?;
                                        }
                                    }
                                } else {
                                    emit_set_leaf(&mut out, &parent, c)?;
                                }
                            }
                        }
                    }
                }
            }
            "radio-profiles" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() != "radio-profile" {
                            continue;
                        }
                        let Some(ident) = kdl_node_ident(child) else { continue };
                        let parent = vec!["radio-profile".to_string(), ident];
                        if let Some(cs) = child.children() {
                            for c in cs.nodes() {
                                emit_set_leaf(&mut out, &parent, c)?;
                            }
                        }
                    }
                }
            }
            "vlans" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() != "vlan" {
                            continue;
                        }
                        let Some(ident) = kdl_node_ident(child) else { continue };
                        let parent = vec!["vlan".to_string(), ident];
                        if let Some(cs) = child.children() {
                            for c in cs.nodes() {
                                emit_set_leaf(&mut out, &parent, c)?;
                            }
                        }
                    }
                }
            }
            "ap-groups" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() != "ap-group" {
                            continue;
                        }
                        let Some(ident) = kdl_node_ident(child) else { continue };
                        let parent = vec!["ap-group".to_string(), ident];
                        if let Some(cs) = child.children() {
                            for c in cs.nodes() {
                                if c.name().value() == "radio" {
                                    let band = c
                                        .get(0)
                                        .map(kdl_value_set_repr)
                                        .unwrap_or_default();
                                    let mut rparent = parent.clone();
                                    rparent.push("radio".into());
                                    rparent.push(band.trim_matches('"').to_string());
                                    if let Some(rcs) = c.children() {
                                        for rc in rcs.nodes() {
                                            emit_set_leaf(&mut out, &rparent, rc)?;
                                        }
                                    }
                                } else {
                                    emit_set_leaf(&mut out, &parent, c)?;
                                }
                            }
                        }
                    }
                }
            }
            "ap" => {
                let Some(ident) = kdl_node_ident(node) else { continue };
                let parent = vec!["ap".to_string(), ident];
                if let Some(cs) = node.children() {
                    for c in cs.nodes() {
                        if c.name().value() == "radio" || c.name().value() == "bearing" {
                            let band = c.get(0).map(kdl_value_set_repr).unwrap_or_default();
                            let mut rparent = parent.clone();
                            rparent.push(c.name().value().into());
                            rparent.push(band.trim_matches('"').to_string());
                            if let Some(rcs) = c.children() {
                                for rc in rcs.nodes() {
                                    emit_set_leaf(&mut out, &rparent, rc)?;
                                }
                            }
                        } else {
                            emit_set_leaf(&mut out, &parent, c)?;
                        }
                    }
                }
            }
            "mdns-devices" => {
                if let Some(children) = node.children() {
                    for child in children.nodes() {
                        if child.name().value() != "mdns-device" { continue; }
                        let Some(ident) = kdl_node_ident(child) else { continue };
                        let parent = vec!["mdns-device".to_string(), ident];
                        if let Some(cs) = child.children() {
                            for c in cs.nodes() {
                                emit_set_leaf(&mut out, &parent, c)?;
                            }
                        }
                    }
                }
            }
            "ssid-profile" | "radio-profile" | "vlan" | "ap-group" | "ui-user" | "api-key" => {
                let root = node.name().value().to_string();
                let Some(ident) = kdl_node_ident(node) else { continue };
                let parent = vec![root, ident];
                if let Some(cs) = node.children() {
                    for c in cs.nodes() {
                        emit_set_leaf(&mut out, &parent, c)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

#[must_use] pub fn unified_diff(old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let old_len = old_lines.len();
    let new_len = new_lines.len();
    let mut lcs = vec![vec![0u32; new_len + 1]; old_len + 1];
    for old_idx in (0..old_len).rev() {
        for new_idx in (0..new_len).rev() {
            lcs[old_idx][new_idx] = if old_lines[old_idx] == new_lines[new_idx] {
                lcs[old_idx + 1][new_idx + 1] + 1
            } else {
                lcs[old_idx + 1][new_idx].max(lcs[old_idx][new_idx + 1])
            };
        }
    }
    #[derive(Clone, Copy)]
    enum Op<'a> {
        Eq(&'a str),
        Del(&'a str),
        Ins(&'a str),
    }
    let mut ops: Vec<Op> = Vec::new();
    let (mut old_idx, mut new_idx) = (0usize, 0usize);
    while old_idx < old_len && new_idx < new_len {
        if old_lines[old_idx] == new_lines[new_idx] {
            ops.push(Op::Eq(old_lines[old_idx]));
            old_idx += 1;
            new_idx += 1;
        } else if lcs[old_idx + 1][new_idx] >= lcs[old_idx][new_idx + 1] {
            ops.push(Op::Del(old_lines[old_idx]));
            old_idx += 1;
        } else {
            ops.push(Op::Ins(new_lines[new_idx]));
            new_idx += 1;
        }
    }
    while old_idx < old_len {
        ops.push(Op::Del(old_lines[old_idx]));
        old_idx += 1;
    }
    while new_idx < new_len {
        ops.push(Op::Ins(new_lines[new_idx]));
        new_idx += 1;
    }
    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, op)| !matches!(op, Op::Eq(_)))
        .map(|(old_idx, _)| old_idx)
        .collect();
    if changed.is_empty() {
        return String::new();
    }
    // Build hunks with 3 lines of context and emit only changed regions.
    let context = 3usize;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in changed {
        let start = idx.saturating_sub(context);
        let end = (idx + context + 1).min(ops.len());
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }
    let mut old_before = vec![0usize; ops.len() + 1];
    let mut new_before = vec![0usize; ops.len() + 1];
    for (op_idx, op) in ops.iter().enumerate() {
        old_before[op_idx + 1] = old_before[op_idx] + usize::from(!matches!(op, Op::Ins(_)));
        new_before[op_idx + 1] = new_before[op_idx] + usize::from(!matches!(op, Op::Del(_)));
    }
    let mut out = String::from("--- active\n+++ candidate\n");
    for (start, end) in ranges {
        let old_count = old_before[end] - old_before[start];
        let new_count = new_before[end] - new_before[start];
        let old_start = if old_count == 0 { old_before[start] } else { old_before[start] + 1 };
        let new_start = if new_count == 0 { new_before[start] } else { new_before[start] + 1 };
        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in &ops[start..end] {
            match op {
                Op::Eq(line) => {
                    out.push(' ');
                    out.push_str(line);
                    out.push('\n');
                }
                Op::Del(line) => {
                    out.push('-');
                    out.push_str(line);
                    out.push('\n');
                }
                Op::Ins(line) => {
                    out.push('+');
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
    }
    out
}

pub struct ConfigManager {
    pub store: Arc<StateStore>,
    pub fleet_path: PathBuf,
    pub git: GitConfig,
    candidate: Mutex<Option<String>>,
    last_applied: Mutex<Option<String>>,
    last_poll: Mutex<Instant>,
}

impl ConfigManager {
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn new(store: Arc<StateStore>, fleet_path: PathBuf, git: GitConfig) -> Self {
        Self {
            store,
            fleet_path,
            git,
            candidate: Mutex::new(None),
            last_applied: Mutex::new(None),
            last_poll: Mutex::new(Instant::now().checked_sub(Duration::from_secs(3600)).unwrap()),
        }
    }

    pub fn active_text(&self) -> Option<String> {
        self.store
            .get_update(&active_key(), now_ms())
            .and_then(|u| u.value.as_str().map(std::string::ToString::to_string))
    }

    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn candidate_text(&self) -> Option<String> {
        self.candidate.lock().unwrap().clone()
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn configure(&self) -> Result<String, String> {
        let active = self.active_text().ok_or("no active configuration")?;
        let mut c = self.candidate.lock().unwrap();
        if c.is_none() {
            *c = Some(active.clone());
        }
        Ok(c.clone().unwrap_or(active))
    }

    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn discard(&self) {
        *self.candidate.lock().unwrap() = None;
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn load_override(&self, text: &str) -> Result<(), String> {
        let _: KdlDocument = text.parse().map_err(|e| format!("load parse: {e}"))?;
        *self.candidate.lock().unwrap() = Some(text.to_string());
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn load_merge(&self, overlay: &str) -> Result<(), String> {
        let base = {
            let mut c = self.candidate.lock().unwrap();
            if c.is_none() {
                *c = self.active_text();
            }
            c.clone().ok_or("no active configuration and no candidate")?
        };
        let merged = merge_config_text(&base, overlay)?;
        let _ = parse_fleet_text(&merged)?;
        *self.candidate.lock().unwrap() = Some(merged);
        Ok(())
    }

    fn current_or_active_candidate(&self) -> Result<String, String> {
        let mut c = self.candidate.lock().unwrap();
        if c.is_none() {
            *c = self.active_text();
        }
        c.clone().ok_or_else(|| "no active configuration and no candidate".to_string())
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn set_path(&self, path: &str, raw_value: &str) -> Result<String, String> {
        let base = self.current_or_active_candidate()?;
        let updated = set_config_path(&base, path, raw_value)?;
        *self.candidate.lock().unwrap() = Some(updated.clone());
        Ok(updated)
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn delete_path(&self, path: &str) -> Result<String, String> {
        let base = self.current_or_active_candidate()?;
        let updated = delete_config_path(&base, path)?;
        *self.candidate.lock().unwrap() = Some(updated.clone());
        Ok(updated)
    }

    /// Pending diff: candidate vs active. No candidate simply means no
    /// pending changes — an empty diff, not an error (`show diff`, the UI
    /// commit review and the RF plan flow all read this state routinely).
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn compare(&self) -> Result<String, String> {
        let active = self.active_text().unwrap_or_default();
        let candidate = self
            .candidate_text()
            .or_else(|| self.active_text())
            .unwrap_or_default();
        Ok(unified_diff(&active, &candidate))
    }

    /// Pending diff with secret-bearing values redacted in-place for viewers.
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn compare_redacted(&self) -> Result<String, String> {
        let active = self.active_text();
        let candidate = self.candidate_text();
        Ok(compare_texts_redacted(active.as_deref(), candidate.as_deref()))
    }

    /// Apply an immediate blacklist add/remove to the active configuration
    /// and commit it, preserving any pending candidate edits. Used by the
    /// admin API and UI blacklist actions so the permanent blacklist lives
    /// in fleet.kdl rather than only in runtime state.
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn update_active_blacklist(
        &self,
        mac: &str,
        reason: Option<&str>,
        remove: bool,
        actor: &str,
    ) -> Result<(), String> {
        let active = self.active_text().ok_or("no active configuration")?;
        let edit = |text: &str| -> Result<String, String> {
            if remove {
                match delete_config_path(text, &format!("blacklist.{mac}")) {
                    Ok(t) => Ok(t),
                    Err(e) if e.contains("not found") => Ok(text.to_string()),
                    Err(e) => Err(e),
                }
            } else {
                set_config_path(text, &format!("blacklist.{mac}.reason"), reason.unwrap_or(""))
            }
        };
        let updated = edit(&active)?;
        let _ = parse_fleet_text(&updated)?;
        let pending = self.candidate_text();
        let pending_updated = match &pending {
            Some(cand) => Some(edit(cand)?),
            None => None,
        };
        self.commit_with_deadline(&updated, actor, Some("blacklist update"), None)?;
        if let Some(cand) = pending_updated {
            *self.candidate.lock().unwrap() = Some(cand);
        }
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn check_candidate(&self) -> Result<FleetConfig, String> {
        let candidate = self.candidate_text().ok_or_else(|| {
            "nothing to commit: no candidate configuration (start one with 'wavetail configure', then make changes)".to_string()
        })?;
        parse_fleet_text(&candidate)
    }

    /// Non-fatal warnings for the candidate configuration, such as a managed
    /// DHCP pool too small for the current controller count.
    pub fn candidate_warnings(&self) -> Vec<String> {
        let Ok(fleet) = self.check_candidate() else { return Vec::new(); };
        let controllers: Vec<String> = self.store.get(
            &StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            now_ms(),
        ).and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
        let mut warnings = crate::managed_dhcp::fleet_warnings(&fleet, controllers.len().max(1));
        warnings.extend(crate::fleet::mtu_warnings(&fleet));
        warnings
    }

    fn write_file_atomic(path: &Path, text: &str) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
            }
        }
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("fleet.kdl");
        let tmp = loop {
            let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = path.with_file_name(format!(".{name}.tmp.{}.{n}", std::process::id()));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&candidate)
            {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(text.as_bytes()).and_then(|()| f.sync_all()) {
                        let _ = fs::remove_file(&candidate);
                        return Err(format!("write {}: {e}", candidate.display()));
                    }
                    break candidate;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1024 => continue,
                Err(e) => return Err(format!("create {}: {e}", candidate.display())),
            }
        };
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("rename {}: {e}", path.display()));
        }
        Ok(())
    }

    fn render_files(&self, text: &str) -> Result<(), String> {
        if !self.fleet_path.as_os_str().is_empty() {
            Self::write_file_atomic(&self.fleet_path, text)?;
        }
        if let Some(dir) = &self.git.dir {
            self.ensure_git_repo()?;
            let repo_file = dir.join("fleet.kdl");
            if repo_file != self.fleet_path {
                Self::write_file_atomic(&repo_file, text)?;
            }
        }
        Ok(())
    }

    fn ensure_git_repo(&self) -> Result<(), String> {
        let Some(dir) = &self.git.dir else {
            return Ok(());
        };
        fs::create_dir_all(dir).map_err(|e| format!("git dir {}: {e}", dir.display()))?;
        if !dir.join(".git").exists() {
            run_git(dir, &["init", "-q"])?;
            run_git(dir, &["symbolic-ref", "HEAD", &format!("refs/heads/{}", self.git.branch)])?;
            run_git(dir, &["config", "user.name", "wavetail"])?;
            run_git(dir, &["config", "user.email", "wavetail@localhost"])?;
        }
        Ok(())
    }

    fn git_commit(&self, text: &str, message: &str) -> Result<bool, String> {
        let Some(dir) = &self.git.dir else {
            return Ok(false);
        };
        self.ensure_git_repo()?;
        self.render_files(text)?;
        run_git(dir, &["add", "--", "fleet.kdl"])?;
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["diff", "--cached", "--quiet"])
            .status()
            .map_err(|e| format!("git diff: {e}"))?;
        if status.success() {
            return Ok(false);
        }
        run_git(dir, &["commit", "-q", "-m", message])?;
        Ok(true)
    }

    fn git_push(&self) -> Result<(), String> {
        let Some(dir) = &self.git.dir else {
            return Err("no git_dir configured".into());
        };
        let Some(remote) = &self.git.remote else {
            return Err("no git_remote configured".into());
        };
        run_git(dir, &["push", remote, &format!("HEAD:{}", self.git.branch)])?;
        Ok(())
    }

    fn commit_message(&self, kind: &str, actor: &str, comment: Option<&str>) -> String {
        let mut msg = format!("{kind} by {actor} on {}", self.store.controller_id());
        if let Some(c) = comment {
            if !c.is_empty() {
                msg.push_str(": ");
                msg.push_str(c);
            }
        }
        msg
    }

    /// Apply the active config text to derived state + files. Used for local
    /// commits and for changes received from a peer.
    fn apply_active_text(&self, text: &str) -> Result<usize, String> {
        let fleet = parse_fleet_text(text)?;
        self.render_files(text)?;
        let n = fleet::apply_fleet(&fleet, &self.store)?;
        *self.last_applied.lock().unwrap() = Some(text.to_string());
        Ok(n)
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn commit_with_deadline(
        &self,
        text: &str,
        actor: &str,
        comment: Option<&str>,
        confirmed_deadline_ms: Option<u64>,
    ) -> Result<CommitOutcome, String> {
        let _ = parse_fleet_text(text)?;
        let previous = self.active_text();
        if confirmed_deadline_ms.is_some() && previous.is_none() {
            return Err("commit confirmed requires a previous active configuration".into());
        }
        let mut outcome = CommitOutcome { committed: false, pushed: false, warning: None };
        if self.git.dir.is_some() {
            let msg = self.commit_message("commit", actor, comment);
            let committed = self.git_commit(text, &msg)?;
            outcome.committed = committed;
            if self.git.mode == GitMode::Upstream && self.git.remote.is_some() {
                if let Err(e) = self.git_push() {
                    if committed {
                        if let Some(dir) = &self.git.dir {
                            let _ = run_git(dir, &["reset", "--hard", "HEAD~1"]);
                        }
                    }
                    return Err(format!("upstream push failed: {e}"));
                }
                outcome.pushed = true;
            } else if self.git.remote.is_some() && self.git.push {
                match self.git_push() {
                    Ok(()) => outcome.pushed = true,
                    Err(e) => outcome.warning = Some(format!("git push failed: {e}")),
                }
            }
        }
        self.apply_active_text(text)?;
        self.store.set_local(active_key(), serde_json::json!(text), None);
        *self.candidate.lock().unwrap() = None;
        if let Some(deadline_ms) = confirmed_deadline_ms {
            let prev = previous.unwrap_or_default();
            let value = serde_json::to_value(ConfirmedRollback { deadline_ms, previous: prev })
                .map_err(|e| e.to_string())?;
            self.store.set_local(confirmed_key(), value, None);
        } else {
            self.store.set_local(confirmed_key(), serde_json::Value::Null, None);
        }
        Ok(outcome)
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn commit(
        &self,
        actor: &str,
        comment: Option<&str>,
        confirmed_minutes: Option<u64>,
    ) -> Result<CommitOutcome, String> {
        let candidate = self.candidate_text().ok_or_else(|| {
            "nothing to commit: no candidate configuration (start one with 'wavetail configure', then make changes)".to_string()
        })?;
        let deadline = confirmed_minutes.map(|m| now_ms().saturating_add(m.saturating_mul(60_000)));
        self.commit_with_deadline(&candidate, actor, comment, deadline)
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn confirm(&self) -> Result<(), String> {
        self.store.set_local(confirmed_key(), serde_json::Value::Null, None);
        Ok(())
    }

    fn confirmed(&self) -> Option<ConfirmedRollback> {
        let v = self.store.get(&confirmed_key(), now_ms())?;
        if v.is_null() {
            return None;
        }
        match serde_json::from_value(v) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("config: invalid commit_confirmed state: {e}");
                None
            }
        }
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn rollback(&self, n: usize) -> Result<String, String> {
        if n == 0 {
            let active = self.active_text().ok_or("no active configuration")?;
            *self.candidate.lock().unwrap() = Some(active.clone());
            return Ok(active);
        }
        let Some(dir) = &self.git.dir else {
            return Err("rollback requires git_dir configured".into());
        };
        let spec = format!("HEAD~{n}:fleet.kdl");
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["show", &spec])
            .output()
            .map_err(|e| format!("git show: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "rollback {n}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let _ = parse_fleet_text(&text)?;
        *self.candidate.lock().unwrap() = Some(text.clone());
        Ok(text)
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn git_log(&self) -> Result<String, String> {
        let Some(dir) = &self.git.dir else {
            return Err("no git_dir configured".into());
        };
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["log", "--format=%h %s", "--", "fleet.kdl"])
            .output()
            .map_err(|e| format!("git log: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn git_status(&self) -> Result<String, String> {
        let Some(dir) = &self.git.dir else {
            return Err("no git_dir configured".into());
        };
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["status", "--short", "--branch"])
            .output()
            .map_err(|e| format!("git status: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn git_history(&self) -> Result<String, String> {
        let Some(dir) = &self.git.dir else {
            return Err("no git_dir configured".into());
        };
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["log", "-p", "--", "fleet.kdl"])
            .output()
            .map_err(|e| format!("git history: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn git_push_explicit(&self) -> Result<(), String> {
        self.git_push()
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn poll_upstream(&self) -> Result<Option<String>, String> {
        if self.git.mode != GitMode::Upstream {
            return Err("not in upstream git mode".into());
        }
        let Some(dir) = &self.git.dir else {
            return Err("upstream git mode requires git_dir".into());
        };
        let Some(remote) = &self.git.remote else {
            return Err("upstream git mode requires git_remote".into());
        };
        self.ensure_git_repo()?;
        run_git(dir, &["fetch", "-q", remote, &self.git.branch])?;
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["show", "FETCH_HEAD:fleet.kdl"])
            .output()
            .map_err(|e| format!("git show FETCH_HEAD: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "upstream has no fleet.kdl: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        if self.active_text().as_deref() == Some(text.as_str()) {
            return Ok(None);
        }
        let _ = parse_fleet_text(&text)?;
        run_git(dir, &["checkout", "-q", "-B", &self.git.branch, "FETCH_HEAD"])?;
        self.store.set_local(active_key(), serde_json::json!(text), None);
        self.apply_active_text(&text)?;
        Ok(Some(text))
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn startup(&self) -> Result<Option<String>, String> {
        if let Some(text) = self.active_text() {
            self.apply_active_text(&text)?;
            return Ok(Some(text));
        }
        if !self.fleet_path.as_os_str().is_empty() && self.fleet_path.exists() {
            let text = fs::read_to_string(&self.fleet_path)
                .map_err(|e| format!("read {}: {e}", self.fleet_path.display()))?;
            let _ = parse_fleet_text(&text)?;
            self.commit_with_deadline(&text, "bootstrap", Some("bootstrap from fleet.kdl"), None)?;
            return Ok(Some(text));
        }
        Ok(None)
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn reload_from_file(&self, actor: &str) -> Result<CommitOutcome, String> {
        let text = fs::read_to_string(&self.fleet_path)
            .map_err(|e| format!("read {}: {e}", self.fleet_path.display()))?;
        let _ = parse_fleet_text(&text)?;
        if self.active_text().as_deref() == Some(text.as_str()) {
            self.apply_active_text(&text)?;
            return Ok(CommitOutcome { committed: false, pushed: false, warning: None });
        }
        self.commit_with_deadline(&text, actor, Some("reload from fleet.kdl"), None)
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn tick(&self) -> Result<TickResult, String> {
        let mut res = TickResult::default();
        if let Some(update) = self.store.get_update(&active_key(), now_ms()) {
            if let Some(text) = update.value.as_str() {
                let changed = self.last_applied.lock().unwrap().as_deref() != Some(text);
                if changed {
                    if self.git.dir.is_some() {
                        let msg = self.commit_message(
                            "apply active",
                            &update.version.controller_id,
                            Some("synced from peer"),
                        );
                        if let Err(e) = self.git_commit(text, &msg) {
                            eprintln!("config: git commit failed: {e}");
                        }
                    }
                    self.apply_active_text(text)?;
                    res.active_changed = true;
                }
            }
        }
        if let Some(conf) = self.confirmed() {
            if now_ms() >= conf.deadline_ms {
                let _ = parse_fleet_text(&conf.previous)?;
                if self.git.dir.is_some() {
                    let msg = self.commit_message("rollback", "commit-confirmed", Some("timer expired"));
                    if let Err(e) = self.git_commit(&conf.previous, &msg) {
                        eprintln!("config: rollback git commit failed: {e}");
                    }
                }
                self.store.set_local(active_key(), serde_json::json!(conf.previous), None);
                self.apply_active_text(&conf.previous)?;
                self.store.set_local(confirmed_key(), serde_json::Value::Null, None);
                res.rolled_back = true;
                res.active_changed = true;
            }
        }
        if self.git.mode == GitMode::Upstream && self.git.remote.is_some() {
            let due = {
                let mut last = self.last_poll.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if last.elapsed() >= Duration::from_secs(self.git.poll_s.max(1)) {
                    *last = Instant::now();
                    true
                } else {
                    false
                }
            };
            if due {
                match self.poll_upstream() {
                    Ok(Some(_)) => {
                        res.upstream_changed = true;
                        res.active_changed = true;
                    }
                    Ok(None) => {}
                    Err(e) => eprintln!("config: upstream poll failed: {e}"),
                }
            }
        }
        Ok(res)
    }
}

fn run_git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| format!("git {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

const REDACTED_CONFIG_FIELDS: &[&str] = &["key", "key-hash", "radius-secret", "password-hash"];

#[derive(Clone, Debug)]
enum RedactTokenKind {
    Word(String),
    Str(String),
    Punct(char),
    Sep,
}

#[derive(Clone, Debug)]
struct RedactToken {
    kind: RedactTokenKind,
    start: usize,
    end: usize,
}

fn decode_kdl_string(raw: &str) -> String {
    let mut s = raw;
    let hashes = s.bytes().take_while(|&b| b == b'#').count();
    if hashes > 0 {
        s = &s[hashes..];
        if s.len() >= hashes && s.as_bytes()[s.len() - hashes..].iter().all(|&b| b == b'#') {
            s = &s[..s.len() - hashes];
        }
    }
    if s.starts_with("\"\"\"") && s.ends_with("\"\"\"") && s.len() >= 6 {
        s = &s[3..s.len() - 3];
    } else if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        s = &s[1..s.len() - 1];
    }
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(n) = chars.next() {
                match n {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => out.push(other),
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn scan_kdl_string(bytes: &[u8], start: usize, end: usize) -> usize {
    let mut i = start;
    let hashes = bytes[start..end].iter().take_while(|&&b| b == b'#').count();
    i += hashes;
    if i >= end || bytes[i] != b'"' {
        return (start + 1).min(end);
    }
    let triple = i + 3 <= end && &bytes[i..i + 3] == b"\"\"\"";
    let quote_len = if triple { 3 } else { 1 };
    i += quote_len;
    while i < end {
        if hashes == 0 && bytes[i] == b'\\' {
            i = (i + 2).min(end);
            continue;
        }
        if hashes > 0 {
            let close = if triple { b"\"\"\"".as_slice() } else { b"\"".as_slice() };
            if i + close.len() + hashes <= end
                && &bytes[i..i + close.len()] == close
                && bytes[i + close.len()..i + close.len() + hashes].iter().all(|&b| b == b'#')
            {
                return i + close.len() + hashes;
            }
            i += 1;
        } else if triple {
            if i + 3 <= end && &bytes[i..i + 3] == b"\"\"\"" {
                return i + 3;
            }
            i += 1;
        } else if bytes[i] == b'"' {
            return i + 1;
        } else {
            i += 1;
        }
    }
    end
}

fn is_sensitive_token(kind: &RedactTokenKind) -> bool {
    match kind {
        RedactTokenKind::Word(w) => REDACTED_CONFIG_FIELDS.contains(&w.as_str()),
        RedactTokenKind::Str(raw) => REDACTED_CONFIG_FIELDS.contains(&decode_kdl_string(raw).as_str()),
        _ => false,
    }
}

fn collect_token_redactions(tokens: &[RedactToken], spans: &mut Vec<(usize, usize)>) {
    for (i, tok) in tokens.iter().enumerate() {
        if !is_sensitive_token(&tok.kind) {
            continue;
        }
        let mut j = i + 1;
        if matches!(tokens.get(j).map(|t| &t.kind), Some(RedactTokenKind::Punct('='))) {
            j += 1;
        }
        while matches!(tokens.get(j).map(|t| &t.kind), Some(RedactTokenKind::Punct('('))) {
            let mut depth = 0usize;
            while let Some(t) = tokens.get(j) {
                match t.kind {
                    RedactTokenKind::Punct('(') => depth += 1,
                    RedactTokenKind::Punct(')') => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            j += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
        }
        if let Some(val) = tokens.get(j) {
            if matches!(val.kind, RedactTokenKind::Word(_) | RedactTokenKind::Str(_)) {
                spans.push((val.start, val.end));
            }
        }
    }
}

fn lex_redaction_region(bytes: &[u8], start: usize, end: usize, tokens: &mut Vec<RedactToken>, spans: &mut Vec<(usize, usize)>, comments: bool) {
    let mut i = start;
    while i < end {
        let b = bytes[i];
        if b == b'\n' || b == b'\r' || b == b';' {
            tokens.push(RedactToken { kind: RedactTokenKind::Sep, start: i, end: i + 1 });
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if comments && i + 1 < end && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            let cstart = i + 2;
            let mut j = cstart;
            while j < end && bytes[j] != b'\n' && bytes[j] != b'\r' {
                j += 1;
            }
            let mut inner = Vec::new();
            lex_redaction_region(bytes, cstart, j, &mut inner, spans, false);
            collect_token_redactions(&inner, spans);
            i = j;
            continue;
        }
        if comments && i + 1 < end && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let cstart = i + 2;
            let mut j = cstart;
            let mut depth = 1usize;
            while j + 1 < end {
                if bytes[j] == b'/' && bytes[j + 1] == b'*' {
                    depth += 1;
                    j += 2;
                } else if bytes[j] == b'*' && bytes[j + 1] == b'/' {
                    depth -= 1;
                    j += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            let cend = if depth == 0 { j - 2 } else { j };
            let mut inner = Vec::new();
            lex_redaction_region(bytes, cstart, cend, &mut inner, spans, false);
            collect_token_redactions(&inner, spans);
            i = j;
            continue;
        }
        if comments && i + 1 < end && bytes[i] == b'/' && bytes[i + 1] == b'-' {
            i += 2;
            continue;
        }
        let hashes = bytes[i..end].iter().take_while(|&&b| b == b'#').count();
        if b == b'"' || (hashes > 0 && i + hashes < end && bytes[i + hashes] == b'"') {
            let j = scan_kdl_string(bytes, i, end);
            let raw = String::from_utf8_lossy(&bytes[i..j]).to_string();
            tokens.push(RedactToken { kind: RedactTokenKind::Str(raw), start: i, end: j });
            i = j;
            continue;
        }
        if b"{}[]()=".contains(&b) {
            tokens.push(RedactToken { kind: RedactTokenKind::Punct(b as char), start: i, end: i + 1 });
            i += 1;
            continue;
        }
        let wstart = i;
        while i < end {
            let c = bytes[i];
            if c.is_ascii_whitespace() || b"{}[]();=\"#".contains(&c) {
                break;
            }
            if comments && i + 1 < end && (c == b'/' && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*' || bytes[i + 1] == b'-')) {
                break;
            }
            i += 1;
        }
        if i == wstart {
            i += 1;
        } else {
            let raw = String::from_utf8_lossy(&bytes[wstart..i]).to_string();
            tokens.push(RedactToken { kind: RedactTokenKind::Word(raw), start: wstart, end: i });
        }
    }
}

fn collect_redaction_spans(doc: &KdlDocument, spans: &mut Vec<(usize, usize)>) {
    for node in doc.nodes() {
        let node_sensitive = REDACTED_CONFIG_FIELDS.contains(&node.name().value());
        for entry in node.entries() {
            let property_sensitive = entry
                .name()
                .is_some_and(|n| REDACTED_CONFIG_FIELDS.contains(&n.value()));
            if node_sensitive || property_sensitive {
                let span = entry.span();
                let end = span.offset().saturating_add(span.len());
                let value_len = entry.format().map_or(0, |f| f.value_repr.len());
                if value_len > 0 && end >= value_len {
                    spans.push((end - value_len, end));
                }
            }
        }
        if let Some(children) = node.children() {
            collect_redaction_spans(children, spans);
        }
    }
}

/// Replace secret values in place, preserving the rest of the KDL text
/// (formatting, comments and node structure) byte-for-byte.
#[must_use] pub fn redact_config_text(text: &str) -> String {
    let Ok(doc) = text.parse::<KdlDocument>() else {
        return "// configuration unavailable\n".to_string();
    };
    let mut spans = Vec::new();
    collect_redaction_spans(&doc, &mut spans);
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    lex_redaction_region(bytes, 0, bytes.len(), &mut tokens, &mut spans, true);
    collect_token_redactions(&tokens, &mut spans);
    spans.sort_unstable();
    spans.dedup();
    let mut out = Vec::with_capacity(bytes.len());
    let mut pos = 0usize;
    for (start, end) in spans {
        if start < pos || end > bytes.len() || start >= end {
            continue;
        }
        out.extend_from_slice(&bytes[pos..start]);
        out.extend_from_slice(b"\"***\"");
        pos = end;
    }
    out.extend_from_slice(&bytes[pos..]);
    String::from_utf8(out).unwrap_or_else(|_| "// configuration unavailable\n".to_string())
}

/// Diff two configuration texts after text-preserving redaction of both sides.
pub fn compare_texts_redacted(active: Option<&str>, candidate: Option<&str>) -> String {
    let active_redacted = active.map(redact_config_text).unwrap_or_default();
    let candidate_redacted = candidate.map_or_else(|| active_redacted.clone(), redact_config_text);
    unified_diff(&active_redacted, &candidate_redacted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StateKey;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(1);

    const BASE: &str = r#"site "lab" {
}

ssid-profiles {
    ssid-profile "lab-psk" {
        ssid "lab-ssid"
        encryption "psk2"
        key "public-psk"
        tunnel-mode "vxlan"
    }
    ssid-profile "lab-eap" {
        ssid "eap-ssid"
        encryption "wpa2"
        tunnel-mode "vxlan"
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

ap "ap1" {
    ap-group "default"
}
"#;

    fn tempdir(tag: &str) -> PathBuf {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("wavetail-config-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn manager(tag: &str, with_git: bool) -> (Arc<ConfigManager>, PathBuf) {
        let dir = tempdir(tag);
        let fleet_path = dir.join("fleet.kdl");
        let git_dir = if with_git { Some(dir.join("git")) } else { None };
        let store = Arc::new(StateStore::new("controller0"));
        let mgr = Arc::new(ConfigManager::new(
            store,
            fleet_path,
            GitConfig { dir: git_dir, mode: GitMode::Local, remote: None, branch: "main".into(), push: false, poll_s: 60 },
        ));
        (mgr, dir)
    }

    fn seed_ap_info(store: &Arc<StateStore>) {
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[{"phy":"phy0","band":"2g"},{"phy":"phy1","band":"5g"}]}),
            None,
        );
    }

    #[test]
    fn radio_ssid_list_preserves_sibling_radio_children() {
        let with_rp = set_config_path(BASE, "ap.ap1.radio.2g.radio-profile", "rp2").unwrap();
        let with_ssid = set_config_path(&with_rp, "ap.ap1.radio.2g.ssid", "lab-ssid").unwrap();
        let with_second = set_config_path(&with_ssid, "ap.ap1.radio.2g.ssid", "other-ssid").unwrap();
        assert!(with_second.contains("radio-profile"), "{with_second}");
        assert!(with_second.contains("ssid"), "{with_second}");
        assert!(with_second.contains("other-ssid"), "{with_second}");
    }

    #[test]
    fn write_file_atomic_replaces_content_with_private_permissions() {
        let (_mgr, dir) = manager("atomic", false);
        let path = dir.join("fleet.kdl");
        ConfigManager::write_file_atomic(&path, "one").unwrap();
        ConfigManager::write_file_atomic(&path, "two").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "two");
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn validation_rejects_bad_references_and_duplicates() {
        let bad_ref = BASE.replace("ssid \"lab-psk\"", "ssid \"missing\"");
        assert!(parse_fleet_text(&bad_ref).unwrap_err().contains("unknown ssid-profile"));
        let dup = format!("{BASE}\nap \"ap1\" {{\n    mtu 9000\n}}\n");
        assert!(parse_fleet_text(&dup).unwrap_err().contains("duplicate AP"));
        let bad_mode = BASE.replace("tunnel-mode \"vxlan\"", "tunnel-mode \"wat\"");
        assert!(parse_fleet_text(&bad_mode).unwrap_err().contains("tunnel_mode"));
    }

    #[test]
    fn compare_without_candidate_is_empty_diff_not_an_error() {
        // No active config and no candidate: nothing pending anywhere.
        let (mgr, _dir) = manager("cmp-none", false);
        assert_eq!(mgr.compare().unwrap(), "", "no candidate must be an empty diff");

        // Active but no candidate: pending = none, diff between identical
        // texts is empty. Commit remains an error (nothing to commit).
        mgr.commit_with_deadline(BASE, "test", None, None).unwrap();
        assert!(mgr.candidate_text().is_none());
        assert_eq!(mgr.compare().unwrap(), "");

        let err = mgr.commit("test", None, None).unwrap_err();
        assert!(err.contains("nothing to commit") && err.contains("configure"), "{err}");
        let check = mgr.check_candidate().unwrap_err();
        assert!(check.contains("nothing to commit"), "{check}");

        // With a candidate: diff flows again.
        mgr.set_path("site.name", "renamed").unwrap();
        let diff = mgr.compare().unwrap();
        assert!(diff.contains("renamed"), "{diff}");
    }

    #[test]
    fn validation_enforces_controller_port_safety() {
        let base = |port: &str, tagging: &str| {
            format!(r#"site "lab" {{
}}
vlans {{
    vlan vlan105 {{
        vlan-id 105
        controller-port "{port}" {tagging}
    }}
}}
ssid-profiles {{
    ssid-profile "p" {{
        ssid "s"
        encryption "psk2"
        key "k"
        vlan 105
    }}
}}
ap-groups {{
    ap-group "default" {{
        country "NL"
        radio "5g" {{
            ssid "p"
        }}
    }}
}}
ap "test-ap" {{
    ap-group "default"
}}
"#)
        };
        parse_fleet_text(&base("eth1", "untagged")).unwrap();
        parse_fleet_text(&base("eth1", "tagged")).unwrap();
        for bad in ["eth0", "lo", "br100", "br-lan", "vxlan105", "split0", "eth1;rm", "averylonginterfacename"] {
            let err = parse_fleet_text(&base(bad, "untagged")).unwrap_err();
            assert!(err.contains("invalid controller-port"), "{bad}: {err}");
        }
        let conflict = r#"site "lab" {
}
vlans {
    vlan vlan105 {
        vlan-id 105
        controller-port "eth1" untagged
    }
    vlan vlan106 {
        vlan-id 106
        controller-port "eth1" untagged
    }
}
"#;
        let err = parse_fleet_text(conflict).unwrap_err();
        assert!(err.contains("already the untagged access port"), "{err}");
        let trunk = conflict.replace("untagged", "tagged");
        parse_fleet_text(&trunk).unwrap();
    }

    #[test]
    fn validation_enforces_routed_interface_policy() {
        let base = |site_ns: &str, ri_extra: &str, subnet4: &str, subnet6: &str| {
            format!(r#"site "lab" {{
    {site_ns}
}}
vlans {{
    vlan vlan100 {{
        vlan-id 100
        vni 5000
        routed-interface {{
            {subnet4}
            {subnet6}
            {ri_extra}
        }}
    }}
}}
ssid-profiles {{
    ssid-profile "p" {{
        ssid "s"
        encryption "psk2"
        key "k"
        vlan 100
        tunnel-mode vxlan
    }}
}}
ap-groups {{
    ap-group "g" {{
        country "NL"
        radio "5g" {{
            ssid "p"
        }}
    }}
}}
ap "ap1" {{
    ap-group "g"
}}
"#)
        };
        let ok = base("name-server \"10.0.0.53\"", "", "subnet-ipv4 \"10.0.100.0/24\"", "subnet-ipv6 \"2001:db8:100::/64\"");
        // IPv4 DHCP needs IPv4 NS; IPv6 RA needs IPv6 NS.
        let no_v6_ns = base("name-server \"10.0.0.53\"", "router-advertisements disable", "subnet-ipv4 \"10.0.100.0/24\"", "subnet-ipv6 \"2001:db8:100::/64\"");
        parse_fleet_text(&no_v6_ns).unwrap();
        assert!(parse_fleet_text(&ok).unwrap_err().contains("IPv6 name-server"));
        let dual_ns = base("name-server \"10.0.0.53\"\n    name-server \"2001:db8::53\"", "", "subnet-ipv4 \"10.0.100.0/24\"", "subnet-ipv6 \"2001:db8:100::/64\"");
        let fleet = parse_fleet_text(&dual_ns).unwrap();
        let ri = fleet.vlans["vlan100"].routed_interface.as_ref().unwrap();
        assert!(ri.dhcp_enabled() && ri.router_advertisements_enabled());
        let override_ns = base("name-server \"10.0.0.53\"", "name-server \"10.0.0.54\"\n            router-advertisements disable", "subnet-ipv4 \"10.0.100.0/24\"", "subnet-ipv6 \"2001:db8:100::/64\"");
        parse_fleet_text(&override_ns).unwrap();
        assert!(parse_fleet_text(&base("", "", "subnet-ipv4 \"10.0.100.0/24\"", "")).unwrap_err().contains("IPv4 name-server"));
        assert!(parse_fleet_text(&base("name-server \"10.0.0.53\"", "dhcp enable", "", "")).unwrap_err().contains("dhcp enable requires subnet-ipv4"));
        assert!(parse_fleet_text(&base("name-server \"10.0.0.53\"", "router-advertisements enable", "", "subnet-ipv6 \"2001:db8:100::/64\"")).unwrap_err().contains("IPv6 name-server"));
        assert!(parse_fleet_text(&base("name-server \"bad\"", "", "subnet-ipv4 \"10.0.100.0/24\"", "")).unwrap_err().contains("invalid name-server"));
        assert!(parse_fleet_text(&base("name-server \"10.0.0.53\"", "", "subnet-ipv4 \"not-a-subnet\"", "")).unwrap_err().contains("invalid subnet-ipv4"));
        // RFC 8925 option 108 is the IPv6-only-preferred DHCPv4 option: it
        // is valid on an IPv6-only routed interface as well as IPv6-mostly.
        let v6_only = base(
            "name-server \"10.0.0.53\"\n    name-server \"2001:db8::53\"",
            "ipv6-only-preferred 1800",
            "",
            "subnet-ipv6 \"2001:db8:100::/64\"",
        );
        let fleet = parse_fleet_text(&v6_only).unwrap();
        let ri = fleet.vlans["vlan100"].routed_interface.as_ref().unwrap();
        assert!(ri.dhcp_enabled());
        assert_eq!(ri.v6_only_preferred_seconds(), Some(1800));
        let v6_mostly = base(
            "name-server \"10.0.0.53\"\n    name-server \"2001:db8::53\"",
            "ipv6-only-preferred 1800",
            "subnet-ipv4 \"10.0.100.0/24\"",
            "subnet-ipv6 \"2001:db8:100::/64\"",
        );
        parse_fleet_text(&v6_mostly).unwrap();
        assert!(parse_fleet_text(&base("name-server \"10.0.0.53\"", "ipv6-only-preferred 1800", "subnet-ipv4 \"10.0.100.0/24\"", "")).unwrap_err().contains("ipv6-only-preferred requires subnet-ipv6"));
        assert!(parse_fleet_text(&base("name-server \"10.0.0.53\"", "dhcp disable\n            ipv6-only-preferred 1800", "", "subnet-ipv6 \"2001:db8:100::/64\"")).unwrap_err().contains("ipv6-only-preferred requires dhcp enable"));
        assert!(parse_fleet_text(&base("name-server \"10.0.0.53\"", "dhcp enable", "", "")).unwrap_err().contains("dhcp enable requires subnet-ipv4 or subnet-ipv6"));
        let relayed = base("name-server \"10.0.0.53\"", "dhcp-relay \"10.0.0.10\"", "subnet-ipv4 \"10.0.100.0/24\"", "");
        let fleet = parse_fleet_text(&relayed).unwrap();
        assert_eq!(fleet.vlans["vlan100"].routed_interface.as_ref().unwrap().dhcp_relay, vec!["10.0.0.10"]);
        assert!(parse_fleet_text(&base("name-server \"10.0.0.53\"", "dhcp-relay \"bad\"", "subnet-ipv4 \"10.0.100.0/24\"", "")).unwrap_err().contains("invalid dhcp-relay"));
        assert!(parse_fleet_text(&base("name-server \"10.0.0.53\"", "dhcp-relay \"10.0.0.10\"", "", "subnet-ipv6 \"2001:db8:100::/64\"")).unwrap_err().contains("dhcp-relay requires subnet-ipv4"));
        assert!(parse_fleet_text(&base("name-server \"10.0.0.53\"\n    name-server \"2001:db8::53\"", "dhcp-relay \"10.0.0.10\"\n            ipv6-only-preferred 1800", "subnet-ipv4 \"10.0.100.0/24\"", "subnet-ipv6 \"2001:db8:100::/64\"")).unwrap_err().contains("managed DHCP only"));
    }

    #[test]
    fn validation_requires_radius_profile_reference_to_exist() {
        let base = |rp: &str| format!(r#"site "lab" {{
}}
vlans {{
    vlan vlan100 {{
        vlan-id 100
        tunnel-mode "vxlan"
        vni 5000
    }}
}}
radius-profiles {{
    radius-profile "corp" {{
        server "127.0.0.1"
        port 2083
        secret "s"
        transport "radsec"
    }}
}}
ssid-profiles {{
    ssid-profile "dyn" {{
        ssid "dyn"
        encryption "wpa2-enterprise"
        key "k"
        radius-profile "{rp}"
        vlan 100
        dynamic-vlan enable
    }}
}}
ap-groups {{
    ap-group "default" {{
        country "NL"
        radio "5g" {{
            ssid "dyn"
        }}
    }}
}}
ap "test-ap" {{
    ap-group "default"
}}
"#);
        parse_fleet_text(&base("corp")).unwrap();
        let err = parse_fleet_text(&base("missing")).unwrap_err();
        assert!(err.contains("unknown radius-profile 'missing'"), "{err}");
    }

    #[test]
    fn validation_enforces_dynamic_vlan_policy() {
        let base = |enc: &str, radius: &str, vlan: &str, extra_vlan: &str| {
            format!(r#"site "lab" {{
}}
vlans {{
    vlan vlan100 {{
        vlan-id 100
        tunnel-mode "vxlan"
        vni 5000
    }}
    {extra_vlan}
}}
ssid-profiles {{
    ssid-profile "dyn" {{
        ssid "dyn"
        encryption "{enc}"
        key "k"
        {radius}
        {vlan}
        dynamic-vlan enable
    }}
}}
ap-groups {{
    ap-group "default" {{
        country "NL"
        radio "5g" {{
            ssid "dyn"
        }}
    }}
}}
ap "test-ap" {{
    ap-group "default"
}}
"#)
        };
        let radius = "radius-server \"10.0.0.44\"\n        radius-secret \"s\"";
        let ok = base("wpa2-enterprise", radius, "vlan 100", "");
        parse_fleet_text(&ok).unwrap();
        // PSK dynamic-vlan is allowed (no RADIUS requirement for PSK/SAE);
        // only non-enterprise/non-psk/sae modes are rejected.
        parse_fleet_text(&base("wpa2-psk", radius, "vlan 100", "")).unwrap();
        parse_fleet_text(&base("wpa3-sae", radius, "vlan 100", "")).unwrap();
        // Unknown cipher sets are rejected outright before the dynamic-vlan
        // policy check runs.
        let other = base("wpa1", radius, "vlan 100", "");
        let err = parse_fleet_text(&other).unwrap_err();
        assert!(err.contains("unknown encryption"), "{err}");
        // Enterprise dynamic-vlan still requires RADIUS server/secret.
        let noradius = base("wpa2-enterprise", "", "vlan 100", "");
        assert!(parse_fleet_text(&noradius).unwrap_err().contains("radius-server"));
        // Missing static fallback vlan.
        let novlan = base("wpa2-enterprise", radius, "", "");
        assert!(parse_fleet_text(&novlan).unwrap_err().contains("fallback vlan"));
        let fleet = parse_fleet_text(&ok).unwrap();
        assert_eq!(
            fleet::dynamic_vlan_allowlist(&fleet, &fleet.ssid_profiles["dyn"]),
            vec![100]
        );
    }

    #[test]
    fn validation_rejects_bad_vlan_and_multi_profile_config() {
        let multi = r#"site "lab" {
    name-server "10.0.0.53"
}

vlans {
    vlan vlan100 {
        vlan-id 100
        vni 5000
        routed-interface {
            subnet-ipv4 "10.0.100.0/24"
        }
    }
}

ssid-profiles {
    ssid-profile "p" {
        ssid "multi-ssid"
        encryption "psk2"
        key "public-psk"
        vlan 100
        tunnel-mode vxlan
    }
}

ap-groups {
    ap-group "g" {
        country "NL"
        radio "5g" {
            ssid "p"
        }
    }
}

ap "ap1" {
    ap-group "g"
}
"#;
        assert!(parse_fleet_text(multi).is_ok());

        let no_vni = multi.replace("        vni 5000\n", "");
        assert!(parse_fleet_text(&no_vni).unwrap_err().contains("define vni"));
        let zero_vni = multi.replace("vni 5000", "vni 0");
        assert!(parse_fleet_text(&zero_vni).unwrap_err().contains("out of range"));
        let bad_id = multi.replace("vlan-id 100", "vlan-id 4095");
        assert!(parse_fleet_text(&bad_id).unwrap_err().contains("out of range"));
        let unknown_vlan = multi.replace("        vlan 100", "        vlan 999");
        assert!(parse_fleet_text(&unknown_vlan).unwrap_err().contains("unknown vlan"));
        let bad_subnet = multi.replace("subnet-ipv4 \"10.0.100.0/24\"", "subnet-ipv4 \"not-a-subnet\"");
        assert!(parse_fleet_text(&bad_subnet).unwrap_err().contains("invalid subnet-ipv4"));
        let missing_vlan = multi.replace("        vlan 100\n", "");
        assert!(parse_fleet_text(&missing_vlan).is_ok());
        let multi_no_vlan = multi
            .replace("        vlan 100\n", "")
            .replace("ssid \"p\"", "ssid \"p\"\n            ssid \"p\"");
        assert!(parse_fleet_text(&multi_no_vlan).unwrap_err().contains("needs vlan"));
        let unknown_profile = multi.replace("ssid \"p\"", "ssid \"missing\"");
        assert!(parse_fleet_text(&unknown_profile)
            .unwrap_err()
            .contains("unknown ssid-profile"));
    }

    #[test]
    fn set_ui_user_password_hash_and_role_paths() {
        let text = set_config_path(BASE, "ui-user.admin.password-hash", "pbkdf2-sha256$100000$aa$bb").unwrap();
        let text = set_config_path(&text, "ui-user.admin.role", "redacted-viewer").unwrap();
        assert!(text.contains("ui-user") && text.contains("admin"), "{text}");
        assert!(text.contains("password-hash"), "{text}");
        let deleted = delete_config_path(&text, "ui-user.admin").unwrap();
        assert!(!deleted.contains("password-hash"), "{deleted}");
    }

    #[test]
    fn delete_syslog_node_and_property() {
        let text = "syslog {\n    enabled enable\n    host \"h\"\n    facility \"local0\"\n}\n";
        // Property delete keeps the node and the other keys.
        let no_host = delete_config_path(text, "syslog.host").unwrap();
        assert!(no_host.contains("syslog") && !no_host.contains("host "), "{no_host}");
        assert!(no_host.contains("facility"), "{no_host}");
        // Whole-node delete removes the root entirely.
        let gone = delete_config_path(text, "syslog").unwrap();
        assert!(!gone.contains("syslog"), "{gone}");
        // Deleting a missing node errors, not panics.
        assert!(delete_config_path("site \"s\" {\n}\n", "syslog").is_err());
    }

    #[test]
    fn set_delete_routed_interface_name_servers_and_enable_disable() {
        let base = r#"site "lab" {
}
vlans {
    vlan vlan100 {
        vlan-id 100
        vni 5000
    }
}
ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
        vlan 100
        tunnel-mode vxlan
    }
}
ap-groups {
    ap-group "g" {
        country "NL"
        radio "5g" {
            ssid "p"
        }
    }
}
ap "ap1" {
    ap-group "g"
}
"#;
        let text = set_config_path(base, "site.name-server", "10.0.0.53").unwrap();
        assert!(text.contains("name-server \"10.0.0.53\""), "{text}");
        let text = set_config_path(&text, "vlan.100.routed-interface.subnet-ipv4", "10.0.100.0/24").unwrap();
        let text = set_config_path(&text, "vlan.100.routed-interface.subnet-ipv6", "2001:db8:100::/64").unwrap();
        let text = set_config_path(&text, "vlan.100.routed-interface.dhcp", "disable").unwrap();
        let text = set_config_path(&text, "vlan.100.routed-interface.dhcp-relay", "10.0.0.10").unwrap();
        let text = set_config_path(&text, "vlan.100.routed-interface.name-server", "2001:db8::53").unwrap();
        let text = set_config_path(&text, "vlan.100.controller-port.eth1", "untagged").unwrap();
        assert!(text.contains("dhcp disable"), "{text}");
        assert!(!text.contains("#true") && !text.contains("#false"), "{text}");
        let fleet = parse_fleet_text(&text).unwrap();
        validate_fleet(&fleet).unwrap();
        assert_eq!(fleet.sites["lab"].name_servers, vec!["10.0.0.53"]);
        let ri = fleet.vlans["vlan100"].routed_interface.as_ref().unwrap();
        assert_eq!(ri.subnet_ipv4.as_deref(), Some("10.0.100.0/24"));
        assert_eq!(ri.dhcp, Some(false));
        assert_eq!(ri.dhcp_relay, vec!["10.0.0.10"]);
        assert_eq!(ri.name_servers.as_deref(), Some(&["2001:db8::53".to_string()][..]));
        assert_eq!(fleet.vlans["vlan100"].controller_ports[0].port, "eth1");
        assert!(!fleet.vlans["vlan100"].controller_ports[0].tagged);
        let deleted = delete_config_path(&text, "vlan.100.routed-interface.name-server.2001:db8::53").unwrap();
        assert!(!deleted.contains("2001:db8::53"), "{deleted}");
        let deleted = delete_config_path(&deleted, "vlan.100.controller-port.eth1").unwrap();
        assert!(!deleted.contains("controller-port"), "{deleted}");
        let deleted = delete_config_path(&deleted, "site.name-server.10.0.0.53").unwrap();
        assert!(!deleted.contains("10.0.0.53"), "{deleted}");
    }

    #[test]
    fn api_key_set_delete_and_display_roundtrip() {
        let text = "site \"s\" {\n}\n";
        let t = set_config_path(text, "api-key.mcp.key", "plain-secret-token").unwrap();
        let t = set_config_path(&t, "api-key.mcp.role", "redacted-viewer+basic-operations").unwrap();
        assert!(t.contains("api-keys") && t.contains("api-key"), "{t}");
        assert!(t.contains("plain-secret-token"), "{t}");
        let fleet = crate::fleet::parse_kdl(&t).unwrap();
        validate_fleet(&fleet).unwrap();
        assert_eq!(fleet.api_keys["mcp"].key, "plain-secret-token");
        assert_eq!(fleet.api_keys["mcp"].role, "redacted-viewer+basic-operations");
        // The display/set conversion must reproduce it as set commands.
        let cmds = render_set_commands(&t).unwrap();
        assert!(cmds.contains("set api-key mcp key plain-secret-token"), "{cmds}");
        assert!(cmds.contains("set api-key mcp role redacted-viewer+basic-operations"), "{cmds}");
        // Property and whole-node delete.
        let no_role = delete_config_path(&t, "api-key.mcp.role").unwrap();
        assert!(!no_role.contains("redacted-viewer+basic-operations"), "{no_role}");
        let gone = delete_config_path(&t, "api-key.mcp").unwrap();
        assert!(!gone.contains("mcp") && !gone.contains("plain-secret-token"), "{gone}");
        // Deleting an absent property errors cleanly.
        assert!(delete_config_path(&t, "api-key.mcp.host").is_err());
    }

    #[test]
    fn set_delete_ap_group_allowed_channels() {
        let text = set_config_path(BASE, "ap-group.default.radio.5g.allowed-channels", "36,40,44,48").unwrap();
        assert!(text.contains("allowed-channels 36 40 44 48"), "{text}");
        let text = set_config_path(&text, "ap-group.default.radio.2g.allowed-channels", "1 5 9 13").unwrap();
        assert!(text.contains("allowed-channels 1 5 9 13"), "{text}");
        let deleted = delete_config_path(&text, "ap-group.default.radio.5g.allowed-channels").unwrap();
        assert!(!deleted.contains("allowed-channels 36 40 44 48"), "{deleted}");
        assert!(deleted.contains("allowed-channels 1 5 9 13"), "{deleted}");
        let err = set_config_path(BASE, "ap-group.default.radio.5g.allowed-channels", "36,999").unwrap_err();
        assert!(err.contains("invalid channel 999"), "{err}");
    }

    #[test]
    fn bearing_calibration_config_paths_roundtrip_and_validate() {
        let text = set_config_path(BASE, "ap.ap1.bearing.5g.antenna-spacing-mm", "30.0").unwrap();
        let text = set_config_path(&text, "ap.ap1.bearing.5g.phase-offset-deg", "12.5").unwrap();
        let text = set_config_path(&text, "ap.ap1.bearing.5g.bearing-offset-deg", "-90").unwrap();
        assert!(text.contains("bearing \"5g\""), "{text}");
        let fleet = parse_fleet_text(&text).unwrap();
        validate_fleet(&fleet).unwrap();
        let ap = fleet.aps.iter().find(|a| a.name == "ap1").unwrap();
        let cal = ap.bearing_calibrations["5g"];
        assert!((cal.antenna_spacing_mm - 30.0).abs() < 1e-9);
        assert!((cal.phase_offset_deg - 12.5).abs() < 1e-9);
        assert!((cal.bearing_offset_deg + 90.0).abs() < 1e-9);
        let cmds = render_set_commands(&text).unwrap();
        assert!(cmds.contains("set ap ap1 bearing 5g antenna-spacing-mm 30.0"), "{cmds}");
        let rendered = crate::fleet::render_kdl(&fleet).unwrap();
        assert!(rendered.contains("bearing \"5g\""), "{rendered}");
        let reparsed = parse_fleet_text(&rendered).unwrap();
        let rap = reparsed.aps.iter().find(|a| a.name == "ap1").unwrap();
        assert!((rap.bearing_calibrations["5g"].antenna_spacing_mm - 30.0).abs() < 1e-9);
        let bad = set_config_path(&text, "ap.ap1.bearing.5g.antenna-spacing-mm", "0").unwrap();
        assert!(parse_fleet_text(&bad).unwrap_err().contains("antenna-spacing-mm"));
        let deleted = delete_config_path(&text, "ap.ap1.bearing.5g.phase-offset-deg").unwrap();
        let fleet = parse_fleet_text(&deleted).unwrap();
        let ap = fleet.aps.iter().find(|a| a.name == "ap1").unwrap();
        assert_eq!(ap.bearing_calibrations["5g"].phase_offset_deg, 0.0);
        let deleted = delete_config_path(&deleted, "ap.ap1.bearing.5g").unwrap();
        let fleet = parse_fleet_text(&deleted).unwrap();
        let ap = fleet.aps.iter().find(|a| a.name == "ap1").unwrap();
        assert!(!ap.bearing_calibrations.contains_key("5g"));
    }

    #[test]
    fn site_country_and_ap_radio_overrides_edit_compactly() {
        let text = set_config_path(BASE, "site.country", "NL").unwrap();
        assert!(text.contains("country \"NL\"") || text.contains("country NL"), "{text}");
        assert!(!text.contains("{\n\n"), "UI edits must not introduce blank lines inside nodes:\n{text}");
        let text = set_config_path(&text, "ap.ap1.radio.5g.channel", "52").unwrap();
        let text = set_config_path(&text, "ap.ap1.radio.5g.txpower", "14").unwrap();
        let text = set_config_path(&text, "ap.ap1.floor", "2").unwrap();
        let text = set_config_path(&text, "ap.ap1.position", "3500,4500").unwrap();
        assert!(!text.contains("{\n\n") && !text.contains("\n\n    "), "{text}");
        assert!(text.contains("\n    radio \"5g\" {\n        channel 52\n        txpower 14\n    }"), "{text}");
        let fleet = parse_fleet_text(&text).unwrap();
        let ap = fleet.aps.iter().find(|a| a.name == "ap1").unwrap();
        assert_eq!(ap.floor.as_deref(), Some("2"));
        assert_eq!(ap.position.as_deref(), Some("3500,4500"));
        let ov = ap.radio_overrides_5g.as_ref().unwrap();
        assert_eq!(ov.channel, Some(52));
        assert_eq!(ov.txpower, Some(14));
        let deleted = delete_config_path(&text, "ap.ap1.radio.5g.channel").unwrap();
        let fleet = parse_fleet_text(&deleted).unwrap();
        let ap = fleet.aps.iter().find(|a| a.name == "ap1").unwrap();
        assert_eq!(ap.radio_overrides_5g.as_ref().unwrap().channel, None);
        assert_eq!(ap.radio_overrides_5g.as_ref().unwrap().txpower, Some(14));
    }

    #[test]
    fn vlan_names_work_in_config_paths_and_profile_references() {
        let base = BASE.replace(
            "ap-groups {",
            "vlans {\n    vlan office {\n        vlan-id 100\n    }\n}\n\nap-groups {",
        );
        let text = set_config_path(&base, "vlan.office.vni", "5000").unwrap();
        let fleet = parse_fleet_text(&text).unwrap();
        assert_eq!(fleet.vlans["office"].vlan_id, 100);
        assert_eq!(fleet.vlans["office"].vni, Some(5000));

        // Numeric id paths resolve to the named VLAN key.
        let text = set_config_path(&text, "vlan.100.vni", "6000").unwrap();
        let fleet = parse_fleet_text(&text).unwrap();
        assert_eq!(fleet.vlans["office"].vni, Some(6000));

        let text = set_config_path(&text, "ssid-profile.lab-psk.vlan", "office").unwrap();
        let fleet = parse_fleet_text(&text).unwrap();
        assert_eq!(fleet.ssid_profiles["lab-psk"].vlan, Some(100));

        let text = set_config_path(&text, "vlan.office.vlan-id", "200").unwrap();
        let fleet = parse_fleet_text(&text).unwrap();
        assert_eq!(fleet.vlans["office"].vlan_id, 200);
        assert_eq!(fleet.ssid_profiles["lab-psk"].vlan, Some(200));

        let created = set_config_path(&text, "vlan.iot.vlan-id", "300").unwrap();
        let fleet = parse_fleet_text(&created).unwrap();
        assert_eq!(fleet.vlans["iot"].vlan_id, 300);

        let deleted = delete_config_path(&created, "vlan.iot").unwrap();
        assert!(!deleted.contains("vlan iot"), "{deleted}");
        assert!(!deleted.contains("vlan-id 300"), "{deleted}");
        assert!(delete_config_path(&base, "vlan.missing").is_err());
    }

    #[test]
    fn set_delete_and_merge_preserve_comments_and_order() {
        let commented = r#"// top comment
site "lab" { // inline name
}

ssid-profiles {
    // profile comment
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
    }
}
"#;
        let updated = set_config_path(commented, "site.name", "newlab").unwrap();
        assert!(updated.contains("// top comment"));
        assert!(updated.contains("// inline name"), "{updated}");
        assert!(updated.contains("site newlab"), "{updated}");
        assert!(updated.find("site ").unwrap() < updated.find("ssid-profiles").unwrap());

        let added = set_config_path(&updated, "radio-profile.rp.htmode", "HE80").unwrap();
        assert!(added.contains("htmode HE80") || added.contains("htmode \"HE80\""), "{added}");
        let added = set_config_path(&added, "radio-profile.rp.channel", "36").unwrap();
        assert!(added.contains("channel 36"), "{added}");
        let added = set_config_path(&added, "radio-profile.rp.min-rate", "12").unwrap();
        assert!(added.contains("min-rate 12"), "{added}");
        let deleted = delete_config_path(&added, "radio-profile.rp.min-rate").unwrap();
        assert!(!deleted.contains("min-rate 12"));
        assert!(deleted.contains("// inline name"));

        let ap_mtu = set_config_path(BASE, "ap.ap1.mtu", "1650").unwrap();
        assert!(ap_mtu.contains("mtu 1650"), "{ap_mtu}");
        let group_rp = set_config_path(BASE, "ap-group.default.radio.2g.radio-profile", "rp2").unwrap();
        assert!(group_rp.contains("radio-profile rp2") || group_rp.contains("radio-profile \"rp2\""), "{group_rp}");
        let group_country = set_config_path(BASE, "ap-group.default.country", "DE").unwrap();
        assert!(group_country.contains("country \"DE\"") || group_country.contains("country DE"), "{group_country}");
        let nested = set_config_path(BASE, "ap.ap1.uci.system.led_blue.default", "\"0\"").unwrap();
        assert!(nested.contains("system.led_blue.default"), "{nested}");
        assert!(nested.contains("\"0\""), "{nested}");

        let merged = merge_config_text(commented, "ssid-profiles {\n    ssid-profile \"p\" {\n        key \"k2\"\n    }\n}\n").unwrap();
        assert!(merged.contains("// top comment"));
        assert!(merged.contains("// profile comment"));
        assert!(merged.contains("key \"k2\"") || merged.contains("key=k2"), "{merged}");
        assert!(merged.find("ssid").unwrap() < merged.find("encryption").unwrap());
    }

    #[test]
    fn display_set_renders_cli_set_statements() {
        let fleet = parse_fleet_text(BASE).unwrap();
        let rendered = fleet::render_kdl(&fleet).unwrap();
        let cmds = render_set_commands(&rendered).unwrap();
        assert!(cmds.contains("set site name lab"), "{cmds}");
        assert!(cmds.contains("set ssid-profile lab-psk ssid lab-ssid"), "{cmds}");
        assert!(cmds.contains("set ap-group default country NL"), "{cmds}");
        assert!(cmds.contains("set ap-group default radio 2g ssid lab-psk"), "{cmds}");
        assert!(cmds.contains("set ap ap1 ap-group default"), "{cmds}");
    }

    #[test]
    fn render_kdl_emits_hierarchical_style_with_spacing() {
        let fleet = parse_fleet_text(BASE).unwrap();
        let kdl = fleet::render_kdl(&fleet).unwrap();
        assert!(kdl.contains("ap ap1 {"), "{kdl}");
        assert!(!kdl.contains("mgmt-ip"), "{kdl}");
        assert!(kdl.contains("\n    ap-group default\n"), "{kdl}");
        // render is stable and parseable
        let reparsed = parse_fleet_text(&kdl).unwrap();
        assert_eq!(reparsed.aps[0].groups[0], "default");
    }

    #[test]
    fn diff_only_shows_changed_hunks() {
        let changed = BASE.replace("ssid \"lab-ssid\"", "ssid \"new-ssid\"");
        let d = unified_diff(BASE, &changed);
        assert!(d.contains('-') && d.contains("ssid \"lab-ssid\""));
        assert!(d.contains('+') && d.contains("ssid \"new-ssid\""));
        assert!(d.lines().count() < BASE.lines().count(), "diff should not dump full config: {d}");
        assert!(!d.contains("ap-group \"default\""));
    }

    #[test]
    fn configure_load_compare_commit_and_no_redaction() {
        let (mgr, dir) = manager("workflow", true);
        seed_ap_info(&mgr.store);
        fs::write(&mgr.fleet_path, BASE).unwrap();
        mgr.startup().unwrap();
        assert!(mgr.active_text().unwrap().contains("public-psk"));

        let changed = BASE.replace("ssid \"lab-ssid\"", "ssid \"new-ssid\"");
        mgr.configure().unwrap();
        mgr.load_override(&changed).unwrap();
        let diff = mgr.compare().unwrap();
        assert!(diff.contains('-') && diff.contains("ssid \"lab-ssid\""));
        assert!(diff.contains('+') && diff.contains("ssid \"new-ssid\""));
        // commit check does not activate
        let _ = mgr.check_candidate().unwrap();
        assert_eq!(mgr.active_text().unwrap(), BASE);
        let out = mgr.commit("controller0", Some("change ssid"), None).unwrap();
        assert!(out.committed);
        assert!(mgr.active_text().unwrap().contains("new-ssid"));
        assert!(mgr.active_text().unwrap().contains("public-psk"));
        assert!(mgr.candidate_text().is_none());
        let profile = mgr
            .store
            .get(
                &StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
                now_ms(),
            )
            .unwrap();
        assert_eq!(profile["ssid"], "new-ssid");
        let log = mgr.git_log().unwrap();
        assert!(log.contains("change ssid"));
        assert!(log.contains("controller0"));
        let history = mgr.git_history().unwrap();
        assert!(history.contains("change ssid"));
        assert!(history.contains("diff --git a/fleet.kdl b/fleet.kdl"));
        assert!(history.contains("new-ssid"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn load_merge_merges_tables_and_rollback_loads_candidate() {
        let (mgr, dir) = manager("merge", true);
        fs::write(&mgr.fleet_path, BASE).unwrap();
        mgr.startup().unwrap();
        let first = BASE.replace("ssid \"lab-ssid\"", "ssid \"first\"");
        mgr.configure().unwrap();
        mgr.load_override(&first).unwrap();
        mgr.commit("controller0", Some("first"), None).unwrap();
        let second = BASE.replace("ssid=\"lab-ssid\"", "ssid=\"second\"");
        mgr.configure().unwrap();
        mgr.load_override(&second).unwrap();
        mgr.commit("controller0", Some("second"), None).unwrap();

        let rb = mgr.rollback(1).unwrap();
        assert!(rb.contains("first"));
        assert_eq!(mgr.candidate_text().unwrap(), rb);

        let overlay = "ssid-profiles {\n    ssid-profile \"lab-psk\" {\n        key \"merged-psk\"\n    }\n}\n";
        mgr.load_merge(overlay).unwrap();
        let cand = mgr.candidate_text().unwrap();
        assert!(cand.contains("merged-psk"));
        assert!(cand.contains("ssid \"first\""));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn commit_confirmed_rolls_back_and_confirm_cancels() {
        let (mgr, dir) = manager("confirmed", true);
        fs::write(&mgr.fleet_path, BASE).unwrap();
        mgr.startup().unwrap();
        let changed = BASE.replace("ssid \"lab-ssid\"", "ssid \"confirmed\"");
        mgr.configure().unwrap();
        mgr.load_override(&changed).unwrap();
        mgr.commit_with_deadline(&changed, "controller0", Some("confirmed"), Some(now_ms() + 10))
            .unwrap();
        assert!(mgr.active_text().unwrap().contains("confirmed"));
        std::thread::sleep(Duration::from_millis(20));
        let t = mgr.tick().unwrap();
        assert!(t.rolled_back);
        assert!(mgr.active_text().unwrap().contains("lab-ssid"));

        mgr.configure().unwrap();
        mgr.load_override(&changed).unwrap();
        mgr.commit("controller0", Some("confirmed 2"), Some(1)).unwrap();
        mgr.confirm().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let t = mgr.tick().unwrap();
        assert!(!t.rolled_back);
        assert!(mgr.active_text().unwrap().contains("confirmed"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn peer_active_config_applies_on_tick() {
        let (a, dir) = manager("peer-a", true);
        fs::write(&a.fleet_path, BASE).unwrap();
        a.startup().unwrap();
        let changed = BASE.replace("ssid \"lab-ssid\"", "ssid \"from-peer\"");
        a.configure().unwrap();
        a.load_override(&changed).unwrap();
        let update = a.store.set_local_update(active_key(), serde_json::json!(changed), None);

        let store_b = Arc::new(StateStore::new("controller1"));
        store_b.apply_remote(update);
        let b = Arc::new(ConfigManager::new(
            store_b,
            dir.join("peer-fleet.kdl"),
            GitConfig { dir: Some(dir.join("peer-git")), ..Default::default() },
        ));
        let t = b.tick().unwrap();
        assert!(t.active_changed);
        assert_eq!(b.active_text().unwrap(), changed);
        assert!(fs::read_to_string(&b.fleet_path).unwrap().contains("from-peer"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn local_git_mode_pushes_to_remote() {
        let dir = tempdir("push");
        let bare = dir.join("remote.git");
        fs::create_dir_all(&bare).unwrap();
        run_git(&bare, &["init", "--bare", "-q"]).unwrap();
        let store = Arc::new(StateStore::new("controller0"));
        let mgr = ConfigManager::new(
            store,
            dir.join("fleet.kdl"),
            GitConfig {
                dir: Some(dir.join("git")),
                mode: GitMode::Local,
                remote: Some(bare.to_string_lossy().to_string()),
                branch: "main".into(),
                push: true,
                poll_s: 60,
            },
        );
        fs::write(&mgr.fleet_path, BASE).unwrap();
        mgr.startup().unwrap();
        let changed = BASE.replace("ssid \"lab-ssid\"", "ssid \"pushed\"");
        mgr.configure().unwrap();
        mgr.load_override(&changed).unwrap();
        let out = mgr.commit("controller0", Some("push me"), None).unwrap();
        assert!(out.pushed, "warning={:?}", out.warning);
        assert!(mgr.git_status().unwrap().contains("## main"));
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["log", "--format=%s", "--all"])
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&out.stdout);
        assert!(log.contains("push me"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn upstream_mode_fetches_and_applies_remote_commit() {
        let dir = tempdir("upstream");
        let bare = dir.join("remote.git");
        fs::create_dir_all(&bare).unwrap();
        run_git(&bare, &["init", "--bare", "-q"]).unwrap();
        let work = dir.join("work");
        run_git(&dir, &["clone", "-q", &bare.to_string_lossy(), &work.to_string_lossy()]).unwrap();
        run_git(&work, &["config", "user.name", "test"]).unwrap();
        run_git(&work, &["config", "user.email", "test@example.com"]).unwrap();
        let remote_cfg = BASE.replace("ssid \"lab-ssid\"", "ssid \"upstream-ssid\"");
        fs::write(work.join("fleet.kdl"), &remote_cfg).unwrap();
        run_git(&work, &["add", "--", "fleet.kdl"]).unwrap();
        run_git(&work, &["commit", "-q", "-m", "upstream change"]).unwrap();
        run_git(&work, &["push", "-q", "origin", "HEAD:main"]).unwrap();

        let store = Arc::new(StateStore::new("controller0"));
        let mgr = ConfigManager::new(
            store,
            dir.join("fleet.kdl"),
            GitConfig {
                dir: Some(dir.join("controller-git")),
                mode: GitMode::Upstream,
                remote: Some(bare.to_string_lossy().to_string()),
                branch: "main".into(),
                push: true,
                poll_s: 60,
            },
        );
        let got = mgr.poll_upstream().unwrap().unwrap();
        assert!(got.contains("upstream-ssid"));
        assert_eq!(mgr.active_text().unwrap(), got);
        assert!(fs::read_to_string(&mgr.fleet_path).unwrap().contains("upstream-ssid"));
        let _ = fs::remove_dir_all(dir);
    }

}

#[cfg(test)]
mod area_probe {
    #[test]
    fn probe_area_set_delete() {
        let base = "site \"lab\" {\n}\n";
        let t = crate::config::set_config_path(base, "area.lobby.description", "front desk").unwrap();
        eprintln!("after set desc: {t}");
        let t2 = crate::config::set_config_path(&t, "area.warehouse", "").unwrap();
        eprintln!("after set bare: {t2}");
        match crate::config::delete_config_path(&t2, "area.warehouse") {
            Ok(t3) => eprintln!("delete ok: {t3}"),
            Err(e) => eprintln!("delete err: {e}"),
        }
    }
}

#[cfg(test)]
mod section_tests {
    use super::*;

    const SAMPLE: &str = r#"site "lab" {
    name-server "10.0.0.53"
}
vlans {
    vlan vlan5 {
        vlan-id 5
    }
    vlan vlan100 {
        vlan-id 100
        routed-interface {
            subnet-ipv4 "10.0.100.0/24"
        }
    }
}
ssid-profiles {
    ssid-profile "lab-a" {
        ssid "a"
    }
    ssid-profile "lab-b" {
        ssid "b"
    }
}
ap "ap1" {
    radio "5g" {
        channel 36
    }
}
ap "ap2" {
    radio "2g" {
        channel 1
    }
}
"#;

    fn toks(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn section_returns_full_container_or_selected_child() {
        let all = render_config_section(SAMPLE, "vlan", &[]).unwrap();
        assert!(all.contains("vlan vlan5") && all.contains("vlan vlan100"), "{all}");
        let one = render_config_section(SAMPLE, "vlan", &toks(&["vlan100"])).unwrap();
        assert!(one.contains("vlan vlan100") && !one.contains("vlan vlan5"), "{one}");
        let both_style = render_config_section(SAMPLE, "vlan", &toks(&["vlan", "vlan5"])).unwrap();
        assert!(both_style.contains("vlan vlan5") && !both_style.contains("vlan100"), "{both_style}");
    }

    #[test]
    fn section_narrows_nested_path_and_named_root_nodes() {
        let nested = render_config_section(SAMPLE, "vlan", &toks(&["vlan100", "routed-interface"])).unwrap();
        assert!(nested.contains("routed-interface") && nested.contains("subnet-ipv4"), "{nested}");
        assert!(!nested.contains("vlan-id"), "only requested child: {nested}");
        let ap = render_config_section(SAMPLE, "ap", &toks(&["ap1", "radio", "5g"])).unwrap();
        assert!(ap.contains("ap \"ap1\"") && ap.contains("radio \"5g\""), "{ap}");
        assert!(!ap.contains("ap2") && !ap.contains("channel 1"), "{ap}");
        let prof = render_config_section(SAMPLE, "ssid-profile", &toks(&["lab-b"])).unwrap();
        assert!(prof.contains("lab-b") && !prof.contains("lab-a"), "{prof}");
    }

    #[test]
    fn section_errors_when_nothing_matches() {
        let err = render_config_section(SAMPLE, "vlan", &toks(&["nope"])).unwrap_err();
        assert!(err.contains("not found"), "{err}");
        let err = render_config_section(SAMPLE, "ap", &toks(&["ap1", "radio", "2g"])).unwrap_err();
        assert!(err.contains("not found"), "{err}");
    }

    #[test]
    fn section_output_still_works_with_display_set() {
        let section = render_config_section(SAMPLE, "vlan", &toks(&["vlan100"])).unwrap();
        let cmds = render_set_commands(&section).unwrap();
        assert!(cmds.contains("set vlan vlan100 vlan-id 100"), "{cmds}");
        assert!(cmds.contains("set vlan vlan100 routed-interface subnet-ipv4 10.0.100.0/24"), "{cmds}");
        assert!(!cmds.contains("vlan5"), "{cmds}");
    }
}

#[cfg(test)]
mod redact_tests {
    use super::*;

    #[test]
    fn text_preserving_redaction_handles_all_kdl_value_forms() {
        let text = "// keep this comment\napi-keys {\n    api-key \"mcp\" {\n        key plain-secret-token\n        key-hash pbkdf2-sha256$100000$aa$bb\n        role \"redacted-viewer\"\n    }\n}\nssid-profiles {\n    ssid-profile \"p\" {\n        ssid \"lab\"\n        key \"wifi-secret\"\n        radius-secret #\"raw-secret\"#\n    }\n}\n/* block comment */\n\"key\" \"quoted-node-secret\"; password-hash \"esc\\\"secret\"\n";
        let redacted = redact_config_text(text);
        for secret in ["plain-secret-token", "pbkdf2-sha256", "wifi-secret", "raw-secret", "quoted-node-secret", "esc\\\"secret"] {
            assert!(!redacted.contains(secret), "{secret} leaked in {redacted}");
        }
        assert!(redacted.contains("// keep this comment"), "{redacted}");
        assert!(redacted.contains("/* block comment */"), "{redacted}");
        assert!(redacted.contains("role \"redacted-viewer\""), "{redacted}");
        let comments = "// key \"line-comment-secret\"\n/- key \"slash-node-secret\"\nkey /- \"slash-entry-secret\"\nssid-profile \"p\" {\n    key \"real-secret\" // key \"trailing-secret\"\n}\n/* key \"block-secret\" */\n";
        let redacted_comments = redact_config_text(comments);
        for secret in ["line-comment-secret", "slash-node-secret", "slash-entry-secret", "real-secret", "trailing-secret", "block-secret"] {
            assert!(!redacted_comments.contains(secret), "{secret} leaked in {redacted_comments}");
        }
        assert!(redacted_comments.contains("// key \"***\""), "{redacted_comments}");
        assert!(redacted_comments.contains("/- key \"***\""), "{redacted_comments}");
        assert!(redacted_comments.contains("/* key \"***\" */"), "{redacted_comments}");
        assert_eq!(redact_config_text("key \"secret\" {"), "// configuration unavailable\n");
        assert!(redacted.contains("key \"***\""), "{redacted}");
        assert!(redacted.contains("radius-secret \"***\""), "{redacted}");
        assert!(redacted.contains("password-hash \"***\""), "{redacted}");
        assert!(redacted.parse::<KdlDocument>().is_ok(), "{redacted}");

        let multi = "ssid-profile \"p\" {\n    key \"\"\"\nline one\nsecret line\n\"\"\"\n    ssid \"lab\"\n}\n";
        let redacted_multi = redact_config_text(multi);
        assert!(!redacted_multi.contains("secret line"), "{redacted_multi}");
        assert!(!redacted_multi.contains("line one"), "{redacted_multi}");
        assert!(redacted_multi.contains("ssid \"lab\""), "{redacted_multi}");

        // Non-ASCII text before a secret must not corrupt byte offsets.
        let unicode = "site \"café\" {\n}\nssid-profile \"p\" {\n    key \"unicode-secret\"\n}\n";
        let redacted_unicode = redact_config_text(unicode);
        assert!(!redacted_unicode.contains("unicode-secret"), "{redacted_unicode}");
        assert!(redacted_unicode.contains("café"), "{redacted_unicode}");
        assert!(redacted_unicode.parse::<KdlDocument>().is_ok(), "{redacted_unicode}");

        let diff = compare_texts_redacted(
            Some("ssid-profile \"p\" {\n    ssid \"old\"\n    key \"old-secret\"\n}\n"),
            Some("ssid-profile \"p\" {\n    ssid \"new\"\n    key \"new-secret\"\n}\n"),
        );
        assert!(!diff.contains("old-secret"), "{diff}");
        assert!(!diff.contains("new-secret"), "{diff}");
        assert!(diff.contains("ssid \"new\""), "{diff}");
        assert!(diff.contains("key \"***\""), "{diff}");
    }
}


#[cfg(test)]
mod blacklist_config_tests {
    use super::*;

    #[test]
    fn mdns_device_paths_set_delete_render_and_validate() {
        let base = "site \"lab\" {\n}\nareas {\n    area lobby {\n    }\n}\n";
        // Whitelist without any lookup-area yet is valid: the device exists,
        // is not reachable from any area until one is added. Services are
        // also optional at creation.
        let text = set_config_path(base, "mdns-device.printer-1.mac", "AA:BB:CC:DD:EE:01").unwrap();
        let fleet0 = fleet::parse_kdl(&text).unwrap();
        validate_fleet(&fleet0).unwrap();
        assert!(fleet0.mdns_devices["printer-1"].lookup_areas.is_empty());
        assert!(fleet0.mdns_devices["printer-1"].services.is_empty());
        // Create with mac, lookup-area and services.
        let text = set_config_path(base, "mdns-device.printer-1.mac", "AA:BB:CC:DD:EE:01").unwrap();
        assert!(text.contains("mdns-device printer-1"), "{text}");
        let text = set_config_path(&text, "mdns-device.printer-1.lookup-area", "lobby").unwrap();
        assert!(text.contains("lookup-area lobby"), "{text}");
        let text = set_config_path(&text, "mdns-device.printer-1.service", "_ipp._tcp").unwrap();
        assert!(text.contains("service _ipp._tcp"), "{text}");
        // Duplicate appends are idempotent.
        let text = set_config_path(&text, "mdns-device.printer-1.lookup-area", "lobby").unwrap();
        assert_eq!(text.matches("lookup-area lobby").count(), 1, "{text}");
        // Validation passes and the parsed fleet matches.
        let fleet = fleet::parse_kdl(&text).unwrap();
        validate_fleet(&fleet).unwrap();
        let d = fleet.mdns_devices.get("printer-1").unwrap();
        assert_eq!(d.mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(d.lookup_areas, vec!["lobby".to_string()]);
        assert_eq!(d.services, vec!["_ipp._tcp".to_string()]);
        // CLI round-trip renders the same path.
        let cmds = render_set_commands(&text).unwrap();
        assert!(cmds.contains("set mdns-device printer-1 mac AA:BB:CC:DD:EE:01"), "{cmds}");
        assert!(cmds.contains("set mdns-device printer-1 lookup-area lobby"), "{cmds}");
        assert!(cmds.contains("set mdns-device printer-1 service _ipp._tcp"), "{cmds}");
        // Removing a single service keeps the device and its other entries.
        let text2 = set_config_path(&text, "mdns-device.printer-1.service", "_printer._tcp").unwrap();
        assert!(text2.contains("service _printer._tcp"), "{text2}");
        let trimmed = delete_config_path(&text2, "mdns-device.printer-1.service._printer._tcp").unwrap();
        assert!(trimmed.contains("service _ipp._tcp"), "{trimmed}");
        assert!(!trimmed.contains("service _printer._tcp"), "{trimmed}");
        // Unknown device errors.
        let bad = delete_config_path(&trimmed, "mdns-device.ghost").unwrap_err();
        assert!(bad.contains("not found"), "{bad}");
        // Deleting the whole device removes it.
        let gone = delete_config_path(&trimmed, "mdns-device.printer-1").unwrap();
        assert!(!gone.contains("printer-1"), "{gone}");
        // Service must be canonical; junk is rejected.
        let junk = set_config_path(base, "mdns-device.x.service", "not a service!").unwrap_err();
        assert!(junk.contains("service"), "{junk}");
        // MAC must parse.
        let badmac = set_config_path(base, "mdns-device.x.mac", "nope").unwrap_err();
        assert!(badmac.contains("mac"), "{badmac}");
        // VLAN binding: one entry per (device, VLAN) — the same MAC on
        // another VLAN is a separate identity with its own entry. Set is
        // idempotent for the same value; a different value is an error.
        // Junk and out-of-range are rejected. (The KDL writer quotes
        // numeric-looking strings, so match the quoted form.)
        let vtext = set_config_path(&trimmed, "mdns-device.printer-1.vlan", "105").unwrap();
        assert!(vtext.contains("vlan \"105\""), "{vtext}");
        let vtext = set_config_path(&vtext, "mdns-device.printer-1.vlan", "105").unwrap();
        assert_eq!(vtext.matches("vlan \"105\"").count(), 1, "{vtext}");
        let conflict = set_config_path(&vtext, "mdns-device.printer-1.vlan", "106").unwrap_err();
        assert!(conflict.contains("already bound to vlan 105"), "{conflict}");
        let novlan = delete_config_path(&vtext, "mdns-device.printer-1.vlan.105").unwrap();
        assert!(!novlan.contains("vlan 105"), "{novlan}");
        assert!(novlan.contains("mdns-device printer-1"), "{novlan}");
        let junkvlan = set_config_path(base, "mdns-device.x.vlan", "http").unwrap_err();
        assert!(junkvlan.contains("invalid vlan"), "{junkvlan}");
        let bigvlan = set_config_path(base, "mdns-device.x.vlan", "4095").unwrap_err();
        assert!(bigvlan.contains("out of range"), "{bigvlan}");
        // The rendered set-commands reproduce the vlan line.
        let cmds = render_set_commands(&vtext).unwrap();
        assert!(cmds.contains("set mdns-device printer-1 vlan 105"), "{cmds}");
    }

    #[test]
    fn blacklist_paths_set_delete_render_and_validate() {
        let base = "site \"lab\" {\n}\n";
        let text = set_config_path(base, "blacklist.AA:BB:CC:DD:EE:FF.reason", "lost phone").unwrap();
        assert!(text.contains("blacklist aa:bb:cc:dd:ee:ff"), "{text}");
        assert!(text.contains("reason \"lost phone\""), "{text}");
        let fleet = fleet::parse_kdl(&text).unwrap();
        validate_fleet(&fleet).unwrap();
        assert_eq!(fleet.blacklist["aa:bb:cc:dd:ee:ff"].reason.as_deref(), Some("lost phone"));
        let cmds = render_set_commands(&text).unwrap();
        assert!(cmds.contains("set blacklist aa:bb:cc:dd:ee:ff reason \"lost phone\""), "{cmds}");
        let bare = set_config_path(base, "blacklist.aa:bb:cc:dd:ee:ff", "").unwrap();
        assert!(bare.contains("blacklist aa:bb:cc:dd:ee:ff"), "{bare}");
        let cmds = render_set_commands(&bare).unwrap();
        assert!(cmds.contains("set blacklist aa:bb:cc:dd:ee:ff"), "{cmds}");
        let deleted = delete_config_path(&text, "blacklist.aa:bb:cc:dd:ee:ff").unwrap();
        assert!(!deleted.contains("aa:bb:cc:dd:ee:ff"), "{deleted}");
        let bad = set_config_path(base, "blacklist.not-a-mac.reason", "x").unwrap_err();
        assert!(bad.contains("blacklist"), "{bad}");
        // Validation rejects an overlong reason and malformed MAC.
        let too_long = "x".repeat(257);
        let bad_text = format!("{base}blacklist \"aa:bb:cc:dd:ee:ff\" {{\n    reason \"{too_long}\"\n}}\n");
        let fleet = fleet::parse_kdl(&bad_text).unwrap();
        assert!(validate_fleet(&fleet).unwrap_err().contains("reason too long"));
    }
}


#[cfg(test)]
mod antenna_profile_config_tests {
    use super::*;

    #[test]
    fn antenna_profile_path_roundtrip_and_validation() {
        let base = "site \"lab\" {\n    country NL\n}\nap-group \"g\" {\n    site \"lab\"\n}\nap \"ap1\" {\n    ap-group \"g\"\n    azimuth 90\n}\n";
        let text = set_config_path(base, "ap.ap1.antenna-profile", "wall-panel").unwrap();
        let fleet = parse_fleet_text(&text).unwrap();
        let ap = fleet.aps.iter().find(|a| a.name == "ap1").unwrap();
        assert_eq!(ap.antenna_profile.as_deref(), Some("wall-panel"));
        let rendered = crate::fleet::render_kdl(&fleet).unwrap();
        assert!(rendered.contains("antenna-profile wall-panel"), "{rendered}");
        let bad = set_config_path(base, "ap.ap1.antenna-profile", "bogus").unwrap();
        assert!(parse_fleet_text(&bad).unwrap_err().contains("unknown antenna-profile"));
        let no_az = "site \"lab\" {\n    country NL\n}\nap-group \"g\" {\n    site \"lab\"\n}\nap \"ap1\" {\n    ap-group \"g\"\n}\n";
        let no_az = set_config_path(no_az, "ap.ap1.antenna-profile", "wall-panel").unwrap();
        assert!(parse_fleet_text(&no_az).unwrap_err().contains("requires azimuth"));
    }
}

#[cfg(test)]
mod client_role_config_tests {
    use super::*;

    #[test]
    fn client_role_set_delete_render_and_validate() {
        let base = "site \"lab\" {\n}\nvlans {\n    vlan \"guest\" {\n        vlan-id 105\n    }\n}\n";
        let t1 = set_config_path(base, "client-role.managed.base-acl", "outbound-only").unwrap();
        let t2 = set_config_path(&t1, "client-role.managed.vlan", "105").unwrap();
        let t3 = set_config_path(&t2, "client-role.managed.acl.rule.allow-winrm.source-prefix", "192.0.2.1/32").unwrap();
        let t4 = set_config_path(&t3, "client-role.managed.acl.rule.allow-winrm.protocol", "tcp").unwrap();
        let t5 = set_config_path(&t4, "client-role.managed.acl.rule.allow-winrm.destination-port", "5986").unwrap();
        let t6 = set_config_path(&t5, "client-role.managed.acl.rule.allow-winrm.action", "accept").unwrap();
        let fleet = fleet::parse_kdl(&t6).unwrap();
        validate_fleet(&fleet).unwrap();
        let role = &fleet.client_roles["managed"];
        assert_eq!(role.vlan, Some(105));
        assert_eq!(role.rules.len(), 1);
        assert_eq!(role.rules[0].destination_port, Some(5986));
        let cmds = render_set_commands(&t6).unwrap();
        assert!(cmds.contains("set client-role managed acl rule allow-winrm source-prefix 192.0.2.1/32"), "{cmds}");
        let deleted = delete_config_path(&t6, "client-role.managed").unwrap();
        assert!(!deleted.contains("client-role"));
        let bad = set_config_path(base, "client-role.bad.acl.rule.r.source-prefix", "nope").unwrap_err();
        assert!(bad.contains("prefix"), "{bad}");
        let port_bad = set_config_path(&t6, "client-role.managed.acl.rule.allow-winrm.destination-port", "65537").unwrap_err();
        assert!(port_bad.contains("out of range"), "{port_bad}");
    }
}

#[cfg(test)]
mod private_psk_config_tests {
    use super::*;

    #[test]
    fn private_psk_paths_set_delete_render_and_validate() {
        let base = "site \"lab\" {\n    country \"NL\"\n}\nvlans {\n    vlan \"guest\" {\n        vlan-id 105\n    }\n}\nclient-role \"iot\" {\n    base-acl \"outbound-only\"\n}\nssid-profiles {\n    ssid-profile \"corp\" {\n        ssid \"Corp\"\n        encryption \"wpa2-psk\"\n        key \"fallback-pass\"\n        vlan \"guest\"\n    }\n}\n";
        let t1 = set_config_path(base, "ssid-profile.corp.private-psk.alice.key", "alice-unique").unwrap();
        let t2 = set_config_path(&t1, "ssid-profile.corp.private-psk.alice.mac", "AA:BB:CC:DD:EE:FF").unwrap();
        let t3 = set_config_path(&t2, "ssid-profile.corp.private-psk.alice.vlan", "guest").unwrap();
        let t4 = set_config_path(&t3, "ssid-profile.corp.private-psk.alice.client-role", "iot").unwrap();
        let fleet = fleet::parse_kdl(&t4).unwrap();
        validate_fleet(&fleet).unwrap();
        let ppsk = &fleet.ssid_profiles["corp"].private_psks[0];
        assert_eq!(ppsk.name, "alice");
        assert_eq!(ppsk.key, "alice-unique");
        assert_eq!(ppsk.mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(ppsk.vlan, Some(105));
        assert_eq!(ppsk.client_role.as_deref(), Some("iot"));
        let cmds = render_set_commands(&t4).unwrap();
        assert!(cmds.contains("set ssid-profile corp private-psk alice key alice-unique"), "{cmds}");
        assert!(cmds.contains("set ssid-profile corp private-psk alice vlan guest"), "{cmds}");
        assert!(cmds.contains("set ssid-profile corp private-psk alice client-role iot"), "{cmds}");
        let dropped_field = delete_config_path(&t4, "ssid-profile.corp.private-psk.alice.mac").unwrap();
        assert!(!dropped_field.contains("aa:bb:cc:dd:ee:ff"), "{dropped_field}");
        let deleted = delete_config_path(&t4, "ssid-profile.corp.private-psk.alice").unwrap();
        assert!(!deleted.contains("private-psk"), "{deleted}");
        let bad_field = set_config_path(base, "ssid-profile.corp.private-psk.alice.bogus", "x").unwrap_err();
        assert!(bad_field.contains("unknown property"), "{bad_field}");
    }
}

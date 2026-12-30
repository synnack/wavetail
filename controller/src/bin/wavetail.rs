#![recursion_limit = "256"]
use serde::Deserialize;
use std::error::Error;
use std::io::{Read, Write};
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
use wavetail_core::transport;
use wavetail_core::users::CONNECT_WINDOW_MS;

#[derive(Debug, Deserialize)]
struct CliConfig {
    api_url: String,
    cert: PathBuf,
    key: PathBuf,
    ca: PathBuf,
    radius_ap_secret: Option<String>,
}

const COMMANDS: &[&str] = &[
    "show", "configure", "set", "delete", "load", "commit", "confirm", "rollback", "discard", "git",
    "reload", "health", "snapshot", "get-field", "set-field", "get-pmk", "expire",
    "disconnect", "client-address-add", "kick", "reauth", "help", "exit",
];

fn usage() -> ! {
    eprintln!(
        "usage: wavetail [--config PATH] <command>\n\
         commands:\n\
           configure                       interactive CLI (tab/? completion)\n\
           show configuration [<section>]  show active fleet.kdl or a subconfig (secrets unredacted)\n\
           show candidate                  show candidate config\n\
           show diff                       diff candidate vs active\n\
           show clients [<prefix>|sta <mac>|username <user>|troubled]\n\
                                           central STA/user table and per-STA detail\n\
           show aps [<ap-name>]            list APs, or detailed status for one AP\n\
           show controllers [detail]       list controllers or detailed controller state\n\
           show mdns [<filter>]            observed mDNS devices/services per VLAN\n\
           show client-addresses           list client MAC/IPv4/IPv6 address mappings\n\
           show radius-accounting          list live RADIUS accounting session records\n\
           show pmk [<client-prefix>]      list PMKs (optional client prefix)\n\
           show commit log                 list configuration commits\n\
           show commit history             show configuration commit history (patches)\n\
           set <path...> <value>           set candidate value, preserving comments/order\n\
           delete <path...>                delete candidate path, preserving comments/order\n\
           load override|merge <file>      replace/merge candidate from file\n\
           commit [check] [comment <text>] [confirmed <minutes>]\n\
           confirm                         confirm a commit confirmed\n\
           rollback [<n>]                  load previous config into candidate\n\
           discard                         discard candidate\n\
           git status|push|pull            inspect/push/pull config git state\n\
           reload                          import local fleet.kdl + reconcile\n\
           health\n\
           snapshot\n\
           get-field <client> <field>\n\
           set-field <client> <field> <json-value> [<ttl-ms>]\n\
           get-pmk <client>                get current PMK for client\n\
           expire                          run TTL and stale-client expiry sweep\n\
           disconnect <ap-ip> <client-mac> [<port>] [<secret>]\n\
           client-address-add <ap-ip> <client-mac> <client-ip>\n\
           kick <mac>                      disconnect a client from all APs\n\
           reauth <mac>                    force a client to reauthenticate"
    );
    std::process::exit(2);
}
fn split_args(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c == '\'' || c == '"' {
                    quote = Some(c);
                } else if c == '\\' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                } else if c == '|' {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                    out.push("|".to_string());
                } else if c.is_whitespace() {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                } else {
                    cur.push(c);
                }
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

const ROOTS: &[&str] = &["site", "syslog", "ui-user", "api-key", "ssid-profile", "radio-profile", "vlan", "ap-group", "ap", "blacklist", "client-role", "area", "mdns-device"];
const SITE_PROPS: &[&str] = &["name", "country", "probe-domain", "name-server"];
const SSID_PROPS: &[&str] = &[
    "ssid", "encryption", "tunnel-mode", "dtim-period", "key", "radius-server",
    "radius-secret", "vlan", "dynamic-vlan", "ft", "okc", "client-isolation",
    "private-psk",
];
const PRIVATE_PSK_PROPS: &[&str] = &["mac", "key", "vlan", "client-role"];
const RADIO_PROFILE_PROPS: &[&str] = &[
    "htmode", "txpower", "channel", "min-rate", "basic-rate", "channel-width",
    "ofdma", "mu-mimo", "airtime-fairness", "beacon-interval", "dtim-period",
];
const VLAN_PROPS: &[&str] = &["vlan-id", "vni", "controller-port", "routed-interface"];
const ROUTED_INTERFACE_PROPS: &[&str] = &["subnet-ipv4", "subnet-ipv6", "dhcp", "ipv6-only-preferred", "dhcp-relay", "router-advertisements", "name-server"];
const GROUP_PROPS: &[&str] = &["site", "country", "ap-ipsec", "ap-wireguard", "mtu", "uci", "radio"];
const AP_PROPS: &[&str] = &[
    "site", "country", "ap-ipsec", "ap-wireguard", "mtu", "floor", "position", "height", "facing",
    "azimuth", "elevation", "txpower", "antenna-gain", "antenna-profile", "uci", "radio", "ap-group",
];
const ANTENNA_PROFILES: &[&str] = &["ceiling-omni", "omni", "wall-panel", "directional"];
const UI_USER_PROPS: &[&str] = &["password-hash", "role", "disabled", "password"];
const API_KEY_PROPS: &[&str] = &["key", "key-generate", "role", "key-hash"];
const SYSLOG_PROPS: &[&str] = &["enabled", "host", "port", "ca", "cert", "key", "facility"];
const BLACKLIST_PROPS: &[&str] = &["reason"];
const AREA_PROPS: &[&str] = &["description"];
const MDNS_DEVICE_PROPS: &[&str] = &["mac", "lookup-area", "service"];
const CLIENT_ROLE_PROPS: &[&str] = &["base-acl", "vlan", "acl"];
const CLIENT_ROLE_RULE_PROPS: &[&str] = &["source-prefix", "destination-prefix", "protocol", "source-port", "destination-port", "action"];
const BASE_ACLS: &[&str] = &["outbound-only", "none", "default-deny"];
const RADIO_CHILDREN: &[&str] = &["ssid", "radio-profile", "allowed-channels"];
const BANDS: &[&str] = &["2g", "5g", "6g"];
const SHOW_SUBS: &[&str] = &["configuration", "candidate", "diff", "clients", "aps", "controllers", "mdns", "client-addresses", "radius-accounting", "pmk", "commit"];
const SHOW_COMMIT_SUBS: &[&str] = &["log", "history"];
const SHOW_CONFIG_SECTIONS: &[&str] = &[
    "site", "syslog", "areas", "mdns-devices", "ui-users", "api-keys",
    "vlans", "radio-profiles", "ssid-profiles", "ap-groups", "ap", "blacklist", "client-role",
];
const SHOW_SECTION_ALIASES: &[(&str, &str)] = &[
    ("site", "site"),
    ("syslog", "syslog"),
    ("areas", "area"),
    ("area", "area"),
    ("mdns-devices", "mdns-device"),
    ("mdns-device", "mdns-device"),
    ("ui-users", "ui-user"),
    ("ui-user", "ui-user"),
    ("api-keys", "api-key"),
    ("api-key", "api-key"),
    ("vlans", "vlan"),
    ("vlan", "vlan"),
    ("radio-profiles", "radio-profile"),
    ("radio-profile", "radio-profile"),
    ("ssid-profiles", "ssid-profile"),
    ("ssid-profile", "ssid-profile"),
    ("ap-groups", "ap-group"),
    ("ap-group", "ap-group"),
    ("aps", "ap"),
    ("ap", "ap"),
    ("blacklist", "blacklist"),
    ("client-role", "client-role"),
    ("client-roles", "client-role"),
];
const LOAD_MODES: &[&str] = &["override", "merge"];
const COMMIT_OPTS: &[&str] = &["check", "comment", "confirmed"];
const GIT_SUBS: &[&str] = &["status", "push", "pull"];
const PIPE_STAGES: &[&str] = &["display", "no-pager", "grep", "compare"];
const TUNNEL_MODES: &[&str] = &["gre-raw-crypted", "gre-decrypted", "vxlan", "local-breakout"];
const ENCRYPTION_MODES: &[&str] = &[
    "wpa2-psk", "wpa2-enterprise", "wpa3-enterprise", "wpa3-sae",
    "open", "enhanced-open", "open+enhanced-open",
];
const UI_ROLES: &[&str] = &[
    "redacted-viewer",
    "full-viewer",
    "redacted-viewer+basic-operations",
    "admin",
];
const API_KEY_ROLES: &[&str] = &[
    "redacted-viewer",
    "full-viewer",
    "redacted-viewer+basic-operations",
    "admin",
];
const BOOL_VALUES: &[&str] = &["enable", "disable"];
const CHANNEL_WIDTHS: &[&str] = &["20", "40", "80", "160", "320"];
const HTMODES: &[&str] = &[
    "HT20", "HT40", "VHT20", "VHT40", "VHT80", "VHT160",
    "HE20", "HE40", "HE80", "HE160", "EHT20", "EHT40", "EHT80", "EHT160", "EHT320",
];
const DATA_RATES: &[&str] = &["6", "9", "12", "18", "24", "36", "48", "54"];

#[derive(Default, Clone)]
struct CompletionContext {
    sites: Vec<String>,
    ui_users: Vec<String>,
    api_keys: Vec<String>,
    ssid_profiles: Vec<String>,
    radio_profiles: Vec<String>,
    vlans: Vec<String>,
    ap_groups: Vec<String>,
    aps: Vec<String>,
    areas: Vec<String>,
    mdns_devices: Vec<String>,
    blacklist: Vec<String>,
    client_roles: Vec<String>,
}

impl CompletionContext {
    fn from_text(text: &str) -> Self {
        let Ok(fleet) = wavetail_core::fleet::parse_kdl(text) else {
            return Self::default();
        };
        let mut ctx = Self {
            sites: fleet.sites.keys().cloned().collect(),
            ..Self::default()
        };
        ctx.sites.sort();
        ctx.areas = fleet.areas.keys().cloned().collect();
        ctx.areas.sort();
        ctx.mdns_devices = fleet.mdns_devices.keys().cloned().collect();
        ctx.mdns_devices.sort();
        ctx.ui_users = fleet.ui_users.keys().cloned().collect();
        ctx.ui_users.sort();
        ctx.api_keys = fleet.api_keys.keys().cloned().collect();
        ctx.api_keys.sort();
        ctx.ssid_profiles = fleet.ssid_profiles.keys().cloned().collect();
        ctx.ssid_profiles.sort();
        ctx.radio_profiles = fleet.radio_profiles.keys().cloned().collect();
        ctx.radio_profiles.sort();
        ctx.vlans = fleet.vlans.keys().cloned().collect();
        ctx.vlans.sort();
        ctx.ap_groups = fleet.groups.keys().cloned().collect();
        ctx.ap_groups.sort();
        ctx.aps = fleet.aps.iter().map(|a| a.name.clone()).collect();
        ctx.aps.sort();
        ctx.blacklist = fleet.blacklist.keys().cloned().collect();
        ctx.blacklist.sort();
        ctx.client_roles = fleet.client_roles.keys().cloned().collect();
        ctx.client_roles.sort();
        ctx
    }

    fn names_for_root(&self, root: &str) -> Vec<String> {
        match root {
            "site" => self.sites.clone(),
            "ui-user" => self.ui_users.clone(),
            "api-key" => self.api_keys.clone(),
            "ssid-profile" => self.ssid_profiles.clone(),
            "radio-profile" => self.radio_profiles.clone(),
            "vlan" => self.vlans.clone(),
            "ap-group" => self.ap_groups.clone(),
            "ap" => self.aps.clone(),
            "area" => self.areas.clone(),
            "mdns-device" => self.mdns_devices.clone(),
            "blacklist" => self.blacklist.clone(),
            "client-role" => self.client_roles.clone(),
            _ => Vec::new(),
        }
    }
}

fn unique_prefix<'a>(token: &str, options: &'a [&'a str]) -> Result<&'a str, String> {
    if let Some(exact) = options.iter().find(|o| **o == token) {
        return Ok(*exact);
    }
    let matches: Vec<&str> = options
        .iter()
        .copied()
        .filter(|o| o.starts_with(token))
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(format!("unknown '{token}'")),
        _ => Err(format!("ambiguous '{token}': {}", matches.join(", "))),
    }
}

fn resolve_show_section(token: &str) -> Result<&'static str, String> {
    if let Some((_, root)) = SHOW_SECTION_ALIASES.iter().find(|(name, _)| *name == token) {
        return Ok(*root);
    }
    let matches: Vec<(&str, &str)> = SHOW_SECTION_ALIASES
        .iter()
        .copied()
        .filter(|(name, _)| name.starts_with(token))
        .collect();
    match matches.len() {
        1 => Ok(matches[0].1),
        0 => Err(format!("unknown configuration section '{token}'")),
        _ => Err(format!(
            "ambiguous configuration section '{}': {}",
            token,
            matches.iter().map(|(name, _)| *name).collect::<Vec<_>>().join(", ")
        )),
    }
}

fn props_for_root(root: &str) -> &'static [&'static str] {
    match root {
        "site" => SITE_PROPS,
        "syslog" => SYSLOG_PROPS,
        "ui-user" => UI_USER_PROPS,
        "api-key" => API_KEY_PROPS,
        "ssid-profile" => SSID_PROPS,
        "radio-profile" => RADIO_PROFILE_PROPS,
        "vlan" => VLAN_PROPS,
        "ap-group" => GROUP_PROPS,
        "ap" => AP_PROPS,
        "blacklist" => BLACKLIST_PROPS,
        "client-role" => CLIENT_ROLE_PROPS,
        "area" => AREA_PROPS,
        "mdns-device" => MDNS_DEVICE_PROPS,
        _ => &[],
    }
}

fn resolve_path_args(args: &[String]) -> Result<Vec<String>, String> {
    if args.is_empty() {
        return Ok(Vec::new());
    }
    // Accept the full KDL container form too: `ui-users ui-user admin ...`.
    let normalized;
    let args: &[String] = if args.len() >= 2 && args[0] == "ui-users" && args[1] == "ui-user" {
        normalized = [vec!["ui-user".to_string()], args[2..].to_vec()].concat();
        &normalized
    } else if args.len() >= 2 && args[0] == "api-keys" && args[1] == "api-key" {
        normalized = [vec!["api-key".to_string()], args[2..].to_vec()].concat();
        &normalized
    } else {
        args
    };
    let root = unique_prefix(&args[0], ROOTS).map_err(|e| format!("config root: {e}"))?;
    let mut out = vec![root.to_string()];
    let rest = &args[1..];
    if rest.is_empty() {
        return Ok(out);
    }
    if root == "site" {
        let prop = unique_prefix(&rest[0], SITE_PROPS)?;
        out.push(prop.to_string());
        out.extend(rest[1..].iter().cloned());
        return Ok(out);
    }
    if root == "syslog" {
        let prop = unique_prefix(&rest[0], SYSLOG_PROPS)?;
        out.push(prop.to_string());
        out.extend(rest[1..].iter().cloned());
        return Ok(out);
    }
    out.push(rest[0].clone());
    if rest.len() < 2 {
        return Ok(out);
    }
    if root == "client-role" && rest[1] == "acl" {
        out.push("acl".into());
        if rest.len() >= 3 && rest[2] == "rule" {
            out.push("rule".into());
            if rest.len() >= 4 {
                out.push(rest[3].clone());
            }
            if rest.len() >= 5 {
                let field = unique_prefix(&rest[4], CLIENT_ROLE_RULE_PROPS)?;
                out.push(field.to_string());
                out.extend(rest[5..].iter().cloned());
            } else {
                out.extend(rest[4..].iter().cloned());
            }
        } else {
            out.extend(rest[2..].iter().cloned());
        }
        return Ok(out);
    }
    let props = props_for_root(root);
    let prop = unique_prefix(&rest[1], props)?;
    out.push(prop.to_string());
    if (root == "ap-group" || root == "ap") && prop == "radio" {
        if let Some(band_tok) = rest.get(2) {
            let band = unique_prefix(band_tok, BANDS)?;
            out.push(band.to_string());
            if let Some(child_tok) = rest.get(3) {
                let child = unique_prefix(child_tok, RADIO_CHILDREN)?;
                out.push(child.to_string());
                out.extend(rest[4..].iter().cloned());
            } else {
                out.extend(rest[3..].iter().cloned());
            }
        } else {
            out.extend(rest[2..].iter().cloned());
        }
    } else if root == "vlan" && prop == "routed-interface" {
        if let Some(child_tok) = rest.get(2) {
            let child = unique_prefix(child_tok, ROUTED_INTERFACE_PROPS)?;
            out.push(child.to_string());
            out.extend(rest[3..].iter().cloned());
        } else {
            out.extend(rest[2..].iter().cloned());
        }
    } else {
        out.extend(rest[2..].iter().cloned());
    }
    Ok(out)
}

fn set_path_and_value(rest: &[String]) -> Option<(String, String)> {
    if rest.len() < 2 { return None; }
    // `set area <name>` creates a bare area node; it has no value token.
    if rest.len() == 2 && rest[0] == "area" {
        return Some((format!("area.{}", rest[1]), String::new()));
    }
    if rest.len() >= 6
        && rest[0] == "ap-group"
        && rest[2] == "radio"
        && rest[4] == "allowed-channels"
    {
        return Some((rest[..5].join("."), rest[5..].join(",")));
    }
    Some((rest[..rest.len() - 1].join("."), rest.last().cloned().unwrap_or_default()))
}

fn resolve_command_tokens(args: &[String]) -> Result<Vec<String>, String> {
    if args.is_empty() {
        return Ok(Vec::new());
    }
    let cmd = unique_prefix(&args[0], COMMANDS).map_err(|e| format!("command: {e}"))?;
    let mut out = vec![cmd.to_string()];
    match cmd {
        "show" => {
            if let Some(tok) = args.get(1) {
                let sub = unique_prefix(tok, SHOW_SUBS)?;
                out.push(sub.to_string());
                out.extend(args[2..].iter().cloned());
            }
        }
        "load" => {
            if let Some(tok) = args.get(1) {
                let mode = unique_prefix(tok, LOAD_MODES)?;
                out.push(mode.to_string());
                out.extend(args[2..].iter().cloned());
            }
        }
        "git" => {
            if let Some(tok) = args.get(1) {
                let sub = unique_prefix(tok, GIT_SUBS)?;
                out.push(sub.to_string());
                out.extend(args[2..].iter().cloned());
            }
        }
        "set" | "delete" => {
            out.extend(resolve_path_args(&args[1..])?);
        }
        "commit" => {
            let mut i = 1usize;
            while i < args.len() {
                let tok = &args[i];
                match unique_prefix(tok, COMMIT_OPTS)? {
                    "comment" => {
                        out.push("comment".into());
                        out.extend(args[i + 1..].iter().cloned());
                        break;
                    }
                    "confirmed" => {
                        out.push("confirmed".into());
                        if let Some(v) = args.get(i + 1) {
                            out.push(v.clone());
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    other => {
                        out.push(other.to_string());
                        i += 1;
                    }
                }
            }
        }
        _ => out.extend(args[1..].iter().cloned()),
    }
    Ok(out)
}

fn is_bool_prop(prop: &str) -> bool {
    matches!(
        prop,
        "tagged" | "dynamic-vlan" | "ft" | "okc" | "client-isolation" |
        "ap-ipsec" | "ap-wireguard" | "ofdma" | "mu-mimo" | "airtime-fairness" |
        "disabled" | "enabled" | "dhcp" | "router-advertisements"
    )
}

fn value_options_for(root: &str, prop: &str) -> Vec<&'static str> {
    match prop {
        "base-acl" => BASE_ACLS.to_vec(),
        "action" => vec!["accept", "drop"],
        "protocol" => vec!["tcp", "udp", "icmp", "icmpv6", "any"],
        "tunnel-mode" => TUNNEL_MODES.to_vec(),
        "encryption" => ENCRYPTION_MODES.to_vec(),
        "role" => {
            if root == "api-key" { API_KEY_ROLES.to_vec() } else { UI_ROLES.to_vec() }
        }
        "channel-width" => CHANNEL_WIDTHS.to_vec(),
        "htmode" => HTMODES.to_vec(),
        "antenna-profile" => ANTENNA_PROFILES.to_vec(),
        "min-rate" | "basic-rate" => DATA_RATES.to_vec(),
        _ if is_bool_prop(prop) => BOOL_VALUES.to_vec(),
        _ => Vec::new(),
    }
}

fn value_description(_root: &str, prop: &str, opt: &str) -> &'static str {
    match prop {
        "tunnel-mode" => match opt {
            "gre-raw-crypted" => "Raw 802.11 frames encrypted by the client; all crypto on controllers, APs need not be trusted",
            "gre-decrypted" => "GRE tunnel; plaintext unless ap-ipsec or ap-wireguard is enabled",
            "vxlan" => "VXLAN tunnel; plaintext unless ap-ipsec or ap-wireguard is enabled",
            "local-breakout" => "Bridge directly to the local Ethernet port; never encrypted",
            _ => "Tunnel mode",
        },
        "encryption" => match opt {
            "wpa2-psk" => "WPA2-Personal (PSK, CCMP)",
            "wpa2-enterprise" => "WPA2-Enterprise (802.1X, CCMP)",
            "wpa3-enterprise" => "WPA3-Enterprise (802.1X, CCMP/GCMP, PMF required)",
            "wpa3-sae" => "WPA3-Personal / SAE (CCMP/GCMP, PMF required)",
            "open" => "Open / unencrypted (no WPA/RSN)",
            "enhanced-open" => "Enhanced Open / OWE (Blind, anonymous encryption; everyone can spoof)",
            "open+enhanced-open" => "Open + Enhanced Open (OWE transition): visible open BSS plus hidden OWE BSS; doubles the beacons per radio",
            _ => "Wireless encryption mode",
        },
        "role" => match opt {
            "redacted-viewer" => "Read-only access with secrets redacted",
            "full-viewer" => "Read-only access including configuration secrets",
            "redacted-viewer+basic-operations" => "Redacted viewer plus kick and reauth",
            "admin" => "Full administrator access",
            _ => "Role",
        },
        "channel-width" => "Channel width in MHz",
        "htmode" => "HT/VHT/HE/EHT mode and channel width",
        "antenna-profile" => match opt {
            "ceiling-omni" => "Ceiling-mounted omnidirectional AP (3 dBi default)",
            "omni" => "Omnidirectional AP (3 dBi default)",
            "wall-panel" => "Wall-mounted panel AP, azimuth is outward normal (6 dBi default)",
            "directional" => "Directional AP, azimuth/elevation select boresight (8 dBi default)",
            _ => "Antenna profile",
        },
        "min-rate" | "basic-rate" => "Rate in Mbps",
        _ if is_bool_prop(prop) => match opt {
            "enable" => "Enable",
            "disable" => "Disable",
            _ => "Boolean value",
        },
        _ => "Available value",
    }
}

/// If `tokens` ends at a `set` value position, return (root, property).
fn active_value_context(tokens: &[&str]) -> Option<(&'static str, String)> {
    if tokens.is_empty() || unique_prefix(tokens[0], COMMANDS).ok() != Some("set") {
        return None;
    }
    let rest = &tokens[1..];
    if rest.is_empty() {
        return None;
    }
    if rest[0] == "ui-users" && rest.len() >= 2 && rest[1] == "ui-user" {
        if rest.len() >= 4 {
            let prop = unique_prefix(rest[3], UI_USER_PROPS).ok()?;
            return Some(("ui-user", prop.to_string()));
        }
        return None;
    }
    if rest[0] == "api-keys" && rest.len() >= 2 && rest[1] == "api-key" {
        if rest.len() >= 4 {
            let prop = unique_prefix(rest[3], API_KEY_PROPS).ok()?;
            return Some(("api-key", prop.to_string()));
        }
        return None;
    }
    let root = unique_prefix(rest[0], ROOTS).ok()?;
    if root == "site" {
        if rest.len() >= 2 {
            let prop = unique_prefix(rest[1], SITE_PROPS).ok()?;
            return Some(("site", prop.to_string()));
        }
        return None;
    }
    if root == "syslog" {
        if rest.len() >= 2 {
            let prop = unique_prefix(rest[1], SYSLOG_PROPS).ok()?;
            return Some(("syslog", prop.to_string()));
        }
        return None;
    }
    if root == "client-role" {
        if rest.len() >= 5 && rest[2] == "acl" && rest[3] == "rule" {
            let prop = unique_prefix(rest[5], CLIENT_ROLE_RULE_PROPS).ok()?;
            return Some(("client-role", prop.to_string()));
        }
        if rest.len() >= 3 {
            let prop = unique_prefix(rest[2], CLIENT_ROLE_PROPS).ok()?;
            return Some(("client-role", prop.to_string()));
        }
        return None;
    }
    if root == "ssid-profile" && rest.len() >= 5 && rest[2] == "private-psk" {
        let prop = unique_prefix(rest[4], PRIVATE_PSK_PROPS).ok()?;
        return Some((root, prop.to_string()));
    }
    let props = props_for_root(root);
    if rest.len() >= 3 && rest[2] != "radio" {
        let prop = unique_prefix(rest[2], props).ok()?;
        if root == "vlan" && prop == "routed-interface" && rest.len() >= 4 {
            let child = unique_prefix(rest[3], ROUTED_INTERFACE_PROPS).ok()?;
            return Some((root, child.to_string()));
        }
        return Some((root, prop.to_string()));
    }
    if (root == "ap-group" || root == "ap") && rest.len() >= 5 && rest[2] == "radio" {
        let prop = unique_prefix(rest[4], RADIO_CHILDREN).ok()?;
        return Some((root, prop.to_string()));
    }
    None
}

fn value_options_with_context(root: &str, prop: &str, ctx: &CompletionContext) -> Vec<String> {
    if root == "ap" && prop == "ap-group" {
        return ctx.ap_groups.clone();
    }
    if root == "ssid-profile" && prop == "vlan" {
        return ctx.vlans.clone();
    }
    if root == "ssid-profile" && prop == "client-role" {
        return ctx.client_roles.clone();
    }
    value_options_for(root, prop).iter().map(|s| (*s).to_string()).collect()
}

fn path_completion(rest: &[&str], ctx: &CompletionContext, with_values: bool) -> Vec<String> {
    if rest.is_empty() {
        return ROOTS.iter().map(|s| (*s).to_string()).collect();
    }
    if rest[0] == "ui-users" {
        if rest.len() == 1 { return vec!["ui-user".to_string()]; }
        if rest[1] == "ui-user" {
            if rest.len() == 2 { return ctx.ui_users.clone(); }
            if rest.len() == 3 { return UI_USER_PROPS.iter().map(|s| (*s).to_string()).collect(); }
            if with_values && rest.len() == 4 {
                let Ok(prop) = unique_prefix(rest[3], UI_USER_PROPS) else { return Vec::new(); };
                return value_options_with_context("ui-user", prop, ctx);
            }
        }
        return Vec::new();
    }
    if rest[0] == "client-role" {
        if rest.len() == 1 { return ctx.client_roles.clone(); }
        if rest.len() == 2 { return CLIENT_ROLE_PROPS.iter().map(|s| (*s).to_string()).collect(); }
        if rest.len() >= 3 && rest[2] == "acl" {
            if rest.len() == 3 { return vec!["rule".to_string()]; }
            if rest.len() == 4 { return vec!["<rule-name>".to_string()]; }
            if rest.len() == 5 { return CLIENT_ROLE_RULE_PROPS.iter().map(|s| (*s).to_string()).collect(); }
            if with_values && rest.len() == 6 {
                let Ok(field) = unique_prefix(rest[5], CLIENT_ROLE_RULE_PROPS) else { return Vec::new(); };
                return value_options_for("client-role", field).iter().map(|s| (*s).to_string()).collect();
            }
            return Vec::new();
        }
        if with_values && rest.len() == 3 {
            let Ok(prop) = unique_prefix(rest[2], CLIENT_ROLE_PROPS) else { return Vec::new(); };
            return value_options_with_context("client-role", prop, ctx);
        }
        return Vec::new();
    }
    if rest[0] == "api-keys" {
        if rest.len() == 1 { return vec!["api-key".to_string()]; }
        if rest[1] == "api-key" {
            if rest.len() == 2 { return ctx.api_keys.clone(); }
            if rest.len() == 3 { return API_KEY_PROPS.iter().map(|s| (*s).to_string()).collect(); }
            if with_values && rest.len() == 4 {
                let Ok(prop) = unique_prefix(rest[3], API_KEY_PROPS) else { return Vec::new(); };
                return value_options_with_context("api-key", prop, ctx);
            }
        }
        return Vec::new();
    }
    let Ok(root) = unique_prefix(rest[0], ROOTS) else {
        return Vec::new();
    };
    if rest.len() == 1 {
        if root == "site" {
            return SITE_PROPS.iter().map(|s| (*s).to_string()).collect();
        }
        return ctx.names_for_root(root);
    }
    if root == "site" {
        if with_values && rest.len() == 2 {
            let Ok(prop) = unique_prefix(rest[1], SITE_PROPS) else { return Vec::new(); };
            return value_options_with_context("site", prop, ctx);
        }
        return Vec::new();
    }
    if root == "syslog" {
        if rest.len() == 1 {
            return SYSLOG_PROPS.iter().map(|s| (*s).to_string()).collect();
        }
        if with_values && rest.len() == 2 {
            let Ok(prop) = unique_prefix(rest[1], SYSLOG_PROPS) else { return Vec::new(); };
            return value_options_with_context("syslog", prop, ctx);
        }
        return Vec::new();
    }
    let props = props_for_root(root);
    if rest.len() == 2 {
        return props.iter().map(|s| (*s).to_string()).collect();
    }
    let Ok(prop) = unique_prefix(rest[2], props) else {
        return Vec::new();
    };
    if (root == "ap-group" || root == "ap") && prop == "radio" {
        if rest.len() == 3 {
            return BANDS.iter().map(|s| (*s).to_string()).collect();
        }
        if rest.len() == 4 {
            return RADIO_CHILDREN.iter().map(|s| (*s).to_string()).collect();
        }
        if rest.len() == 5 {
            return match rest[4] {
                "ssid" => ctx.ssid_profiles.clone(),
                "radio-profile" => ctx.radio_profiles.clone(),
                _ => Vec::new(),
            };
        }
        return Vec::new();
    }
    if root == "vlan" && prop == "routed-interface" {
        if rest.len() == 3 {
            return ROUTED_INTERFACE_PROPS.iter().map(|s| (*s).to_string()).collect();
        }
        if rest.len() == 4 {
            let Ok(child) = unique_prefix(rest[3], ROUTED_INTERFACE_PROPS) else { return Vec::new(); };
            if with_values {
                return value_options_with_context(root, child, ctx);
            }
        }
        return Vec::new();
    }
    if root == "ssid-profile" && prop == "private-psk" {
        if rest.len() == 3 {
            return vec!["<ppsk-name>".to_string()];
        }
        if rest.len() == 4 {
            return PRIVATE_PSK_PROPS.iter().map(|s| (*s).to_string()).collect();
        }
        if rest.len() == 5 {
            let Ok(field) = unique_prefix(rest[4], PRIVATE_PSK_PROPS) else { return Vec::new(); };
            if with_values {
                return value_options_with_context(root, field, ctx);
            }
        }
        return Vec::new();
    }
    if with_values && rest.len() == 3 {
        return value_options_with_context(root, prop, ctx);
    }
    Vec::new()
}

fn placeholder_options(tokens: &[&str]) -> Vec<(&'static str, &'static str)> {
    match tokens {
        ["show", "aps"] => vec![("<ap-name>", "AP name for detailed status and clients")],
        ["show", "clients", "sta"] => vec![("<mac>", "Client MAC address or prefix")],
        ["show", "clients", "username"] => vec![("<user>", "RADIUS username")],
        ["show", "pmk"] => vec![("[<client-prefix>]", "Optional client MAC prefix")],
        ["show", "mdns"] => vec![("[<filter>]", "Optional service/device filter")],
        ["show", "configuration", _] => vec![("<name>", "Configuration item name")],
        ["kick" | "reauth"] | ["set" | "delete", "blacklist"] => vec![("<mac>", "Client MAC address")],
        ["get-pmk"] => vec![("<client>", "Client MAC address")],
        ["get-field"] => vec![("<client>", "Client MAC address"), ("<field>", "State field name")],
        ["get-field", _] => vec![("<field>", "State field name")],
        ["set-field"] => vec![("<client>", "Client MAC address"), ("<field>", "State field name"), ("<json-value>", "JSON value")],
        ["set-field", _] => vec![("<field>", "State field name"), ("<json-value>", "JSON value")],
        ["set-field", _, _] => vec![("<json-value>", "JSON value")],
        ["disconnect"] => vec![("<ap-ip>", "AP IP address"), ("<client-mac>", "Client MAC address"), ("[<port>]", "RADIUS port (default 3799)"), ("[<secret>]", "RADIUS shared secret")],
        ["client-address-add"] => vec![("<ap-ip>", "AP IP address"), ("<client-mac>", "Client MAC address"), ("<client-ip>", "Client IPv4/IPv6 address")],
        ["load", "override" | "merge"] => vec![("<file>", "Configuration file path")],
        ["rollback"] => vec![("[<n>]", "Number of commits to roll back (default 1)")],
        ["set" | "delete", "ui-user"] => vec![("<username>", "UI username")],
        ["set" | "delete", "api-key"] => vec![("<name>", "API key name")],
        ["set" | "delete", "vlan"] => vec![("<vlan-name|id>", "VLAN name or numeric id")],
        ["set" | "delete", "client-role"] => vec![("<role-name>", "Client role name")],
        ["set" | "delete", "ap"] => vec![("<ap-name>", "AP name")],
        ["set" | "delete", "ssid-profile"] => vec![("<profile>", "SSID profile name")],
        ["set" | "delete", "radio-profile"] => vec![("<profile>", "Radio profile name")],
        ["set" | "delete", "ap-group"] => vec![("<ap-group>", "AP group name")],
        _ => Vec::new(),
    }
}

fn completion_options(tokens: &[&str], ctx: &CompletionContext) -> Vec<String> {
    if let Some(pipe_pos) = tokens.iter().rposition(|t| *t == "|") {
        let stage = &tokens[pipe_pos + 1..];
        if stage.is_empty() {
            return PIPE_STAGES.iter().map(|s| (*s).to_string()).collect();
        }
        if let Ok(first) = unique_prefix(stage[0], PIPE_STAGES) {
            if first == "display" && stage.len() == 1 {
                return vec!["set".to_string()];
            }
        }
        return Vec::new();
    }
    if tokens.is_empty() {
        return COMMANDS.iter().map(|s| (*s).to_string()).collect();
    }
    let Ok(cmd) = unique_prefix(tokens[0], COMMANDS) else {
        return Vec::new();
    };
    let rest = &tokens[1..];
    match cmd {
        "show" => {
            if rest.is_empty() {
                return SHOW_SUBS.iter().map(|s| (*s).to_string()).collect();
            }
            if unique_prefix(rest[0], SHOW_SUBS).ok() == Some("configuration") {
                if rest.len() == 1 {
                    return SHOW_CONFIG_SECTIONS.iter().map(|s| (*s).to_string()).collect();
                }
                let Ok(root) = resolve_show_section(rest[1]) else { return Vec::new(); };
                if rest.len() == 2 {
                    if root == "syslog" {
                        return SYSLOG_PROPS.iter().map(|s| (*s).to_string()).collect();
                    }
                    return ctx.names_for_root(root);
                }
                if rest.len() == 3 {
                    return props_for_root(root).iter().map(|s| (*s).to_string()).collect();
                }
            }
            if unique_prefix(rest[0], SHOW_SUBS).ok() == Some("clients") && rest.len() == 1 {
                return vec!["sta".into(), "username".into(), "troubled".into()];
            }
            if unique_prefix(rest[0], SHOW_SUBS).ok() == Some("aps") && rest.len() == 1 {
                return ctx.aps.clone();
            }
            if unique_prefix(rest[0], SHOW_SUBS).ok() == Some("controllers") && rest.len() == 1 {
                return vec!["detail".into()];
            }
            if unique_prefix(rest[0], SHOW_SUBS).ok() == Some("commit") && rest.len() == 1 {
                return SHOW_COMMIT_SUBS.iter().map(|s| (*s).to_string()).collect();
            }
            Vec::new()
        }
        "load" => {
            if rest.is_empty() {
                return LOAD_MODES.iter().map(|s| (*s).to_string()).collect();
            }
            Vec::new()
        }
        "git" => {
            if rest.is_empty() {
                return GIT_SUBS.iter().map(|s| (*s).to_string()).collect();
            }
            Vec::new()
        }
        "commit" => {
            if rest.iter().any(|t| unique_prefix(t, COMMIT_OPTS).ok() == Some("comment")) {
                return Vec::new();
            }
            if rest.last().is_some_and(|t| unique_prefix(t, COMMIT_OPTS).ok() == Some("confirmed")) {
                return Vec::new();
            }
            COMMIT_OPTS.iter().map(|s| (*s).to_string()).collect()
        }
        "set" | "delete" => path_completion(rest, ctx, cmd == "set"),
        _ => Vec::new(),
    }
}

/// Complete the token at the end of `line`. Returns the completed line and,
/// when ambiguous, the matching candidates to display.
fn complete_line(line: &str, ctx: &CompletionContext) -> (String, Vec<String>) {
    let start = line.rfind(' ').map_or(0, |i| i + 1);
    let before = &line[..start];
    let prefix = &line[start..];
    let tokens: Vec<&str> = before.split_whitespace().collect();
    let options = completion_options(&tokens, ctx);
    let matches: Vec<String> = options
        .iter()
        .filter(|o| o.starts_with(prefix))
        .map(std::string::ToString::to_string)
        .collect();
    if let Some(exact) = matches.iter().find(|m| m.as_str() == prefix) {
        return (format!("{before}{exact} "), Vec::new());
    }
    if matches.len() == 1 {
        return (format!("{before}{} ", matches[0]), Vec::new());
    }
    if matches.len() > 1 {
        let mut common = matches[0].clone();
        for m in &matches[1..] {
            let n = common
                .chars()
                .zip(m.chars())
                .take_while(|(a, b)| a == b)
                .count();
            common.truncate(n);
        }
        return (format!("{before}{common}"), matches);
    }
    (line.to_string(), Vec::new())
}

fn command_usage(cmd: &str) -> &'static str {
    match cmd {
        "show" => "show configuration|candidate|diff|clients|aps [<ap-name>]|controllers [detail]|mdns [<filter>]|client-addresses|radius-accounting|pmk [<client-prefix>]|commit log|history",
        "configure" => "configure",
        "set" => "set <path...> <value>",
        "delete" => "delete <path...>",
        "load" => "load override|merge <file>",
        "commit" => "commit [check] [comment <text>] [confirmed <minutes>]",
        "confirm" => "confirm",
        "rollback" => "rollback [<n>]",
        "discard" => "discard",
        "git" => "git status|push|pull",
        "reload" => "reload",
        "health" => "health",
        "snapshot" => "snapshot",
        "get-field" => "get-field <client> <field>",
        "set-field" => "set-field <client> <field> <json-value> [<ttl-ms>]",
        "get-pmk" => "get-pmk <client>",
        "expire" => "expire",
        "disconnect" => "disconnect <ap-ip> <client-mac> [<port>] [<secret>]",
        "client-address-add" => "client-address-add <ap-ip> <client-mac> <client-ip>",
        "kick" => "kick <mac>",
        "reauth" => "reauth <mac>",
        "help" => "help [<command...>]",
        "exit" => "exit",
        _ => "",
    }
}

fn command_description(cmd: &str) -> &'static str {
    match cmd {
        "configure" => "Interactive configure mode with tab completion and ? help",
        "show" => "Show active/candidate configuration, diff, commit log/history, clients, APs, controllers, mDNS, client addresses, RADIUS accounting or PMKs",
        "set" => "Set a candidate configuration path (e.g. set ui-user admin password <pw>)",
        "delete" => "Delete a candidate configuration path",
        "load" => "Load candidate configuration from a file (override or merge)",
        "commit" => "Validate/commit the candidate (check, comment, confirmed)",
        "confirm" => "Confirm a commit-confirmed change",
        "rollback" => "Load a previous committed configuration into the candidate",
        "discard" => "Discard the candidate configuration",
        "git" => "Inspect, push or pull configuration git state",
        "reload" => "Reload local fleet.kdl and reconcile controller state",
        "health" => "Show controller health",
        "snapshot" => "Dump the live state snapshot",
        "get-field" => "Read a state field for a client",
        "set-field" => "Set a state field for a client (optional TTL)",
        "get-pmk" => "Read the current PMK for a client",
        "expire" => "Run TTL and stale-client expiry sweep now",
        "disconnect" => "Send a RADIUS Disconnect-Request for a client",
        "client-address-add" => "Add a client MAC/IPv4/IPv6 address mapping",
        "kick" => "Disconnect a client from all APs",
        "reauth" => "Force a client to reauthenticate",
        "help" => "Show context help with available options and descriptions",
        "exit" => "Leave interactive configure mode",
        _ => "Available option",
    }
}
fn option_description(tokens: &[&str], opt: &str) -> &'static str {
    if let Some((root, prop)) = active_value_context(tokens) {
        if value_options_for(root, &prop).iter().any(|v| *v == opt) {
            return value_description(root, &prop, opt);
        }
    }
    let first = tokens.first().copied().unwrap_or("");
    if first == "show" {
        if tokens.get(1).is_some_and(|t| *t == "commit") {
            return match opt {
                "log" => "List configuration commits",
                "history" => "Show configuration commit history with patches",
                _ => "Available option",
            };
        }
        return match opt {
            "configuration" => "Show active fleet.kdl configuration, or a section/name/path within it",
            "candidate" => "Show candidate configuration",
            "diff" => "Show unified diff candidate vs active",
            "clients" => "Show central client table; sta <mac> for detail, username <user> for one user's sessions, troubled for flagged clients",
            "aps" => "Show APs, or detailed status/clients for one AP: show aps <ap-name>",
            "controllers" => "Show controllers, mgmt/VTEP IPs and uplink health",
            "detail" => "Add routed-interface and per-controller IP detail",
            "sta" => "Full detail for one STA: device, session, auth, trouble, timings, fingerprints",
            "username" => "All sessions of one username; a single match gets the detail view",
            "troubled" => "Only clients with trouble flags or on the operator blacklist",
            "mdns" => "Show passive mDNS device/service database per VLAN",
            "client-addresses" => "List client MAC/IPv4/IPv6 address mappings",
            "radius-accounting" => "List live RADIUS accounting session records",
            "pmk" => "List PMKs (optional client prefix)",
            "commit" => "Show configuration commit log or history",
            "site" => "Site-wide settings",
            "syslog" => "Remote syslog-TLS forwarding",
            "areas" | "area" => "Named coverage areas",
            "mdns-devices" | "mdns-device" => "Approved mDNS devices",
            "ui-users" | "ui-user" => "Browser UI user accounts",
            "api-keys" | "api-key" => "Bearer API keys",
            "vlans" | "vlan" => "VLANs, controller ports and routed interfaces",
            "radio-profiles" | "radio-profile" => "Radio profiles",
            "ssid-profiles" | "ssid-profile" => "SSID profiles",
            "ap-groups" | "ap-group" => "AP groups",
            "ap" => "Access points",
            "blacklist" => "Persistent client MAC blacklist",
            "client-role" | "client-roles" => "Client policy role (base ACL, VLAN override, rules)",
            _ => "Available option",
        };
    }
    if first == "load" {
        return match opt {
            "override" => "Replace the candidate with the file contents",
            "merge" => "Merge the file into the candidate",
            _ => "Available option",
        };
    }
    if first == "commit" {
        return match opt {
            "check" => "Validate the candidate without committing",
            "comment" => "Attach a comment to the commit",
            "confirmed" => "Commit with automatic rollback unless confirmed in N minutes",
            _ => "Available option",
        };
    }
    if first == "git" {
        return match opt {
            "status" => "Show configuration git status",
            "push" => "Push configuration commits to the configured remote",
            "pull" => "Poll/pull the configured upstream branch",
            _ => "Available option",
        };
    }
    if first == "set" || first == "delete" {
        // Root token
        if tokens.len() <= 1 {
            return match opt {
                "site" => "Site-wide settings",
                "syslog" => "Remote syslog-TLS forwarding (enabled, host, port, ca, cert, key, facility)",
                "ui-user" => "Browser UI user account (password-hash, role, disabled)",
                "api-key" => "Bearer API key for automation/MCP (key plaintext, key-generate, role)",
                "ssid-profile" => "SSID/security/VLAN/tunnel profile",
                "radio-profile" => "Radio channel/width/power/rates/OFDMA/DTIM profile",
                "vlan" => "VLAN VNI, controller ports and routed-interface configuration",
                "ap-group" => "Group defaults for APs/radios/SSID profiles",
                "ap" => "Per-AP identity, placement, overrides and profiles",
                "blacklist" => "Persistent client MAC blacklist entry (reason)",
                "client-role" => "Client policy role assigned by RADIUS Filter-Id",
                _ => "Configuration root",
            };
        }
        // Properties under a root or AP/AP-group radio
        return match opt {
            "password" => "Set the UI user's password (Argon2id-hashed locally into password-hash)",
            "password-hash" => "Argon2id password hash (legacy pbkdf2-sha256 accepted)",
            "key-generate" => "Generate a random API key token and print it once",
            "role" => "Role: redacted-viewer, full-viewer, redacted-viewer+basic-operations or admin",
            "disabled" => "Disable this UI user account",
            "enabled" => "Enable/disable this feature",
            "host" => "Remote host",
            "port" => "TCP port",
            "ca" | "cert" => "TLS CA/client certificate path",
            "key" if tokens.iter().any(|t| *t == "syslog") => "TLS client key path",
            "facility" => "Syslog facility (e.g. local0)",
            "reason" => "Reason for a blacklist entry",
            "private-psk" => "Named private PSK entry (optional MAC, VLAN, client-role)",
            "base-acl" => "Base client ACL (outbound-only, none, default-deny)",
            "source-prefix" => "Source CIDR prefix match for a client-role rule",
            "destination-prefix" => "Destination CIDR prefix match for a client-role rule",
            "protocol" => "Protocol match (tcp, udp, icmp, icmpv6, any)",
            "source-port" | "destination-port" => "TCP/UDP port match",
            "action" => "Rule action (accept, drop)",
            "name" => "Name",
            "site" => "Site assignment (references a site node)",
            "country" => "Regulatory country code",
            "probe-domain" => "Domain used for active DNS/internet probes",
            "name-server" => "DNS resolver address inherited by routed interfaces",
            "ssid" => "SSID profile reference or SSID value",
            "encryption" => "Wireless encryption mode (wpa2-psk, wpa2-enterprise, wpa3-enterprise, wpa3-sae, open, enhanced-open, open+enhanced-open); open+enhanced-open doubles beacons per radio",
            "tunnel-mode" => "Tunnel mode (local-breakout, vxlan, gre-raw-crypted, gre-decrypted, ipsec)",
            "dtim-period" => "DTIM period (default 5)",
            "key" => "Pre-shared key",
            "radius-server" | "radius-secret" => "RADIUS server/secret for enterprise SSID",
            "vlan" => "Default VLAN name (or numeric VLAN id)",
            "dynamic-vlan" => "Honor RADIUS Tunnel-Private-Group-ID",
            "ft" | "ieee80211r" => "Enable 802.11r fast BSS transition (FT-EAP/FT-PSK/FT-SAE)",
            "okc" => "Enable Opportunistic Key Caching (PMKSA distribution to neighbor APs)",
            "client-isolation" => "Block direct client-to-client traffic inside this BSS",
            "htmode" => "HT/VHT/HE/EHT mode and channel width (e.g. HE80)",
            "channel" => "Primary channel number",
            "channel-width" => "Channel width in MHz (20/40/80/160/320)",
            "allowed-channels" => "Allowed channel list for RF planning (space/comma separated)",
            "txpower" => "Transmit power in dBm (0..33)",
            "min-rate" | "basic-rate" => "Minimum/basic rate in Mbps (6..54, no 802.11b)",
            "ofdma" => "Enable/disable HE/EHT OFDMA",
            "mu-mimo" => "Enable/disable MU-MIMO beamformer",
            "airtime-fairness" => "Enable/disable airtime fairness",
            "beacon-interval" => "Beacon interval in TU (20..1000)",
            "vlan-id" => "IEEE 802.1Q VLAN id (1..4094)",
            "vni" => "EVPN/VXLAN VNI",
            "tagged" => "Legacy tagged VLAN flag",
            "controller-port" => "Controller physical port bridged to this VLAN: <ifname> tagged|untagged",
            "routed-interface" => "Controller routed interface (subnet-ipv4, subnet-ipv6, dhcp, ipv6-only-preferred, dhcp-relay, router-advertisements, name-server)",
            "subnet-ipv4" => "Routed interface IPv4 subnet CIDR",
            "subnet-ipv6" => "Routed interface IPv6 subnet CIDR",
            "dhcp" => "Enable/disable managed DHCPv4 service on the routed interface",
            "ipv6-only-preferred" => "RFC 8925 IPv6-Only Preferred option seconds",
            "dhcp-relay" => "External DHCPv4 relay server address",
            "router-advertisements" => "Enable/disable IPv6 router advertisements with DNS/RDNSS on the routed interface",
            "subnet" => "Legacy per-device VLAN subnet CIDR",
            "ap-ipsec" => "Enable/disable IPsec transport for the AP",
            "ap-wireguard" => "Enable/disable WireGuard transport for the AP (exclusive with ap-ipsec)",
            "mtu" => "Tunnel/underlay MTU",
            "floor" => "Floorplan floor id",
            "position" => "Floorplan x,y position in millimetres",
            "height" => "AP mounting height in millimetres",
            "facing" => "AP antenna facing azimuth in degrees (0=north, clockwise)",
            "azimuth" => "AP antenna azimuth in degrees (0=north, clockwise)",
            "elevation" => "AP antenna elevation in degrees (-90=down, 0=horizon)",
            "antenna-gain" => "AP antenna gain in dBi (overrides antenna-profile default)",
            "antenna-profile" => "Antenna model: ceiling-omni, omni, wall-panel, directional",
            "uci" => "Extra OpenWrt UCI key/value",
            "radio" => "Per-band radio assignment/override",
            "radio-profile" => "Radio profile reference",
            "ap-group" => "AP group membership",
            "ssid-profile" => "SSID profile reference",
            _ => "Configuration property",
        };
    }
    if opt == "display" { return "Render configuration as CLI set statements"; }
    if opt == "no-pager" { return "Disable output paging"; }
    if opt == "grep" { return "Filter output with a regular expression"; }
    if opt == "compare" { return "Compare two outputs"; }
    if opt == "radio" { return "Per-band radio (2g/5g/6g)"; }
    if opt == "2g" || opt == "5g" || opt == "6g" { return "Radio band"; }
    "Available option"
}

fn help_text(line: &str, ctx: &CompletionContext) -> String {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut out = String::new();
    if tokens.is_empty() {
        out.push_str("Commands:\n");
        for cmd in COMMANDS {
            out.push_str(&format!("  {:<58} {}\n", command_usage(cmd), command_description(cmd)));
        }
        out.push_str("Use TAB to complete, ? for context help. Unambiguous prefixes are accepted.\n");
        return out;
    }
    let options = completion_options(&tokens, ctx);
    if options.is_empty() {
        if let Some((_root, prop)) = active_value_context(&tokens) {
            out.push_str(&format!("Value for '{}': {}\n", prop,
                option_description(&tokens, &prop)));
            out.push_str("Enter a value.\n");
        } else {
            let placeholders = placeholder_options(&tokens);
            if placeholders.is_empty() {
                out.push_str("No further options. Try 'help' or '?' at the start.\n");
            } else {
                out.push_str(&format!("Arguments for '{}':\n", tokens.join(" ")));
                for (name, desc) in placeholders {
                    out.push_str(&format!("  {name:<18} {desc}\n"));
                }
            }
        }
        return out;
    }
    out.push_str(&format!("Options for '{}':\n", tokens.join(" ")));
    for opt in options {
        out.push_str(&format!("  {:<18} {}\n", opt, option_description(&tokens, &opt)));
    }
    out
}

fn parse_https_hostport(api_url: &str) -> Result<(&str, u16), String> {
    let url = api_url
        .strip_prefix("https://")
        .ok_or_else(|| "api_url must start with https://".to_string())?;
    let (hostport, _) = url.split_once('/').unwrap_or((url, ""));
    if let Some(rest) = hostport.strip_prefix('[') {
        let (h, tail) = rest.split_once(']').ok_or_else(|| "bad IPv6 api_url".to_string())?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| "bad port in api_url".to_string())?
        } else {
            443u16
        };
        return Ok((h, port));
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) => Ok((
            h,
            p.parse::<u16>()
                .map_err(|_| "bad port in api_url".to_string())?,
        )),
        None => Ok((hostport, 443u16)),
    }
}

fn render_users_table(users: &[serde_json::Value]) -> String {
    let headers: Vec<String> = vec![
        "STA", "USER", "DEVICE", "OUTER-ID", "SSID", "VLAN", "IPv4", "IPv6", "AP", "OWNER", "DHCPv4 s/c", "RSms", "AUTH", "TROUBLE",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let mut rows: Vec<Vec<String>> = Vec::new();
    for u in users {
        let s = |k: &str| u.get(k).and_then(|v| v.as_str()).map(String::from);
        let n = |k: &str| u.get(k).and_then(serde_json::Value::as_u64).map(|v| v.to_string());
        let row = vec![
            s("mac").unwrap_or_default(),
            s("user").unwrap_or_else(|| "-".into()),
            {
                let ty = s("device_type").unwrap_or_else(|| "-".into());
                match s("device_model_name").or_else(|| s("device_model")) {
                    Some(m) => format!("{ty} ({m})"),
                    None => ty,
                }
            },
            s("outer_identity").unwrap_or_else(|| "-".into()),
            s("ssid").unwrap_or_else(|| "-".into()),
            u.get("vlan").and_then(serde_json::Value::as_u64).map_or_else(|| "-".into(), |v| v.to_string()),
            s("ipv4").unwrap_or_else(|| "-".into()),
            s("ipv6").unwrap_or_else(|| "-".into()),
            s("ap").unwrap_or_else(|| "-".into()),
            s("owner").unwrap_or_else(|| "-".into()),
            match (
                n("dhcpv4_start_delay_ms"),
                n("dhcpv4_done_delay_ms"),
            ) {
                (Some(a), Some(b)) => format!("{a}/{b}"),
                (Some(a), None) => a,
                (None, Some(b)) => format!("?/{b}"),
                _ => "-".into(),
            },
            n("rs_delay_ms").unwrap_or_else(|| "-".into()),
            s("auth_method").unwrap_or_else(|| "-".into()),
            {
                let reasons = u.get("trouble")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","))
                    .unwrap_or_default();
                if reasons.is_empty() { "-".into() } else { reasons }
            },
        ];
        rows.push(row);
    }
    if rows.is_empty() {
        return "(none)\n".into();
    }
    let cols = headers.len();
    let mut widths = vec![0usize; cols];
    for (i, h) in headers.iter().enumerate() {
        widths[i] = h.chars().count();
    }
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let fmt_row = |cells: &[String]| -> String {
        let mut out = String::new();
        for (i, c) in cells.iter().enumerate() {
            if i > 0 {
                out.push_str(" │ ");
            }
            out.push_str(c);
            let pad = widths[i].saturating_sub(c.chars().count());
            for _ in 0..pad {
                out.push(' ');
            }
        }
        out
    };
    let mut out = String::new();
    out.push_str(&fmt_row(&headers));
    out.push('\n');
    for (i, &width) in widths.iter().enumerate().take(cols) {
        if i > 0 {
            out.push_str("─┼─");
        }
        for _ in 0..width {
            out.push('─');
        }
    }
    out.push('\n');
    for row in &rows {
        out.push_str(&fmt_row(row));
        out.push('\n');
    }
    out
}

/// Shared aligned-table renderer (space-padded columns, `│` separators).
fn render_aligned(headers: &[String], rows: &[Vec<String>]) -> String {
    let cols = headers.len();
    let mut widths = vec![0usize; cols];
    for (i, h) in headers.iter().enumerate() {
        widths[i] = h.chars().count();
    }
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let fmt_row = |cells: &[String]| -> String {
        let mut out = String::new();
        for (i, c) in cells.iter().enumerate() {
            if i > 0 {
                out.push_str(" │ ");
            }
            out.push_str(c);
            let pad = widths[i].saturating_sub(c.chars().count());
            for _ in 0..pad {
                out.push(' ');
            }
        }
        out
    };
    let mut out = String::new();
    out.push_str(&fmt_row(headers));
    out.push('\n');
    for (i, &width) in widths.iter().enumerate().take(cols) {
        if i > 0 {
            out.push_str("─┼─");
        }
        for _ in 0..width {
            out.push('─');
        }
    }
    out.push('\n');
    for row in rows {
        out.push_str(&fmt_row(row));
        out.push('\n');
    }
    out
}

fn render_aps_table(aps: &[serde_json::Value]) -> String {
    let headers: Vec<String> = ["AP", "MODEL", "ENDPOINT", "STATUS", "2G", "5G", "6G", "TOTAL"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut rows: Vec<Vec<String>> = Vec::new();
    for a in aps {
        let s = |k: &str| a.get(k).and_then(|v| v.as_str()).map(String::from);
        let n = |k: &str| a.get(k).and_then(serde_json::Value::as_u64).map(|v| v.to_string());
        rows.push(vec![
            s("name").unwrap_or_default(),
            s("model").unwrap_or_else(|| "-".into()),
            s("endpoint").unwrap_or_else(|| "-".into()),
            s("status").unwrap_or_else(|| "-".into()),
            n("clients_2g").unwrap_or_else(|| "0".into()),
            n("clients_5g").unwrap_or_else(|| "0".into()),
            n("clients_6g").unwrap_or_else(|| "0".into()),
            n("total_clients").unwrap_or_else(|| "0".into()),
        ]);
    }
    if rows.is_empty() {
        return "(none)\n".into();
    }
    let cols = headers.len();
    let mut widths = vec![0usize; cols];
    for (i, h) in headers.iter().enumerate() {
        widths[i] = h.chars().count();
    }
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let fmt_row = |cells: &[String]| -> String {
        let mut out = String::new();
        for (i, c) in cells.iter().enumerate() {
            if i > 0 { out.push_str(" │ "); }
            out.push_str(c);
            for _ in 0..widths[i].saturating_sub(c.chars().count()) { out.push(' '); }
        }
        out
    };
    let mut out = String::new();
    out.push_str(&fmt_row(&headers));
    out.push('\n');
    for (i, &width) in widths.iter().enumerate().take(cols) {
        if i > 0 { out.push_str("─┼─"); }
        for _ in 0..width { out.push('─'); }
    }
    out.push('\n');
    for row in &rows {
        out.push_str(&fmt_row(row));
        out.push('\n');
    }
    out
}

fn render_ap_detail(v: &serde_json::Value, requested: &str) -> String {
    if !v.get("found").and_then(serde_json::Value::as_bool).unwrap_or(false) {
        return format!("no AP matching {requested}\n");
    }
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(String::from);
    let name = s("name").unwrap_or_else(|| requested.to_string());
    let mut out = format!("AP {name}\n");
    detail_line(&mut out, "status", s("status").unwrap_or_else(|| "-".into()));
    let reasons: Vec<String> = v
        .get("status_reasons")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if !reasons.is_empty() {
        detail_line(&mut out, "reasons", reasons.join("; "));
    }
    detail_line(&mut out, "model", s("model").unwrap_or_else(|| "-".into()));
    detail_line(&mut out, "endpoint", s("endpoint").unwrap_or_else(|| "-".into()));
    detail_line(&mut out, "local endpoint", s("local_endpoint").unwrap_or_else(|| "-".into()));
    if let Some(pair) = v.get("pair") {
        if !pair.is_null() {
            detail_line(&mut out, "controller pair", pair.to_string());
        }
    }
    if let Some(bfd) = v.get("bfd").and_then(|x| x.as_object()) {
        if !bfd.is_empty() {
            let states: Vec<String> = bfd
                .iter()
                .map(|(cid, up)| format!("{cid}={}", if up.as_bool().unwrap_or(false) { "up" } else { "down" }))
                .collect();
            detail_line(&mut out, "BFD", states.join(", "));
        }
    }
    detail_line(
        &mut out,
        "clients",
        v.get("clients_count").and_then(serde_json::Value::as_u64).unwrap_or(0).to_string(),
    );
    if let Some(err) = s("telemetry_error") {
        detail_line(&mut out, "telemetry error", err);
    }
    let radios = v.get("radios").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    if !radios.is_empty() {
        out.push_str("  radios\n");
        for r in radios {
            let field = |k: &str| {
                r.get(k)
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("-")
            };
            out.push_str(&format!(
                "    {}: band={} uci_section={} driver={} channel_mhz={} width_mhz={}\n",
                field("phy"),
                field("band"),
                field("uci_section"),
                field("driver"),
                field("channel_mhz"),
                field("width_mhz"),
            ));
        }
    }
    let bsses = v.get("bsses").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    if !bsses.is_empty() {
        out.push_str("  live BSSes\n");
        for b in bsses {
            let field = |k: &str| {
                b.get(k)
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("-")
            };
            let channel = b
                .get("channel")
                .and_then(serde_json::Value::as_u64)
                .map_or_else(|| "-".into(), |c| c.to_string());
            let op_class = b
                .get("op_class")
                .and_then(serde_json::Value::as_u64)
                .map_or_else(|| "-".into(), |c| c.to_string());
            out.push_str(&format!(
                "    {} ssid={} iface={} channel={} op_class={}\n",
                field("bssid"),
                field("ssid"),
                field("iface"),
                channel,
                op_class,
            ));
        }
    }
    let interfaces = v.get("interfaces").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    if !interfaces.is_empty() {
        out.push_str("  interfaces\n");
        for i in interfaces {
            let dev = i.get("device").and_then(|x| x.as_str()).unwrap_or("-");
            let band = i.get("band").and_then(|x| x.as_str()).unwrap_or("-");
            let channel = i.get("channel").and_then(serde_json::Value::as_i64).map_or_else(|| "-".into(), |c| c.to_string());
            let airtime = i.get("airtime_utilization").and_then(serde_json::Value::as_f64).unwrap_or(0.0);
            let noise = i.get("noise_dbm").and_then(serde_json::Value::as_f64).map_or_else(|| "-".into(), |n| format!("{n:.1} dBm"));
            out.push_str(&format!(
                "    {dev}: band={band} channel={channel} airtime={:.1}% noise={noise}\n",
                airtime * 100.0
            ));
        }
    }
    let clients = v.get("clients").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    if !clients.is_empty() {
        out.push_str("  associated clients\n");
        for c in clients {
            let mac = c.get("mac").and_then(|x| x.as_str()).unwrap_or("-");
            let user = c.get("user").and_then(|x| x.as_str()).unwrap_or("-");
            let ssid = c.get("ssid").and_then(|x| x.as_str()).unwrap_or("-");
            let band = c.get("band").and_then(|x| x.as_str()).unwrap_or("-");
            let signal = c.get("signal_dbm").and_then(serde_json::Value::as_f64).map_or_else(|| "-".into(), |s| format!("{s:.1} dBm"));
            out.push_str(&format!("    {mac} user={user} ssid={ssid} band={band} signal={signal}\n"));
        }
    }
    out
}

fn fmt_mdns_age(last_ms: u64, now_ms: u64) -> String {
    let age = now_ms.saturating_sub(last_ms) / 1000;
    if age < 1 { "now".into() }
    else if age < 60 { format!("{age}s ago") }
    else if age < 3600 { format!("{}m ago", age / 60) }
    else { format!("{}h ago", age / 3600) }
}

fn render_mdns_table(devices: &[serde_json::Value], filter: Option<&str>, now_ms: u64) -> String {
    let headers: Vec<String> = ["VLAN", "MAC", "IP", "AP", "AREA", "SERVICE", "INSTANCE", "HOST", "TXT", "LAST"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let needle = filter.map(str::to_ascii_lowercase);
    for d in devices {
        let s = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).map(String::from);
        let vlan = d.get("vlan").and_then(serde_json::Value::as_u64).map_or_else(|| "-".into(), |v| v.to_string());
        let mac = s(d, "mac").unwrap_or_else(|| "-".into());
        let ip = s(d, "ip").unwrap_or_else(|| "-".into());
        let ap = s(d, "ap").unwrap_or_else(|| "-".into());
        let area = s(d, "area").unwrap_or_else(|| "-".into());
        let last = d.get("last_seen_ms").and_then(serde_json::Value::as_u64).map_or_else(|| "-".into(), |t| fmt_mdns_age(t, now_ms));
        let svcs = d.get("services").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        for svc in svcs {
            let service = s(&svc, "service").unwrap_or_else(|| "-".into());
            let join = |k: &str| {
                svc.get(k).and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "-".into())
            };
            let row = vec![
                vlan.clone(), mac.clone(), ip.clone(), ap.clone(), area.clone(),
                service, join("instances"), join("hostnames"), join("txt"), last.clone(),
            ];
            if let Some(n) = &needle {
                if !row.iter().any(|c| c.to_ascii_lowercase().contains(n)) { continue; }
            }
            rows.push(row);
        }
    }
    if rows.is_empty() { return "(none)\n".into(); }
    let cols = headers.len();
    let mut widths = vec![0usize; cols];
    for (i, h) in headers.iter().enumerate() { widths[i] = h.chars().count(); }
    for row in &rows {
        for (i, cell) in row.iter().enumerate() { widths[i] = widths[i].max(cell.chars().count()); }
    }
    let fmt_row = |cells: &[String]| -> String {
        let mut out = String::new();
        for (i, c) in cells.iter().enumerate() {
            if i > 0 { out.push_str(" │ "); }
            out.push_str(c);
            for _ in 0..widths[i].saturating_sub(c.chars().count()) { out.push(' '); }
        }
        out
    };
    let mut out = String::new();
    out.push_str(&fmt_row(&headers));
    out.push('\n');
    for (i, &width) in widths.iter().enumerate().take(cols) {
        if i > 0 { out.push_str("─┼─"); }
        for _ in 0..width { out.push('─'); }
    }
    out.push('\n');
    for row in &rows {
        out.push_str(&fmt_row(row));
        out.push('\n');
    }
    out
}

async fn mdns_table(cfg: &CliConfig, filter: Option<&str>) -> Result<String, Box<dyn Error>> {
    let v = api_json(cfg, "GET", "/v1/state/mdns", None).await?;
    let devices = v["devices"].as_array().cloned().unwrap_or_default();
    Ok(render_mdns_table(&devices, filter, wavetail_core::now_ms()))
}

async fn aps_table(cfg: &CliConfig, prefix: Option<&str>) -> Result<String, Box<dyn Error>> {
    let v = api_json(cfg, "GET", "/v1/state/aps", None).await?;
    let mut aps: Vec<serde_json::Value> = v["aps"].as_array().cloned().unwrap_or_default();
    if let Some(prefix) = prefix {
        aps.retain(|a| {
            a.get("name")
                .and_then(|n| n.as_str())
                .is_some_and(|n| n.starts_with(prefix))
        });
    }
    Ok(render_aps_table(&aps))
}

async fn aps_view(cfg: &CliConfig, name: Option<&str>) -> Result<String, Box<dyn Error>> {
    let Some(name) = name else {
        return aps_table(cfg, None).await;
    };
    let path = format!("/v1/state/aps/{name}");
    let v = api_json(cfg, "GET", &path, None).await?;
    Ok(render_ap_detail(&v, name))
}

async fn snapshot_rows(cfg: &CliConfig, kind: &str, prefix: Option<&str>) -> Result<String, Box<dyn Error>> {
    let v = api_json(cfg, "GET", "/v1/state/snapshot", None).await?;
    let updates = v["updates"].as_array().cloned().unwrap_or_default();
    let mut rows: Vec<String> = Vec::new();
    for u in &updates {
        let key = &u["key"];
        let key_kind = key["kind"].as_str().unwrap_or("");
        let client = key["client"].as_str().unwrap_or("");
        let field = key["field"].as_str().unwrap_or("");
        let matches = match kind {
            "client-addresses" => field == "ipv4" || field == "ipv6",
            "radius-accounting" => field == "radius_session",
            "pmk" => match prefix {
                None => key_kind == "pmk",
                Some(prefix) => key_kind == "pmk" && client.starts_with(prefix),
            },
            _ => false,
        };
        if matches {
            rows.push(serde_json::to_string_pretty(u).unwrap_or_default());
        }
    }
    if rows.is_empty() {
        Ok("(none)\n".into())
    } else {
        Ok(format!("{}\n", rows.join("\n")))
    }
}

async fn controllers_table(cfg: &CliConfig) -> Result<String, Box<dyn Error>> {
    let v = api_json(cfg, "GET", "/v1/state/controllers", None).await?;
    let controllers: Vec<serde_json::Value> = v["controllers"].as_array().cloned().unwrap_or_default();
    Ok(render_controllers_table(&controllers))
}

async fn controllers_detail(cfg: &CliConfig) -> Result<String, Box<dyn Error>> {
    let v = api_json(cfg, "GET", "/v1/state/controllers", None).await?;
    let controllers: Vec<serde_json::Value> = v["controllers"].as_array().cloned().unwrap_or_default();
    Ok(render_controllers_detail(&controllers))
}

fn render_controllers_table(controllers: &[serde_json::Value]) -> String {
    let headers: Vec<String> = ["CONTROLLER", "MGMT IP", "UPLINK", "APS"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut rows: Vec<Vec<String>> = Vec::new();
    for c in controllers {
        let s = |k: &str| c.get(k).and_then(|v| v.as_str()).map(String::from);
        let mgmt = c
            .get("mgmt_ips")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "-".into());
        let n = |k: &str| c.get(k).and_then(serde_json::Value::as_u64).map(|v| v.to_string());
        rows.push(vec![
            s("id").unwrap_or_else(|| "-".into()),
            mgmt,
            match c.get("uplink_healthy") {
                Some(serde_json::Value::Bool(true)) => "healthy".into(),
                Some(serde_json::Value::Bool(false)) => "DOWN".into(),
                _ => "unknown".into(),
            },
            n("aps_served").unwrap_or_else(|| "0".into()),
        ]);
    }
    if rows.is_empty() {
        return "(none)\n".into();
    }
    render_aligned(&headers, &rows)
}

fn render_controllers_detail(controllers: &[serde_json::Value]) -> String {
    if controllers.is_empty() {
        return "(none)\n".into();
    }
    let mut out = String::new();
    for c in controllers {
        let s = |k: &str| c.get(k).and_then(|v| v.as_str()).map(String::from);
        out.push_str(&format!(
            "{}\n",
            s("id").unwrap_or_else(|| "-".into())
        ));
        let mgmt = c
            .get("mgmt_ips")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "-".into());
        out.push_str(&format!("  management IPs:   {mgmt}\n"));
        out.push_str(&format!(
            "  EVPN VTEP:        {}\n",
            s("vtep_ip").unwrap_or_else(|| "-".into())
        ));
        out.push_str(&format!(
            "  uplink:           {}\n",
            match c.get("uplink_healthy") {
                Some(serde_json::Value::Bool(true)) => "healthy",
                Some(serde_json::Value::Bool(false)) => "DOWN",
                _ => "unknown",
            }
        ));
        out.push_str(&format!(
            "  APs served:       {}\n",
            c.get("aps_served").and_then(serde_json::Value::as_u64).unwrap_or(0)
        ));
        // Routed interfaces: assigned IPs per VLAN subinterface.
        let rifs = c.get("routed_interfaces").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        if rifs.is_empty() {
            out.push_str("  routed interfaces: (none)\n");
        } else {
            out.push_str("  routed interfaces:\n");
            for ri in &rifs {
                let vid = ri.get("vid").and_then(serde_json::Value::as_u64).unwrap_or(0);
                let fmt = |field: &str| {
                    ri.get(field)
                        .and_then(|v| v.as_str())
                        .unwrap_or("-")
                        .to_string()
                };
                out.push_str(&format!(
                    "    br100.{vid}: gw {} / {} · internal {} / {}\n",
                    fmt("gateway_v4"),
                    fmt("gateway_v6"),
                    fmt("internal_v4"),
                    fmt("internal_v6"),
                ));
            }
        }
        out.push('\n');
    }
    out
}

/// Wall clock in ms, used only when the API envelope has no `now_ms`.
fn system_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// What to show from `show clients`: the scan table (optionally by MAC
/// prefix), one STA's full detail, all sessions of one username, or only
/// the clients with trouble/blacklist flags. The TK is never in the table;
/// it lives in the per-STA detail view and `get-pmk`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UsersView<'a> {
    Table { prefix: Option<&'a str> },
    Sta(&'a str),
    Username(&'a str),
    Troubled,
}

fn parse_users_args(rest: &[String]) -> Result<UsersView<'_>, String> {
    const USAGE: &str = "usage: show clients [mac-prefix | sta <mac> | username <user> | troubled]";
    match rest.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] => Ok(UsersView::Table { prefix: None }),
        ["sta", mac] => Ok(UsersView::Sta(mac)),
        ["username", name] => Ok(UsersView::Username(name)),
        ["troubled"] => Ok(UsersView::Troubled),
        ["sta" | "username"] => Err(format!("{USAGE}: missing argument")),
        // No flags remain (--tk was removed); anything dash-prefixed is a
        // mistake, not a MAC prefix.
        [a, ..] if a.starts_with('-') => Err(format!("{USAGE}: unknown flag {a}")),
        [prefix] => Ok(UsersView::Table { prefix: Some(prefix) }),
        _ => Err(USAGE.into()),
    }
}

async fn users_view(cfg: &CliConfig, view: UsersView<'_>) -> Result<String, Box<dyn Error>> {
    let v = api_json(cfg, "GET", "/v1/state/users", None).await?;
    let now = v.get("now_ms").and_then(serde_json::Value::as_u64).unwrap_or_else(system_now_ms);
    let users: Vec<serde_json::Value> = v["users"].as_array().cloned().unwrap_or_default();
    match view {
        UsersView::Table { prefix } => {
            let mut users = users;
            if let Some(prefix) = prefix {
                users.retain(|u| {
                    u.get("mac")
                        .and_then(|m| m.as_str())
                        .is_some_and(|m| m.starts_with(prefix))
                });
            }
            Ok(render_users_table(&users))
        }
        UsersView::Troubled => {
            let troubled: Vec<serde_json::Value> = users
                .into_iter()
                .filter(|u| {
                    let flagged = u
                        .get("trouble")
                        .and_then(|t| t.as_array())
                        .is_some_and(|a| !a.is_empty());
                    let blacklisted =
                        u.get("blacklisted").and_then(serde_json::Value::as_bool).unwrap_or(false);
                    flagged || blacklisted
                })
                .collect();
            if troubled.is_empty() {
                return Ok("(no troubled clients)\n".into());
            }
            Ok(render_users_table(&troubled))
        }
        UsersView::Sta(mac) => {
            let needle = mac.to_ascii_lowercase();
            let matches: Vec<&serde_json::Value> = users
                .iter()
                .filter(|u| {
                    u.get("mac")
                        .and_then(|m| m.as_str())
                        .is_some_and(|m| m.to_ascii_lowercase().starts_with(&needle))
                })
                .collect();
            match matches.len() {
                0 => Ok(format!("no STA matching {mac}\n")),
                1 => Ok(render_user_detail(matches[0], now)),
                _ => {
                    let rows: Vec<serde_json::Value> = matches.into_iter().cloned().collect();
                    let mut out =
                        format!("multiple STAs match {mac}, refine the prefix:\n");
                    out.push_str(&render_users_table(&rows));
                    Ok(out)
                }
            }
        }
        UsersView::Username(name) => {
            let needle = name.to_ascii_lowercase();
            let matches: Vec<&serde_json::Value> = users
                .iter()
                .filter(|u| {
                    u.get("user")
                        .and_then(|m| m.as_str())
                        .is_some_and(|m| m.to_ascii_lowercase().contains(&needle))
                })
                .collect();
            match matches.len() {
                0 => Ok(format!("no users matching {name}\n")),
                1 => Ok(render_user_detail(matches[0], now)),
                _ => {
                    let rows: Vec<serde_json::Value> = matches.into_iter().cloned().collect();
                    let mut out =
                        format!("{} sessions for user {name}:\n", rows.len());
                    out.push_str(&render_users_table(&rows));
                    Ok(out)
                }
            }
        }
    }
}

/// One line of the detail view, as `  label<pad> value`.
fn detail_line(out: &mut String, label: &str, value: impl AsRef<str>) {
    let value = value.as_ref();
    out.push_str(&format!("  {label:<18} {value}\n"));
}

/// Band with channel and width when known: `2g - Ch 1 @ 40 MHz`.
fn fmt_band_chan(band: Option<&str>, channel: Option<u64>, width_mhz: Option<u64>) -> String {
    if band.is_none() && channel.is_none() {
        return "-".into();
    }
    let mut out = band.unwrap_or("?").to_string();
    if let Some(ch) = channel {
        out.push_str(&format!(" - Ch {ch}"));
    }
    if let Some(width) = width_mhz {
        out.push_str(&format!(" @ {width} MHz"));
    }
    out
}

/// Duration in human form: `45ms`, `1.20s`, `2m05s`.
fn fmt_dur(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.2}s", ms as f64 / 1000.0)
    } else {
        format!("{}m{:02}s", ms / 60_000, (ms % 60_000) / 1000)
    }
}

/// Age of an epoch timestamp, as `3m12s ago`.
fn fmt_ago(now_ms: u64, t_ms: u64) -> String {
    format!("{} ago", fmt_dur(now_ms.saturating_sub(t_ms)))
}

/// Filter legacy controllers' unbounded observations for the setup timings.
fn join_offset(u: &serde_json::Value, field: &str) -> Option<u64> {
    let assoc = u.get("assoc_ms")?.as_u64()?;
    u.get(field)?.as_u64()?.checked_sub(assoc).filter(|&t| t <= CONNECT_WINDOW_MS)
}

/// Raw association-relative offset for drawing the timeline. Late legacy
/// observations still get a row (marked late) instead of hiding the graph.
fn timeline_offset(u: &serde_json::Value, field: &str) -> Option<u64> {
    let assoc = u.get("assoc_ms")?.as_u64()?;
    u.get(field)?.as_u64()?.checked_sub(assoc)
}

enum TimelineEvent {
    Point(&'static str, u64),
    Span(&'static str, u64, u64),
}

impl TimelineEvent {
    fn start(&self) -> u64 {
        match self {
            TimelineEvent::Point(_, t) => *t,
            TimelineEvent::Span(_, start, _) => *start,
        }
    }
}

/// Keep the first second readable and show both endpoints and duration for
/// each handshake phase, relative to association.
fn user_detail_timeline(u: &serde_json::Value) -> Option<String> {
    let offset = |key: &str| timeline_offset(u, key);
    let mut events = vec![TimelineEvent::Point("assoc", 0)];
    let eap_start = offset("eap_start_ms");
    let eap_auth = offset("eap_auth_ms");
    match (eap_start, eap_auth) {
        (Some(s), Some(e)) if s <= e => events.push(TimelineEvent::Span("eap", s, e)),
        (Some(s), Some(e)) => {
            events.push(TimelineEvent::Point("eap start", s));
            events.push(TimelineEvent::Point("eap auth", e));
        }
        (Some(s), None) => events.push(TimelineEvent::Point("eap start", s)),
        (None, Some(e)) => events.push(TimelineEvent::Point("eap auth", e)),
        _ => {}
    }
    let auth = offset("auth_at_ms");
    let authorized = offset("authorized_at_ms");
    match (auth, authorized) {
        (Some(s), Some(e)) if s <= e => events.push(TimelineEvent::Span("auth", s, e)),
        (Some(s), Some(e)) => {
            events.push(TimelineEvent::Point("auth", s));
            events.push(TimelineEvent::Point("authorized", e));
        }
        (Some(s), None) => events.push(TimelineEvent::Point("auth", s)),
        (None, Some(e)) => events.push(TimelineEvent::Point("authorized", e)),
        _ => {}
    }
    let dhcp4_start = offset("dhcpv4_start_ms");
    let dhcp4_end = offset("dhcpv4_ack_ms").or_else(|| offset("dhcpv4_nak_ms"));
    match (dhcp4_start, dhcp4_end) {
        (Some(s), Some(e)) if s <= e => events.push(TimelineEvent::Span("dhcpv4", s, e)),
        _ => {
            if let Some(t) = dhcp4_start { events.push(TimelineEvent::Point("dhcpv4 start", t)); }
            if let Some(t) = dhcp4_end {
                let label = if offset("dhcpv4_ack_ms").is_some() {
                    "dhcpv4 ack"
                } else {
                    "dhcpv4 nak"
                };
                events.push(TimelineEvent::Point(label, t));
            }
        }
    }
    if let Some(offer) = offset("dhcpv4_offer_ms") {
        events.push(TimelineEvent::Point("dhcpv4 offer", offer));
    }
    if let (Some(nak), Some(_ack)) = (offset("dhcpv4_nak_ms"), offset("dhcpv4_ack_ms")) {
        events.push(TimelineEvent::Point("dhcpv4 nak", nak));
    }
    let dhcp6_start = offset("dhcpv6_start_ms");
    let dhcp6_end = offset("dhcpv6_reply_ms").or_else(|| offset("dhcpv6_nolease_ms"));
    match (dhcp6_start, dhcp6_end) {
        (Some(s), Some(e)) if s <= e => events.push(TimelineEvent::Span("dhcpv6", s, e)),
        _ => {
            if let Some(t) = dhcp6_start { events.push(TimelineEvent::Point("dhcpv6 start", t)); }
            if let Some(t) = dhcp6_end {
                let label = if offset("dhcpv6_reply_ms").is_some() {
                    "dhcpv6 reply"
                } else {
                    "dhcpv6 no lease"
                };
                events.push(TimelineEvent::Point(label, t));
            }
        }
    }
    if let Some(adv) = offset("dhcpv6_adv_ms") {
        events.push(TimelineEvent::Point("dhcpv6 adv", adv));
    }
    if let (Some(nolease), Some(_reply)) =
        (offset("dhcpv6_nolease_ms"), offset("dhcpv6_reply_ms"))
    {
        events.push(TimelineEvent::Point("dhcpv6 no lease", nolease));
    }
    let rs = offset("rs_ms");
    let ra = offset("ra_ms");
    match (rs, ra) {
        (Some(s), Some(e)) if s <= e => events.push(TimelineEvent::Span("rs→ra", s, e)),
        (Some(s), None) => events.push(TimelineEvent::Point("rs", s)),
        (None, Some(e)) => events.push(TimelineEvent::Point("ra (no rs)", e)),
        _ => {}
    }
    for (label, key) in [
        ("first arp", "first_arp_ms"),
        ("first nd", "first_nd_ms"),
        ("first ipv4", "first_ipv4_ms"),
        ("first ipv6", "first_ipv6_ms"),
    ] {
        if let Some(t) = offset(key) {
            events.push(TimelineEvent::Point(label, t));
        }
    }
    if events.len() < 2 {
        return None;
    }
    events.sort_by_key(TimelineEvent::start);
    const BAR: usize = 40;
    let mut out = format!(
        "  timeline (since association · target <1s · window {}s)\n",
        CONNECT_WINDOW_MS / 1000,
    );
    let prefix = " ".repeat(4 + 16 + 1);
    let mut labels = vec![b' '; BAR];
    for (pos, text) in [(0, "0ms"), (8, "250ms"), (18, "500ms"), (28, "750ms"), (38, "1s")] {
        labels[pos..pos + text.len()].copy_from_slice(text.as_bytes());
    }
    out.push_str(&format!("{prefix}{}\n", String::from_utf8(labels).unwrap()));
    out.push_str(&format!(
        "{prefix}├{}┼{}┼{}┼{}┤\n",
        "─".repeat(9),
        "─".repeat(9),
        "─".repeat(9),
        "─".repeat(8),
    ));
    let pos = |t: u64| (t.min(1000) as usize * (BAR - 1)) / 1000;
    for event in events {
        let (label, bar, when, late) = match event {
            TimelineEvent::Point(label, t) => {
                let p = pos(t);
                let marker = if t < 1000 { "●" } else { "▶" };
                let bar = format!("{}{marker}", " ".repeat(p));
                let late = if t < 1000 { "" } else if t <= CONNECT_WINDOW_MS { " (>=1s)" } else { " (late)" };
                let when = if t <= CONNECT_WINDOW_MS { format!("{t}ms") } else { fmt_dur(t) };
                (label, bar, when, late)
            }
            TimelineEvent::Span(label, start, end) => {
                let sp = pos(start);
                let ep = pos(end);
                let end_marker = if end < 1000 { "●" } else { "▶" };
                let bar = if start >= 1000 {
                    format!("{}●─{}", " ".repeat(BAR - 3), end_marker)
                } else if ep > sp {
                    format!("{}{}{}{}", " ".repeat(sp), "●", "─".repeat(ep - sp - 1), end_marker)
                } else if sp <= BAR - 3 {
                    format!("{}{}─{}", " ".repeat(sp), "●", end_marker)
                } else {
                    format!("{}●─{}", " ".repeat(BAR - 3), end_marker)
                };
                let late = if end < 1000 { "" } else if end <= CONNECT_WINDOW_MS { " (>=1s)" } else { " (late)" };
                let when = format!("{start}-{end}ms ({})", fmt_dur(end - start));
                (label, bar, when, late)
            }
        };
        out.push_str(&format!("    {label:<16} {bar} {when}{late}\n"));
    }
    Some(out)
}

fn user_detail_fingerprint(u: &serde_json::Value) -> Vec<(String, String)> {
    let mut lines = Vec::new();
    let f = u.get("fingerprints");
    if let Some(d4) = f.and_then(|v| v.get("dhcpv4")) {
        let prl = d4
            .get("option55")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n.to_string())).collect::<Vec<_>>().join(","))
            .filter(|s| !s.is_empty());
        if let Some(p) = prl {
            lines.push(("dhcpv4 opt55".into(), p));
        }
        if let Some(c) = d4.get("vendor_class").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            lines.push(("dhcpv4 v-c class".into(), c.to_string()));
        }
    }
    if let Some(d6) = f.and_then(|v| v.get("dhcpv6")) {
        if let Some(o) = d6.as_object() {
            let parts: Vec<String> = o
                .iter()
                .filter_map(|(k, v)| {
                    let val = match v {
                        serde_json::Value::String(s) if !s.is_empty() => s.clone(),
                        serde_json::Value::Array(a) if !a.is_empty() => a
                            .iter()
                            .filter_map(|x| x.as_u64().map(|n| n.to_string()))
                            .collect::<Vec<_>>()
                            .join(","),
                        _ => return None,
                    };
                    Some((k.clone(), val))
                })
                .take(4)
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            let joined = parts.join(" ");
            if !joined.is_empty() {
                lines.push(("dhcpv6".into(), joined));
            }
        }
    }
    if let Some(mdns) = f.and_then(|v| v.get("mdns")) {
        for (label, key) in [
            ("mdns models", "models"),
            ("mdns instances", "instances"),
            ("mdns services", "services"),
            ("mdns hostnames", "hostnames"),
            ("mdns txt", "txt"),
        ] {
            if let Some(arr) = mdns.get(key).and_then(|v| v.as_array()).filter(|a| !a.is_empty()) {
                let joined = arr
                    .iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                if !joined.is_empty() {
                    lines.push((label.into(), joined));
                }
            }
        }
    }
    lines
}

/// Full detail view for a single STA/user row (the same JSON the table
/// renders a slice of, with every field laid out grouped by topic). `now_ms`
/// is the controller's clock, from the API envelope, so "ago" strings use
/// the same time base as the data.
fn render_user_detail(user: &serde_json::Value, now_ms: u64) -> String {
    let text_field = |field: &str| user.get(field).and_then(|value| value.as_str()).map(String::from);
    let number_field = |field: &str| user.get(field).and_then(serde_json::Value::as_u64);
    let dash = "-".to_string();
    let now = now_ms;
    let ago = |key: &str| -> Option<String> {
        number_field(key).map(|time_value| fmt_ago(now, time_value))
    };
    let mut out = format!("STA {}\n", text_field("mac").unwrap_or_else(|| dash.clone()));
    let line = |label: &str, value: String, out: &mut String| detail_line(out, label, value);

    let blacklisted = user.get("blacklisted").and_then(serde_json::Value::as_bool).unwrap_or(false);
    line("user", text_field("user").unwrap_or_else(|| dash.clone()), &mut out);
    line("outer identity", text_field("outer_identity").unwrap_or_else(|| dash.clone()), &mut out);
    line("owner", text_field("owner").unwrap_or_else(|| dash.clone()), &mut out);
    line("blacklisted", if blacklisted { "yes".into() } else { "no".into() }, &mut out);
    if let Some(role) = user.get("client_role").and_then(|value| value.as_str()) {
        line("client role", role.to_string(), &mut out);
    }
    if let Some(randomized) = user.get("mac_randomized").and_then(serde_json::Value::as_bool) {
        line("mac randomized", if randomized { "yes".into() } else { "no".into() }, &mut out);
    }
    // OUI vendor (from the MAC prefix) and the fingerprint-DB vendor are
    // different sources; show both when they disagree.
    let oui = text_field("vendor");
    let db = text_field("device_vendor");
    match (&oui, &db) {
        (Some(oui_text), Some(db_text)) if oui_text == db_text => line("vendor", oui_text.clone(), &mut out),
        (Some(oui_text), Some(db_text)) => {
            line("vendor (oui)", oui_text.clone(), &mut out);
            line("vendor (db)", db_text.clone(), &mut out);
        }
        (Some(oui_text), None) => line("vendor", oui_text.clone(), &mut out),
        (None, Some(db_text)) => line("vendor (db)", db_text.clone(), &mut out),
        (None, None) => {}
    }
    if let Some(at) = ago("last_seen_ms") {
        line("last seen", at, &mut out);
    }

    // Device identity.
    let ty = text_field("device_type").unwrap_or_else(|| dash.clone());
    let model = text_field("device_model_name").or_else(|| text_field("device_model"));
    line(
        "device",
        match model {
            Some(model_name) => format!("{ty} ({model_name})"),
            None => ty,
        },
        &mut out,
    );
    for (label, key) in [
        ("device os", "device_os"),
        ("device db", "device_db"),
        ("confidence", "device_confidence"),
    ] {
        if let Some(value) = text_field(key) {
            line(label, value, &mut out);
        }
    }
    let evidence: Vec<String> = user
        .get("device_evidence")
        .and_then(|value| value.as_array())
        .map(|items| items.iter().filter_map(|item| item.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if !evidence.is_empty() {
        line("evidence", evidence.join(", "), &mut out);
    }
    let conflicts: Vec<String> = user
        .get("device_conflicts")
        .and_then(|value| value.as_array())
        .map(|items| items.iter().filter_map(|item| item.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if !conflicts.is_empty() {
        line("conflicts", conflicts.join(", "), &mut out);
    }

    // Session.
    line(
        "session",
        format!(
            "ssid={} ap={} vlan={}",
            text_field("ssid").unwrap_or_else(|| dash.clone()),
            text_field("ap").unwrap_or_else(|| dash.clone()),
            number_field("vlan").map_or_else(|| dash.clone(), |value| value.to_string()),
        ),
        &mut out,
    );
    line(
        "band",
        fmt_band_chan(text_field("band").as_deref(), number_field("channel"), number_field("channel_width_mhz")),
        &mut out,
    );
    line(
        "addresses",
        format!("{} · {}", text_field("ipv4").unwrap_or_else(|| dash.clone()), text_field("ipv6").unwrap_or_else(|| dash.clone())),
        &mut out,
    );
    if let Some(suite) = text_field("suite") {
        line("pairwise suite", suite, &mut out);
    }
    if let Some(tk) = text_field("tk") {
        line("tk", tk, &mut out);
    }
    let auth_time = join_offset(user, "auth_at_ms").map(|time_value| format!("{time_value}ms to auth"))
        .or_else(|| join_offset(user, "authorized_at_ms").map(|time_value| format!("{time_value}ms to port authorization")));
    let auth = match (text_field("auth_method"), auth_time) {
        (Some(method), Some(timing)) => format!("{method}, {timing}"),
        (Some(method), None) => format!("{method}, initial timing unavailable"),
        (None, Some(timing)) => timing,
        (None, None) => "initial timing unavailable".into(),
    };
    line("auth", auth, &mut out);
    if let Some(fail) = number_field("auth_failures") {
        line("auth failures", fail.to_string(), &mut out);
    }

    // Trouble.
    let trouble: Vec<String> = user
        .get("trouble")
        .and_then(|value| value.as_array())
        .map(|items| items.iter().filter_map(|item| item.as_str().map(String::from)).collect())
        .unwrap_or_default();
    line(
        "trouble",
        if trouble.is_empty() { dash.clone() } else { trouble.join(", ") },
        &mut out,
    );
    let disconnects = match number_field("disconnect_count") {
        Some(count) => match (number_field("last_disconnect_reason"), number_field("last_disconnect_ms")) {
            (Some(reason), Some(at)) => format!("{count} (last reason {reason}, {})", fmt_ago(now, at)),
            (Some(reason), None) => format!("{count} (last reason {reason})"),
            _ => count.to_string(),
        },
        None => dash.clone(),
    };
    line("disconnects", disconnects, &mut out);
    if let Some(fast_count) = number_field("fast_reconnects") {
        line("fast reconnects", fast_count.to_string(), &mut out);
    }
    if let Some(at) = number_field("assoc_ms") {
        line("associated", fmt_ago(now, at), &mut out);
    }

    if let Some(tl) = user_detail_timeline(user) {
        out.push_str(&tl);
    } else if number_field("assoc_ms").is_some() {
        line("initial setup", "no auth, DHCP or RS timing observed".into(), &mut out);
    } else {
        line("initial setup", "association time unavailable".into(), &mut out);
    }
    // A handshake completed before this association (kept across roams)
    // shows as its own line - it is the last full exchange, not this assoc's.
    for (label, key) in [
        ("last dhcpv4 ack", "dhcpv4_ack_ms"),
        ("last dhcpv6 reply", "dhcpv6_reply_ms"),
        ("last ra", "ra_ms"),
        ("last auth", "auth_at_ms"),
    ] {
        if let (Some(time_value), Some(assoc_time)) = (number_field(key), number_field("assoc_ms")) {
            if time_value < assoc_time {
                line(label, fmt_ago(now, time_value), &mut out);
            }
        }
    }

    // first_ipv*_ms are epochs; only ipv*_ms are elapsed durations.
    let mut timings: Vec<(String, String)> = Vec::new();
    for (label, key, start, end) in [
        ("ipv4", "ipv4_ms", "first_ipv4_ms", None),
        ("ipv6", "ipv6_ms", "first_ipv6_ms", None),
        ("dhcpv4 requests", "dhcpv4_requests", "dhcpv4_start_ms", None),
        ("dhcpv4 start delay", "dhcpv4_start_delay_ms", "dhcpv4_start_ms", None),
        ("dhcpv4 done delay", "dhcpv4_done_delay_ms", "dhcpv4_start_ms", Some("dhcpv4_ack_ms")),
        ("dhcpv4 handshake", "dhcpv4_handshake_ms", "dhcpv4_start_ms", Some("dhcpv4_ack_ms")),
        ("dhcpv6 requests", "dhcpv6_requests", "dhcpv6_start_ms", None),
        ("dhcpv6 start delay", "dhcpv6_start_delay_ms", "dhcpv6_start_ms", None),
        ("dhcpv6 done delay", "dhcpv6_done_delay_ms", "dhcpv6_start_ms", Some("dhcpv6_reply_ms")),
        ("dhcpv6 handshake", "dhcpv6_handshake_ms", "dhcpv6_start_ms", Some("dhcpv6_reply_ms")),
        ("rs count", "rs_count", "rs_ms", None),
        ("rs delay", "rs_delay_ms", "rs_ms", None),
        ("ra delay", "ra_delay_ms", "rs_ms", Some("ra_ms")),
        ("rs to ra", "rs_to_ra_ms", "rs_ms", Some("ra_ms")),
    ] {
        if let Some(value) = number_field(key) {
            let Some(time_value) = join_offset(user, start) else { continue };
            if end.is_some_and(|end_key| join_offset(user, end_key).is_none_or(|done| done < time_value)) {
                continue;
            }
            let is_count = key.ends_with("requests") || key == "rs_count";
            if !is_count && value > CONNECT_WINDOW_MS {
                continue;
            }
            let txt = if is_count { value.to_string() } else { fmt_dur(value) };
            timings.push((label.into(), txt));
        }
    }
    if !timings.is_empty() {
        out.push_str("  timings\n");
        for (label, value) in timings {
            out.push_str(&format!("    {label:<16} {value}\n"));
        }
    }

    let fps = user_detail_fingerprint(user);
    if !fps.is_empty() {
        out.push_str("  fingerprints\n");
        for (label, value) in fps {
            out.push_str(&format!("    {label:<16} {value}\n"));
        }
    }
    out
}

async fn http_request(
    cfg: &CliConfig,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<(u16, String), Box<dyn Error>> {
    let (host, port) = parse_https_hostport(&cfg.api_url)?;
    let tcp = TcpStream::connect((host, port)).await?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("server name: {e}"))?;
    let connector = TlsConnector::from(transport::client_config(&cfg.cert, &cfg.key, &cfg.ca)?);
    let mut tls = connector.connect(server_name, tcp).await?;
    let body_bytes = body.map(|b| b.to_string()).unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_bytes}",
        body_bytes.len()
    );
    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;
    let mut resp = Vec::new();
    match tls.read_to_end(&mut resp).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(e) => return Err(e.into()),
    }
    let text = String::from_utf8_lossy(&resp).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body))
}

async fn api_json(
    cfg: &CliConfig,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let (status, text) = http_request(cfg, method, path, body).await?;
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}: {text}").into());
    }
    Ok(serde_json::from_str(&text)?)
}

fn random_radius_id() -> Result<u8, Box<dyn Error>> {
    use ring::rand::SecureRandom;
    let mut id = [0u8; 1];
    ring::rand::SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| "RNG failure")?;
    Ok(id[0])
}

/// Send a Disconnect-Request and retransmit the identical packet (same
/// Identifier, Request Authenticator and source port) until a matching reply
/// or the overall timeout expires (RFC 5176 §3.2).
async fn send_das_request(
    addr: std::net::SocketAddr,
    req: &wavetail_core::radius::Packet,
    secret: &[u8],
    timeout: std::time::Duration,
    retry: std::time::Duration,
) -> Result<wavetail_core::radius::Packet, Box<dyn Error>> {
    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    let sock = tokio::net::UdpSocket::bind(bind).await?;
    sock.connect(addr).await?;
    let encoded = req.encode();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut next_retry = tokio::time::Instant::now();
    let mut buf = vec![0u8; 4096];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("DAS timeout".into());
        }
        if now >= next_retry {
            sock.send(&encoded).await?;
            next_retry = tokio::time::Instant::now() + retry;
        }
        let wait = next_retry
            .min(deadline)
            .saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(wait, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                let resp = wavetail_core::radius::Packet::parse(&buf[..n])?;
                if resp.id != req.id {
                    continue;
                }
                if !wavetail_core::radius::verify_response_authenticator(
                    &resp,
                    &req.authenticator,
                    secret,
                ) {
                    return Err("bad DAS response authenticator".into());
                }
                return Ok(resp);
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {}
        }
    }
}

struct CommandOutput {
    text: String,
    config_kdl: bool,
    no_pager: bool,
}

impl CommandOutput {
    fn plain(text: impl Into<String>) -> Self {
        Self { text: text.into(), config_kdl: false, no_pager: false }
    }
    fn config(text: impl Into<String>) -> Self {
        Self { text: text.into(), config_kdl: true, no_pager: false }
    }
}

fn with_newline(mut s: String) -> String {
    if !s.is_empty() && !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_BOLD: &str = "\x1b[1m";
const ANSI_RED: &str = "\x1b[31m";
const ANSI_GREEN: &str = "\x1b[32m";
const ANSI_YELLOW: &str = "\x1b[33m";
const ANSI_CYAN: &str = "\x1b[36m";
const ANSI_BOLD_CYAN: &str = "\x1b[1;36m";
const ANSI_BOLD_YELLOW: &str = "\x1b[1;33m";
const DETAIL_LABEL_WIDTH: usize = 18;
const DETAIL_VALUE_COLUMN: usize = 2 + DETAIL_LABEL_WIDTH + 1;

fn colors_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none()
        && unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1
}

fn colorize_commit_log(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 4);
    for line in text.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(body) => (body, "\n"),
            None => (line, ""),
        };
        if body.is_empty() {
            out.push_str(nl);
            continue;
        }
        if let Some((hash, subject)) = body.split_once(' ') {
            out.push_str(ANSI_YELLOW);
            out.push_str(hash);
            out.push_str(ANSI_RESET);
            out.push(' ');
            out.push_str(subject);
            out.push_str(nl);
        } else {
            out.push_str(ANSI_YELLOW);
            out.push_str(body);
            out.push_str(ANSI_RESET);
            out.push_str(nl);
        }
    }
    out
}

fn colorize_commit_history(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 4);
    for line in text.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(body) => (body, "\n"),
            None => (line, ""),
        };
        let color = if body.starts_with("commit ") {
            Some(ANSI_YELLOW)
        } else if body.starts_with("diff --git ") {
            Some(ANSI_BOLD)
        } else if body.starts_with("@@") {
            Some(ANSI_CYAN)
        } else if body.starts_with('+') {
            Some(ANSI_GREEN)
        } else if body.starts_with('-') {
            Some(ANSI_RED)
        } else {
            None
        };
        if let Some(color) = color {
            out.push_str(color);
            out.push_str(body);
            out.push_str(ANSI_RESET);
        } else {
            out.push_str(body);
        }
        out.push_str(nl);
    }
    out
}

fn colorize_diff(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 4);
    for line in text.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(body) => (body, "\n"),
            None => (line, ""),
        };
        let color = if body.starts_with("diff --git ")
            || body.starts_with("--- ")
            || body.starts_with("+++ ")
        {
            Some(ANSI_BOLD)
        } else if body.starts_with("@@") {
            Some(ANSI_CYAN)
        } else if body.starts_with('+') {
            Some(ANSI_GREEN)
        } else if body.starts_with('-') {
            Some(ANSI_RED)
        } else {
            None
        };
        if let Some(color) = color {
            out.push_str(color);
            out.push_str(body);
            out.push_str(ANSI_RESET);
        } else {
            out.push_str(body);
        }
        out.push_str(nl);
    }
    out
}

fn status_color(value: &str) -> Option<&'static str> {
    let lower = value.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let has = |word: &str| tokens.iter().any(|t| *t == word);
    if has("down") || has("offline") || has("fail") || has("failed")
        || has("failures") || has("error") || has("unreachable") || has("timeout")
    {
        Some(ANSI_RED)
    } else if has("healthy") || has("online") || has("up") || has("ok") {
        Some(ANSI_GREEN)
    } else if has("warning") || has("degraded") || has("unknown") || has("trouble") {
        Some(ANSI_YELLOW)
    } else {
        None
    }
}

fn colorize_detail(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 4);
    for line in text.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(body) => (body, "\n"),
            None => (line, ""),
        };
        if body.is_empty() {
            out.push_str(nl);
            continue;
        }
        if !body.starts_with(' ') {
            out.push_str(ANSI_BOLD_CYAN);
            out.push_str(body);
            out.push_str(ANSI_RESET);
            out.push_str(nl);
            continue;
        }
        if body.starts_with("  ")
            && !body.starts_with("    ")
            && body.len() > DETAIL_VALUE_COLUMN
            && body.as_bytes()[DETAIL_VALUE_COLUMN - 1] == b' '
        {
            let label = body[2..2 + DETAIL_LABEL_WIDTH].trim_end();
            let value = &body[DETAIL_VALUE_COLUMN..];
            out.push_str("  ");
            out.push_str(ANSI_CYAN);
            out.push_str(label);
            out.push_str(ANSI_RESET);
            for _ in label.len()..DETAIL_LABEL_WIDTH {
                out.push(' ');
            }
            out.push(' ');
            let value_color = match label {
                "blacklisted" if value == "yes" => Some(ANSI_RED),
                "trouble" if value != "-" => Some(ANSI_YELLOW),
                "auth failures" if value != "0" => Some(ANSI_RED),
                "reasons" => Some(ANSI_YELLOW),
                _ => status_color(value),
            };
            if let Some(color) = value_color {
                out.push_str(color);
                out.push_str(value);
                out.push_str(ANSI_RESET);
            } else {
                out.push_str(value);
            }
            out.push_str(nl);
            continue;
        }
        if body.starts_with("  ") && !body.starts_with("    ") {
            if let Some(colon) = body.find(':') {
                let (label, rest) = body.split_at(colon + 1);
                let rest_trim = rest.trim();
                if rest_trim.is_empty() {
                    out.push_str(ANSI_BOLD_CYAN);
                    out.push_str(body);
                    out.push_str(ANSI_RESET);
                } else {
                    out.push_str(ANSI_CYAN);
                    out.push_str(label);
                    out.push_str(ANSI_RESET);
                    if let Some(color) = status_color(rest_trim) {
                        out.push_str(color);
                        out.push_str(rest);
                        out.push_str(ANSI_RESET);
                    } else {
                        out.push_str(rest);
                    }
                }
            } else {
                out.push_str(ANSI_BOLD_CYAN);
                out.push_str(body);
                out.push_str(ANSI_RESET);
            }
            out.push_str(nl);
            continue;
        }
        if body.starts_with("    ") && (body.contains('●') || body.contains('▶')) {
            let color = if body.contains("(late)") {
                ANSI_RED
            } else if body.contains("(>=1s)") {
                ANSI_YELLOW
            } else {
                ANSI_GREEN
            };
            out.push_str(color);
            out.push_str(body);
            out.push_str(ANSI_RESET);
            out.push_str(nl);
            continue;
        }
        out.push_str(body);
        out.push_str(nl);
    }
    out
}

fn colorize_help(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 4);
    for line in text.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(body) => (body, "\n"),
            None => (line, ""),
        };
        if body.starts_with("Commands:")
            || body.starts_with("Options for ")
            || body.starts_with("Arguments for ")
            || (body.ends_with(':') && !body.starts_with(' '))
        {
            out.push_str(ANSI_BOLD_CYAN);
            out.push_str(body);
            out.push_str(ANSI_RESET);
            out.push_str(nl);
            continue;
        }
        if let Some(rest) = body.strip_prefix("Value for ") {
            if let Some((label, desc)) = rest.split_once(": ") {
                out.push_str(ANSI_BOLD_CYAN);
                out.push_str("Value for ");
                out.push_str(label);
                out.push_str(": ");
                out.push_str(ANSI_RESET);
                out.push_str(desc);
            } else {
                out.push_str(ANSI_BOLD_CYAN);
                out.push_str(body);
                out.push_str(ANSI_RESET);
            }
            out.push_str(nl);
            continue;
        }
        if let Some(rest) = body.strip_prefix("  ") {
            let sep = rest.find("  ").or_else(|| rest.find(' '));
            if let Some(pos) = sep {
                let label = &rest[..pos];
                let tail = &rest[pos..];
                out.push_str("  ");
                out.push_str(ANSI_BOLD_YELLOW);
                out.push_str(label);
                out.push_str(ANSI_RESET);
                out.push_str(tail);
                out.push_str(nl);
                continue;
            }
        }
        out.push_str(body);
        out.push_str(nl);
    }
    out
}

fn split_pipeline(args: &[String]) -> (Vec<String>, Vec<Vec<String>>) {
    let mut main = Vec::new();
    let mut stages: Vec<Vec<String>> = Vec::new();
    for a in args {
        if a == "|" {
            stages.push(Vec::new());
        } else if let Some(last) = stages.last_mut() {
            last.push(a.clone());
        } else {
            main.push(a.clone());
        }
    }
    (main, stages)
}

struct CompiledRegex {
    re: libc::regex_t,
    active: bool,
}

impl Drop for CompiledRegex {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                libc::regfree(&mut self.re);
            }
        }
    }
}

fn grep_text(text: &str, args: &[String]) -> Result<String, String> {
    let mut ignore_case = false;
    let mut invert = false;
    let mut line_numbers = false;
    let mut count = false;
    let mut fixed = false;
    let mut before = 0usize;
    let mut after = 0usize;
    let mut pattern: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if pattern.is_none() && a.starts_with('-') && a != "-" {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0usize;
            while j < chars.len() {
                let Some(&ch) = chars.get(j) else { break; };
                match ch {
                    'i' => ignore_case = true,
                    'v' => invert = true,
                    'n' => line_numbers = true,
                    'c' => count = true,
                    'F' => fixed = true,
                    'E' => {}
                    'A' | 'B' | 'C' => {
                        let flag = chars[j];
                        let rest: String = chars[j + 1..].iter().collect();
                        let val = if rest.is_empty() {
                            i += 1;
                            args.get(i)
                                .cloned()
                                .ok_or_else(|| "grep: missing context count".to_string())?
                        } else {
                            rest
                        };
                        let n: usize = val
                            .parse()
                            .map_err(|_| format!("grep: invalid context count '{val}'"))?;
                        match flag {
                            'A' => after = n,
                            'B' => before = n,
                            'C' => {
                                before = n;
                                after = n;
                            }
                            _ => {}
                        }
                        j = chars.len();
                        continue;
                    }
                    'e' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let val = if rest.is_empty() {
                            i += 1;
                            args.get(i)
                                .cloned()
                                .ok_or_else(|| "grep: missing pattern".to_string())?
                        } else {
                            rest
                        };
                        pattern = Some(val);
                        j = chars.len();
                        continue;
                    }
                    other => return Err(format!("grep: unknown option -{other}")),
                }
                j += 1;
            }
        } else if pattern.is_none() {
            pattern = Some(a.clone());
        } else {
            return Err(format!("grep: unexpected argument '{a}'"));
        }
        i += 1;
    }
    let pattern = pattern.ok_or_else(|| "grep: pattern required".to_string())?;

    let mut compiled = CompiledRegex {
        re: unsafe { std::mem::zeroed() },
        active: false,
    };
    if !fixed {
        let cpat = std::ffi::CString::new(pattern.as_bytes().to_vec())
            .map_err(|_| "grep: pattern contains NUL".to_string())?;
        let mut flags = libc::REG_EXTENDED | libc::REG_NOSUB;
        if ignore_case {
            flags |= libc::REG_ICASE;
        }
        let rc = unsafe { libc::regcomp(&mut compiled.re, cpat.as_ptr(), flags) };
        if rc != 0 {
            return Err("grep: invalid regular expression".into());
        }
        compiled.active = true;
    }
    let pat_lower = pattern.to_lowercase();
    let lines: Vec<&str> = text.lines().collect();
    let mut matched: Vec<bool> = Vec::with_capacity(lines.len());
    for line in &lines {
        let raw_match = if fixed {
            if ignore_case {
                line.to_lowercase().contains(&pat_lower)
            } else {
                line.contains(&pattern)
            }
        } else {
            let c_line = std::ffi::CString::new(line.as_bytes().to_vec())
                .map_err(|_| "grep: input contains NUL".to_string())?;
            unsafe { libc::regexec(&compiled.re, c_line.as_ptr(), 0, std::ptr::null_mut(), 0) == 0 }
        };
        matched.push(if invert { !raw_match } else { raw_match });
    }
    if count {
        let n = matched.iter().filter(|m| **m).count();
        return Ok(format!("{n}\n"));
    }
    let selected: Vec<usize> = matched
        .iter()
        .enumerate()
        .filter(|(_, m)| **m)
        .map(|(i, _)| i)
        .collect();
    if selected.is_empty() {
        return Ok(String::new());
    }
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in selected {
        let start = idx.saturating_sub(before);
        let end = (idx + after + 1).min(lines.len());
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }
    let mut out = String::new();
    for (ri, (start, end)) in ranges.iter().enumerate() {
        if ri > 0 && (before > 0 || after > 0) {
            out.push_str("--\n");
        }
        for idx in *start..*end {
            if line_numbers {
                let sep = if matched[idx] { ':' } else { '-' };
                out.push_str(&format!("{}{}{}\n", idx + 1, sep, lines[idx]));
            } else {
                out.push_str(lines[idx]);
                out.push('\n');
            }
        }
    }
    Ok(out)
}

const DISPLAY_MODES: &[&str] = &["set"];

async fn apply_pipeline(
    cfg: &CliConfig,
    mut out: CommandOutput,
    stages: &[Vec<String>],
) -> Result<CommandOutput, Box<dyn Error>> {
    for stage in stages {
        if stage.is_empty() {
            return Err("empty pipe stage".into());
        }
        let name = unique_prefix(&stage[0], PIPE_STAGES)?;
        match name {
            "display" => {
                if stage.len() != 2 {
                    return Err("usage: | display set".into());
                }
                let mode = unique_prefix(&stage[1], DISPLAY_MODES)?;
                if mode != "set" {
                    unreachable!();
                }
                if !out.config_kdl {
                    return Err("display set requires configuration output".into());
                }
                out.text = wavetail_core::config::render_set_commands(&out.text)?;
                out.config_kdl = false;
            }
            "no-pager" => {
                if stage.len() != 1 {
                    return Err("usage: | no-pager".into());
                }
                out.no_pager = true;
            }
            "grep" => {
                out.text = grep_text(&out.text, &stage[1..])?;
                out.config_kdl = false;
            }
            "compare" => {
                let v = api_json(cfg, "GET", "/v1/config/compare", None).await?;
                out.text = v["diff"].as_str().unwrap_or("").to_string();
                out.config_kdl = false;
            }
            _ => unreachable!(),
        }
    }
    Ok(out)
}

async fn execute_main(cfg: &CliConfig, args: &[String]) -> Result<CommandOutput, Box<dyn Error>> {
    let cmd = args.first().map_or("", std::string::String::as_str);
    let rest = &args[1..];
    match cmd {
        "help" | "?" => {
            let ctx = fetch_completion_context(cfg).await;
            let text = help_text(&rest.join(" "), &ctx);
            let text = if colors_enabled() { colorize_help(&text) } else { text };
            Ok(CommandOutput::plain(format!("{text}\n")))
        }
        "show" => {
            match rest {
                [a, tail @ ..] if a == "configuration" => {
                    let v = api_json(cfg, "GET", "/v1/config/active", None).await?;
                    let mut text = v["config"].as_str().unwrap_or("").to_string();
                    if !tail.is_empty() {
                        let root = resolve_show_section(&tail[0])?;
                        text = wavetail_core::config::render_config_section(&text, root, &tail[1..])?;
                    }
                    Ok(CommandOutput::config(with_newline(text)))
                }
                [a] if a == "candidate" => {
                    let v = api_json(cfg, "GET", "/v1/config/candidate", None).await?;
                    match v["config"].as_str() {
                        Some(text) if !text.is_empty() => Ok(CommandOutput::config(with_newline(text.to_string()))),
                        // No candidate pending: not an error, just nothing to show.
                        _ => Ok(CommandOutput::plain(
                            "no candidate configuration (nothing pending — run 'wavetail configure' to start one)\n",
                        )),
                    }
                }
                [a] if a == "diff" => {
                    let v = api_json(cfg, "GET", "/v1/config/compare", None).await?;
                    match v["diff"].as_str() {
                        Some(diff) if !diff.is_empty() => {
                            let text = if colors_enabled() { colorize_diff(diff) } else { diff.to_string() };
                            Ok(CommandOutput::plain(text))
                        }
                        _ => Ok(CommandOutput::plain("no pending configuration changes\n")),
                    }
                }
                [a, b] if a == "commit" && b == "log" => {
                    let v = api_json(cfg, "GET", "/v1/config/log", None).await?;
                    let raw = v["log"].as_str().unwrap_or("");
                    let text = if colors_enabled() { colorize_commit_log(raw) } else { raw.to_string() };
                    Ok(CommandOutput::plain(text))
                }
                [a, b] if a == "commit" && b == "history" => {
                    let v = api_json(cfg, "GET", "/v1/config/git/history", None).await?;
                    let raw = v["history"].as_str().unwrap_or("");
                    let text = if colors_enabled() { colorize_commit_history(raw) } else { raw.to_string() };
                    Ok(CommandOutput::plain(text))
                }
                [a, ..] if a == "commit" => Err("usage: show commit log|history".into()),
                [a, tail @ ..] if a == "clients" => {
                    let view = parse_users_args(tail)?;
                    let detail_view = matches!(view, UsersView::Sta(_) | UsersView::Username(_));
                    let text = users_view(cfg, view).await?;
                    let text = if colors_enabled() && detail_view { colorize_detail(&text) } else { text };
                    Ok(CommandOutput::plain(text))
                }
                [a, tail @ ..] if a == "aps" => {
                    if tail.len() > 1 {
                        return Err("usage: show aps [<ap-name>]".into());
                    }
                    let text = aps_view(cfg, tail.first().map(std::string::String::as_str)).await?;
                    let text = if colors_enabled() && tail.len() == 1 { colorize_detail(&text) } else { text };
                    Ok(CommandOutput::plain(text))
                }
                [a, t @ ..] if a == "controllers" => {
                    match t {
                        [] => Ok(CommandOutput::plain(controllers_table(cfg).await?)),
                        [d] if d == "detail" => {
                            let text = controllers_detail(cfg).await?;
                            let text = if colors_enabled() { colorize_detail(&text) } else { text };
                            Ok(CommandOutput::plain(text))
                        }
                        _ => Err("usage: show controllers [detail]".into()),
                    }
                }
                [a, tail @ ..] if a == "mdns" => {
                    if tail.len() > 1 {
                        return Err("usage: show mdns [<filter>]".into());
                    }
                    Ok(CommandOutput::plain(mdns_table(cfg, tail.first().map(std::string::String::as_str)).await?))
                }
                [a] if a == "client-addresses" => {
                    Ok(CommandOutput::plain(snapshot_rows(cfg, "client-addresses", None).await?))
                }
                [a] if a == "radius-accounting" => {
                    Ok(CommandOutput::plain(snapshot_rows(cfg, "radius-accounting", None).await?))
                }
                [a, tail @ ..] if a == "pmk" => {
                    if tail.len() > 1 {
                        return Err("usage: show pmk [<client-prefix>]".into());
                    }
                    Ok(CommandOutput::plain(snapshot_rows(cfg, "pmk", tail.first().map(std::string::String::as_str)).await?))
                }
                _ => Err("usage: show configuration [<section>] | show candidate | show diff | show commit log|history | show clients [<prefix> | sta <mac> | username <user> | troubled] | show aps [<ap-name>] | show controllers [detail] | show mdns [<filter>] | show client-addresses | show radius-accounting | show pmk [<client-prefix>]".into()),
            }
        }
        "configure" => {
            let v = api_json(cfg, "POST", "/v1/config/configure", Some(serde_json::json!({}))).await?;
            Ok(CommandOutput::config(with_newline(
                v["config"].as_str().unwrap_or("").to_string(),
            )))
        }
        "set" => {
            if rest.len() < 2 {
                return Err("usage: set <path...> <value>".into());
            }
            // `set ui-user <name> password <plaintext>` hashes locally with
            // Argon2id so the fleet config never contains the password.
            if rest.len() >= 4 && rest[0] == "ui-user" && rest[2] == "password" {
                let password = rest[3..].join(" ");
                let hash = wavetail_core::auth::hash_password(&password)?;
                let path = format!("ui-user.{}.password-hash", rest[1]);
                api_json(cfg, "POST", "/v1/config/set", Some(serde_json::json!({"path": path, "value": hash}))).await?;
                return Ok(CommandOutput::plain("password hash set\n"));
            }
            // `set api-key <name> key <secret>` stores the token in plaintext
            // in the fleet config; it is used directly on every API request.
            if rest.len() >= 4 && rest[0] == "api-key" && rest[2] == "key" {
                let secret = rest[3..].join(" ");
                let path = format!("api-key.{}.key", rest[1]);
                api_json(cfg, "POST", "/v1/config/set", Some(serde_json::json!({"path": path, "value": secret}))).await?;
                return Ok(CommandOutput::plain("api key set\n"));
            }
            // `set api-key <name> key-generate` generates a random token
            // locally and prints it once so it can be copied into the client.
            if rest.len() == 3 && rest[0] == "api-key" && rest[2] == "key-generate" {
                let secret = wavetail_core::auth::generate_api_key()?;
                let path = format!("api-key.{}.key", rest[1]);
                api_json(cfg, "POST", "/v1/config/set", Some(serde_json::json!({"path": path, "value": secret}))).await?;
                return Ok(CommandOutput::plain(format!("api key {}: {secret}\n", rest[1])));
            }
            if rest.len() == 2 && rest[0] == "blacklist" {
                let path = format!("blacklist.{}", rest[1]);
                api_json(
                    cfg,
                    "POST",
                    "/v1/config/set",
                    Some(serde_json::json!({"path": path, "value": ""})),
                )
                .await?;
                return Ok(CommandOutput::plain("set complete\n"));
            }
            let (path, value) = set_path_and_value(rest)
                .ok_or("usage: set <path...> <value>")?;
            api_json(
                cfg,
                "POST",
                "/v1/config/set",
                Some(serde_json::json!({"path": path, "value": value})),
            )
            .await?;
            Ok(CommandOutput::plain("set complete\n"))
        }
        "delete" => {
            if rest.is_empty() {
                return Err("usage: delete <path...>".into());
            }
            let path = rest.join(".");
            api_json(
                cfg,
                "POST",
                "/v1/config/delete",
                Some(serde_json::json!({"path": path})),
            )
            .await?;
            Ok(CommandOutput::plain("delete complete\n"))
        }
        "load" => {
            let (mode, file) = match rest {
                [m, f] if m == "override" || m == "merge" => (m.as_str(), f.as_str()),
                _ => return Err("usage: load override|merge <file>".into()),
            };
            let text = std::fs::read_to_string(file)?;
            api_json(
                cfg,
                "POST",
                "/v1/config/load",
                Some(serde_json::json!({"mode": mode, "text": text})),
            )
            .await?;
            Ok(CommandOutput::plain(format!("load {mode} complete\n")))
        }
        "commit" => {
            let mut check_only = false;
            let mut comment: Option<String> = None;
            let mut confirmed: Option<u64> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "check" => check_only = true,
                    "comment" => {
                        i += 1;
                        let start = i;
                        while i < rest.len() && rest[i] != "check" && rest[i] != "confirmed" {
                            i += 1;
                        }
                        if start == i {
                            return Err("commit comment requires text".into());
                        }
                        comment = Some(rest[start..i].join(" "));
                        continue;
                    }
                    "confirmed" => {
                        i += 1;
                        let Some(m) = rest.get(i) else { return Err("commit confirmed requires minutes".into()) };
                        confirmed = Some(m.parse()?);
                    }
                    other => return Err(format!("unknown commit option '{other}'").into()),
                }
                i += 1;
            }
            let mut body = serde_json::json!({"check_only": check_only});
            if let Some(c) = comment {
                body["comment"] = serde_json::json!(c);
            }
            if let Some(m) = confirmed {
                body["confirmed_minutes"] = serde_json::json!(m);
            }
            let v = api_json(cfg, "POST", "/v1/config/commit", Some(body)).await?;
            Ok(CommandOutput::plain(format!("{}\n", serde_json::to_string_pretty(&v)?)))
        }
        "confirm" => {
            let v = api_json(cfg, "POST", "/v1/config/confirm", Some(serde_json::json!({}))).await?;
            Ok(CommandOutput::plain(format!("{}\n", serde_json::to_string_pretty(&v)?)))
        }
        "rollback" => {
            let n: usize = match rest.first() {
                Some(s) => s.parse()?,
                None => 1,
            };
            let v = api_json(cfg, "POST", "/v1/config/rollback", Some(serde_json::json!({"n": n}))).await?;
            Ok(CommandOutput::config(with_newline(
                v["config"].as_str().unwrap_or("").to_string(),
            )))
        }
        "discard" => {
            let v = api_json(cfg, "POST", "/v1/config/discard", Some(serde_json::json!({}))).await?;
            Ok(CommandOutput::plain(format!("{}\n", serde_json::to_string_pretty(&v)?)))
        }
        "git" => {
            match rest.first().map(std::string::String::as_str) {
                Some("status") => {
                    let v = api_json(cfg, "GET", "/v1/config/git/status", None).await?;
                    Ok(CommandOutput::plain(v["status"].as_str().unwrap_or("").to_string()))
                }
                Some("push") => {
                    let v = api_json(cfg, "POST", "/v1/config/git/push", Some(serde_json::json!({}))).await?;
                    Ok(CommandOutput::plain(format!("{}\n", serde_json::to_string_pretty(&v)?)))
                }
                Some("pull") => {
                    let v = api_json(cfg, "POST", "/v1/config/git/pull", Some(serde_json::json!({}))).await?;
                    Ok(CommandOutput::plain(format!("{}\n", serde_json::to_string_pretty(&v)?)))
                }
                _ => Err("usage: git status|push|pull".into()),
            }
        }
        "reload" => {
            let v = api_json(cfg, "POST", "/v1/admin/reload", None).await?;
            Ok(CommandOutput::plain(format!("{}\n", serde_json::to_string_pretty(&v)?)))
        }
        "disconnect" => {
            let ap_ip = rest.first().ok_or("missing ap-ip")?;
            let mac = rest.get(1).ok_or("missing client-mac")?;
            let port: u16 = rest.get(2).map(|s| s.parse()).transpose()?.unwrap_or(3799);
            let secret = rest.get(3).cloned().or(cfg.radius_ap_secret.clone()).ok_or("missing shared secret")?;
            let addr = tokio::net::lookup_host((ap_ip.as_str(), port))
                .await?
                .next()
                .ok_or("could not resolve AP address")?;
            let mut req = wavetail_core::radius::Packet {
                code: wavetail_core::radius::DISCONNECT_REQUEST,
                id: random_radius_id()?,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            req.add(wavetail_core::radius::ATTR_CALLING_STATION_ID, mac.clone().into_bytes());
            wavetail_core::radius::sign_request_authenticator(&mut req, secret.as_bytes());
            let resp = send_das_request(
                addr,
                &req,
                secret.as_bytes(),
                std::time::Duration::from_secs(5),
                std::time::Duration::from_secs(1),
            )
            .await?;
            let result = match resp.code {
                wavetail_core::radius::DISCONNECT_ACK => "Disconnect-ACK",
                wavetail_core::radius::DISCONNECT_NAK => "Disconnect-NAK",
                wavetail_core::radius::COA_ACK => "CoA-ACK",
                wavetail_core::radius::COA_NAK => "CoA-NAK",
                _ => "Unknown",
            };
            let error_cause = resp
                .get(wavetail_core::radius::ATTR_ERROR_CAUSE)
                .and_then(|v| if v.len() >= 4 { Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]])) } else { None })
                .unwrap_or(0);
            if resp.code != wavetail_core::radius::DISCONNECT_ACK {
                return Err("disconnect not acknowledged".into());
            }
            Ok(CommandOutput::plain(format!(
                "{}\n",
                serde_json::json!({"code": resp.code, "result": result, "error_cause": error_cause})
            )))
        }
        "client-address-add" => {
            let ap_ip = rest.first().ok_or("missing ap-ip")?;
            let mac = rest.get(1).ok_or("missing client-mac")?;
            let ip = rest.get(2).ok_or("missing client-ip")?;
            let mut payload = serde_json::json!({"ap_ip": ap_ip, "mac": mac});
            if ip.contains(':') {
                payload["ipv6"] = serde_json::json!(ip);
            } else {
                payload["ipv4"] = serde_json::json!(ip);
            }
            let (status, body) = http_request(cfg, "POST", "/v1/agent/binding", Some(payload)).await?;
            if !(200..300).contains(&status) {
                return Err(format!("client-address-add failed: HTTP {status}: {body}").into());
            }
            Ok(CommandOutput::plain(format!("{body}\n")))
        }
        "kick" | "reauth" => {
            let mac = rest.first().ok_or_else(|| format!("usage: {cmd} <mac>"))?;
            if rest.len() != 1 {
                return Err(format!("usage: {cmd} <mac>").into());
            }
            let path = if cmd == "kick" { "/v1/admin/client/kick" } else { "/v1/admin/client/reauth" };
            let _ = api_json(cfg, "POST", path, Some(serde_json::json!({"mac": mac}))).await?;
            Ok(CommandOutput::plain(format!("{cmd} {mac}\n")))
        }
        "health" | "snapshot" | "expire" | "get-field" | "get-pmk" | "set-field" => {
            let (method, path, body) = match cmd {
                "health" => ("GET", "/health".to_string(), None),
                "snapshot" => ("GET", "/v1/state/snapshot".to_string(), None),
                "expire" => ("POST", "/v1/state/expire".to_string(), Some(serde_json::json!({}))),
                "get-field" => {
                    let client = rest.first().ok_or("missing client")?;
                    let field = rest.get(1).ok_or("missing field")?;
                    let key = serde_json::json!({"kind": "user_field", "client": client, "field": field});
                    ("POST", "/v1/state/get".to_string(), Some(serde_json::json!({"key": key})))
                }
                "get-pmk" => {
                    let client = rest.first().ok_or("missing client")?;
                    let key = serde_json::json!({"kind": "pmk", "client": client, "pmkid": "current"});
                    ("POST", "/v1/state/get".to_string(), Some(serde_json::json!({"key": key})))
                }
                "set-field" => {
                    let client = rest.first().ok_or("missing client")?;
                    let field = rest.get(1).ok_or("missing field")?;
                    let value: serde_json::Value = serde_json::from_str(rest.get(2).ok_or("missing json-value")?)?;
                    let ttl_ms: Option<u64> = rest.get(3).map(|s| s.parse()).transpose()?;
                    let key = serde_json::json!({"kind": "user_field", "client": client, "field": field});
                    let mut payload = serde_json::json!({"key": key, "value": value});
                    if let Some(ttl) = ttl_ms {
                        payload["ttl_ms"] = serde_json::json!(ttl);
                    }
                    ("POST", "/v1/state/set".to_string(), Some(payload))
                }
                _ => unreachable!(),
            };
            let (status, body) = http_request(cfg, method, &path, body).await?;
            if !(200..300).contains(&status) {
                return Err(format!("HTTP {status}: {body}").into());
            }
            Ok(CommandOutput::plain(format!("{body}\n")))
        }
        "" => Err("missing command (try help)".into()),
        other => Err(format!("unknown command '{other}' (try help)").into()),
    }
}

async fn dispatch(cfg: &CliConfig, args: &[String]) -> Result<CommandOutput, Box<dyn Error>> {
    let (main_raw, stages) = split_pipeline(args);
    let main = resolve_command_tokens(&main_raw)?;
    let out = execute_main(cfg, &main).await?;
    apply_pipeline(cfg, out, &stages).await
}

struct RawMode {
    orig: libc::termios,
}

fn raw_termios(orig: &libc::termios) -> libc::termios {
    let mut raw = *orig;
    unsafe {
        libc::cfmakeraw(&mut raw);
    }
    // cfmakeraw disables output post-processing, so `\n` would move down
    // without returning to column 0. Keep OPOST/ONLCR for normal println
    // output while still reading input raw.
    raw.c_oflag |= libc::OPOST | libc::ONLCR;
    raw
}

impl RawMode {
    fn enter() -> Option<Self> {
        unsafe {
            if libc::isatty(0) != 1 {
                return None;
            }
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut orig) != 0 {
                return None;
            }
            let raw = raw_termios(&orig);
            if libc::tcsetattr(0, libc::TCSANOW, &raw) != 0 {
                return None;
            }
            Some(Self { orig })
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.orig);
        }
    }
}

#[derive(Default)]
struct LineEditor {
    buf: Vec<char>,
    cursor: usize,
}

impl LineEditor {
    fn text(&self) -> String {
        self.buf.iter().collect()
    }
    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    fn set(&mut self, s: &str) {
        self.buf = s.chars().collect();
        self.cursor = self.buf.len();
    }
    fn insert(&mut self, c: char) {
        self.buf.insert(self.cursor, c);
        self.cursor += 1;
    }
    fn backspace(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
            self.buf.remove(self.cursor);
        }
    }
    fn delete(&mut self) {
        if self.cursor < self.buf.len() {
            self.buf.remove(self.cursor);
        }
    }
    fn left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }
    fn right(&mut self) {
        if self.cursor < self.buf.len() {
            self.cursor += 1;
        }
    }
    fn home(&mut self) {
        self.cursor = 0;
    }
    fn end(&mut self) {
        self.cursor = self.buf.len();
    }
    fn word_left(&mut self) {
        let mut i = self.cursor;
        while i > 0 && self.buf[i - 1].is_whitespace() {
            i -= 1;
        }
        while i > 0 && !self.buf[i - 1].is_whitespace() {
            i -= 1;
        }
        self.cursor = i;
    }
    fn word_right(&mut self) {
        let len = self.buf.len();
        let mut i = self.cursor;
        while i < len && self.buf[i].is_whitespace() {
            i += 1;
        }
        while i < len && !self.buf[i].is_whitespace() {
            i += 1;
        }
        self.cursor = i;
    }
    fn delete_word_back(&mut self) {
        let end = self.cursor;
        let mut i = end;
        while i > 0 && self.buf[i - 1].is_whitespace() {
            i -= 1;
        }
        while i > 0 && !self.buf[i - 1].is_whitespace() {
            i -= 1;
        }
        self.buf.drain(i..end);
        self.cursor = i;
    }
}

fn redraw(prompt: &str, line: &str, cursor: usize) {
    print!("\r\x1b[K{prompt}{line}");
    let after = line.chars().count().saturating_sub(cursor);
    if after > 0 {
        print!("\x1b[{after}D");
    }
    let _ = std::io::stdout().flush();
}

fn read_byte() -> std::io::Result<Option<u8>> {
    let mut b = [0u8; 1];
    match std::io::stdin().read(&mut b) {
        Ok(0) => Ok(None),
        Ok(_) => Ok(Some(b[0])),
        Err(e) => Err(e),
    }
}

fn read_interactive_line(
    prompt: &str,
    history: &[String],
    ctx: &CompletionContext,
) -> std::io::Result<Option<String>> {
    let Some(_raw) = RawMode::enter() else {
        print!("{prompt}");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        let n = std::io::stdin().read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        return Ok(Some(line.trim_end_matches(['\r', '\n']).to_string()));
    };
    let mut ed = LineEditor::default();
    let mut hist_idx = history.len();
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    loop {
        let Some(b) = read_byte()? else {
            println!();
            return Ok(None);
        };
        match b {
            b'\r' | b'\n' => {
                println!();
                return Ok(Some(ed.text()));
            }
            3 => {
                println!("^C");
                return Ok(Some(String::new()));
            }
            4 => {
                if ed.is_empty() {
                    println!();
                    return Ok(None);
                }
            }
            1 => {
                ed.home();
                redraw(prompt, &ed.text(), ed.cursor);
            }
            5 => {
                ed.end();
                redraw(prompt, &ed.text(), ed.cursor);
            }
            23 => {
                ed.delete_word_back();
                redraw(prompt, &ed.text(), ed.cursor);
            }
            127 | 8 => {
                ed.backspace();
                redraw(prompt, &ed.text(), ed.cursor);
            }
            b'\t' => {
                let (completed, candidates) = complete_line(&ed.text(), ctx);
                if candidates.is_empty() {
                    ed.set(&completed);
                } else {
                    println!();
                    for c in candidates {
                        print!("{c} ");
                    }
                    println!();
                    ed.set(&completed);
                }
                redraw(prompt, &ed.text(), ed.cursor);
            }
            b'?' if ed.is_empty() || ed.text().ends_with(' ') => {
                println!();
                let text = help_text(&ed.text(), ctx);
                let text = if colors_enabled() { colorize_help(&text) } else { text };
                println!("{text}");
                redraw(prompt, &ed.text(), ed.cursor);
            }
            27 => {
                // Arrow/home/end/delete: CSI (ESC [), SS3 (ESC O), and
                // Alt-b/f word motion. CSI parameters handle Ctrl/Alt arrows
                // such as ESC[1;5D and ESC[1;5C.
                if let Some(kind) = read_byte()? {
                    if kind == b'[' || kind == b'O' {
                        let mut params = String::new();
                        let mut code = None;
                        loop {
                            match read_byte()? {
                                Some(c) if (0x40..=0x7e).contains(&c) => {
                                    code = Some(c);
                                    break;
                                }
                                Some(c) => params.push(c as char),
                                None => break,
                            }
                        }
                        if let Some(code) = code {
                            let parts: Vec<u32> = params
                                .split(';')
                                .filter_map(|p| p.parse().ok())
                                .collect();
                            let first = parts.first().copied().unwrap_or(0);
                            let modifier = parts.get(1).copied().unwrap_or(0);
                            let word_motion = modifier == 5 || modifier == 3 || (first == 5 && modifier == 0);
                            match code {
                                b'A' => {
                                    if !history.is_empty() {
                                        hist_idx = hist_idx.saturating_sub(1);
                                        ed.set(&history[hist_idx]);
                                    }
                                }
                                b'B' => {
                                    if !history.is_empty() {
                                        if hist_idx + 1 < history.len() {
                                            hist_idx += 1;
                                            ed.set(&history[hist_idx]);
                                        } else {
                                            hist_idx = history.len();
                                            ed.set("");
                                        }
                                    }
                                }
                                b'C' => {
                                    if word_motion {
                                        ed.word_right();
                                    } else {
                                        ed.right();
                                    }
                                }
                                b'D' => {
                                    if word_motion {
                                        ed.word_left();
                                    } else {
                                        ed.left();
                                    }
                                }
                                b'H' => ed.home(),
                                b'F' => ed.end(),
                                b'~' => match first {
                                    1 | 7 => ed.home(),
                                    4 | 8 => ed.end(),
                                    3 => ed.delete(),
                                    _ => {}
                                },
                                _ => {}
                            }
                        }
                    } else if kind == b'b' {
                        ed.word_left();
                    } else if kind == b'f' {
                        ed.word_right();
                    }
                }
                redraw(prompt, &ed.text(), ed.cursor);
            }
            c if (0x20..0x7f).contains(&c) => {
                ed.insert(c as char);
                redraw(prompt, &ed.text(), ed.cursor);
            }
            _ => {}
        }
    }
}

fn pager_needed(line_count: usize, rows: Option<usize>) -> bool {
    match rows {
        Some(r) if r > 0 => line_count > r.saturating_sub(1),
        _ => false,
    }
}

fn terminal_rows() -> Option<usize> {
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_row > 0 {
            Some(ws.ws_row as usize)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PagerKey {
    Quit,
    NextPage,
    PrevPage,
    NextLine,
    PrevLine,
    Home,
    End,
    Other,
}

fn pager_key_from_escape(code: u8, params: &str) -> PagerKey {
    match code {
        b'A' => PagerKey::PrevLine,
        b'B' => PagerKey::NextLine,
        b'H' => PagerKey::Home,
        b'F' => PagerKey::End,
        b'~' => match params {
            "5" => PagerKey::PrevPage,
            "6" => PagerKey::NextPage,
            "1" | "7" => PagerKey::Home,
            "4" | "8" => PagerKey::End,
            _ => PagerKey::Other,
        },
        _ => PagerKey::Other,
    }
}

fn pager_apply_key(top: usize, page: usize, total: usize, key: PagerKey) -> Option<usize> {
    let max_top = total.saturating_sub(page);
    match key {
        PagerKey::Quit => None,
        PagerKey::NextPage => {
            if top >= max_top {
                None
            } else {
                Some((top + page).min(max_top))
            }
        }
        PagerKey::PrevPage => Some(top.saturating_sub(page)),
        PagerKey::NextLine => {
            if top >= max_top {
                None
            } else {
                Some((top + 1).min(max_top))
            }
        }
        PagerKey::PrevLine => Some(top.saturating_sub(1)),
        PagerKey::Home => Some(0),
        PagerKey::End => Some(max_top),
        PagerKey::Other => Some(top),
    }
}

fn read_pager_key() -> std::io::Result<PagerKey> {
    let _raw = RawMode::enter();
    let Some(b) = read_byte()? else {
        return Ok(PagerKey::Quit);
    };
    Ok(match b {
        b'q' | 3 => PagerKey::Quit,
        b' ' | b'f' => PagerKey::NextPage,
        b'b' => PagerKey::PrevPage,
        b'\r' | b'\n' | b'j' => PagerKey::NextLine,
        b'k' => PagerKey::PrevLine,
        b'g' => PagerKey::Home,
        b'G' => PagerKey::End,
        27 => {
            let mut code = None;
            let mut params = String::new();
            if let Some(kind) = read_byte()? {
                if kind == b'[' || kind == b'O' {
                    loop {
                        match read_byte()? {
                            Some(c) if (0x40..=0x7e).contains(&c) => {
                                code = Some(c);
                                break;
                            }
                            Some(c) => {
                                params.push(c as char);
                                if params.len() > 8 {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
            match code {
                Some(code) => pager_key_from_escape(code, &params),
                None => PagerKey::Other,
            }
        }
        _ => PagerKey::Other,
    })
}

fn page_output(text: &str, no_pager: bool) -> std::io::Result<()> {
    let is_tty = unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1;
    if no_pager || !is_tty || text.is_empty() {
        print!("{text}");
        let _ = std::io::stdout().flush();
        return Ok(());
    }
    let rows = terminal_rows();
    let lines: Vec<&str> = text.lines().collect();
    if !pager_needed(lines.len(), rows) {
        print!("{text}");
        let _ = std::io::stdout().flush();
        return Ok(());
    }
    let page = rows.unwrap_or(24).saturating_sub(1).max(1);
    let total = lines.len();
    let mut top = 0usize;
    loop {
        print!("\x1b[2J\x1b[H");
        let end = (top + page).min(total);
        for line in &lines[top..end] {
            println!("{line}");
        }
        let pct = (end * 100) / total;
        print!("--More-- ({pct}%, Space/PgDn next, PgUp/b back, Up/Down line, q quit)");
        let _ = std::io::stdout().flush();
        let key = read_pager_key()?;
        if let Some(new_top) = pager_apply_key(top, page, total, key) { top = new_top } else {
            println!();
            break;
        }
    }
    Ok(())
}

async fn fetch_completion_context(cfg: &CliConfig) -> CompletionContext {
    for path in ["/v1/config/candidate", "/v1/config/active"] {
        if let Ok(v) = api_json(cfg, "GET", path, None).await {
            if let Some(s) = v.get("config").and_then(|c| c.as_str()) {
                return CompletionContext::from_text(s);
            }
        }
    }
    CompletionContext::default()
}

async fn interactive(cfg: &CliConfig) -> Result<(), Box<dyn Error>> {
    println!("wavetail interactive configure mode. TAB completes, ? shows help, exit leaves.");
    let mut history: Vec<String> = Vec::new();
    loop {
        let ctx = fetch_completion_context(cfg).await;
        let Some(line) = read_interactive_line("wavetail> ", &history, &ctx)? else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "exit" {
            break;
        }
        history.push(trimmed.to_string());
        if trimmed == "?" || trimmed.ends_with(" ?") {
            let text = help_text(trimmed.trim_end_matches(" ?").trim_end_matches('?'), &ctx);
            let text = if colors_enabled() { colorize_help(&text) } else { text };
            println!("{text}");
            continue;
        }
        let args = split_args(trimmed);
        match dispatch(cfg, &args).await {
            Ok(out) => {
                if let Err(e) = page_output(&out.text, out.no_pager) {
                    eprintln!("error: {e}");
                }
            }
            Err(e) => eprintln!("error: {e}"),
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path = "/etc/wavetail/controller.toml".to_string();
    if args.first().map(std::string::String::as_str) == Some("--config") {
        config_path = args.get(1).cloned().ok_or("--config requires a path")?;
        args.drain(..2);
    }
    if args.is_empty() {
        usage();
    }
    if args[0] == "?" {
        args[0] = "help".to_string();
    }
    let cfg: CliConfig = toml::from_str(&std::fs::read_to_string(&config_path)?)?;
    if args[0] == "configure" {
        return interactive(&cfg).await;
    }
    match dispatch(&cfg, &args).await {
        Ok(out) => print!("{}", out.text),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completes_commands_and_subcommands() {
        let ctx = CompletionContext::default();
        let (line, cands) = complete_line("co", &ctx);
        assert_eq!(line, "co");
        assert!(cands.contains(&"commit".to_string()));
        assert!(cands.contains(&"configure".to_string()));
        assert!(cands.contains(&"confirm".to_string()));
        let (line, cands) = complete_line("show co", &ctx);
        // `co` is ambiguous (commit, configuration, controllers).
        assert_eq!(line, "show co");
        assert!(cands.contains(&"commit".to_string()));
        assert!(cands.contains(&"configuration".to_string()));
        assert!(cands.contains(&"controllers".to_string()));
        let (line, _) = complete_line("show commit hi", &ctx);
        assert_eq!(line, "show commit history ");
        let (line, _) = complete_line("show commit lo", &ctx);
        assert_eq!(line, "show commit log ");
        let (line, _) = complete_line("show conf", &ctx);
        assert_eq!(line, "show configuration ");
        let (line, _) = complete_line("show dif", &ctx);
        assert_eq!(line, "show diff ");
        let (line, _) = complete_line("load over", &ctx);
        assert_eq!(line, "load override ");
        let (line, cands) = complete_line("git pu", &ctx);
        assert_eq!(line, "git pu");
        assert!(cands.contains(&"push".to_string()) && cands.contains(&"pull".to_string()));
        let (line, _) = complete_line("git pus", &ctx);
        assert_eq!(line, "git push ");
        let (line, _) = complete_line("git stat", &ctx);
        assert_eq!(line, "git status ");
        let (line, _) = complete_line("del", &ctx);
        assert_eq!(line, "delete ");
        let args: Vec<String> = ["show", "commit", "history"].iter().map(|s| (*s).to_string()).collect();
        assert_eq!(resolve_command_tokens(&args).unwrap(), args);
    }

    #[test]
    fn commit_views_colorize_log_and_history() {
        let log = "abc123 first subject\ndef456 second\n";
        let colored = colorize_commit_log(log);
        assert!(colored.contains(&format!("{ANSI_YELLOW}abc123{ANSI_RESET} first subject\n")));
        assert!(colored.contains(&format!("{ANSI_YELLOW}def456{ANSI_RESET} second\n")));
        assert_eq!(
            colorize_commit_log("abc123"),
            format!("{ANSI_YELLOW}abc123{ANSI_RESET}"),
        );
        let history = "commit abc123\nAuthor: A\n\ndiff --git a/fleet.kdl b/fleet.kdl\n@@ -1 +1 @@\n-old\n+new\n";
        let colored = colorize_commit_history(history);
        assert!(colored.contains(&format!("{ANSI_YELLOW}commit abc123{ANSI_RESET}\n")));
        assert!(colored.contains(&format!("{ANSI_BOLD}diff --git a/fleet.kdl b/fleet.kdl{ANSI_RESET}\n")));
        assert!(colored.contains(&format!("{ANSI_CYAN}@@ -1 +1 @@{ANSI_RESET}\n")));
        assert!(colored.contains(&format!("{ANSI_RED}-old{ANSI_RESET}\n")));
        assert!(colored.contains(&format!("{ANSI_GREEN}+new{ANSI_RESET}\n")));
        assert!(colored.contains("Author: A\n"));
    }

    #[test]
    fn diff_detail_and_help_views_are_colored() {
        let diff = "--- active\n+++ candidate\n@@ -1 +1 @@\n-old\n+new\n";
        let colored = colorize_diff(diff);
        assert!(colored.contains(&format!("{ANSI_BOLD}--- active{ANSI_RESET}\n")));
        assert!(colored.contains(&format!("{ANSI_BOLD}+++ candidate{ANSI_RESET}\n")));
        assert!(colored.contains(&format!("{ANSI_CYAN}@@ -1 +1 @@{ANSI_RESET}\n")));
        assert!(colored.contains(&format!("{ANSI_RED}-old{ANSI_RESET}\n")));
        assert!(colored.contains(&format!("{ANSI_GREEN}+new{ANSI_RESET}\n")));

        let detail = "AP ap1\n  status             online\n  BFD                controller0=up, controller1=down\n  interfaces\n    phy0: band=2g\n";
        let colored = colorize_detail(detail);
        assert!(colored.contains(&format!("{ANSI_BOLD_CYAN}AP ap1{ANSI_RESET}\n")));
        assert!(colored.contains(&format!("{ANSI_CYAN}status{ANSI_RESET}")));
        assert!(colored.contains(&format!("{ANSI_GREEN}online{ANSI_RESET}")));
        assert!(colored.contains(&format!("{ANSI_RED}controller0=up, controller1=down{ANSI_RESET}")));
        assert!(colored.contains(&format!("{ANSI_BOLD_CYAN}  interfaces{ANSI_RESET}\n")));
        let controllers = "controller0\n  uplink:           healthy\n\ncontroller1\n  uplink:           healthy\n";
        let colored = colorize_detail(controllers);
        assert!(colored.contains(&format!("{ANSI_BOLD_CYAN}controller0{ANSI_RESET}\n")));
        assert!(colored.contains(&format!("{ANSI_BOLD_CYAN}controller1{ANSI_RESET}\n")));

        let ctx = CompletionContext::default();
        let colored = colorize_help(&help_text("show", &ctx));
        assert!(colored.contains(ANSI_BOLD_CYAN));
        assert!(colored.contains(ANSI_BOLD_YELLOW));
        assert!(!help_text("show", &ctx).contains(ANSI_RESET), "plain help must stay plain");
    }

    #[test]
    fn resolves_root_property_roots_for_site_and_syslog() {
        let args: Vec<String> = ["syslog", "enabled", "true"].iter().map(|s| (*s).to_string()).collect();
        assert_eq!(resolve_path_args(&args).unwrap(), vec!["syslog", "enabled", "true"]);
        let args: Vec<String> = ["syslog", "host", "logs.example.net"].iter().map(|s| (*s).to_string()).collect();
        assert_eq!(resolve_path_args(&args).unwrap(), vec!["syslog", "host", "logs.example.net"]);
        let args: Vec<String> = ["site", "name", "lab"].iter().map(|s| (*s).to_string()).collect();
        assert_eq!(resolve_path_args(&args).unwrap(), vec!["site", "name", "lab"]);
    }

    #[test]
    fn completes_config_paths_and_names() {
        let ctx = CompletionContext::from_text(
            r#"site "lab" {
}
radio-profiles {
    radio-profile "rp1" {
        htmode "HE80"
    }
}
ssid-profiles {
    ssid-profile "lab-eap" {
        ssid "eap"
        encryption "wpa2"
    }
}
ap-groups {
    ap-group "default" {
        country "NL"
        radio "2g" {
            ssid "lab-eap"
        }
    }
}
ap "ap1" {
    ap-group "default"
}
"#,
        );
        let (line, _) = complete_line("set ssid-p", &ctx);
        assert_eq!(line, "set ssid-profile ");
        let (line, _) = complete_line("set ssid-profile ", &ctx);
        assert_eq!(line, "set ssid-profile lab-eap ");
        let (line, _) = complete_line("set ssid-profile lab-eap ss", &ctx);
        assert_eq!(line, "set ssid-profile lab-eap ssid ");
        let (line, _) = complete_line("set ap-group default radio 2g ssid l", &ctx);
        assert_eq!(line, "set ap-group default radio 2g ssid lab-eap ");
        let (line, _) = complete_line("set ap-group default radio 2g radio-profile r", &ctx);
        assert_eq!(line, "set ap-group default radio 2g radio-profile rp1 ");
        let args: Vec<String> = ["set", "ui-user", "admin", "role", "redacted-viewer"].iter().map(|s| (*s).to_string()).collect();
        let resolved = resolve_command_tokens(&args).unwrap();
        assert_eq!(resolved, vec!["set", "ui-user", "admin", "role", "redacted-viewer"]);
        let args: Vec<String> = ["set", "ui-user", "admin", "password", "secret"].iter().map(|s| (*s).to_string()).collect();
        let resolved = resolve_command_tokens(&args).unwrap();
        assert_eq!(resolved, vec!["set", "ui-user", "admin", "password", "secret"]);
        let args: Vec<String> = ["set", "ui-users", "ui-user", "admin", "role", "admin"].iter().map(|s| (*s).to_string()).collect();
        let resolved = resolve_command_tokens(&args).unwrap();
        assert_eq!(resolved, vec!["set", "ui-user", "admin", "role", "admin"]);
        let (line, _) = complete_line("set ui-users ui-user admin ro", &ctx);
        assert_eq!(line, "set ui-users ui-user admin role ");
        let (line, _) = complete_line("set radio-profile rp1 channel", &ctx);
        assert_eq!(line, "set radio-profile rp1 channel ");
        let (line, _) = complete_line("set radio-profile rp1 channel-", &ctx);
        assert_eq!(line, "set radio-profile rp1 channel-width ");
        let (line, _) = complete_line("show configuration | di", &ctx);
        assert_eq!(line, "show configuration | display ");
    }

    #[test]
    fn resolves_unambiguous_command_prefixes() {
        let args: Vec<String> = ["sh", "conf"].iter().map(|s| (*s).to_string()).collect();
        let resolved = resolve_command_tokens(&args).unwrap();
        assert_eq!(resolved, vec!["show", "configuration"]);
        let args: Vec<String> = ["set", "ssid-p", "lab-eap", "ss", "x"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let resolved = resolve_command_tokens(&args).unwrap();
        assert_eq!(resolved, vec!["set", "ssid-profile", "lab-eap", "ssid", "x"]);
        let args: Vec<String> = ["set", "ap", "ap1", "radio", "2g", "ssid", "lab-eap"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let resolved = resolve_command_tokens(&args).unwrap();
        assert_eq!(resolved, vec!["set", "ap", "ap1", "radio", "2g", "ssid", "lab-eap"]);
        let args: Vec<String> = ["show", "c"].iter().map(|s| (*s).to_string()).collect();
        assert!(resolve_command_tokens(&args).is_err());
    }

    #[test]
    fn api_key_completion_and_container_form() {
        let ctx = CompletionContext::default();
        let (line, cands) = complete_line("set api-ke", &ctx);
        assert_eq!(line, "set api-key ");
        assert!(cands.contains(&"key-hash".to_string()) || cands.contains(&"role".to_string()) || cands.is_empty());
        let (line, _) = complete_line("set api-keys api-key mcp ro", &ctx);
        assert_eq!(line, "set api-keys api-key mcp role ");
        let args: Vec<String> = ["api-keys", "api-key", "mcp", "role", "redacted-viewer"].iter().map(|s| (*s).to_string()).collect();
        let resolved = resolve_path_args(&args).unwrap();
        assert_eq!(resolved, vec!["api-key".to_string(), "mcp".to_string(), "role".to_string(), "redacted-viewer".to_string()]);
    }

        #[test]
    fn set_path_supports_allowed_channel_lists() {
        let v: Vec<String> = ["ap-group", "default", "radio", "5g", "allowed-channels", "36", "40"]
            .iter().map(|s| (*s).to_string()).collect();
        let (path, value) = set_path_and_value(&v).unwrap();
        assert_eq!(path, "ap-group.default.radio.5g.allowed-channels");
        assert_eq!(value, "36,40");
        let v: Vec<String> = ["ap-group", "default", "radio", "5g", "allowed-channels", "36,40"]
            .iter().map(|s| (*s).to_string()).collect();
        assert_eq!(set_path_and_value(&v).unwrap().1, "36,40");
        let v: Vec<String> = ["ap-group", "default", "country", "NL"]
            .iter().map(|s| (*s).to_string()).collect();
        assert_eq!(set_path_and_value(&v).unwrap(), ("ap-group.default.country".into(), "NL".into()));
    }

    #[test]
    fn set_path_supports_bare_area_creation_and_description() {
        let args: Vec<String> = ["set", "area", "track_1"]
            .iter().map(|s| (*s).to_string()).collect();
        let resolved = resolve_command_tokens(&args).unwrap();
        assert_eq!(resolved, vec!["set", "area", "track_1"]);
        let rest = &resolved[1..];
        assert_eq!(set_path_and_value(rest).unwrap(), ("area.track_1".into(), String::new()));

        let args: Vec<String> = ["set", "area", "track_1", "description", "Track 1"]
            .iter().map(|s| (*s).to_string()).collect();
        let resolved = resolve_command_tokens(&args).unwrap();
        assert_eq!(
            set_path_and_value(&resolved[1..]).unwrap(),
            ("area.track_1.description".into(), "Track 1".into()),
        );
    }

    #[test]
    fn grep_filters_output_with_options() {
        let text = "alpha\nBeta\nbeta two\ngamma\n";
        let args: Vec<String> = ["-i", "beta"].iter().map(|s| (*s).to_string()).collect();
        let out = grep_text(text, &args).unwrap();
        assert_eq!(out, "Beta\nbeta two\n");
        let args: Vec<String> = ["-v", "-i", "beta"].iter().map(|s| (*s).to_string()).collect();
        let out = grep_text(text, &args).unwrap();
        assert_eq!(out, "alpha\ngamma\n");
        let args: Vec<String> = ["-n", "^beta"].iter().map(|s| (*s).to_string()).collect();
        let out = grep_text(text, &args).unwrap();
        assert_eq!(out, "3:beta two\n");
        let args: Vec<String> = ["-c", "beta"].iter().map(|s| (*s).to_string()).collect();
        let out = grep_text(text, &args).unwrap();
        assert_eq!(out, "1\n");
        let args: Vec<String> = ["-i", "-c", "beta"].iter().map(|s| (*s).to_string()).collect();
        let out = grep_text(text, &args).unwrap();
        assert_eq!(out, "2\n");
    }

    #[test]
    fn splits_pipeline_and_preserves_stage_order() {
        let args: Vec<String> = ["show", "configuration", "|", "display", "set", "|", "grep", "ap"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let (main, stages) = split_pipeline(&args);
        assert_eq!(main, vec!["show", "configuration"]);
        assert_eq!(stages.len(), 2);
        assert_eq!(stages[0], vec!["display", "set"]);
        assert_eq!(stages[1], vec!["grep", "ap"]);
    }

    #[test]
    fn renders_users_table() {
        let users = vec![serde_json::json!({
            "mac": "02:00:00:00:00:11",
            "user": "alice",
            "ssid": "wavetail-gre-5g",
            "vlan": 102,
            "ipv4": "10.0.100.10",
            "ipv6": "2001:db8::10",
            "ap": "ap1",
            "owner": "controller0",
            "ipv4_ms": 250,
            "ipv6_ms": 600,
            "dhcpv4_start_delay_ms": 40,
            "dhcpv4_done_delay_ms": 120,
            "dhcpv6_start_delay_ms": 50,
            "dhcpv6_done_delay_ms": 180,
            "rs_delay_ms": 75,
            "vendor": "Apple, Inc.",
            "device_type": "phone",
            "device_model": "iPhone15,2",
            "device_model_name": "iPhone 14 Pro",
            "fingerprints": {
                "dhcpv4": {"option55": [1, 3, 6], "vendor_class": "android-dhcp-14"},
                "mdns": {"models": ["iPhone15,2"]}
            },
            "auth_method": "okc",
            "auth_latency_ms": 45,
            "last_disconnect_reason": 15,
            "trouble": ["dhcpv4_retries"],
            "tk": "aabbccddeeff00112233445566778899"
        })];
        let hidden = render_users_table(&users);
        assert!(hidden.contains("STA"), "{hidden}");
        assert!(hidden.contains("USER"), "{hidden}");
        assert!(hidden.contains("SSID"), "{hidden}");
        assert!(hidden.contains("alice"), "{hidden}");
        assert!(hidden.contains("wavetail-gre-5g"), "{hidden}");
        assert!(hidden.contains("102"), "{hidden}");
        assert!(hidden.contains("10.0.100.10"), "{hidden}");
        assert!(hidden.contains("phone (iPhone 14 Pro)"), "{hidden}");
        assert!(hidden.contains("40/120"), "{hidden}");
        assert!(hidden.contains("okc"), "{hidden}");
        assert!(hidden.contains("dhcpv4_retries"), "{hidden}");
        // The TK is never in the table; it lives in the detail view and
        // get-pmk.
        assert!(!hidden.contains("aabbccddeeff"), "{hidden}");
        assert!(!hidden.contains("TK"), "{hidden}");
        assert_eq!(render_users_table(&[]), "(none)\n");
        assert_eq!(
            parse_users_args(&["02:00".into()]).unwrap(),
            UsersView::Table { prefix: Some("02:00") }
        );
        // --tk is gone; it is rejected like any other junk argument.
        assert!(parse_users_args(&["--tk".into()]).is_err());
        assert!(parse_users_args(&["02:00".into(), "--tk".into()]).is_err());
    }

    #[test]
    fn parses_users_view_selectors() {
        let v = |args: &[&str]| args.iter().map(|s| (*s).to_string()).collect::<Vec<String>>();
        assert_eq!(
            parse_users_args(&v(&["sta", "02:00:00:00:00:11"])).unwrap(),
            UsersView::Sta("02:00:00:00:00:11")
        );
        assert_eq!(parse_users_args(&v(&["username", "alice"])).unwrap(), UsersView::Username("alice"));
        assert_eq!(parse_users_args(&v(&["troubled"])).unwrap(), UsersView::Troubled);
        assert_eq!(parse_users_args(&v(&[])).unwrap(), UsersView::Table { prefix: None });
        assert_eq!(
            parse_users_args(&v(&["sta", "02:00:00:00:00:11"])).unwrap(),
            UsersView::Sta("02:00:00:00:00:11")
        );
        // Missing selector argument, or extra junk.
        assert!(parse_users_args(&v(&["sta"])).is_err());
        assert!(parse_users_args(&v(&["username"])).is_err());
        assert!(parse_users_args(&v(&["troubled", "extra"])).is_err());
        assert!(parse_users_args(&v(&["02:00", "ff:00"])).is_err());
        assert!(parse_users_args(&v(&["sta", "a", "b"])).is_err());
    }

    #[test]
    fn renders_user_detail_groups_and_filters() {
        let now = 10_000u64;
        let u = serde_json::json!({
            "mac": "02:00:00:00:00:11",
            "user": "alice",
            "outer_identity": "alice@corp",
            "owner": "controller0",
            "vendor": "Apple, Inc.",
            "device_vendor": "Apple, Inc.",
            "ssid": "wavetail-gre-5g",
            "ap": "ap1",
            "band": "2g",
            "channel": 1,
            "channel_width_mhz": 40,
            "vlan": 102,
            "ipv4": "10.0.100.10",
            "ipv6": "2001:db8::10",
            "suite": "GCMP-256",
            "tk": "aabbccdd",
            "auth_method": "sae",
            "auth_latency_ms": 45,
            "auth_failures": 1,
            "disconnect_count": 3,
            "last_disconnect_reason": 15,
            "last_disconnect_ms": now - 2_000,
            "fast_reconnects": 2,
            "assoc_ms": now - 1_250,
            "auth_at_ms": now - 1_205,
            "dhcpv4_start_ms": now - 1_160,
            "dhcpv4_ack_ms": now - 1_040,
            "rs_ms": now - 925,
            "ra_ms": now - 850,
            "dhcpv4_start_delay_ms": 40,
            "dhcpv4_done_delay_ms": 120,
            "rs_delay_ms": 75,
            "rs_to_ra_ms": 75,
            "trouble": ["dhcpv4_retries", "roam_flap"],
            "device_type": "phone",
            "device_model_name": "iPhone 14 Pro",
            "device_os": "iOS 17",
            "device_confidence": "high",
            "device_evidence": ["mdns", "dhcpv4"],
            "mac_randomized": false,
            "blacklisted": false,
            "fingerprints": {
                "dhcpv4": {"option55": [1, 3, 6], "vendor_class": "android-dhcp-14"},
                "mdns": {
                    "models": ["iPhone15,2"],
                    "instances": ["Alice iPhone"],
                    "services": ["_companion-link._tcp"],
                    "hostnames": ["alice.local"],
                    "txt": ["model=iPhone15,2"]
                }
            }
        });
        let d = render_user_detail(&u, 10_000);
        assert!(d.starts_with("STA 02:00:00:00:00:11\n"), "{d}");
        assert!(d.contains("alice@corp"), "{d}");
        assert!(d.contains("phone (iPhone 14 Pro)"), "{d}");
        assert!(d.contains("iOS 17"), "{d}");
        assert!(d.contains("ssid=wavetail-gre-5g ap=ap1 vlan=102"), "{d}");
        assert!(d.contains("band               2g - Ch 1 @ 40 MHz"), "{d}");
        assert!(d.contains("10.0.100.10 · 2001:db8::10"), "{d}");
        // Auth latency as a human duration, not a bare ms count.
        assert!(d.contains("sae, 45ms to auth"), "{d}");
        // Both vendor sources present; agreeing sources collapse to one line.
        assert!(d.contains("vendor             Apple, Inc."), "{d}");
        assert!(!d.contains("vendor (oui)"), "{d}");
        // Relative times for epoch-stamped events.
        assert!(d.contains("associated         1.25s ago"), "{d}");
        assert!(d.contains("last reason 15,"), "{d}");
        // The timeline: association-anchored, to scale, human durations.
        assert!(d.contains("timeline (since association"), "{d}");
        assert!(d.contains("assoc") && d.contains("● 0ms"), "{d}");
        assert!(d.contains("dhcpv4") && d.contains("90-210ms (120ms)"), "{d}");
        assert!(d.contains("rs→ra") && d.contains("325-400ms (75ms)"), "{d}");
        // Durations get units; counters stay bare.
        assert!(d.contains(&format!("    {:<16} {}", "dhcpv4 start delay", "40ms")), "{d}");
        assert!(d.contains("rs to ra"), "{d}");
        assert!(d.contains(&format!("    {:<16} {}", "dhcpv4 opt55", "1,3,6")), "{d}");
        assert!(d.contains(&format!("    {:<16} {}", "mdns models", "iPhone15,2")), "{d}");
        assert!(d.contains(&format!("    {:<16} {}", "mdns instances", "Alice iPhone")), "{d}");
        assert!(d.contains(&format!("    {:<16} {}", "mdns services", "_companion-link._tcp")), "{d}");
        assert!(d.contains(&format!("    {:<16} {}", "mdns hostnames", "alice.local")), "{d}");
        assert!(d.contains(&format!("    {:<16} {}", "mdns txt", "model=iPhone15,2")), "{d}");
        // Minimal row renders dashes, no timings/fingerprint/timeline
        // sections and no vendor lines.
        let bare = render_user_detail(&serde_json::json!({ "mac": "02:00:00:00:00:22" }), 10_000);
        assert!(bare.contains(&format!("  {:<18} {}", "user", "-")), "{bare}");
        assert!(!bare.contains("timings"), "{bare}");
        assert!(!bare.contains("fingerprints"), "{bare}");
        assert!(!bare.contains("timeline"), "{bare}");
        assert!(!bare.contains("vendor"), "{bare}");
        // Disagreeing vendor sources render as two labelled lines.
        let both = render_user_detail(&serde_json::json!({
            "mac": "02:00:00:00:00:33",
            "vendor": "Xiaomi Communications",
            "device_vendor": "Apple, Inc."
        }), 10_000);
        assert!(both.contains("vendor (oui)       Xiaomi Communications"), "{both}");
        assert!(both.contains("vendor (db)        Apple, Inc."), "{both}");
    }

    #[test]
    fn formats_band_and_channel() {
        assert_eq!(fmt_band_chan(Some("2g"), Some(1), Some(40)), "2g - Ch 1 @ 40 MHz");
        assert_eq!(fmt_band_chan(Some("5g"), Some(36), None), "5g - Ch 36");
        assert_eq!(fmt_band_chan(Some("2g"), None, None), "2g");
        assert_eq!(fmt_band_chan(None, Some(5), Some(80)), "? - Ch 5 @ 80 MHz");
        assert_eq!(fmt_band_chan(None, None, None), "-");
    }

    #[test]
    fn formats_durations_and_ages() {
        assert_eq!(fmt_dur(45), "45ms");
        assert_eq!(fmt_dur(999), "999ms");
        assert_eq!(fmt_dur(1_250), "1.25s");
        assert_eq!(fmt_dur(59_999), "60.00s");
        assert_eq!(fmt_dur(125_000), "2m05s");
        assert_eq!(fmt_ago(10_000, 9_400), "600ms ago");
        assert_eq!(fmt_ago(10_000, 4_000), "6.00s ago");
        assert_eq!(fmt_ago(10_000, 0), "10.00s ago");
        // Saturating, never panics on a clock skew into the future.
        assert_eq!(fmt_ago(10_000, 11_000), "0ms ago");
    }

    #[test]
    fn timeline_shows_the_first_second_and_skips_missing_phases() {
        let now = 100_000u64;
        // All event epochs are after the association (assoc = now - 5000).
        let u = serde_json::json!({
            "mac": "02:00:00:00:00:11",
            "assoc_ms": now - 5_000,
            "auth_at_ms": now - 4_900,
            "dhcpv4_start_ms": now - 4_800,
            "dhcpv4_ack_ms": now - 4_700,
            "rs_ms": now - 4_000,
            // no ra, no dhcpv6: those rows must be absent
        });
        let tl = user_detail_timeline(&u).expect("timeline for assoc+events");
        assert!(tl.contains("target <1s"), "{tl}");
        assert!(tl.contains("1000ms (>=1s)"), "{tl}");
        let lines: Vec<&str> = tl.lines().collect();
        assert_eq!(lines.len(), 7, "{tl}"); // header + axis + assoc/auth/dhcpv4/rs
        // dhcpv6 and ra phases absent: no rows for them.
        assert!(!tl.contains("dhcpv6"), "{tl}");
        assert!(!tl.contains("\n    ra"), "{tl}");
        // assoc is at offset 0: its tick is the leftmost. (Match the row,
        // not the header, which contains "association".)
        let assoc_line = lines.iter().find(|l| l.starts_with("    assoc")).unwrap();
        assert!(assoc_line.contains("● 0ms"), "{assoc_line}");
        assert!(tl.contains("dhcpv4") && tl.contains("200-300ms (100ms)"), "{tl}");
        assert!(tl.contains("1000ms (>=1s)"), "{tl}");
        // A stale event from before the association (state raced a
        // re-assoc) is dropped, not drawn at a negative offset. With no
        // remaining events there is no timeline at all.
        let stale = serde_json::json!({
            "mac": "02:00:00:00:00:55",
            "assoc_ms": now - 1_000,
            "auth_at_ms": now - 40_000,
        });
        assert!(user_detail_timeline(&stale).is_none());
        // No epoch events at all -> no timeline.
        assert!(user_detail_timeline(&serde_json::json!({"mac": "02:00:00:00:00:44"})).is_none());
    }

    #[test]
    fn timeline_orders_phases_and_preserves_millisecond_precision() {
        let u = serde_json::json!({
            "assoc_ms": 1000, "auth_at_ms": 1010, "authorized_at_ms": 1025,
            "dhcpv4_start_ms": 1100, "dhcpv4_ack_ms": 2001,
            "rs_ms": 1090, "ra_ms": 1999, "dhcpv6_reply_ms": 1091,
        });
        let tl = user_detail_timeline(&u).unwrap();
        let milestones: Vec<_> = tl.lines().skip(3)
            .map(|l| l.trim().split("  ").next().unwrap()).collect();
        assert_eq!(milestones, ["assoc", "auth", "rs→ra", "dhcpv6 reply", "dhcpv4"]);
        assert!(tl.contains("10-25ms (15ms)"), "{tl}");
        assert!(tl.contains("90-999ms (909ms)"), "{tl}");
        assert!(tl.contains("100-1001ms (901ms) (>=1s)"), "{tl}");
        assert!(tl.contains("91ms"), "{tl}");
    }

    #[test]
    fn timeline_shows_eap_span_and_optional_first_l3_activity() {
        let u = serde_json::json!({
            "assoc_ms": 1000, "eap_start_ms": 1100, "eap_auth_ms": 1400,
            "first_arp_ms": 1500, "first_nd_ms": 1600,
        });
        let tl = user_detail_timeline(&u).unwrap();
        assert!(tl.contains("eap") && tl.contains("100-400ms (300ms)"), "{tl}");
        assert!(tl.contains("first arp") && tl.contains("500ms"), "{tl}");
        assert!(tl.contains("first nd") && tl.contains("600ms"), "{tl}");
        let psk = serde_json::json!({"assoc_ms": 1000, "authorized_at_ms": 1050});
        let tl = user_detail_timeline(&psk).unwrap();
        assert!(!tl.contains("eap") && !tl.contains("first arp") && !tl.contains("first nd"), "{tl}");
    }

    #[test]
    fn late_dhcp_and_periodic_ra_do_not_look_like_a_slow_join() {
        let assoc = 1_798_420_296_656u64;
        let u = serde_json::json!({
            "assoc_ms": assoc, "dhcpv4_start_ms": assoc + 911_285,
            "dhcpv4_offer_ms": assoc + 911_285, "dhcpv4_ack_ms": assoc + 911_384,
            "dhcpv4_requests": 2, "dhcpv4_handshake_ms": 99,
            "dhcpv4_start_delay_ms": 911_285, "dhcpv4_done_delay_ms": 911_384,
            "ra_ms": assoc + 131_766, "ra_delay_ms": 131_766,
        });
        let d = render_user_detail(&u, assoc + 1_200_000);
        assert!(d.contains("timeline (since association"), "{d}");
        assert!(d.contains("2m11s (late)") && d.contains("911285-911384ms (99ms) (late)"), "{d}");
        assert!(d.contains("dhcpv4 offer") && d.contains("15m11s (late)"), "{d}");
        assert!(!d.contains("no auth, DHCP or RS timing observed"), "{d}");
        assert!(!d.contains("timings"), "{d}");
        let unsolicited = serde_json::json!({"assoc_ms": assoc, "ra_ms": assoc + 200});
        let tl = user_detail_timeline(&unsolicited).expect("late/unsolicited observations still draw");
        assert!(tl.contains("ra (no rs)") && tl.contains("200ms"), "{tl}");
        // The real association was later. The same DHCP observations now
        // show both the delay before the request and a short exchange.
        let join = serde_json::json!({
            "assoc_ms": assoc + 906_485, "authorized_at_ms": assoc + 906_561,
            "dhcpv4_start_ms": assoc + 911_285, "dhcpv4_ack_ms": assoc + 911_384,
            "dhcpv4_handshake_ms": 99,
        });
        let d = render_user_detail(&join, assoc + 1_200_000);
        assert!(d.contains("76ms to port authorization"), "{d}");
        assert!(d.contains("4800-4899ms (99ms) (>=1s)"), "{d}");
        assert!(d.contains("dhcpv4 handshake 99ms"), "{d}");
        let incomplete = serde_json::json!({
            "assoc_ms": assoc, "dhcpv4_start_ms": assoc + 29_000, "dhcpv4_ack_ms": assoc + 31_000,
            "dhcpv4_handshake_ms": 2000, "first_ipv6_ms": assoc + 991,
        });
        let d = render_user_detail(&incomplete, assoc + 40_000);
        assert!(d.contains("first ipv6") && d.contains("991ms"), "{d}");
        assert!(d.contains("29000-31000ms (2.00s) (late)"), "{d}");
        assert!(!d.contains("dhcpv4 handshake"), "{d}");
        assert!(d.contains("initial timing unavailable"), "{d}");
    }

    #[test]
    fn renders_mdns_table_and_filters() {
        let devices = vec![serde_json::json!({
            "vlan": 100,
            "mac": "02:00:00:00:00:09",
            "ip": "10.0.100.5",
            "ap": serde_json::Value::Null,
            "area": serde_json::Value::Null,
            "last_seen_ms": 9000u64,
            "services": [{
                "service": "_ipp._tcp",
                "instances": ["Kyocera ECOSYS M5521cdn"],
                "hostnames": ["printer.local"],
                "txt": ["model=M5521"],
                "last_seen_ms": 9000u64
            }]
        })];
        let out = render_mdns_table(&devices, None, 10_000);
        assert!(out.contains("VLAN"), "{out}");
        assert!(out.contains("SERVICE"), "{out}");
        assert!(out.contains("100"), "{out}");
        assert!(out.contains("02:00:00:00:00:09"), "{out}");
        assert!(out.contains("_ipp._tcp"), "{out}");
        assert!(out.contains("Kyocera ECOSYS M5521cdn"), "{out}");
        assert!(out.contains("printer.local"), "{out}");
        assert!(out.contains("1s ago"), "{out}");
        assert!(render_mdns_table(&devices, Some("kyocera"), 10_000).contains("_ipp._tcp"));
        assert_eq!(render_mdns_table(&devices, Some("nomatch"), 10_000), "(none)\n");
        assert_eq!(render_mdns_table(&[], None, 10_000), "(none)\n");
    }

    #[test]
    fn renders_aps_table_with_per_radio_counts() {
        let aps = vec![serde_json::json!({
            "name": "ap1",
            "model": "Test AP",
            "endpoint": "10.0.0.43",
            "status": "offline",
            "clients_2g": 1,
            "clients_5g": 2,
            "clients_6g": 0,
            "total_clients": 3
        })];
        let out = render_aps_table(&aps);
        assert!(out.contains("AP"), "{out}");
        assert!(out.contains("MODEL"), "{out}");
        assert!(out.contains("ENDPOINT"), "{out}");
        assert!(out.contains("STATUS"), "{out}");
        assert!(out.contains("ap1"), "{out}");
        assert!(out.contains("Test AP"), "{out}");
        assert!(out.contains("10.0.0.43"), "{out}");
        assert!(out.contains("offline"), "{out}");
        assert!(out.contains("TOTAL"), "{out}");
        assert_eq!(render_aps_table(&[]), "(none)\n");
    }

    #[test]
    fn parses_ipv4_and_bracketed_ipv6_api_urls() {
        assert_eq!(
            parse_https_hostport("https://10.0.0.44:7444").unwrap(),
            ("10.0.0.44", 7444)
        );
        assert_eq!(
            parse_https_hostport("https://[2001:db8::44]:7444").unwrap(),
            ("2001:db8::44", 7444)
        );
        assert_eq!(
            parse_https_hostport("https://[2001:db8::44]").unwrap(),
            ("2001:db8::44", 443)
        );
        assert!(parse_https_hostport("http://10.0.0.1:7444").is_err());
    }

    #[test]
    fn splits_quoted_arguments() {
        let a = split_args("commit comment \"change ssid\"");
        assert_eq!(a, vec!["commit", "comment", "change ssid"]);
        let b = split_args("load override '/tmp/x y'");
        assert_eq!(b, vec!["load", "override", "/tmp/x y"]);
        let c = split_args("show configuration|display set|grep foo");
        assert_eq!(
            c,
            vec!["show", "configuration", "|", "display", "set", "|", "grep", "foo"]
        );
        let d = split_args("show configuration|grep 'foo|bar'");
        assert_eq!(d, vec!["show", "configuration", "|", "grep", "foo|bar"]);
    }

    #[test]
    fn vlan_name_completion_uses_named_vlan_keys() {
        let ctx = CompletionContext::from_text(
            "site \"lab\" {\n}\nvlans {\n    vlan office {\n        vlan-id 100\n    }\n}\n",
        );
        let (line, _) = complete_line("set vlan o", &ctx);
        assert_eq!(line, "set vlan office ");
        let (line, cands) = complete_line("set ssid-profile p vlan ", &ctx);
        assert_eq!(line, "set ssid-profile p vlan office ");
        assert!(cands.is_empty(), "{cands:?}");
    }

    #[test]
    fn tunnel_mode_completion_and_help_describe_modes() {
        let ctx = CompletionContext::default();
        let (line, cands) = complete_line("set ssid-profile p tunnel-mode ", &ctx);
        assert_eq!(line, "set ssid-profile p tunnel-mode ");
        for m in TUNNEL_MODES {
            assert!(cands.contains(&(*m).to_string()), "missing {m}: {cands:?}");
        }
        let (line, cands) = complete_line("set ssid-profile p tunnel-mode gre-r", &ctx);
        assert_eq!(line, "set ssid-profile p tunnel-mode gre-raw-crypted ");
        assert!(cands.is_empty());
        let h = help_text("set ssid-profile p tunnel-mode", &ctx);
        assert!(h.contains("gre-raw-crypted") && h.contains("gre-decrypted"), "{h}");
        assert!(h.contains("vxlan") && h.contains("local-breakout"), "{h}");
        assert!(h.contains("all crypto on controllers"), "{h}");
        assert!(h.contains("plaintext unless ap-ipsec or ap-wireguard is enabled"), "{h}");
        assert!(!h.contains("No further options"), "{h}");
    }

    #[test]
    fn value_completions_cover_roles_booleans_and_encryption() {
        let ctx = CompletionContext::default();
        let (line, _) = complete_line("set ui-user admin role fu", &ctx);
        assert_eq!(line, "set ui-user admin role full-viewer ");
        let (line, _) = complete_line("set ui-user admin role red", &ctx);
        assert_eq!(line, "set ui-user admin role redacted-viewer");
        let (line, _) = complete_line("set api-key mcp role a", &ctx);
        assert_eq!(line, "set api-key mcp role admin ");
        let (line, cands) = complete_line("set api-key mcp role ", &ctx);
        assert_eq!(line, "set api-key mcp role ");
        assert_eq!(
            cands,
            vec![
                "redacted-viewer".to_string(),
                "full-viewer".to_string(),
                "redacted-viewer+basic-operations".to_string(),
                "admin".to_string(),
            ]
        );
        let (line, _) = complete_line("set ssid-profile p ft e", &ctx);
        assert_eq!(line, "set ssid-profile p ft enable ");
        let (line, cands) = complete_line("set vlan 100 routed-interface ", &ctx);
        assert_eq!(line, "set vlan 100 routed-interface ");
        for p in ROUTED_INTERFACE_PROPS {
            assert!(cands.contains(&(*p).to_string()), "missing {p}: {cands:?}");
        }
        let (line, _) = complete_line("set vlan 100 routed-interface dhcp d", &ctx);
        assert_eq!(line, "set vlan 100 routed-interface dhcp disable ");
        let (line, _) = complete_line("set ssid-profile p encryption wpa", &ctx);
        assert_eq!(line, "set ssid-profile p encryption wpa");
        let h = help_text("set ssid-profile p encryption", &ctx);
        assert!(
            h.contains("wpa2-psk")
                && h.contains("wpa2-enterprise")
                && h.contains("wpa3-enterprise")
                && h.contains("wpa3-sae")
                && h.contains("open")
                && h.contains("enhanced-open")
                && h.contains("open+enhanced-open"),
            "{h}"
        );
        assert!(h.contains("OWE") && h.contains("unencrypted"), "{h}");
        assert!(h.contains("Blind, anonymous encryption") && h.contains("everyone can spoof"), "{h}");
        assert!(h.contains("doubles the beacons per radio"), "{h}");
        let h = help_text("set vlan 100 routed-interface subnet-ipv4", &ctx);
        assert!(h.contains("Value for 'subnet-ipv4'") && h.contains("IPv4 subnet CIDR") && !h.contains("No further options"), "{h}");
    }

    #[test]
    fn help_is_contextual() {
        let ctx = CompletionContext::default();
        assert!(help_text("show", &ctx).contains("configuration"));
        assert!(help_text("commit", &ctx).contains("confirmed"));
        assert!(help_text("", &ctx).contains("Commands"));
        let h = help_text("set ui-user admin ", &ctx);
        assert!(h.contains("password") && h.contains("role") && h.contains("hashed locally"), "{h}");
        let h = help_text("set ", &ctx);
        assert!(h.contains("ui-user") && h.contains("Browser UI user account"), "{h}");
        let h = help_text("", &ctx);
        assert!(h.contains("Interactive configure mode") && h.contains("Show active/candidate"), "{h}");
        // Every `show` option has a real description, not the generic
        // "Available option" fallback.
        for sub in SHOW_SUBS {
            let h = help_text("show", &ctx);
            assert!(h.contains(sub), "{sub} missing from `? show`: {h}");
        }
        let h = help_text("show", &ctx);
        assert!(!h.contains("Available option"), "generic fallback leaked into `? show`: {h}");
        let h = help_text("show commit", &ctx);
        assert!(h.contains("log") && h.contains("history"), "{h}");
        assert!(!h.contains("Available option"), "{h}");
        // New users selectors and controllers detail are described.
        let h = help_text("show clients", &ctx);
        assert!(h.contains("sta") && h.contains("username") && h.contains("troubled"), "{h}");
        assert!(h.contains("Full detail for one STA"), "{h}");
        assert!(!h.contains("Available option"), "{h}");
        let h = help_text("show controllers", &ctx);
        assert!(h.contains("detail") && h.contains("routed-interface"), "{h}");
        let h = help_text("show configuration", &ctx);
        assert!(!h.contains("Available option"), "{h}");
        // Variable arguments are shown as placeholders when no static values exist.
        assert!(help_text("show aps", &ctx).contains("<ap-name>"));
        assert!(help_text("kick", &ctx).contains("<mac>"));
        assert!(help_text("reauth", &ctx).contains("<mac>"));
        assert!(help_text("set blacklist", &ctx).contains("<mac>"));
        assert!(help_text("show clients sta", &ctx).contains("<mac>"));
        let root = help_text("", &ctx);
        assert!(root.contains("<ap-name>") && root.contains("<mac>"), "{root}");
    }

    #[test]
    fn pager_activates_only_when_output_exceeds_screen() {
        assert!(!pager_needed(23, Some(24)));
        assert!(pager_needed(24, Some(24)));
        assert!(!pager_needed(100, None));
    }

    #[test]
    fn pager_supports_line_page_and_home_end_navigation() {
        assert_eq!(pager_apply_key(0, 10, 30, PagerKey::NextLine), Some(1));
        assert_eq!(pager_apply_key(1, 10, 30, PagerKey::PrevLine), Some(0));
        assert_eq!(pager_apply_key(0, 10, 30, PagerKey::NextPage), Some(10));
        assert_eq!(pager_apply_key(10, 10, 30, PagerKey::PrevPage), Some(0));
        assert_eq!(pager_apply_key(5, 10, 30, PagerKey::Home), Some(0));
        assert_eq!(pager_apply_key(0, 10, 30, PagerKey::End), Some(20));
        assert_eq!(pager_apply_key(20, 10, 30, PagerKey::NextLine), None);
        assert_eq!(pager_apply_key(20, 10, 30, PagerKey::NextPage), None);
        assert_eq!(pager_apply_key(0, 10, 30, PagerKey::Quit), None);
        assert_eq!(pager_key_from_escape(b'A', ""), PagerKey::PrevLine);
        assert_eq!(pager_key_from_escape(b'B', ""), PagerKey::NextLine);
        assert_eq!(pager_key_from_escape(b'~', "5"), PagerKey::PrevPage);
        assert_eq!(pager_key_from_escape(b'~', "6"), PagerKey::NextPage);
        assert_eq!(pager_key_from_escape(b'H', ""), PagerKey::Home);
        assert_eq!(pager_key_from_escape(b'F', ""), PagerKey::End);
    }

    #[test]
    fn raw_termios_keeps_output_newline_translation() {
        let orig: libc::termios = unsafe { std::mem::zeroed() };
        let raw = raw_termios(&orig);
        assert_ne!(raw.c_oflag & libc::OPOST, 0);
        assert_ne!(raw.c_oflag & libc::ONLCR, 0);
        assert_eq!(raw.c_lflag & libc::ECHO, 0);
        assert_eq!(raw.c_lflag & libc::ICANON, 0);
    }

    #[test]
    fn line_editor_supports_cursor_movement_and_delete() {
        let mut ed = LineEditor::default();
        ed.set("show conf");
        assert_eq!(ed.cursor, 9);
        ed.left();
        ed.left();
        assert_eq!(ed.cursor, 7);
        ed.insert('X');
        assert_eq!(ed.text(), "show coXnf");
        ed.right();
        assert_eq!(ed.cursor, 9);
        ed.backspace();
        assert_eq!(ed.text(), "show coXf");
        ed.delete();
        assert_eq!(ed.text(), "show coX");
        ed.home();
        ed.insert('>');
        assert_eq!(ed.text(), ">show coX");
        ed.end();
        ed.backspace();
        assert_eq!(ed.text(), ">show co");
    }

    #[test]
    fn line_editor_supports_word_motion_and_ctrl_w() {
        let mut ed = LineEditor::default();
        ed.set("show configuration now");
        ed.word_left();
        assert_eq!(ed.cursor, 19);
        ed.word_left();
        assert_eq!(ed.cursor, 5);
        ed.word_right();
        assert_eq!(ed.cursor, 18);
        ed.end();
        ed.delete_word_back();
        assert_eq!(ed.text(), "show configuration ");
        ed.set("one two three");
        ed.delete_word_back();
        assert_eq!(ed.text(), "one two ");
    }

    #[tokio::test]
    async fn disconnect_retransmits_identical_request_until_ack() {
        const SECRET: &[u8] = b"das-test-secret";
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (n1, src1) = srv.recv_from(&mut buf).await.unwrap();
            let first = buf[..n1].to_vec();
            let req = wavetail_core::radius::Packet::parse(&first).unwrap();
            // An unrelated identifier must be ignored without restarting or
            // corrupting the retransmitted request.
            let unrelated = wavetail_core::radius::Packet {
                code: wavetail_core::radius::DISCONNECT_ACK,
                id: req.id.wrapping_add(1),
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            srv.send_to(&unrelated.encode(), src1).await.unwrap();
            let (n2, src2) = srv.recv_from(&mut buf).await.unwrap();
            assert_eq!(src1, src2, "retransmission uses same source port");
            assert_eq!(&buf[..n2], &first[..], "retransmission is byte-identical");
            let mut resp = wavetail_core::radius::Packet {
                code: wavetail_core::radius::DISCONNECT_ACK,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            wavetail_core::radius::sign_response_authenticator(
                &mut resp,
                &req.authenticator,
                SECRET,
            );
            srv.send_to(&resp.encode(), src2).await.unwrap();
        });
        let mut req = wavetail_core::radius::Packet {
            code: wavetail_core::radius::DISCONNECT_REQUEST,
            id: random_radius_id().unwrap(),
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        req.add(
            wavetail_core::radius::ATTR_CALLING_STATION_ID,
            b"02:00:00:00:00:01".to_vec(),
        );
        wavetail_core::radius::sign_request_authenticator(&mut req, SECRET);
        let resp = send_das_request(
            addr,
            &req,
            SECRET,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(20),
        )
        .await
        .unwrap();
        assert_eq!(resp.code, wavetail_core::radius::DISCONNECT_ACK);
        task.await.unwrap();
    }
}

#[cfg(test)]
mod show_config_section_tests {
    use super::*;

    #[test]
    fn resolves_configuration_section_names_and_aliases() {
        assert_eq!(resolve_show_section("vlans").unwrap(), "vlan");
        assert_eq!(resolve_show_section("vlan").unwrap(), "vlan");
        assert_eq!(resolve_show_section("ssid-profiles").unwrap(), "ssid-profile");
        assert_eq!(resolve_show_section("ap").unwrap(), "ap");
        assert_eq!(resolve_show_section("aps").unwrap(), "ap");
        assert!(resolve_show_section("nope").is_err());
    }

    #[test]
    fn completes_configuration_section_and_item_names() {
        let ctx = CompletionContext::from_text(
            r#"site "lab" {
}
vlans {
    vlan vlan100 {
        vlan-id 100
    }
}
ap-groups {
    ap-group "default" {
        country "NL"
    }
}
ap "ap1" {
    ap-group "default"
}
"#,
        );
        let (_, cands) = complete_line("show configuration ", &ctx);
        assert!(cands.contains(&"vlans".to_string()), "{cands:?}");
        assert!(cands.contains(&"ap".to_string()), "{cands:?}");
        let (line, _) = complete_line("show configuration vl", &ctx);
        assert_eq!(line, "show configuration vlans ");
        let (line, _) = complete_line("show configuration vlans ", &ctx);
        assert_eq!(line, "show configuration vlans vlan100 ");
        let (line, _) = complete_line("show configuration ap ", &ctx);
        assert_eq!(line, "show configuration ap ap1 ");
        let (line, _) = complete_line("show configuration vlans vlan100 vlan-", &ctx);
        assert_eq!(line, "show configuration vlans vlan100 vlan-id ");
    }

    #[test]
    fn show_configuration_section_filters_active_text() {
        let text = r#"site "lab" {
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
"#;
        let root = resolve_show_section("vlan").unwrap();
        let out = wavetail_core::config::render_config_section(
            text,
            root,
            &["vlan100".to_string(), "routed-interface".to_string()],
        )
        .unwrap();
        assert!(out.contains("routed-interface") && out.contains("subnet-ipv4"), "{out}");
        assert!(!out.contains("vlan5") && !out.contains("vlan-id"), "{out}");
    }
}

#[cfg(test)]
mod api_key_generate_cli_tests {
    use super::*;

    #[test]
    fn set_api_key_key_generate_is_accepted_by_path_resolution() {
        let args: Vec<String> = ["set", "api-key", "mcp", "key-generate"]
            .iter().map(|s| (*s).to_string()).collect();
        let resolved = resolve_command_tokens(&args).unwrap();
        assert_eq!(resolved, vec!["set", "api-key", "mcp", "key-generate"]);
        let args: Vec<String> = ["set", "api-keys", "api-key", "mcp", "key-generate"]
            .iter().map(|s| (*s).to_string()).collect();
        let resolved = resolve_command_tokens(&args).unwrap();
        assert_eq!(resolved, vec!["set", "api-key", "mcp", "key-generate"]);
        let ctx = CompletionContext::default();
        let (line, _) = complete_line("set api-key mcp key-g", &ctx);
        assert_eq!(line, "set api-key mcp key-generate ");
    }
}


#[cfg(test)]
mod blacklist_cli_tests {
    use super::*;

    #[test]
    fn blacklist_kick_and_reauth_are_resolved_and_completed() {
        let args: Vec<String> = ["set", "blacklist", "AA:BB:CC:DD:EE:FF", "reason", "lost"]
            .iter().map(|s| (*s).to_string()).collect();
        let resolved = resolve_command_tokens(&args).unwrap();
        assert_eq!(resolved, vec!["set", "blacklist", "AA:BB:CC:DD:EE:FF", "reason", "lost"]);
        let args: Vec<String> = ["delete", "blacklist", "aa:bb:cc:dd:ee:ff"]
            .iter().map(|s| (*s).to_string()).collect();
        assert_eq!(resolve_command_tokens(&args).unwrap(), args);
        for cmd in ["kick", "reauth"] {
            let args: Vec<String> = [cmd, "02:00:00:00:00:01"].iter().map(|s| (*s).to_string()).collect();
            assert_eq!(resolve_command_tokens(&args).unwrap()[0], cmd);
        }
        let ctx = CompletionContext::from_text(
            "site \"lab\" {\n}\nblacklist \"aa:bb:cc:dd:ee:ff\" {\n    reason \"lost\"\n}\n",
        );
        let (line, _) = complete_line("set blacklist aa:bb:cc:dd:ee:ff r", &ctx);
        assert_eq!(line, "set blacklist aa:bb:cc:dd:ee:ff reason ");
        let (line, _) = complete_line("show configuration bl", &ctx);
        assert_eq!(line, "show configuration blacklist ");
        let (line, _) = complete_line("show configuration blacklist ", &ctx);
        assert_eq!(line, "show configuration blacklist aa:bb:cc:dd:ee:ff ");
        let args: Vec<String> = ["show", "configuration", "blacklist"]
            .iter().map(|s| (*s).to_string()).collect();
        assert_eq!(resolve_command_tokens(&args).unwrap(), args);
    }
}


#[cfg(test)]
mod cli_cleanup_tests {
    use super::*;

    #[test]
    fn aliases_are_removed_and_show_aps_is_canonical() {
        for removed in [
            "ap", "profiles", "users", "bindings", "presence", "pmk", "quit",
            "binding-add", "client-addresses", "radius-accounting",
        ] {
            let args: Vec<String> = [removed, "x"].iter().map(|s| (*s).to_string()).collect();
            assert!(resolve_command_tokens(&args).is_err(), "{removed} must not be a command");
        }
        for ok in [
            vec!["show", "aps", "ap1"],
            vec!["show", "client-addresses"],
            vec!["show", "radius-accounting"],
            vec!["show", "pmk", "02:00"],
            vec!["kick", "02:00:00:00:00:01"],
            vec!["reauth", "02:00:00:00:00:01"],
            vec!["client-address-add", "10.0.0.1", "02:00:00:00:00:01", "10.0.0.5"],
        ] {
            let args: Vec<String> = ok.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(resolve_command_tokens(&args).unwrap(), ok);
        }
    }

    #[test]
    fn ux_help_never_uses_the_word_bindings() {
        let ctx = CompletionContext::default();
        for text in [
            help_text("", &ctx),
            help_text("show", &ctx),
            help_text("show client-addresses", &ctx),
            help_text("client-address-add", &ctx),
        ] {
            assert!(!text.to_lowercase().contains("binding"), "{text}");
        }
        assert!(help_text("", &ctx).contains("client-addresses"));
        assert!(help_text("", &ctx).contains("radius-accounting"));
        assert!(help_text("show", &ctx).contains("client-addresses"));
        assert!(help_text("show", &ctx).contains("radius-accounting"));
    }

    #[test]
    fn renders_ap_detail_and_reports_missing_ap() {
        let v = serde_json::json!({
            "name": "ap1",
            "found": true,
            "status": "warning",
            "status_reasons": ["BFD session to controller1 is down"],
            "model": "Test AP",
            "endpoint": "10.0.0.43",
            "clients_count": 1,
            "clients": [{
                "mac": "02:00:00:00:00:01",
                "user": "alice",
                "ssid": "lab",
                "band": "5g",
                "signal_dbm": -55.0
            }],
            "radios": [{
                "phy": "phy0",
                "band": "5g",
                "uci_section": "radio0_band1",
                "driver": "ath12k_wifi7_ahb",
                "channel_mhz": "5180",
                "width_mhz": "80"
            }],
            "bsses": [{
                "iface": "w5v5",
                "bssid": "02:00:00:00:00:02",
                "ssid": "lab",
                "op_class": 128,
                "channel": 36
            }],
            "bfd": {"controller0": true, "controller1": false}
        });
        let out = render_ap_detail(&v, "ap1");
        assert!(out.starts_with("AP ap1\n"), "{out}");
        assert!(out.contains("warning"), "{out}");
        assert!(out.contains("controller1 is down"), "{out}");
        assert!(out.contains("Test AP"), "{out}");
        assert!(out.contains("controller1=down"), "{out}");
        assert!(out.contains("02:00:00:00:00:01"), "{out}");
        assert!(out.contains("signal=-55.0 dBm"), "{out}");
        assert!(out.contains("  radios\n"), "{out}");
        assert!(out.contains("phy0: band=5g uci_section=radio0_band1"), "{out}");
        assert!(out.contains("channel_mhz=5180 width_mhz=80"), "{out}");
        assert!(out.contains("  live BSSes\n"), "{out}");
        assert!(out.contains("02:00:00:00:00:02 ssid=lab iface=w5v5 channel=36 op_class=128"), "{out}");
        assert_eq!(render_ap_detail(&serde_json::json!({"found": false}), "nope"), "no AP matching nope\n");
    }
}

#[cfg(test)]
mod client_role_cli_tests {
    use super::*;

    #[test]
    fn client_role_paths_complete_and_resolve() {
        let args: Vec<String> = ["set", "client-role", "managed", "acl", "rule", "winrm", "source-prefix", "192.0.2.1/32"]
            .iter().map(|s| (*s).to_string()).collect();
        let resolved = resolve_command_tokens(&args).unwrap();
        assert_eq!(resolved, args);
        let ctx = CompletionContext::from_text(
            "site \"lab\" {\n}\nclient-role \"managed\" {\n    base-acl outbound-only\n}\n",
        );
        assert_eq!(complete_line("set client-role ", &ctx).0, "set client-role managed ");
        let (line, _) = complete_line("set client-role managed b", &ctx);
        assert_eq!(line, "set client-role managed base-acl ");
        let (line, _) = complete_line("set client-role managed acl rule winrm p", &ctx);
        assert_eq!(line, "set client-role managed acl rule winrm protocol ");
        let h = help_text("set client-role", &CompletionContext::default());
        assert!(h.contains("<role-name>"), "{h}");
    }
}

#[cfg(test)]
mod private_psk_cli_tests {
    use super::*;

    #[test]
    fn private_psk_paths_complete() {
        let ctx = CompletionContext::from_text(
            "site \"lab\" {\n    country \"NL\"\n}\nvlans {\n    vlan \"guest\" {\n        vlan-id 105\n    }\n}\nclient-role \"iot\" {\n    base-acl outbound-only\n}\nssid-profiles {\n    ssid-profile \"corp\" {\n        ssid \"Corp\"\n        encryption \"wpa2-psk\"\n        key \"fallback-pass\"\n    }\n}\n",
        );
        let (_, cands) = complete_line("set ssid-profile corp private-psk alice ", &ctx);
        for want in ["mac", "key", "vlan", "client-role"] {
            assert!(cands.contains(&want.to_string()), "{want} missing: {cands:?}");
        }
        let (line, _) = complete_line("set ssid-profile corp private-psk alice cl", &ctx);
        assert_eq!(line, "set ssid-profile corp private-psk alice client-role ");
        let (line, _) = complete_line("set ssid-profile corp private-psk alice client-role ", &ctx);
        assert_eq!(line, "set ssid-profile corp private-psk alice client-role iot ");
        let (line, _) = complete_line("set ssid-profile corp private-psk alice vlan ", &ctx);
        assert_eq!(line, "set ssid-profile corp private-psk alice vlan guest ");
    }
}

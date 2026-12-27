// Controller tunnel state machine - event-driven reconcile.
// Triggered by wifictl reload (API POST /v1/admin/reload).
// IPsec via vici (rustici, direct unix socket) — no CLI parsing.
// Tunnel devices via iproute2 commands (netlink wrapper would be better).

use rustici::client::Client;
use rustici::wire::Message;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::Arc;

use crate::{now_ms, StateStore};

const VICI_SOCKET: &str = "/var/run/charon.vici";

#[derive(Debug, Clone, PartialEq)]
pub enum TunnelMode {
    LocalBreakout,
    Vxlan,
    GrePlain,
    Gre,
}

impl TunnelMode {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "local-breakout" | "local_breakout" => Some(Self::LocalBreakout),
            "vxlan" => Some(Self::Vxlan),
            "gre-decrypted" | "gre-plain" => Some(Self::GrePlain),
            "gre-raw-crypted" | "gre" => Some(Self::Gre),
            _ => None,
        }
    }
    pub fn uses_bridge(&self) -> bool {
        matches!(self, Self::Vxlan | Self::GrePlain | Self::Gre)
    }
    pub fn uses_gre(&self) -> bool { matches!(self, Self::GrePlain | Self::Gre) }
    pub fn uses_vxlan(&self) -> bool { matches!(self, Self::Vxlan) }
    /// Split-MAC gre: controller terminates raw 802.11 over the gre device
    /// in userspace, so the gre device must NOT be bridged into br100.
    pub fn is_splitmac(&self) -> bool { matches!(self, Self::Gre) }
}

#[derive(Debug, Clone)]
pub struct TunnelDevice {
    pub name: String,
    pub kind: String,
}

pub fn discover_devices() -> Vec<TunnelDevice> {
    let mut devices = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else { return devices; };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let kind = if name.starts_with("vxlan") { "vxlan".to_string() }
            else if name.starts_with("gre") && name != "gre0" && name != "gretap0" { "gre".to_string() }
            else if name.starts_with("br") { "bridge".to_string() }
            else { "other".to_string() };
        devices.push(TunnelDevice { name, kind });
    }
    devices
}

type DesiredAp = (String, TunnelMode, bool, String, Option<u32>, String);

fn desired_state(store: &StateStore) -> Vec<DesiredAp> {
    // Per-AP desired tunnel mode: the AP record carries ap_ipsec/mtu; the
    // endpoint comes from the authenticated agent connection (last seen);
    // tunnel_mode comes from the AP's profile entries (per binding iface).
    // If several profiles disagree, the first non-empty wins.
    let mut aps: std::collections::HashMap<String, (bool, Option<u32>)> = std::collections::HashMap::new();
    let mut endpoints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut own_local_endpoints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut legacy_local_endpoints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut modes: std::collections::HashMap<String, TunnelMode> = std::collections::HashMap::new();
    let own_local_field = format!("local_endpoint:{}", store.controller_id());
    for update in store.snapshot(0) {
        match &update.key {
            crate::StateKey::UserField { client, field } if field == "fleet" => {
                let ipsec = update.value.get("ap_ipsec")
                    .and_then(|v| v.as_bool()).unwrap_or(false);
                let mtu = update.value.get("mtu")
                    .and_then(|v| v.as_u64()).map(|v| v as u32);
                aps.insert(client.clone(), (ipsec, mtu));
            }
            crate::StateKey::UserField { client, field } if field == "endpoint" => {
                if let Some(ip) = update.value.as_str() {
                    endpoints.insert(client.clone(), ip.to_string());
                }
            }
            crate::StateKey::UserField { client, field } if field == &own_local_field => {
                if let Some(ip) = update.value.as_str() {
                    own_local_endpoints.insert(client.clone(), ip.to_string());
                }
            }
            crate::StateKey::UserField { client, field } if field == "local_endpoint" => {
                if let Some(ip) = update.value.as_str() {
                    legacy_local_endpoints.insert(client.clone(), ip.to_string());
                }
            }
            crate::StateKey::UserField { client, field } if field.starts_with("profile:") => {
                let mode = update.value.get("tunnel_mode")
                    .and_then(|v| v.as_str())
                    .and_then(TunnelMode::from_str);
                if let Some(m) = mode {
                    modes.entry(client.clone()).or_insert(m);
                }
            }
            _ => {}
        }
    }
    let mut result = Vec::new();
    for (client, (ipsec, mtu)) in aps {
        let Some(ap_ip) = endpoints.get(&client).cloned() else { continue };
        if ap_ip.is_empty() { continue; }
        let local_ip = own_local_endpoints
            .get(&client)
            .or_else(|| legacy_local_endpoints.get(&client))
            .cloned()
            .unwrap_or_default();
        // Default when no profile specifies a mode: local-breakout
        let mode = modes.get(&client).cloned().unwrap_or(TunnelMode::LocalBreakout);
        result.push((client, mode, ipsec, ap_ip, mtu, local_ip));
    }
    result
}

fn run_cmd(cmd: &str) -> (bool, String) {
    match Command::new("sh").arg("-c").arg(cmd).output() {
        Ok(o) => (o.status.success(),
            String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)),
        Err(e) => (false, format!("exec error: {e}")),
    }
}

/// Distinct AP endpoint IPs known to the store (for shutdown AdminDown
/// fan-out). Bounded by the fleet size; duplicates removed.
pub async fn known_ap_endpoints(store: &StateStore) -> Vec<String> {
    let snapshot = store.snapshot(now_ms());
    let mut out = Vec::new();
    for u in snapshot {
        if let crate::StateKey::UserField { client, field } = &u.key {
            if field == "endpoint" {
                if let Some(ip) = u.value.as_str() {
                    if !ip.is_empty() && !out.iter().any(|x| x == ip) {
                        out.push(ip.to_string());
                    }
                }
            }
        }
    }
    out
}

pub fn discover_lan_ip() -> Option<String> {
    let output = Command::new("sh")
        .arg("-c")
        .arg("ip -4 -o addr show eth0 | awk '{split($4,a,\"/\"); print a[1]; exit}'")
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

// ---------------------------------------------------------------------------
// vici (rustici) — IPsec control plane. Synchronous client used from the
// async reconcile via spawn_blocking.
// ---------------------------------------------------------------------------

/// Is charon reachable via vici?
fn charon_alive() -> bool {
    Client::connect(VICI_SOCKET).is_ok()
}

/// Gracefully terminate the named IKE SAs via vici. No-op if charon is down.
fn vici_terminate(ike: &str) -> Result<(), String> {
    let mut cli = Client::connect(VICI_SOCKET).map_err(|e| e.to_string())?;
    let req = Message::new().kv_str("ike", ike);
    cli.call("terminate", &req).map_err(|e| e.to_string())?;
    Ok(())
}

const SWANCTL_CONF: &str = "/etc/swanctl/conf.d/wifictl.conf";
const IPSEC_PSK: &str = "wifictl-ipsec-psk";

fn ipsec_conn_name(ap: &str) -> String { format!("ap-{ap}") }
fn ipsec_child_name(ap: &str) -> String { format!("vxlan-{ap}") }

fn safe_ipsec_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn ipsec_ts(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v) => format!("{v}/32"),
        std::net::IpAddr::V6(v) => format!("[{v}]/128"),
    }
}

/// Render the controller-side strongSwan transport-mode config for every AP
/// whose fleet desired state has ap-ipsec enabled. The AP side renders its
/// matching ctl-0/ctl-1 config via tunnel-setup ipsec-config.
fn render_ipsec_config(entries: &[(String, String, String)]) -> String {
    let mut valid: Vec<(String, std::net::IpAddr, std::net::IpAddr)> = Vec::new();
    for (name, endpoint, local) in entries {
        if !safe_ipsec_name(name) {
            eprintln!("tunnel-state: skipping invalid IPsec AP name '{name}'");
            continue;
        }
        let Ok(remote) = endpoint.parse::<std::net::IpAddr>() else {
            eprintln!("tunnel-state: skipping invalid IPsec endpoint '{endpoint}' for {name}");
            continue;
        };
        let Ok(local_ip) = local.parse::<std::net::IpAddr>() else {
            eprintln!("tunnel-state: skipping invalid local IPsec address '{local}' for {name}");
            continue;
        };
        valid.push((name.clone(), remote, local_ip));
    }
    valid.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::from("connections {\n");
    for (name, remote, local_ip) in &valid {
        let conn = ipsec_conn_name(name);
        let child = ipsec_child_name(name);
        out.push_str(&format!(
            "  {conn} {{\n    version = 2\n    local_addrs = {local_ip}\n    remote_addrs = {remote}\n    proposals = aes128gcm16-prfsha256-modp2048\n    local {{ auth = psk }}\n    remote {{ auth = psk }}\n    children {{\n      {child} {{\n        local_ts = {}\n        remote_ts = {}\n        mode = transport\n        esp_proposals = aes128gcm16\n        start_action = trap\n        dpd_action = restart\n      }}\n    }}\n  }}\n",
            ipsec_ts(*local_ip), ipsec_ts(*remote)
        ));
    }
    out.push_str("}\nsecrets {\n");
    for (name, _, _) in &valid {
        out.push_str(&format!(
            "  ike-{name} {{\n    id-1 = %any\n    secret = \"{IPSEC_PSK}\"\n  }}\n"
        ));
    }
    out.push_str("}\n");
    out
}

fn parse_ipsec_conn_names(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|line| {
            let t = line.trim();
            if !t.starts_with("ap-") { return None; }
            let name = t.split_whitespace().next()?.to_string();
            if name.starts_with("ap-") && safe_ipsec_name(name.strip_prefix("ap-").unwrap_or("")) {
                Some(name)
            } else {
                None
            }
        })
        .collect()
}

fn write_ipsec_config(content: &str) -> Result<Option<String>, String> {
    let old = std::fs::read_to_string(SWANCTL_CONF).unwrap_or_default();
    if old == content {
        return Ok(None);
    }
    if let Some(parent) = std::path::Path::new(SWANCTL_CONF).parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let tmp = format!("{SWANCTL_CONF}.tmp");
    std::fs::write(&tmp, content).map_err(|e| format!("write {tmp}: {e}"))?;
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640));
    std::fs::rename(&tmp, SWANCTL_CONF).map_err(|e| format!("rename {SWANCTL_CONF}: {e}"))?;
    Ok(Some(old))
}

/// Load connection definitions and credentials from the swanctl conf dir,
/// then initiate the tunnel SAs. Errors are non-fatal for reconcile: the
/// loop re-runs and retries.
fn vici_provision(children: &[String]) -> Result<(), String> {
    let mut cli = Client::connect(VICI_SOCKET).map_err(|e| e.to_string())?;
    // load-all re-reads creds + conns in one shot (strongSwan >= 5.9)
    let resp = cli.call("load-all", &Message::new()).or_else(|_| {
        // fall back to the split commands for older daemons
        let mut cli2 = Client::connect(VICI_SOCKET).map_err(|e| e.to_string())?;
        cli2.call("load-creds", &Message::new()).map_err(|e| e.to_string())?;
        cli2.call("load-conns", &Message::new()).map_err(|e| e.to_string())
    })?;
    let _ = resp;
    for child in children {
        let req = Message::new().kv_str("child", child);
        let _ = cli.call("initiate", &req).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Reconcile controller-side IPsec configuration and SAs from fleet desired
/// state. Ansible only installs strongSwan; configuration is owned here.
fn apply_ipsec_config(store: &StateStore, my_lan_ip: &str, charon: bool) {
    let mut entries: Vec<(String, String, String)> = Vec::new();
    let mut active_names: Vec<String> = Vec::new();
    let mut active_children: Vec<String> = Vec::new();
    for (client, _, ipsec, endpoint, _, local) in desired_state(store) {
        if !ipsec { continue; }
        let name = client.strip_prefix("ap:").unwrap_or(&client).to_string();
        let local = if local.is_empty() { my_lan_ip.to_string() } else { local };
        if !safe_ipsec_name(&name)
            || endpoint.parse::<std::net::IpAddr>().is_err()
            || local.parse::<std::net::IpAddr>().is_err()
        {
            continue;
        }
        entries.push((name.clone(), endpoint, local));
        active_names.push(ipsec_conn_name(&name));
        active_children.push(ipsec_child_name(&name));
    }
    let content = render_ipsec_config(&entries);
    let old = match write_ipsec_config(&content) {
        Ok(old) => old,
        Err(e) => {
            eprintln!("tunnel-state: IPsec config write failed: {e}");
            return;
        }
    };
    if !charon {
        if !entries.is_empty() {
            eprintln!("tunnel-state: ap_ipsec desired but charon is down — kernel sweep will run");
        }
        return;
    }
    if let Some(ref old) = old {
        for name in parse_ipsec_conn_names(old) {
            if !active_names.contains(&name) {
                if let Err(e) = vici_terminate(&name) {
                    eprintln!("tunnel-state: vici terminate {name}: {e}");
                }
            }
        }
    }
    if !entries.is_empty() || old.is_some() {
        if let Err(e) = vici_provision(&active_children) {
            eprintln!("tunnel-state: vici provision failed: {e}");
        }
    }
}

/// Sweep kernel xfrm state when charon is gone but kernel state remains.
/// The orphaned SA/policy pair blackholes plain IPv4 — the exact failure
/// mode that took down AP<->ctl0.
fn sweep_orphaned_xfrm() {
    let out = Command::new("ip").args(["xfrm", "state", "count"]).output();
    let sad = out.ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let has_state = sad.lines().any(|l| l.contains("SAD") && {
        let n = l.split_whitespace().last().and_then(|x| x.parse::<u32>().ok());
        n.unwrap_or(0) > 0
    });
    if has_state {
        eprintln!("tunnel-state: charon down with kernel xfrm state — flushing orphans");
        let _ = Command::new("ip").args(["xfrm", "state", "flush"]).status();
        let _ = Command::new("ip").args(["xfrm", "policy", "flush"]).status();
    }
}

pub async fn reconcile(store: &Arc<StateStore>, my_lan_ip: &str) -> Result<(), String> {
    let desired = desired_state(store);
    let store = store.clone();
    let my_lan_ip = my_lan_ip.to_string();
    // vici client is blocking; keep the async runtime unblocked.
    tokio::task::spawn_blocking(move || {
        reconcile_blocking(&store, &my_lan_ip)
    })
    .await
    .map_err(|e| format!("reconcile join: {e}"))?
}

/// Idempotently ensure the vxlan100 FDB contains exactly the desired
/// permanent entries (one per AP). Never touches learned entries.
/// Ensure an FDB bootstrap entry exists for every AP this controller
/// serves (so the AP's ARP for the controller's tunnel IP gets answered
/// before any learning happens). Never DELETE entries: FRR (evpn) owns
/// the vxlan100 FDB and re-adds remote VTEPs; deleting them just makes
/// FRR re-add them and fights the dataplane.
fn ensure_vxlan_fdb(ap_ips: &[String]) {
    for ap in ap_ips {
        if ap.is_empty() { continue; }
        let _ = Command::new("bridge")
            .args(["fdb", "append", "00:00:00:00:00:00", "dev", "vxlan100", "dst", ap, "self", "permanent"])
            .status();
    }
}


#[derive(Debug, Clone)]
struct VlanDesired {
    id: u16,
    mode: TunnelMode,
    vni: Option<u32>,
    subnet: Option<String>,
    tagged: bool,
    controller_port: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ControllerPortDesired {
    port: String,
    vid: u16,
    tagged: bool,
}

fn safe_controller_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() < 16
        && port.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !matches!(port, "lo" | "eth0" | "br100" | "br-lan")
        && !port.starts_with("vxlan")
        && !port.starts_with("gre")
        && !port.starts_with("l2tun")
        && !port.starts_with("split")
        && !port.starts_with("br-")
}

#[derive(Debug, Clone)]
struct ApVlans {
    name: String,
    endpoint: String,
    local_endpoint: String,
    ipsec: bool,
    vlans: Vec<VlanDesired>,
}

fn desired_state_vlans(store: &StateStore) -> Vec<ApVlans> {
    let snap = store.snapshot(0);
    let mut aps: std::collections::HashMap<String, (bool, std::collections::HashSet<u16>)> = std::collections::HashMap::new();
    let mut endpoints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut own_local_endpoints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut legacy_local_endpoints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut vlans: std::collections::HashMap<u16, VlanDesired> = std::collections::HashMap::new();
    let own_local_field = format!("local_endpoint:{}", store.controller_id());
    for update in snap {
        if let crate::StateKey::UserField { client, field } = &update.key {
            if let Some(vid) = client.strip_prefix("vlan:") {
                if field == "config" {
                    if let Ok(id) = vid.parse::<u16>() {
                        let mode = update.value.get("tunnel_mode").and_then(|v| v.as_str()).and_then(TunnelMode::from_str).unwrap_or(TunnelMode::LocalBreakout);
                        let vni = update.value.get("vni").and_then(|v| v.as_u64()).map(|v| v as u32);
                        let subnet = update.value.get("subnet").and_then(|v| v.as_str()).map(|s| s.to_string());
                        let tagged = update.value.get("tagged").and_then(|v| v.as_bool()).unwrap_or(false);
                        let controller_port = update.value.get("controller_port").and_then(|v| v.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| safe_controller_port(s));
                        vlans.insert(id, VlanDesired { id, mode, vni, subnet, tagged, controller_port });
                    }
                }
            } else if field == "endpoint" {
                if let Some(ip) = update.value.as_str() {
                    endpoints.insert(client.clone(), ip.to_string());
                }
            } else if field == &own_local_field {
                if let Some(ip) = update.value.as_str() {
                    own_local_endpoints.insert(client.clone(), ip.to_string());
                }
            } else if field == "local_endpoint" {
                if let Some(ip) = update.value.as_str() {
                    legacy_local_endpoints.insert(client.clone(), ip.to_string());
                }
            } else if field == "fleet" {
                let ipsec = update.value.get("ap_ipsec").and_then(|v| v.as_bool()).unwrap_or(false);
                let ent = aps.entry(client.clone()).or_insert((false, std::collections::HashSet::new()));
                ent.0 = ipsec;
            } else if field.starts_with("profile:") {
                let mut vids: Vec<u16> = Vec::new();
                if let Some(vid) = update.value.get("vlan").and_then(|v| v.as_u64()).and_then(|v| u16::try_from(v).ok()) {
                    vids.push(vid);
                }
                if let Some(arr) = update.value.get("dynamic_vlans").and_then(|v| v.as_array()) {
                    for vid in arr.iter().filter_map(|v| v.as_u64()).filter_map(|v| u16::try_from(v).ok()) {
                        vids.push(vid);
                    }
                }
                if !vids.is_empty() {
                    let ent = aps.entry(client.clone()).or_insert((false, std::collections::HashSet::new()));
                    for vid in vids {
                        ent.1.insert(vid);
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    for (client, (ipsec, vids)) in aps {
        let endpoint = endpoints.get(&client).cloned().unwrap_or_default();
        if vids.is_empty() || endpoint.is_empty() { continue; }
        let local_endpoint = own_local_endpoints
            .get(&client)
            .or_else(|| legacy_local_endpoints.get(&client))
            .cloned()
            .unwrap_or_default();
        let mut list: Vec<VlanDesired> = vids.into_iter().filter_map(|id| vlans.get(&id).cloned()).collect();
        list.sort_by_key(|v| v.id);
        if !list.is_empty() {
            out.push(ApVlans { name: client, endpoint, local_endpoint, ipsec, vlans: list });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn desired_controller_ports(store: &StateStore) -> Vec<ControllerPortDesired> {
    let mut out = Vec::new();
    for update in store.snapshot(0) {
        let crate::StateKey::UserField { client, field } = &update.key else { continue };
        if field != "config" { continue; }
        let Some(vid_s) = client.strip_prefix("vlan:") else { continue };
        let Ok(vid) = vid_s.parse::<u16>() else { continue };
        if vid == 0 || vid > 4094 { continue; }
        let Some(port) = update.value.get("controller_port").and_then(|v| v.as_str()) else { continue };
        let port = port.trim();
        if !safe_controller_port(port) { continue; }
        let tagged = update.value.get("tagged").and_then(|v| v.as_bool()).unwrap_or(false);
        out.push(ControllerPortDesired { port: port.to_string(), vid, tagged });
    }
    out.sort_by(|a, b| a.port.cmp(&b.port).then(a.vid.cmp(&b.vid)));
    out.dedup();
    out
}

fn vlan_host_ip(subnet: &str, last_octet: u8) -> Option<(String, u8)> {
    let (addr, prefix_s) = subnet.split_once('/')?;
    let base: std::net::Ipv4Addr = addr.parse().ok()?;
    let prefix: u8 = prefix_s.parse().ok()?;
    // Support VLAN subnets up to /22 (enough for >1000 clients per VLAN)
    // while rejecting unaligned or malformed bases.
    if !(22..=32).contains(&prefix) { return None; }
    let host_bits = 32 - prefix as u32;
    let base_u32 = u32::from(base);
    let host_mask = (1u32 << host_bits) - 1;
    if base_u32 & host_mask != 0 { return None; }
    let host = last_octet as u32;
    if host == 0 || host >= (1u32 << host_bits) { return None; }
    Some((std::net::Ipv4Addr::from(base_u32 | host).to_string(), prefix))
}

pub(crate) fn endpoint_tag(endpoint: &str) -> String {
    if let Ok(v4) = endpoint.parse::<Ipv4Addr>() {
        return v4.octets()[3].to_string();
    }
    if let Ok(v6) = endpoint.parse::<Ipv6Addr>() {
        return format!("{:04x}", v6.segments()[7]);
    }
    let mut h: u32 = 2166136261;
    for b in endpoint.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    format!("h{:03x}", h & 0x0fff)
}

fn remote_present(out: &str, endpoint: &str) -> bool {
    out.contains(&format!("remote {endpoint} "))
        || out.contains(&format!("remote {endpoint}@"))
        || out.ends_with(&format!("remote {endpoint}"))
        || out.contains(&format!("remote [{endpoint}] "))
        || out.contains(&format!("remote [{endpoint}]@"))
        || out.ends_with(&format!("remote [{endpoint}]"))
}

fn local_present(out: &str, local: &str) -> bool {
    out.contains(&format!("local {local} "))
        || out.contains(&format!("local [{local}] "))
        || out.ends_with(&format!("local {local}"))
        || out.ends_with(&format!("local [{local}]"))
}

fn overlay_octet(my_lan_ip: &str, controller_id: &str) -> u8 {
    if let Ok(v4) = my_lan_ip.parse::<Ipv4Addr>() {
        return v4.octets()[3];
    }
    let digits: String = controller_id
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if let Ok(n) = digits.parse::<u8>() {
        return 44u8.saturating_add(n);
    }
    44
}

/// Disable unknown-unicast flooding on all controller br100 ports. Known
/// unicast uses FDB/EVPN/proxy paths; unknown unicast must not flood to APs
/// or upstream. Broadcast/multicast proxy policy remains separate.
fn disable_bridge_unknown_unicast_flood() {
    let Ok(entries) = std::fs::read_dir("/sys/class/net/br100/brif") else {
        return;
    };
    for ent in entries.flatten() {
        let port = ent.file_name().to_string_lossy().to_string();
        // No generic BUM flooding on the controller bridge: broadcast,
        // unknown unicast, and multicast are delivered only by explicit
        // protocol proxies (ARP/ND/DHCP/RA) or known unicast FDB entries.
        for attr in ["unicast_flood", "broadcast_flood", "multicast_flood"] {
            let path = format!("/sys/class/net/br100/brif/{port}/{attr}");
            let _ = std::fs::write(path, "0\n");
        }
    }
}

fn bridge_port_vlan(port: &str, vid: u16) {
    run_cmd(&format!("bridge vlan del dev {port} vid 1 2>/dev/null"));
    run_cmd(&format!("bridge vlan add dev {port} vid {vid} pvid untagged 2>/dev/null"));
}

fn write_file_atomic(path: &str, content: &str) {
    use std::io::Write;
    let tmp = format!("{path}.tmp");
    let result = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn parse_port_vlan_flags(
    out: &str,
    port: &str,
) -> std::collections::BTreeMap<u16, (bool, bool)> {
    let mut map = std::collections::BTreeMap::new();
    let mut in_port = false;
    for line in out.lines().skip(1) {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        let (vid_s, rest) = if toks[0] == port {
            if toks.len() < 2 {
                continue;
            }
            in_port = true;
            (toks[1], 2)
        } else if in_port && toks[0].parse::<u16>().is_ok() {
            (toks[0], 1)
        } else {
            in_port = false;
            continue;
        };
        let Ok(vid) = vid_s.parse::<u16>() else { continue };
        let mut pvid = false;
        let mut untagged = false;
        for t in &toks[rest..] {
            if *t == "PVID" {
                pvid = true;
            } else if *t == "Untagged" {
                untagged = true;
            }
        }
        map.insert(vid, (pvid, untagged));
    }
    map
}

fn reconcile_controller_ports(ports: &[ControllerPortDesired]) {
    let runtime = "/etc/wifictl/controller-ports.runtime";
    let mut desired: std::collections::BTreeMap<String, Vec<(u16, bool)>> =
        std::collections::BTreeMap::new();
    for p in ports {
        desired.entry(p.port.clone()).or_default().push((p.vid, p.tagged));
    }
    for vids in desired.values_mut() {
        vids.sort_unstable();
        vids.dedup();
    }
    let old = std::fs::read_to_string(runtime).unwrap_or_default();
    let mut old_ports: std::collections::BTreeMap<String, Vec<(u16, bool)>> =
        std::collections::BTreeMap::new();
    for line in old.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 {
            continue;
        }
        let port = toks[0];
        if !safe_controller_port(port) {
            continue;
        }
        let Ok(vid) = toks[1].parse::<u16>() else { continue };
        let tagged = toks[2] == "1";
        old_ports.entry(port.to_string()).or_default().push((vid, tagged));
    }
    for (port, vids) in &old_ports {
        if desired.contains_key(port) {
            continue;
        }
        for (vid, _) in vids {
            run_cmd(&format!("bridge vlan del dev {port} vid {vid} 2>/dev/null"));
        }
        run_cmd(&format!("ip link set {port} nomaster 2>/dev/null"));
    }
    for (port, vids) in &desired {
        if !std::path::Path::new(&format!("/sys/class/net/{port}")).exists() {
            eprintln!("tunnel-state: controller-port {port} not present; skipping");
            continue;
        }
        run_cmd(&format!("ip link set {port} master br100 2>/dev/null"));
        run_cmd(&format!("ip link set {port} up 2>/dev/null"));
        let (_, out) = run_cmd(&format!("bridge vlan show dev {port} 2>/dev/null"));
        let current = parse_port_vlan_flags(&out, port);
        for vid in current.keys() {
            if !vids.iter().any(|(v, _)| v == vid) {
                run_cmd(&format!("bridge vlan del dev {port} vid {vid} 2>/dev/null"));
            }
        }
        for (vid, tagged) in vids {
            let want = (!*tagged, !*tagged);
            if current.get(vid) != Some(&want) {
                if current.contains_key(vid) {
                    run_cmd(&format!("bridge vlan del dev {port} vid {vid} 2>/dev/null"));
                }
                if *tagged {
                    run_cmd(&format!("bridge vlan add dev {port} vid {vid} 2>/dev/null"));
                } else {
                    run_cmd(&format!(
                        "bridge vlan add dev {port} vid {vid} pvid untagged 2>/dev/null"
                    ));
                }
            }
            run_cmd(&format!("bridge vlan add dev br100 vid {vid} self 2>/dev/null"));
        }
    }
    let mut content = String::new();
    for (port, vids) in &desired {
        for (vid, tagged) in vids {
            content.push_str(&format!("{port} {vid} {}\n", if *tagged { 1 } else { 0 }));
        }
    }
    write_file_atomic(runtime, &content);
}

fn reconcile_vlans(
    store: &Arc<StateStore>,
    my_lan_ip: &str,
    aps: &[ApVlans],
    controller_ports: &[ControllerPortDesired],
) -> Result<(), String> {
    let last_octet: u8 = overlay_octet(my_lan_ip, store.controller_id());
    // Ensure VLAN-aware bridge exists.
    if !std::path::Path::new("/sys/class/net/br100").exists() {
        run_cmd("ip link add br100 type bridge");
    }
    run_cmd("ip link set dev br100 up");
    run_cmd("ip link set dev br100 type bridge vlan_filtering 1 2>/dev/null");
    // Remove the old dummy EVPN registry port from prior builds. Local
    // Type-2 FDB entries now live on the real tunnel ports (vxlan<vid> /
    // gre-<tag>-<vid>); a dummy bridge port stole unicast forwarding.
    run_cmd("ip link del vxclients 2>/dev/null");
    // Do not flush IPv4 on br100: operators/tests may terminate a local
    // upstream DHCP/RA service there, and per-VLAN gateways live on
    // br100.<vid> subinterfaces. Only remove the default VLAN 1.
    run_cmd("bridge vlan del dev br100 vid 1 self 2>/dev/null");

    // Collect VLANs globally (same VLAN config across APs) and desired devices.
    let mut all_vlans: std::collections::BTreeMap<u16, VlanDesired> = std::collections::BTreeMap::new();
    for ap in aps {
        for v in &ap.vlans {
            all_vlans.entry(v.id).or_insert_with(|| v.clone());
        }
    }
    let mut want_devices: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (vid, v) in &all_vlans {
        match v.mode {
            TunnelMode::Vxlan => {
                let Some(vni) = v.vni else { continue; };
                let dev = format!("vxlan{vid}");
                let local_ip = aps
                    .iter()
                    .find(|ap| ap.vlans.iter().any(|x| x.id == *vid))
                    .map(|ap| ap.local_endpoint.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(my_lan_ip);
                want_devices.insert(dev.clone());
                let exists = std::path::Path::new(&format!("/sys/class/net/{dev}")).exists();
                let mut ok = false;
                if exists {
                    let (good, out) = run_cmd(&format!("ip -d link show {dev} 2>/dev/null"));
                    ok = good
                        && out.contains(&format!("vxlan id {vni} "))
                        && local_present(&out, local_ip)
                        && std::path::Path::new(&format!("/sys/class/net/{dev}/brport")).exists();
                }
                if !ok {
                    let old_mac = std::fs::read_to_string(format!("/sys/class/net/{dev}/address")).ok().map(|s| s.trim().to_string());
                    run_cmd(&format!("ip link del {dev} 2>/dev/null"));
                    let mac_arg = old_mac.as_deref().filter(|m| !m.is_empty()).map(|m| format!(" address {m}")).unwrap_or_default();
                    run_cmd(&format!("ip link add {dev} mtu 1500 type vxlan id {vni} local {local_ip} dstport 4789 nolearning{mac_arg}"));
                    run_cmd(&format!("ip link set {dev} master br100"));
                }
                run_cmd(&format!("ip link set {dev} up"));
                bridge_port_vlan(&dev, *vid);
                run_cmd(&format!("bridge vlan add dev br100 vid {vid} self 2>/dev/null"));
                // FDB bootstrap entries for APs using this VLAN.
                for ap in aps {
                    if ap.vlans.iter().any(|x| x.id == *vid) {
                        run_cmd(&format!("bridge fdb append 00:00:00:00:00:00 dst {} dev {dev} self permanent", ap.endpoint));
                    }
                }
            }
            TunnelMode::GrePlain | TunnelMode::Gre => {
                let splitmac = v.mode.is_splitmac();
                for ap in aps {
                    if !ap.vlans.iter().any(|x| x.id == *vid) { continue; }
                    let tag = endpoint_tag(&ap.endpoint);
                    let dev = format!("gre-{tag}-{vid}");
                    let local_ip = if ap.local_endpoint.is_empty() { my_lan_ip } else { ap.local_endpoint.as_str() };
                    want_devices.insert(dev.clone());
                    let exists = std::path::Path::new(&format!("/sys/class/net/{dev}")).exists();
                    let mut ok = false;
                    if exists {
                        let (good, out) = run_cmd(&format!("ip -d link show {dev} 2>/dev/null"));
                        ok = good && remote_present(&out, &ap.endpoint)
                            && local_present(&out, local_ip);
                    }
                    if !ok {
                        run_cmd(&format!("ip link del {dev} 2>/dev/null"));
                        run_cmd(&format!("ip link add {dev} type gretap local {local_ip} remote {} ikey {vid} okey {vid}", ap.endpoint));
                    }
                    if splitmac {
                        run_cmd(&format!("ip link set {dev} nomaster 2>/dev/null"));
                        run_cmd(&format!("ip link set {dev} mtu 9000 2>/dev/null"));
                        run_cmd(&format!("ip link set {dev} up"));
                    } else {
                        run_cmd(&format!("ip link set {dev} mtu 1500 2>/dev/null"));
                        run_cmd(&format!("ip link set {dev} master br100 2>/dev/null"));
                        run_cmd(&format!("ip link set {dev} up"));
                        bridge_port_vlan(&dev, *vid);
                        run_cmd(&format!("bridge vlan add dev br100 vid {vid} self 2>/dev/null"));
                    }
                }
            }
            TunnelMode::LocalBreakout => {}
        }
        if let Some(subnet) = &v.subnet {
            if let Some((ip, prefix)) = vlan_host_ip(subnet, last_octet) {
                let vif = format!("br100.{vid}");
                if !std::path::Path::new(&format!("/sys/class/net/{vif}")).exists() {
                    run_cmd(&format!("ip link add link br100 name {vif} type vlan id {vid}"));
                }
                run_cmd(&format!("ip link set {vif} up"));
                run_cmd(&format!("ip addr replace {ip}/{prefix} dev {vif}"));
            }
        }
    }

    // Split-MAC TAP(s): the controller userspace dataplane creates split0 and
    // attaches it to br100. The first split-MAC VLAN is the untagged PVID
    // (legacy single-VLAN fallback); every other controller-reachable VLAN is
    // a tagged trunk member so per-client dynamic VLAN frames can be steered
    // by 802.1Q tag.
    let split_vid = all_vlans.iter().find(|(_, v)| v.mode.is_splitmac()).map(|(id, _)| *id);
    let mut split_trunk: Vec<u16> = all_vlans
        .iter()
        .filter(|(_, v)| {
            !matches!(v.mode, TunnelMode::LocalBreakout) || v.controller_port.is_some()
        })
        .map(|(id, _)| *id)
        .collect();
    for p in controller_ports {
        if !split_trunk.contains(&p.vid) {
            split_trunk.push(p.vid);
        }
    }
    split_trunk.sort_unstable();
    split_trunk.dedup();
    if let Some(vid) = split_vid {
        let mut content = format!("{vid}\n");
        for other in split_trunk.iter().copied().filter(|v| *v != vid) {
            content.push_str(&format!("{other}\n"));
        }
        write_file_atomic("/etc/wifictl/split0.vlan", &content);
        if std::path::Path::new("/sys/class/net/split0").exists() {
            run_cmd("ip link set split0 master br100 2>/dev/null");
            run_cmd("ip link set split0 up 2>/dev/null");
            // Drop stale VLAN memberships from a previous configuration.
            let (_, out) = run_cmd("bridge vlan show dev split0 2>/dev/null");
            for line in out.lines().skip(1) {
                let toks: Vec<&str> = line.split_whitespace().collect();
                if toks.len() >= 3 && toks[0] == "split0" {
                    if let Ok(v) = toks[1].parse::<u16>() {
                        if !split_trunk.contains(&v) {
                            run_cmd(&format!("bridge vlan del dev split0 vid {v} 2>/dev/null"));
                        }
                    }
                }
            }
            bridge_port_vlan("split0", vid);
            for other in split_trunk.iter().copied().filter(|v| *v != vid) {
                run_cmd(&format!("bridge vlan add dev split0 vid {other} 2>/dev/null"));
            }
            for v in &split_trunk {
                run_cmd(&format!("bridge vlan add dev br100 vid {v} self 2>/dev/null"));
            }
        }
    } else {
        let _ = std::fs::remove_file("/etc/wifictl/split0.vlan");
    }

    // Remove stale tunnel devices from previous single-mode/VLAN configs.
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let is_tun = name.starts_with("vxlan") || (name.starts_with("gre-") && name != "gre-");
            if is_tun && !want_devices.contains(&name) {
                run_cmd(&format!("ip link set {name} nomaster 2>/dev/null; ip link del {name} 2>/dev/null"));
            }
        }
    }
    reconcile_controller_ports(controller_ports);
    disable_bridge_unknown_unicast_flood();
    Ok(())
}

fn reconcile_blocking(store: &Arc<StateStore>, my_lan_ip: &str) -> Result<(), String> {
    let charon = charon_alive();
    apply_ipsec_config(store, my_lan_ip, charon);
    if !charon { sweep_orphaned_xfrm(); }
    let ap_vlans = desired_state_vlans(store);
    let controller_ports = desired_controller_ports(store);
    if !ap_vlans.is_empty() || !controller_ports.is_empty() {
        return reconcile_vlans(store, my_lan_ip, &ap_vlans, &controller_ports);
    }
    let desired = desired_state(store);

    // Distinct modes across APs (devices are per-mode, not per-AP)
    let mut modes: Vec<TunnelMode> = Vec::new();
    for (_, m, _, _, _, _) in &desired {
        if !modes.contains(m) { modes.push(m.clone()); }
    }
    // All AP tunnel IPs the tunnels must reach
    let ap_ips: Vec<String> = desired.iter().map(|(_, _, _, ip, _, _)| ip.clone()).collect();
    let vxlan_local = desired
        .iter()
        .map(|(_, _, _, _, _, local)| local.as_str())
        .find(|s| !s.is_empty())
        .unwrap_or(my_lan_ip);
    // One gre device per AP in a gre mode: gre-<endpoint tag>,
    // remote = that AP, local = the controller address seen by that AP.
    // The fourth field marks split-MAC mode (userspace raw 802.11).
    let gre_aps: Vec<(String, String, String, bool)> = desired.iter()
        .filter(|(_, m, _, _, _, _)| m.uses_gre())
        .map(|(_, m, _, ip, _, local)| (
            format!("gre-{}", endpoint_tag(ip)),
            if local.is_empty() { my_lan_ip.to_string() } else { local.clone() },
            ip.clone(),
            m.is_splitmac(),
        ))
        .collect();


    for mode in &modes {
        let current = discover_devices();
        let has_bridge = current.iter().any(|d| d.name == "br100");
        let has_vxlan = current.iter().any(|d| d.name == "vxlan100");

        // Phase 1: bring up missing devices, preserving identities
        if mode.uses_bridge() && !has_bridge {
            run_cmd("ip link add br100 type bridge && ip link set br100 up");
        }
        if mode.uses_vxlan() && !has_vxlan {
            // Preserve the existing MAC across recreation: every peer's ARP
            // cache keys off this MAC, and changing it blackholes the tunnel
            // until remote caches re-resolve.
            let old_mac = std::fs::read_to_string("/sys/class/net/vxlan100/address")
                .map(|s| s.trim().to_string())
                .ok();
            run_cmd("ip link del vxlan100 2>/dev/null");
            let mac_arg = old_mac
                .as_deref()
                .filter(|m| !m.is_empty())
                .map(|m| format!(" address {m}"))
                .unwrap_or_default();
            let cmd = format!(
                "ip link add vxlan100 mtu 1500 type vxlan id 100 local {vxlan_local} dstport 4789 nolearning{mac_arg} && \
                 ip link set vxlan100 master br100 && ip link set vxlan100 up"
            );
            run_cmd(&cmd);
        }

        // Phase 1b: the controller's vxlan100 FDB lists every AP it serves
        // (each AP encapsulates toward this controller; bootstrapping ARP
        // needs the reverse path too). The LOOP constraint is on the AP
        // side: the AP must not bridge two tunnels to two controllers.
        if mode.uses_vxlan() {
            ensure_vxlan_fdb(&ap_ips);
        }

        // Phase 2: IPsec is reconciled globally before the mode-specific path.

        // Phase 3: nomaster old devices from the bridge (graceful)
        if !mode.uses_vxlan() && has_vxlan {
            run_cmd("ip link set vxlan100 nomaster 2>/dev/null");
        }

        // Phase 4: orphaned kernel xfrm is swept before mode-specific work.

        // Phase 5: delete old devices
        if !mode.uses_vxlan() && has_vxlan {
            run_cmd("ip link del vxlan100");
        }
    }

    // Per-AP gre devices: create missing (remote = the AP), bridge into
    // br100 (allowed: the AP tears down vxlan100 in gre mode and tunnels
    // to exactly one controller — no loop), remove stale gre-* devices
    // for APs no longer in gre mode.
    let want: Vec<String> = gre_aps.iter().map(|(name, _, _, _)| name.clone()).collect();
    for (name, local_ip, ap_ip, splitmac) in &gre_aps {
        let exists = std::path::Path::new(&format!("/sys/class/net/{name}")).exists();
        let apply = if *splitmac {
            format!("ip link set {name} nomaster 2>/dev/null; ip link set {name} mtu 9000 2>/dev/null; ip link set {name} up 2>/dev/null")
        } else {
            format!("ip link set {name} master br100 2>/dev/null; ip link set {name} up 2>/dev/null")
        };
        if exists {
            // Exists but with the wrong remote (e.g. created from a
            // different AP's IP) → recreate with the right peer.
            let (ok, out) = run_cmd(&format!("ip -d link show {name} 2>/dev/null"));
            if ok && remote_present(&out, ap_ip) && local_present(&out, local_ip) {
                let _ = run_cmd(&apply);
                continue;
            }
            run_cmd(&format!("ip link del {name} 2>/dev/null"));
        }
        let cmd = if *splitmac {
            format!("ip link add {name} type gretap local {local_ip} remote {ap_ip} && ip link set {name} mtu 9000 && ip link set {name} up")
        } else {
            format!("ip link add {name} type gretap local {local_ip} remote {ap_ip} && ip link set {name} master br100 && ip link set {name} up")
        };
        run_cmd(&cmd);
    }
    for dev in discover_devices() {
        if dev.name.starts_with("gre-") && !want.contains(&dev.name) {
            run_cmd(&format!("ip link set {} nomaster 2>/dev/null; ip link del {}", dev.name, dev.name));
        }
    }
    disable_bridge_unknown_unicast_flood();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controller_renders_ipsec_config_from_desired_state() {
        let cfg = render_ipsec_config(&[
            ("ap2".into(), "10.0.0.43".into(), "10.0.0.44".into()),
            ("ap1".into(), "2001:db8::43".into(), "2001:db8::44".into()),
            ("bad name".into(), "10.0.0.45".into(), "10.0.0.44".into()),
            ("badip".into(), "not-an-ip".into(), "10.0.0.44".into()),
        ]);
        assert!(cfg.contains("  ap-ap1 {"), "{cfg}");
        assert!(cfg.contains("  ap-ap2 {"), "{cfg}");
        assert!(cfg.contains("vxlan-ap1 {"), "{cfg}");
        assert!(cfg.contains("local_addrs = 2001:db8::44"), "{cfg}");
        assert!(cfg.contains("remote_addrs = 10.0.0.43"), "{cfg}");
        assert!(cfg.contains("local_ts = 10.0.0.44/32"), "{cfg}");
        assert!(cfg.contains("remote_ts = [2001:db8::43]/128"), "{cfg}");
        assert!(cfg.contains("secret = \"wifictl-ipsec-psk\""), "{cfg}");
        assert!(!cfg.contains("bad name"), "{cfg}");
        assert!(!cfg.contains("badip"), "{cfg}");
        let names = parse_ipsec_conn_names(&cfg);
        assert_eq!(names, vec!["ap-ap1".to_string(), "ap-ap2".to_string()]);
    }

    #[test]
    fn controller_ipsec_config_is_not_ansible_configuration() {
        let ipsec_role = include_str!("../../ansible/roles/ipsec/tasks/main.yml");
        assert!(ipsec_role.contains("strongswan"), "ipsec role must install strongSwan");
        assert!(!ipsec_role.contains("wifictl.conf"), "IPsec connections are generated by wifictl");
        assert!(!ipsec_role.contains("ap_ipsec"), "IPsec policy belongs in fleet config");
        let ap_role = include_str!("../../ansible/roles/ap/tasks/main.yml");
        assert!(ap_role.contains("strongswan-default"), "AP packages must be installed for current fleet");
        assert!(ap_role.contains("ap_ipsec | default(true)"),
                "legacy fleets may still explicitly gate the strongSwan package install");
        let example = include_str!("../../ansible/inventory.yml.example");
        assert!(example.contains("ap_ipsec"), "inventory example must document the legacy package gate");
        let wifictl_role = include_str!("../../ansible/roles/wifictl/tasks/main.yml");
        assert!(wifictl_role.contains("/etc/swanctl/conf.d"), "controller unit must allow writing swanctl config");
    }

    #[test]
    fn mode_predicates() {
        assert!(TunnelMode::Vxlan.uses_bridge() && TunnelMode::Vxlan.uses_vxlan());
        assert!(TunnelMode::GrePlain.uses_gre() && !TunnelMode::GrePlain.uses_vxlan());
        assert!(TunnelMode::Gre.uses_bridge() && TunnelMode::Gre.is_splitmac());
        assert!(!TunnelMode::GrePlain.is_splitmac());
        assert!(!TunnelMode::LocalBreakout.uses_gre());
        assert!(TunnelMode::from_str("gre-decrypted").is_some());
        assert!(TunnelMode::from_str("bogus").is_none());
    }

    #[test]
    fn desired_vlans_from_state() {
        let store = crate::StateStore::new("test");
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({"ap_ipsec":false}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
            serde_json::json!("10.0.0.43"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "local_endpoint".into() },
            serde_json::json!("10.0.0.44"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "vlan:102".into(), field: "config".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre-raw-crypted","tagged":false,"subnet":"10.0.102.0/24"}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:wifictl_5g_102".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre-raw-crypted","ifaces":"wifictl_5g_102"}),
            None,
        );
        let aps = desired_state_vlans(&store);
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].endpoint, "10.0.0.43");
        assert_eq!(aps[0].vlans.len(), 1);
        assert_eq!(aps[0].vlans[0].id, 102);
        assert!(aps[0].vlans[0].mode.is_splitmac());
    }

    #[test]
    fn desired_controller_ports_collects_access_and_tagged_ports() {
        let store = crate::StateStore::new("test");
        for (vid, port, tagged) in [
            (105u16, "eth1", false),
            (106u16, "eth1", true),
            (107u16, "eth2", true),
        ] {
            store.set_local(
                crate::StateKey::UserField { client: format!("vlan:{vid}"), field: "config".into() },
                serde_json::json!({"vlan":vid,"tunnel_mode":"local-breakout",
                    "tagged":tagged,"controller_port":port}),
                None,
            );
        }
        let ports = desired_controller_ports(&store);
        assert_eq!(ports, vec![
            ControllerPortDesired { port: "eth1".into(), vid: 105, tagged: false },
            ControllerPortDesired { port: "eth1".into(), vid: 106, tagged: true },
            ControllerPortDesired { port: "eth2".into(), vid: 107, tagged: true },
        ]);
        let parsed = parse_port_vlan_flags(
            "port              vlan-id  \neth1              105 PVID Egress Untagged\n                  106\neth2              107 PVID Egress Untagged\n",
            "eth1",
        );
        assert_eq!(parsed.get(&105), Some(&(true, true)));
        assert_eq!(parsed.get(&106), Some(&(false, false)));
        assert!(!parsed.contains_key(&107));
    }

    #[test]
    fn desired_vlans_include_dynamic_allowlist() {
        let store = crate::StateStore::new("test");
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
            serde_json::json!("10.0.0.43"),
            None,
        );
        for (vid, mode) in [(100u16, "vxlan"), (101u16, "vxlan"), (102u16, "gre-raw-crypted")] {
            store.set_local(
                crate::StateKey::UserField { client: format!("vlan:{vid}"), field: "config".into() },
                serde_json::json!({"vlan":vid,"tunnel_mode":mode,"vni":5000}),
                None,
            );
        }
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:wifictl_5g_102".into() },
            serde_json::json!({"ifaces":"wifictl_5g_102","ifname":"w5v102","vlan":102,
                "dynamic_vlan":true,"dynamic_vlans":[100,101,102]}),
            None,
        );
        let aps = desired_state_vlans(&store);
        assert_eq!(aps.len(), 1);
        let ids: Vec<u16> = aps[0].vlans.iter().map(|v| v.id).collect();
        assert_eq!(ids, vec![100, 101, 102]);
    }

    #[test]
    fn desired_vlans_collects_all_modes_sorted() {
        let store = crate::StateStore::new("test");
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({"ap_ipsec":false}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
            serde_json::json!("10.0.0.43"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "local_endpoint".into() },
            serde_json::json!("10.0.0.44"),
            None,
        );
        for (vid, mode, vni) in [
            (102, "gre-raw-crypted", None),
            (100, "vxlan", Some(5000)),
            (101, "gre-decrypted", None),
        ] {
            store.set_local(
                crate::StateKey::UserField {
                    client: format!("vlan:{vid}"),
                    field: "config".into(),
                },
                serde_json::json!({"vlan":vid,"tunnel_mode":mode,"vni":vni,"tagged":false}),
                None,
            );
            store.set_local(
                crate::StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: format!("profile:wifictl_5g_{vid}"),
                },
                serde_json::json!({"vlan":vid,"tunnel_mode":mode,"ifaces":format!("wifictl_5g_{vid}")}),
                None,
            );
        }
        let aps = desired_state_vlans(&store);
        assert_eq!(aps.len(), 1);
        let ids: Vec<u16> = aps[0].vlans.iter().map(|v| v.id).collect();
        assert_eq!(ids, vec![100, 101, 102]);
        assert_eq!(aps[0].vlans[0].mode, TunnelMode::Vxlan);
        assert_eq!(aps[0].vlans[0].vni, Some(5000));
        assert_eq!(aps[0].vlans[1].mode, TunnelMode::GrePlain);
        assert!(aps[0].vlans[2].mode.is_splitmac());
    }

    #[test]
    fn vlan_host_ip_uses_controller_last_octet() {
        assert_eq!(
            vlan_host_ip("10.0.102.0/24", 44),
            Some(("10.0.102.44".to_string(), 24))
        );
        assert_eq!(
            vlan_host_ip("10.255.100.0/22", 44),
            Some(("10.255.100.44".to_string(), 22))
        );
        assert_eq!(
            vlan_host_ip("10.255.104.0/22", 45),
            Some(("10.255.104.45".to_string(), 22))
        );
        assert_eq!(vlan_host_ip("10.0.102.0/16", 44), None);
        assert_eq!(vlan_host_ip("10.255.102.0/22", 44), None);
        assert_eq!(vlan_host_ip("bad", 44), None);
    }

    #[test]
    fn ipv6_endpoint_tags_and_underlay_addresses() {
        assert_eq!(endpoint_tag("10.0.0.43"), "43");
        assert_eq!(endpoint_tag("2001:db8::43"), "0043");
        assert_eq!(endpoint_tag("2001:db8::1:2:3:4"), "0004");
        assert_ne!(endpoint_tag("10.0.0.43"), endpoint_tag("2001:db8::43"));
        assert!(remote_present("gretap remote 2001:db8::43 local 2001:db8::44", "2001:db8::43"));
        assert!(remote_present("gretap remote [2001:db8::43] local [2001:db8::44]", "2001:db8::43"));
        assert!(local_present("gretap remote 2001:db8::43 local 2001:db8::44", "2001:db8::44"));
        assert_eq!(overlay_octet("10.0.0.44", "controller0"), 44);
        assert_eq!(overlay_octet("2001:db8::44", "controller1"), 45);
    }

    #[test]
    fn desired_vlans_use_ipv6_endpoint_and_local_endpoint() {
        let store = crate::StateStore::new("test");
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({"ap_ipsec":false}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
            serde_json::json!("2001:db8::43"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "local_endpoint".into() },
            serde_json::json!("2001:db8::44"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "vlan:102".into(), field: "config".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre-raw-crypted","tagged":false}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:wifictl_2g_102".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre-raw-crypted","ifaces":"wifictl_2g_102"}),
            None,
        );
        let aps = desired_state_vlans(&store);
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].endpoint, "2001:db8::43");
        assert_eq!(aps[0].local_endpoint, "2001:db8::44");
    }

    #[test]
    fn desired_vlans_prefer_own_controller_local_endpoint() {
        let store = crate::StateStore::new("controller0");
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({"ap_ipsec":false}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
            serde_json::json!("10.0.0.43"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "local_endpoint:controller0".into() },
            serde_json::json!("10.0.0.44"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "local_endpoint:controller1".into() },
            serde_json::json!("10.0.0.45"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "local_endpoint".into() },
            serde_json::json!("10.0.0.45"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "vlan:102".into(), field: "config".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre-raw-crypted","tagged":false}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:wifictl_2g_102".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre-raw-crypted","ifaces":"wifictl_2g_102"}),
            None,
        );
        let aps = desired_state_vlans(&store);
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].local_endpoint, "10.0.0.44");
    }

    #[test]
    fn discover_finds_loopback() {
        // any Linux box has lo at minimum; kinds must not panic
        let devs = discover_devices();
        assert!(!devs.is_empty());
    }
}

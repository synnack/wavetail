#![allow(clippy::cast_possible_truncation)] // explicit range-bounded casts; keep conversions branch-free
// Controller tunnel state machine - event-driven reconcile.
// Triggered by wavetail reload (API POST /v1/admin/reload).
// swanctl loads the generated IKE definitions; VICI terminates retired SAs.
// Tunnel devices via iproute2 commands (netlink wrapper would be better).

use rustici::client::Client;
use rustici::wire::Message;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::Arc;

use crate::{now_ms, ap_transport as transport, StateStore};

const VICI_SOCKET: &str = "/var/run/charon.vici";

#[derive(Debug, Clone, PartialEq)]
pub enum TunnelMode {
    LocalBreakout,
    Vxlan,
    GrePlain,
    Gre,
}

impl std::str::FromStr for TunnelMode {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "local-breakout" | "local_breakout" => Ok(Self::LocalBreakout),
            "vxlan" => Ok(Self::Vxlan),
            "gre-decrypted" | "gre-plain" => Ok(Self::GrePlain),
            "gre-raw-crypted" | "gre" => Ok(Self::Gre),
            _ => Err(()),
        }
    }
}

impl TunnelMode {
    #[must_use] pub fn uses_bridge(&self) -> bool {
        matches!(self, Self::Vxlan | Self::GrePlain | Self::Gre)
    }
    #[must_use] pub fn uses_gre(&self) -> bool { matches!(self, Self::GrePlain | Self::Gre) }
    #[must_use] pub fn uses_vxlan(&self) -> bool { matches!(self, Self::Vxlan) }
    /// Split-MAC gre: controller terminates raw 802.11 over the gre device
    /// in userspace, so the gre device must NOT be bridged into br100.
    #[must_use] pub fn is_splitmac(&self) -> bool { matches!(self, Self::Gre) }
}

#[derive(Debug, Clone)]
pub struct TunnelDevice {
    pub name: String,
    pub kind: String,
}

#[must_use] pub fn discover_devices() -> Vec<TunnelDevice> {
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
                    .and_then(serde_json::Value::as_bool).unwrap_or(false);
                let mtu = update.value.get("mtu")
                    .and_then(serde_json::Value::as_u64).map(|v| v as u32);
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
                    .and_then(|s| s.parse().ok());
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

/// The split-MAC TAP is a single bridge port carrying all controller-keyed
/// clients. Client-to-client frames enter and leave that same port, so the
/// bridge must hairpin them back out splitN.
pub(crate) fn ensure_bridge_hairpin(ifname: &str) {
    let path = format!("/sys/class/net/{ifname}/brport/hairpin_mode");
    if let Ok(v) = std::fs::read_to_string(&path) {
        if v.trim() == "1" {
            return;
        }
        if std::fs::write(&path, "1\n").is_ok() {
            return;
        }
    }
    let _ = Command::new("bridge")
        .args(["link", "set", "dev", ifname, "hairpin", "on"])
        .status();
}

/// Distinct AP endpoint IPs known to the store (for shutdown `AdminDown`
/// fan-out). Bounded by the fleet size; duplicates removed.
pub fn known_ap_endpoints(store: &StateStore) -> Vec<String> {
    let snapshot = store.snapshot(now_ms());
    let mut out = Vec::new();
    for u in snapshot {
        if let crate::StateKey::UserField { field, .. } = &u.key {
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

#[must_use] pub fn discover_lan_ip() -> Option<String> {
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

const SWANCTL_CONF: &str = "/etc/swanctl/conf.d/wavetail.conf";


pub(crate) fn safe_ipsec_name(name: &str) -> bool {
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
/// whose fleet desired state has ap-ipsec enabled. IKE authenticates with
/// the same certificates every other AP↔controller channel uses (agent
/// mTLS, telemetry): the controller presents controller.crt, the AP is
/// pinned to its own cert identity by name, both validated against the CA
/// in /etc/swanctl/x509ca. No PSKs are generated or distributed. The AP
/// side renders its matching ctl-0/ctl-1 config via tunnel-setup
/// ipsec-config.
fn render_ipsec_config(peers: &[transport::Peer]) -> Result<String, String> {
    let mut out = String::from("connections {\n");
    for peer in peers.iter().filter(|p| !p.wireguard) {
        let name = &peer.name;
        if !safe_ipsec_name(name) { return Err("invalid IPsec AP name".into()); }
        let (local, remote) = (peer.local, peer.remote);
        out.push_str(&format!("  ap-{name} {{
    version = 2
    local_addrs = {local}
    remote_addrs = {remote}
    proposals = aes128gcm16-prfsha256-modp2048
    mobike = no
    dpd_delay = 20s
    local {{
      auth = pubkey
      certs = controller.crt
    }}
    remote {{
      auth = pubkey
      id = CN={name}
    }}
    children {{
"));
        // The AP always uses source port 4789, whereas Linux VXLAN on
        // the controller hashes the UDP source port. Keep IKE, BFD and
        // the management connection outside the protected selectors.
        for (child, ctl, ap) in [("gre", "47", "47"), ("vxlan", "udp", &*format!("udp/{}", crate::VXLAN_DST_PORT))] {
            let reqid = REQID_BASE as usize + 2 * peer.slot + usize::from(child == "vxlan");
            out.push_str(&format!("      {child}-{name} {{
        local_ts = {}[{ctl}]
        remote_ts = {}[{ap}]
        reqid = {reqid}
        mode = transport
        esp_proposals = aes128gcm16
        start_action = trap
        dpd_action = trap
      }}
", ipsec_ts(local), ipsec_ts(remote)));
        }
        out.push_str("    }\n  }\n");
    }
    out.push_str("}\n");
    Ok(out)
}

/// Install the swanctl credentials as *copies* of the PKI files (not
/// symlinks — `AppArmor` confines /usr/sbin/swanctl to /etc/swanctl/** and
/// denies resolving links into /etc/wavetail/**, which wedged the reconcile
/// loop). A changed source file is re-copied by comparing content, so a
/// renewed certificate is still picked up on the next reconcile. Also
/// removes the per-AP IKE PSK files a PSK-era deploy generated — they are
/// dead credentials once IKE is cert-based.
fn install_ipsec_certs() -> Result<(), String> {
    let material = [
        ("/etc/wavetail/pki/controller.crt", "/etc/swanctl/x509/controller.crt"),
        ("/etc/wavetail/pki/controller.key", "/etc/swanctl/private/controller.key"),
        ("/etc/wavetail/pki/ca.crt", "/etc/swanctl/x509ca/ca.crt"),
    ];
    for (src, _) in material {
        if !std::path::Path::new(src).exists() {
            return Err(format!("missing {src}"));
        }
    }
    for dir in ["/etc/swanctl/x509", "/etc/swanctl/private", "/etc/swanctl/x509ca"] {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {dir}: {e}"))?;
    }
    for (src, dst) in material {
        let same = (|| -> Option<bool> {
            let cur = std::fs::read(dst).ok()?;
            let want = std::fs::read(src).ok()?;
            Some(cur == want)
        })()
        .unwrap_or(false);
        if !same {
            let content = std::fs::read(src).map_err(|e| format!("read {src}: {e}"))?;
            std::fs::write(dst, content).map_err(|e| format!("write {dst}: {e}"))?;
        }
    }
    if let Ok(entries) = std::fs::read_dir("/etc/wavetail/transport") {
        for e in entries.flatten() {
            let name = e.file_name();
            if name.to_string_lossy().starts_with("ike-") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    Ok(())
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
    transport::atomic_secret(std::path::Path::new(SWANCTL_CONF), content)?;
    Ok(Some(old))
}

/// `load-all` is a swanctl operation: the CLI parses the drop-ins and
/// submits credentials and connection definitions over VICI.
fn apply_ipsec_config(peers: &[transport::Peer]) -> Result<(), String> {
    let content = render_ipsec_config(peers)?;
    let names = parse_ipsec_conn_names(&content);
    if names.is_empty() && !std::path::Path::new(SWANCTL_CONF).exists() { return Ok(()); }
    install_ipsec_certs()?;
    let old = write_ipsec_config(&content)?;
    if old.is_none() && names.is_empty() { return Ok(()); }
    if !charon_alive() { return Err("IPsec: charon unavailable".into()); }
    let expected: std::collections::BTreeSet<String> = peers.iter()
        .filter(|p| !p.wireguard)
        .flat_map(|p| [format!("{}", REQID_BASE as usize + 2 * p.slot),
                       format!("{}", REQID_BASE as usize + 1 + 2 * p.slot)])
        .collect();
    let old_names = parse_ipsec_conn_names(old.as_deref().unwrap_or(""));
    if old.is_none() {
        let loaded = transport::run("swanctl", &["--list-conns"], None)?;
        let sas = transport::run("swanctl", &["--list-sas"], None).unwrap_or_default();
        let loaded_reqids: std::collections::BTreeSet<String> = sas.lines()
            .filter_map(|l| l.split("reqid ").nth(1))
            .filter_map(|r| r.split(|c: char| !c.is_ascii_digit()).next())
            .filter(|r| !r.is_empty()).map(str::to_owned).collect();
        if names.iter().all(|n| loaded.lines().any(|l| l.starts_with(&format!("{n}:")))) &&
            loaded_reqids == expected {
            return Ok(());
        }
    }
    if old.as_deref() != Some(content.as_str()) {
        for old_name in &old_names {
            let _ = vici_terminate(old_name);
        }
    }
    transport::run("swanctl", &["--load-all", "--noprompt"], None)?;
    for retired in old_names {
        if !names.contains(&retired) {
            let _ = vici_terminate(&retired);
        }
    }
    Ok(())
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn reconcile(store: &Arc<StateStore>, my_lan_ip: &str) -> Result<(), String> {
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
            .args(["fdb", "append", "00:00:00:00:00:00", "dev", VXLAN_DEV, "dst", ap, "self", "permanent"])
            .status();
    }
}


#[derive(Debug, Clone)]
struct VlanDesired {
    id: u16,
    mode: TunnelMode,
    vni: Option<u32>,
    legacy_subnet: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ControllerPortDesired {
    port: String,
    vid: u16,
    tagged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RoutedInterfaceDesired {
    vid: u16,
    subnet_ipv4: Option<String>,
    subnet_ipv6: Option<String>,
    dhcp: bool,
    router_advertisements: bool,
    name_servers: Vec<String>,
}

fn safe_controller_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() < 16
        && port.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && port != "lo" && port != "eth0" && port != BRIDGE_DEV && port != "br-lan"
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
    vlans: Vec<VlanDesired>,
}

fn desired_state_vlans(store: &StateStore) -> Vec<ApVlans> {
    let snap = store.snapshot(0);
    let mut aps: std::collections::HashMap<String, std::collections::HashMap<u16, TunnelMode>> =
        std::collections::HashMap::new();
    let mut endpoints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut own_local_endpoints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut legacy_local_endpoints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut vlan_meta: std::collections::HashMap<u16, (Option<u32>, Option<String>)> = std::collections::HashMap::new();
    let own_local_field = format!("local_endpoint:{}", store.controller_id());
    for update in snap {
        if let crate::StateKey::UserField { client, field } = &update.key {
            if let Some(vid) = client.strip_prefix("vlan:") {
                if field == "config" {
                    if let Ok(id) = vid.parse::<u16>() {
                        let vni = update.value.get("vni").and_then(serde_json::Value::as_u64).map(|v| v as u32);
                        let legacy_subnet = update.value.get("subnet").and_then(|v| v.as_str()).map(std::string::ToString::to_string);
                        vlan_meta.insert(id, (vni, legacy_subnet));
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
            } else if field.starts_with("profile:") {
                let mode = update.value.get("tunnel_mode")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(TunnelMode::LocalBreakout);
                let mut vids: Vec<u16> = Vec::new();
                if let Some(vid) = update.value.get("vlan").and_then(serde_json::Value::as_u64).and_then(|v| u16::try_from(v).ok()) {
                    vids.push(vid);
                }
                if let Some(arr) = update.value.get("dynamic_vlans").and_then(|v| v.as_array()) {
                    for vid in arr.iter().filter_map(serde_json::Value::as_u64).filter_map(|v| u16::try_from(v).ok()) {
                        vids.push(vid);
                    }
                }
                if !vids.is_empty() {
                    let ent = aps.entry(client.clone()).or_default();
                    for vid in vids {
                        ent.entry(vid).or_insert(mode.clone());
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    for (client, vids) in aps {
        let endpoint = endpoints.get(&client).cloned().unwrap_or_default();
        if vids.is_empty() || endpoint.is_empty() { continue; }
        let local_endpoint = own_local_endpoints
            .get(&client)
            .or_else(|| legacy_local_endpoints.get(&client))
            .cloned()
            .unwrap_or_default();
        let mut list: Vec<VlanDesired> = vids.into_iter().filter_map(|(id, mode)| {
            let (vni, legacy_subnet) = vlan_meta.get(&id)?;
            Some(VlanDesired { id, mode, vni: *vni, legacy_subnet: legacy_subnet.clone() })
        }).collect();
        list.sort_by_key(|v| v.id);
        if !list.is_empty() {
            out.push(ApVlans { name: client, endpoint, local_endpoint, vlans: list });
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
        if vid == 0 || vid > crate::VLAN_ID_MAX { continue; }
        if let Some(arr) = update.value.get("controller_ports").and_then(|v| v.as_array()) {
            for cp in arr {
                let Some(port) = cp.get("port").and_then(|v| v.as_str()) else { continue };
                let port = port.trim();
                if !safe_controller_port(port) { continue; }
                let tagged = cp.get("tagged").and_then(serde_json::Value::as_bool).unwrap_or(false);
                out.push(ControllerPortDesired { port: port.to_string(), vid, tagged });
            }
        } else if let Some(port) = update.value.get("controller_port").and_then(|v| v.as_str()) {
            let port = port.trim();
            if safe_controller_port(port) {
                let tagged = update.value.get("tagged").and_then(serde_json::Value::as_bool).unwrap_or(false);
                out.push(ControllerPortDesired { port: port.to_string(), vid, tagged });
            }
        }
    }
    out.sort_by(|a, b| a.port.cmp(&b.port).then(a.vid.cmp(&b.vid)));
    out.dedup();
    out
}

fn desired_routed_interfaces(store: &StateStore) -> Vec<RoutedInterfaceDesired> {
    let mut out = Vec::new();
    for update in store.snapshot(0) {
        let crate::StateKey::UserField { client, field } = &update.key else { continue };
        if field != "config" { continue; }
        let Some(vid_s) = client.strip_prefix("vlan:") else { continue };
        let Ok(vid) = vid_s.parse::<u16>() else { continue };
        if vid == 0 || vid > crate::VLAN_ID_MAX { continue; }
        let Some(ri) = update.value.get("routed_interface").and_then(|v| v.as_object()) else { continue };
        let subnet_ipv4 = ri.get("subnet_ipv4").and_then(|v| v.as_str()).map(std::string::ToString::to_string);
        let subnet_ipv6 = ri.get("subnet_ipv6").and_then(|v| v.as_str()).map(std::string::ToString::to_string);
        let dhcp = ri.get("dhcp").and_then(serde_json::Value::as_bool).unwrap_or(false);
        let router_advertisements = ri.get("router_advertisements")
            .or_else(|| ri.get("ra"))
            .and_then(serde_json::Value::as_bool).unwrap_or(false);
        let name_servers = ri.get("name_servers")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(std::string::ToString::to_string)).collect())
            .unwrap_or_default();
        out.push(RoutedInterfaceDesired {
            vid, subnet_ipv4, subnet_ipv6, dhcp, router_advertisements, name_servers,
        });
    }
    out.sort_by_key(|r| r.vid);
    out
}

fn parse_ipv4_cidr(cidr: &str) -> Option<(u32, u8)> {
    let (addr, prefix_s) = cidr.split_once('/')?;
    let addr: Ipv4Addr = addr.parse().ok()?;
    let prefix: u8 = prefix_s.parse().ok()?;
    if prefix > 32 { return None; }
    let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
    Some((u32::from(addr) & mask, prefix))
}

/// Legacy controller deployments put the overlay IPv4 address on br100
/// (e.g. 10.255.100.44/24) while routed interfaces now own per-VLAN
/// subinterfaces (br100.100 with 10.255.100.1/24). The duplicate connected
/// route makes the kernel pick the untagged bridge device for replies, so
/// client traffic breaks. Return addresses on br100 that collide with a
/// configured routed-interface IPv4 subnet.
fn br100_conflicting_ipv4_addrs(
    ip_addr_output: &str,
    routed: &[RoutedInterfaceDesired],
) -> Vec<String> {
    let subnets: Vec<(u32, u8)> = routed
        .iter()
        .filter_map(|ri| ri.subnet_ipv4.as_deref())
        .filter_map(parse_ipv4_cidr)
        .collect();
    if subnets.is_empty() {
        return Vec::new();
    }
    let mut conflicts = Vec::new();
    for line in ip_addr_output.lines() {
        let mut toks = line.split_whitespace();
        let mut cidr = None;
        while let Some(tok) = toks.next() {
            if tok == "inet" {
                cidr = toks.next();
                break;
            }
        }
        let Some(cidr) = cidr else { continue };
        let Some((ip_s, prefix_s)) = cidr.split_once('/') else { continue };
        let Ok(ip) = ip_s.parse::<Ipv4Addr>() else { continue };
        let Ok(prefix) = prefix_s.parse::<u8>() else { continue };
        if prefix > 32 {
            continue;
        }
        let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
        let network = u32::from(ip) & mask;
        if subnets.iter().any(|&(net, p)| p == prefix && net == network) {
            conflicts.push(cidr.to_string());
        }
    }
    conflicts
}

fn parse_ipv6_cidr(cidr: &str) -> Option<(u128, u8)> {
    let (addr, prefix_s) = cidr.split_once('/')?;
    let addr: Ipv6Addr = addr.parse().ok()?;
    let prefix: u8 = prefix_s.parse().ok()?;
    if prefix > 128 { return None; }
    let mask = if prefix == 0 { 0 } else { !0u128 << (128 - prefix) };
    Some((u128::from(addr) & mask, prefix))
}

fn controller_index_and_count(store: &StateStore) -> (usize, usize) {
    let controllers: Vec<String> = store.snapshot(0).into_iter().find_map(|u| {
        if let crate::StateKey::UserField { client, field } = &u.key {
            if client == "ha" && field == "controllers" {
                return serde_json::from_value::<Vec<String>>(u.value).ok();
            }
        }
        None
    }).unwrap_or_default();
    let n = controllers.len().max(1);
    let idx = controllers.iter().position(|c| c == store.controller_id()).unwrap_or(0);
    (idx, n)
}

const CONTROLLER_INTERNAL_OFFSET_BASE: u32 = 2;
const OVERLAY_OCTET_BASE: u8 = 44;
const ANYCAST_GATEWAY_MAC_HEAD: [u8; 2] = [0x7a, 0x5e];
const ANYCAST_GATEWAY_MAC_TAIL: [u8; 2] = [0x1e, 0x5a];
const RADVD_RDNSS_LIFETIME_S: u32 = 3600;
const VXLAN_DEV: &str = "vxlan100";
const BRIDGE_DEV: &str = "br100";

const ENDPOINT_TAG_MASK: u32 = 0x0fff;
const MIN_ROUTED_PREFIX_LEN: u8 = 22;
const MAX_IPV4_PREFIX_LEN: u8 = 32;

fn controller_internal_offset(index: usize) -> u32 {
    (index as u32).saturating_add(CONTROLLER_INTERNAL_OFFSET_BASE)
}

/// Shared locally-administered anycast gateway MAC for a routed VLAN.
/// Both controllers program the same MAC on br100.<vid> so the gateway
/// MAC/IP pair survives controller failover.
///
/// Not in the 02:00:00:00:* block: everything tests on 02:00:00:00:* —
/// it is the default hand-picked MAC for anything locally administered —
/// so a gateway there is one `ip link set address` away from colliding
/// with some device's real MAC. And a shared MAC means a shared EUI-64:
/// any host that autoconfigs on the segment mints the same
/// `::ff:fe00`:<vlan> address and then the kernels fight over it.
/// The middle two octets are the VLAN big-endian so VLANs never share a
/// gateway MAC; the fixed head/tail make it unicast (bit 0 clear) and
/// locally administered (bit 1 set).
pub(crate) fn anycast_gateway_mac(vlan: u16) -> [u8; 6] {
    let [hi, lo] = vlan.to_be_bytes();
    [
        ANYCAST_GATEWAY_MAC_HEAD[0],
        ANYCAST_GATEWAY_MAC_HEAD[1],
        hi,
        lo,
        ANYCAST_GATEWAY_MAC_TAIL[0],
        ANYCAST_GATEWAY_MAC_TAIL[1],
    ]
}

fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn routed_runtime_line(ri: &RoutedInterfaceDesired) -> String {
    format!(
        "{} {} {} {} {} {}",
        ri.vid,
        ri.subnet_ipv4.as_deref().unwrap_or("-"),
        ri.subnet_ipv6.as_deref().unwrap_or("-"),
        i32::from(ri.dhcp),
        i32::from(ri.router_advertisements),
        if ri.name_servers.is_empty() { "-".to_string() } else { ri.name_servers.join(",") },
    )
}

fn parse_routed_runtime(text: &str) -> std::collections::BTreeMap<u16, String> {
    let mut map = std::collections::BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let Some(vid_s) = line.split_whitespace().next() else { continue };
        if let Ok(vid) = vid_s.parse::<u16>() {
            map.insert(vid, line.to_string());
        }
    }
    map
}

fn write_file_atomic_if_changed(path: &str, content: &str) -> bool {
    if std::fs::read_to_string(path).ok().as_deref() == Some(content) {
        return false;
    }
    if let Err(e) = write_file_atomic(path, content) {
        eprintln!("tunnel_state: write {path} failed: {e}");
        return false;
    }
    true
}

fn service_active(name: &str) -> bool {
    run_cmd(&format!("systemctl is-active --quiet {name} 2>/dev/null")).0
}

fn reconcile_service(name: &str, should_run: bool, changed: bool, had_config: bool) {
    if should_run {
        if service_active(name) {
            if changed {
                run_cmd(&format!("systemctl restart {name} 2>/dev/null"));
            }
        } else {
            run_cmd(&format!("systemctl start {name} 2>/dev/null"));
        }
    } else if (changed || had_config) && service_active(name) {
        run_cmd(&format!("systemctl stop {name} 2>/dev/null"));
    }
}

fn render_radvd_conf(interfaces: &[RoutedInterfaceDesired]) -> String {
    let mut out = String::new();
    for ri in interfaces {
        if !ri.router_advertisements { continue; }
        let Some(subnet) = &ri.subnet_ipv6 else { continue };
        let Some((network, prefix)) = parse_ipv6_cidr(subnet) else { continue };
        let ns: Vec<String> = ri.name_servers.iter()
            .filter(|s| s.parse::<Ipv6Addr>().is_ok())
            .cloned().collect();
        if ns.is_empty() { continue; }
        out.push_str(&format!(
            "interface br100.{vid}\n{{\n  AdvSendAdvert on;\n  AdvRASolicitedUnicast on;\n  AdvManagedFlag off;\n  AdvOtherConfigFlag off;\n  prefix {}/{} {{\n    AdvOnLink on;\n    AdvAutonomous on;\n  }};\n  RDNSS {} {{\n    AdvRDNSSLifetime {};\n  }};\n}};\n",
            Ipv6Addr::from(network),
            prefix,
            ns.join(" "),
            RADVD_RDNSS_LIFETIME_S,
            vid = ri.vid,
        ));
    }
    out
}

fn vlan_host_ip(subnet: &str, last_octet: u8) -> Option<(String, u8)> {
    let (addr, prefix_s) = subnet.split_once('/')?;
    let base: std::net::Ipv4Addr = addr.parse().ok()?;
    let prefix: u8 = prefix_s.parse().ok()?;
    // Support VLAN subnets up to /22 (enough for >1000 clients per VLAN)
    // while rejecting unaligned or malformed bases.
    if !(MIN_ROUTED_PREFIX_LEN..=MAX_IPV4_PREFIX_LEN).contains(&prefix) { return None; }
    let host_bits = 32 - u32::from(prefix);
    let base_u32 = u32::from(base);
    let host_mask = (1u32 << host_bits) - 1;
    if base_u32 & host_mask != 0 { return None; }
    let host = u32::from(last_octet);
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
    let mut h = crate::wire::FNV1A_OFFSET_BASIS;
    for b in endpoint.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(crate::wire::FNV1A_PRIME);
    }
    format!("h{:03x}", h & ENDPOINT_TAG_MASK)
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

/// The controller's overlay (br100) IPv4 last octet: same rule the tunnel
/// dataplane uses, so the CLI can display the address without duplicating
/// the derivation. Public for `show controllers`.
#[must_use] pub fn overlay_octet(my_lan_ip: &str, controller_id: &str) -> u8 {
    if let Ok(v4) = my_lan_ip.parse::<Ipv4Addr>() {
        return v4.octets()[3];
    }
    let digits: String = controller_id
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    if let Ok(n) = digits.parse::<u8>() {
        return OVERLAY_OCTET_BASE.saturating_add(n);
    }
    OVERLAY_OCTET_BASE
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

fn write_file_atomic(path: &str, content: &str) -> std::io::Result<()> {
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
        // ProtectSystem=strict may make the parent directory read-only while
        // an existing target file is explicitly in ReadWritePaths.
        std::fs::write(path, content.as_bytes())?;
    }
    Ok(())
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
    let runtime = "/etc/wavetail/controller-ports.runtime";
    if ports.is_empty() && !std::path::Path::new(runtime).exists() {
        return;
    }
    let mut desired: std::collections::BTreeMap<String, Vec<(u16, bool)>> =
        std::collections::BTreeMap::new();
    for p in ports {
        desired.entry(p.port.clone()).or_default().push((p.vid, p.tagged));
    }
    for vids in desired.values_mut() {
        vids.sort_unstable();
        vids.dedup();
    }
    // Detach ports that were previously managed but are no longer configured.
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
            content.push_str(&format!("{port} {vid} {}\n", i32::from(*tagged)));
        }
    }
    if let Err(e) = write_file_atomic(runtime, &content) {
        eprintln!("tunnel_state: write {runtime} failed: {e}");
    }
}

fn reconcile_routed_interfaces(
    store: &Arc<StateStore>,
    routed: &[RoutedInterfaceDesired],
) {
    let runtime = "/etc/wavetail/routed.runtime";
    let old_runtime = std::fs::read_to_string(runtime).unwrap_or_default();
    let had_runtime = std::path::Path::new(runtime).exists();
    if routed.is_empty() && !had_runtime {
        return;
    }
    let (idx, _controllers) = controller_index_and_count(store);
    let internal_off = controller_internal_offset(idx);
    let old_lines = parse_routed_runtime(&old_runtime);
    let mut ra_ifaces: Vec<String> = Vec::new();
    for ri in routed {
        let vif = format!("br100.{}", ri.vid);
        if !std::path::Path::new(&format!("/sys/class/net/{vif}")).exists() {
            run_cmd(&format!("ip link add link br100 name {vif} type vlan id {}", ri.vid));
        }
        let want_mac = format_mac(anycast_gateway_mac(ri.vid));
        let cur_mac = std::fs::read_to_string(format!("/sys/class/net/{vif}/address"))
            .unwrap_or_default();
        if cur_mac.trim() != want_mac {
            run_cmd(&format!("ip link set dev {vif} address {want_mac}"));
        }
        // Static addresses only: no SLAAC on a routed subinterface. The
        // kernel would otherwise mint an EUI-64 from the (shared) gateway
        // MAC when it sees an RA, and then fight any other holder of that
        // address ("advertised our address"). accept_ra is per-interface,
        // IPv6 forwarding on the host is unaffected.
        run_cmd(&format!(
            "cat /proc/sys/net/ipv6/conf/{vif}/accept_ra >/dev/null 2>&1 && echo 0 > /proc/sys/net/ipv6/conf/{vif}/accept_ra || true"
        ));
        run_cmd(&format!("ip link set {vif} up"));
        let line = routed_runtime_line(ri);
        if old_lines.get(&ri.vid) != Some(&line) {
            run_cmd(&format!("ip addr flush dev {vif}"));
            run_cmd(&format!("ip -6 addr flush dev {vif}"));
        }
        // Purge an address the kernel may have autoconfed before this
        // hardening existed (idempotent; no-op on a clean interface).
        if ri.subnet_ipv6.is_some() {
            run_cmd(&format!(
                "ip -6 addr flush dev {vif} scope global dynamic 2>/dev/null || true"
            ));
        }
        if let Some(subnet) = &ri.subnet_ipv4 {
            if let Some((network, prefix)) = parse_ipv4_cidr(subnet) {
                let gateway = Ipv4Addr::from(network.saturating_add(1));
                let internal = Ipv4Addr::from(network.saturating_add(internal_off));
                run_cmd(&format!("ip addr replace {gateway}/{prefix} dev {vif}"));
                run_cmd(&format!("ip addr replace {internal}/{prefix} dev {vif}"));
            }
        }
        if let Some(subnet) = &ri.subnet_ipv6 {
            if let Some((network, prefix)) = parse_ipv6_cidr(subnet) {
                let gateway = Ipv6Addr::from(network.saturating_add(1));
                let internal = Ipv6Addr::from(network.saturating_add(u128::from(internal_off)));
                // Anycast gateway address is shared by controllers on the
                // same segment; skip DAD so it is usable on every controller.
                run_cmd(&format!("ip -6 addr replace {gateway}/{prefix} dev {vif} nodad"));
                run_cmd(&format!("ip -6 addr replace {internal}/{prefix} dev {vif}"));
                if ri.router_advertisements { ra_ifaces.push(vif.clone()); }
            }
        }
        run_cmd(&format!("bridge vlan add dev br100 vid {} self 2>/dev/null", ri.vid));
    }
    // Drop legacy overlay addresses on br100 that duplicate a routed
    // subinterface's subnet, but leave unrelated operator addresses alone.
    let (ok, addr_out) = run_cmd("ip -4 -o addr show dev br100 2>/dev/null");
    if ok {
        for cidr in br100_conflicting_ipv4_addrs(&addr_out, routed) {
            run_cmd(&format!("ip addr del {cidr} dev br100 2>/dev/null || true"));
        }
    }
    for old_vid in old_lines.keys() {
        if !routed.iter().any(|r| r.vid == *old_vid) {
            run_cmd(&format!("ip link del br100.{old_vid} 2>/dev/null"));
        }
    }
    let new_runtime = routed
        .iter()
        .map(routed_runtime_line)
        .collect::<Vec<_>>()
        .join("\n");
    let radvd_conf = render_radvd_conf(routed);
    let radvd_changed = write_file_atomic_if_changed(
        "/etc/radvd.conf",
        if radvd_conf.is_empty() { "# no routed IPv6 interfaces\n" } else { &radvd_conf },
    );
    let runtime_changed = new_runtime != old_runtime;
    if runtime_changed {
        if new_runtime.is_empty() {
            let _ = std::fs::remove_file(runtime);
        } else if let Err(e) = write_file_atomic(runtime, &new_runtime) {
            eprintln!("tunnel_state: write {runtime} failed: {e}");
        }
    }
    let ra_changed = runtime_changed || radvd_changed;
    reconcile_service("radvd", !ra_ifaces.is_empty(), ra_changed, had_runtime);
}

#[allow(clippy::too_many_lines)]
fn reconcile_vlans(
    store: &Arc<StateStore>,
    my_lan_ip: &str,
    aps: &[ApVlans],
    controller_ports: &[ControllerPortDesired],
    routed_interfaces: &[RoutedInterfaceDesired],
 ) {
    let eth_mtu = crate::ETH_MTU;
    let vxlan_port = crate::VXLAN_DST_PORT;
    let jumbo = crate::UNDERLAY_JUMBO_MTU;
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
    reconcile_routed_interfaces(store, routed_interfaces);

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
                    run_cmd(&format!("ip link add {dev} mtu {eth_mtu} type vxlan id {vni} local {local_ip} dstport {vxlan_port} nolearning{mac_arg}"));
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
                        let kind = if local_ip.contains(':') { "ip6gretap" } else { "gretap" };
                        run_cmd(&format!("ip link add {dev} type {kind} local {local_ip} remote {} ikey {vid} okey {vid}", ap.endpoint));
                    }
                    if splitmac {
                        run_cmd(&format!("ip link set {dev} nomaster 2>/dev/null"));
                        run_cmd(&format!("ip link set {dev} mtu {jumbo} 2>/dev/null"));
                        run_cmd(&format!("ip link set {dev} up"));
                    } else {
                        run_cmd(&format!("ip link set {dev} mtu {eth_mtu} 2>/dev/null"));
                        run_cmd(&format!("ip link set {dev} master br100 2>/dev/null"));
                        run_cmd(&format!("ip link set {dev} up"));
                        bridge_port_vlan(&dev, *vid);
                        run_cmd(&format!("bridge vlan add dev br100 vid {vid} self 2>/dev/null"));
                    }
                }
            }
            TunnelMode::LocalBreakout => {}
        }
        // Rollout compatibility for old global `subnet`: per-device
        // br100.<vid> address derived from the underlay last octet. New
        // routed-interface entries own their subinterface addresses.
        if !routed_interfaces.iter().any(|r| r.vid == *vid) {
            if let Some(subnet) = &v.legacy_subnet {
                if let Some((ip, prefix)) = vlan_host_ip(subnet, last_octet) {
                    let vif = format!("br100.{vid}");
                    if !std::path::Path::new(&format!("/sys/class/net/{vif}")).exists() {
                        run_cmd(&format!("ip link add link br100 name {vif} type vlan id {vid}"));
                    }
                    run_cmd(&format!("ip link set {vif} up"));
                    run_cmd(&format!("ip addr replace {ip}/{prefix} dev {vif}"));
                    run_cmd(&format!("bridge vlan add dev br100 vid {vid} self 2>/dev/null"));
                }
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
        .filter(|(_, v)| !matches!(v.mode, TunnelMode::LocalBreakout))
        .map(|(id, _)| *id)
        .collect();
    for p in controller_ports {
        if !split_trunk.contains(&p.vid) {
            split_trunk.push(p.vid);
        }
    }
    for r in routed_interfaces {
        if !split_trunk.contains(&r.vid) {
            split_trunk.push(r.vid);
        }
    }
    split_trunk.sort_unstable();
    split_trunk.dedup();
    if let Some(vid) = split_vid {
        let mut content = format!("{vid}\n");
        for other in split_trunk.iter().copied().filter(|v| *v != vid) {
            content.push_str(&format!("{other}\n"));
        }
        if let Err(e) = write_file_atomic("/etc/wavetail/split0.vlan", &content) {
            eprintln!("tunnel_state: write split0.vlan failed: {e}");
        }
        if std::path::Path::new("/sys/class/net/split0").exists() {
            run_cmd("ip link set split0 master br100 2>/dev/null");
            run_cmd("ip link set split0 up 2>/dev/null");
            ensure_bridge_hairpin("split0");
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
        let _ = std::fs::remove_file("/etc/wavetail/split0.vlan");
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
}

/// Per-VLAN routed interfaces hold one kernel neighbour per client (and
/// IPv6 clients have both a link-local and a global entry). The kernel
/// defaults (1024 max) overflow during a 1024-client join storm, dropping
/// NA/ARP and spamming `ndisc_cache` overflow warnings. Size the tables for
/// well over the per-controller client population.
const NEIGH_GC_THRESH1: u32 = 2048;
const NEIGH_GC_THRESH2: u32 = 4096;
const NEIGH_GC_THRESH3: u32 = 8192;

/// Base for unique XFRM policy reqids, derived per `IPsec` peer slot: reqid
/// = `REQID_BASE` + 2*slot (+1 for the child SA pair). Kept well above any
/// manually assigned reqid to avoid collisions.
const REQID_BASE: u32 = 18000;

fn tune_neighbor_tables() {
    for family in ["ipv4", "ipv6"] {
        for (name, value) in [
            ("gc_thresh1", NEIGH_GC_THRESH1),
            ("gc_thresh2", NEIGH_GC_THRESH2),
            ("gc_thresh3", NEIGH_GC_THRESH3),
        ] {
            let path = format!("/proc/sys/net/{family}/neigh/default/{name}");
            let _ = std::fs::write(path, format!("{value}\n"));
        }
    }
}

#[allow(clippy::too_many_lines)]
fn reconcile_blocking(store: &Arc<StateStore>, my_lan_ip: &str) -> Result<(), String> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().map_err(|_| "tunnel reconcile lock")?;
    let eth_mtu = crate::ETH_MTU;
    let vxlan_port = crate::VXLAN_DST_PORT;
    let jumbo = crate::UNDERLAY_JUMBO_MTU;
    tune_neighbor_tables();
    let peers = transport::peers(store, my_lan_ip)?;
    transport::guard(&peers)?;
    let ipsec = apply_ipsec_config(&peers);
    transport::wireguard(&peers)?;
    ipsec?;
    let ap_vlans = desired_state_vlans(store);
    let controller_ports = desired_controller_ports(store);
    let routed_interfaces = desired_routed_interfaces(store);
    if !ap_vlans.is_empty() || !controller_ports.is_empty() || !routed_interfaces.is_empty() {
        reconcile_vlans(store, my_lan_ip, &ap_vlans, &controller_ports, &routed_interfaces);
        return Ok(());
    }
    // Desired controller-side edges are gone: detach stale ports and
    // routed-interface services before the legacy single-mode path.
    reconcile_controller_ports(&[]);
    reconcile_routed_interfaces(store, &[]);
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
        let has_bridge = current.iter().any(|d| d.name == BRIDGE_DEV);
        let has_vxlan = current.iter().any(|d| d.name == VXLAN_DEV);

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
                "ip link add vxlan100 mtu {eth_mtu} type vxlan id 100 local {vxlan_local} dstport {vxlan_port} nolearning{mac_arg} && \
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
            format!("ip link set {name} nomaster 2>/dev/null; ip link set {name} mtu {jumbo} 2>/dev/null; ip link set {name} up 2>/dev/null")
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
        let kind = if local_ip.contains(':') { "ip6gretap" } else { "gretap" };
        let cmd = if *splitmac {
            format!("ip link add {name} type {kind} local {local_ip} remote {ap_ip} && ip link set {name} mtu {jumbo} && ip link set {name} up")
        } else {
            format!("ip link add {name} type {kind} local {local_ip} remote {ap_ip} && ip link set {name} master br100 && ip link set {name} up")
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
        let peer = |name: &str, remote: &str, local: &str| transport::Peer {
            name: name.into(), remote: remote.parse().unwrap(), local: local.parse().unwrap(),
            wireguard: false, public_key: None, mtu: 2000, slot: 0,
        };
        let cfg = render_ipsec_config(&[
            peer("ap1", "2001:db8::43", "2001:db8::44"),
            peer("ap2", "10.0.0.43", "10.0.0.44"),
        ]).unwrap();
        assert!(cfg.contains("  ap-ap1 {"), "{cfg}");
        assert!(cfg.contains("  ap-ap2 {"), "{cfg}");
        assert!(cfg.contains("vxlan-ap1 {"), "{cfg}");
        assert!(cfg.contains("local_addrs = 2001:db8::44"), "{cfg}");
        assert!(cfg.contains("remote_addrs = 10.0.0.43"), "{cfg}");
        assert!(cfg.contains("local_ts = 10.0.0.44/32"), "{cfg}");
        assert!(cfg.contains("remote_ts = [2001:db8::43]/128[udp/4789]"), "{cfg}");
        assert!(cfg.contains("local_ts = 10.0.0.44/32[47]"), "{cfg}");
        // IKE authenticates with the fleet PKI: pubkey on both sides, the
        // controller presents controller.crt, the AP is pinned by name, and
        // no PSK exists anywhere in the config.
        assert!(cfg.contains("auth = pubkey"), "{cfg}");
        assert!(cfg.contains("certs = controller.crt"), "{cfg}");
        assert!(cfg.contains("id = CN=ap1"), "{cfg}");
        assert!(!cfg.contains("auth = psk"), "{cfg}");
        assert!(!cfg.contains("secret"), "{cfg}");
        assert!(!cfg.contains("%any"));
        assert!(render_ipsec_config(&[peer("bad name", "10.0.0.45", "10.0.0.44")]).is_err());
        let names = parse_ipsec_conn_names(&cfg);
        assert_eq!(names, vec!["ap-ap1".to_string(), "ap-ap2".to_string()]);
    }

    #[test]
    fn controller_ipsec_config_is_not_ansible_configuration() {
        let ipsec_role = include_str!("../../ansible/roles/ipsec/tasks/main.yml");
        assert!(ipsec_role.contains("strongswan"), "ipsec role must install strongSwan");
        assert!(!ipsec_role.contains("wavetail.conf"), "IPsec connections are generated by wavetail");
        assert!(!ipsec_role.contains("ap_ipsec"), "IPsec policy belongs in fleet config");
        // The role provisions the swanctl credential directories; the
        // controller symlinks the PKI into them itself.
        assert!(ipsec_role.contains("/etc/swanctl/x509ca"), "ipsec role must create the swanctl credential dirs");
        let ap_role = include_str!("../../ansible/roles/ap/tasks/main.yml");
        assert!(ap_role.contains("strongswan-default"), "AP packages must be installed for current fleet");
        assert!(ap_role.contains("ap_ipsec | default(true)"),
                "legacy fleets may still explicitly gate the strongSwan package install");
        let example = include_str!("../../ansible/inventory.yml.example");
        assert!(example.contains("ap_ipsec"), "inventory example must document the legacy package gate");
        let wavetail_role = include_str!("../../ansible/roles/wavetail/tasks/main.yml");
        assert!(wavetail_role.contains("/etc/swanctl"), "controller unit must allow writing the swanctl tree");
        assert!(!wavetail_role.contains("/etc/swanctl/conf.d "),
                "the unit grants the whole /etc/swanctl tree (certs are installed too)");
        // The AP helper authenticates IKE with the same certificates the
        // agent uses for mTLS — no PSK may survive in its config path.
        let ts = include_str!("../../ap/tunnel-setup.sh");
        assert!(ts.contains("certs = ap.crt"), "AP IKE must present ap.crt");
        assert!(ts.contains("install_ipsec_certs"), "AP must install the swanctl credential symlinks");
        let ipsec_cfg = ts.split("ipsec_config()").nth(1).unwrap()
            .split("\ninstall_ipsec_certs").next().unwrap();
        assert!(!ipsec_cfg.contains("auth = psk"), "ipsec_config must not fall back to PSK");
        // And the controller installs its own credentials before load-all.
        let ts_src = include_str!("tunnel_state.rs");
        assert!(ts_src.contains("install_ipsec_certs"), "controller must install swanctl credentials");
    }

    #[test]
    fn mode_predicates() {
        assert!(TunnelMode::Vxlan.uses_bridge() && TunnelMode::Vxlan.uses_vxlan());
        assert!(TunnelMode::GrePlain.uses_gre() && !TunnelMode::GrePlain.uses_vxlan());
        assert!(TunnelMode::Gre.uses_bridge() && TunnelMode::Gre.is_splitmac());
        assert!(!TunnelMode::GrePlain.is_splitmac());
        assert!(!TunnelMode::LocalBreakout.uses_gre());
        assert!("gre-decrypted".parse::<TunnelMode>().is_ok());
        assert!("bogus".parse::<TunnelMode>().is_err());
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
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:wavetail_5g_102".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre-raw-crypted","ifaces":"wavetail_5g_102"}),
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
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:wavetail_5g_102".into() },
            serde_json::json!({"ifaces":"wavetail_5g_102","ifname":"w5v102","vlan":102,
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
                    field: format!("profile:wavetail_5g_{vid}"),
                },
                serde_json::json!({"vlan":vid,"tunnel_mode":mode,"ifaces":format!("wavetail_5g_{vid}")}),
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
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:wavetail_2g_102".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre-raw-crypted","ifaces":"wavetail_2g_102"}),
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
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:wavetail_2g_102".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre-raw-crypted","ifaces":"wavetail_2g_102"}),
            None,
        );
        let aps = desired_state_vlans(&store);
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].local_endpoint, "10.0.0.44");
    }

    #[test]
    fn desired_routed_interfaces_parses_new_vlan_state() {
        let store = crate::StateStore::new("test");
        store.set_local(
            crate::StateKey::UserField { client: "vlan:100".into(), field: "config".into() },
            serde_json::json!({
                "vlan": 100,
                "vni": 5000,
                "controller_ports": [],
                "routed_interface": {
                    "subnet_ipv4": "10.0.100.0/24",
                    "subnet_ipv6": "2001:db8:100::/64",
                    "dhcp": true,
                    "router_advertisements": true,
                    "name_servers": ["10.0.0.53", "2001:db8::53"]
                }
            }),
            None,
        );
        let routed = desired_routed_interfaces(&store);
        assert_eq!(routed.len(), 1);
        assert_eq!(routed[0].vid, 100);
        assert_eq!(routed[0].subnet_ipv4.as_deref(), Some("10.0.100.0/24"));
        assert_eq!(routed[0].subnet_ipv6.as_deref(), Some("2001:db8:100::/64"));
        assert!(routed[0].dhcp && routed[0].router_advertisements);
        assert_eq!(routed[0].name_servers, vec!["10.0.0.53", "2001:db8::53"]);
    }

    #[test]
    fn routed_interface_renders_router_advertisements_without_dhcpv6() {
        let ri = RoutedInterfaceDesired {
            vid: 100,
            subnet_ipv4: Some("10.0.100.0/24".into()),
            subnet_ipv6: Some("2001:db8:100::/64".into()),
            dhcp: true,
            router_advertisements: true,
            name_servers: vec!["10.0.0.53".into(), "2001:db8::53".into()],
        };
        let ra = render_radvd_conf(&[ri]);
        assert!(ra.contains("interface br100.100"), "{ra}");
        assert!(ra.contains("AdvRASolicitedUnicast on;"), "{ra}");
        assert!(ra.contains("RDNSS 2001:db8::53"), "{ra}");
        assert!(ra.contains("prefix 2001:db8:100::/64"), "{ra}");
        assert!(!ra.contains("DHCPv6") && !ra.contains("AdvManagedFlag on") && !ra.contains("AdvOtherConfigFlag on"), "{ra}");
        let disabled = RoutedInterfaceDesired {
            vid: 101,
            subnet_ipv4: Some("10.0.101.0/24".into()),
            subnet_ipv6: Some("2001:db8:101::/64".into()),
            dhcp: false,
            router_advertisements: false,
            name_servers: vec!["10.0.0.53".into(), "2001:db8::53".into()],
        };
        assert!(render_radvd_conf(&[disabled]).trim().is_empty());
    }

    #[test]
    fn routed_interface_address_plan_reserves_gateway_and_controllers() {
        assert_eq!(controller_internal_offset(0), 2);
        assert_eq!(controller_internal_offset(1), 3);
        let m100 = anycast_gateway_mac(100);
        // Not in the 02:00:00:00:* block everything tests on, and the VLAN
        // is encoded so VLANs never share a gateway MAC.
        assert!(!m100.starts_with(&[0x02, 0x00, 0x00, 0x00]),
            "gateway MAC must avoid the universal 02:00:00:00 hand-set MAC block");
        assert_eq!(&m100[2..4], &100u16.to_be_bytes());
        assert_eq!(&anycast_gateway_mac(101)[2..4], &101u16.to_be_bytes());
        assert_eq!(m100[0] & 0x01, 0, "anycast gateway MAC must be unicast");
        assert_ne!(m100[0] & 0x02, 0, "anycast gateway MAC must be locally administered");
        assert_ne!(anycast_gateway_mac(100), anycast_gateway_mac(101));
        let line = routed_runtime_line(&RoutedInterfaceDesired {
            vid: 100,
            subnet_ipv4: Some("10.0.100.0/24".into()),
            subnet_ipv6: Some("2001:db8:100::/64".into()),
            dhcp: true,
            router_advertisements: true,
            name_servers: vec!["10.0.0.53".into()],
        });
        let parsed = parse_routed_runtime(&line);
        assert_eq!(parsed.get(&100).map(String::as_str), Some(line.as_str()));
    }

    #[test]
    fn routed_interface_reconcile_contract_and_packages() {
        let ts = include_str!("../src/tunnel_state.rs");
        assert!(ts.contains("reconcile_routed_interfaces"), "routed-interface reconcile missing");
        assert!(ts.contains("anycast_gateway_mac(ri.vid)"),
            "routed-interface reconcile must program the shared anycast gateway MAC");
        assert!(ts.contains("ip link set dev {vif} address {want_mac}"),
            "routed-interface reconcile must set the gateway MAC on br100.<vid>");
        // No SLAAC on routed subinterfaces: the kernel would mint an EUI-64
        // from the shared gateway MAC and fight other holders of it.
        assert!(ts.contains("/accept_ra || true"),
            "routed subinterface must disable accept_ra (static addresses only)");
        assert!(ts.contains("scope global dynamic"),
            "routed-interface reconcile must purge any kernel-autoconfed address");
        assert!(ts.contains("AdvRASolicitedUnicast on;"), "RA solicited unicast required");
        assert!(ts.contains("RDNSS"), "RDNSS required");
        assert!(ts.contains("/etc/radvd.conf"));
        let role = include_str!("../../ansible/roles/wavetail/tasks/main.yml");
        assert!(role.contains("radvd"), "controller role must install the RA daemon");
        assert!(role.contains("/etc/radvd.conf"),
            "controller unit must allow writing RA config");
    }

    #[test]
    fn br100_conflicting_ipv4_addrs_removes_only_duplicate_routed_subnets() {
        let routed = vec![RoutedInterfaceDesired {
            vid: 100,
            subnet_ipv4: Some("10.255.100.0/24".into()),
            subnet_ipv6: None,
            dhcp: true,
            router_advertisements: false,
            name_servers: Vec::new(),
        }];
        let out = "\
4: br100    inet 10.255.100.44/24 scope global br100\\       valid_lft forever preferred_lft forever
4: br100    inet 192.168.50.1/24 scope global secondary br100\\       valid_lft forever preferred_lft forever
";
        assert_eq!(
            br100_conflicting_ipv4_addrs(out, &routed),
            vec!["10.255.100.44/24".to_string()]
        );
        assert!(br100_conflicting_ipv4_addrs(out, &[]).is_empty());
    }

    #[test]
    fn discover_finds_loopback() {
        // any Linux box has lo at minimum; kinds must not panic
        let devs = discover_devices();
        assert!(!devs.is_empty());
    }
}

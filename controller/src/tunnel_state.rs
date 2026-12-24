// Controller tunnel state machine - event-driven reconcile.
// Triggered by wifictl reload (API POST /v1/admin/reload).
// IPsec via vici (rustici, direct unix socket) — no CLI parsing.
// Tunnel devices via iproute2 commands (netlink wrapper would be better).

use rustici::client::Client;
use rustici::wire::Message;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::Arc;

use crate::StateStore;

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
            "local_breakout" => Some(Self::LocalBreakout),
            "vxlan" => Some(Self::Vxlan),
            "gre-plain" => Some(Self::GrePlain),
            "gre" => Some(Self::Gre),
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
    let mut local_endpoints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut modes: std::collections::HashMap<String, TunnelMode> = std::collections::HashMap::new();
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
            crate::StateKey::UserField { client, field }
                if field == "local_endpoint"
                    || field == &format!("local_endpoint:{}", store.controller_id()) =>
            {
                if let Some(ip) = update.value.as_str() {
                    local_endpoints.insert(client.clone(), ip.to_string());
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
        let local_ip = local_endpoints.get(&client).cloned().unwrap_or_default();
        // Default when no profile specifies a mode: local_breakout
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

pub fn discover_lan_ip() -> Option<String> {
    let output = Command::new("sh")
        .arg("-c")
        .arg("ip -4 addr show eth0 | grep -oE '10\\.255\\.5\\.[0-9]+' | head -1")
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

/// Load connection definitions and credentials from the swanctl conf dir,
/// then initiate the tunnel SAs. Errors are non-fatal for reconcile: the
/// loop re-runs and retries.
fn vici_provision() -> Result<(), String> {
    let mut cli = Client::connect(VICI_SOCKET).map_err(|e| e.to_string())?;
    // load-all re-reads creds + conns in one shot (strongSwan >= 5.9)
    let resp = cli.call("load-all", &Message::new()).or_else(|_| {
        // fall back to the split commands for older daemons
        let mut cli2 = Client::connect(VICI_SOCKET).map_err(|e| e.to_string())?;
        cli2.call("load-creds", &Message::new()).map_err(|e| e.to_string())?;
        cli2.call("load-conns", &Message::new()).map_err(|e| e.to_string())
    })?;
    let _ = resp;
    for child in ["vxlan-0", "vxlan-1"] {
        let req = Message::new().kv_str("child", child);
        let _ = cli.call("initiate", &req).map_err(|e| e.to_string())?;
    }
    Ok(())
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
    let mut local_endpoints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut vlans: std::collections::HashMap<u16, VlanDesired> = std::collections::HashMap::new();
    for update in snap {
        if let crate::StateKey::UserField { client, field } = &update.key {
            if let Some(vid) = client.strip_prefix("vlan:") {
                if field == "config" {
                    if let Ok(id) = vid.parse::<u16>() {
                        let mode = update.value.get("tunnel_mode").and_then(|v| v.as_str()).and_then(TunnelMode::from_str).unwrap_or(TunnelMode::LocalBreakout);
                        let vni = update.value.get("vni").and_then(|v| v.as_u64()).map(|v| v as u32);
                        let subnet = update.value.get("subnet").and_then(|v| v.as_str()).map(|s| s.to_string());
                        vlans.insert(id, VlanDesired { id, mode, vni, subnet });
                    }
                }
            } else if field == "endpoint" {
                if let Some(ip) = update.value.as_str() {
                    endpoints.insert(client.clone(), ip.to_string());
                }
            } else if field == "local_endpoint"
                || field == &format!("local_endpoint:{}", store.controller_id())
            {
                if let Some(ip) = update.value.as_str() {
                    local_endpoints.insert(client.clone(), ip.to_string());
                }
            } else if field == "fleet" {
                let ipsec = update.value.get("ap_ipsec").and_then(|v| v.as_bool()).unwrap_or(false);
                let ent = aps.entry(client.clone()).or_insert((false, std::collections::HashSet::new()));
                ent.0 = ipsec;
            } else if field.starts_with("profile:") {
                if let Some(vid) = update.value.get("vlan").and_then(|v| v.as_u64()).and_then(|v| u16::try_from(v).ok()) {
                    if let Some(ent) = aps.get_mut(client) {
                        ent.1.insert(vid);
                    } else {
                        aps.insert(client.clone(), (false, [vid].into_iter().collect()));
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    for (client, (ipsec, vids)) in aps {
        let endpoint = endpoints.get(&client).cloned().unwrap_or_default();
        if vids.is_empty() || endpoint.is_empty() { continue; }
        let local_endpoint = local_endpoints.get(&client).cloned().unwrap_or_default();
        let mut list: Vec<VlanDesired> = vids.into_iter().filter_map(|id| vlans.get(&id).cloned()).collect();
        list.sort_by_key(|v| v.id);
        if !list.is_empty() {
            out.push(ApVlans { name: client, endpoint, local_endpoint, ipsec, vlans: list });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn vlan_host_ip(subnet: &str, last_octet: u8) -> Option<(String, u8)> {
    let (addr, prefix_s) = subnet.split_once('/')?;
    let base: std::net::Ipv4Addr = addr.parse().ok()?;
    let prefix: u8 = prefix_s.parse().ok()?;
    if prefix > 32 { return None; }
    let mut o = base.octets();
    if prefix >= 24 {
        o[3] = last_octet;
    } else {
        return None;
    }
    Some((std::net::Ipv4Addr::from(o).to_string(), prefix))
}

fn endpoint_tag(endpoint: &str) -> String {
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

fn reconcile_vlans(store: &Arc<StateStore>, my_lan_ip: &str, aps: &[ApVlans], charon: bool) -> Result<(), String> {
    let last_octet: u8 = overlay_octet(my_lan_ip, store.controller_id());
    // Any IPsec is per-AP global; provision/terminate via vici.
    let any_ipsec = aps.iter().any(|a| a.ipsec);
    match (any_ipsec, charon) {
        (true, true) => { if let Err(e) = vici_provision() { eprintln!("tunnel-state: vici provision failed: {e}"); } }
        (false, true) => {
            let _ = vici_terminate("ctl-0");
            let _ = vici_terminate("ctl-1");
        }
        _ => {}
    }
    if !charon { sweep_orphaned_xfrm(); }

    // Ensure VLAN-aware bridge exists.
    if !std::path::Path::new("/sys/class/net/br100").exists() {
        run_cmd("ip link add br100 type bridge");
    }
    run_cmd("ip link set dev br100 up");
    run_cmd("ip link set dev br100 type bridge vlan_filtering 1 2>/dev/null");
    // Local EVPN Type-2 registry port: FRR advertise-all-vni exports local
    // client FDB/neighbor entries from this dummy bridge port.
    if !std::path::Path::new("/sys/class/net/vxclients").exists() {
        run_cmd("ip link add vxclients type dummy");
    }
    run_cmd("ip link set vxclients master br100 2>/dev/null");
    run_cmd("ip link set vxclients up 2>/dev/null");
    run_cmd("bridge vlan del dev vxclients vid 1 2>/dev/null");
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
                run_cmd(&format!("bridge vlan add dev vxclients vid {vid} 2>/dev/null"));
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
                        ok = good && remote_present(&out, &ap.endpoint);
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
    // attaches it to br100. Put it in the split-MAC VLAN (dev uses one).
    let split_vid = all_vlans.iter().find(|(_, v)| v.mode.is_splitmac()).map(|(id, _)| *id);
    if let Some(vid) = split_vid {
        let _ = std::fs::write("/etc/wifictl/split0.vlan", format!("{vid}\n"));
        if std::path::Path::new("/sys/class/net/split0").exists() {
            run_cmd("ip link set split0 master br100 2>/dev/null");
            run_cmd("ip link set split0 up 2>/dev/null");
            bridge_port_vlan("split0", vid);
            run_cmd(&format!("bridge vlan add dev br100 vid {vid} self 2>/dev/null"));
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
    disable_bridge_unknown_unicast_flood();
    Ok(())
}

fn reconcile_blocking(store: &Arc<StateStore>, my_lan_ip: &str) -> Result<(), String> {
    let charon = charon_alive();
    let ap_vlans = desired_state_vlans(store);
    if !ap_vlans.is_empty() {
        return reconcile_vlans(store, my_lan_ip, &ap_vlans, charon);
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

        // Phase 2: IPsec — provision or terminate via vici.
        // Per-AP ipsec: provision if ANY AP wants it (SAs are per-controller-
        // pair, shared by all APs behind the same tunnels).
        let any_ipsec = desired.iter().any(|(_, _, i, _, _, _)| *i);
        match (any_ipsec, charon) {
            (true, true) => {
                if let Err(e) = vici_provision() {
                    eprintln!("tunnel-state: vici provision failed: {e}");
                }
            }
            (true, false) => {
                eprintln!("tunnel-state: ap_ipsec desired but charon is down — kernel sweep will run");
            }
            (false, true) => {
                if let Err(e) = vici_terminate("ctl-0") { eprintln!("vici terminate ctl-0: {e}"); }
                if let Err(e) = vici_terminate("ctl-1") { eprintln!("vici terminate ctl-1: {e}"); }
            }
            (false, false) => {}
        }

        // Phase 3: nomaster old devices from the bridge (graceful)
        if !mode.uses_vxlan() && has_vxlan {
            run_cmd("ip link set vxlan100 nomaster 2>/dev/null");
        }

        // Phase 4: orphaned kernel xfrm (charon gone, state remains)
        if !charon {
            sweep_orphaned_xfrm();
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
    fn mode_predicates() {
        assert!(TunnelMode::Vxlan.uses_bridge() && TunnelMode::Vxlan.uses_vxlan());
        assert!(TunnelMode::GrePlain.uses_gre() && !TunnelMode::GrePlain.uses_vxlan());
        assert!(TunnelMode::Gre.uses_bridge() && TunnelMode::Gre.is_splitmac());
        assert!(!TunnelMode::GrePlain.is_splitmac());
        assert!(!TunnelMode::LocalBreakout.uses_gre());
        assert!(TunnelMode::from_str("gre-plain").is_some());
        assert!(TunnelMode::from_str("bogus").is_none());
    }

    #[test]
    fn desired_vlans_from_state() {
        let store = crate::StateStore::new("test");
        store.set_local(
            crate::StateKey::UserField { client: "ap:u6plus-01".into(), field: "fleet".into() },
            serde_json::json!({"ap_ipsec":false}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:u6plus-01".into(), field: "endpoint".into() },
            serde_json::json!("10.255.5.43"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:u6plus-01".into(), field: "local_endpoint".into() },
            serde_json::json!("10.255.5.44"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "vlan:102".into(), field: "config".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre","tagged":false,"subnet":"10.255.102.0/24"}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:u6plus-01".into(), field: "profile:wifictl_5g_102".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre","ifaces":"wifictl_5g_102"}),
            None,
        );
        let aps = desired_state_vlans(&store);
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].endpoint, "10.255.5.43");
        assert_eq!(aps[0].vlans.len(), 1);
        assert_eq!(aps[0].vlans[0].id, 102);
        assert!(aps[0].vlans[0].mode.is_splitmac());
    }

    #[test]
    fn desired_vlans_collects_all_modes_sorted() {
        let store = crate::StateStore::new("test");
        store.set_local(
            crate::StateKey::UserField { client: "ap:u6plus-01".into(), field: "fleet".into() },
            serde_json::json!({"ap_ipsec":false}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:u6plus-01".into(), field: "endpoint".into() },
            serde_json::json!("10.255.5.43"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:u6plus-01".into(), field: "local_endpoint".into() },
            serde_json::json!("10.255.5.44"),
            None,
        );
        for (vid, mode, vni) in [
            (102, "gre", None),
            (100, "vxlan", Some(5000)),
            (101, "gre-plain", None),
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
                    client: "ap:u6plus-01".into(),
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
            vlan_host_ip("10.255.102.0/24", 44),
            Some(("10.255.102.44".to_string(), 24))
        );
        assert_eq!(vlan_host_ip("10.255.102.0/16", 44), None);
        assert_eq!(vlan_host_ip("bad", 44), None);
    }

    #[test]
    fn ipv6_endpoint_tags_and_underlay_addresses() {
        assert_eq!(endpoint_tag("10.255.5.43"), "43");
        assert_eq!(endpoint_tag("2001:db8::43"), "0043");
        assert_eq!(endpoint_tag("2001:db8::1:2:3:4"), "0004");
        assert_ne!(endpoint_tag("10.255.5.43"), endpoint_tag("2001:db8::43"));
        assert!(remote_present("gretap remote 2001:db8::43 local 2001:db8::44", "2001:db8::43"));
        assert!(remote_present("gretap remote [2001:db8::43] local [2001:db8::44]", "2001:db8::43"));
        assert!(local_present("gretap remote 2001:db8::43 local 2001:db8::44", "2001:db8::44"));
        assert_eq!(overlay_octet("10.255.5.44", "controller0"), 44);
        assert_eq!(overlay_octet("2001:db8::44", "controller1"), 45);
    }

    #[test]
    fn desired_vlans_use_ipv6_endpoint_and_local_endpoint() {
        let store = crate::StateStore::new("test");
        store.set_local(
            crate::StateKey::UserField { client: "ap:u6plus-01".into(), field: "fleet".into() },
            serde_json::json!({"ap_ipsec":false}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:u6plus-01".into(), field: "endpoint".into() },
            serde_json::json!("2001:db8::43"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:u6plus-01".into(), field: "local_endpoint".into() },
            serde_json::json!("2001:db8::44"),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "vlan:102".into(), field: "config".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre","tagged":false}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:u6plus-01".into(), field: "profile:wifictl_2g_102".into() },
            serde_json::json!({"vlan":102,"tunnel_mode":"gre","ifaces":"wifictl_2g_102"}),
            None,
        );
        let aps = desired_state_vlans(&store);
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].endpoint, "2001:db8::43");
        assert_eq!(aps[0].local_endpoint, "2001:db8::44");
    }

    #[test]
    fn discover_finds_loopback() {
        // any Linux box has lo at minimum; kinds must not panic
        let devs = discover_devices();
        assert!(!devs.is_empty());
    }
}

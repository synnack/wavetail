// Controller tunnel state machine - event-driven reconcile.
// Triggered by wifictl reload (API POST /v1/admin/reload).
// IPsec via vici (rustici, direct unix socket) — no CLI parsing.
// Tunnel devices via iproute2 commands (netlink wrapper would be better).

use rustici::client::Client;
use rustici::wire::Message;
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

type DesiredAp = (String, TunnelMode, bool, String, Option<u32>);

fn desired_state(store: &StateStore) -> Vec<DesiredAp> {
    // Per-AP desired tunnel mode: the AP record carries mgmt_ip + ap_ipsec;
    // tunnel_mode comes from the AP's profile entries (per binding iface).
    // If several profiles disagree, the first non-empty wins.
    let mut aps: std::collections::HashMap<String, (bool, String, Option<u32>)> = std::collections::HashMap::new();
    let mut modes: std::collections::HashMap<String, TunnelMode> = std::collections::HashMap::new();
    for update in store.snapshot(0) {
        match &update.key {
            crate::StateKey::UserField { client, field } if field == "fleet" => {
                let ipsec = update.value.get("ap_ipsec")
                    .and_then(|v| v.as_bool()).unwrap_or(false);
                let ap_ip = update.value.get("mgmt_ip")
                    .and_then(|v| v.as_str()).unwrap_or("");
                let mtu = update.value.get("mtu")
                    .and_then(|v| v.as_u64()).map(|v| v as u32);
                aps.insert(client.clone(), (ipsec, ap_ip.to_string(), mtu));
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
    for (client, (ipsec, ap_ip, mtu)) in aps {
        // Default when no profile specifies a mode: local_breakout
        let mode = modes.get(&client).cloned().unwrap_or(TunnelMode::LocalBreakout);
        result.push((client, mode, ipsec, ap_ip, mtu));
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
        .arg("ip -4 addr show eth0 | grep -oE '10..255.5.[0-9]+' | head -1")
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

fn reconcile_blocking(store: &Arc<StateStore>, my_lan_ip: &str) -> Result<(), String> {
    let desired = desired_state(store);
    let charon = charon_alive();

    // Distinct modes across APs (devices are per-mode, not per-AP)
    let mut modes: Vec<TunnelMode> = Vec::new();
    for (_, m, _, _, _) in &desired {
        if !modes.contains(m) { modes.push(m.clone()); }
    }
    // All AP tunnel IPs the tunnels must reach
    let ap_ips: Vec<String> = desired.iter().map(|(_, _, _, ip, _)| ip.clone()).collect();
    // One gre device per AP in a gre mode: gre-<last octet of the AP's IP>,
    // remote = that AP. (A point-to-point tunnel has exactly one peer.)
    // The third field marks split-MAC mode (userspace raw 802.11).
    let gre_aps: Vec<(String, String, bool)> = desired.iter()
        .filter(|(_, m, _, _, _)| m.uses_gre())
        .map(|(_, m, _, ip, _)| (
            format!("gre-{}", ip.rsplit('.').next().unwrap_or("0")),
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
                "ip link add vxlan100 mtu 1500 type vxlan id 100 local {my_lan_ip} dstport 4789 nolearning{mac_arg} && \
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
        let any_ipsec = desired.iter().any(|(_, _, i, _, _)| *i);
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
    let want: Vec<String> = gre_aps.iter().map(|(name, _, _)| name.clone()).collect();
    for (name, ap_ip, splitmac) in &gre_aps {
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
            if ok && out.contains(&format!("remote {ap_ip} ")) {
                let _ = run_cmd(&apply);
                continue;
            }
            run_cmd(&format!("ip link del {name} 2>/dev/null"));
        }
        let cmd = if *splitmac {
            format!("ip link add {name} type gretap local {my_lan_ip} remote {ap_ip} && ip link set {name} mtu 9000 && ip link set {name} up")
        } else {
            format!("ip link add {name} type gretap local {my_lan_ip} remote {ap_ip} && ip link set {name} master br100 && ip link set {name} up")
        };
        run_cmd(&cmd);
    }
    for dev in discover_devices() {
        if dev.name.starts_with("gre-") && !want.contains(&dev.name) {
            run_cmd(&format!("ip link set {} nomaster 2>/dev/null; ip link del {}", dev.name, dev.name));
        }
    }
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
    fn discover_finds_loopback() {
        // any Linux box has lo at minimum; kinds must not panic
        let devs = discover_devices();
        assert!(!devs.is_empty());
    }
}

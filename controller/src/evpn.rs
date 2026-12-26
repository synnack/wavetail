//! Explicit EVPN Type-2 ownership/mobility reconciliation and upstream-only
//! ForwardVia redirect planning.
//!
//! The controller keeps client bindings in live state. This module turns that
//! state into a deterministic plan:
//! - the controller that currently terminates the client's AP tunnel
//!   advertises the client's Type-2 MAC/IP route through a local registry
//!   port (`vxclients`); old owners withdraw it on roaming/failover;
//! - when an owner's uplink is unhealthy but its AP tunnel is alive, the
//!   client stays attached to the owner while upstream traffic is redirected
//!   to the healthy peer's VTEP (ForwardVia);
//! - when the owner's AP tunnel is unhealthy, the healthy pair member takes
//!   over the Type-2 route and the old owner withdraws it.
//!
//! The pure planner is unit-tested; `sync()` applies the plan to the Linux
//! bridge/neighbor tables and is a no-op when the overlay is absent.

use crate::ha::{self, UpstreamDecision};
use crate::{now_ms, StateKey, StateStore};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRoute {
    pub mac: String,
    pub ips: Vec<IpAddr>,
    pub ap: String,
    pub owner: String,
    pub owner_epoch: u64,
    pub attachment: String,
    pub vlan: Option<u16>,
    pub forward_via: Option<String>,
    pub peer_vtep: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    pub mac: String,
    pub vlan: Option<u16>,
    pub peer_vtep: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvpnPlan {
    /// Type-2 MAC/IP routes this controller must originate.
    pub routes: Vec<LocalRoute>,
    /// Known client MACs whose local Type-2 route must be withdrawn.
    pub withdraw: Vec<String>,
    /// Wired-side MACs redirected to the healthy peer during ForwardVia.
    pub redirects: Vec<Redirect>,
    /// Effective forwarding decision per client (for metrics/diagnostics).
    pub decisions: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
struct ApInfo {
    pair: Vec<String>,
    bfd: HashMap<String, bool>,
}

#[derive(Debug, Clone, Default)]
struct ControllerInfo {
    vtep: Option<String>,
    uplink: Option<bool>,
}

fn tunnel_ok(aps: &HashMap<String, ApInfo>, ap: &str, ctl: &str) -> bool {
    aps.get(ap)
        .and_then(|a| a.bfd.get(ctl).copied())
        .unwrap_or(true)
}

fn uplink_ok(ctls: &HashMap<String, ControllerInfo>, ctl: &str) -> bool {
    ctls.get(ctl)
        .and_then(|c| c.uplink)
        .unwrap_or(true)
}

fn controller_healthy(
    aps: &HashMap<String, ApInfo>,
    ctls: &HashMap<String, ControllerInfo>,
    ap: &str,
    ctl: &str,
) -> bool {
    tunnel_ok(aps, ap, ctl) && uplink_ok(ctls, ctl)
}

fn choose_attachment(
    aps: &HashMap<String, ApInfo>,
    owner: &str,
    ap: &str,
) -> Option<String> {
    if tunnel_ok(aps, ap, owner) {
        return Some(owner.to_string());
    }
    let pair = aps.get(ap).map(|a| a.pair.as_slice()).unwrap_or(&[]);
    let mut candidates: Vec<&String> = pair
        .iter()
        .filter(|c| c.as_str() != owner && tunnel_ok(aps, ap, c))
        .collect();
    candidates.sort();
    candidates.first().map(|c| (*c).clone())
}

fn choose_forwarding(
    aps: &HashMap<String, ApInfo>,
    ctls: &HashMap<String, ControllerInfo>,
    controllers: &[String],
    attachment: &str,
    ap: &str,
) -> UpstreamDecision {
    if uplink_ok(ctls, attachment) {
        return UpstreamDecision::Local;
    }
    let mut candidates: Vec<&String> = controllers
        .iter()
        .filter(|c| {
            c.as_str() != attachment && controller_healthy(aps, ctls, ap, c)
        })
        .collect();
    candidates.sort();
    match candidates.first() {
        Some(c) => UpstreamDecision::ForwardVia((*c).clone()),
        None => UpstreamDecision::Unavailable,
    }
}

/// Build the deterministic EVPN/ownership plan from live state.
///
/// `wired_macs` are unicast MACs currently learned on wired bridge ports;
/// they are only used when a local client must be forwarded upstream through
/// a healthy peer (`ForwardVia`).
pub fn plan_from_store(
    store: &StateStore,
    local_controller: &str,
    now: u64,
    wired_macs: &[(String, Option<u16>)],
) -> EvpnPlan {
    let snap = store.snapshot(now);
    let mut controllers: Vec<String> = Vec::new();
    let mut ctls: HashMap<String, ControllerInfo> = HashMap::new();
    let mut aps: HashMap<String, ApInfo> = HashMap::new();
    let mut clients: BTreeMap<String, HashMap<String, serde_json::Value>> = BTreeMap::new();
    let mut local_macs: HashSet<String> = HashSet::new();
    for u in &snap {
        let StateKey::UserField { client, field } = &u.key else { continue };
        if client == "ha" && field == "controllers" {
            if let Ok(list) = serde_json::from_value::<Vec<String>>(u.value.clone()) {
                controllers = list;
            }
            continue;
        }
        if let Some(cid) = client.strip_prefix("controller:") {
            let ent = ctls.entry(cid.to_string()).or_default();
            if field == "local_ip" {
                ent.vtep = u.value.as_str().map(String::from);
            } else if field == "uplink" {
                ent.uplink = u.value.as_bool();
            }
            continue;
        }
        if let Some(ap) = client.strip_prefix("ap:") {
            let ent = aps.entry(ap.to_string()).or_default();
            if field == "pair" {
                if let Ok(p) = serde_json::from_value::<Vec<String>>(u.value.clone()) {
                    ent.pair = p;
                }
            } else if let Some(ctl) = field.strip_prefix("bfd:") {
                if let Some(up) = u.value.as_bool() {
                    ent.bfd.insert(ctl.to_string(), up);
                }
            }
            continue;
        }
        let is_mac = client.split(':').count() == 6
            && client.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok());
        if !is_mac {
            continue;
        }
        if field == "local_ip" {
            local_macs.insert(client.clone());
        }
        if matches!(field.as_str(), "ap" | "owner" | "owner_epoch" | "ipv4" | "ipv6" | "vlan") {
            clients.entry(client.clone()).or_default().insert(field.clone(), u.value.clone());
        }
    }
    if controllers.is_empty() {
        controllers = ctls.keys().cloned().collect();
        controllers.sort();
    }

    let mut plan = EvpnPlan::default();
    let mut forward_vlans: BTreeMap<Option<u16>, BTreeSet<String>> = BTreeMap::new();
    for (mac, fields) in clients {
        let Some(ap) = fields.get("ap").and_then(|v| v.as_str()) else { continue };
        let ap = ap.to_string();
        let owner = fields
            .get("owner")
            .and_then(|v| v.as_str())
            .map(String::from)
            .or_else(|| {
                aps.get(&ap)
                    .and_then(|a| ha::select_owner(&a.pair, &mac).ok().map(String::from))
            });
        let Some(owner) = owner else { continue };
        let owner_epoch = fields.get("owner_epoch").and_then(|v| v.as_u64()).unwrap_or(0);
        let vlan = fields.get("vlan").and_then(|v| v.as_u64()).and_then(|v| u16::try_from(v).ok());
        let mut ips = Vec::new();
        for f in ["ipv4", "ipv6"] {
            // The field is an address list (legacy: a single string).
            match fields.get(f) {
                Some(serde_json::Value::String(s)) => {
                    if let Ok(ip) = s.parse::<IpAddr>() {
                        ips.push(ip);
                    }
                }
                Some(serde_json::Value::Array(a)) => {
                    for v in a {
                        if let Some(s) = v.as_str() {
                            if let Ok(ip) = s.parse::<IpAddr>() {
                                ips.push(ip);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let Some(attachment) = choose_attachment(&aps, &owner, &ap) else {
            plan.withdraw.push(mac.clone());
            plan.decisions.insert(mac, "unavailable".into());
            continue;
        };
        let decision = choose_forwarding(&aps, &ctls, &controllers, &attachment, &ap);
        let decision_label = match &decision {
            UpstreamDecision::Local => "local".to_string(),
            UpstreamDecision::ForwardVia(c) => format!("forward_via:{c}"),
            UpstreamDecision::Unavailable => "unavailable".to_string(),
        };
        plan.decisions.insert(mac.clone(), decision_label);
        if attachment != local_controller {
            plan.withdraw.push(mac.clone());
            continue;
        }
        let (forward_via, peer_vtep) = match &decision {
            UpstreamDecision::ForwardVia(peer) => {
                let vtep = ctls.get(peer).and_then(|c| c.vtep.clone());
                if let Some(vtep) = vtep.clone() {
                    forward_vlans.entry(vlan).or_default().insert(vtep);
                }
                (Some(peer.clone()), vtep)
            }
            _ => (None, None),
        };
        plan.routes.push(LocalRoute {
            mac,
            ips,
            ap,
            owner,
            owner_epoch,
            attachment,
            vlan,
            forward_via,
            peer_vtep,
        });
    }
    plan.routes.sort_by(|a, b| a.mac.cmp(&b.mac));
    plan.withdraw.sort();
    plan.withdraw.dedup();

    if !forward_vlans.is_empty() {
        let route_macs: HashSet<&str> = plan.routes.iter().map(|r| r.mac.as_str()).collect();
        for (mac, vlan) in wired_macs {
            if !is_valid_mac(mac) {
                continue;
            }
            let first = u8::from_str_radix(&mac[0..2], 16).unwrap_or(0);
            if first & 1 != 0 {
                continue;
            }
            if route_macs.contains(mac.as_str()) || local_macs.contains(mac) {
                continue;
            }
            let peer = forward_vlans
                .get(vlan)
                .or_else(|| forward_vlans.get(&None));
            if let Some(vteps) = peer {
                if let Some(vtep) = vteps.iter().next() {
                    plan.redirects.push(Redirect {
                        mac: mac.clone(),
                        vlan: *vlan,
                        peer_vtep: vtep.clone(),
                    });
                }
            }
        }
        plan.redirects.sort_by(|a, b| a.mac.cmp(&b.mac));
        plan.redirects.dedup_by(|a, b| a.mac == b.mac && a.vlan == b.vlan);
    }
    plan
}

/// True when this controller currently plans to originate a local Type-2
/// route for `mac` (used by the binding API response and diagnostics).
pub fn local_route_present(store: &StateStore, local_controller: &str, mac: &str) -> bool {
    let now = now_ms();
    plan_from_store(store, local_controller, now, &[])
        .routes
        .iter()
        .any(|r| r.mac == mac)
}

fn run(args: &[&str]) -> bool {
    Command::new(args[0])
        .args(&args[1..])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Apply many bridge/ip commands through one `-batch -` process. Avoids
/// forking once per client at fleet scale.
fn run_batch(prog: &str, extra: &[&str], lines: &[String]) {
    if lines.is_empty() {
        return;
    }
    use std::io::Write;
    let mut cmd = Command::new(prog);
    cmd.args(extra);
    cmd.arg("-force").arg("-batch").arg("-");
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::null());
    let Ok(mut child) = cmd.spawn() else { return };
    if let Some(mut stdin) = child.stdin.take() {
        for line in lines {
            let _ = writeln!(stdin, "{line}");
        }
    }
    let _ = child.wait();
}

fn output(args: &[&str]) -> String {
    Command::new(args[0])
        .args(&args[1..])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

fn is_valid_mac(s: &str) -> bool {
    s.split(':').count() == 6
        && s.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

/// Parse `bridge fdb show` output into unicast MACs learned on wired bridge
/// ports (the upstream router/host MACs that must be redirected during
/// ForwardVia). Skips permanent/self entries and tunnel/registry ports.
pub fn parse_wired_macs(fdb: &str) -> Vec<(String, Option<u16>)> {
    let mut out = Vec::new();
    for line in fdb.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 || !is_valid_mac(toks[0]) {
            continue;
        }
        if u8::from_str_radix(&toks[0][0..2], 16).unwrap_or(0) & 1 != 0 {
            continue;
        }
        if toks.iter().any(|t| matches!(*t, "permanent" | "self" | "extern_learn")) {
            continue;
        }
        let Some(dev) = toks.iter().position(|t| *t == "dev").and_then(|i| toks.get(i + 1)) else { continue };
        if dev.starts_with("vxlan")
            || dev.starts_with("gre-")
            || dev.starts_with("split")
            || dev.starts_with("l2tun")
            || *dev == "vxclients"
            || *dev == "br100"
        {
            continue;
        }
        let vlan = toks
            .iter()
            .position(|t| *t == "vlan")
            .and_then(|i| toks.get(i + 1))
            .and_then(|v| v.parse::<u16>().ok())
            .map(|v| v & 0x0fff);
        out.push((toks[0].to_ascii_lowercase(), vlan));
    }
    out.sort();
    out.dedup();
    out
}

fn list_vxclients_macs() -> Vec<(String, Option<u16>)> {
    let out = output(&["bridge", "fdb", "show", "dev", "vxclients"]);
    let mut macs = Vec::new();
    for line in out.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.is_empty() || !is_valid_mac(toks[0]) {
            continue;
        }
        let vlan = toks
            .iter()
            .position(|t| *t == "vlan")
            .and_then(|i| toks.get(i + 1))
            .and_then(|v| v.parse::<u16>().ok())
            .map(|v| v & 0x0fff);
        macs.push((toks[0].to_ascii_lowercase(), vlan));
    }
    macs.sort();
    macs.dedup();
    macs
}

fn list_client_neigh() -> Vec<(IpAddr, String, String)> {
    let mut out = Vec::new();
    let mut devs: Vec<String> = vec!["br100".into()];
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with("br100.") {
                devs.push(name);
            }
        }
    }
    devs.sort();
    devs.dedup();
    for dev in devs {
        let text = output(&["ip", "neigh", "show", "dev", &dev]);
        for line in text.lines() {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() < 5 || !is_valid_mac(toks[0]) { continue; }
            let Some(ll) = toks.iter().position(|t| *t == "lladdr").and_then(|i| toks.get(i + 1)) else { continue };
            if !is_valid_mac(ll) { continue; }
            if let Ok(ip) = toks[0].parse::<IpAddr>() {
                out.push((ip, ll.to_ascii_lowercase(), dev.clone()));
            }
        }
    }
    out
}

fn neighbor_dev(vlan: Option<u16>) -> String {
    if let Some(vid) = vlan {
        let dev = format!("br100.{vid}");
        if Path::new(&format!("/sys/class/net/{dev}")).exists() {
            return dev;
        }
    }
    "br100".to_string()
}

static LAST_ROUTES: AtomicU64 = AtomicU64::new(0);
static LAST_WITHDRAW: AtomicU64 = AtomicU64::new(0);
static LAST_FORWARD_VIA: AtomicU64 = AtomicU64::new(0);
static LAST_REDIRECTS: AtomicU64 = AtomicU64::new(0);

pub fn metrics_snapshot() -> (u64, u64, u64, u64) {
    (
        LAST_ROUTES.load(Ordering::Relaxed),
        LAST_WITHDRAW.load(Ordering::Relaxed),
        LAST_FORWARD_VIA.load(Ordering::Relaxed),
        LAST_REDIRECTS.load(Ordering::Relaxed),
    )
}

#[derive(Default)]
struct RedirectState {
    active: HashMap<(String, Option<u16>), String>,
}

fn redirect_state() -> &'static Mutex<RedirectState> {
    static STATE: OnceLock<Mutex<RedirectState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(RedirectState::default()))
}

fn ensure_vxclients() {
    if !Path::new("/sys/class/net/vxclients").exists() {
        run(&["ip", "link", "add", "vxclients", "type", "dummy"]);
        run(&["ip", "link", "set", "vxclients", "master", "br100"]);
        run(&["ip", "link", "set", "vxclients", "up"]);
    }
}

fn bridge_redirect_add(lines: &mut Vec<String>, r: &Redirect) {
    if let Some(vid) = r.vlan {
        lines.push(format!("vlan add dev vxlan100 vid {vid}"));
        lines.push(format!("fdb replace {} dev vxlan100 vlan {vid} master", r.mac));
    } else {
        lines.push(format!("fdb replace {} dev vxlan100 master", r.mac));
    }
    lines.push(format!("fdb replace {} dev vxlan100 dst {} self", r.mac, r.peer_vtep));
}

fn bridge_redirect_del(lines: &mut Vec<String>, mac: &str, vlan: Option<u16>, peer_vtep: &str) {
    if let Some(vid) = vlan {
        lines.push(format!("fdb del {mac} dev vxlan100 vlan {vid} master"));
    } else {
        lines.push(format!("fdb del {mac} dev vxlan100 master"));
    }
    lines.push(format!("fdb del {mac} dev vxlan100 dst {peer_vtep} self"));
}

/// Reconcile kernel FDB/neighbor state with the EVPN ownership plan.
/// Returns the number of local Type-2 routes currently programmed.
pub fn sync(store: &StateStore, local_controller: &str) -> usize {
    if !Path::new("/sys/class/net/br100").exists() {
        return 0;
    }
    ensure_vxclients();
    let now = now_ms();
    let wired = parse_wired_macs(&output(&["bridge", "fdb", "show"]));
    let plan = plan_from_store(store, local_controller, now, &wired);
    let desired_macs: HashSet<&str> = plan.routes.iter().map(|r| r.mac.as_str()).collect();
    let desired_ips: HashSet<IpAddr> = plan.routes.iter().flat_map(|r| r.ips.iter().copied()).collect();
    let known_client_macs: HashSet<String> = plan
        .withdraw
        .iter()
        .cloned()
        .chain(plan.routes.iter().map(|r| r.mac.clone()))
        .collect();

    let mut bridge_cmds: Vec<String> = Vec::new();
    let mut ip_cmds: Vec<String> = Vec::new();

    // Remove stale registry FDB entries (including entries left by a prior
    // owner after roaming/failover or a controller restart).
    for (mac, vlan) in list_vxclients_macs() {
        if !desired_macs.contains(mac.as_str()) {
            if let Some(vid) = vlan {
                bridge_cmds.push(format!("fdb del {mac} dev vxclients vlan {vid} master"));
            } else {
                bridge_cmds.push(format!("fdb del {mac} dev vxclients master"));
            }
        }
    }
    // Remove neighbor entries for clients that no longer have a local route.
    for (ip, mac, dev) in list_client_neigh() {
        if known_client_macs.contains(&mac) && !desired_ips.contains(&ip) {
            ip_cmds.push(format!("neigh del {ip} lladdr {mac} dev {dev}"));
        }
    }
    // Program local Type-2 MAC/IP routes on the registry port.
    for r in &plan.routes {
        if let Some(vid) = r.vlan {
            bridge_cmds.push(format!("vlan add dev vxclients vid {vid}"));
            bridge_cmds.push(format!("fdb replace {} dev vxclients vlan {vid} master", r.mac));
        } else {
            bridge_cmds.push(format!("fdb replace {} dev vxclients master", r.mac));
        }
        let dev = neighbor_dev(r.vlan);
        for ip in &r.ips {
            ip_cmds.push(format!(
                "neigh replace {ip} lladdr {} nud permanent dev {dev}",
                r.mac
            ));
        }
    }

    // Reconcile ForwardVia redirects. Only entries previously installed by
    // this process are withdrawn, so FRR's own extern_learn remote FDB
    // entries are never disturbed.
    {
        let mut st = redirect_state().lock().unwrap();
        let desired: HashMap<(String, Option<u16>), String> = plan
            .redirects
            .iter()
            .map(|r| ((r.mac.clone(), r.vlan), r.peer_vtep.clone()))
            .collect();
        let stale: Vec<((String, Option<u16>), String)> = st
            .active
            .iter()
            .filter(|(k, v)| desired.get(*k) != Some(*v))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for ((mac, vlan), peer) in stale {
            bridge_redirect_del(&mut bridge_cmds, &mac, vlan, &peer);
            st.active.remove(&(mac, vlan));
        }
        for r in &plan.redirects {
            let key = (r.mac.clone(), r.vlan);
            if st.active.get(&key) != Some(&r.peer_vtep) {
                bridge_redirect_add(&mut bridge_cmds, r);
                st.active.insert(key, r.peer_vtep.clone());
            }
        }
    }
    run_batch("bridge", &[], &bridge_cmds);
    run_batch("ip", &[], &ip_cmds);

    LAST_ROUTES.store(plan.routes.len() as u64, Ordering::Relaxed);
    LAST_WITHDRAW.store(plan.withdraw.len() as u64, Ordering::Relaxed);
    LAST_FORWARD_VIA.store(
        plan.routes.iter().filter(|r| r.forward_via.is_some()).count() as u64,
        Ordering::Relaxed,
    );
    LAST_REDIRECTS.store(plan.redirects.len() as u64, Ordering::Relaxed);
    plan.routes.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(store: &StateStore, client: &str, field: &str, value: serde_json::Value) {
        store.set_local(StateKey::UserField { client: client.into(), field: field.into() }, value, None);
    }

    fn base_store() -> StateStore {
        let store = StateStore::new("controller0");
        field(&store, "ha", "controllers", serde_json::json!(["controller0", "controller1"]));
        field(&store, "controller:controller0", "local_ip", serde_json::json!("10.0.0.44"));
        field(&store, "controller:controller1", "local_ip", serde_json::json!("10.0.0.45"));
        field(&store, "controller:controller0", "uplink", serde_json::json!(true));
        field(&store, "controller:controller1", "uplink", serde_json::json!(true));
        field(&store, "ap:ap1", "pair", serde_json::json!(["controller0", "controller1"]));
        field(&store, "ap:ap1", "bfd:controller0", serde_json::json!(true));
        field(&store, "ap:ap1", "bfd:controller1", serde_json::json!(true));
        field(&store, "02:00:00:00:00:01", "ap", serde_json::json!("ap1"));
        field(&store, "02:00:00:00:00:01", "owner", serde_json::json!("controller0"));
        field(&store, "02:00:00:00:00:01", "owner_epoch", serde_json::json!(2));
        field(&store, "02:00:00:00:00:01", "ipv4", serde_json::json!("10.0.0.10"));
        field(&store, "02:00:00:00:00:01", "vlan", serde_json::json!(100));
        store
    }

    #[test]
    fn local_owner_originates_type2_route_and_peer_withdraws() {
        let store = base_store();
        let c0 = plan_from_store(&store, "controller0", 0, &[]);
        assert_eq!(c0.routes.len(), 1);
        assert_eq!(c0.routes[0].mac, "02:00:00:00:00:01");
        assert_eq!(c0.routes[0].owner_epoch, 2);
        assert_eq!(c0.routes[0].attachment, "controller0");
        assert!(c0.withdraw.is_empty());
        let c1 = plan_from_store(&store, "controller1", 0, &[]);
        assert!(c1.routes.is_empty());
        assert_eq!(c1.withdraw, vec!["02:00:00:00:00:01".to_string()]);
    }

    #[test]
    fn address_lists_carry_every_client_ip_into_the_route() {
        // A client with several addresses (sizing rule: >= 8 v4 + >= 32 v6)
        // must produce one Type-2 route covering all of them, from both the
        // array form and the legacy single-string form.
        let store = base_store();
        field(&store, "02:00:00:00:00:01", "ipv4",
              serde_json::json!(["10.0.0.10", "10.0.0.11"]));
        field(&store, "02:00:00:00:00:01", "ipv6",
              serde_json::json!(["2001:db8::10", "2001:db8::11"]));
        let plan = plan_from_store(&store, "controller0", 0, &[]);
        assert_eq!(plan.routes.len(), 1);
        let ips: Vec<String> = plan.routes[0].ips.iter().map(|i| i.to_string()).collect();
        assert_eq!(ips, vec!["10.0.0.10", "10.0.0.11", "2001:db8::10", "2001:db8::11"]);

        // Legacy single-string values keep working.
        let store2 = base_store();
        field(&store2, "02:00:00:00:00:01", "ipv4", serde_json::json!("10.0.0.10"));
        let plan2 = plan_from_store(&store2, "controller0", 0, &[]);
        assert_eq!(plan2.routes[0].ips.len(), 1);
    }

    #[test]
    fn uplink_failure_uses_forward_via_redirect_and_stays_attached() {
        let store = base_store();
        field(&store, "controller:controller0", "uplink", serde_json::json!(false));
        let wired = vec![
            ("aa:bb:cc:dd:ee:01".to_string(), Some(100)),
            ("ff:ff:ff:ff:ff:ff".to_string(), Some(100)),
            ("02:00:00:00:00:01".to_string(), Some(100)),
        ];
        let c0 = plan_from_store(&store, "controller0", 0, &wired);
        assert_eq!(c0.routes.len(), 1);
        assert_eq!(c0.routes[0].attachment, "controller0");
        assert_eq!(c0.routes[0].forward_via.as_deref(), Some("controller1"));
        assert_eq!(c0.routes[0].peer_vtep.as_deref(), Some("10.0.0.45"));
        assert_eq!(c0.redirects.len(), 1);
        assert_eq!(c0.redirects[0].mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(c0.redirects[0].peer_vtep, "10.0.0.45");
        // Peer still owns proxy responsibility for the client but does not
        // originate the client's Type-2 route (owner keeps attachment).
        let c1 = plan_from_store(&store, "controller1", 0, &wired);
        assert!(c1.routes.is_empty());
        assert_eq!(c1.decisions["02:00:00:00:00:01"], "forward_via:controller1");
    }

    #[test]
    fn tunnel_failure_moves_attachment_and_withdraws_old_owner() {
        let store = base_store();
        field(&store, "ap:ap1", "bfd:controller0", serde_json::json!(false));
        let c0 = plan_from_store(&store, "controller0", 0, &[]);
        assert!(c0.routes.is_empty());
        assert_eq!(c0.withdraw, vec!["02:00:00:00:00:01".to_string()]);
        let c1 = plan_from_store(&store, "controller1", 0, &[]);
        assert_eq!(c1.routes.len(), 1);
        assert_eq!(c1.routes[0].attachment, "controller1");
        assert!(c1.withdraw.is_empty());
    }

    #[test]
    fn both_down_withdraws_route_fail_closed() {
        let store = base_store();
        field(&store, "ap:ap1", "bfd:controller0", serde_json::json!(false));
        field(&store, "ap:ap1", "bfd:controller1", serde_json::json!(false));
        let c0 = plan_from_store(&store, "controller0", 0, &[]);
        assert!(c0.routes.is_empty());
        assert_eq!(c0.decisions["02:00:00:00:00:01"], "unavailable");
        let c1 = plan_from_store(&store, "controller1", 0, &[]);
        assert!(c1.routes.is_empty());
    }

    #[test]
    fn partitioned_peer_defaults_health_safely_and_only_owner_advertises() {
        let store = StateStore::new("controller0");
        field(&store, "ha", "controllers", serde_json::json!(["controller0", "controller1"]));
        field(&store, "ap:ap1", "pair", serde_json::json!(["controller0", "controller1"]));
        field(&store, "02:00:00:00:00:01", "ap", serde_json::json!("ap1"));
        // No owner/health fields from the peer during a partition: owner is
        // derived deterministically from the pair hash, and only that owner
        // originates the Type-2 route.
        let c0 = plan_from_store(&store, "controller0", 0, &[]);
        assert_eq!(c0.routes.len(), 1);
        assert_eq!(c0.routes[0].owner, "controller0");
        let c1 = plan_from_store(&store, "controller1", 0, &[]);
        assert!(c1.routes.is_empty());
        assert_eq!(c1.withdraw, vec!["02:00:00:00:00:01".to_string()]);
    }

    #[test]
    fn unknown_ap_does_not_leak_or_drop_existing_routes() {
        // A client points at an AP the store has never seen (AP deleted, or
        // the record not yet synced): the plan must neither crash nor emit a
        // route for it. Clients on known APs are unaffected.
        let store = base_store();
        field(&store, "02:00:00:00:00:42", "ap", serde_json::json!("ghost-ap"));
        field(&store, "02:00:00:00:00:42", "ipv4", serde_json::json!("10.0.0.42"));
        let plan = plan_from_store(&store, "controller0", 0, &[]);
        assert!(plan.routes.iter().all(|r| r.mac != "02:00:00:00:00:42"),
            "no route for an unknown AP: {:?}", plan.routes);
        // The known client keeps its route.
        assert!(plan.routes.iter().any(|r| r.mac == "02:00:00:00:00:01"));
        // IPv6-only client on a known AP: route with only the v6 address.
        field(&store, "02:00:00:00:00:02", "ap", serde_json::json!("ap1"));
        field(&store, "02:00:00:00:00:02", "owner", serde_json::json!("controller0"));
        field(&store, "02:00:00:00:00:02", "ipv6", serde_json::json!("2001:db8::2"));
        let plan = plan_from_store(&store, "controller0", 0, &[]);
        let v6 = plan.routes.iter().find(|r| r.mac == "02:00:00:00:00:02")
            .expect("v6-only client gets a route");
        assert!(v6.ips.iter().all(|ip| ip.is_ipv6()), "v6-only route: {:?}", v6.ips);
        assert!(!v6.ips.is_empty());
    }

    #[test]
    fn wired_mac_parser_skips_tunnel_and_permanent_entries() {
        let fdb = "\
aa:bb:cc:dd:ee:01 dev veth100 vlan 100 master br100\n\
02:00:00:00:00:01 dev gre-43-101 vlan 101 master br100\n\
aa:bb:cc:dd:ee:02 dev veth100 vlan 100 master br100 permanent\n\
33:33:00:00:00:01 dev veth100 vlan 100 master br100\n";
        let macs = parse_wired_macs(fdb);
        assert_eq!(macs, vec![("aa:bb:cc:dd:ee:01".to_string(), Some(100))]);
    }
}

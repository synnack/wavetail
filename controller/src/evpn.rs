//! Explicit EVPN Type-2 ownership/mobility reconciliation and upstream-only
//! `ForwardVia` redirect planning.
//!
//! The controller keeps client bindings in live state. This module turns that
//! state into a deterministic plan:
//! - the controller that currently terminates the client's AP tunnel
//!   advertises the client's Type-2 MAC/IP route through a local registry
//!   port (`vxclients`); old owners withdraw it on roaming/failover;
//! - when an owner's uplink is unhealthy but its AP tunnel is alive, the
//!   client stays attached to the owner while upstream traffic is redirected
//!   to the healthy peer's VTEP (`ForwardVia`);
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
    pub ap_endpoint: Option<String>,
    pub tunnel_mode: Option<String>,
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
    /// Wired-side MACs redirected to the healthy peer during `ForwardVia`.
    pub redirects: Vec<Redirect>,
    /// Effective forwarding decision per client (for metrics/diagnostics).
    pub decisions: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
struct ApInfo {
    pair: Vec<String>,
    bfd: HashMap<String, bool>,
    endpoint: Option<String>,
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
    let pair: &[String] = aps.get(ap).map_or(&[], |a| a.pair.as_slice());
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
#[allow(clippy::too_many_lines)]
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
    let mut vlan_modes: HashMap<u16, String> = HashMap::new();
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
            } else if field == "endpoint" {
                ent.endpoint = u.value.as_str().map(String::from);
            } else if let Some(ctl) = field.strip_prefix("bfd:") {
                if let Some(up) = u.value.as_bool() {
                    ent.bfd.insert(ctl.to_string(), up);
                }
            }
            continue;
        }
        if let Some(vid) = client.strip_prefix("vlan:") {
            if field == "config" {
                if let Ok(id) = vid.parse::<u16>() {
                    if let Some(mode) = u.value.get("tunnel_mode").and_then(|v| v.as_str()) {
                        vlan_modes.insert(id, mode.to_string());
                    }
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
        let owner_epoch = fields.get("owner_epoch").and_then(serde_json::Value::as_u64).unwrap_or(0);
        let vlan = fields.get("vlan").and_then(serde_json::Value::as_u64).and_then(|v| u16::try_from(v).ok());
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
        let ap_endpoint = aps.get(&ap).and_then(|a| a.endpoint.clone());
        let tunnel_mode = vlan.and_then(|v| vlan_modes.get(&v).cloned());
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
            ap_endpoint,
            tunnel_mode,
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
/// Direct per-client dictionary lookups only: no full EVPN plan/snapshot on
/// every DHCP binding.
pub fn local_route_present(store: &StateStore, local_controller: &str, mac: &str) -> bool {
    let now = now_ms();
    let get = |field: &str| {
        store.get(
            &StateKey::UserField { client: mac.to_string(), field: field.into() },
            now,
        )
    };
    let Some(ap) = get("ap").and_then(|v| v.as_str().map(String::from)) else {
        return false;
    };
    let owner = get("owner")
        .and_then(|v| v.as_str().map(String::from))
        .or_else(|| {
            store
                .get(
                    &StateKey::UserField { client: format!("ap:{ap}"), field: "pair".into() },
                    now,
                )
                .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
                .and_then(|p| ha::select_owner(&p, mac).ok().map(String::from))
        });
    let Some(owner) = owner else { return false };
    let tunnel_ok = |ctl: &str| {
        store
            .get(
                &StateKey::UserField {
                    client: format!("ap:{ap}"),
                    field: format!("bfd:{ctl}"),
                },
                now,
            )
            .and_then(|v| v.as_bool())
            .unwrap_or(true)
    };
    if tunnel_ok(&owner) {
        return owner == local_controller;
    }
    let pair = store
        .get(
            &StateKey::UserField { client: format!("ap:{ap}"), field: "pair".into() },
            now,
        )
        .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
        .unwrap_or_default();
    let mut candidates: Vec<&String> = pair
        .iter()
        .filter(|c| c.as_str() != owner && tunnel_ok(c))
        .collect();
    candidates.sort();
    candidates.first().is_some_and(|c| c.as_str() == local_controller)
}

/// Apply many bridge/ip commands through one `-batch -` process. Avoids
/// forking once per client at fleet scale.
#[allow(clippy::items_after_statements)]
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
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("evpn: spawn {prog} failed: {e}");
            return;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        for line in lines {
            if let Err(e) = writeln!(stdin, "{line}") {
                eprintln!("evpn: {prog} stdin write failed: {e}");
                break;
            }
        }
    }
    match child.wait() {
        Ok(status) if status.success() => {}
        Ok(status) => eprintln!("evpn: {prog} batch failed: {status}"),
        Err(e) => eprintln!("evpn: {prog} wait failed: {e}"),
    }
}

fn output(args: &[&str]) -> String {
    match Command::new(args[0]).args(&args[1..]).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        Ok(o) => {
            eprintln!("evpn: {} failed: {}", args.join(" "), o.status);
            String::new()
        }
        Err(e) => {
            eprintln!("evpn: {} spawn failed: {e}", args.join(" "));
            String::new()
        }
    }
}

fn is_valid_mac(s: &str) -> bool {
    s.split(':').count() == 6
        && s.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

/// Parse `bridge fdb show` output into unicast MACs learned on wired bridge
/// ports (the upstream router/host MACs that must be redirected during
/// `ForwardVia`). Skips permanent/self entries and tunnel/registry ports.
#[must_use] pub fn parse_wired_macs(fdb: &str) -> Vec<(String, Option<u16>)> {
    let mut out = Vec::new();
    for line in fdb.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 || !is_valid_mac(toks[0]) {
            continue;
        }
        if u8::from_str_radix(&toks[0][0..2], 16).unwrap_or(0) & crate::wire::MAC_MULTICAST_BIT != 0 {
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
            || *dev == "br100"
        {
            continue;
        }
        let vlan = toks
            .iter()
            .position(|t| *t == "vlan")
            .and_then(|i| toks.get(i + 1))
            .and_then(|v| v.parse::<u16>().ok())
            .map(|v| v & crate::wire::VLAN_VID_MASK);
        out.push((toks[0].to_ascii_lowercase(), vlan));
    }
    out.sort();
    out.dedup();
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FdbKey {
    mac: String,
    dev: String,
    vlan: Option<u16>,
    dst: Option<String>,
    self_entry: bool,
}

/// FDB keys for a local Type-2 route on the real tunnel port. VXLAN routes
/// get a static bridge FDB entry on `vxlan<vid>` (so the bridge forwards to
/// the tunnel instead of a dummy registry port) plus a unicast VTEP `self`
/// entry to the owning AP; GRE routes get a static entry on the AP's
/// `gre-<tag>-<vid>` gretap port, which FRR also learns as a local MAC.
fn tunnel_fdb_keys(r: &LocalRoute) -> Vec<FdbKey> {
    let Some(vid) = r.vlan else { return Vec::new(); };
    let Some(mode) = r.tunnel_mode.as_deref() else { return Vec::new(); };
    let is_vxlan = mode == "vxlan";
    let is_gre_bridged = matches!(mode, "gre-plain" | "gre-decrypted");
    // Split-MAC gre (`gre-raw-crypted`/`gre`) terminates raw 802.11 in the
    // controller userspace dataplane and injects plain frames through split0;
    // its gre device is not a bridge port, so FRR learns those MACs from
    // split0 dynamically.
    if matches!(mode, "gre" | "gre-raw-crypted") {
        return Vec::new();
    }
    let dev = if is_vxlan {
        format!("vxlan{vid}")
    } else if is_gre_bridged {
        let Some(ep) = r.ap_endpoint.as_deref() else { return Vec::new(); };
        format!("gre-{}-{vid}", crate::tunnel_state::endpoint_tag(ep))
    } else {
        return Vec::new();
    };
    let mut out = vec![FdbKey {
        mac: r.mac.clone(),
        dev: dev.clone(),
        vlan: Some(vid),
        dst: None,
        self_entry: false,
    }];
    if is_vxlan {
        if let Some(ep) = r.ap_endpoint.as_deref() {
            out.push(FdbKey {
                mac: r.mac.clone(),
                dev,
                vlan: None,
                dst: Some(ep.to_string()),
                self_entry: true,
            });
        }
    }
    out
}

fn fdb_replace_commands(keys: &[FdbKey]) -> Vec<String> {
    keys.iter()
        .map(|k| {
            if k.self_entry {
                format!(
                    "fdb replace {} dev {} dst {} self static",
                    k.mac,
                    k.dev,
                    k.dst.as_deref().unwrap_or_default()
                )
            } else if let Some(vid) = k.vlan {
                format!("fdb replace {} dev {} vlan {} master static", k.mac, k.dev, vid)
            } else {
                format!("fdb replace {} dev {} master static", k.mac, k.dev)
            }
        })
        .collect()
}

/// Parse static FDB entries installed on tunnel devices. Permanent entries
/// are deliberately skipped: FRR drops `NUD_PERMANENT` FDB notifications, and
/// older controller builds used permanent entries on the dummy `vxclients`
/// port that stole forwarding from the real tunnel ports.
fn parse_static_tunnel_fdb(text: &str) -> Vec<FdbKey> {
    let mut out = Vec::new();
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 || !is_valid_mac(toks[0]) {
            continue;
        }
        if !toks.iter().any(|t| *t == "static") {
            continue;
        }
        let Some(dev) = toks.iter().position(|t| *t == "dev").and_then(|i| toks.get(i + 1)) else { continue };
        if !(dev.starts_with("vxlan") || dev.starts_with("gre-")) {
            continue;
        }
        let vlan = toks
            .iter()
            .position(|t| *t == "vlan")
            .and_then(|i| toks.get(i + 1))
            .and_then(|v| v.parse::<u16>().ok())
            .map(|v| v & 0x0fff);
        let dst = toks
            .iter()
            .position(|t| *t == "dst")
            .and_then(|i| toks.get(i + 1))
            .map(|s| (*s).to_string());
        let self_entry = toks.iter().any(|t| *t == "self");
        out.push(FdbKey {
            mac: toks[0].to_ascii_lowercase(),
            dev: (*dev).to_string(),
            vlan,
            dst,
            self_entry,
        });
    }
    out
}

/// Parse remote-VTEP FDB entries (any flags, including FRR's `extern_learn`
/// entries) for tunnel devices: (mac, dev, dst).
fn parse_tunnel_dst_fdb(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 5 || !is_valid_mac(toks[0]) {
            continue;
        }
        let Some(dev) = toks.iter().position(|t| *t == "dev").and_then(|i| toks.get(i + 1)) else { continue };
        if !dev.starts_with("vxlan") {
            continue;
        }
        let Some(dst) = toks.iter().position(|t| *t == "dst").and_then(|i| toks.get(i + 1)) else { continue };
        out.push((toks[0].to_ascii_lowercase(), (*dev).to_string(), (*dst).to_string()));
    }
    out
}

/// For locally attached VXLAN clients, remove remote-VTEP entries that point
/// somewhere other than the owning AP (e.g. a stale FRR/EVPN entry pointing
/// at the peer controller after a role or failover change). Entries for
/// clients owned by the peer are left untouched.
fn stale_dst_delete_commands(
    existing: &[(String, String, String)],
    desired: &[FdbKey],
) -> Vec<String> {
    let local: HashSet<(String, String)> = desired
        .iter()
        .filter(|k| k.self_entry && k.dst.is_some())
        .map(|k| (k.mac.clone(), k.dev.clone()))
        .collect();
    let wanted: HashSet<(String, String, String)> = desired
        .iter()
        .filter(|k| k.self_entry)
        .filter_map(|k| k.dst.as_ref().map(|d| (k.mac.clone(), k.dev.clone(), d.clone())))
        .collect();
    let mut out = Vec::new();
    for (mac, dev, dst) in existing {
        let key = (mac.clone(), dev.clone(), dst.clone());
        if local.contains(&(mac.clone(), dev.clone())) && !wanted.contains(&key) {
            out.push(format!("fdb del {mac} dev {dev} dst {dst} self"));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn stale_fdb_delete_commands(existing: &[FdbKey], desired: &[FdbKey]) -> Vec<String> {
    let wanted: HashSet<&FdbKey> = desired.iter().collect();
    let mut out = Vec::new();
    for k in existing {
        if wanted.contains(k) {
            continue;
        }
        if k.self_entry {
            if let Some(dst) = k.dst.as_deref() {
                out.push(format!("fdb del {} dev {} dst {} self", k.mac, k.dev, dst));
            }
        } else if let Some(vid) = k.vlan {
            out.push(format!("fdb del {} dev {} vlan {} master", k.mac, k.dev, vid));
        } else {
            out.push(format!("fdb del {} dev {} master", k.mac, k.dev));
        }
    }
    out
}

fn parse_neigh_line(line: &str, dev: &str) -> Option<(IpAddr, String, String, bool)> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 3 {
        return None;
    }
    let ip = toks[0].parse::<IpAddr>().ok()?;
    let ll = toks.iter().position(|t| *t == "lladdr").and_then(|i| toks.get(i + 1))?;
    if !is_valid_mac(ll) {
        return None;
    }
    let permanent = toks.iter().any(|t| t.eq_ignore_ascii_case("permanent"));
    Some((ip, ll.to_ascii_lowercase(), dev.to_string(), permanent))
}

fn desired_neigh_keys(routes: &[LocalRoute]) -> HashSet<(IpAddr, String, String)> {
    let mut out = HashSet::new();
    for r in routes {
        let dev = neighbor_dev(r.vlan);
        for ip in &r.ips {
            out.insert((*ip, r.mac.clone(), dev.clone()));
        }
    }
    out
}

fn stale_neigh_delete_commands(
    existing: &[(IpAddr, String, String, bool)],
    desired: &HashSet<(IpAddr, String, String)>,
    known_client_macs: &HashSet<String>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (ip, mac, dev, permanent) in existing {
        if !desired.contains(&(*ip, mac.clone(), dev.clone()))
            && (*permanent || known_client_macs.contains(mac))
        {
            out.push(format!("neigh del {ip} lladdr {mac} dev {dev}"));
        }
    }
    out
}

fn neigh_replace_commands(routes: &[LocalRoute]) -> Vec<String> {
    let mut out = Vec::new();
    for r in routes {
        let dev = neighbor_dev(r.vlan);
        for ip in &r.ips {
            out.push(format!("neigh replace {ip} lladdr {} nud reachable dev {dev}", r.mac));
        }
    }
    out
}

fn list_client_neigh() -> Vec<(IpAddr, String, String, bool)> {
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
            if let Some(entry) = parse_neigh_line(line, &dev) {
                out.push(entry);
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
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn sync(store: &StateStore, local_controller: &str) -> usize {
    if !Path::new("/sys/class/net/br100").exists() {
        return 0;
    }
    let now = now_ms();
    let fdb_out = output(&["bridge", "fdb", "show"]);
    let wired = parse_wired_macs(&fdb_out);
    let existing_static_fdb = parse_static_tunnel_fdb(&fdb_out);
    let existing_dst_fdb = parse_tunnel_dst_fdb(&fdb_out);
    let plan = plan_from_store(store, local_controller, now, &wired);
    let desired_neigh = desired_neigh_keys(&plan.routes);
    let known_client_macs: HashSet<String> = plan
        .withdraw
        .iter()
        .cloned()
        .chain(plan.routes.iter().map(|r| r.mac.clone()))
        .collect();

    let mut bridge_cmds: Vec<String> = Vec::new();
    let mut ip_cmds: Vec<String> = Vec::new();

    // Program local Type-2 MAC/IP routes on the real tunnel ports (never a
    // dummy registry port: its FDB entry would steal forwarding from the
    // tunnel). Reconcile stale static entries keyed by (mac, dev, vlan/dst),
    // including entries for the same MAC left on a different VLAN/port.
    let mut desired_fdb: Vec<FdbKey> = Vec::new();
    for r in &plan.routes {
        for k in tunnel_fdb_keys(r) {
            if Path::new(&format!("/sys/class/net/{}/brport", k.dev)).exists() {
                desired_fdb.push(k);
            }
        }
    }
    bridge_cmds.extend(stale_dst_delete_commands(&existing_dst_fdb, &desired_fdb));
    bridge_cmds.extend(stale_fdb_delete_commands(&existing_static_fdb, &desired_fdb));
    bridge_cmds.extend(fdb_replace_commands(&desired_fdb));

    // Remove stale neighbor entries (including legacy permanent entries) and
    // refresh live bindings with normal aging instead of `nud permanent`.
    let existing_neigh = list_client_neigh();
    ip_cmds.extend(stale_neigh_delete_commands(
        &existing_neigh,
        &desired_neigh,
        &known_client_macs,
    ));
    ip_cmds.extend(neigh_replace_commands(&plan.routes));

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
        let ips: Vec<String> = plan.routes[0].ips.iter().map(std::string::ToString::to_string).collect();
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
        assert!(v6.ips.iter().all(std::net::IpAddr::is_ipv6), "v6-only route: {:?}", v6.ips);
        assert!(!v6.ips.is_empty());
    }

    fn route_for(
        vlan: Option<u16>,
        mode: Option<&str>,
        endpoint: Option<&str>,
    ) -> LocalRoute {
        LocalRoute {
            mac: "02:00:00:00:00:01".into(),
            ips: vec!["10.0.0.10".parse().unwrap()],
            ap: "ap1".into(),
            owner: "controller0".into(),
            owner_epoch: 1,
            attachment: "controller0".into(),
            vlan,
            forward_via: None,
            peer_vtep: None,
            ap_endpoint: endpoint.map(String::from),
            tunnel_mode: mode.map(String::from),
        }
    }

    #[test]
    fn plan_carries_ap_endpoint_and_vlan_tunnel_mode() {
        let store = base_store();
        field(&store, "ap:ap1", "endpoint", serde_json::json!("10.0.0.43"));
        field(&store, "vlan:100", "config",
              serde_json::json!({"tunnel_mode": "vxlan", "vni": 100}));
        let plan = plan_from_store(&store, "controller0", 0, &[]);
        assert_eq!(plan.routes[0].ap_endpoint.as_deref(), Some("10.0.0.43"));
        assert_eq!(plan.routes[0].tunnel_mode.as_deref(), Some("vxlan"));
    }

    #[test]
    fn vxlan_routes_use_static_fdb_on_tunnel_port_not_a_dummy_registry() {
        let keys = tunnel_fdb_keys(&route_for(Some(100), Some("vxlan"), Some("10.0.0.43")));
        assert_eq!(keys.len(), 2);
        let cmds = fdb_replace_commands(&keys);
        assert!(cmds.contains(
            &"fdb replace 02:00:00:00:00:01 dev vxlan100 vlan 100 master static".to_string()
        ), "{cmds:?}");
        assert!(cmds.contains(
            &"fdb replace 02:00:00:00:00:01 dev vxlan100 dst 10.0.0.43 self static".to_string()
        ), "{cmds:?}");
        assert!(cmds.iter().all(|c| !c.contains("vxclients")), "{cmds:?}");
    }

    #[test]
    fn gre_routes_use_static_fdb_on_their_gretap_port() {
        let keys = tunnel_fdb_keys(&route_for(Some(101), Some("gre-decrypted"), Some("10.0.0.43")));
        assert_eq!(keys.len(), 1);
        let cmds = fdb_replace_commands(&keys);
        assert_eq!(
            cmds,
            vec!["fdb replace 02:00:00:00:00:01 dev gre-43-101 vlan 101 master static"]
        );
        assert!(tunnel_fdb_keys(&route_for(Some(102), Some("gre-raw-crypted"), Some("10.0.0.43"))).is_empty());
        assert!(tunnel_fdb_keys(&route_for(Some(5), Some("local-breakout"), Some("10.0.0.43"))).is_empty());
    }

    #[test]
    fn stale_static_tunnel_fdb_is_removed_per_vlan_and_port() {
        let fdb = "\
02:00:00:00:00:01 dev vxlan100 vlan 100 master br100 static\n\
02:00:00:00:00:01 dev vxlan100 dst 10.0.0.43 self static\n\
02:00:00:00:00:01 dev vxlan100 vlan 101 master br100 static\n\
02:00:00:00:00:02 dev gre-43-101 vlan 101 master br100 static\n\
02:00:00:00:00:03 dev vxlan100 vlan 100 master br100 permanent\n\
02:00:00:00:00:04 dev veth100_br vlan 100 master br100 static\n";
        let existing = parse_static_tunnel_fdb(fdb);
        assert_eq!(existing.len(), 4, "{existing:?}");
        let desired = tunnel_fdb_keys(&route_for(Some(100), Some("vxlan"), Some("10.0.0.43")));
        let dels = stale_fdb_delete_commands(&existing, &desired);
        assert!(dels.contains(
            &"fdb del 02:00:00:00:00:01 dev vxlan100 vlan 101 master".to_string()
        ), "{dels:?}");
        assert!(dels.contains(
            &"fdb del 02:00:00:00:00:02 dev gre-43-101 vlan 101 master".to_string()
        ), "{dels:?}");
        assert_eq!(dels.len(), 2, "{dels:?}");
    }

    #[test]
    fn stale_remote_dst_fdb_for_local_client_is_replaced() {
        let fdb = "\
02:00:00:00:00:01 dev vxlan100 vlan 100 extern_learn master br100
02:00:00:00:00:01 dev vxlan100 dst 10.0.0.45 self extern_learn
02:00:00:00:00:01 dev vxlan100 dst 10.0.0.43 self static
02:00:00:00:00:02 dev vxlan100 dst 10.0.0.45 self extern_learn
";
        let existing = parse_tunnel_dst_fdb(fdb);
        assert_eq!(existing.len(), 3, "{existing:?}");
        let desired = tunnel_fdb_keys(&route_for(Some(100), Some("vxlan"), Some("10.0.0.43")));
        let dels = stale_dst_delete_commands(&existing, &desired);
        assert_eq!(
            dels,
            vec!["fdb del 02:00:00:00:00:01 dev vxlan100 dst 10.0.0.45 self".to_string()]
        );
    }

    #[test]
    fn stale_permanent_and_known_client_neighbors_are_removed() {
        let line = "10.255.100.43 dev br100.100 lladdr 36:9e:44:96:de:cb PERMANENT";
        let parsed = parse_neigh_line(line, "br100.100").unwrap();
        assert_eq!(parsed.0.to_string(), "10.255.100.43");
        assert_eq!(parsed.1, "36:9e:44:96:de:cb");
        assert_eq!(parsed.2, "br100.100");
        assert!(parsed.3);

        let existing = vec![
            ("10.0.0.10".parse().unwrap(), "02:00:00:00:00:01".into(), "br100.100".into(), true),
            ("10.0.0.11".parse().unwrap(), "02:00:00:00:00:02".into(), "br100.100".into(), false),
            ("10.0.0.12".parse().unwrap(), "02:00:00:00:00:03".into(), "br100.100".into(), true),
            ("10.0.0.12".parse().unwrap(), "02:00:00:00:00:05".into(), "br100.100".into(), true),
            ("10.0.0.13".parse().unwrap(), "02:00:00:00:00:04".into(), "br100.100".into(), false),
        ];
        let desired: HashSet<(IpAddr, String, String)> =
            [("10.0.0.12".parse().unwrap(), "02:00:00:00:00:03".to_string(), "br100.100".to_string())]
                .into_iter().collect();
        let known: HashSet<String> = ["02:00:00:00:00:02".to_string()].into_iter().collect();
        let dels = stale_neigh_delete_commands(&existing, &desired, &known);
        assert_eq!(dels, vec![
            "neigh del 10.0.0.10 lladdr 02:00:00:00:00:01 dev br100.100",
            "neigh del 10.0.0.11 lladdr 02:00:00:00:00:02 dev br100.100",
            "neigh del 10.0.0.12 lladdr 02:00:00:00:00:05 dev br100.100",
        ]);

        let cmds = neigh_replace_commands(&[route_for(None, None, None)]);
        assert!(cmds.iter().any(|c| c
            == "neigh replace 10.0.0.10 lladdr 02:00:00:00:00:01 nud reachable dev br100"), "{cmds:?}");
        assert!(cmds.iter().all(|c| !c.contains("nud permanent")), "{cmds:?}");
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

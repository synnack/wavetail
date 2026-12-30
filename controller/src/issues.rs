//! Aggregated controller-wide issue list for the dashboard and MCP.
//!
//! Issues are derived from live state: client trouble flags, AP/controller
//! health, LLDP switch grouping, MTU probes, link/PoE state, and active
//! VLAN/internet operational probes. Sorted by severity so the most urgent
//! problems are first.

use crate::{StateKey, StateStore};
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Issue {
    /// "critical", "warning", or "info" (weighted by active users impacted).
    pub severity: String,
    /// Stable machine-readable category.
    pub kind: String,
    /// Affected object (AP, switch, VLAN, client MAC, controller, ...).
    pub subject: String,
    pub message: String,
    /// Number of active clients impacted by this problem.
    pub impact: usize,
    pub since_ms: Option<u64>,
}

/// Weight severity by the number of active clients affected: warnings
/// affecting 10+ clients escalate to critical, and issues with the same
/// severity are ordered by impact count.
fn weighted_severity(base: &str, impact: usize) -> &'static str {
    match base {
        "critical" => "critical",
        "warning" if impact >= 10 => "critical",
        "warning" => "warning",
        _ => "info",
    }
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 0,
        "warning" => 1,
        _ => 2,
    }
}

fn push_issue(
    out: &mut Vec<Issue>,
    base_severity: &str,
    impact: usize,
    kind: &str,
    subject: impl Into<String>,
    message: impl Into<String>,
    since_ms: Option<u64>,
) {
    out.push(Issue {
        severity: weighted_severity(base_severity, impact).to_string(),
        kind: kind.to_string(),
        subject: subject.into(),
        message: message.into(),
        impact,
        since_ms,
    });
}

fn client_flag_severity(flag: &str) -> &'static str {
    match flag {
        "auth_failures" | "dhcpv4_no_lease" | "dhcpv6_no_lease"
        | "dhcpv4_timeout" | "dhcpv6_timeout" | "no_ip"
        | "auth_timeout_disconnect" | "mic_failure_disconnect" => "critical",
        _ => "warning",
    }
}

/// Collect all currently detected problems, ordered most severe first.
pub fn collect_issues(store: &StateStore, at: u64) -> Vec<Issue> {
    let mut out = Vec::new();
    let snap = store.snapshot(at);
    // Active client counts by AP and VLAN drive impact-weighted severity.
    let users = crate::users::build_users(store, at);
    let total_clients = users.len();
    let mut clients_by_ap: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut clients_by_vlan: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    for u in &users {
        if let Some(ap) = &u.ap {
            *clients_by_ap.entry(ap.clone()).or_default() += 1;
        }
        if let Some(vlan) = u.vlan {
            *clients_by_vlan.entry(vlan).or_default() += 1;
        }
    }

    // Controller uplink health.
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(cid) = client.strip_prefix("controller:") {
                if field == "uplink" && u.value.as_bool() == Some(false) {
                    push_issue(
                        &mut out,
                        "critical",
                        total_clients,
                        "controller_uplink_down",
                        cid.to_string(),
                        format!("Controller {cid} uplink health check is failing"),
                        Some(u.version.timestamp_ms),
                    );
                }
            }
        }
    }

    // Switch-level outages from LLDP topology + AP heartbeat.
    for sw in crate::ops::switch_rows(store, at) {
        let label = sw.name.clone().or_else(|| sw.mgmt_ip.clone()).unwrap_or_else(|| sw.id.clone());
        if sw.status == "down" {
            let impact: usize = sw.aps.iter().map(|a| clients_by_ap.get(a).copied().unwrap_or(0)).sum();
            push_issue(
                &mut out,
                "critical",
                impact,
                "switch_down",
                sw.id.clone(),
                format!(
                    "Switch {label} appears down: all {} APs ({}) missed heartbeats; {} clients affected",
                    sw.aps.len(),
                    sw.aps.join(", "),
                    impact
                ),
                sw.last_seen_ms,
            );
        } else if sw.status == "warning" {
            let impact: usize = sw.down_aps.iter().map(|a| clients_by_ap.get(a).copied().unwrap_or(0)).sum();
            push_issue(
                &mut out,
                "warning",
                impact,
                "switch_aps_down",
                sw.id.clone(),
                format!(
                    "Switch {label}: {} of {} APs down ({}); {} clients affected",
                    sw.down_aps.len(),
                    sw.aps.len(),
                    sw.down_aps.join(", "),
                    impact
                ),
                sw.last_seen_ms,
            );
        }
    }

    // AP-level state: unreachable, link down, BFD down, degraded path MTU.
    let aps = crate::users::build_aps(store, at);
    let mut ap_last_contact: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut ap_bfd_down: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut ap_carrier: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    let mut ap_mtu: std::collections::HashMap<String, serde_json::Value> = std::collections::HashMap::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            let Some(ap) = client.strip_prefix("ap:") else { continue };
            match field.as_str() {
                "last_contact" => {
                    if let Some(t) = u.value.as_u64() { ap_last_contact.insert(ap.to_string(), t); }
                }
                "mtu_probe" => { ap_mtu.insert(ap.to_string(), u.value.clone()); }
                "link" => {
                    if let Some(c) = u.value.get("carrier").and_then(serde_json::Value::as_bool) {
                        ap_carrier.insert(ap.to_string(), c);
                    }
                }
                _ => {
                    if field.starts_with("bfd:") && u.value.as_bool() == Some(false) {
                        ap_bfd_down.insert(ap.to_string());
                    }
                }
            }
        }
    }
    for ap in &aps {
        let last_contact = ap_last_contact.get(&ap.name).copied();
        if let Some(t) = last_contact {
            if !crate::ops::ap_contact_fresh(Some(t), at) {
                push_issue(
                    &mut out,
                    "critical",
                    clients_by_ap.get(&ap.name).copied().unwrap_or(0),
                    "ap_unreachable",
                    ap.name.clone(),
                    format!("AP {} has not contacted the controller for {}s", ap.name, at.saturating_sub(t) / 1000),
                    Some(t),
                );
            }
        } else {
            push_issue(
                &mut out,
                "warning",
                clients_by_ap.get(&ap.name).copied().unwrap_or(0),
                "ap_offline",
                ap.name.clone(),
                format!("AP {} has not contacted the controller (no heartbeat)", ap.name),
                None,
            );
        }
        if ap_bfd_down.contains(&ap.name) && crate::ops::ap_contact_fresh(last_contact, at) {
            push_issue(
                &mut out,
                "warning",
                clients_by_ap.get(&ap.name).copied().unwrap_or(0),
                "ap_bfd_down",
                ap.name.clone(),
                format!("AP {} reports a down BFD session to a controller", ap.name),
                None,
            );
        }
        if ap_carrier.get(&ap.name) == Some(&false) {
            push_issue(
                &mut out,
                "critical",
                clients_by_ap.get(&ap.name).copied().unwrap_or(0),
                "ap_link_down",
                ap.name.clone(),
                format!("AP {} Ethernet uplink carrier is down", ap.name),
                None,
            );
        }
        if let Some(m) = ap_mtu.get(&ap.name) {
            if m.get("degraded").and_then(serde_json::Value::as_bool).unwrap_or(false) {
                let path = m.get("path_mtu").and_then(serde_json::Value::as_u64).unwrap_or(0);
                let exp = m.get("expected_mtu").and_then(serde_json::Value::as_u64).filter(|v| *v > 0);
                push_issue(
                    &mut out,
                    "warning",
                    clients_by_ap.get(&ap.name).copied().unwrap_or(0),
                    "ap_mtu_degraded",
                    ap.name.clone(),
                    format!(
                        "AP {} path MTU to controller is {} (expected {}); tunnel traffic requires outer fragmentation/reassembly (performance impact)",
                        ap.name, path, exp.map_or_else(|| "?".into(), |v| v.to_string())
                    ),
                    m.get("at_ms").and_then(serde_json::Value::as_u64),
                );
            }
        }
    }

    // Active operational probes per VLAN.
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(vid) = client.strip_prefix("vlan:") {
                if field == "probe" {
                    if let Some(obj) = u.value.as_object() {
                        for (probe, val) in obj {
                            if !matches!(probe.as_str(), "dhcp" | "dns" | "internet") { continue; }
                            if val.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
                                let detail = val.get("detail").and_then(|v| v.as_str()).unwrap_or("failed");
                                let source = val.get("source").and_then(|v| v.as_str()).unwrap_or("unknown");
                                let sev = if probe == "dhcp" { "critical" } else { "warning" };
                                let impact = vid
                                    .parse::<u32>()
                                    .ok()
                                    .and_then(|v| clients_by_vlan.get(&v).copied())
                                    .unwrap_or(0);
                                push_issue(
                                    &mut out,
                                    sev,
                                    impact,
                                    "vlan_probe_failed",
                                    format!("vlan {vid}"),
                                    format!("VLAN {vid} {probe} probe failed via {source}: {detail}; {impact} clients affected"),
                                    val.get("at_ms").and_then(serde_json::Value::as_u64),
                                );
                            }
                        }
                    }
                }
            } else if client == "ha" && field == "internet_probe" && u.value.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
                let detail = u.value.get("detail").and_then(|v| v.as_str()).unwrap_or("failed");
                let domain = u.value.get("domain").and_then(|v| v.as_str()).unwrap_or("?");
                push_issue(
                    &mut out,
                    "warning",
                    total_clients,
                    "internet_probe_failed",
                    domain.to_string(),
                    format!("Internet check to {domain}:443 failed: {detail}"),
                    u.value.get("at_ms").and_then(serde_json::Value::as_u64),
                );
            }
        }
    }

    // Client trouble flags (one issue per client, worst severity wins).
    for u in users {
        if u.trouble.is_empty() { continue; }
        let severity = u
            .trouble
            .iter()
            .map(|f| client_flag_severity(f))
            .min_by_key(|s| severity_rank(s))
            .unwrap_or("warning");
        let mut msg = format!("Client {} trouble: {}", u.mac, u.trouble.join(", "));
        if let Some(ap) = &u.ap { msg.push_str(&format!(" (AP {ap})")); }
        if let Some(ssid) = &u.ssid { msg.push_str(&format!(" SSID {ssid}")); }
        if let Some(user) = &u.user { msg.push_str(&format!(" user {user}")); }
        push_issue(&mut out, severity, 1, "client_trouble", u.mac.clone(), msg, None);
    }

    out.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| b.impact.cmp(&a.impact))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.subject.cmp(&b.subject))
    });
    out
}


#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn put(s: &StateStore, client: &str, field: &str, value: serde_json::Value) {
        s.set_local(StateKey::UserField { client: client.into(), field: field.into() }, value, None);
    }

    #[test]
    fn stale_or_missing_ap_heartbeat_is_reported_offline() {
        let s = StateStore::new("issues-ap-offline");
        let now = crate::now_ms();
        put(&s, "ap:stale", "fleet", json!({"groups": []}));
        put(&s, "ap:stale", "endpoint", json!("10.0.0.43"));
        put(&s, "ap:stale", "last_contact", json!(now - crate::ops::AP_DOWN_MS - 1_000));
        put(&s, "ap:stale", "bfd:controller0", json!(false));
        put(&s, "ap:never", "fleet", json!({"groups": []}));
        put(&s, "ap:never", "endpoint", json!("10.0.0.44"));
        let issues = collect_issues(&s, now);
        let stale = issues.iter().find(|i| i.kind == "ap_unreachable" && i.subject == "stale").unwrap();
        assert_eq!(stale.severity, "critical");
        assert!(stale.message.contains("has not contacted the controller"), "{stale:?}");
        let never = issues.iter().find(|i| i.kind == "ap_offline" && i.subject == "never").unwrap();
        assert!(never.message.contains("no heartbeat"), "{never:?}");
        assert!(!issues.iter().any(|i| i.kind == "ap_bfd_down" && i.subject == "stale"),
            "offline AP should not also emit a stale BFD issue: {issues:?}");
    }

    #[test]
    fn issues_are_collected_and_sorted_by_severity() {
        let s = StateStore::new("issues-test");
        let now = crate::now_ms();
        put(&s, "controller:controller0", "uplink", json!(false));
        put(&s, "vlan:5", "probe", json!({
            "at_ms": now,
            "dhcp": {"ok": false, "source": "ap:ap1", "detail": "dhcp timeout", "at_ms": now},
            "dns": {"ok": false, "source": "ap:ap1", "detail": "dns failed", "at_ms": now},
        }));
        put(&s, "ha", "internet_probe", json!({"ok": false, "domain": "probe.test", "detail": "timeout", "at_ms": now}));
        let mac = "02:00:00:00:00:91";
        put(&s, mac, "ap", json!("ap1"));
        put(&s, mac, "ssid", json!("lab"));
        put(&s, mac, "last_seen", json!(now));
        put(&s, mac, "dhcpv4_timeout", json!(true));
        // dhcpv4_timeout is not a timestamp field in users.rs; use start/assoc to trigger trouble.
        put(&s, mac, "assoc_at", json!(now - 20_000));
        put(&s, mac, "dhcpv4_start", json!(now - 19_000));
        let issues = collect_issues(&s, now);
        let first_warning = issues.iter().position(|i| i.severity == "warning").unwrap();
        assert!(issues[..first_warning].iter().all(|i| i.severity == "critical"), "{issues:?}");
        assert!(issues[first_warning..].iter().all(|i| i.severity != "critical"), "{issues:?}");
        assert!(issues.iter().any(|i| i.kind == "controller_uplink_down"), "{issues:?}");
        assert!(issues.iter().any(|i| i.kind == "vlan_probe_failed" && i.subject == "vlan 5"), "{issues:?}");
        assert!(issues.iter().any(|i| i.kind == "client_trouble" && i.subject == mac && i.impact == 1), "{issues:?}");
        assert!(issues.iter().any(|i| i.kind == "internet_probe_failed"), "{issues:?}");

        // Impact weighting: a warning affecting 10+ clients escalates to
        // critical and same-severity issues sort by impact descending.
        let s2 = StateStore::new("issues-impact");
        put(&s2, "vlan:5", "probe", json!({
            "at_ms": now,
            "dns": {"ok": false, "source": "ap:ap1", "detail": "dns failed", "at_ms": now},
        }));
        for i in 0..10 {
            let mac = format!("02:00:00:00:01:{i:02x}");
            put(&s2, &mac, "ap", json!("ap1"));
            put(&s2, &mac, "radius_session", json!({"vlan": 5}));
            put(&s2, &mac, "last_seen", json!(now));
            put(&s2, &mac, "assoc_at", json!(now - 20_000));
            put(&s2, &mac, "dhcpv4_start", json!(now - 19_000));
        }
        let issues = collect_issues(&s2, now);
        let dns = issues.iter().find(|i| i.kind == "vlan_probe_failed").unwrap();
        assert_eq!(dns.impact, 10);
        assert_eq!(dns.severity, "critical", "{issues:?}");
        let client_issues: Vec<&Issue> = issues.iter().filter(|i| i.kind == "client_trouble").collect();
        assert_eq!(client_issues.len(), 10);
    }
}

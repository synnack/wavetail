//! Prometheus northbound metrics derived from live controller state and
//! process counters. Never includes key material or client payloads.

use crate::{now_ms, StateKey, StateStore};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

static RADIUS_ACCESS_REQUESTS: AtomicU64 = AtomicU64::new(0);
static RADIUS_ACCESS_ACCEPTS: AtomicU64 = AtomicU64::new(0);
static RADIUS_ACCESS_REJECTS: AtomicU64 = AtomicU64::new(0);
static RADIUS_ACCESS_CHALLENGES: AtomicU64 = AtomicU64::new(0);
static RADIUS_ACCOUNTING_REQUESTS: AtomicU64 = AtomicU64::new(0);
static RADIUS_BAD_AUTH: AtomicU64 = AtomicU64::new(0);
static RADIUS_UPSTREAM_ERRORS: AtomicU64 = AtomicU64::new(0);

pub fn radius_access_request() { RADIUS_ACCESS_REQUESTS.fetch_add(1, Ordering::Relaxed); }
pub fn radius_access_accept() { RADIUS_ACCESS_ACCEPTS.fetch_add(1, Ordering::Relaxed); }
pub fn radius_access_reject() { RADIUS_ACCESS_REJECTS.fetch_add(1, Ordering::Relaxed); }
pub fn radius_access_challenge() { RADIUS_ACCESS_CHALLENGES.fetch_add(1, Ordering::Relaxed); }
pub fn radius_accounting_request() { RADIUS_ACCOUNTING_REQUESTS.fetch_add(1, Ordering::Relaxed); }
pub fn radius_bad_auth() { RADIUS_BAD_AUTH.fetch_add(1, Ordering::Relaxed); }
pub fn radius_upstream_error() { RADIUS_UPSTREAM_ERRORS.fetch_add(1, Ordering::Relaxed); }

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn metric(out: &mut String, name: &str, labels: &[(&str, &str)], value: f64) {
    out.push_str(name);
    if !labels.is_empty() {
        out.push('{');
        for (i, (k, v)) in labels.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&format!("{k}=\"{}\"", esc(v)));
        }
        out.push('}');
    }
    if value.fract() == 0.0 {
        out.push_str(&format!(" {}\n", value as i64));
    } else {
        out.push_str(&format!(" {}\n", value));
    }
}

fn is_mac(s: &str) -> bool {
    s.split(':').count() == 6 && s.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

pub fn prometheus(store: &StateStore) -> String {
    let now = now_ms();
    let snap = store.snapshot(now);
    let mut user_fields = 0u64;
    let mut pmks = 0u64;
    let mut ap_endpoints: HashMap<String, String> = HashMap::new();
    let mut ap_bfd: HashMap<(String, String), bool> = HashMap::new();
    let mut ap_pairs: HashMap<String, Vec<String>> = HashMap::new();
    let mut controller_uplink: HashMap<String, (Option<String>, bool)> = HashMap::new();
    let mut client_owner: HashMap<String, u64> = HashMap::new();
    let mut client_owner_epoch: HashMap<String, u64> = HashMap::new();
    let mut radius_status: HashMap<String, u64> = HashMap::new();
    let mut clients_with_radius = 0u64;
    let mut owner_epoch_total = 0u64;
    let mut bindings = 0u64;
    for u in &snap {
        match &u.key {
            StateKey::Pmk { .. } => { pmks += 1; continue; }
            StateKey::UserField { client, field } => {
                user_fields += 1;
                if let Some(cid) = client.strip_prefix("controller:") {
                    let ent = controller_uplink.entry(cid.to_string()).or_insert((None, true));
                    if field == "local_ip" {
                        ent.0 = u.value.as_str().map(String::from);
                    } else if field == "uplink" {
                        ent.1 = u.value.as_bool().unwrap_or(true);
                    }
                } else if let Some(ap) = client.strip_prefix("ap:") {
                    if field == "endpoint" {
                        if let Some(ip) = u.value.as_str() { ap_endpoints.insert(ap.to_string(), ip.to_string()); }
                    } else if field == "pair" {
                        if let Ok(p) = serde_json::from_value::<Vec<String>>(u.value.clone()) {
                            ap_pairs.insert(ap.to_string(), p);
                        }
                    } else if let Some(ctl) = field.strip_prefix("bfd:") {
                        if let Some(up) = u.value.as_bool() {
                            ap_bfd.insert((ap.to_string(), ctl.to_string()), up);
                        }
                    }
                } else if is_mac(client) {
                    match field.as_str() {
                        "owner" => {
                            if let Some(o) = u.value.as_str() {
                                *client_owner.entry(o.to_string()).or_default() += 1;
                            }
                        }
                        "owner_epoch" => {
                            if let Some(e) = u.value.as_u64() {
                                owner_epoch_total += e;
                                *client_owner_epoch.entry(client.clone()).or_default() = e;
                            }
                        }
                        "ipv4" | "ipv6" => { bindings += 1; }
                        "radius_session" => {
                            clients_with_radius += 1;
                            let st = u.value.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
                            *radius_status.entry(st.to_string()).or_default() += 1;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    let users = crate::users::build_users(store, now);
    let aps = crate::users::build_aps(store, now);
    let mut out = String::new();
    metric(&mut out, "wifictl_controller_up", &[], 1.0);
    metric(&mut out, "wifictl_controller_now_ms", &[], now as f64);
    metric(&mut out, "wifictl_state_entries", &[("kind", "user_field")], user_fields as f64);
    metric(&mut out, "wifictl_state_entries", &[("kind", "pmk")], pmks as f64);
    metric(&mut out, "wifictl_peer_pending_updates", &[], store.pending_len() as f64);
    metric(&mut out, "wifictl_telemetry_configured", &[], if crate::telemetry::clickhouse_url().is_some() { 1.0 } else { 0.0 });
    metric(&mut out, "wifictl_radius_access_requests_total", &[], RADIUS_ACCESS_REQUESTS.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wifictl_radius_access_accepts_total", &[], RADIUS_ACCESS_ACCEPTS.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wifictl_radius_access_rejects_total", &[], RADIUS_ACCESS_REJECTS.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wifictl_radius_access_challenges_total", &[], RADIUS_ACCESS_CHALLENGES.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wifictl_radius_accounting_requests_total", &[], RADIUS_ACCOUNTING_REQUESTS.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wifictl_radius_bad_authenticator_total", &[], RADIUS_BAD_AUTH.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wifictl_radius_upstream_errors_total", &[], RADIUS_UPSTREAM_ERRORS.load(Ordering::Relaxed) as f64);
    metric(&mut out, "wifictl_radius_sessions", &[], clients_with_radius as f64);
    for (status, count) in &radius_status {
        metric(&mut out, "wifictl_radius_sessions_by_status", &[("status", status)], *count as f64);
    }
    metric(&mut out, "wifictl_client_bindings", &[], bindings as f64);
    metric(&mut out, "wifictl_client_owner_epoch_total", &[], owner_epoch_total as f64);
    for (owner, count) in &client_owner {
        metric(&mut out, "wifictl_client_owner_count", &[("owner", owner)], *count as f64);
    }
    let _ = &client_owner_epoch;
    for (cid, (ip, healthy)) in &controller_uplink {
        metric(&mut out, "wifictl_controller_uplink_healthy",
            &[("controller", cid), ("ip", ip.as_deref().unwrap_or(""))],
            if *healthy { 1.0 } else { 0.0 });
    }
    for ap in &aps {
        let bfd_down = ap_bfd.iter().any(|((a, _), up)| a == &ap.name && !up);
        let status = if ap.endpoint.is_none() && ap.total_clients == 0 {
            "offline"
        } else if bfd_down { "warning" } else { "online" };
        metric(&mut out, "wifictl_ap_status", &[("ap", &ap.name), ("status", status)], 1.0);
        metric(&mut out, "wifictl_ap_clients", &[("ap", &ap.name)], ap.total_clients as f64);
        metric(&mut out, "wifictl_ap_endpoint_present", &[("ap", &ap.name)], if ap.endpoint.is_some() { 1.0 } else { 0.0 });
    }
    for ((ap, ctl), up) in &ap_bfd {
        metric(&mut out, "wifictl_ap_bfd_up", &[("ap", ap), ("controller", ctl)], if *up { 1.0 } else { 0.0 });
    }
    for (ap, pair) in &ap_pairs {
        for ctl in pair {
            if !ap_bfd.contains_key(&(ap.clone(), ctl.clone())) {
                metric(&mut out, "wifictl_ap_bfd_missing", &[("ap", ap), ("controller", ctl)], 1.0);
            }
        }
    }
    metric(&mut out, "wifictl_clients_total", &[], users.len() as f64);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prometheus_exposes_all_health_states_without_keys() {
        let store = StateStore::new("controller0");
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() }, serde_json::json!("10.0.0.1"), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() }, serde_json::json!(["controller0","controller1"]), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller0".into() }, serde_json::json!(true), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller1".into() }, serde_json::json!(false), None);
        store.set_local(StateKey::UserField { client: "ap:ap2".into(), field: "endpoint".into() }, serde_json::json!("10.0.0.3"), None);
        store.set_local(StateKey::UserField { client: "ap:ap2".into(), field: "pair".into() }, serde_json::json!(["controller0","controller1"]), None);
        store.set_local(StateKey::UserField { client: "ap:ap2".into(), field: "bfd:controller0".into() }, serde_json::json!(true), None);
        store.set_local(StateKey::UserField { client: "controller:controller0".into(), field: "local_ip".into() }, serde_json::json!("10.0.0.2"), None);
        store.set_local(StateKey::UserField { client: "controller:controller0".into(), field: "uplink".into() }, serde_json::json!(true), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "owner".into() }, serde_json::json!("controller0"), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ipv4".into() }, serde_json::json!("10.0.0.9"), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "radius_session".into() }, serde_json::json!({"status":"Start"}), None);
        store.set_local(StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() }, serde_json::json!({"tk":"secret"}), None);
        let text = prometheus(&store);
        for m in ["wifictl_ap_status", "wifictl_ap_bfd_up", "wifictl_ap_bfd_missing",
                  "wifictl_controller_uplink_healthy", "wifictl_client_owner_count",
                  "wifictl_radius_sessions", "wifictl_radius_access_requests_total",
                  "wifictl_state_entries", "wifictl_peer_pending_updates"] {
            assert!(text.contains(m), "missing metric {m}:\n{text}");
        }
        assert!(text.contains("status=\"warning\""));
        assert!(!text.contains("secret"));
        assert!(!text.contains("02:00:00:00:00:01")); // no per-client cardinality/labels
    }

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(esc("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}

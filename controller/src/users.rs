//! Central STA/user table aggregation for `wifictl show users`.
//!
//! Combines synced state records into one row per client MAC:
//! - IP bindings / AP / owner
//! - TK / SSID / suite (TK hex optional at presentation time)
//! - RADIUS username / session
//! - assigned VLAN from the AP profile matching the SSID
//! - association / first-IPv4 / first-IPv6 timing telemetry

use crate::StateKey;
use crate::StateStore;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
pub struct UserRow {
    pub mac: String,
    pub user: Option<String>,
    pub ssid: Option<String>,
    pub vlan: Option<u32>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub ap: Option<String>,
    pub owner: Option<String>,
    pub suite: Option<String>,
    pub tk: Option<String>,
    pub assoc_ms: Option<u64>,
    pub first_ipv4_ms: Option<u64>,
    pub first_ipv6_ms: Option<u64>,
    pub ipv4_ms: Option<u64>,
    pub ipv6_ms: Option<u64>,
    pub last_seen_ms: Option<u64>,
}

fn is_mac(s: &str) -> bool {
    s.split(':').count() == 6
        && s.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

pub fn build_users(store: &StateStore, at_ms: u64) -> Vec<UserRow> {
    let snap = store.snapshot(at_ms);
    let mut fields: HashMap<String, HashMap<String, serde_json::Value>> = HashMap::new();
    let mut profiles: HashMap<String, Vec<(String, Option<u32>)>> = HashMap::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(ap) = client.strip_prefix("ap:") {
                if field.starts_with("profile:") {
                    let ssid = u.value.get("ssid").and_then(|v| v.as_str()).map(String::from);
                    let vlan = u.value.get("vlan").and_then(|v| v.as_u64()).map(|v| v as u32);
                    if let Some(ssid) = ssid {
                        profiles.entry(ap.to_string()).or_default().push((ssid, vlan));
                    }
                }
                continue;
            }
            if !is_mac(client) {
                continue;
            }
            fields
                .entry(client.clone())
                .or_default()
                .insert(field.clone(), u.value.clone());
        }
    }
    let mut rows = Vec::new();
    for (mac, f) in fields {
        let has_any = ["ipv4", "ipv6", "ap", "owner", "tk", "radius_session"]
            .iter()
            .any(|k| f.contains_key(*k));
        if !has_any {
            continue;
        }
        let str_field = |k: &str| f.get(k).and_then(|v| v.as_str()).map(String::from);
        let num_field = |k: &str| f.get(k).and_then(|v| v.as_u64());
        let tk_obj = f.get("tk");
        let tk_hex = tk_obj.and_then(|v| v.get("tk")).and_then(|v| v.as_str()).map(String::from);
        let tk_ssid = tk_obj.and_then(|v| v.get("ssid")).and_then(|v| v.as_str()).map(String::from);
        let suite = tk_obj.and_then(|v| v.get("suite")).and_then(|v| v.as_str()).map(String::from);
        let assoc_ms = tk_obj.and_then(|v| v.get("at_ms")).and_then(|v| v.as_u64());
        let radius = f.get("radius_session");
        let user = radius.and_then(|v| v.get("user")).and_then(|v| v.as_str()).map(String::from);
        let ap = str_field("ap");
        let mut vlan = radius.and_then(|v| v.get("vlan")).and_then(|v| v.as_u64()).map(|v| v as u32);
        if vlan.is_none() {
            if let (Some(ap), Some(ssid)) = (&ap, &tk_ssid) {
                if let Some(list) = profiles.get(ap) {
                    vlan = list.iter().find(|(s, _)| s == ssid).and_then(|(_, v)| *v);
                }
            }
        }
        let first_ipv4_ms = num_field("first_ipv4");
        let first_ipv6_ms = num_field("first_ipv6");
        let ipv4_ms = match (assoc_ms, first_ipv4_ms) {
            (Some(a), Some(t)) if t >= a => Some(t - a),
            _ => None,
        };
        let ipv6_ms = match (assoc_ms, first_ipv6_ms) {
            (Some(a), Some(t)) if t >= a => Some(t - a),
            _ => None,
        };
        rows.push(UserRow {
            mac,
            user,
            ssid: tk_ssid,
            vlan,
            ipv4: str_field("ipv4"),
            ipv6: str_field("ipv6"),
            ap,
            owner: str_field("owner"),
            suite,
            tk: tk_hex,
            assoc_ms,
            first_ipv4_ms,
            first_ipv6_ms,
            ipv4_ms,
            ipv6_ms,
            last_seen_ms: num_field("last_seen"),
        });
    }
    rows.sort_by(|a, b| a.mac.cmp(&b.mac));
    rows
}

pub fn users_json(store: &StateStore, at_ms: u64) -> serde_json::Value {
    serde_json::json!({ "users": build_users(store, at_ms) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn put(store: &StateStore, client: &str, field: &str, value: serde_json::Value) {
        store.set_local(
            StateKey::UserField { client: client.into(), field: field.into() },
            value,
            None,
        );
    }

    #[test]
    fn user_table_aggregates_binding_radius_tk_vlan_and_timings() {
        let store = StateStore::new("controller0");
        let mac = "02:00:00:00:00:11";
        put(&store, "ap:u6plus-01", "profile:wifictl_5g_102", json!({"ssid": "wifictl-gre-5g", "vlan": 102}));
        put(&store, mac, "ap", json!("u6plus-01"));
        put(&store, mac, "owner", json!("controller0"));
        put(&store, mac, "ipv4", json!("10.255.100.10"));
        put(&store, mac, "first_ipv4", json!(1_250u64));
        put(&store, mac, "first_ipv6", json!(1_600u64));
        put(&store, mac, "last_seen", json!(2_000u64));
        put(&store, mac, "radius_session", json!({"user": "alice", "status": "Start"}));
        put(&store, mac, "tk", json!({
            "tk": "aabbccddeeff00112233445566778899",
            "ssid": "wifictl-gre-5g",
            "suite": "ccmp",
            "at_ms": 1_000u64,
        }));
        let rows = build_users(&store, 10_000);
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r.mac, mac);
        assert_eq!(r.user.as_deref(), Some("alice"));
        assert_eq!(r.ssid.as_deref(), Some("wifictl-gre-5g"));
        assert_eq!(r.vlan, Some(102));
        assert_eq!(r.ipv4.as_deref(), Some("10.255.100.10"));
        assert_eq!(r.ap.as_deref(), Some("u6plus-01"));
        assert_eq!(r.owner.as_deref(), Some("controller0"));
        assert_eq!(r.suite.as_deref(), Some("ccmp"));
        assert_eq!(r.ipv4_ms, Some(250));
        assert_eq!(r.ipv6_ms, Some(600));
        assert_eq!(r.tk.as_deref(), Some("aabbccddeeff00112233445566778899"));
    }

    #[test]
    fn user_table_omits_non_clients_and_handles_missing_timing() {
        let store = StateStore::new("controller0");
        put(&store, "ap:u6plus-01", "ap_info", json!({"radios": []}));
        put(&store, "02:00:00:00:00:22", "ipv6", json!("2001:db8::22"));
        let rows = build_users(&store, 10_000);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ipv4_ms, None);
        assert_eq!(rows[0].ipv6_ms, None);
        assert!(rows[0].user.is_none());
    }
}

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

/// How long after its last state write a client still counts as associated.
/// Same threshold as `crate::CLIENT_STALE_MS`, after which entries are
/// withdrawn entirely — the client table only ever shows active clients.
pub const ACTIVE_WINDOW_MS: u64 = crate::CLIENT_STALE_MS;

#[derive(Debug, Clone, Serialize)]
pub struct UserRow {
    pub mac: String,
    pub user: Option<String>,
    /// EAP outer identity from the Access-Request (RFC 3748 §5.1) — often
    /// the anonymous identity (`anon@example.org`), distinct from the
    /// User-Name the RADIUS server returned in Access-Accept.
    pub outer_identity: Option<String>,
    pub ssid: Option<String>,
    pub band: Option<String>,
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
    let mut profiles: HashMap<String, Vec<(String, Option<u32>, Option<String>)>> = HashMap::new();
    let mut pairs: HashMap<String, Vec<String>> = HashMap::new();
    // Last activity per client: a refreshed last_seen value where present,
    // else the newest write to any of its entries. Rows older than
    // ACTIVE_WINDOW_MS are dropped so the table only shows active
    // associations (the withdrawer removes the state entirely after the
    // same window).
    let mut last_activity: HashMap<String, u64> = HashMap::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(ap) = client.strip_prefix("ap:") {
                if field == "pair" {
                    if let Ok(p) = serde_json::from_value::<Vec<String>>(u.value.clone()) {
                        pairs.insert(ap.to_string(), p);
                    }
                }
                if field.starts_with("profile:") {
                    let ssid = u.value.get("ssid").and_then(|v| v.as_str()).map(String::from);
                    let vlan = u.value.get("vlan").and_then(|v| v.as_u64()).map(|v| v as u32);
                    let band = u.value.get("band").and_then(|v| v.as_str()).map(String::from);
                    if let Some(ssid) = ssid {
                        profiles.entry(ap.to_string()).or_default().push((ssid, vlan, band));
                    }
                }
                continue;
            }
            if !is_mac(client) {
                continue;
            }
            let mut act = u.version.timestamp_ms;
            if field == "last_seen" {
                if let Some(v) = u.value.as_u64() { act = act.max(v); }
            }
            let slot = last_activity.entry(client.clone()).or_insert(0);
            if act > *slot { *slot = act; }
            fields
                .entry(client.clone())
                .or_default()
                .insert(field.clone(), u.value.clone());
        }
    }
    let mut rows = Vec::new();
    for (mac, f) in fields {
        let activity = last_activity.get(&mac).copied().unwrap_or(0);
        if at_ms.saturating_sub(activity) > ACTIVE_WINDOW_MS {
            continue;
        }
        let has_any = [
            "ipv4", "ipv6", "ap", "owner", "tk", "radius_session", "identity",
        ]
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
        let ssid = tk_ssid.clone().or_else(|| str_field("ssid"));
        let suite = tk_obj.and_then(|v| v.get("suite")).and_then(|v| v.as_str()).map(String::from);
        let assoc_ms = tk_obj.and_then(|v| v.get("at_ms")).and_then(|v| v.as_u64());
        let radius = f.get("radius_session");
        let identity = f.get("identity");
        let user = identity
            .and_then(|v| v.get("radius_user"))
            .and_then(|v| v.as_str())
            .map(String::from)
            .or_else(|| {
                radius
                    .and_then(|v| v.get("user"))
                    .and_then(|v| v.as_str())
                    .map(String::from)
            });
        let outer_identity = identity
            .and_then(|v| v.get("outer_identity"))
            .and_then(|v| v.as_str())
            .map(String::from);
        let mut ap = str_field("ap");
        if ap.is_none() {
            if let Some(ssid) = &ssid {
                let matches: Vec<&String> = profiles
                    .iter()
                    .filter(|(_, list)| list.iter().any(|(s, _, _)| s == ssid))
                    .map(|(ap, _)| ap)
                    .collect();
                if matches.len() == 1 {
                    ap = Some(matches[0].clone());
                }
            }
        }
        let mut band = str_field("band");
        let mut vlan = radius.and_then(|v| v.get("vlan")).and_then(|v| v.as_u64()).map(|v| v as u32);
        if let (Some(ap), Some(ssid)) = (&ap, &ssid) {
            if let Some(list) = profiles.get(ap) {
                if let Some((_, v, b)) = list.iter().find(|(s, _, _)| s == ssid) {
                    if vlan.is_none() { vlan = *v; }
                    if band.is_none() { band = b.clone(); }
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
        let owner = str_field("owner").or_else(|| {
            let ap = ap.as_ref()?;
            let pair = pairs.get(ap)?;
            crate::ha::select_owner(pair, &mac).ok().map(|s| s.to_string())
        });
        rows.push(UserRow {
            mac,
            user,
            outer_identity,
            ssid,
            band,
            vlan,
            // Address lists (see bindings::record_client_addr): display the
            // primary (first) address; the full list lives in state.
            ipv4: crate::bindings::first_client_addr(f.get("ipv4")),
            ipv6: crate::bindings::first_client_addr(f.get("ipv6")),
            ap,
            owner,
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

#[derive(Debug, Clone, Serialize)]
pub struct ApRow {
    pub name: String,
    pub model: Option<String>,
    pub endpoint: Option<String>,
    pub clients_2g: u32,
    pub clients_5g: u32,
    pub clients_6g: u32,
    pub total_clients: u32,
}

pub fn build_aps(store: &StateStore, at_ms: u64) -> Vec<ApRow> {
    let snap = store.snapshot(at_ms);
    let mut info: HashMap<String, (Option<String>, Option<String>, bool, bool)> = HashMap::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            let Some(name) = client.strip_prefix("ap:") else { continue };
            let ent = info.entry(name.to_string()).or_insert((None, None, false, false));
            match field.as_str() {
                "endpoint" => ent.1 = u.value.as_str().map(String::from),
                "fleet" => ent.2 = true,
                "ap_info" => {
                    if let Some(m) = u.value.get("model").and_then(|v| v.as_str()) {
                        ent.0 = Some(m.to_string());
                    }
                    if u.value.get("radios").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false) {
                        ent.3 = true;
                    }
                }
                _ => {}
            }
        }
    }
    let users = build_users(store, at_ms);
    let mut out = Vec::new();
    for (name, (model, endpoint, has_fleet, has_radios)) in info {
        if !(has_fleet || endpoint.is_some() || has_radios) {
            continue;
        }
        let mut c2 = 0;
        let mut c5 = 0;
        let mut c6 = 0;
        let mut total = 0;
        for u in &users {
            if u.tk.is_none() || u.ap.as_deref() != Some(name.as_str()) {
                continue;
            }
            total += 1;
            match u.band.as_deref() {
                Some("2g") => c2 += 1,
                Some("5g") => c5 += 1,
                Some("6g") => c6 += 1,
                _ => {}
            }
        }
        out.push(ApRow {
            name,
            model,
            endpoint,
            clients_2g: c2,
            clients_5g: c5,
            clients_6g: c6,
            total_clients: total,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn aps_json(store: &StateStore, at_ms: u64) -> serde_json::Value {
    serde_json::json!({ "aps": build_aps(store, at_ms) })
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
        let rows = build_users(&store, crate::now_ms());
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
        let rows = build_users(&store, crate::now_ms());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ipv4_ms, None);
        assert_eq!(rows[0].ipv6_ms, None);
        assert!(rows[0].user.is_none());
    }

    #[test]
    fn aps_table_lists_ap_model_endpoint_and_per_radio_clients() {
        let store = StateStore::new("controller0");
        put(&store, "ap:u6plus-01", "endpoint", json!("10.255.5.43"));
        put(&store, "ap:u6plus-01", "pair", json!(["controller0", "controller1"]));
        put(&store, "ap:u6plus-01", "fleet", json!({"groups": ["dev-multimode"]}));
        put(&store, "ap:u6plus-01", "ap_info", json!({"model": "Ubiquiti UniFi 6 Plus", "radios": [{"phy": "phy0"}]}));
        put(&store, "ap:u6plus-01", "profile:wifictl_2g_102", json!({"ssid": "wifictl-gre-2g", "band": "2g", "vlan": 102}));
        put(&store, "ap:u6plus-01", "profile:wifictl_5g_102", json!({"ssid": "wifictl-gre-5g", "band": "5g", "vlan": 102}));
        let m1 = "02:00:00:00:00:01";
        put(&store, m1, "tk", json!({"tk": "aa", "ssid": "wifictl-gre-2g", "suite": "ccmp", "at_ms": 1000u64}));
        let m2 = "02:00:00:00:00:02";
        put(&store, m2, "tk", json!({"tk": "bb", "ssid": "wifictl-gre-5g", "suite": "ccmp", "at_ms": 1000u64}));
        let rows = build_aps(&store, crate::now_ms());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "u6plus-01");
        assert_eq!(rows[0].model.as_deref(), Some("Ubiquiti UniFi 6 Plus"));
        assert_eq!(rows[0].endpoint.as_deref(), Some("10.255.5.43"));
        assert_eq!(rows[0].clients_2g, 1);
        assert_eq!(rows[0].clients_5g, 1);
        assert_eq!(rows[0].total_clients, 2);
        let users = build_users(&store, crate::now_ms());
        assert!(users.iter().all(|u| u.owner.is_some()));
    }

    #[test]
    fn user_table_shows_only_active_associations() {
        let store = StateStore::new("controller0");
        let now = crate::now_ms();
        // Active client: binding refreshed well inside the window.
        put_at(&store, "02:00:00:00:00:31", "ap", json!("ap1"), now - 60_000);
        // Idle client: last write older than the window -> hidden from the
        // table (its state is withdrawn by the expire loop separately).
        put_at(&store, "02:00:00:00:00:32", "ap", json!("ap1"), now - ACTIVE_WINDOW_MS - 60_000);
        let rows = build_users(&store, now);
        let macs: Vec<&str> = rows.iter().map(|u| u.mac.as_str()).collect();
        assert!(macs.contains(&"02:00:00:00:00:31"), "active client shown: {macs:?}");
        assert!(!macs.contains(&"02:00:00:00:00:32"), "idle client hidden: {macs:?}");
    }

    /// Like `put`, but backdates the entry's write timestamp.
    fn put_at(store: &StateStore, client: &str, field: &str, value: serde_json::Value, ts_ms: u64) {
        store.apply_remote(crate::StateUpdate {
            key: StateKey::UserField { client: client.into(), field: field.into() },
            value,
            version: crate::Version { timestamp_ms: ts_ms, controller_id: "t".into(), seq: 1 },
            expires_at_ms: None,
        });
    }
}

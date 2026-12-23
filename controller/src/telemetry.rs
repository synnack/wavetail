//! Admin/UI telemetry aggregation.
//!
//! Live identity/association state comes from the in-memory state store.
//! Time-series telemetry and event logs come from ClickHouse when configured
//! (the APs push OTLP to Vector which writes `wifictl.otlp_metrics` and
//! `wifictl.otlp_logs`). No raw key material is returned to the dashboard.

use crate::{now_ms, StateKey, StateStore};
use serde::{Deserialize, Serialize};
use std::sync::RwLock;

static CLICKHOUSE_URL: RwLock<Option<String>> = RwLock::new(None);

pub fn set_clickhouse_url(url: Option<String>) {
    *CLICKHOUSE_URL.write().unwrap() = url;
}

pub fn clickhouse_url() -> Option<String> {
    CLICKHOUSE_URL.read().unwrap().clone()
}

fn valid_mac(mac: &str) -> bool {
    mac.split(':').count() == 6
        && mac.split(':').all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

#[derive(Debug, Clone, Serialize)]
pub struct ControllerHealth {
    pub controller: String,
    pub local_ip: Option<String>,
    pub uplink_healthy: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub now_ms: u64,
    pub controller_id: String,
    pub aps_total: usize,
    pub aps_online: usize,
    pub clients_total: usize,
    pub clients_2g: usize,
    pub clients_5g: usize,
    pub clients_6g: usize,
    pub controllers: Vec<ControllerHealth>,
    pub aps: Vec<serde_json::Value>,
    pub users: Vec<serde_json::Value>,
    pub telemetry_available: bool,
}

pub fn overview(store: &StateStore, at_ms: u64) -> Overview {
    let aps = crate::users::build_aps(store, at_ms);
    let users = crate::users::build_users(store, at_ms);
    let snap = store.snapshot(at_ms);
    let mut controllers: Vec<ControllerHealth> = Vec::new();
    let mut ctrl_ips: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut ctrl_health: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    let mut ap_endpoints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(cid) = client.strip_prefix("controller:") {
                if field == "local_ip" {
                    if let Some(ip) = u.value.as_str() { ctrl_ips.insert(cid.to_string(), ip.to_string()); }
                } else if field == "uplink" {
                    if let Some(h) = u.value.as_bool() { ctrl_health.insert(cid.to_string(), h); }
                }
            }
            if client.starts_with("ap:") && field == "endpoint" {
                if let Some(ip) = u.value.as_str() { ap_endpoints.insert(client.clone(), ip.to_string()); }
            }
        }
    }
    let mut cids: Vec<String> = ctrl_ips.keys().chain(ctrl_health.keys()).cloned().collect();
    cids.sort();
    cids.dedup();
    for cid in cids {
        controllers.push(ControllerHealth {
            controller: cid.clone(),
            local_ip: ctrl_ips.get(&cid).cloned(),
            uplink_healthy: ctrl_health.get(&cid).copied().unwrap_or(true),
        });
    }
    let now = now_ms();
    let online_window_ms = 120_000u64;
    let aps_online = aps
        .iter()
        .filter(|a| {
            a.endpoint.is_some()
                || users.iter().any(|u| u.ap.as_deref() == Some(a.name.as_str())
                    && u.last_seen_ms.map(|t| now.saturating_sub(t) <= online_window_ms).unwrap_or(false))
        })
        .count();
    let mut c2 = 0; let mut c5 = 0; let mut c6 = 0;
    for u in &users {
        match u.band.as_deref() {
            Some("2g") => c2 += 1,
            Some("5g") => c5 += 1,
            Some("6g") => c6 += 1,
            _ => {}
        }
    }
    let ap_json: Vec<serde_json::Value> = aps
        .iter()
        .map(|a| {
            serde_json::json!({
                "name": a.name,
                "model": a.model,
                "endpoint": a.endpoint,
                "clients_2g": a.clients_2g,
                "clients_5g": a.clients_5g,
                "clients_6g": a.clients_6g,
                "total_clients": a.total_clients,
            })
        })
        .collect();
    let user_json: Vec<serde_json::Value> = users
        .iter()
        .map(|u| serde_json::json!({
            "mac": u.mac,
            "user": u.user,
            "ssid": u.ssid,
            "band": u.band,
            "vlan": u.vlan,
            "ipv4": u.ipv4,
            "ipv6": u.ipv6,
            "ap": u.ap,
            "owner": u.owner,
            "suite": u.suite,
            "last_seen_ms": u.last_seen_ms,
        }))
        .collect();
    Overview {
        now_ms: at_ms,
        controller_id: store.controller_id().to_string(),
        aps_total: aps.len(),
        aps_online,
        clients_total: users.len(),
        clients_2g: c2,
        clients_5g: c5,
        clients_6g: c6,
        controllers,
        aps: ap_json,
        users: user_json,
        telemetry_available: clickhouse_url().is_some(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StaLogRow {
    pub ts_ms: i64,
    pub host: String,
    pub event: String,
    pub ifname: String,
    pub message: String,
    pub attributes: serde_json::Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryPoint {
    pub ts_ms: i64,
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
    pub signal_dbm: Option<f64>,
    pub signal_avg_dbm: Option<f64>,
    pub expected_bps: Option<f64>,
    pub tx_retries: Option<f64>,
    pub tx_failed: Option<f64>,
    pub rx_duration_ms: Option<f64>,
    pub tx_duration_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StaDetail {
    pub mac: String,
    pub now_ms: u64,
    pub found: bool,
    pub user: Option<serde_json::Value>,
    pub state: serde_json::Value,
    pub telemetry_source: String,
    pub telemetry_error: Option<String>,
    pub goodput: Vec<TelemetryPoint>,
    pub telemetry: Vec<serde_json::Value>,
    pub logs: Vec<StaLogRow>,
}

fn ch_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn metrics_query(mac: &str, range_s: u64, limit: u64) -> String {
    let m = ch_escape(mac);
    format!(
        "SELECT toUnixTimestamp64Milli(ts) AS t, metric, value, labels \
         FROM wifictl.otlp_metrics \
         WHERE ts >= now() - INTERVAL {range_s} SECOND \
           AND (labels['station'] = '{m}' OR labels['mac'] = '{m}') \
           AND metric IN ('wlan_station_rx_bytes','wlan_station_tx_bytes',\
             'wlan_station_signal_dbm','wlan_station_signal_avg_dbm',\
             'wlan_station_expected_throughput','wlan_station_tx_retries',\
             'wlan_station_tx_failed','wlan_station_rx_duration','wlan_station_tx_duration',\
             'wlan_station_hostapd_rx_bytes','wlan_station_hostapd_tx_bytes',\
             'wlan_station_hostapd_rx_airtime_ms','wlan_station_hostapd_tx_airtime_ms') \
         ORDER BY ts ASC LIMIT {limit} FORMAT JSONEachRow"
    )
}

fn logs_query(mac: &str, range_s: u64, limit: u64) -> String {
    let m = ch_escape(mac);
    format!(
        "SELECT toUnixTimestamp64Milli(ts) AS t, host, event, ifname, message, attributes \
         FROM wifictl.otlp_logs \
         WHERE ts >= now() - INTERVAL {range_s} SECOND \
           AND (attributes['station'] = '{m}' OR attributes['mac'] = '{m}' \
                OR attributes['addr'] = '{m}' OR attributes['sta'] = '{m}' \
                OR positionCaseInsensitive(message, '{m}') > 0) \
         ORDER BY ts DESC LIMIT {limit} FORMAT JSONEachRow"
    )
}

fn as_f64(v: &serde_json::Value, key: &str) -> Option<f64> {
    v.get(key).and_then(|x| {
        x.as_f64().or_else(|| x.as_str().and_then(|s| s.parse::<f64>().ok()))
    })
}

fn parse_metrics_rows(text: &str) -> Result<Vec<(i64, String, f64)>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("telemetry row: {e}"))?;
        let t = as_f64(&v, "t").unwrap_or(0.0) as i64;
        let metric = v.get("metric").and_then(|m| m.as_str()).unwrap_or("").to_string();
        let value = as_f64(&v, "value").unwrap_or(0.0);
        if !metric.is_empty() { out.push((t, metric, value)); }
    }
    Ok(out)
}

fn parse_log_rows(text: &str) -> Result<Vec<StaLogRow>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("log row: {e}"))?;
        out.push(StaLogRow {
            ts_ms: as_f64(&v, "t").unwrap_or(0.0) as i64,
            host: v.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            event: v.get("event").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            ifname: v.get("ifname").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            message: v.get("message").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            attributes: v.get("attributes").cloned().unwrap_or(serde_json::Value::Null),
        });
    }
    Ok(out)
}

/// Aggregate raw station metric rows into dashboard points, computing
/// goodput from counter deltas (bytes/s -> bits/s) and preserving signal,
/// expected throughput, retry/failure and airtime values.
fn build_goodput_series(rows: &[(i64, String, f64)]) -> Vec<TelemetryPoint> {
    #[derive(Default)]
    struct Bucket {
        ts: i64,
        rx: Option<f64>,
        tx: Option<f64>,
        signal: Option<f64>,
        signal_avg: Option<f64>,
        expected: Option<f64>,
        retries: Option<f64>,
        failed: Option<f64>,
        rx_dur: Option<f64>,
        tx_dur: Option<f64>,
    }
    let mut buckets: Vec<Bucket> = Vec::new();
    for (t, metric, val) in rows {
        // group rows within 1 second of each other
        let b = if let Some(last) = buckets.last_mut() {
            if (*t - last.ts).abs() <= 250 { last } else { buckets.push(Bucket { ts: *t, ..Default::default() }); buckets.last_mut().unwrap() }
        } else {
            buckets.push(Bucket { ts: *t, ..Default::default() });
            buckets.last_mut().unwrap()
        };
        match metric.as_str() {
            "wlan_station_rx_bytes" | "wlan_station_hostapd_rx_bytes" => b.rx = Some(*val),
            "wlan_station_tx_bytes" | "wlan_station_hostapd_tx_bytes" => b.tx = Some(*val),
            "wlan_station_signal_dbm" => b.signal = Some(*val),
            "wlan_station_signal_avg_dbm" => b.signal_avg = Some(*val),
            "wlan_station_expected_throughput" => b.expected = Some(*val),
            "wlan_station_tx_retries" => b.retries = Some(*val),
            "wlan_station_tx_failed" => b.failed = Some(*val),
            "wlan_station_rx_duration" => b.rx_dur = Some(*val),
            "wlan_station_tx_duration" => b.tx_dur = Some(*val),
            _ => {}
        }
    }
    let mut out = Vec::new();
    let mut prev: Option<&Bucket> = None;
    for b in &buckets {
        let mut rx_bps = None;
        let mut tx_bps = None;
        if let Some(p) = prev {
            let dt = (b.ts - p.ts) as f64 / 1000.0;
            if dt > 0.0 {
                if let (Some(a), Some(c)) = (p.rx, b.rx) {
                    if c >= a { rx_bps = Some((c - a) * 8.0 / dt); }
                }
                if let (Some(a), Some(c)) = (p.tx, b.tx) {
                    if c >= a { tx_bps = Some((c - a) * 8.0 / dt); }
                }
            }
        }
        out.push(TelemetryPoint {
            ts_ms: b.ts,
            rx_bps,
            tx_bps,
            signal_dbm: b.signal,
            signal_avg_dbm: b.signal_avg,
            expected_bps: b.expected,
            tx_retries: b.retries,
            tx_failed: b.failed,
            rx_duration_ms: b.rx_dur,
            tx_duration_ms: b.tx_dur,
        });
        prev = Some(b);
    }
    out
}

fn state_fields(store: &StateStore, mac: &str, at_ms: u64) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    for u in store.snapshot(at_ms) {
        if let StateKey::UserField { client, field } = &u.key {
            if client == mac {
                // Never expose raw TK bytes through the dashboard.
                if field == "tk" {
                    let mut t = u.value.clone();
                    if let Some(o) = t.as_object_mut() { o.remove("tk"); }
                    obj.insert(field.clone(), t);
                } else {
                    obj.insert(field.clone(), u.value.clone());
                }
            }
        }
    }
    serde_json::Value::Object(obj)
}

pub async fn sta_detail(store: &StateStore, mac: &str, range_s: u64, limit: u64) -> StaDetail {
    let at = now_ms();
    let detail_state = state_fields(store, mac, at);
    let found = detail_state.as_object().map(|o| !o.is_empty()).unwrap_or(false);
    let user = crate::users::build_users(store, at)
        .into_iter()
        .find(|u| u.mac == mac)
        .map(|u| {
            serde_json::json!({
                "mac": u.mac, "user": u.user, "ssid": u.ssid, "band": u.band,
                "vlan": u.vlan, "ipv4": u.ipv4, "ipv6": u.ipv6, "ap": u.ap,
                "owner": u.owner, "suite": u.suite, "assoc_ms": u.assoc_ms,
                "first_ipv4_ms": u.first_ipv4_ms, "first_ipv6_ms": u.first_ipv6_ms,
                "ipv4_ms": u.ipv4_ms, "ipv6_ms": u.ipv6_ms, "last_seen_ms": u.last_seen_ms,
            })
        });
    let range = range_s.clamp(60, 86_400);
    let lim = limit.clamp(10, 5000);
    let mut detail = StaDetail {
        mac: mac.to_string(),
        now_ms: at,
        found,
        user,
        state: detail_state,
        telemetry_source: "state".into(),
        telemetry_error: None,
        goodput: Vec::new(),
        telemetry: Vec::new(),
        logs: Vec::new(),
    };
    if !valid_mac(mac) {
        detail.telemetry_error = Some("invalid MAC".into());
        return detail;
    }
    let Some(url) = clickhouse_url() else {
        detail.telemetry_error = Some("ClickHouse not configured".into());
        return detail;
    };
    detail.telemetry_source = "clickhouse".into();
    match crate::persist::clickhouse_post(&url, &metrics_query(mac, range, lim)).await {
        Ok(text) => match parse_metrics_rows(&text) {
            Ok(rows) => {
                detail.goodput = build_goodput_series(&rows);
                detail.telemetry = rows
                    .into_iter()
                    .map(|(t, m, v)| serde_json::json!({"ts_ms": t, "metric": m, "value": v}))
                    .collect();
            }
            Err(e) => detail.telemetry_error = Some(e),
        },
        Err(e) => detail.telemetry_error = Some(e),
    }
    match crate::persist::clickhouse_post(&url, &logs_query(mac, range, lim.min(1000))).await {
        Ok(text) => match parse_log_rows(&text) {
            Ok(rows) => detail.logs = rows,
            Err(e) => detail.telemetry_error = Some(e),
        },
        Err(e) => {
            if detail.telemetry_error.is_none() { detail.telemetry_error = Some(e); }
        }
    }
    detail
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn goodput_computes_deltas_and_preserves_telemetry() {
        let rows = vec![
            (1000, "wlan_station_rx_bytes".into(), 1000.0),
            (1000, "wlan_station_tx_bytes".into(), 500.0),
            (1000, "wlan_station_signal_dbm".into(), -55.0),
            (2000, "wlan_station_rx_bytes".into(), 3000.0),
            (2000, "wlan_station_tx_bytes".into(), 1500.0),
            (2000, "wlan_station_signal_dbm".into(), -57.0),
            (2000, "wlan_station_expected_throughput".into(), 123_000_000.0),
        ];
        let pts = build_goodput_series(&rows);
        assert_eq!(pts.len(), 2);
        assert_eq!(pts[0].rx_bps, None);
        assert_eq!(pts[1].rx_bps, Some(16_000.0));
        assert_eq!(pts[1].tx_bps, Some(8_000.0));
        assert_eq!(pts[1].signal_dbm, Some(-57.0));
        assert_eq!(pts[1].expected_bps, Some(123_000_000.0));
    }

    #[test]
    fn queries_escape_mac_and_validate_dashboard_state() {
        assert!(metrics_query("02:00:00:00:00:01", 300, 100).contains("labels['station'] = '02:00:00:00:00:01'"));
        assert!(logs_query("02:00:00:00:00:01", 300, 100).contains("positionCaseInsensitive"));
        let store = StateStore::new("ctl");
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ap".into() },
            serde_json::json!("ap1"),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() },
            serde_json::json!({"tk": "secret", "suite": "ccmp"}),
            None,
        );
        let ov = overview(&store, now_ms());
        assert_eq!(ov.clients_total, 1);
        let sf = state_fields(&store, "02:00:00:00:00:01", now_ms());
        assert!(sf["tk"].get("tk").is_none());
        assert_eq!(sf["tk"]["suite"], "ccmp");
    }
}

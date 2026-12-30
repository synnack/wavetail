//! Admin/UI telemetry aggregation.
//!
//! Live identity/association state comes from the in-memory state store.
//! Time-series telemetry and event logs come from `ClickHouse` when configured
//! (the APs push OTLP to Vector which writes `wavetail.otlp_metrics` and
//! `wavetail.otlp_logs`). No raw key material is returned to the dashboard.

use crate::{now_ms, StateKey, StateStore};
use serde::Serialize;
use std::sync::RwLock;

static CLICKHOUSE_URL: RwLock<Option<String>> = RwLock::new(None);

/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn set_clickhouse_url(url: Option<String>) {
    *CLICKHOUSE_URL.write().unwrap() = url;
}

/// # Panics
///
/// Panics if an internal invariant is violated.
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

/// Cap on user rows serialized into overview/dashboard payloads; the full
/// list (and search) lives in the Clients tab, which filters server-side.
const OVERVIEW_USER_CAP: usize = 1000;

pub fn overview(store: &StateStore, at_ms: u64) -> Overview {
    let aps = crate::users::build_aps(store, at_ms);
    let users = crate::users::build_users(store, at_ms);
    let snap = store.snapshot(at_ms);
    let mut controllers: Vec<ControllerHealth> = Vec::new();
    let mut ctrl_ips: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut ctrl_health: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(cid) = client.strip_prefix("controller:") {
                if field == "local_ip" {
                    if let Some(ip) = u.value.as_str() { ctrl_ips.insert(cid.to_string(), ip.to_string()); }
                } else if field == "uplink" {
                    if let Some(h) = u.value.as_bool() { ctrl_health.insert(cid.to_string(), h); }
                }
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
    let aps_online = aps.iter().filter(|a| a.status == "online").count();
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
                "status": a.status,
                "clients_2g": a.clients_2g,
                "clients_5g": a.clients_5g,
                "clients_6g": a.clients_6g,
                "total_clients": a.total_clients,
            })
        })
        .collect();
    // At fleet scale (tens of thousands of clients) the serialized user list
    // dominates the payload; the UI renders at most a few hundred rows, so
    // cap it (clients_total stays exact) keeping the most recently active,
    // and let the Clients tab — with its server-side filter — serve the
    // long tail.
    let mut sorted_users = users;
    let clients_total = sorted_users.len();
    sorted_users.sort_by(|a, b| b.last_seen_ms.unwrap_or(0).cmp(&a.last_seen_ms.unwrap_or(0)));
    let user_json: Vec<serde_json::Value> = sorted_users
        .iter()
        .take(OVERVIEW_USER_CAP)
        .map(|u| serde_json::json!({
            "mac": u.mac,
            "user": u.user,
            "outer_identity": u.outer_identity,
            "ssid": u.ssid,
            "band": u.band,
            "vlan": u.vlan,
            "ipv4": u.ipv4,
            "ipv6": u.ipv6,
            "ap": u.ap,
            "owner": u.owner,
            "suite": u.suite,
            "vendor": u.vendor,
            "device_vendor": u.device_vendor,
            "device_type": u.device_type,
            "device_model": u.device_model,
            "device_model_name": u.device_model_name,
            "device_confidence": u.device_confidence,
            "mac_randomized": u.mac_randomized,
            "blacklisted": u.blacklisted,
            "last_seen_ms": u.last_seen_ms,
        }))
        .collect();
    Overview {
        now_ms: at_ms,
        controller_id: store.controller_id().to_string(),
        aps_total: aps.len(),
        aps_online,
        clients_total,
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
pub struct PieSlice {
    pub label: String,
    pub value: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopAp {
    pub ap: String,
    pub value: f64,
    pub device: Option<String>,
    pub channel: Option<i64>,
    pub band: Option<String>,
    pub noise_dbm: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopChannel {
    pub channel: i64,
    pub band: String,
    pub hosts: usize,
    pub max_airtime: f64,
    pub avg_airtime: f64,
    pub max_noise_dbm: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopClient {
    pub mac: String,
    pub user: Option<String>,
    pub outer_identity: Option<String>,
    pub ap: Option<String>,
    pub ssid: Option<String>,
    pub band: Option<String>,
    pub estimated_downlink_bps: Option<f64>,
    pub estimated_uplink_bps: Option<f64>,
    pub total_goodput_bps: f64,
    pub signal_dbm: Option<f64>,
    pub airtime_utilization_pct: Option<f64>,
    pub active_clients_on_radio: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApStatusRow {
    pub name: String,
    pub model: Option<String>,
    pub endpoint: Option<String>,
    pub clients: u32,
    pub status: String,
    pub max_airtime: Option<f64>,
    pub max_noise_dbm: Option<f64>,
    pub channels: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimePoint {
    pub t_ms: i64,
    pub value: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BandwidthPoint {
    pub t_ms: i64,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub total_bps: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SsidSeries {
    pub ssid: String,
    pub points: Vec<TimePoint>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardData {
    pub now_ms: u64,
    pub controller_id: String,
    pub telemetry_available: bool,
    pub telemetry_error: Option<String>,
    pub aps_total: usize,
    pub aps_online: usize,
    pub aps_warning: usize,
    pub aps_offline: usize,
    pub clients_total: usize,
    pub bandwidth_rx_bps: f64,
    pub bandwidth_tx_bps: f64,
    pub bandwidth_total_bps: f64,
    pub bandwidth_window_s: u64,
    pub clients_2g: usize,
    pub clients_5g: usize,
    pub clients_6g: usize,
    pub clients_by_band: Vec<PieSlice>,
    pub clients_by_ssid: Vec<PieSlice>,
    pub clients_by_vlan: Vec<PieSlice>,
    /// Associations by configured coverage area ("where is everybody?").
    pub clients_by_area: Vec<PieSlice>,
    pub ap_status_pie: Vec<PieSlice>,
    pub ap_status: Vec<ApStatusRow>,
    pub top_aps_by_clients: Vec<TopAp>,
    pub top_aps_by_bandwidth: Vec<TopAp>,
    pub top_aps_by_airtime: Vec<TopAp>,
    pub top_aps_by_noise: Vec<TopAp>,
    pub top_clients_worst_goodput: Vec<TopClient>,
    pub top_channels_by_airtime: Vec<TopChannel>,
    pub top_channels_by_noise: Vec<TopChannel>,
    pub airtime_series: Vec<TimePoint>,
    pub noise_series: Vec<TimePoint>,
    pub bandwidth_series: Vec<BandwidthPoint>,
    pub associations_by_ssid_series: Vec<SsidSeries>,
    pub controllers: Vec<ControllerHealth>,
    pub users: Vec<serde_json::Value>,
    pub issues: Vec<crate::issues::Issue>,
}

#[derive(Debug, Clone)]
struct InterfaceMetric {
    host: String,
    device: String,
    channel: i64,
    freq_mhz: f64,
    airtime: f64,
    noise: f64,
}

/// hostapd reports channel utilization normalized to 0..255, while our UI
/// and metrics use percent. New telemetry rows are already converted; this
/// also repairs old rows (values > 100) in `ClickHouse`.
fn normalize_airtime_pct(v: f64) -> f64 {
    let pct = if v > 100.0 { v * 100.0 / AIRTIME_RAW_TICKS_MAX } else { v };
    pct.clamp(0.0, 100.0)
}

fn band_for_freq(freq: f64) -> Option<String> {
    if (2400.0..2500.0).contains(&freq) { Some("2g".into()) }
    else if (4900.0..5925.0).contains(&freq) { Some("5g".into()) }
    else if (5925.0..7200.0).contains(&freq) { Some("6g".into()) }
    else { None }
}

fn parse_interfaces_rows(text: &str) -> Result<Vec<InterfaceMetric>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("interface row: {e}"))?;
        let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let device = v.get("device").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if host.is_empty() || device.is_empty() { continue; }
        let channel = as_f64(&v, "channel").unwrap_or(0.0) as i64;
        let freq = as_f64(&v, "freq").unwrap_or(0.0);
        let airtime = normalize_airtime_pct(as_f64(&v, "airtime").unwrap_or(0.0));
        let noise = as_f64(&v, "noise").unwrap_or(NOISE_FLOOR_ABSENT_DBM);
        out.push(InterfaceMetric { host, device, channel, freq_mhz: freq, airtime, noise });
    }
    Ok(out)
}

fn parse_time_series_rows(text: &str) -> Result<Vec<TimePoint>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("series row: {e}"))?;
        let t = as_f64(&v, "t_ms").or_else(|| as_f64(&v, "t")).unwrap_or(0.0) as i64;
        let value = as_f64(&v, "v").or_else(|| as_f64(&v, "value")).unwrap_or(0.0);
        out.push(TimePoint { t_ms: t, value });
    }
    Ok(out)
}

/// Airtime stored before the agent emitted real percents (17c9ed7) is raw
/// 0..255 ticks; `avg()` over a window mixing both scales can exceed 100 and
/// stretches the axis past 100 (the 101.1 legend). Same normalization as
/// `aggregate_radio_series`: values above 100 are old-format ticks.
fn normalize_airtime_points(mut v: Vec<TimePoint>) -> Vec<TimePoint> {
    for p in &mut v {
        if p.value > 100.0 { p.value = p.value * 100.0 / AIRTIME_RAW_TICKS_MAX; }
        if p.value < 0.0 { p.value = 0.0; }
    }
    v
}

fn pie_from_counts(map: std::collections::HashMap<String, u64>) -> Vec<PieSlice> {
    let mut v: Vec<PieSlice> = map.into_iter().map(|(label, value)| PieSlice { label, value }).collect();
    v.sort_by(|a, b| b.value.cmp(&a.value).then(a.label.cmp(&b.label)));
    v
}

fn top_aps_by(metrics: &[InterfaceMetric], key: fn(&InterfaceMetric) -> f64, limit: usize) -> Vec<TopAp> {
    let mut by_host: std::collections::HashMap<String, &InterfaceMetric> = std::collections::HashMap::new();
    for m in metrics {
        if m.channel <= 0 && m.airtime <= 0.0 { continue; }
        let replace = match by_host.get(&m.host) {
            Some(prev) => key(m) > key(prev),
            None => true,
        };
        if replace { by_host.insert(m.host.clone(), m); }
    }
    let mut rows: Vec<TopAp> = by_host.into_values().map(|m| TopAp {
        ap: m.host.clone(),
        value: key(m),
        device: Some(m.device.clone()),
        channel: if m.channel > 0 { Some(m.channel) } else { None },
        band: band_for_freq(m.freq_mhz),
        noise_dbm: if m.noise > NOISE_FLOOR_ABSENT_DBM { Some(m.noise) } else { None },
    }).collect();
    rows.sort_by(|a, b| b.value.partial_cmp(&a.value).unwrap_or(std::cmp::Ordering::Equal));
    rows.truncate(limit);
    rows
}

fn top_channels(metrics: &[InterfaceMetric], by_noise: bool, limit: usize) -> Vec<TopChannel> {
    struct Agg { band: String, channel: i64, hosts: std::collections::HashSet<String>, max_airtime: f64, sum_airtime: f64, n: f64, max_noise: f64 }
    let mut map: std::collections::HashMap<(String, i64), Agg> = std::collections::HashMap::new();
    for m in metrics {
        if m.channel <= 0 { continue; }
        let Some(band) = band_for_freq(m.freq_mhz) else { continue };
        let ent = map.entry((band.clone(), m.channel)).or_insert(Agg {
            band, channel: m.channel, hosts: std::collections::HashSet::default(),
            max_airtime: 0.0, sum_airtime: 0.0, n: 0.0, max_noise: NOISE_FLOOR_ABSENT_DBM,
        });
        ent.hosts.insert(m.host.clone());
        ent.max_airtime = ent.max_airtime.max(m.airtime);
        ent.sum_airtime += m.airtime;
        ent.n += 1.0;
        if m.noise > NOISE_FLOOR_ABSENT_DBM { ent.max_noise = ent.max_noise.max(m.noise); }
    }
    let mut out: Vec<TopChannel> = map.into_values().map(|a| TopChannel {
        channel: a.channel,
        band: a.band,
        hosts: a.hosts.len(),
        max_airtime: a.max_airtime,
        avg_airtime: if a.n > 0.0 { a.sum_airtime / a.n } else { 0.0 },
        max_noise_dbm: if a.max_noise > NOISE_FLOOR_ABSENT_DBM { Some(a.max_noise) } else { None },
    }).collect();
    if by_noise {
        out.sort_by(|a, b| b.max_noise_dbm.unwrap_or(NOISE_FLOOR_ABSENT_DBM).partial_cmp(&a.max_noise_dbm.unwrap_or(NOISE_FLOOR_ABSENT_DBM)).unwrap_or(std::cmp::Ordering::Equal));
    } else {
        out.sort_by(|a, b| b.max_airtime.partial_cmp(&a.max_airtime).unwrap_or(std::cmp::Ordering::Equal));
    }
    out.truncate(limit);
    out
}

fn interfaces_query() -> String {
    "SELECT host, labels['device'] AS device, \
        argMaxIf(value, ts, metric='wlan_bss_channel') AS channel, \
        argMaxIf(value, ts, metric='wlan_bss_freq_mhz') AS freq, \
        maxIf(value, metric='wlan_bss_airtime_utilization') AS airtime, \
        maxIf(value, metric='wlan_active_channel_noise_dbm') AS noise \
     FROM wavetail.otlp_metrics \
     WHERE ts > now() - INTERVAL 10 MINUTE \
       AND metric IN ('wlan_bss_channel','wlan_bss_freq_mhz','wlan_bss_airtime_utilization','wlan_active_channel_noise_dbm') \
     GROUP BY host, device LIMIT 2000 FORMAT JSONEachRow".to_string()
}

fn series_query(metric: &str, range_s: u64) -> String {
    format!(
        "SELECT toUnixTimestamp(toStartOfInterval(ts, INTERVAL 1 MINUTE)) * 1000 AS t_ms, avg(value) AS v \
         FROM wavetail.otlp_metrics \
         WHERE ts > now() - INTERVAL {range_s} SECOND AND metric = '{metric}' \
         GROUP BY t_ms ORDER BY t_ms ASC LIMIT 1440 FORMAT JSONEachRow"
    )
}

#[derive(Debug, Clone)]
struct BandwidthRow {
    host: String,
    metric: String,
    first: f64,
    last: f64,
    dt_s: f64,
}

fn bandwidth_query() -> String {
    "SELECT host, labels['station'] AS station, metric, \
        argMin(value, ts) AS first_v, argMax(value, ts) AS last_v, \
        dateDiff('second', min(ts), max(ts)) AS dt \
     FROM wavetail.otlp_metrics \
     WHERE ts > now() - INTERVAL 180 SECOND \
       AND metric IN ('wlan_station_rx_bytes','wlan_station_tx_bytes') \
     GROUP BY host, station, metric \
     HAVING dt > 0 AND last_v >= first_v \
     LIMIT 5000 FORMAT JSONEachRow".to_string()
}

fn parse_bandwidth_rows(text: &str) -> Result<Vec<BandwidthRow>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("bandwidth row: {e}"))?;
        let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let metric = v.get("metric").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let first = as_f64(&v, "first_v").unwrap_or(0.0);
        let last = as_f64(&v, "last_v").unwrap_or(0.0);
        let dt_s = as_f64(&v, "dt").unwrap_or(0.0);
        if host.is_empty() || metric.is_empty() || dt_s <= 0.0 { continue; }
        out.push(BandwidthRow { host, metric, first, last, dt_s });
    }
    Ok(out)
}

fn bandwidth_rates(rows: &[BandwidthRow]) -> (f64, f64, Vec<TopAp>) {
    let mut rx = 0.0;
    let mut tx = 0.0;
    let mut by_ap: std::collections::HashMap<String, f64> = std::collections::HashMap::new();
    for r in rows {
        let bps = ((r.last - r.first).max(0.0) * 8.0) / r.dt_s;
        if !bps.is_finite() { continue; }
        if r.metric.ends_with("rx_bytes") { rx += bps; } else if r.metric.ends_with("tx_bytes") { tx += bps; }
        *by_ap.entry(r.host.clone()).or_default() += bps;
    }
    let mut top: Vec<TopAp> = by_ap.into_iter().map(|(ap, value)| TopAp {
        ap, value, device: None, channel: None, band: None, noise_dbm: None,
    }).collect();
    top.sort_by(|a, b| b.value.partial_cmp(&a.value).unwrap_or(std::cmp::Ordering::Equal));
    top.truncate(10);
    (rx, tx, top)
}

fn bandwidth_series_query(range_s: u64) -> String {
    format!(
        "SELECT toUnixTimestamp(toStartOfInterval(ts, INTERVAL 1 MINUTE)) * 1000 AS t_ms, \
            host, labels['station'] AS station, metric, max(value) AS v \
         FROM wavetail.otlp_metrics \
         WHERE ts > now() - INTERVAL {range_s} SECOND \
           AND metric IN ('wlan_station_rx_bytes','wlan_station_tx_bytes') \
         GROUP BY t_ms, host, station, metric \
         ORDER BY t_ms ASC LIMIT 50000 FORMAT JSONEachRow"
    )
}

type BandwidthSeriesRow = (i64, String, String, String, f64);

fn parse_bandwidth_series_rows(text: &str) -> Result<Vec<BandwidthSeriesRow>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("bandwidth series row: {e}"))?;
        let t = as_f64(&v, "t_ms").unwrap_or(0.0) as i64;
        let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let station = v.get("station").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let metric = v.get("metric").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let val = as_f64(&v, "v").unwrap_or(0.0);
        if host.is_empty() || station.is_empty() || metric.is_empty() { continue; }
        out.push((t, host, station, metric, val));
    }
    Ok(out)
}

fn build_bandwidth_series(rows: &[(i64, String, String, String, f64)]) -> Vec<BandwidthPoint> {
    let mut prev: std::collections::HashMap<(String, String, String), (i64, f64)> = std::collections::HashMap::new();
    let mut buckets: std::collections::BTreeMap<i64, (f64, f64)> = std::collections::BTreeMap::new();
    for (t, host, station, metric, val) in rows {
        let key = (host.clone(), station.clone(), metric.clone());
        if let Some((pt, pv)) = prev.get(&key) {
            let dt = (*t - *pt) as f64 / 1000.0;
            if dt > 0.0 && *val >= *pv {
                let bps = (*val - *pv) * 8.0 / dt;
                let ent = buckets.entry(*t).or_insert((0.0, 0.0));
                if metric.ends_with("rx_bytes") { ent.0 += bps; } else if metric.ends_with("tx_bytes") { ent.1 += bps; }
            }
        }
        prev.insert(key, (*t, *val));
    }
    buckets.into_iter().map(|(t_ms, (rx_bps, tx_bps))| BandwidthPoint {
        t_ms, rx_bps, tx_bps, total_bps: rx_bps + tx_bps,
    }).collect()
}

fn associations_by_ssid_query(range_s: u64) -> String {
    format!(
        "SELECT toUnixTimestamp(toStartOfInterval(ts, INTERVAL 1 MINUTE)) * 1000 AS t_ms, \
            host, labels['device'] AS device, \
            uniqExactIf(labels['station'], metric = 'wlan_station_associated' AND value > 0) AS n, \
            argMaxIf(labels['ssid'], ts, metric = 'wlan_bss_ssid_info') AS ssid \
         FROM wavetail.otlp_metrics \
         WHERE ts > now() - INTERVAL {range_s} SECOND \
           AND metric IN ('wlan_station_associated','wlan_bss_ssid_info') \
           AND labels['device'] != '' \
           AND labels['device'] NOT LIKE 'sta-%' \
         GROUP BY t_ms, host, device \
         ORDER BY t_ms ASC LIMIT 100000 FORMAT JSONEachRow"
    )
}

#[derive(Debug, Clone)]
struct AssocSsidRow {
    t_ms: i64,
    host: String,
    device: String,
    n: f64,
    ssid: String,
}

fn parse_assoc_ssid_rows(text: &str) -> Result<Vec<AssocSsidRow>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("assoc ssid row: {e}"))?;
        let t_ms = as_f64(&v, "t_ms").unwrap_or(0.0) as i64;
        let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let device = v.get("device").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let n = as_f64(&v, "n").unwrap_or(0.0);
        let ssid = v.get("ssid").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if t_ms <= 0 || host.is_empty() || device.is_empty() { continue; }
        out.push(AssocSsidRow { t_ms, host, device, n, ssid });
    }
    Ok(out)
}

fn ssid_by_device_map(store: &StateStore, at_ms: u64) -> std::collections::HashMap<(String, String), String> {
    let mut map = std::collections::HashMap::new();
    for u in store.snapshot(at_ms) {
        if let StateKey::UserField { client, field } = &u.key {
            let Some(ap) = client.strip_prefix("ap:") else { continue };
            if !field.starts_with("profile:") { continue; }
            let ifname = u.value.get("ifname").and_then(|v| v.as_str());
            let ssid = u.value.get("ssid").and_then(|v| v.as_str());
            if let (Some(ifname), Some(ssid)) = (ifname, ssid) {
                if !ifname.is_empty() && !ssid.is_empty() {
                    map.insert((ap.to_string(), ifname.to_string()), ssid.to_string());
                }
            }
        }
    }
    map
}

fn build_associations_by_ssid(
    rows: &[AssocSsidRow],
    current_map: &std::collections::HashMap<(String, String), String>,
) -> Vec<SsidSeries> {
    let mut buckets: std::collections::BTreeMap<(String, i64), f64> = std::collections::BTreeMap::new();
    for r in rows {
        if r.n <= 0.0 { continue; }
        let ssid = if r.ssid.is_empty() {
            current_map
                .get(&(r.host.clone(), r.device.clone()))
                .cloned()
                .unwrap_or_else(|| "unknown".into())
        } else {
            r.ssid.clone()
        };
        *buckets.entry((ssid, r.t_ms)).or_default() += r.n;
    }
    let mut by_ssid: std::collections::HashMap<String, Vec<TimePoint>> = std::collections::HashMap::new();
    for ((ssid, t_ms), value) in buckets {
        by_ssid.entry(ssid).or_default().push(TimePoint { t_ms, value });
    }
    let mut out: Vec<SsidSeries> = by_ssid
        .into_iter()
        .map(|(ssid, mut points)| {
            points.sort_by_key(|p| p.t_ms);
            SsidSeries { ssid, points }
        })
        .collect();
    out.sort_by(|a, b| {
        let ta: f64 = a.points.iter().map(|p| p.value).sum();
        let tb: f64 = b.points.iter().map(|p| p.value).sum();
        tb.partial_cmp(&ta).unwrap_or(std::cmp::Ordering::Equal).then(a.ssid.cmp(&b.ssid))
    });
    out.truncate(20);
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct ApInterfaceRow {
    pub device: String,
    pub channel: Option<i64>,
    pub band: Option<String>,
    pub airtime_utilization: f64,
    pub noise_dbm: Option<f64>,
}

/// Hardware/radio inventory reported by the AP agent (`ap_info`).
#[derive(Debug, Clone, Serialize)]
pub struct ApRadioRow {
    pub phy: String,
    pub band: String,
    pub uci_section: Option<String>,
    pub driver: Option<String>,
    pub channel_mhz: Option<String>,
    pub width_mhz: Option<String>,
}

/// Live BSS inventory reported by the AP agent (`bss`).
#[derive(Debug, Clone, Serialize)]
pub struct ApBssRow {
    pub iface: String,
    pub bssid: String,
    pub ssid: String,
    pub op_class: u32,
    pub channel: u32,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ApClientMetric {
    pub signal_dbm: Option<f64>,
    pub expected_bps: Option<f64>,
    pub tx_bitrate_mbps: Option<f64>,
    pub rx_bitrate_mbps: Option<f64>,
    pub tx_retries: Option<f64>,
    pub tx_failed: Option<f64>,
    pub connected_time_s: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RadioSeries {
    pub device: String,
    pub points: Vec<TimePoint>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApDetail {
    pub name: String,
    pub found: bool,
    pub status: String,
    pub status_reasons: Vec<String>,
    pub model: Option<String>,
    pub endpoint: Option<String>,
    pub local_endpoint: Option<String>,
    pub pair: Option<serde_json::Value>,
    pub bfd: std::collections::BTreeMap<String, bool>,
    pub switch: Option<serde_json::Value>,
    pub lldp: Option<serde_json::Value>,
    pub link: Option<serde_json::Value>,
    pub mtu_probe: Option<serde_json::Value>,
    pub controllers: Vec<ControllerHealth>,
    pub clients: Vec<serde_json::Value>,
    pub clients_count: usize,
    pub bandwidth_rx_bps: f64,
    pub bandwidth_tx_bps: f64,
    pub bandwidth_total_bps: f64,
    pub max_airtime: f64,
    pub max_noise_dbm: Option<f64>,
    pub radios: Vec<ApRadioRow>,
    pub bsses: Vec<ApBssRow>,
    pub interfaces: Vec<ApInterfaceRow>,
    pub noise_series: Vec<RadioSeries>,
    pub airtime_series: Vec<RadioSeries>,
    pub clients_series: Vec<TimePoint>,
    pub bandwidth_series: Vec<BandwidthPoint>,
    pub logs: Vec<StaLogRow>,
    pub telemetry_error: Option<String>,
}

fn ap_interfaces_query(ap: &str) -> String {
    let a = ch_escape(ap);
    format!(
        "SELECT host, labels['device'] AS device, \
            argMaxIf(value, ts, metric='wlan_bss_channel') AS channel, \
            argMaxIf(value, ts, metric='wlan_bss_freq_mhz') AS freq, \
            maxIf(value, metric='wlan_bss_airtime_utilization') AS airtime, \
            maxIf(value, metric='wlan_active_channel_noise_dbm') AS noise \
         FROM wavetail.otlp_metrics \
         WHERE ts > now() - INTERVAL 10 MINUTE AND host = '{a}' \
           AND metric IN ('wlan_bss_channel','wlan_bss_freq_mhz','wlan_bss_airtime_utilization','wlan_active_channel_noise_dbm') \
         GROUP BY host, device LIMIT 500 FORMAT JSONEachRow"
    )
}

fn ap_station_query(ap: &str) -> String {
    let a = ch_escape(ap);
    format!(
        "SELECT labels['station'] AS station, \
            argMaxIf(value, ts, metric='wlan_station_signal_dbm') AS signal_dbm, \
            argMaxIf(value, ts, metric='wlan_station_expected_throughput') AS expected_bps, \
            argMaxIf(value, ts, metric='wlan_station_tx_bitrate') AS tx_bitrate, \
            argMaxIf(value, ts, metric='wlan_station_rx_bitrate') AS rx_bitrate, \
            argMaxIf(value, ts, metric='wlan_station_tx_retries') AS tx_retries, \
            argMaxIf(value, ts, metric='wlan_station_tx_failed') AS tx_failed, \
            argMaxIf(value, ts, metric='wlan_station_connected_time_s') AS connected_s \
         FROM wavetail.otlp_metrics \
         WHERE ts > now() - INTERVAL 10 MINUTE AND host = '{a}' \
           AND metric IN ('wlan_station_signal_dbm','wlan_station_expected_throughput',\
             'wlan_station_tx_bitrate','wlan_station_rx_bitrate','wlan_station_tx_retries',\
             'wlan_station_tx_failed','wlan_station_connected_time_s') \
         GROUP BY station LIMIT 500 FORMAT JSONEachRow"
    )
}

fn parse_ap_station_rows(text: &str) -> Result<std::collections::HashMap<String, ApClientMetric>, String> {
    let mut out = std::collections::HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("ap station row: {e}"))?;
        let station = v.get("station").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if station.is_empty() { continue; }
        out.insert(station, ApClientMetric {
            signal_dbm: as_f64(&v, "signal_dbm"),
            expected_bps: as_f64(&v, "expected_bps"),
            tx_bitrate_mbps: as_f64(&v, "tx_bitrate").map(|v| v / 1000.0),
            rx_bitrate_mbps: as_f64(&v, "rx_bitrate").map(|v| v / 1000.0),
            tx_retries: as_f64(&v, "tx_retries"),
            tx_failed: as_f64(&v, "tx_failed"),
            connected_time_s: as_f64(&v, "connected_s"),
        });
    }
    Ok(out)
}

fn ap_logs_query(ap: &str, range_s: u64) -> String {
    let a = ch_escape(ap);
    format!(
        "SELECT toUnixTimestamp64Milli(ts) AS t, host, event, ifname, message, attributes \
         FROM wavetail.otlp_logs \
         WHERE ts > now() - INTERVAL {range_s} SECOND AND host = '{a}' \
         ORDER BY ts DESC LIMIT 100 FORMAT JSONEachRow"
    )
}

fn ap_radio_series_query(ap: &str, metric: &str, range_s: u64) -> String {
    let a = ch_escape(ap);
    format!(
        "SELECT toUnixTimestamp(toStartOfInterval(ts, INTERVAL 1 MINUTE)) * 1000 AS t_ms, \
            labels['device'] AS device, avg(value) AS v \
         FROM wavetail.otlp_metrics \
         WHERE ts > now() - INTERVAL {range_s} SECOND AND host = '{a}' AND metric = '{metric}' \
         GROUP BY t_ms, device ORDER BY t_ms ASC LIMIT 30000 FORMAT JSONEachRow"
    )
}

fn parse_radio_series_rows(text: &str) -> Result<Vec<RadioSeries>, String> {
    let mut by_dev: std::collections::BTreeMap<String, Vec<TimePoint>> = std::collections::BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("radio series row: {e}"))?;
        let device = v.get("device").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if device.is_empty() { continue; }
        let t_ms = as_f64(&v, "t_ms").unwrap_or(0.0) as i64;
        let value = as_f64(&v, "v").unwrap_or(0.0);
        by_dev.entry(device).or_default().push(TimePoint { t_ms, value });
    }
    Ok(by_dev.into_iter().map(|(device, points)| RadioSeries { device, points }).collect())
}

fn radio_label(device: &str) -> Option<String> {
    if device.starts_with("mon") { return None; }
    if device.starts_with("w2") { return Some("2.4 GHz radio".into()); }
    if device.starts_with("w5") { return Some("5 GHz radio".into()); }
    if device.starts_with("w6") { return Some("6 GHz radio".into()); }
    Some(device.to_string())
}

/// Collapse BSS/VLAN subinterfaces (w5v100, w5v102, ...) into one series per
/// radio. Airtime uses the busiest BSS on the radio; noise uses the average.
fn aggregate_radio_series(series: Vec<RadioSeries>, use_max: bool) -> Vec<RadioSeries> {
    let mut grouped: std::collections::BTreeMap<String, std::collections::BTreeMap<i64, (f64, usize)>> = std::collections::BTreeMap::new();
    for s in series {
        let Some(label) = radio_label(&s.device) else { continue; };
        let ent = grouped.entry(label).or_default();
        for p in s.points {
            // Airtime aggregation scales raw 0..255 ticks to percent but does
            // NOT clamp into 0..100: series data can be negative (dBm-shaped
            // gauges reuse this path) and clamping would flatten them to 0.
            let value = if use_max && p.value > 100.0 { p.value * 100.0 / AIRTIME_RAW_TICKS_MAX } else { p.value };
            let e = ent.entry(p.t_ms).or_insert((if use_max { value } else { 0.0 }, 0));
            if use_max {
                e.0 = e.0.max(value);
            } else {
                e.0 += p.value;
                e.1 += 1;
            }
        }
    }
    grouped.into_iter().map(|(device, map)| RadioSeries {
        device,
        points: map.into_iter().map(|(t_ms, (sum, n))| TimePoint {
            t_ms,
            value: if use_max { sum } else if n > 0 { sum / n as f64 } else { sum },
        }).collect(),
    }).collect()
}

fn ap_clients_series_query(ap: &str, range_s: u64) -> String {
    let a = ch_escape(ap);
    format!(
        "SELECT toUnixTimestamp(toStartOfInterval(ts, INTERVAL 1 MINUTE)) * 1000 AS t_ms, \
            uniqExact(labels['station']) AS v \
         FROM wavetail.otlp_metrics \
         WHERE ts > now() - INTERVAL {range_s} SECOND AND host = '{a}' \
           AND metric IN ('wlan_station_signal_dbm','wlan_station_connected_time_s') \
           AND labels['station'] != '' \
         GROUP BY t_ms ORDER BY t_ms ASC LIMIT 30000 FORMAT JSONEachRow"
    )
}

fn parse_clients_series_rows(text: &str) -> Result<Vec<TimePoint>, String> {
    let mut by_t: std::collections::BTreeMap<i64, f64> = std::collections::BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("clients series row: {e}"))?;
        let t_ms = as_f64(&v, "t_ms").unwrap_or(0.0) as i64;
        let value = as_f64(&v, "v").unwrap_or(0.0);
        *by_t.entry(t_ms).or_default() += value;
    }
    Ok(by_t.into_iter().map(|(t_ms, value)| TimePoint { t_ms, value }).collect())
}

pub async fn ap_detail(store: &StateStore, ap_name: &str, at_ms: u64, range_s: u64) -> ApDetail {
    let ov = overview(store, at_ms);
    let mut status_reasons = Vec::new();
    let mut model = None;
    let mut endpoint = None;
    let mut local_endpoint = None;
    let mut pair = None;
    let mut bfd: std::collections::BTreeMap<String, bool> = std::collections::BTreeMap::new();
    let mut switch: Option<serde_json::Value> = None;
    let mut lldp: Option<serde_json::Value> = None;
    let mut link: Option<serde_json::Value> = None;
    let mut mtu_probe: Option<serde_json::Value> = None;
    let mut last_contact: Option<u64> = None;
    let mut radios: Vec<ApRadioRow> = Vec::new();
    let mut bsses: Vec<ApBssRow> = Vec::new();
    let mut found = false;
    for a in &ov.aps {
        if a["name"].as_str() == Some(ap_name) {
            found = true;
            model = a["model"].as_str().map(String::from);
            endpoint = a["endpoint"].as_str().map(String::from);
            break;
        }
    }
    for u in store.snapshot(at_ms) {
        if let StateKey::UserField { client, field } = &u.key {
            if client == &format!("ap:{ap_name}") {
                found = true;
                if field == "local_endpoint"
                    || field == &format!("local_endpoint:{}", store.controller_id())
                {
                    local_endpoint = u.value.as_str().map(String::from);
                } else if field == "pair" {
                    pair = Some(u.value.clone());
                } else if let Some(cid) = field.strip_prefix("bfd:") {
                    if let Some(up) = u.value.as_bool() { bfd.insert(cid.to_string(), up); }
                } else if field == "switch" {
                    switch = Some(u.value.clone());
                } else if field == "lldp" {
                    lldp = Some(u.value.clone());
                } else if field == "link" {
                    link = Some(u.value.clone());
                } else if field == "mtu_probe" {
                    mtu_probe = Some(u.value.clone());
                } else if field == "last_contact" {
                    last_contact = u.value.as_u64();
                } else if field == "ap_info" {
                    if let Some(arr) = u.value.get("radios").and_then(serde_json::Value::as_array) {
                        for r in arr {
                            let text = |key: &str| {
                                r.get(key)
                                    .and_then(serde_json::Value::as_str)
                                    .filter(|s| !s.is_empty())
                                    .map(String::from)
                            };
                            radios.push(ApRadioRow {
                                phy: text("phy").unwrap_or_default(),
                                band: text("band").unwrap_or_default(),
                                uci_section: text("uci_section"),
                                driver: text("driver"),
                                channel_mhz: text("channel_mhz"),
                                width_mhz: text("width_mhz"),
                            });
                        }
                    }
                }
            }
        }
    }
    radios.sort_by(|a, b| {
        a.phy.cmp(&b.phy)
            .then_with(|| a.band.cmp(&b.band))
            .then_with(|| a.uci_section.cmp(&b.uci_section))
    });
    for b in crate::neighbor::ap_bss(store, ap_name, at_ms) {
        bsses.push(ApBssRow {
            iface: b.iface,
            bssid: b.bssid,
            ssid: b.ssid,
            op_class: b.op_class,
            channel: b.channel,
        });
    }
    bsses.sort_by(|a, b| {
        a.iface.cmp(&b.iface)
            .then_with(|| a.channel.cmp(&b.channel))
            .then_with(|| a.bssid.cmp(&b.bssid))
    });
    // ap-info can report one shared frequency for all radio sections of a
    // multi-band wiphy. Prefer the live BSS inventory (per-band channel) and
    // the resolved profile htmode width when available.
    for r in &mut radios {
        let Some(b) = bsses.iter().find(|b| {
            b.channel > 0 && crate::neighbor::op_class_band(b.op_class) == r.band
        }) else { continue; };
        if let Some(freq) = crate::rf::channel_frequency_mhz(&r.band, b.channel) {
            r.channel_mhz = Some(format!("{freq:.0}"));
        }
        if let Some(width) = store
            .ap_profile_str(ap_name, &b.iface, "htmode", at_ms)
            .as_deref()
            .and_then(crate::neighbor::htmode_width_mhz)
        {
            r.width_mhz = Some(width.to_string());
        }
    }
    let users = crate::users::build_users(store, at_ms);
    let ap_clients: Vec<_> = users.iter().filter(|u| u.ap.as_deref() == Some(ap_name)).collect();
    let clients_count = ap_clients.len();
    let mtu_degraded = mtu_probe
        .as_ref()
        .and_then(|v| v.get("degraded"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let status = if !crate::ops::ap_contact_fresh(last_contact, at_ms) {
        if let Some(t) = last_contact {
            status_reasons.push(format!(
                "AP has not contacted the controller for {}s",
                at_ms.saturating_sub(t) / 1000
            ));
        } else {
            status_reasons.push("No AP heartbeat received".into());
        }
        "offline"
    } else if mtu_degraded || bfd.values().any(|up| !up) {
        for (cid, up) in &bfd {
            if !up { status_reasons.push(format!("BFD session to {cid} is down")); }
        }
        if let Some(m) = &mtu_probe {
            if m.get("degraded").and_then(serde_json::Value::as_bool).unwrap_or(false) {
                status_reasons.push(format!(
                    "Path MTU to controller is {} (expected {}); tunnel traffic requires outer fragmentation/reassembly (performance impact)",
                    m.get("path_mtu").and_then(serde_json::Value::as_u64).unwrap_or(0),
                    m.get("expected_mtu").and_then(serde_json::Value::as_u64).filter(|v| *v > 0).map_or_else(|| "?".into(), |v| v.to_string())
                ));
            }
        }
        "warning"
    } else {
        "online"
    };
    if let Some(p) = &pair {
        if let Some(arr) = p.as_array() {
            for cid in arr.iter().filter_map(|x| x.as_str()) {
                if !bfd.contains_key(cid) {
                    status_reasons.push(format!("No BFD health reported for {cid}"));
                }
            }
        }
    }
    let mut out = ApDetail {
        name: ap_name.to_string(),
        found,
        status: status.to_string(),
        status_reasons,
        model,
        endpoint,
        local_endpoint,
        pair,
        bfd,
        switch,
        lldp,
        link,
        mtu_probe,
        controllers: ov.controllers,
        clients: Vec::new(),
        clients_count,
        bandwidth_rx_bps: 0.0,
        bandwidth_tx_bps: 0.0,
        bandwidth_total_bps: 0.0,
        max_airtime: 0.0,
        max_noise_dbm: None,
        radios,
        bsses,
        interfaces: Vec::new(),
        noise_series: Vec::new(),
        airtime_series: Vec::new(),
        clients_series: Vec::new(),
        bandwidth_series: Vec::new(),
        logs: Vec::new(),
        telemetry_error: None,
    };
    let Some(url) = clickhouse_url() else {
        out.telemetry_error = Some("telemetry backend not configured".into());
        // Still return clients with state-only information.
        for u in &ap_clients {
            out.clients.push(serde_json::json!({
                "mac": u.mac, "user": u.user, "outer_identity": u.outer_identity, "ssid": u.ssid, "band": u.band,
                "vlan": u.vlan, "ipv4": u.ipv4, "ipv6": u.ipv6, "owner": u.owner,
                "vendor": u.vendor, "device_vendor": u.device_vendor,
                "device_type": u.device_type, "device_model": u.device_model, "device_model_name": u.device_model_name,
                "device_confidence": u.device_confidence, "mac_randomized": u.mac_randomized,
                "fingerprints": u.fingerprints,
                "last_seen_ms": u.last_seen_ms,
            }));
        }
        return out;
    };
    let range = range_s.clamp(MIN_RANGE_S, MAX_RANGE_S);
    let mut station_metrics = std::collections::HashMap::new();
    match crate::persist::clickhouse_post(&url, &ap_station_query(ap_name)).await {
        Ok(text) => match parse_ap_station_rows(&text) {
            Ok(m) => station_metrics = m,
            Err(e) => out.telemetry_error = Some(e),
        },
        Err(e) => out.telemetry_error = Some(e),
    }
    for u in &ap_clients {
        let m = station_metrics.get(&u.mac);
        out.clients.push(serde_json::json!({
            "mac": u.mac, "user": u.user, "outer_identity": u.outer_identity, "ssid": u.ssid, "band": u.band,
            "vlan": u.vlan, "ipv4": u.ipv4, "ipv6": u.ipv6, "owner": u.owner,
            "vendor": u.vendor, "device_vendor": u.device_vendor,
            "device_type": u.device_type, "device_model": u.device_model, "device_model_name": u.device_model_name,
            "device_confidence": u.device_confidence, "mac_randomized": u.mac_randomized,
            "fingerprints": u.fingerprints,
            "last_seen_ms": u.last_seen_ms,
            "signal_dbm": m.and_then(|x| x.signal_dbm),
            "expected_bps": m.and_then(|x| x.expected_bps),
            "tx_bitrate_mbps": m.and_then(|x| x.tx_bitrate_mbps),
            "rx_bitrate_mbps": m.and_then(|x| x.rx_bitrate_mbps),
            "tx_retries": m.and_then(|x| x.tx_retries),
            "tx_failed": m.and_then(|x| x.tx_failed),
            "connected_time_s": m.and_then(|x| x.connected_time_s),
        }));
    }
    match crate::persist::clickhouse_post(&url, &ap_interfaces_query(ap_name)).await {
        Ok(text) => match parse_interfaces_rows(&text) {
            Ok(metrics) => {
                for m in &metrics {
                    out.interfaces.push(ApInterfaceRow {
                        device: m.device.clone(),
                        channel: if m.channel > 0 { Some(m.channel) } else { None },
                        band: band_for_freq(m.freq_mhz),
                        airtime_utilization: m.airtime,
                        noise_dbm: if m.noise > NOISE_FLOOR_ABSENT_DBM { Some(m.noise) } else { None },
                    });
                    out.max_airtime = out.max_airtime.max(m.airtime);
                    if m.noise > NOISE_FLOOR_ABSENT_DBM {
                        out.max_noise_dbm = Some(out.max_noise_dbm.unwrap_or(NOISE_FLOOR_ABSENT_DBM).max(m.noise));
                    }
                }
            }
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    match crate::persist::clickhouse_post(&url, &bandwidth_query()).await {
        Ok(text) => match parse_bandwidth_rows(&text) {
            Ok(rows) => {
                let host_rows: Vec<BandwidthRow> = rows.into_iter().filter(|r| r.host == ap_name).collect();
                let (rx, tx, _) = bandwidth_rates(&host_rows);
                out.bandwidth_rx_bps = rx;
                out.bandwidth_tx_bps = tx;
                out.bandwidth_total_bps = rx + tx;
            }
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    match crate::persist::clickhouse_post(&url, &ap_radio_series_query(ap_name, "wlan_active_channel_noise_dbm", range)).await {
        Ok(text) => match parse_radio_series_rows(&text) {
            Ok(v) => out.noise_series = aggregate_radio_series(v, false),
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    match crate::persist::clickhouse_post(&url, &ap_radio_series_query(ap_name, "wlan_bss_airtime_utilization", range)).await {
        Ok(text) => match parse_radio_series_rows(&text) {
            Ok(v) => out.airtime_series = aggregate_radio_series(v, true),
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    match crate::persist::clickhouse_post(&url, &ap_clients_series_query(ap_name, range)).await {
        Ok(text) => match parse_clients_series_rows(&text) {
            Ok(v) => out.clients_series = v,
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    match crate::persist::clickhouse_post(&url, &bandwidth_series_query(range)).await {
        Ok(text) => match parse_bandwidth_series_rows(&text) {
            Ok(rows) => {
                let host_rows: Vec<(i64, String, String, String, f64)> = rows.into_iter().filter(|r| r.1 == ap_name).collect();
                out.bandwidth_series = build_bandwidth_series(&host_rows);
            }
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    match crate::persist::clickhouse_post(&url, &ap_logs_query(ap_name, range)).await {
        Ok(text) => match parse_log_rows(&text) {
            Ok(rows) => out.logs = rows,
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    out
}

#[derive(Debug, Clone)]
struct StationEstimateRow {
    host: String,
    device: String,
    station: String,
    tx_rate: Option<f64>,
    rx_rate: Option<f64>,
    expected: Option<f64>,
    signal: Option<f64>,
}

fn station_goodput_query(range_s: u64) -> String {
    format!(
        "SELECT host, labels['device'] AS device, labels['station'] AS station, \
            argMaxIf(value, ts, metric='wlan_station_tx_bitrate') AS tx_rate, \
            argMaxIf(value, ts, metric='wlan_station_rx_bitrate') AS rx_rate, \
            argMaxIf(value, ts, metric='wlan_station_expected_throughput') AS expected, \
            argMaxIf(value, ts, metric='wlan_station_signal_dbm') AS signal \
         FROM wavetail.otlp_metrics \
         WHERE ts > now() - INTERVAL {range_s} SECOND \
           AND metric IN ('wlan_station_tx_bitrate','wlan_station_rx_bitrate',\
             'wlan_station_expected_throughput','wlan_station_signal_dbm') \
           AND labels['station'] != '' \
         GROUP BY host, device, station LIMIT 20000 FORMAT JSONEachRow"
    )
}

fn parse_station_estimate_rows(text: &str) -> Result<Vec<StationEstimateRow>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("station estimate row: {e}"))?;
        let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let device = v.get("device").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let station = v.get("station").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if host.is_empty() || station.is_empty() { continue; }
        out.push(StationEstimateRow {
            host, device, station,
            tx_rate: as_f64(&v, "tx_rate"),
            rx_rate: as_f64(&v, "rx_rate"),
            expected: as_f64(&v, "expected"),
            signal: as_f64(&v, "signal"),
        });
    }
    Ok(out)
}

fn latest_bss_airtime_query(range_s: u64) -> String {
    format!(
        "SELECT host, labels['device'] AS device, argMax(value, ts) AS airtime \
         FROM wavetail.otlp_metrics \
         WHERE ts > now() - INTERVAL {range_s} SECOND \
           AND metric = 'wlan_bss_airtime_utilization' \
         GROUP BY host, device LIMIT 5000 FORMAT JSONEachRow"
    )
}

fn parse_latest_bss_airtime(text: &str) -> std::collections::HashMap<(String, String), f64> {
    let mut out = std::collections::HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("");
            let device = v.get("device").and_then(|x| x.as_str()).unwrap_or("");
            if let Some(a) = as_f64(&v, "airtime") {
                out.insert((host.to_string(), device.to_string()), normalize_airtime_pct(a));
            }
        }
    }
    out
}

fn rank_worst_clients(
    rows: &[StationEstimateRow],
    airtime: &std::collections::HashMap<(String, String), f64>,
    users: &[crate::users::UserRow],
) -> Vec<TopClient> {
    let mut counts: std::collections::HashMap<(String, String), usize> = std::collections::HashMap::new();
    for r in rows {
        *counts.entry((r.host.clone(), r.device.clone())).or_default() += 1;
    }
    let mut out = Vec::new();
    for r in rows {
        let n = counts.get(&(r.host.clone(), r.device.clone())).copied().unwrap_or(1).max(1);
        let band = band_from_device(&r.device);
        let util = airtime.get(&(r.host.clone(), r.device.clone())).copied();
        let e = estimate_goodput(r.tx_rate, r.rx_rate, r.expected, util, band.as_deref(), n);
        let total = e.estimated_downlink_bps.unwrap_or(0.0) + e.estimated_uplink_bps.unwrap_or(0.0);
        if e.estimated_downlink_bps.is_none() && e.estimated_uplink_bps.is_none() { continue; }
        let u = users.iter().find(|u| u.mac.eq_ignore_ascii_case(&r.station));
        out.push(TopClient {
            mac: r.station.clone(),
            user: u.and_then(|u| u.user.clone()),
            outer_identity: u.and_then(|u| u.outer_identity.clone()),
            ap: Some(r.host.clone()),
            ssid: u.and_then(|u| u.ssid.clone()),
            band: band.clone(),
            estimated_downlink_bps: e.estimated_downlink_bps,
            estimated_uplink_bps: e.estimated_uplink_bps,
            total_goodput_bps: total,
            signal_dbm: r.signal,
            airtime_utilization_pct: util,
            active_clients_on_radio: n,
        });
    }
    out.sort_by(|a, b| a.total_goodput_bps.partial_cmp(&b.total_goodput_bps).unwrap_or(std::cmp::Ordering::Equal));
    out.truncate(10);
    out
}

pub async fn dashboard(store: &StateStore, at_ms: u64, range_s: u64) -> DashboardData {
    let ov = overview(store, at_ms);
    let users = crate::users::build_users(store, at_ms);
    let mut by_band: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut by_ssid: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut by_vlan: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut by_area: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    for u in &users {
        *by_band.entry(u.band.clone().unwrap_or_else(|| "unknown".into())).or_default() += 1;
        *by_ssid.entry(u.ssid.clone().unwrap_or_else(|| "unknown".into())).or_default() += 1;
        *by_vlan.entry(u.vlan.map_or_else(|| "none".into(), |v| v.to_string())).or_default() += 1;
        *by_area.entry(u.area.clone().unwrap_or_else(|| "none".into())).or_default() += 1;
    }
    // AP health from live state: offline when no endpoint/recent client,
    // warning when BFD reports a down peer, otherwise online.
    let snap = store.snapshot(at_ms);
    let mut bfd_down: std::collections::HashSet<String> = std::collections::HashSet::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(ap) = client.strip_prefix("ap:") {
                if field.starts_with("bfd:") {
                    if let Some(up) = u.value.as_bool() {
                        if !up { bfd_down.insert(ap.to_string()); }
                    }
                }
            }
        }
    }
    let mut ap_status = Vec::new();
    let mut online = 0usize; let mut warning = 0usize; let mut offline = 0usize;
    let mut status_counts: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    for a in &ov.aps {
        let name = a["name"].as_str().unwrap_or("").to_string();
        let endpoint = a["endpoint"].as_str().map(String::from);
        let clients = a["total_clients"].as_u64().unwrap_or(0) as u32;
        let status = if a["status"].as_str() == Some("offline") {
            offline += 1; "offline"
        } else if bfd_down.contains(&name) {
            warning += 1; "warning"
        } else {
            online += 1; "online"
        };
        *status_counts.entry(status.to_string()).or_default() += 1;
        ap_status.push(ApStatusRow {
            name,
            model: a["model"].as_str().map(String::from),
            endpoint,
            clients,
            status: status.to_string(),
            max_airtime: None,
            max_noise_dbm: None,
            channels: Vec::new(),
        });
    }
    let issues = crate::issues::collect_issues(store, at_ms);
    let mut out = DashboardData {
        now_ms: at_ms,
        controller_id: store.controller_id().to_string(),
        issues,
        telemetry_available: clickhouse_url().is_some(),
        telemetry_error: None,
        aps_total: ov.aps_total,
        aps_online: online,
        aps_warning: warning,
        aps_offline: offline,
        clients_total: ov.clients_total,
        bandwidth_rx_bps: 0.0,
        bandwidth_tx_bps: 0.0,
        bandwidth_total_bps: 0.0,
        bandwidth_window_s: 180,
        clients_2g: ov.clients_2g,
        clients_5g: ov.clients_5g,
        clients_6g: ov.clients_6g,
        clients_by_band: pie_from_counts(by_band),
        clients_by_ssid: pie_from_counts(by_ssid),
        clients_by_vlan: pie_from_counts(by_vlan),
        clients_by_area: pie_from_counts(by_area),
        ap_status_pie: pie_from_counts(status_counts),
        ap_status,
        top_aps_by_clients: ov.aps.iter().map(|a| TopAp {
            ap: a["name"].as_str().unwrap_or("").to_string(),
            value: a["total_clients"].as_u64().unwrap_or(0) as f64,
            device: None, channel: None, band: None, noise_dbm: None,
        }).collect(),
        top_aps_by_bandwidth: Vec::new(),
        top_aps_by_airtime: Vec::new(),
        top_aps_by_noise: Vec::new(),
        top_clients_worst_goodput: Vec::new(),
        top_channels_by_airtime: Vec::new(),
        top_channels_by_noise: Vec::new(),
        airtime_series: Vec::new(),
        noise_series: Vec::new(),
        bandwidth_series: Vec::new(),
        associations_by_ssid_series: Vec::new(),
        controllers: ov.controllers,
        users: ov.users,
    };
    out.top_aps_by_clients.sort_by(|a, b| b.value.partial_cmp(&a.value).unwrap_or(std::cmp::Ordering::Equal));
    out.top_aps_by_clients.truncate(10);
    let Some(url) = clickhouse_url() else {
        out.telemetry_error = Some("telemetry backend not configured".into());
        return out;
    };
    let range = range_s.clamp(MIN_RANGE_S, MAX_RANGE_S);
    match crate::persist::clickhouse_post(&url, &interfaces_query()).await {
        Ok(text) => match parse_interfaces_rows(&text) {
            Ok(metrics) => {
                out.top_aps_by_airtime = top_aps_by(&metrics, |m| m.airtime, 10);
                out.top_aps_by_noise = top_aps_by(&metrics, |m| m.noise, 10);
                out.top_channels_by_airtime = top_channels(&metrics, false, 10);
                out.top_channels_by_noise = top_channels(&metrics, true, 10);
                for row in &mut out.ap_status {
                    let host_metrics: Vec<&InterfaceMetric> = metrics.iter().filter(|m| m.host == row.name).collect();
                    if !host_metrics.is_empty() {
                        row.max_airtime = Some(host_metrics.iter().map(|m| m.airtime).fold(0.0f64, f64::max));
                        row.max_noise_dbm = Some(host_metrics.iter().map(|m| m.noise).fold(NOISE_FLOOR_ABSENT_DBM, f64::max));
                        let mut chans: Vec<String> = host_metrics.iter()
                            .filter(|m| m.channel > 0)
                            .map(|m| format!("{}/{}", band_for_freq(m.freq_mhz).unwrap_or_else(|| "?".into()), m.channel))
                            .collect();
                        chans.sort(); chans.dedup();
                        row.channels = chans;
                    }
                }
            }
            Err(e) => out.telemetry_error = Some(e),
        },
        Err(e) => out.telemetry_error = Some(e),
    }
    match crate::persist::clickhouse_post(&url, &bandwidth_query()).await {
        Ok(text) => match parse_bandwidth_rows(&text) {
            Ok(rows) => {
                let (rx, tx, top) = bandwidth_rates(&rows);
                out.bandwidth_rx_bps = rx;
                out.bandwidth_tx_bps = tx;
                out.bandwidth_total_bps = rx + tx;
                out.top_aps_by_bandwidth = top;
            }
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    let mut station_airtime = std::collections::HashMap::new();
    if let Ok(text) = crate::persist::clickhouse_post(&url, &latest_bss_airtime_query(range)).await {
        station_airtime = parse_latest_bss_airtime(&text);
    }
    match crate::persist::clickhouse_post(&url, &station_goodput_query(range)).await {
        Ok(text) => match parse_station_estimate_rows(&text) {
            Ok(rows) => out.top_clients_worst_goodput = rank_worst_clients(&rows, &station_airtime, &users),
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    match crate::persist::clickhouse_post(&url, &bandwidth_series_query(range)).await {
        Ok(text) => match parse_bandwidth_series_rows(&text) {
            Ok(rows) => out.bandwidth_series = build_bandwidth_series(&rows),
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    let ssid_map = ssid_by_device_map(store, at_ms);
    match crate::persist::clickhouse_post(&url, &associations_by_ssid_query(range)).await {
        Ok(text) => match parse_assoc_ssid_rows(&text) {
            Ok(rows) => out.associations_by_ssid_series = build_associations_by_ssid(&rows, &ssid_map),
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    match crate::persist::clickhouse_post(&url, &series_query("wlan_bss_airtime_utilization", range)).await {
        Ok(text) => match parse_time_series_rows(&text) {
            Ok(v) => out.airtime_series = normalize_airtime_points(v),
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    match crate::persist::clickhouse_post(&url, &series_query("wlan_active_channel_noise_dbm", range)).await {
        Ok(text) => match parse_time_series_rows(&text) {
            Ok(v) => out.noise_series = v,
            Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
        },
        Err(e) => if out.telemetry_error.is_none() { out.telemetry_error = Some(e); },
    }
    out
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
    /// Measured throughput from cumulative station byte-counter deltas.
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
    pub phy_tx_bps: Option<f64>,
    pub phy_rx_bps: Option<f64>,
    /// Estimated goodput = PHY rate * protocol efficiency * available airtime.
    pub estimated_down_bps: Option<f64>,
    pub estimated_up_bps: Option<f64>,
    pub signal_dbm: Option<f64>,
    pub signal_avg_dbm: Option<f64>,
    pub expected_bps: Option<f64>,
    pub tx_retries: Option<f64>,
    pub tx_failed: Option<f64>,
    pub rx_duration_ms: Option<f64>,
    pub tx_duration_ms: Option<f64>,
    /// `rate()` views of the cumulative counters: Δvalue/Δt between buckets.
    /// Airtime ms/s ÷ 10 = percent of wall clock; packets and retries
    /// failures as per-second.
    pub tx_airtime_pct: Option<f64>,
    pub rx_airtime_pct: Option<f64>,
    pub tx_pps: Option<f64>,
    pub rx_pps: Option<f64>,
    pub tx_retries_ps: Option<f64>,
    pub tx_failed_ps: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GoodputEstimate {
    pub protocol_efficiency_downlink: Option<f64>,
    pub protocol_efficiency_uplink: Option<f64>,
    pub airtime_utilization_pct: Option<f64>,
    pub available_airtime_pct: f64,
    pub active_clients_on_radio: usize,
    pub effective_competing_clients: f64,
    pub contention_factor: f64,
    pub usable_airtime_pct: f64,
    pub preamble_us: f64,
    pub slot_us: f64,
    pub backoff_slots: f64,
    pub backoff_us: f64,
    pub sifs_us: f64,
    pub difs_us: f64,
    pub ack_us: f64,
    pub ampdu_frames: f64,
    pub band: Option<String>,
    pub phy_downlink_bps: Option<f64>,
    pub phy_uplink_bps: Option<f64>,
    pub estimated_downlink_bps: Option<f64>,
    pub estimated_uplink_bps: Option<f64>,
    pub driver_expected_bps: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientHealth {
    /// "ok", "warning", "bad" or "unknown" (no telemetry/state evidence yet).
    pub status: String,
    pub reasons: Vec<String>,
    pub rssi_dbm: Option<f64>,
    pub snr_db: Option<f64>,
    pub noise_dbm: Option<f64>,
    pub retry_ratio: Option<f64>,
    pub tx_failed_ratio: Option<f64>,
    pub tx_rate_bps: Option<f64>,
    pub rate_fallback: bool,
    pub airtime_pct: Option<f64>,
    pub radio_airtime_pct: Option<f64>,
    pub beacon_loss: Option<f64>,
    pub inactive_ms: Option<f64>,
}

#[derive(Debug, Clone, Default)]
struct HealthMetrics {
    rssi_dbm: Option<f64>,
    snr_db: Option<f64>,
    noise_dbm: Option<f64>,
    retry_ratio: Option<f64>,
    tx_failed_ratio: Option<f64>,
    tx_rate_bps: Option<f64>,
    rate_fallback: bool,
    airtime_pct: Option<f64>,
    radio_airtime_pct: Option<f64>,
    beacon_loss: Option<f64>,
    inactive_ms: Option<f64>,
    telemetry_seen: bool,
}

fn evaluate_client_health(m: &HealthMetrics, state_trouble: &[String]) -> ClientHealth {
    let mut reasons: Vec<String> = Vec::new();
    let mut bad = false;
    let mut warning = false;
    let mut add = |reason: &str, is_bad: bool| {
        if !reasons.iter().any(|r| r == reason) {
            reasons.push(reason.to_string());
        }
        if is_bad { bad = true; } else { warning = true; }
    };
    for flag in state_trouble {
        let is_bad = matches!(
            flag.as_str(),
            "auth_failures"
                | "dhcpv4_no_lease"
                | "dhcpv6_no_lease"
                | "dhcpv4_timeout"
                | "dhcpv6_timeout"
                | "rs_timeout"
                | "no_ip"
                | "auth_timeout_disconnect"
                | "mic_failure_disconnect"
        );
        add(flag, is_bad);
    }
    if let Some(r) = m.rssi_dbm {
        if r < -80.0 {
            add("weak_rssi", true);
        } else if r < -72.0 {
            add("rssi_marginal", false);
        }
    }
    if let Some(snr) = m.snr_db {
        if snr < 12.0 {
            add("low_snr", true);
        } else if snr < 20.0 {
            add("snr_marginal", false);
        }
    }
    if let Some(noise) = m.noise_dbm {
        if noise > -75.0 {
            add("high_noise", true);
        } else if noise > -85.0 {
            add("noise_elevated", false);
        }
    }
    if let Some(rr) = m.retry_ratio {
        if rr > 0.35 {
            add("high_retries", true);
        } else if rr > 0.15 {
            add("retries_elevated", false);
        }
    }
    if let Some(fr) = m.tx_failed_ratio {
        if fr > 0.05 {
            add("high_tx_failed", true);
        } else if fr > 0.02 {
            add("tx_failed_elevated", false);
        }
    }
    if m.rate_fallback {
        add("rate_fallback", false);
    }
    if let Some(bl) = m.beacon_loss {
        if bl >= 5.0 {
            add("high_beacon_loss", true);
        } else if bl > 0.0 {
            add("beacon_loss", false);
        }
    }
    if let Some(inactive) = m.inactive_ms {
        if inactive > 300_000.0 {
            add("inactive", false);
        }
    }
    if let Some(airtime) = m.airtime_pct {
        if airtime > 50.0 {
            add("high_airtime", false);
        }
    }
    if let Some(util) = m.radio_airtime_pct {
        if util > 70.0 {
            add("congested_radio", false);
        }
    }
    let status = if bad {
        "bad"
    } else if warning {
        "warning"
    } else if m.telemetry_seen || !state_trouble.is_empty() {
        "ok"
    } else {
        "unknown"
    };
    ClientHealth {
        status: status.into(),
        reasons,
        rssi_dbm: m.rssi_dbm,
        snr_db: m.snr_db,
        noise_dbm: m.noise_dbm,
        retry_ratio: m.retry_ratio,
        tx_failed_ratio: m.tx_failed_ratio,
        tx_rate_bps: m.tx_rate_bps,
        rate_fallback: m.rate_fallback,
        airtime_pct: m.airtime_pct,
        radio_airtime_pct: m.radio_airtime_pct,
        beacon_loss: m.beacon_loss,
        inactive_ms: m.inactive_ms,
    }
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
    pub goodput_estimate: Option<GoodputEstimate>,
    pub health: ClientHealth,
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
         FROM wavetail.otlp_metrics \
         WHERE ts >= now() - INTERVAL {range_s} SECOND \
           AND (labels['station'] = '{m}' OR labels['mac'] = '{m}') \
           AND metric IN ('wlan_station_rx_bytes','wlan_station_tx_bytes',\
             'wlan_station_signal_dbm','wlan_station_signal_avg_dbm',\
             'wlan_station_expected_throughput','wlan_station_tx_retries',\
             'wlan_station_tx_failed','wlan_station_rx_duration','wlan_station_tx_duration',\
             'wlan_station_tx_bitrate','wlan_station_rx_bitrate',\
             'wlan_station_tx_bitrate_channel_width','wlan_station_rx_bitrate_channel_width',\
             'wlan_station_connected_time_s','wlan_station_rx_packets','wlan_station_tx_packets',\
             'wlan_station_hostapd_rx_bytes','wlan_station_hostapd_tx_bytes',\
             'wlan_station_hostapd_rx_airtime_ms','wlan_station_hostapd_tx_airtime_ms',\
             'wlan_station_beacon_loss','wlan_station_inactive_time_ms',\
             'wlan_station_rx_drop_misc') \
         ORDER BY ts DESC LIMIT {limit} FORMAT JSONEachRow"
    )
}

fn logs_query(mac: &str, range_s: u64, limit: u64) -> String {
    let m = ch_escape(mac);
    format!(
        "SELECT toUnixTimestamp64Milli(ts) AS t, host, event, ifname, message, attributes \
         FROM wavetail.otlp_logs \
         WHERE ts >= now() - INTERVAL {range_s} SECOND \
           AND (attributes['station'] = '{m}' OR attributes['mac'] = '{m}' \
                OR attributes['addr'] = '{m}' OR attributes['address'] = '{m}' \
                OR attributes['sta'] = '{m}' \
                OR positionCaseInsensitive(message, '{m}') > 0) \
         ORDER BY ts DESC LIMIT {limit} FORMAT JSONEachRow"
    )
}

/// Clients seen in station telemetry within the window — the way back to
/// clients that are no longer connected (their live state is withdrawn).
#[derive(Debug, Clone, Serialize)]
pub struct StaHistoryRow {
    pub mac: String,
    pub last_seen_ms: i64,
}

/// Cap on distinct stations returned per history query — the newest win,
/// older ones are reachable through the `q` MAC filter.
const STATION_HISTORY_LIMIT: u64 = 1000;

fn station_history_query(range_s: u64, q: &str) -> String {
    let mut filter = String::new();
    if !q.is_empty() {
        filter = format!(" AND labels['station'] LIKE '%{}%'", ch_escape(q));
    }
    format!(
        "SELECT labels['station'] AS mac, toUnixTimestamp64Milli(max(ts)) AS last \
         FROM wavetail.otlp_metrics \
         WHERE ts > now() - INTERVAL {range_s} SECOND \
           AND metric LIKE 'wlan_station_%' AND labels['station'] != ''{filter} \
         GROUP BY mac ORDER BY last DESC LIMIT {STATION_HISTORY_LIMIT} FORMAT JSONEachRow"
    )
}

fn parse_station_history_rows(text: &str) -> Result<Vec<StaHistoryRow>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("station history row: {e}"))?;
        let mac = v.get("mac").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if mac.is_empty() { continue; }
        let last_seen_ms = as_f64(&v, "last").unwrap_or(0.0) as i64;
        out.push(StaHistoryRow { mac, last_seen_ms });
    }
    Ok(out)
}

/// Distinct clients seen in the past `range_s` seconds, newest first, with
/// the still-known usernames from live state where available. `q`, when
/// non-empty, filters server-side by station MAC substring — with tens of
/// thousands of distinct stations per day the newest-first cap alone is not
/// enough to find a specific client.
pub async fn sta_history(store: &StateStore, range_s: u64, q: &str) -> serde_json::Value {
    let range = range_s.clamp(MIN_RANGE_S, STATION_HISTORY_MAX_RANGE_S);
    let mut err = None;
    let mut stations: Vec<serde_json::Value> = Vec::new();
    if let Some(url) = clickhouse_url() {
        match crate::persist::clickhouse_post(&url, &station_history_query(range, q)).await {
            Ok(text) => match parse_station_history_rows(&text) {
                Ok(rows) => {
                    let at = now_ms();
                    let names: std::collections::HashMap<String, serde_json::Value> =
                        crate::users::build_users(store, at)
                            .into_iter()
                            .map(|u| {
                                let mut v = serde_json::Map::new();
                                if let Some(user) = &u.user { v.insert("user".into(), serde_json::json!(user)); }
                                if let Some(outer) = &u.outer_identity { v.insert("outer_identity".into(), serde_json::json!(outer)); }
                                (u.mac, serde_json::Value::Object(v))
                            })
                            .collect();
                    for r in rows {
                        let mut v = serde_json::json!({
                            "mac": r.mac,
                            "last_seen_ms": r.last_seen_ms,
                        });
                        if let Some(extra) = names.get(&r.mac) {
                            if let Some(user) = extra.get("user") { v["user"] = user.clone(); }
                            if let Some(outer) = extra.get("outer_identity") { v["outer_identity"] = outer.clone(); }
                        }
                        stations.push(v);
                    }
                }
                Err(e) => err = Some(e),
            },
            Err(e) => err = Some(e),
        }
    } else {
        err = Some("telemetry backend not configured".into());
    }
    serde_json::json!({ "stations": stations, "range_s": range, "telemetry_error": err })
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
        rx_nl: Option<f64>,
        tx_nl: Option<f64>,
        rx_ha: Option<f64>,
        tx_ha: Option<f64>,
        phy_tx: Option<f64>,
        phy_rx: Option<f64>,
        signal: Option<f64>,
        signal_avg: Option<f64>,
        expected: Option<f64>,
        retries: Option<f64>,
        failed: Option<f64>,
        rx_dur: Option<f64>,
        tx_dur: Option<f64>,
        tx_pkts: Option<f64>,
        rx_pkts: Option<f64>,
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
            "wlan_station_rx_bytes" => b.rx_nl = Some(*val),
            "wlan_station_tx_bytes" => b.tx_nl = Some(*val),
            "wlan_station_hostapd_rx_bytes" => b.rx_ha = Some(*val),
            "wlan_station_hostapd_tx_bytes" => b.tx_ha = Some(*val),
            "wlan_station_tx_bitrate" => b.phy_tx = Some(*val),
            "wlan_station_rx_bitrate" => b.phy_rx = Some(*val),
            "wlan_station_signal_dbm" => b.signal = Some(*val),
            "wlan_station_signal_avg_dbm" => b.signal_avg = Some(*val),
            "wlan_station_expected_throughput" => b.expected = Some(*val),
            "wlan_station_tx_retries" => b.retries = Some(*val),
            "wlan_station_tx_failed" => b.failed = Some(*val),
            "wlan_station_rx_duration" => b.rx_dur = Some(*val),
            "wlan_station_tx_duration" => b.tx_dur = Some(*val),
            "wlan_station_tx_packets" => b.tx_pkts = Some(*val),
            "wlan_station_rx_packets" => b.rx_pkts = Some(*val),
            _ => {}
        }
    }
    let mut out = Vec::new();
    let mut prev: Option<&Bucket> = None;
    for b in &buckets {
        let mut rx_bps = None;
        let mut tx_bps = None;
        let mut tx_airtime_pct = None;
        let mut rx_airtime_pct = None;
        let mut tx_pps = None;
        let mut rx_pps = None;
        let mut tx_retries_ps = None;
        let mut tx_failed_ps = None;
        let rx_now = b.rx_nl.or(b.rx_ha);
        let tx_now = b.tx_nl.or(b.tx_ha);
        if let Some(p) = prev {
            let dt = (b.ts - p.ts) as f64 / 1000.0;
            if dt > 0.0 {
                let rx_prev = if b.rx_nl.is_some() { p.rx_nl.or(p.rx_ha) } else { p.rx_ha.or(p.rx_nl) };
                let tx_prev = if b.tx_nl.is_some() { p.tx_nl.or(p.tx_ha) } else { p.tx_ha.or(p.tx_nl) };
                if let (Some(a), Some(c)) = (rx_prev, rx_now) {
                    if c >= a { rx_bps = Some((c - a) * 8.0 / dt); }
                }
                if let (Some(a), Some(c)) = (tx_prev, tx_now) {
                    if c >= a { tx_bps = Some((c - a) * 8.0 / dt); }
                }
                // Counter deltas → rates, the Prometheus rate() view:
                // airtime ms/s / 10 = percent of wall clock (1000 ms/s
                // of busy time = 100%); packets and retries/failures
                // as per-second. Counters that reset (c < a) yield None.
                let d_of = |now: Option<f64>, before: Option<f64>| -> Option<f64> {
                    match (now, before) {
                        (Some(c), Some(a)) if c >= a => Some((c - a) / dt),
                        _ => None,
                    }
                };
                if let (Some(a), Some(c)) = (p.tx_dur, b.tx_dur) {
                    tx_airtime_pct = d_of(Some(c), Some(a)).map(|ms_per_s| ms_per_s / 10.0);
                }
                if let (Some(a), Some(c)) = (p.rx_dur, b.rx_dur) {
                    rx_airtime_pct = d_of(Some(c), Some(a)).map(|ms_per_s| ms_per_s / 10.0);
                }
                tx_pps = d_of(b.tx_pkts, p.tx_pkts);
                rx_pps = d_of(b.rx_pkts, p.rx_pkts);
                tx_retries_ps = d_of(b.retries, p.retries);
                tx_failed_ps = d_of(b.failed, p.failed);
            }
        }
        out.push(TelemetryPoint {
            ts_ms: b.ts,
            rx_bps,
            tx_bps,
            phy_tx_bps: b.phy_tx,
            phy_rx_bps: b.phy_rx,
            estimated_down_bps: None,
            estimated_up_bps: None,
            signal_dbm: b.signal,
            signal_avg_dbm: b.signal_avg,
            expected_bps: b.expected,
            tx_retries: b.retries,
            tx_failed: b.failed,
            rx_duration_ms: b.rx_dur,
            tx_duration_ms: b.tx_dur,
            tx_airtime_pct,
            rx_airtime_pct,
            tx_pps,
            rx_pps,
            tx_retries_ps,
            tx_failed_ps,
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

fn band_from_device(device: &str) -> Option<String> {
    if device.starts_with("w2") { Some("2g".into()) }
    else if device.starts_with("w5") { Some("5g".into()) }
    else if device.starts_with("w6") { Some("6g".into()) }
    else { None }
}

fn station_device_query(mac: &str, range_s: u64) -> String {
    let m = ch_escape(mac);
    format!(
        "SELECT host, labels['device'] AS device, max(ts) AS last_ts \
         FROM wavetail.otlp_metrics \
         WHERE labels['station'] = '{m}' AND metric = 'wlan_station_signal_dbm' \
           AND ts > now() - INTERVAL {range_s} SECOND \
         GROUP BY host, device ORDER BY last_ts DESC LIMIT 1 FORMAT JSONEachRow"
    )
}

fn parse_station_device(text: &str) -> Option<(String, String)> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("");
            let device = v.get("device").and_then(|x| x.as_str()).unwrap_or("");
            if !host.is_empty() && !device.is_empty() { return Some((host.to_string(), device.to_string())); }
        }
    }
    None
}

fn active_clients_query(host: &str, device: &str, range_s: u64) -> String {
    let h = ch_escape(host);
    let d = ch_escape(device);
    format!(
        "SELECT toUnixTimestamp64Milli(ts) AS t_ms, uniqExact(labels['station']) AS n \
         FROM wavetail.otlp_metrics \
         WHERE host = '{h}' AND labels['device'] = '{d}' \
           AND metric = 'wlan_station_signal_dbm' \
           AND ts > now() - INTERVAL {range_s} SECOND \
         GROUP BY ts ORDER BY ts ASC LIMIT 30000 FORMAT JSONEachRow"
    )
}

fn parse_active_clients(text: &str) -> std::collections::BTreeMap<i64, usize> {
    let mut out = std::collections::BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            let t = as_f64(&v, "t_ms").unwrap_or(0.0) as i64;
            let n = as_f64(&v, "n").unwrap_or(1.0).round().max(1.0) as usize;
            out.insert(t, n);
        }
    }
    out
}

fn active_at(counts: &std::collections::BTreeMap<i64, usize>, ts: i64) -> usize {
    counts.range(..=ts).next_back().map_or(1, |(_, n)| *n).max(1)
}

pub const GOODPUT_PROTOCOL_EFFICIENCY: f64 = 0.78;

/// dBm reported when a radio gives no noise-floor reading: treated as
/// "no data", never plotted. 802.11 noise floors bottom out around -95,
/// so anything at or below this is absent rather than real.
pub(crate) const NOISE_FLOOR_ABSENT_DBM: f64 = -100.0;

/// Airtime counters arrive as 0..255 busy-ticks (mac80211 `chan_util`
/// style); above 100 they are raw ticks and need normalizing to percent.
pub(crate) const AIRTIME_RAW_TICKS_MAX: f64 = 255.0;

/// Time-range clamps for dashboard/graph queries, in seconds: an hour at
/// the floor (finer buckets just alias), a day at the ceiling (coarser
/// views switch to rollups instead).
pub(crate) const MIN_RANGE_S: u64 = 60;
pub(crate) const MAX_RANGE_S: u64 = 86_400;
/// Station-history queries keep raw rows (no rollup) so the ceiling is
/// the `ClickHouse` retention window, not the rollup threshold.
pub(crate) const STATION_HISTORY_MAX_RANGE_S: u64 = 30 * DAY_SECS;
const DAY_SECS: u64 = 24 * 3600;

const PHY_SLOT_US: f64 = 9.0;

fn phy_overhead_model(rate_bps: f64, _band: Option<&str>, active_clients: usize) -> (f64, f64, f64, f64, f64, f64, f64, f64) {
    // 802.11 frame-exchange overhead estimate. A-MPDU aggregation amortizes
    // per-PPDU preamble/backoff/ACK over several MPDUs; contention grows with
    // the number of active clients sharing the radio.
    let slot_us = PHY_SLOT_US;
    let preamble_us = if rate_bps > 500e6 { 60.0 } else if rate_bps > 54e6 { 40.0 } else { 20.0 };
    let sifs_us = 16.0;
    let difs_us = sifs_us + 2.0 * slot_us;
    let ack_us = if rate_bps > 54e6 { 32.0 } else { 24.0 };
    // CWmin/2 average backoff; contention grows sub-linearly and is capped
    // rather than multiplying by the client count.
    let contention = (1.0 + 0.1 * (active_clients.max(1) - 1) as f64).min(2.0);
    let backoff_slots = 7.5 * contention;
    let backoff_us = backoff_slots * slot_us;
    let ampdu_frames = if rate_bps >= 500e6 { 32.0 } else if rate_bps >= 100e6 { 16.0 } else if rate_bps >= 20e6 { 8.0 } else { 4.0 };
    (slot_us, preamble_us, sifs_us, difs_us, ack_us, backoff_slots, backoff_us, ampdu_frames)
}

fn frame_efficiency(rate_bps: f64, band: Option<&str>, active_clients: usize) -> f64 {
    if !(rate_bps.is_finite() && rate_bps > 0.0) { return 0.0; }
    let (_slot_us, preamble_us, sifs_us, difs_us, ack_us, _bs, backoff_us, ampdu_frames) =
        phy_overhead_model(rate_bps, band, active_clients);
    let wire_bytes_per_mpdu = 1530.0; // 1500B payload + ~30B MAC/PHY framing
    let payload_bits_per_mpdu = 1500.0 * 8.0;
    let data_us = (wire_bytes_per_mpdu * 8.0 * ampdu_frames) / rate_bps * 1e6;
    let overhead_us = preamble_us + sifs_us + difs_us + ack_us + backoff_us;
    let total_us = data_us + overhead_us;
    ((payload_bits_per_mpdu * ampdu_frames) / (rate_bps * total_us / 1e6)).clamp(0.0, 1.0)
}

pub fn estimate_goodput(
    phy_down: Option<f64>,
    phy_up: Option<f64>,
    expected: Option<f64>,
    airtime_util_pct: Option<f64>,
    band: Option<&str>,
    active_clients: usize,
) -> GoodputEstimate {
    let util_pct = airtime_util_pct.unwrap_or(0.0).clamp(0.0, 100.0);
    let util = util_pct / 100.0;
    let available = (1.0 - util).clamp(0.0, 1.0);
    let n = active_clients.max(1);
    // Idle clients do not consume a fair share. Only as utilization rises do
    // the other clients become real competitors for airtime.
    let effective = 1.0 + (n - 1) as f64 * util;
    // A small contention penalty rather than an even per-client airtime split:
    // the estimate is what is available to this client, with a modest
    // reduction as more users contend for the same radio.
    let contention = 1.0 / (1.0 + 0.05 * (n - 1) as f64);
    let usable = available * contention;
    let rate_for_model = phy_down.or(phy_up).unwrap_or(0.0);
    let (slot_us, preamble_us, sifs_us, difs_us, ack_us, backoff_slots, backoff_us, ampdu_frames) =
        phy_overhead_model(rate_for_model, band, n);
    let eff_down = phy_down.map(|r| frame_efficiency(r, band, n));
    let eff_up = phy_up.map(|r| frame_efficiency(r, band, n));
    GoodputEstimate {
        protocol_efficiency_downlink: eff_down,
        protocol_efficiency_uplink: eff_up,
        airtime_utilization_pct: airtime_util_pct,
        available_airtime_pct: available * 100.0,
        active_clients_on_radio: n,
        effective_competing_clients: effective,
        contention_factor: contention,
        usable_airtime_pct: usable * 100.0,
        preamble_us,
        slot_us,
        backoff_slots,
        backoff_us,
        sifs_us,
        difs_us,
        ack_us,
        ampdu_frames,
        band: band.map(String::from),
        phy_downlink_bps: phy_down,
        phy_uplink_bps: phy_up,
        estimated_downlink_bps: phy_down.map(|r| r * eff_down.unwrap_or(0.0) * usable),
        estimated_uplink_bps: phy_up.map(|r| r * eff_up.unwrap_or(0.0) * usable),
        driver_expected_bps: expected,
    }
}

/// Latest serving-AP RSSI for a client from the telemetry backend, if any.
/// Prefers the averaged metric; used only for coarse locate range estimates.
pub async fn latest_station_signal(mac: &str) -> Option<f64> {
    let url = clickhouse_url()?;
    let m = ch_escape(mac);
    let query = format!(
        "SELECT metric, value FROM wavetail.otlp_metrics \
         WHERE ts >= now() - INTERVAL 300 SECOND \
           AND labels['station'] = '{m}' \
           AND metric IN ('wlan_station_signal_avg_dbm','wlan_station_signal_dbm') \
         ORDER BY ts DESC LIMIT 8 FORMAT JSONEachRow"
    );
    let text = crate::persist::clickhouse_post(&url, &query).await.ok()?;
    let mut avg = None;
    let mut raw = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        let metric = v.get("metric").and_then(|x| x.as_str()).unwrap_or("");
        let Some(value) = as_f64(&v, "value") else { continue };
        if metric == "wlan_station_signal_avg_dbm" && avg.is_none() {
            avg = Some(value);
        } else if metric == "wlan_station_signal_dbm" && raw.is_none() {
            raw = Some(value);
        }
        if avg.is_some() { break; }
    }
    avg.or(raw)
}

pub async fn sta_detail(store: &StateStore, mac: &str, range_s: u64, limit: u64) -> StaDetail {
    let at = now_ms();
    let detail_state = state_fields(store, mac, at);
    let found = detail_state.as_object().is_some_and(|o| !o.is_empty());
    let user = crate::users::build_users(store, at)
        .into_iter()
        .find(|u| u.mac == mac)
        .map(|u| {
            let mut v = serde_json::to_value(&u).unwrap_or(serde_json::Value::Null);
            if let Some(o) = v.as_object_mut() {
                o.remove("tk");
            }
            v
        });
    let state_trouble: Vec<String> = user
        .as_ref()
        .and_then(|u| u.get("trouble"))
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let range = range_s.clamp(MIN_RANGE_S, MAX_RANGE_S);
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
        goodput_estimate: None,
        health: evaluate_client_health(&HealthMetrics::default(), &state_trouble),
        telemetry: Vec::new(),
        logs: Vec::new(),
    };
    if !valid_mac(mac) {
        detail.telemetry_error = Some("invalid MAC".into());
        return detail;
    }
    let Some(url) = clickhouse_url() else {
        detail.telemetry_error = Some("telemetry backend not configured".into());
        return detail;
    };
    detail.telemetry_source = "live".into();
    match crate::persist::clickhouse_post(&url, &metrics_query(mac, range, lim)).await {
        Ok(text) => match parse_metrics_rows(&text) {
            Ok(mut rows) => {
                // Query returns newest-first to keep the limit useful; the
                // goodput delta builder and raw table expect oldest-first.
                rows.reverse();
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
    // Estimate goodput from PHY rate, protocol efficiency and available
    // airtime. The byte-counter delta is measured throughput, not goodput.
    let mut airtime_util: Option<f64> = None;
    let mut radio_noise_dbm: Option<f64> = None;
    let latest_metric = |name: &str| -> Option<f64> {
        detail.telemetry.iter().rev().find_map(|t| {
            if t.get("metric").and_then(|m| m.as_str()) == Some(name) {
                t.get("value").and_then(serde_json::Value::as_f64)
            } else { None }
        })
    };
    let phy_down = latest_metric("wlan_station_tx_bitrate");
    let phy_up = latest_metric("wlan_station_rx_bitrate");
    let expected = latest_metric("wlan_station_expected_throughput");
    let mut band = detail.user.as_ref().and_then(|u| u.get("band")).and_then(|v| v.as_str()).map(String::from);
    // Resolve the AP host/device from station telemetry, count active stations
    // on that radio, and read BSS airtime utilization for the same AP.
    let mut active_counts: std::collections::BTreeMap<i64, usize> = std::collections::BTreeMap::new();
    let mut station_host: Option<String> = None;
    let mut station_device: Option<String> = None;
    if let Ok(text) = crate::persist::clickhouse_post(&url, &station_device_query(mac, range)).await {
        if let Some((host, device)) = parse_station_device(&text) {
            if band.is_none() { band = band_from_device(&device); }
            station_host = Some(host.clone());
            station_device = Some(device.clone());
            if let Ok(text) = crate::persist::clickhouse_post(&url, &active_clients_query(&host, &device, range)).await {
                active_counts = parse_active_clients(&text);
            }
        }
    }
    if let Some(host) = &station_host {
        if let Ok(text) = crate::persist::clickhouse_post(&url, &ap_interfaces_query(host)).await {
            if let Ok(rows) = parse_interfaces_rows(&text) {
                if !rows.is_empty() {
                    let chosen = station_device.as_deref()
                        .and_then(|dev| rows.iter().find(|r| r.device == dev))
                        .or_else(|| rows.iter().max_by(|a, b| a.airtime.partial_cmp(&b.airtime).unwrap_or(std::cmp::Ordering::Equal)));
                    airtime_util = chosen.map(|r| r.airtime);
                    radio_noise_dbm = chosen.and_then(|r| (r.noise > NOISE_FLOOR_ABSENT_DBM).then_some(r.noise));
                }
            }
        }
    }
    if let Some(b) = &band {
        if detail.user.as_ref().and_then(|u| u.get("band")).and_then(|v| v.as_str()).is_none() {
            if let Some(obj) = detail.user.as_mut().and_then(|u| u.as_object_mut()) {
                obj.insert("band".into(), serde_json::json!(b));
            }
        }
    }
    let latest_sample_ts = detail.goodput.last().map_or(0, |p| p.ts_ms);
    let active_clients = active_at(&active_counts, latest_sample_ts);
    let estimate = estimate_goodput(phy_down, phy_up, expected, airtime_util, band.as_deref(), active_clients);
    let available = estimate.available_airtime_pct / 100.0;
    detail.goodput_estimate = Some(estimate);
    // Composite per-client health: combine state-derived trouble with the
    // latest RF/link telemetry. Keep the raw inputs alongside the reasons so
    // the UI/CLI can explain why a client was flagged.
    {
        let rssi = latest_metric("wlan_station_signal_avg_dbm")
            .or_else(|| latest_metric("wlan_station_signal_dbm"));
        let snr_db = match (rssi, radio_noise_dbm) {
            (Some(r), Some(n)) => Some(r - n),
            _ => None,
        };
        let last = detail.goodput.last();
        let tx_pps = last.and_then(|p| p.tx_pps);
        let retry_ratio = match (last.and_then(|p| p.tx_retries_ps), tx_pps) {
            (Some(r), Some(p)) if p >= 0.5 => Some((r / p).max(0.0)),
            _ => None,
        };
        let tx_failed_ratio = match (last.and_then(|p| p.tx_failed_ps), tx_pps) {
            (Some(f), Some(p)) if p >= 0.5 => Some((f / p).max(0.0)),
            _ => None,
        };
        let airtime_pct = last.and_then(|p| match (p.tx_airtime_pct, p.rx_airtime_pct) {
            (Some(a), Some(b)) => Some(a + b),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            _ => None,
        });
        let tx_rate_bps = latest_metric("wlan_station_tx_bitrate");
        let recent_max_rate = detail
            .goodput
            .iter()
            .rev()
            .take(10)
            .filter_map(|p| p.phy_tx_bps)
            .fold(None::<f64>, |m, v| Some(m.map_or(v, |x| x.max(v))));
        let rate_fallback = match (tx_rate_bps, recent_max_rate, tx_pps) {
            (Some(cur), Some(max), Some(p)) if cur > 0.0 && max > 0.0 && p >= 0.5 => {
                cur < max * 0.5
            }
            _ => false,
        };
        let metrics = HealthMetrics {
            rssi_dbm: rssi,
            snr_db,
            noise_dbm: radio_noise_dbm,
            retry_ratio,
            tx_failed_ratio,
            tx_rate_bps,
            rate_fallback,
            airtime_pct,
            radio_airtime_pct: airtime_util,
            beacon_loss: latest_metric("wlan_station_beacon_loss"),
            inactive_ms: latest_metric("wlan_station_inactive_time_ms"),
            telemetry_seen: !detail.telemetry.is_empty(),
        };
        detail.health = evaluate_client_health(&metrics, &state_trouble);
    }
    for pt in &mut detail.goodput {
        let n = active_at(&active_counts, pt.ts_ms);
        let contention = 1.0 / (1.0 + 0.05 * (n.saturating_sub(1)) as f64);
        let usable = available * contention;
        let eff_down = pt.phy_tx_bps.map(|r| frame_efficiency(r, band.as_deref(), n));
        let eff_up = pt.phy_rx_bps.map(|r| frame_efficiency(r, band.as_deref(), n));
        pt.estimated_down_bps = pt.phy_tx_bps.map(|r| r * eff_down.unwrap_or(0.0) * usable);
        pt.estimated_up_bps = pt.phy_rx_bps.map(|r| r * eff_up.unwrap_or(0.0) * usable);
    }
    match crate::persist::clickhouse_post(&url, &logs_query(mac, range, lim.min(5000))).await {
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

fn band_channel_for_freq(freq_mhz: f64) -> Option<(String, u32)> {
    let f = freq_mhz.round() as i64;
    if (2407..=2484).contains(&f) {
        let ch = ((f - 2407) / 5) as u32;
        if (1..=14).contains(&ch) { return Some(("2g".into(), ch)); }
    }
    if (5170..=5900).contains(&f) {
        let ch = match f {
            5180 => 36, 5200 => 40, 5220 => 44, 5240 => 48,
            5260 => 52, 5280 => 56, 5300 => 60, 5320 => 64,
            5500 => 100, 5520 => 104, 5540 => 108, 5560 => 112,
            5580 => 116, 5600 => 120, 5620 => 124, 5640 => 128,
            5660 => 132, 5680 => 136, 5700 => 140, 5720 => 144,
            5745 => 149, 5765 => 153, 5785 => 157, 5805 => 161, 5825 => 165,
            _ => return None,
        };
        return Some(("5g".into(), ch));
    }
    if (5945..=7125).contains(&f) {
        let n = ((f - 5955) as f64 / 20.0).round();
        if (0.0..=58.0).contains(&n) {
            return Some(("6g".into(), 1 + (n as u32) * 4));
        }
    }
    None
}

fn channel_history_queries(days: u32) -> (String, String) {
    let days = days.clamp(1, 30);
    // Live active-channel telemetry from AP-mode radios only. No off-channel
    // survey: APs stay on their operating channel. STA-mode interfaces
    // do not emit wlan_active_channel_* / are excluded by the rollup view.
    let noise = format!(
        "SELECT host, freq, \
            sum(noise_sum) / sum(noise_count) AS noise, \
            sum(noise_count) AS n \
         FROM ( \
           SELECT host, device, bucket, \
                  sumIf(value_sum, metric='wlan_bss_freq_mhz') / nullIf(sumIf(value_count, metric='wlan_bss_freq_mhz'), 0) AS freq, \
                  sumIf(value_sum, metric='wlan_active_channel_noise_dbm') AS noise_sum, \
                  sumIf(value_count, metric='wlan_active_channel_noise_dbm') AS noise_count \
           FROM wavetail.channel_live_5m \
           WHERE bucket > now() - INTERVAL {days} DAY \
             AND metric IN ('wlan_active_channel_noise_dbm','wlan_bss_freq_mhz') \
           GROUP BY host, device, bucket \
         ) \
         WHERE freq > 0 AND noise_count > 0 \
         GROUP BY host, freq \
         HAVING sum(noise_count) >= 5 \
         FORMAT JSONEachRow"
    );
    let airtime = format!(
        "SELECT host, freq, \
            avg(not_ours) AS not_ours, \
            count() AS n \
         FROM ( \
           SELECT host, freq, bucket, \
                  avg(noise) AS noise, \
                  avg(greatest(0.0, least(1.0, (busy_d - rx_d - tx_d) / active_d))) AS not_ours \
           FROM ( \
             SELECT host, device, bucket, \
                    sumIf(value_sum, metric='wlan_bss_freq_mhz') / nullIf(sumIf(value_count, metric='wlan_bss_freq_mhz'), 0) AS freq, \
                    sumIf(value_sum, metric='wlan_active_channel_noise_dbm') / nullIf(sumIf(value_count, metric='wlan_active_channel_noise_dbm'), 0) AS noise, \
                    maxIf(value_max, metric='wlan_active_channel_active_ms') - minIf(value_min, metric='wlan_active_channel_active_ms') AS active_d, \
                    maxIf(value_max, metric='wlan_active_channel_busy_ms') - minIf(value_min, metric='wlan_active_channel_busy_ms') AS busy_d, \
                    maxIf(value_max, metric='wlan_active_channel_rx_time_ms') - minIf(value_min, metric='wlan_active_channel_rx_time_ms') AS rx_d, \
                    maxIf(value_max, metric='wlan_active_channel_tx_time_ms') - minIf(value_min, metric='wlan_active_channel_tx_time_ms') AS tx_d \
             FROM wavetail.channel_live_5m \
             WHERE bucket > now() - INTERVAL {days} DAY \
               AND metric IN ('wlan_active_channel_noise_dbm','wlan_active_channel_active_ms','wlan_active_channel_busy_ms','wlan_active_channel_rx_time_ms','wlan_active_channel_tx_time_ms','wlan_bss_freq_mhz') \
             GROUP BY host, device, bucket \
           ) \
           WHERE freq > 0 AND active_d >= 5000 \
             AND busy_d >= 0 AND busy_d <= active_d * 1.5 \
             AND rx_d >= 0 AND rx_d <= active_d * 1.5 \
             AND tx_d >= 0 AND tx_d <= active_d * 1.5 \
           GROUP BY host, freq, bucket \
         ) \
         GROUP BY host, freq \
         HAVING count() >= 5 \
         FORMAT JSONEachRow"
    );
    (noise, airtime)
}
fn parse_channel_history(noise_text: &str, airtime_text: &str) -> Result<Vec<crate::rf::ChannelObservation>, String> {
    use std::collections::HashMap;
    let mut map: HashMap<(String, String, u32), crate::rf::ChannelObservation> = HashMap::new();
    for line in noise_text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("channel noise row: {e}"))?;
        let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let freq = as_f64(&v, "freq").unwrap_or(0.0);
        let Some((band, ch)) = band_channel_for_freq(freq) else { continue };
        let noise = as_f64(&v, "noise").unwrap_or(NOISE_FLOOR_ABSENT_DBM);
        if !(-110.0..=-20.0).contains(&noise) { continue; }
        let n = as_f64(&v, "n").unwrap_or(0.0).max(0.0) as u64;
        let e = map.entry((host.clone(), band.clone(), ch)).or_insert_with(|| crate::rf::ChannelObservation {
            host, band, channel: ch, frequency_mhz: freq.round() as u32,
            noise_dbm: None, not_ours_util_pct: None, noise_samples: 0, airtime_samples: 0,
        });
        e.noise_dbm = Some(e.noise_dbm.map_or(noise, |x| x.max(noise)));
        e.noise_samples += n;
    }
    for line in airtime_text.lines() {
        let line = line.trim();
        if line.is_empty() { continue; }
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("channel airtime row: {e}"))?;
        let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let freq = as_f64(&v, "freq").unwrap_or(0.0);
        let Some((band, ch)) = band_channel_for_freq(freq) else { continue };
        let util = as_f64(&v, "not_ours").unwrap_or(0.0) * 100.0;
        let util = util.clamp(0.0, 100.0);
        let n = as_f64(&v, "n").unwrap_or(0.0).max(0.0) as u64;
        let e = map.entry((host.clone(), band.clone(), ch)).or_insert_with(|| crate::rf::ChannelObservation {
            host, band, channel: ch, frequency_mhz: freq.round() as u32,
            noise_dbm: None, not_ours_util_pct: None, noise_samples: 0, airtime_samples: 0,
        });
        e.not_ours_util_pct = Some(e.not_ours_util_pct.map_or(util, |x| x.max(util)));
        e.airtime_samples += n;
    }
    let mut out: Vec<crate::rf::ChannelObservation> = map.into_values().collect();
    out.sort_by(|a, b| a.host.cmp(&b.host).then(a.band.cmp(&b.band)).then(a.channel.cmp(&b.channel)));
    Ok(out)
}
/// Long-term per-channel noise and not-ours airtime utilisation from survey
/// telemetry. Returns an empty list when no `ClickHouse` backend is configured.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn rf_channel_observations(days: u32) -> Result<Vec<crate::rf::ChannelObservation>, String> {
    let Some(url) = clickhouse_url() else { return Ok(Vec::new()); };
    let (noise_q, airtime_q) = channel_history_queries(days);
    let noise = crate::persist::clickhouse_post(&url, &noise_q).await?;
    let airtime = crate::persist::clickhouse_post(&url, &airtime_q).await?;
    parse_channel_history(&noise, &airtime)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_health_composes_rf_state_and_trouble() {
        let good = HealthMetrics {
            rssi_dbm: Some(-55.0),
            snr_db: Some(35.0),
            noise_dbm: Some(-90.0),
            retry_ratio: Some(0.02),
            tx_failed_ratio: Some(0.0),
            tx_rate_bps: Some(400_000_000.0),
            telemetry_seen: true,
            ..Default::default()
        };
        let h = evaluate_client_health(&good, &[]);
        assert_eq!(h.status, "ok");
        assert!(h.reasons.is_empty(), "{:?}", h.reasons);

        let bad = HealthMetrics {
            rssi_dbm: Some(-82.0),
            snr_db: Some(8.0),
            noise_dbm: Some(-72.0),
            retry_ratio: Some(0.5),
            tx_failed_ratio: Some(0.1),
            rate_fallback: true,
            airtime_pct: Some(60.0),
            radio_airtime_pct: Some(80.0),
            beacon_loss: Some(6.0),
            inactive_ms: Some(400_000.0),
            telemetry_seen: true,
            ..Default::default()
        };
        let h = evaluate_client_health(&bad, &["auth_failures".into()]);
        assert_eq!(h.status, "bad");
        for r in [
            "auth_failures", "weak_rssi", "low_snr", "high_noise", "high_retries",
            "high_tx_failed", "rate_fallback", "high_beacon_loss", "inactive",
            "high_airtime", "congested_radio",
        ] {
            assert!(h.reasons.iter().any(|x| x == r), "missing {r}: {:?}", h.reasons);
        }
        let unknown = evaluate_client_health(&HealthMetrics::default(), &[]);
        assert_eq!(unknown.status, "unknown");
        let state_only = evaluate_client_health(&HealthMetrics::default(), &["dhcpv4_retries".into()]);
        assert_eq!(state_only.status, "warning");
        assert_eq!(state_only.reasons, vec!["dhcpv4_retries"]);
    }

    #[test]
    fn station_history_query_parses_filters_and_scopes_to_window() {
        let q = station_history_query(86_400, "");
        assert!(q.contains("INTERVAL 86400 SECOND"), "{q}");
        assert!(q.contains("wlan_station_%"), "{q}");
        assert!(q.contains("labels['station']"), "{q}");
        assert!(!q.contains("LIKE '%aa"), "{q}");
        let filtered = station_history_query(3600, "02:00:aa");
        assert!(filtered.contains("AND labels['station'] LIKE '%02:00:aa%'"), "{filtered}");
        assert!(filtered.contains(&format!("LIMIT {STATION_HISTORY_LIMIT}")), "{filtered}");
        // A quote in the filter must be escaped, not break the query.
        assert!(station_history_query(3600, "x'y").contains("x\\'y"));
        let rows = parse_station_history_rows(
            "{\"mac\":\"02:00:00:00:00:01\",\"last\":1700000000000}\n\n{\"mac\":\"\",\"last\":1}\n",
        )
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].mac, "02:00:00:00:00:01");
        assert_eq!(rows[0].last_seen_ms, 1_700_000_000_000);
    }

    #[tokio::test]
    async fn sta_history_route_returns_empty_without_backend() {
        let store = StateStore::new("hist");
        let v = sta_history(&store, 86_400, "").await;
        assert_eq!(v["stations"].as_array().map(std::vec::Vec::len), Some(0));
        assert_eq!(v["range_s"], 86_400);
        assert!(v["telemetry_error"].as_str().is_some(), "missing backend surfaces as telemetry_error");
    }

    #[test]
    fn goodput_estimate_models_overhead_and_multi_client_contention() {
        let one = estimate_goodput(Some(100_000_000.0), Some(50_000_000.0), Some(90_000_000.0), Some(25.0), Some("5g"), 1);
        crate::assert_f64_eq!(one.available_airtime_pct, 75.0);
        crate::assert_f64_eq!(one.contention_factor, 1.0);
        crate::assert_f64_eq!(one.usable_airtime_pct, 75.0);
        assert!(one.preamble_us > 0.0 && one.backoff_us > 0.0 && one.sifs_us > 0.0);
        assert!(one.protocol_efficiency_downlink.unwrap() < 1.0);
        assert_eq!(one.driver_expected_bps, Some(90_000_000.0));
        let many = estimate_goodput(Some(100_000_000.0), Some(50_000_000.0), Some(90_000_000.0), Some(25.0), Some("5g"), 4);
        assert_eq!(many.active_clients_on_radio, 4);
        assert!((many.effective_competing_clients - 1.75).abs() < 1e-9);
        assert!(many.contention_factor < 1.0 && many.contention_factor > 0.8);
        assert!(many.usable_airtime_pct < one.usable_airtime_pct);
        assert!(many.backoff_slots > one.backoff_slots);
        assert!(many.backoff_slots < 20.0, "backoff should not scale linearly to 60 slots");
        assert!(many.protocol_efficiency_downlink.unwrap() < one.protocol_efficiency_downlink.unwrap());
        assert!(many.estimated_downlink_bps.unwrap() < one.estimated_downlink_bps.unwrap());
        // Low utilization: idle clients are a small contention penalty, not an even split.
        let idle = estimate_goodput(Some(100_000_000.0), None, None, Some(5.0), Some("5g"), 8);
        assert!((idle.effective_competing_clients - 1.35).abs() < 1e-9);
        assert!(idle.usable_airtime_pct > 70.0);
        // High utilization: available airtime dominates.
        let busy = estimate_goodput(Some(100_000_000.0), None, None, Some(90.0), Some("5g"), 8);
        assert!(busy.effective_competing_clients > 7.0);
        assert!(busy.usable_airtime_pct < 10.0);
        let full = estimate_goodput(Some(100_000_000.0), None, None, None, Some("5g"), 1);
        crate::assert_f64_eq!(full.available_airtime_pct, 100.0);
        assert!(full.protocol_efficiency_downlink.unwrap() < 1.0);
        assert!(full.estimated_downlink_bps.unwrap() < 100_000_000.0);
    }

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
    fn counters_become_rates_airtime_pct_packets_and_retries() {
        // Buckets 1s apart. Counter deltas / dt:
        // - airtime: 200ms/s of busy time = 20% (ms/s ÷ 10)
        // - packets: 100/s, retries: 5/s, failed: 1/s
        let rows = vec![
            (1000, "wlan_station_tx_duration".into(), 10_000.0),
            (1000, "wlan_station_rx_duration".into(), 20_000.0),
            (1000, "wlan_station_tx_packets".into(), 1_000.0),
            (1000, "wlan_station_rx_packets".into(), 2_000.0),
            (1000, "wlan_station_tx_retries".into(), 50.0),
            (1000, "wlan_station_tx_failed".into(), 10.0),
            (2000, "wlan_station_tx_duration".into(), 10_200.0),
            (2000, "wlan_station_rx_duration".into(), 20_100.0),
            (2000, "wlan_station_tx_packets".into(), 1_100.0),
            (2000, "wlan_station_rx_packets".into(), 2_050.0),
            (2000, "wlan_station_tx_retries".into(), 55.0),
            (2000, "wlan_station_tx_failed".into(), 11.0),
        ];
        let pts = build_goodput_series(&rows);
        assert_eq!(pts.len(), 2);
        assert_eq!(pts[0].tx_airtime_pct, None, "no delta without a predecessor");
        assert_eq!(pts[1].tx_airtime_pct, Some(20.0));
        assert_eq!(pts[1].rx_airtime_pct, Some(10.0));
        assert_eq!(pts[1].tx_pps, Some(100.0));
        assert_eq!(pts[1].rx_pps, Some(50.0));
        assert_eq!(pts[1].tx_retries_ps, Some(5.0));
        assert_eq!(pts[1].tx_failed_ps, Some(1.0));
    }

    #[test]
    fn counter_reset_yields_no_rate_instead_of_a_spike() {
        let rows = vec![
            (1000, "wlan_station_tx_packets".into(), 5_000.0),
            (2000, "wlan_station_tx_packets".into(), 3.0), // rebooted
        ];
        let pts = build_goodput_series(&rows);
        assert_eq!(pts[1].tx_pps, None, "reset must not chart a negative/insane rate");
    }

    #[test]
    fn airtime_series_normalizes_pre_percent_raw_samples() {
        // Old agents emitted 0..255 ticks; avg() over a window mixing raw
        // and percent samples exceeded 100 (the 101.1 legend). >100 is
        // rescaled x100/255, <=100 is left alone, negatives clamp.
        let v = normalize_airtime_points(vec![
            TimePoint { t_ms: 1000, value: 101.1 },
            TimePoint { t_ms: 2000, value: 255.0 },
            TimePoint { t_ms: 3000, value: 87.5 },
            TimePoint { t_ms: 4000, value: -3.0 },
        ]);
        assert!((v[0].value - 101.1 * 100.0 / 255.0).abs() < 1e-9);
        assert!((v[1].value - 100.0).abs() < 1e-9);
        crate::assert_f64_eq!(v[2].value, 87.5);
        crate::assert_f64_eq!(v[3].value, 0.0);
        let max = v.iter().map(|p| p.value).fold(0.0, f64::max);
        assert!(max <= 100.0, "axis can no longer stretch past 100: {max}");
    }

    #[test]
    fn bandwidth_time_series_computes_per_minute_rates() {
        let rows = r#"{"t_ms":60000,"host":"ap1","station":"aa","metric":"wlan_station_rx_bytes","v":1000}
{"t_ms":60000,"host":"ap1","station":"aa","metric":"wlan_station_tx_bytes","v":500}
{"t_ms":120000,"host":"ap1","station":"aa","metric":"wlan_station_rx_bytes","v":2000}
{"t_ms":120000,"host":"ap1","station":"aa","metric":"wlan_station_tx_bytes","v":1000}
{"t_ms":120000,"host":"ap2","station":"bb","metric":"wlan_station_rx_bytes","v":500}"#;
        let parsed = parse_bandwidth_series_rows(rows).unwrap();
        let series = build_bandwidth_series(&parsed);
        assert_eq!(series.len(), 1);
        assert_eq!(series[0].t_ms, 120_000);
        // 1000 bytes/min rx = 133.333 bps; 500 bytes/min tx = 66.666 bps
        assert!((series[0].rx_bps - 133.333).abs() < 0.01);
        assert!((series[0].tx_bps - 66.666).abs() < 0.01);
        assert!((series[0].total_bps - 200.0).abs() < 0.01);
        assert!(bandwidth_series_query(3600).contains("wlan_station_rx_bytes"));
    }

    #[test]
    fn bandwidth_totals_from_counter_deltas() {
        let rows = r#"{"host":"ap1","metric":"wlan_station_rx_bytes","first_v":1000,"last_v":4000,"dt":1}
{"host":"ap1","metric":"wlan_station_tx_bytes","first_v":500,"last_v":1500,"dt":1}
{"host":"ap2","metric":"wlan_station_rx_bytes","first_v":0,"last_v":1000,"dt":2}"#;
        let parsed = parse_bandwidth_rows(rows).unwrap();
        assert_eq!(parsed.len(), 3);
        let (rx, tx, top) = bandwidth_rates(&parsed);
        // rx: 3000*8/1 + 1000*8/2 = 24000 + 4000 = 28000; tx: 1000*8/1 = 8000
        assert!((rx - 28000.0).abs() < 1e-6);
        assert!((tx - 8000.0).abs() < 1e-6);
        assert_eq!(top[0].ap, "ap1");
        assert!((top[0].value - 32000.0).abs() < 1e-6);
        assert!(bandwidth_query().contains("wlan_station_rx_bytes"));
    }

    #[test]
    fn worst_client_goodput_ranking_uses_estimates() {
        let rows = vec![
            StationEstimateRow { host: "ap1".into(), device: "w5v100".into(), station: "02:00:00:00:00:01".into(), tx_rate: Some(1_200_000_000.0), rx_rate: Some(1_200_000_000.0), expected: Some(1_000_000_000.0), signal: Some(-50.0) },
            StationEstimateRow { host: "ap1".into(), device: "w5v100".into(), station: "02:00:00:00:00:02".into(), tx_rate: Some(24_000_000.0), rx_rate: Some(24_000_000.0), expected: Some(20_000_000.0), signal: Some(-80.0) },
        ];
        let mut air = std::collections::HashMap::new();
        air.insert(("ap1".to_string(), "w5v100".to_string()), 25.0);
        let users = vec![];
        let ranked = rank_worst_clients(&rows, &air, &users);
        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0].mac, "02:00:00:00:00:02");
        assert!(ranked[0].total_goodput_bps < ranked[1].total_goodput_bps);
        assert_eq!(ranked[0].active_clients_on_radio, 2);
    }

    #[test]
    fn dashboard_topk_and_pie_aggregation() {
        let rows = r#"{"host":"ap1","device":"w5v0","channel":36,"freq":5180,"airtime":0.42,"noise":-82}
{"host":"ap1","device":"w2v0","channel":6,"freq":2437,"airtime":0.10,"noise":-90}
{"host":"ap2","device":"w5v0","channel":36,"freq":5180,"airtime":0.15,"noise":-88}"#;
        let metrics = parse_interfaces_rows(rows).unwrap();
        assert_eq!(metrics.len(), 3);
        let top = top_aps_by(&metrics, |m| m.airtime, 10);
        assert_eq!(top[0].ap, "ap1");
        assert!((top[0].value - 0.42).abs() < 1e-9);
        let noisy = top_aps_by(&metrics, |m| m.noise, 10);
        assert_eq!(noisy[0].ap, "ap1");
        let chans = top_channels(&metrics, false, 10);
        assert!(chans.iter().any(|c| c.band == "5g" && c.channel == 36 && c.hosts == 2));
        let series = parse_time_series_rows(r#"{"t_ms":1000,"v":0.5}"#).unwrap();
        crate::assert_f64_eq!(series[0].value, 0.5);
        let mut m = std::collections::HashMap::new();
        m.insert("2g".to_string(), 2); m.insert("5g".to_string(), 3);
        let pie = pie_from_counts(m);
        assert_eq!(pie[0].label, "5g");
        assert_eq!(pie[0].value, 3);
    }

    #[test]
    fn channel_history_parses_noise_and_not_ours_airtime() {
        let noise = r#"{"host":"ap1","freq":2412,"noise":-88,"n":20}
{"host":"ap2","freq":2412,"noise":-91,"n":10}
{"host":"ap1","freq":5180,"noise":-85,"n":8}"#;
        let air = r#"{"host":"ap1","freq":2412,"not_ours":0.12,"n":20}
{"host":"ap1","freq":5180,"not_ours":0.35,"n":8}"#;
        let v = parse_channel_history(noise, air).unwrap();
        let c2 = v.iter().find(|x| x.host == "ap1" && x.band == "2g" && x.channel == 1).unwrap();
        assert_eq!(c2.noise_dbm, Some(-88.0));
        assert!((c2.not_ours_util_pct.unwrap() - 12.0).abs() < 1e-6);
        assert_eq!(c2.noise_samples, 20);
        let c2b = v.iter().find(|x| x.host == "ap2" && x.band == "2g" && x.channel == 1).unwrap();
        assert_eq!(c2b.noise_dbm, Some(-91.0));
        let c5 = v.iter().find(|x| x.host == "ap1" && x.band == "5g" && x.channel == 36).unwrap();
        assert_eq!(c5.noise_dbm, Some(-85.0));
        assert!((c5.not_ours_util_pct.unwrap() - 35.0).abs() < 1e-6);
    }

    #[test]
    fn channel_history_uses_live_active_channel_metrics_not_survey() {
        let (noise, airtime) = channel_history_queries(7);
        assert!(noise.contains("channel_live_5m"));
        assert!(airtime.contains("channel_live_5m"));
        assert!(noise.contains("wlan_active_channel_noise_dbm"));
        assert!(airtime.contains("wlan_active_channel_busy_ms"));
        assert!(!noise.contains("survey"));
        assert!(!airtime.contains("survey"));
    }

    #[test]
    fn airtime_255_normalization_to_percent() {
        crate::assert_f64_eq!(normalize_airtime_pct(255.0), 100.0);
        assert!((normalize_airtime_pct(127.5) - 50.0).abs() < 1e-9);
        crate::assert_f64_eq!(normalize_airtime_pct(12.5), 12.5);
        crate::assert_f64_eq!(normalize_airtime_pct(-5.0), 0.0);
        let rows = parse_interfaces_rows(
            r#"{"host":"ap1","device":"w5v0","channel":36,"freq":5180,"airtime":255,"noise":-90}"#,
        ).unwrap();
        crate::assert_f64_eq!(rows[0].airtime, 100.0);
        let r = parse_radio_series_rows(r#"{"t_ms":60000,"device":"w5v100","v":255}"#).unwrap();
        let series = aggregate_radio_series(r, true);
        crate::assert_f64_eq!(series[0].points[0].value, 100.0);
    }

    #[test]
    fn ap_radio_and_clients_series_parse_and_aggregate_subinterfaces() {
        let r = parse_radio_series_rows(r#"{"t_ms":60000,"device":"w5v100","v":-90}
{"t_ms":60000,"device":"w5v102_1","v":-86}
{"t_ms":60000,"device":"w2v5","v":-92}
{"t_ms":60000,"device":"mon0","v":-95}
{"t_ms":120000,"device":"w5v100","v":-85}"#).unwrap();
        let noise = aggregate_radio_series(r.clone(), false);
        assert_eq!(noise.len(), 2);
        assert!(noise.iter().all(|s| !s.device.contains('v')));
        crate::assert_f64_eq!(noise.iter().find(|x| x.device == "5 GHz radio").unwrap().points[0].value, -88.0);
        let airtime = aggregate_radio_series(r, true);
        crate::assert_f64_eq!(airtime.iter().find(|x| x.device == "5 GHz radio").unwrap().points[0].value, -86.0);
        let c = parse_clients_series_rows(r#"{"t_ms":60000,"device":"w5v100","v":2}
{"t_ms":60000,"device":"w2v5","v":1}
{"t_ms":120000,"device":"w5v100","v":3}"#).unwrap();
        crate::assert_f64_eq!(c[0].value, 3.0);
        crate::assert_f64_eq!(c[1].value, 3.0);
        assert!(ap_radio_series_query("ap1", "wlan_active_channel_noise_dbm", 3600).contains("host = 'ap1'"));
    }

    #[tokio::test]
    async fn ap_detail_includes_radio_inventory_and_live_bsses() {
        let store = StateStore::new("ctl");
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            serde_json::json!({
                "model": "Test AP",
                "radios": [
                    {
                        "phy": "phy00", "band": "2g", "uci_section": "radio0_band0",
                        "driver": "ath12k_wifi7_ahb", "channel_mhz": "2412", "width_mhz": "-"
                    },
                    {
                        "phy": "phy00", "band": "5g", "uci_section": "radio0_band1",
                        "driver": "ath12k_wifi7_ahb", "channel_mhz": "2412", "width_mhz": "-"
                    },
                    {
                        "phy": "phy00", "band": "6g", "uci_section": "radio0_band2",
                        "driver": "ath12k_wifi7_ahb", "channel_mhz": "2412", "width_mhz": "-"
                    }
                ]
            }),
            None,
        );
        for (iface, htmode) in [("w2v5", "HE20"), ("w5v5", "HE80"), ("w6v5", "EHT160")] {
            store.set_local(
                StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: format!("profile:{iface}"),
                },
                serde_json::json!({"ifname": iface, "htmode": htmode}),
                None,
            );
        }
        crate::neighbor::set_ap_bss(
            &store,
            "ap1",
            &[
                crate::neighbor::BssEntry {
                    iface: "w6v5".into(),
                    bssid: "02:00:00:00:00:06".into(),
                    ssid: "six".into(),
                    op_class: 134,
                    channel: 49,
                    ftm_responder: false,
                },
                crate::neighbor::BssEntry {
                    iface: "w5v5".into(),
                    bssid: "02:00:00:00:00:05".into(),
                    ssid: "five".into(),
                    op_class: 128,
                    channel: 36,
                    ftm_responder: false,
                },
                crate::neighbor::BssEntry {
                    iface: "w2v5".into(),
                    bssid: "02:00:00:00:00:02".into(),
                    ssid: "two".into(),
                    op_class: 81,
                    channel: 6,
                    ftm_responder: false,
                },
            ],
        );
        let d = ap_detail(&store, "ap1", now_ms(), 3600).await;
        assert_eq!(d.radios.len(), 3);
        let r2 = d.radios.iter().find(|r| r.band == "2g").unwrap();
        assert_eq!(r2.phy, "phy00");
        assert_eq!(r2.uci_section.as_deref(), Some("radio0_band0"));
        assert_eq!(r2.channel_mhz.as_deref(), Some("2437"));
        assert_eq!(r2.width_mhz.as_deref(), Some("20"));
        let r5 = d.radios.iter().find(|r| r.band == "5g").unwrap();
        assert_eq!(r5.channel_mhz.as_deref(), Some("5180"));
        assert_eq!(r5.width_mhz.as_deref(), Some("80"));
        let r6 = d.radios.iter().find(|r| r.band == "6g").unwrap();
        assert_eq!(r6.uci_section.as_deref(), Some("radio0_band2"));
        assert_eq!(r6.channel_mhz.as_deref(), Some("6195"));
        assert_eq!(r6.width_mhz.as_deref(), Some("160"));
        assert_eq!(d.bsses.len(), 3);
        assert_eq!(d.bsses[0].iface, "w2v5");
        assert_eq!(d.bsses[1].iface, "w5v5");
        assert_eq!(d.bsses[1].bssid, "02:00:00:00:00:05");
        assert_eq!(d.bsses[1].ssid, "five");
        assert_eq!(d.bsses[1].channel, 36);
        assert_eq!(d.bsses[2].iface, "w6v5");
        assert_eq!(d.bsses[2].op_class, 134);
        assert_eq!(d.bsses[2].channel, 49);
    }

    #[tokio::test]
    async fn ap_detail_explains_warning_and_lists_clients() {
        let store = StateStore::new("ctl");
        let now = now_ms();
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() }, serde_json::json!("10.0.0.1"), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "last_contact".into() }, serde_json::json!(now), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() }, serde_json::json!(["controller0","controller1"]), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller0".into() }, serde_json::json!(true), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller1".into() }, serde_json::json!(false), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() }, serde_json::json!({"model":"test","radios":[{"phy":"phy0","band":"2g"}]}), None);
        let mac = "02:00:00:00:00:12";
        store.set_local(StateKey::UserField { client: mac.into(), field: "ap".into() }, serde_json::json!("ap1"), None);
        store.set_local(StateKey::UserField { client: mac.into(), field: "ssid".into() }, serde_json::json!("lab"), None);
        store.set_local(StateKey::UserField { client: mac.into(), field: "band".into() }, serde_json::json!("5g"), None);
        let d = ap_detail(&store, "ap1", now, 3600).await;
        assert!(d.found);
        assert_eq!(d.status, "warning");
        assert!(d.status_reasons.iter().any(|r| r.contains("controller1")));
        assert_eq!(d.clients_count, 1);
        assert_eq!(d.clients[0]["mac"], mac);
        assert_eq!(d.clients[0]["ssid"], "lab");
        assert_eq!(d.bfd.get("controller1"), Some(&false));

        // A stale endpoint must not keep a silent AP online.
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "last_contact".into() }, serde_json::json!(now - crate::ops::AP_DOWN_MS - 1), None);
        let d = ap_detail(&store, "ap1", now, 3600).await;
        assert_eq!(d.status, "offline");
        assert!(d.status_reasons.iter().any(|r| r.contains("has not contacted")), "{:?}", d.status_reasons);
    }

    #[tokio::test]
    async fn dashboard_state_only_has_pies_and_ap_status() {
        let store = StateStore::new("ctl");
        let now = now_ms();
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
            serde_json::json!("10.0.0.1"), None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "last_contact".into() },
            serde_json::json!(now), None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            serde_json::json!({"model":"test","radios":[{"phy":"phy0","band":"2g"}]}), None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ap".into() },
            serde_json::json!("ap1"), None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "band".into() },
            serde_json::json!("5g"), None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ssid".into() },
            serde_json::json!("lab"), None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "identity".into() },
            serde_json::json!({"outer_identity": "anon@example.org", "radius_user": "alice"}), None,
        );
        let d = dashboard(&store, now, 3600).await;
        assert_eq!(d.clients_total, 1);
        assert_eq!(d.clients_2g, 0);
        assert_eq!(d.clients_5g, 1);
        assert!(d.clients_by_band.iter().any(|s| s.label == "5g" && s.value == 1));
        assert!(d.clients_by_ssid.iter().any(|s| s.label == "lab" && s.value == 1));
        assert!(d.ap_status.iter().any(|a| a.name == "ap1" && a.status == "online"));
        assert!(d.ap_status_pie.iter().any(|s| s.label == "online" && s.value == 1));
        assert_eq!(d.users[0]["outer_identity"], "anon@example.org");
        assert_eq!(d.users[0]["user"], "alice");

        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "last_contact".into() },
            serde_json::json!(now - crate::ops::AP_DOWN_MS - 1),
            None,
        );
        let d = dashboard(&store, now, 3600).await;
        assert!(d.ap_status.iter().any(|a| a.name == "ap1" && a.status == "offline"));
        assert_eq!(d.aps_offline, 1);
        assert_eq!(d.aps_online, 0);
    }

    #[test]
    fn associations_by_ssid_series_uses_metric_and_store_mapping() {
        let q = associations_by_ssid_query(3600);
        assert!(q.contains("wlan_station_associated"), "{q}");
        assert!(q.contains("wlan_bss_ssid_info"), "{q}");
        assert!(q.contains("INTERVAL 3600 SECOND"), "{q}");
        let rows = parse_assoc_ssid_rows(
            "{\"t_ms\":60000,\"host\":\"ap1\",\"device\":\"w5v100\",\"n\":2,\"ssid\":\"corp\"}\n\
             {\"t_ms\":60000,\"host\":\"ap1\",\"device\":\"w2v5\",\"n\":1,\"ssid\":\"\"}\n\
             {\"t_ms\":120000,\"host\":\"ap1\",\"device\":\"w5v100\",\"n\":3,\"ssid\":\"corp\"}\n",
        ).unwrap();
        let mut map = std::collections::HashMap::new();
        map.insert(("ap1".to_string(), "w2v5".to_string()), "guest".to_string());
        let series = build_associations_by_ssid(&rows, &map);
        assert_eq!(series.len(), 2);
        let corp = series.iter().find(|s| s.ssid == "corp").unwrap();
        assert_eq!(corp.points.len(), 2);
        crate::assert_f64_eq!(corp.points[0].value, 2.0);
        crate::assert_f64_eq!(corp.points[1].value, 3.0);
        let guest = series.iter().find(|s| s.ssid == "guest").unwrap();
        crate::assert_f64_eq!(guest.points[0].value, 1.0);
    }

    #[test]
    fn queries_escape_mac_and_validate_dashboard_state() {
        assert!(metrics_query("02:00:00:00:00:01", 300, 100).contains("labels['station'] = '02:00:00:00:00:01'"));
        assert!(logs_query("02:00:00:00:00:01", 300, 100).contains("positionCaseInsensitive"));
        assert!(logs_query("02:00:00:00:00:01", 300, 100).contains("attributes['address']"));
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

    #[test]
    fn overview_caps_users_keeping_most_recent_and_total_exact() {
        let store = StateStore::new("cap");
        let now = now_ms();
        // OVERVIEW_USER_CAP + 5 clients, oldest first; the freshest must survive.
        for i in 0..(OVERVIEW_USER_CAP + 5) {
            let mac = format!("02:00:00:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
            // Distinct recency, but all inside the 15-min active window so
            // build_users keeps every row.
            let ts = now - ((OVERVIEW_USER_CAP + 5 - i) as u64) * 500;
            let key = |field: &str| StateKey::UserField { client: mac.clone(), field: field.into() };
            for field in ["ap", "last_seen"] {
                store.apply_remote(crate::StateUpdate {
                    key: key(field),
                    value: if field == "last_seen" { serde_json::json!(ts) } else { serde_json::json!("ap1") },
                    version: crate::Version { timestamp_ms: ts, controller_id: "t".into(), seq: 1 },
                    expires_at_ms: None,
                });
            }
        }
        let ov = overview(&store, now);
        assert_eq!(ov.clients_total, OVERVIEW_USER_CAP + 5, "total stays exact");
        assert_eq!(ov.users.len(), OVERVIEW_USER_CAP, "payload is capped");
        // Newest client (highest i, most recent ts) must be in the kept set.
        let newest_mac = format!("02:00:00:00:{:02x}:{:02x}", ((OVERVIEW_USER_CAP + 4) >> 8) & 0xff, (OVERVIEW_USER_CAP + 4) & 0xff);
        assert!(ov.users.iter().any(|u| u["mac"] == newest_mac));
        // And every kept row is at least as fresh as the dropped ones.
        let oldest_kept = ov.users.iter().map(|u| u["last_seen_ms"].as_u64().unwrap()).min().unwrap();
        let dropped_ts = now - ((OVERVIEW_USER_CAP + 5) as u64) * 500; // client i=0, the oldest
        assert!(oldest_kept > dropped_ts);
    }
}

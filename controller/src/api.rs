use crate::{config::ConfigManager, now_ms, StateKey, StateStore};
use std::net::IpAddr;
use std::str::FromStr;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::FromDer;
use x509_parser::parse_x509_certificate;

const MAX_HEADER: usize = 64 * 1024;
const MAX_BODY: usize = 64 * 1024 * 1024;

/// Default TTL for client-session state written via the API, and the
/// default validity of API-issued keys (12 h in seconds).
const DEFAULT_TTL_MS: u64 = 3_600_000;
/// A verified TK younger than this suppresses periodic-poll M1 rotation
/// while the AP-side authorize is still in flight, and protects a live
/// handshake from a delayed association report. 802.11-2020 11.3.5.3 l)/p)
/// and 802.11-2020 12.7.6.4/12.7.6.5: association deletes the old PTKSA and
/// starts the 4-way handshake; the new PTK is installed around M4. Older TKs
/// are stale session state and must not block a fresh handshake.
const FRESH_TK_MS: u64 = 10_000;
const DEFAULT_KEY_EXPIRES_S: u64 = crate::FT_KEY_LIFETIME_S as u64;
/// Dashboard time-series window: default 1 h, clamped to 24 h.
const DEFAULT_DASHBOARD_MINUTES: u64 = 60;
const MAX_DASHBOARD_MINUTES: u64 = 1440;

pub(crate) fn cert_cn(der: &[u8]) -> Option<String> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    let _ = x509_parser::prelude::X509Certificate::from_der(der);
    for attr in cert.subject().iter_common_name() {
        if let Ok(s) = attr.as_str() {
            return Some(s.to_string());
        }
    }
    None
}

#[derive(Debug, Deserialize)]
struct EapolReport {
    src: String,
    dst: String,
    /// `EAPoL` frame body hex (starts at the 802.1X version byte)
    frame: String,
    #[serde(default)]
    iface: Option<String>,
}

/// Lean borrowed body for `/v1/agent/eap`: only the frame and interface are
/// needed, so per-round deserialization does not allocate the unused src/dst
/// MACs or copy the hex frame.
#[derive(Debug, Deserialize)]
struct EapReport<'a> {
    #[serde(borrow)]
    frame: std::borrow::Cow<'a, str>,
    #[serde(default, borrow)]
    iface: Option<std::borrow::Cow<'a, str>>,
}

#[derive(Debug, Deserialize)]
struct UplinkHealthRequest {
    healthy: bool,
}

#[derive(Debug, Deserialize)]
struct BindingRequest {
    mac: String,
    ipv4: Option<String>,
    ipv6: Option<String>,
    ap_ip: Option<String>,
    ttl_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ClientAssocRequest {
    mac: String,
    #[serde(default)]
    vlan: Option<u16>,
    #[serde(default)]
    band: Option<String>,
    #[serde(default)]
    ssid: Option<String>,
    /// BSS netdev the client associated on (keyed-M1 trigger + attribution).
    #[serde(default)]
    iface: Option<String>,
    /// Port-authorized flag as reported by the AP (hostapd `get_clients` /
    /// `sta_authorized` event). Already-authorized keyed clients must not get
    /// a fresh M1 on every poll (that would rekey the live session).
    #[serde(default)]
    authorized: bool,
    /// True on the immediate association event (not on periodic polls): a
    /// new association must discard any previous session's TK/M1 state.
    #[serde(default)]
    new_assoc: bool,
    /// AP monotonic event times, independent of the control-plane flags.
    /// A fast sta-authorized can carry the queued association as well.
    assoc_mono_ms: Option<u64>,
    sent_mono_ms: Option<u64>,
    authorized_mono_ms: Option<u64>,
    boot_id: Option<String>,
    /// Client selected an 802.11r FT AKM in its association RSN IE.
    #[serde(default)]
    ft: Option<bool>,
    /// Hostapd `WPA_KEY_MGMT`_* bitmask for the client's selected AKM.
    #[serde(default)]
    akm: Option<u32>,
    /// Matched private-PSK name reported by hostapd (WPA2-PSK/SAE).
    #[serde(default)]
    psk_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthFrameReport {
    mac: String,
    iface: String,
    frame: String,
}

#[derive(Debug, Deserialize)]
struct DisconnectReport {
    mac: String,
    #[serde(default)]
    iface: Option<String>,
    #[serde(default)]
    reason: u32,
}

#[derive(Debug, Deserialize)]
struct ClientActionRequest {
    mac: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KeyedBssReport {
    ifname: String,
    mac: String,
}

#[derive(Debug, Deserialize)]
struct BssReport {
    ifname: String,
    mac: String,
}

#[derive(Debug, Deserialize)]
struct KeyedTkReport {
    mac: String,
    iface: String,
    tk: String,
    #[serde(default)]
    aa: Option<String>,
    #[serde(default)]
    suite: Option<String>,
    /// Client used 802.11r FT for this reassociation.
    #[serde(default)]
    ft: bool,
}

#[derive(Debug, Deserialize)]
struct XxKeyReport {
    mac: String,
    iface: String,
    xxkey: String,
}


#[derive(Debug, Deserialize)]
struct BssInventoryReport {
    #[allow(dead_code)]
    ifname: String,
    bssid: String,
    #[serde(default)]
    ssid: String,
    #[serde(default)]
    op_class: u32,
    #[serde(default)]
    channel: u32,
    #[serde(default)]
    ftm_responder: bool,
}

#[derive(Debug, Deserialize)]
struct BeaconReportRequest {
    #[allow(dead_code)]
    ifname: String,
    client: String,
    #[serde(default)]
    reports: Vec<BeaconReportEntry>,
}

#[derive(Debug, Deserialize)]
struct BeaconReportEntry {
    bssid: String,
    rcpi: u32,
    #[serde(default)]
    #[allow(dead_code)]
    rsni: u32,
}

#[derive(Debug, Deserialize)]
struct RangeReportRequest {
    #[allow(dead_code)]
    iface: String,
    client: String,
    #[serde(default)]
    ranges: Vec<RangeReportEntry>,
    #[serde(default)]
    #[allow(dead_code)]
    report_mode: u32,
}

#[derive(Debug, Deserialize)]
struct RangeReportEntry {
    bssid: String,
    distance_mm: u32,
    #[serde(default)]
    error_mm: u32,
    #[serde(default)]
    method: String,
}

#[derive(Debug, Deserialize)]
struct BearingReportRequest {
    #[allow(dead_code)]
    iface: String,
    client: String,
    #[serde(default)]
    bearings: Vec<BearingReportEntry>,
}

#[derive(Debug, Deserialize)]
struct BearingReportEntry {
    bssid: String,
    phase_mdeg: i32,
    sigma_mdeg: u32,
    frequency_mhz: u32,
    #[serde(default)]
    method: String,
}

#[derive(Debug, Deserialize)]
struct BfdReportRequest {
    peer: String,
    up: bool,
}

#[derive(Debug, Deserialize)]
struct PmkRequest {
    client: String,
    pmkid: String,
}

#[derive(Debug, Deserialize)]
struct GetRequest {
    key: StateKey,
    at_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct SetRequest {
    key: StateKey,
    value: serde_json::Value,
    ttl_ms: Option<u64>,
}

fn response_bytes(status: &str, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 128);
    out.extend_from_slice(
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            bytes.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(bytes);
    out
}

fn response(status: &str, body: &serde_json::Value) -> Vec<u8> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    response_bytes(status, &bytes)
}

fn error_response(status: &str, msg: impl Into<String>) -> Vec<u8> {
    response(status, &serde_json::json!({"error": msg.into()}))
}

fn text_response(status: &str, content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
        body.len()
    ).into_bytes()
}

/// Schematic SVG of the fix's floor: walls, AP placements, and the position
/// with its certainty circle. Pure geometry, no scripts — safe to inline.
fn locate_map_svg(store: &StateStore, fix: &crate::locate::Fix, at: u64) -> Option<String> {
    let fps = crate::rf::load_floorplans(store, at);
    let fp = fps.iter().find(|f| f.floor == fix.floor)?;
    let w = 800.0_f64;
    let h = 600.0_f64;
    let pad = 20.0;
    let scale = ((w - 2.0 * pad) / fp.width_m).min((h - 2.0 * pad) / fp.height_m);
    let tx = |x: f64| pad + x * scale;
    let ty = |y: f64| pad + y * scale;
    let mut svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {h}\" width=\"{w}\" height=\"{h}\">\
<rect width=\"{w}\" height=\"{h}\" fill=\"#f5f7fa\"/>"
    );
    for wall in &fp.walls {
        svg.push_str(&format!(
            "<line x1=\"{:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\" stroke=\"#8494a8\" stroke-width=\"3\"/>",
            tx(wall.start.x), ty(wall.start.y), tx(wall.end.x), ty(wall.end.y)
        ));
    }
    for p in &fp.ap_placements {
        svg.push_str(&format!(
            "<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"6\" fill=\"#0b6bcb\"/>\
<text x=\"{:.1}\" y=\"{:.1}\" font-size=\"11\" fill=\"#334e68\" font-family=\"sans-serif\">{}</text>",
            tx(p.x), ty(p.y), tx(p.x) + 8.0, ty(p.y) - 6.0, xml_escape(&p.ap)
        ));
    }
    let r = (fix.radius_m * scale).max(6.0);
    svg.push_str(&format!(
        "<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"{:.1}\" fill=\"#c6282822\" stroke=\"#c62828\" stroke-width=\"2\" stroke-dasharray=\"6,4\"/>\
<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"5\" fill=\"#c62828\"/>\
<text x=\"{:.1}\" y=\"{:.1}\" font-size=\"12\" fill=\"#102a43\" font-family=\"sans-serif\">client ±{:.1} m</text>\
</svg>",
        tx(fix.x), ty(fix.y), r,
        tx(fix.x), ty(fix.y),
        tx(fix.x) + 10.0, ty(fix.y) - r - 6.0,
        fix.radius_m
    ));
    Some(svg)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn btm_report_count(v: &serde_json::Value) -> usize {
    v.get("neighbor_reports")
        .and_then(|n| n.as_array())
        .map_or(0, Vec::len)
}

fn cmp_btm_rcpi(a: Option<u32>, b: Option<u32>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(ra), Some(rb)) => rb.cmp(&ra),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

/// One BTM action per client: keep the entry with the richest candidate list
/// (or, for legacy single-candidate entries, the longer neighbor report).
fn dedupe_btm(list: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut best: std::collections::HashMap<String, serde_json::Value> = std::collections::HashMap::new();
    for v in list {
        let Some(mac) = v.get("mac").and_then(|m| m.as_str()) else { continue };
        match best.get(mac) {
            Some(prev) => {
                let prev_count = btm_report_count(prev);
                let this_count = btm_report_count(v);
                let prev_report = prev.get("neighbor_report").and_then(|n| n.as_str()).unwrap_or("");
                let this_report = v.get("neighbor_report").and_then(|n| n.as_str()).unwrap_or("");
                if this_count > prev_count
                    || (this_count == prev_count && this_report.len() > prev_report.len())
                {
                    best.insert(mac.to_string(), v.clone());
                }
            }
            None => {
                best.insert(mac.to_string(), v.clone());
            }
        }
    }
    let mut out: Vec<serde_json::Value> = best.into_values().collect();
    out.sort_by(|a, b| {
        a.get("mac")
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .cmp(b.get("mac").and_then(|m| m.as_str()).unwrap_or(""))
    });
    out
}

pub(crate) fn normalize_endpoint_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(ip, IpAddr::V4)
            .to_string(),
        IpAddr::V4(_) => ip.to_string(),
    }
}

/// Refresh the AP heartbeat timestamp from any authenticated agent request.
/// Throttled to one state write per second so EAP/DHCP bursts do not queue
/// writes per frame. The timestamp outlives the offline threshold so status
/// and issue reporting can still show how long an AP has been gone.
pub(crate) fn touch_ap_contact(store: &StateStore, cn: &str, now: u64) {
    if cn.is_empty() || cn.starts_with("controller") {
        return;
    }
    let fresh = store
        .ap_field_get(cn, "last_contact", now)
        .and_then(|v| v.as_u64())
        .is_some_and(|last| now.saturating_sub(last) < 1_000);
    if fresh {
        return;
    }
    store.set_local(
        StateKey::UserField {
            client: format!("ap:{cn}"),
            field: "last_contact".into(),
        },
        serde_json::json!(now),
        None,
    );
}

/// Record the AP's last-seen remote endpoint and the controller's local
/// address for that authenticated agent connection. Returns true when either
/// value changed.
pub(crate) fn record_ap_endpoint(
    store: &StateStore,
    cn: &str,
    remote_ip: IpAddr,
    local_ip: Option<IpAddr>,
) -> bool {
    let mut changed = false;
    let remote_s = normalize_endpoint_ip(remote_ip);
    let remote_key = StateKey::UserField {
        client: format!("ap:{cn}"),
        field: "endpoint".into(),
    };
    let prev_remote = store
        .get(&remote_key, now_ms())
        .and_then(|v| v.as_str().map(std::string::ToString::to_string));
    if prev_remote.as_deref() != Some(remote_s.as_str()) {
        store.set_local(remote_key, serde_json::json!(remote_s), None);
        changed = true;
    }
    if let Some(local_ip) = local_ip {
        let local_s = normalize_endpoint_ip(local_ip);
        let local_key = StateKey::UserField {
            client: format!("ap:{cn}"),
            field: format!("local_endpoint:{}", store.controller_id()),
        };
        let prev_local = store
            .get(&local_key, now_ms())
            .and_then(|v| v.as_str().map(std::string::ToString::to_string));
        if prev_local.as_deref() != Some(local_s.as_str()) {
            store.set_local(local_key, serde_json::json!(local_s), None);
            changed = true;
        }
    }
    changed
}

#[derive(PartialEq)]
enum ClientPersistence {
    KeepAlive,
    Close,
}

async fn read_request(
    stream: &mut tokio_rustls::server::TlsStream<TcpStream>,
) -> Result<(String, String, Vec<u8>, ClientPersistence, Vec<(String, String)>), String> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HEADER {
            return Err("header too large".into());
        }
        let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected eof".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let header = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header.split("\r\n");
    let first = lines.next().ok_or("empty request")?;
    let mut parts = first.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_string();
    let path = parts.next().ok_or("missing path")?.to_string();
    let mut content_length = 0usize;
    let mut headers: Vec<(String, String)> = Vec::new();
    // HTTP/1.1 defaults to persistent connections; `Connection: close`
    // (HTTP/1.0 style, sent by the Rust internal clients) keeps the old
    // one-request-then-shutdown behavior.
    let mut persistence = if first.ends_with("HTTP/1.0") {
        ClientPersistence::Close
    } else {
        ClientPersistence::KeepAlive
    };
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().map_err(|_| "bad content-length")?;
            } else if name.eq_ignore_ascii_case("connection") {
                persistence = if value.trim().eq_ignore_ascii_case("close") {
                    ClientPersistence::Close
                } else {
                    ClientPersistence::KeepAlive
                };
            }
        }
    }
    if content_length > MAX_BODY {
        return Err("body too large".into());
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected eof in body".into());
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Ok((method, path, body, persistence, headers))
}

fn record_owner(store: &StateStore, mac: &str, owner: &str, expires: Option<u64>) -> u64 {
    let now = now_ms();
    let same_owner = store.user_field_str_eq(mac, "owner", "", owner, now);
    let stored_epoch = store.user_field_u64(mac, "owner_epoch", "", now);
    let mut epoch = stored_epoch.unwrap_or(0);
    if !same_owner {
        epoch = epoch.saturating_add(1);
        store.set_user_field_state_if_changed_refresh(mac, "owner_epoch", crate::StateValue::U64(epoch), expires);
    } else if stored_epoch.is_none() {
        epoch = 1;
        store.set_user_field_state_if_changed_refresh(mac, "owner_epoch", crate::StateValue::U64(epoch), expires);
    }
    store.set_user_field_str_if_changed_refresh(mac, "owner", owner, expires);
    epoch
}

fn hex_decode(s: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() || clean.len() % 2 != 0 || clean.len() / 2 > max_bytes {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

pub(crate) async fn route(store: &StateStore, method: &str, path: &str, body: &[u8], is_admin: bool, client_cn: Option<&str>, peer_ip: Option<IpAddr>) -> Vec<u8> {
    route_inner(store, method, path, body, is_admin, client_cn, peer_ip, None).await
}

fn handle_agent_binding(
    store: &StateStore,
    req: impl std::borrow::Borrow<BindingRequest>,
    is_admin: bool,
    client_cn: Option<&str>,
    peer_ip: Option<IpAddr>,
    proto: bool,
) -> Vec<u8> {
        let req = req.borrow();
    if client_cn.is_none() {
        return error_response("403 Forbidden", "client certificate CN required");
    }
        let ap_ip_s = if is_admin {
            req.ap_ip.clone().unwrap_or_default()
        } else {
            peer_ip.map(|ip| ip.to_string()).or(req.ap_ip.clone()).unwrap_or_default()
        };
        let ap_ip: Option<IpAddr> = if ap_ip_s.is_empty() && !is_admin && client_cn.is_some() {
            None
        } else {
            match IpAddr::from_str(&ap_ip_s) {
                Ok(ip) => Some(ip),
                Err(_) => return error_response("400 Bad Request", "invalid or missing ap_ip"),
            }
        };
        let ttl = req.ttl_ms.unwrap_or(DEFAULT_TTL_MS);
        let expires = Some(now_ms().saturating_add(ttl));
        let mut stored_ip: Option<IpAddr> = None;
        if let Some(v4) = req.ipv4.as_deref() {
            let Ok(ip) = IpAddr::from_str(v4) else {
                return error_response("400 Bad Request", "invalid ipv4");
            };
            crate::bindings::record_client_addr(
                store, &req.mac, "ipv4", &ip.to_string(), expires,
            );
            crate::users::record_first_addr(store, &req.mac, "first_ipv4", now_ms());
            stored_ip = Some(ip);
        }
        if let Some(v6) = req.ipv6.as_deref() {
            let Ok(ip) = IpAddr::from_str(v6) else {
                return error_response("400 Bad Request", "invalid ipv6");
            };
            crate::bindings::record_client_addr(
                store, &req.mac, "ipv6", &ip.to_string(), expires,
            );
            crate::users::record_first_addr(store, &req.mac, "first_ipv6", now_ms());
            if stored_ip.is_none() {
                stored_ip = Some(ip);
            }
        }
        let Some(ip) = stored_ip else {
            return error_response("400 Bad Request", "ipv4 or ipv6 required");
        };
        // The AP's identity is its certificate CN (e.g. "ap1") —
        // stable across DHCP changes, unlike its current IP. Admin/CLI
        // binding-add supplies the AP's endpoint IP instead, so resolve
        // that to the configured AP name before assigning ownership.
        let ap_ip_s_resp = ap_ip.map(|ip| ip.to_string()).unwrap_or_default();
        let ap_id = if is_admin {
            let mut found = None;
            for ap in store.ap_names() {
                if store
                    .get(
                        &StateKey::UserField {
                            client: format!("ap:{ap}"),
                            field: "endpoint".into(),
                        },
                        now_ms(),
                    )
                    .and_then(|v| v.as_str().map(String::from))
                    .as_deref()
                    == Some(ap_ip_s_resp.as_str())
                {
                    found = Some(ap);
                    break;
                }
            }
            found.unwrap_or(ap_ip_s_resp.clone())
        } else {
            match client_cn {
                Some(cn) => cn.to_string(),
                None => ap_ip_s_resp.clone(),
            }
        };
        store.set_user_field_state_if_changed_refresh(
            &req.mac,
            "ap",
            crate::StateValue::Json(serde_json::Value::String(ap_id.clone())),
            expires,
        );
        store.set_local_if_changed(
            StateKey::UserField { client: req.mac.clone(), field: "last_seen".into() },
            serde_json::json!(now_ms()),
            expires,
        );
        // Deterministic per-client owner: AP's controller pair + source-MAC hash.
        let pair: Option<Vec<String>> = store
            .ap_field_get(&ap_id, "pair", now_ms())
            .and_then(|v| serde_json::from_value(v).ok());
        let owner = pair
            .as_ref()
            .and_then(|p| crate::ha::select_owner(p, &req.mac).ok().map(std::string::ToString::to_string));
        let mut owner_epoch = 0u64;
        if let Some(owner) = &owner {
            owner_epoch = record_owner(store, &req.mac, owner, expires);
        }
        let upstream = if let Some(owner) = &owner {
            let controllers: Vec<String> = store
                .get(
                    &StateKey::UserField { client: "ha".into(), field: "controllers".into() },
                    now_ms(),
                )
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let mut health = std::collections::HashMap::new();
            for id in &controllers {
                if let Some(h) = store
                    .get(
                        &StateKey::UserField {
                            client: format!("controller:{id}"),
                            field: "uplink".into(),
                        },
                        now_ms(),
                    )
                    .and_then(|v| v.as_bool())
                {
                    health.insert(id.clone(), h);
                }
            }
            match crate::ha::choose_upstream_proxy(owner, &controllers, &health) {
                crate::ha::UpstreamDecision::Local => serde_json::json!("local"),
                crate::ha::UpstreamDecision::ForwardVia(c) => {
                    serde_json::json!({"forward_via": c})
                }
                crate::ha::UpstreamDecision::Unavailable => {
                    serde_json::json!("unavailable")
                }
            }
        } else {
            serde_json::Value::Null
        };
        // The binding lives in the user table; the EVPN reconcile loop
        // programs the local Type-2 route when this controller is the
        // current attachment. Report the immediate plan result.
        let programmed = crate::evpn::local_route_present(store, store.controller_id(), &req.mac);
        if proto {
            let upstream_s = match &upstream {
                serde_json::Value::String(v) => v.clone(),
                serde_json::Value::Object(m) => m
                    .get("forward_via")
                    .and_then(|v| v.as_str())
                    .map(|c| format!("forward_via:{c}"))
                    .unwrap_or_default(),
                _ => String::new(),
            };
            let msg = crate::agent_bus_pb::BindingResponse {
                ok: true,
                programmed,
                mac: req.mac.clone(),
                ip: ip.to_string(),
                ap_ip: ap_ip_s_resp,
                owner: owner.clone().unwrap_or_default(),
                owner_epoch,
                upstream: upstream_s,
            };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        response(
            "200 OK",
            &serde_json::json!({
                "ok": true,
                "programmed": programmed,
                "mac": req.mac,
                "ip": ip.to_string(),
                "ap_ip": ap_ip_s_resp,
                "owner": owner,
                "owner_epoch": owner_epoch,
                "upstream": upstream,
            }),
        )
}

fn handle_agent_client(
    store: &StateStore,
    req: &ClientAssocRequest,
    client_cn: Option<&str>,
    proto: bool,
) -> Vec<u8> {
    let Some(cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
        let Ok(client_mac) = crate::ha::parse_mac(&req.mac) else {
            return error_response("400 Bad Request", "invalid mac");
        };
        let assoc_now = now_ms();
        let blacklisted = crate::users::is_client_blacklisted(store, &req.mac, assoc_now);
        if blacklisted && req.new_assoc {
            // Defense in depth: the AP ban list should already reject the
            // association; if a report slips through, make every AP kick
            // the client again on the next desired poll.
            let _ = crate::users::queue_client_action(store, &req.mac, "kick", "blacklist", assoc_now);
        }
        let expires = Some(now_ms().saturating_add(3_600_000));
        // Roam-back detection for BTM steering: a client that returns to
        // the AP we steered it away from ping-pongs — blacklist it from
        // further BTMs for an hour.
        if !store.user_field_str_eq(&req.mac, "ap", "", cn, assoc_now) {
            let prev_ap = store
                .get_hot_user_field("ap", &req.mac, assoc_now)
                .and_then(|v| v.as_str().map(String::from));
            if let Some(last) = store.get_hot_user_field("btm_last", &req.mac, assoc_now) {
                let from = last.get("from").and_then(|v| v.as_str());
                let to = last.get("to").and_then(|v| v.as_str());
                // Same-AP band steering has from == to; it is not a roam-back.
                if from == Some(cn) && to == prev_ap.as_deref() && to != Some(cn) {
                        store.set_local(
                            StateKey::UserField {
                                client: req.mac.clone(),
                                field: "btm_blacklist_until".into(),
                            },
                            serde_json::json!(now_ms() + 3_600_000),
                            Some(now_ms() + 3_600_000),
                        );
                }
            }
        }
        store.set_user_field_str_if_changed_refresh(&req.mac, "ap", cn, expires);
        let profile = req
            .iface
            .as_deref()
            .and_then(|iface| crate::ft::profile_for(store, cn, iface, assoc_now));
        let keyed_bssid = req
            .iface
            .as_deref()
            .and_then(|iface| crate::ptk::keyed_bssid_for(store, cn, iface, assoc_now));
        let profile_policy = profile.as_ref().and_then(|p| p.dynamic_vlan.clone());
        let validated_reported = match (req.vlan, &profile_policy) {
            (Some(v), Some(p)) => {
                if Some(v) == p.static_vlan || (p.dynamic_vlan && p.allowed.contains(&v)) {
                    Some(v)
                } else {
                    p.static_vlan
                }
            }
            (v, _) => v,
        };
        let effective_vlan = crate::users::radius_vlan_for(store, &req.mac, assoc_now)
            .or(validated_reported);
        if let Some(vlan) = effective_vlan {
            store.set_user_field_state_if_changed_refresh(
                &req.mac,
                "vlan",
                crate::StateValue::U64(u64::from(vlan)),
                expires,
            );
        }
        if let Some(band) = req.band.as_deref() {
            store.set_user_field_str_if_changed_refresh(&req.mac, "band", band, expires);
        }
        // Serving channel + width, for the band/Ch/W client display and
        // steering records. Channel/op-class come from the AP's own BSS
        // inventory (same ifname the client associated on); width from
        // the resolved profile htmode. Both optional: a client that
        // associates before the inventory lands keeps the old value.
        if let Some(iface) = req.iface.as_deref().filter(|i| !i.is_empty()) {
            if let Some(b) = crate::neighbor::ap_bss(store, cn, now_ms())
                .into_iter()
                .find(|b| b.iface == iface)
            {
                store.set_user_field_state_if_changed_refresh(
                    &req.mac,
                    "channel",
                    crate::StateValue::U64(u64::from(b.channel)),
                    expires,
                );
            }
            let ht = store.ap_profile_str(cn, iface, "htmode", now_ms());
            if let Some(w) = ht.as_deref().and_then(crate::neighbor::htmode_width_mhz) {
                store.set_user_field_state_if_changed_refresh(
                    &req.mac,
                    "channel_width_mhz",
                    crate::StateValue::U64(u64::from(w)),
                    expires,
                );
            }
        }
        if let Some(ssid) = req.ssid.as_deref() {
            store.set_user_field_str_if_changed_refresh(&req.mac, "ssid", ssid, expires);
        }
        store.set_user_field_state_if_changed_refresh(
            &req.mac,
            "last_seen",
            crate::StateValue::U64(assoc_now),
            expires,
        );
        if req.new_assoc || req.ft.is_some() {
            let ft = req.ft.unwrap_or(false);
            if ft || store.with_hot_user_field("assoc_ft", &req.mac, assoc_now, |_| ()).is_some() {
                store.set_user_field_state_if_changed_refresh(
                    &req.mac,
                    "assoc_ft",
                    crate::StateValue::Bool(ft),
                    expires,
                );
            }
        }
        if req.new_assoc || req.akm.is_some() {
            let akm = u64::from(req.akm.unwrap_or(0));
            if akm != 0 || store.with_hot_user_field("assoc_akm", &req.mac, assoc_now, |_| ()).is_some() {
                store.set_user_field_state_if_changed_refresh(
                    &req.mac,
                    "assoc_akm",
                    crate::StateValue::U64(akm),
                    expires,
                );
            }
        }
        let owner = store
            .ap_field_with(cn, "pair", now_ms(), |v| {
                let crate::StateValue::Json(serde_json::Value::Array(items)) = v else {
                    return None;
                };
                match items.as_slice() {
                    [one] => one.as_str().map(String::from),
                    [_, _] => {
                        let mac = crate::splitmac::parse_mac(&req.mac)?;
                        items[crate::ha::mac_hash_index(&mac)]
                            .as_str()
                            .map(String::from)
                    }
                    _ => None,
                }
            })
            .flatten();
        let owner_epoch = if let Some(owner) = &owner {
            record_owner(store, &req.mac, owner, expires)
        } else {
            0
        };
        if req.new_assoc {
            if let Some(at) = store.user_field_u64(&req.mac, "last_disconnect", "at_ms", assoc_now) {
                if assoc_now.saturating_sub(at) <= 30_000 {
                    crate::users::bump_counter(store, &req.mac, "fast_reconnects");
                }
            }
        }
        // Periodic get_clients snapshots are evidence of liveness only.
        // The AP can cancel the delayed new_assoc control action when
        // the port opens early, but still reports the original event.
        // An association is only accepted with both AP monotonic clocks;
        // without them the anchor would be the controller's now, which
        // silently corrupts the auth-latency timeline.
        let clock = req.assoc_mono_ms.zip(req.sent_mono_ms);
        if !blacklisted
            && (req.new_assoc || req.authorized)
            && clock.is_some()
        {
            crate::users::record_association(store, &req.mac, cn, assoc_now, clock, req.boot_id.as_deref());
        }
        if req.authorized && !blacklisted {
            if let Some(at) = req.authorized_mono_ms.and_then(|t| {
                crate::users::ap_event_time(store, &req.mac, cn, t, assoc_now)
            }) {
                crate::users::record_first_ts(store, &req.mac, "authorized_at_ms", at);
            }
        }
        // Open (unencrypted) raw split-MAC BSS: remember the client's
        // BSSID so the controller dataplane can exchange unprotected
        // 802.11 frames. Hostapd auto-authorizes open BSSes; there is no
        // 4-way handshake or M1.
        let mut is_open_bss = false;
        if let (Some(iface), Some(profile)) = (req.iface.as_deref(), profile.as_ref()) {
            is_open_bss = crate::encryption::is_open(&profile.encryption);
            if is_open_bss {
                if !blacklisted {
                    if let Some(bssid) = keyed_bssid {
                        store.set_user_field_state_if_changed_refresh(
                            &req.mac,
                            "open_bss",
                            crate::StateValue::Json(serde_json::json!({
                                "bssid": crate::splitmac::mac_str(&bssid),
                                "iface": iface,
                                "ap": cn,
                                "at_ms": assoc_now,
                            })),
                            expires,
                        );
                    }
                }
            } else if req.new_assoc || req.authorized {
                store.set_user_field_state_if_changed_refresh(
                    &req.mac,
                    "open_bss",
                    crate::StateValue::Null,
                    None,
                );
            }
        }
        // Controller-handshake BSS: the controller is the authenticator.
        // Association is the trigger to start the 4-way handshake with our
        // own M1 (raw inject for split-MAC, agent relay otherwise).
        let mut m1_sent = false;
        let mut response_frames: Vec<Vec<u8>> = Vec::new();
        if is_open_bss {
            // Open BSS: no 4-way handshake; hostapd authorizes the port.
        } else if blacklisted {
            // The queued kick action deauths the client; don't start a
            // new handshake for a blocked MAC.
        } else if req.authorized {
            // Already port-authorized: keep the live PTK, no new M1.
        } else if let Some(iface) = req.iface.as_deref() {
            // In active/active, the AP posts association to both
            // controllers but raw M2 is L2-hashed to the client's owner.
            // Only the owner generates M1 so the ANonce state lives on
            // the same controller that verifies M2.
            let i_am_owner = owner
                .as_deref().is_none_or(|o| o == store.controller_id());
            if i_am_owner {
            let now = now_ms();
            let bssid = keyed_bssid;
            let is_keyed = bssid.is_some();
            let is_psk = profile
                .as_ref()
                .is_some_and(|p| crate::encryption::is_psk(&p.encryption));
            // If the current handshake already produced a verified TK
            // for this BSS, don't rotate M1 on every 30s poll while the
            // AP-side authorize is still pending.
            let mut fresh_tk = false;
            let mut tk_age_ms = u64::MAX;
            let mut tk_at = 0u64;
            if let Some(bssid) = bssid {
                let bssid_s = crate::splitmac::mac_str(&bssid);
                let tk_state = store.with_hot_user_field("tk", &req.mac, now, |tk| {
                    // A pending M2 (awaiting M4) is an in-progress handshake
                    // for this BSS: do not rotate M1 or invalidate it on a
                    // duplicate association report. Authorization still
                    // requires kck_verified=true (set at M4).
                    let live = tk.get_bool("kck_verified").unwrap_or(false)
                        || tk.get_bool("pending_m4").unwrap_or(false);
                    let aa_ok = tk
                        .get_str("aa")
                        .is_some_and(|a| a.eq_ignore_ascii_case(&bssid_s));
                    (live && aa_ok, tk.get_u64("at_ms").unwrap_or(0))
                });
                if let Some((kck_aa_ok, at)) = tk_state {
                    let m1_at = store
                        .user_field_u64(&req.mac, "eapol:m1", "at_ms", now)
                        .unwrap_or(0);
                    if kck_aa_ok && (m1_at == 0 || at >= m1_at) {
                        fresh_tk = true;
                        tk_age_ms = now.saturating_sub(at);
                        tk_at = at;
                    }
                }
            }
            // A TK verified after the most recent disconnect belongs to the
            // current connection. 802.11-2020 11.3.5.3 l)/p) deletes the old
            // PTKSA on association success and starts a new 4-way handshake;
            // a late/duplicate new_assoc report for an association whose
            // handshake already completed must not delete that fresh PTKSA.
            let last_disconnect_at = store
                .user_field_u64(&req.mac, "last_disconnect", "at_ms", assoc_now)
                .unwrap_or(0);
            let fresh_tk_same_assoc =
                fresh_tk && tk_age_ms < FRESH_TK_MS && tk_at > last_disconnect_at;
            let eap_active = crate::eap_relay::session_active(&client_mac);
            let assoc_ft = req.ft.unwrap_or(false);
            let mut skip_m1 = false;
            if req.new_assoc {
                if is_keyed && is_psk {
                    if fresh_tk_same_assoc {
                        // Delayed/duplicate new_assoc report for a handshake
                        // that already completed: keep the live TK.
                        skip_m1 = true;
                    } else {
                        // Keyed PSK: the client waits for M1. 802.11-2020
                        // 11.3.5.3 l)/p) deletes the old PTKSA and starts a
                        // new 4-way handshake; preserve the PMK (11.3.5.2).
                        crate::ptk::invalidate_client_tk(store, &req.mac);
                        crate::eap_relay::reset_session(&client_mac);
                        crate::users::clear_client_role(store, &req.mac);
                        crate::users::apply_radius_vlan(store, &req.mac, profile_policy.as_ref(), None, assoc_now);
                    }
                } else if is_keyed {
                    // Keyed EAP/SAE: EAPOL-Start normally already started
                    // the exchange. Only clear stale state and send an
                    // identity request if no EAP exchange is in flight and
                    // no just-completed TK exists; otherwise a delayed
                    // new_assoc report would race EAP and wipe the new TK.
                    // FT initial associations run EAP/SAE fresh; non-FT
                    // EAP keeps a same-SSID cached RADIUS PMK so OKC
                    // clients can complete M1/M2 without re-running EAP.
                    if eap_active || fresh_tk_same_assoc {
                        skip_m1 = true;
                    } else if assoc_ft {
                        // 802.11-2020 11.3.5.4/11.3.5.5 j),n): FT skips the
                        // normal PTKSA deletion, but the initial FT 4-way
                        // handshake still replaces the TK; keep the PMK.
                        crate::ptk::invalidate_client_tk(store, &req.mac);
                        crate::eap_relay::reset_session(&client_mac);
                        crate::users::clear_client_role(store, &req.mac);
                        crate::users::apply_radius_vlan(store, &req.mac, profile_policy.as_ref(), None, assoc_now);
                    } else {
                        // Non-FT EAP/SAE: preserve the same-SSID RADIUS PMK
                        // (802.11-2020 11.3.5.3 p) handshake; PMK is not
                        // deleted by association) so OKC can complete M1/M2.
                        let ssid = profile.as_ref().map(|p| p.ssid.clone());
                        crate::ptk::invalidate_client_handshake_keep_pmk(
                            store, &req.mac, ssid.as_deref(),
                        );
                        crate::eap_relay::reset_session(&client_mac);
                        crate::users::clear_client_role(store, &req.mac);
                        crate::users::apply_radius_vlan(store, &req.mac, profile_policy.as_ref(), None, assoc_now);
                    }
                }
            } else if fresh_tk_same_assoc {
                // Periodic poll while the AP-side authorize is pending.
                skip_m1 = true;
            }
            if !skip_m1 {
                let frame = match bssid {
                    Some(known_bssid) => crate::ptk::handle_assoc_keyed_known(
                        store,
                        cn,
                        client_mac,
                        iface,
                        now,
                        known_bssid,
                        &req.mac,
                        profile.as_ref(),
                    ),
                    None => crate::ptk::handle_assoc_keyed(store, cn, &client_mac, iface, now),
                };
                if let Some(f) = frame {
                    if profile.as_ref().is_some_and(|p| crate::ft::is_agent_relayed(p)) {
                        response_frames.push(f);
                    } else {
                        crate::dataplane::send_raw_client_frame(f);
                    }
                    m1_sent = true;
                }
            }
            } else {
                // Still record any M1/assoc-independent state above; the
                // owner controller injects M1 and authorizes the port.
            }
        }
        // Private PSK policy: hostapd names the matched PPSK for
        // AP-authenticated BSSes; controller-side SAE stores the matched
        // name at auth completion; keyed WPA2-PSK is resolved during M2
        // MIC verification. All paths apply role/VLAN like RADIUS.
        let profile_psks = if profile.as_ref().is_some_and(|p| {
            crate::encryption::is_psk(&p.encryption) || crate::encryption::is_sae(&p.encryption)
        }) {
            req.iface
                .as_deref()
                .map(|iface| crate::fleet::private_psks_for_iface(store, cn, iface, assoc_now))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let keyed_sae = profile
            .as_ref()
            .is_some_and(|p| crate::encryption::is_sae(&p.encryption))
            && keyed_bssid.is_some();
        let preserved_psk_name = if req.new_assoc && keyed_sae {
            store
                .get_hot_user_field("psk_name", &req.mac, assoc_now)
                .and_then(|v| v.as_str().map(String::from))
        } else {
            None
        };
        if !profile_psks.is_empty() && req.new_assoc {
            crate::users::clear_client_role(store, &req.mac);
            crate::users::clear_private_psk(store, &req.mac);
            crate::users::apply_radius_vlan(
                store,
                &req.mac,
                profile_policy.as_ref(),
                None,
                assoc_now,
            );
        }
        let apply_psk_name = req.psk_name.as_deref().or(preserved_psk_name.as_deref());
        if let Some(name) = apply_psk_name {
            if let Some(psk) = crate::fleet::private_psk_by_name(&profile_psks, name) {
                let mac_ok = psk
                    .mac
                    .as_ref().is_none_or(|m| m.eq_ignore_ascii_case(&req.mac));
                if mac_ok {
                    crate::users::apply_private_psk(
                        store,
                        cn,
                        req.iface.as_deref(),
                        &req.mac,
                        psk,
                        assoc_now,
                    );
                }
            }
        }
        // 802.11r: every association report recomputes this client's
        // floorplan neighbors and replaces the preprovisioned PMK-R1
        // set on those APs. Controller-handshake BSSes need no RRB peer config.
        if let Some(iface) = req.iface.as_deref() {
            store.set_user_field_str_if_changed_refresh(&req.mac, "iface", iface, expires);
            if !blacklisted {
                if !profile.as_ref().is_some_and(|p| p.controller_handshake) {
                    crate::ft::on_client_assoc(
                        store,
                        cn,
                        iface,
                        &req.mac,
                        req.new_assoc,
                        now_ms(),
                    );
                }
                let has_pmk_state = store.pmksa_count_for_client(&req.mac) != 0
                    || store.pmk_count_for_client(&req.mac) != 0
                    || store.get_hot_user_field("ft_xxkey", &req.mac, assoc_now).is_some()
                    || profile.as_ref().is_some_and(|p| !p.key.is_empty());
                if !profile.as_ref().is_some_and(|p| p.controller_handshake) || has_pmk_state {
                    crate::okc::on_client_assoc(
                        store,
                        cn,
                        iface,
                        &req.mac,
                        req.new_assoc,
                        now_ms(),
                    );
                }
            }
        }
        if proto {
            let msg = crate::agent_bus_pb::ClientResponse {
                ok: true,
                mac: req.mac.clone(),
                owner: owner.clone().unwrap_or_default(),
                owner_epoch,
                m1_sent,
                frames: response_frames,
            };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        let frames_json: Vec<String> = response_frames
            .iter()
            .map(|f| crate::dp_protocol::hex_encode(f))
            .collect();
        response(
            "200 OK",
            &serde_json::json!({
                "ok": true,
                "mac": req.mac,
                "owner": owner,
                "owner_epoch": owner_epoch,
                "m1_sent": m1_sent,
                "frames": frames_json,
            }),
        )
}

fn parse_agent_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(out)
}

fn result_frames_hex(result: &serde_json::Value) -> Vec<Vec<u8>> {
    result
        .get("frames")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().and_then(crate::okc::hex_decode))
                .collect()
        })
        .unwrap_or_default()
}

fn handle_agent_eapol(
    store: &StateStore,
    cn: &str,
    src: [u8; 6],
    dst: [u8; 6],
    frame: impl AsRef<[u8]>,
    iface: Option<&str>,
    proto: bool,
) -> Vec<u8> {
        let frame = frame.as_ref();
        if crate::users::is_client_blacklisted(store, &crate::splitmac::mac_str(&src), now_ms()) {
            if proto {
                let msg = crate::agent_bus_pb::EapolResponse {
                    ok: true,
                    detail: String::new(),
                    authorize: Vec::new(),
                    frames: Vec::new(),
                };
                return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
            }
            return response("200 OK", &serde_json::json!({"ok": true}));
        }
        match crate::ptk::handle_eapol(store, cn, &src, &dst, frame, iface) {
            Ok(result) => {
                if proto {
                    let ok = result.get("ok").and_then(serde_json::Value::as_bool).unwrap_or(false);
                    let detail = result
                        .get("detail")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let authorize = result
                        .get("authorize")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|e| {
                                    let mac = e.get("mac")?.as_str()?.to_string();
                                    let method = e
                                        .get("method")
                                        .and_then(|m| m.as_str())
                                        .unwrap_or("")
                                        .to_string();
                                    Some(crate::agent_bus_pb::AuthorizeAction { mac, method })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let msg = crate::agent_bus_pb::EapolResponse {
                        ok,
                        detail,
                        authorize,
                        frames: result_frames_hex(&result),
                    };
                    return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
                }
                response("200 OK", &result)
            }
            Err(e) => error_response("400 Bad Request", e),
        }
}

async fn handle_agent_eap_raw(
    store: &StateStore,
    cn: &str,
    raw: &[u8],
    iface: Option<&str>,
    proto: bool,
) -> Vec<u8> {
        let Some((ta, ra, typ, eapol)) = crate::eap_relay::parse_eapol_frame_from_80211(raw) else {
            return error_response("400 Bad Request", "not an EAPoL frame");
        };
        if crate::users::is_client_blacklisted(store, &crate::splitmac::mac_str(&ta), now_ms()) {
            if proto {
                let msg = crate::agent_bus_pb::EapResponse { ok: true, frames: Vec::new() };
                return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
            }
            return response_bytes("200 OK", b"{\"ok\":true,\"frames\":[]}");
        }
        let out = match typ {
            0 => {
                if eapol.len() < 4 {
                    return error_response("400 Bad Request", "short EAP packet");
                }
                // The relay exchange is async (per-session Tokio UDP socket):
                // awaiting yields the worker task instead of parking a thread,
                // so a slow upstream never grows the OS thread count.
                crate::eap_relay::submit(
                    store, cn, iface.unwrap_or(""), ta, ra, eapol[4..].to_vec(),
                ).await
            }
            1 => {
                let client = crate::splitmac::mac_str(&ta);
                crate::ptk::invalidate_client_handshake(store, &client);
                crate::users::clear_radius_vlan(store, &client);
                crate::eap_relay::reset_session(&ta);
                let relay = crate::ft::profile_for(store, cn, iface.unwrap_or(""), now_ms())
                    .is_some_and(|p| crate::ft::is_agent_relayed(&p));
                if relay {
                    crate::eap_relay::respond_start_for(
                        &ta,
                        &ra,
                        store.controller_id(),
                        cn,
                        iface.unwrap_or(""),
                    )
                    .into_iter()
                    .collect()
                } else {
                    crate::eap_relay::respond_start(&ta, &ra).into_iter().collect()
                }
            }
            2 => {
                let client = crate::splitmac::mac_str(&ta);
                crate::users::logoff_client(store, &client, now_ms());
                Vec::new()
            }
            _ => return error_response("400 Bad Request", "not an EAP/EAPOL-Start frame"),
        };
        if proto {
            let msg = crate::agent_bus_pb::EapResponse { ok: true, frames: out };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        // Build the JSON response directly; frames are hex so no escaping
        // is needed and no intermediate String/Value map is allocated.
        let mut json = Vec::with_capacity(32 + out.len() * 130);
        json.extend_from_slice(b"{\"ok\":true,\"frames\":[");
        for (i, f) in out.iter().enumerate() {
            if i > 0 {
                json.push(b',');
            }
            json.push(b'"');
            crate::dp_protocol::hex_encode_into(f, &mut json);
            json.push(b'"');
        }
        json.extend_from_slice(b"]}");
        response_bytes("200 OK", &json)
}

fn handle_agent_auth_raw(
    store: &StateStore,
    cn: &str,
    iface: &str,
    mac: [u8; 6],
    raw: impl AsRef<[u8]>,
    proto: bool,
) -> Vec<u8> {
        let raw = raw.as_ref();
        let now = now_ms();
        let Some(bssid) = crate::ptk::keyed_bssid_for(store, cn, iface, now) else {
            return error_response("400 Bad Request", "not a controller-handshake BSS");
        };
        let mut frame_mac = [0u8; 6];
        frame_mac.copy_from_slice(&raw[10..16]);
        if frame_mac != mac {
            return error_response("400 Bad Request", "frame client mismatch");
        }
        let mut frame_bssid = [0u8; 6];
        frame_bssid.copy_from_slice(&raw[4..10]);
        if frame_bssid != bssid {
            return error_response("400 Bad Request", "frame BSSID mismatch");
        }
        let mut frame_addr3 = [0u8; 6];
        frame_addr3.copy_from_slice(&raw[16..22]);
        if frame_addr3 != bssid {
            return error_response("400 Bad Request", "frame BSSID addr3 mismatch");
        }
        let reply = match crate::sae::handle_auth_frame(store, cn, iface, raw) {
            Ok(r) => r,
            Err(e) => return error_response("400 Bad Request", e),
        };
        if let Some(matched) = &reply.matched {
            let mac_s = crate::splitmac::mac_str(&reply.client);
            let profile = crate::ft::profile_for(store, cn, iface, now);
            if let Some(profile) = &profile {
                let xxkey_hex: String =
                    crate::dp_protocol::hex_encode(&matched.pmk);
                store.set_local(
                    StateKey::UserField { client: mac_s.clone(), field: "ft_xxkey".into() },
                    serde_json::json!({
                        "ssid": profile.ssid,
                        "xxkey": xxkey_hex,
                        "ap": cn,
                        "iface": iface.to_string(),
                        "at_ms": now,
                    }),
                    Some(now + crate::FT_KEY_LIFETIME_MS),
                );
                store.set_local(
                    StateKey::Pmk {
                        client: mac_s.clone(),
                        pmkid: profile.ssid.clone(),
                    },
                    serde_json::json!({"pmk": xxkey_hex, "msk": "", "pmkid": ""}),
                    Some(now + crate::FT_KEY_LIFETIME_MS),
                );
                crate::okc::on_pmk_available(store, &mac_s, now);
                if profile.controller_handshake && profile.ft {
                    crate::okc::update_ft_pmksa(store, &mac_s, now);
                }
            }
            if let Some(psk) = &matched.psk {
                crate::users::apply_private_psk(
                    store,
                    cn,
                    Some(iface),
                    &mac_s,
                    psk,
                    now,
                );
            } else {
                let policy = crate::fleet::dynamic_vlan_policy_for_profile(
                    store,
                    cn,
                    iface,
                    now,
                );
                crate::users::clear_client_role(store, &mac_s);
                crate::users::clear_private_psk(store, &mac_s);
                crate::users::apply_radius_vlan(store, &mac_s, policy.as_ref(), None, now);
            }
        }
        if proto {
            let msg = crate::agent_bus_pb::AuthResponse {
                ok: true,
                frame: reply.response_frame,
            };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        let frame_hex = crate::dp_protocol::hex_encode(&reply.response_frame);
        response("200 OK", &serde_json::json!({"ok": true, "frame": frame_hex}))
}

fn desired_profile_to_pb(v: &serde_json::Value) -> crate::agent_bus_pb::DesiredProfile {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let ob = |k: &str| v.get(k).and_then(serde_json::Value::as_bool);
    let oi = |k: &str| v.get(k).and_then(serde_json::Value::as_i64).map(|n| n as i32);
    let arr = |k: &str| v.get(k).and_then(|x| x.as_array());
    crate::agent_bus_pb::DesiredProfile {
        enabled: ob("enabled"),
        ifaces: s("ifaces"),
        ifname: s("ifname"),
        device: s("device"),
        ssid: s("ssid"),
        encryption: s("encryption"),
        key: s("key"),
        country: s("country"),
        tunnel_mode: s("tunnel_mode"),
        vlan: oi("vlan"),
        dynamic_vlan: ob("dynamic_vlan"),
        dynamic_vlans: arr("dynamic_vlans").map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u32)).collect()).unwrap_or_default(),
        controller_handshake: ob("controller_handshake"),
        client_isolation: ob("client_isolation"),
        ft: ob("ft"),
        okc: ob("okc"),
        hidden_ssid: ob("hidden_ssid"),
        owe_transition_ifname: s("owe_transition_ifname"),
        mobility_domain: s("mobility_domain"),
        r0kh_id: s("r0kh_id"),
        ft_iface: s("ft_iface"),
        r0kh: arr("r0kh").map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
        r1kh: arr("r1kh").map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
        htmode: s("htmode"),
        dtim_period: s("dtim_period"),
        ofdma: ob("ofdma"),
        mu_mimo: ob("mu_mimo"),
        airtime_fairness: ob("airtime_fairness"),
        beacon_interval: oi("beacon_interval"),
        private_psks: arr("private_psks").map(|a| a.iter().filter_map(|e| {
            let obj = e.as_object()?;
            let gs = |k: &str| obj.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            Some(crate::agent_bus_pb::DesiredPrivatePsk {
                name: gs("name"),
                mac: gs("mac"),
                key: gs("key"),
                vlan: obj.get("vlan").and_then(serde_json::Value::as_u64).map(|n| n as u32),
                client_role: gs("client_role"),
            })
        }).collect()).unwrap_or_default(),
        band: s("band"),
        ftm_responder: ob("ftm_responder"),
    }
}

fn pb_string_limited(s: &str, max_bytes: usize) -> String {
    let mut end = s.len().min(max_bytes);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn desired_value_to_pb(v: &serde_json::Value) -> crate::agent_bus_pb::DesiredState {
    let ob = |k: &str| v.get(k).and_then(serde_json::Value::as_bool);
    let oi = |k: &str| v.get(k).and_then(serde_json::Value::as_i64).map(|n| n as i32);
    let arr = |k: &str| v.get(k).and_then(|x| x.as_array());
    let obj = |k: &str| v.get(k).and_then(|x| x.as_object());
    let mut out = crate::agent_bus_pb::DesiredState {
        ap_ipsec: ob("ap_ipsec"),
        ap_wireguard: ob("ap_wireguard"),
        min_rate_2g: oi("min_rate_2g"),
        min_rate_5g: oi("min_rate_5g"),
        mtu: oi("mtu"),
        probe_domain: v.get("probe_domain").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        probe_vlans: arr("probe_vlans").map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u32)).collect()).unwrap_or_default(),
        uci: obj("uci").map(|m| m.iter().filter_map(|(k, x)| x.as_str().map(|s| crate::agent_bus_pb::DesiredUciEntry { key: k.clone(), value: s.to_string() })).collect()).unwrap_or_default(),
        profiles: arr("profiles").map(|a| a.iter().map(desired_profile_to_pb).collect()).unwrap_or_default(),
        vlans: obj("vlans").map(|m| m.iter().filter_map(|(k, x)| {
            let o = x.as_object()?;
            Some(crate::agent_bus_pb::DesiredVlanEntry {
                key: k.clone(),
                value: Some(crate::agent_bus_pb::DesiredVlan {
                    tunnel_mode: o.get("tunnel_mode").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                    vni: o.get("vni").and_then(serde_json::Value::as_i64).map(|n| n as i32),
                }),
            })
        }).collect()).unwrap_or_default(),
        controller_uplinks: obj("controller_uplinks").map(|m| m.iter().filter_map(|(k, x)| x.as_bool().map(|b| crate::agent_bus_pb::DesiredBoolEntry { key: k.clone(), value: b })).collect()).unwrap_or_default(),
        mdns_whitelist_active: ob("mdns_whitelist_active"),
        mdns_devices: arr("mdns_devices").map(|a| a.iter().filter_map(|d| {
            let o = d.as_object()?;
            Some(crate::agent_bus_pb::DesiredMdnsDevice {
                mac: o.get("mac").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                services: o.get("services").and_then(|x| x.as_array()).map(|s| s.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
            })
        }).collect()).unwrap_or_default(),
        acl_nft: v.get("acl_nft").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        neighbors: obj("neighbors").map(|m| m.iter().map(|(ifname, x)| {
            let entries = x.as_array().map(|a| a.iter().filter_map(|e| {
                let o = e.as_object()?;
                Some(crate::agent_bus_pb::DesiredNeighbor {
                    bssid: o.get("bssid").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                    ssid: o.get("ssid").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                    neighbor_report: o.get("neighbor_report").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                })
            }).collect()).unwrap_or_default();
            crate::agent_bus_pb::DesiredNeighborList { ifname: ifname.clone(), entries }
        }).collect()).unwrap_or_default(),
        btm: arr("btm").map(|a| a.iter().filter_map(|e| {
            let o = e.as_object()?;
            Some(crate::agent_bus_pb::DesiredBtm {
                mac: o.get("mac").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                target: o.get("target").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                neighbor_report: o.get("neighbor_report").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                neighbor_reports: o.get("neighbor_reports").and_then(|y| y.as_array())
                    .map(|a| a.iter()
                        .filter_map(|x| x.as_str().map(|s| pb_string_limited(s, 255)))
                        .take(crate::neighbor::MAX_BTM_CANDIDATES)
                        .collect())
                    .unwrap_or_default(),
            })
        }).collect()).unwrap_or_default(),
        loc_req: v.get("loc_req").filter(|x| x.is_object()).and_then(|x| {
            let o = x.as_object()?;
            Some(crate::agent_bus_pb::DesiredLocReq {
                mac: o.get("mac").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                seq: o.get("seq").and_then(serde_json::Value::as_u64).unwrap_or(0),
                iface: o.get("iface").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                range_responders: o.get("range_responders").and_then(|y| y.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                    .unwrap_or_default(),
                min_range_responders: o.get("min_range_responders").and_then(serde_json::Value::as_u64).unwrap_or(0) as u32,
                request_ranging: o.get("request_ranging").and_then(serde_json::Value::as_bool).unwrap_or(false),
                request_beacon: o.get("request_beacon").and_then(serde_json::Value::as_bool).unwrap_or(true),
                request_bearing: o.get("request_bearing").and_then(serde_json::Value::as_bool).unwrap_or(false),
            })
        }),
        blacklist: arr("blacklist").map(|a| a.iter().filter_map(|e| {
            let o = e.as_object()?;
            Some(crate::agent_bus_pb::DesiredBlacklist {
                mac: o.get("mac").and_then(|y| y.as_str()).unwrap_or("").to_string(),
            })
        }).collect()).unwrap_or_default(),
        client_actions: arr("client_actions").map(|a| a.iter().filter_map(|e| {
            let o = e.as_object()?;
            Some(crate::agent_bus_pb::DesiredClientAction {
                mac: o.get("mac").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                action: o.get("action").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                seq: o.get("seq").and_then(serde_json::Value::as_u64).unwrap_or(0),
            })
        }).collect()).unwrap_or_default(),
        authorize: arr("authorize").map(|a| a.iter().filter_map(|e| {
            let o = e.as_object()?;
            Some(crate::agent_bus_pb::AuthorizeAction {
                mac: o.get("mac").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                method: o.get("method").and_then(|y| y.as_str()).unwrap_or("").to_string(),
            })
        }).collect()).unwrap_or_default(),
        pmksa: arr("pmksa").map(|a| a.iter().filter_map(|e| {
            let o = e.as_object()?;
            let pmk = o.get("pmk").and_then(|y| y.as_str()).and_then(crate::okc::hex_decode).unwrap_or_default();
            let pmkid = o.get("pmkid").and_then(|y| y.as_str()).and_then(crate::okc::hex_decode).unwrap_or_default();
            Some(crate::agent_bus_pb::PmksaInfo {
                iface: o.get("iface").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                mac: o.get("mac").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                pmk,
                pmkid,
                akmp: o.get("akmp").and_then(serde_json::Value::as_u64).unwrap_or(1) as u32,
                expires_s: o.get("expires_s").and_then(serde_json::Value::as_u64).unwrap_or(DEFAULT_KEY_EXPIRES_S) as u32,
            })
        }).collect()).unwrap_or_default(),
        sounding: arr("sounding").map(|a| a.iter().filter_map(|e| {
            let o = e.as_object()?;
            Some(crate::agent_bus_pb::DesiredSounding {
                ifname: o.get("ifname").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                local_bssid: o.get("local_bssid").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                peer_bssid: o.get("peer_bssid").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                ssid: o.get("ssid").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                key: o.get("key").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                frequency_mhz: o.get("frequency_mhz").and_then(serde_json::Value::as_u64).unwrap_or(0) as u32,
                sta_mac: o.get("sta_mac").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                target_sta_mac: o.get("target_sta_mac").and_then(|y| y.as_str()).unwrap_or("").to_string(),
                band: o.get("band").and_then(|y| y.as_str()).unwrap_or("").to_string(),
            })
        }).collect()).unwrap_or_default(),
    };
    let _ = &mut out;
    out
}

/// Typed protobuf hot-path route used by agents on the bus (`body_format=1`).
/// Unknown paths fall back to the legacy JSON route only when explicitly
/// requested by an old agent; the typed handlers never parse JSON bodies.
#[cfg(test)]
pub(crate) async fn route_proto(
    store: &StateStore,
    method: &str,
    path: &str,
    body: &[u8],
    is_admin: bool,
    client_cn: Option<&str>,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
) -> Vec<u8> {
    route_proto_changed(store, method, path, body, is_admin, client_cn, peer_ip, local_ip).await.0
}

/// Same as [`route_proto`], also returning whether the request changed
/// controller transport state that requires a tunnel reconcile.
pub(crate) async fn route_proto_changed(
    store: &StateStore,
    method: &str,
    path: &str,
    body: &[u8],
    is_admin: bool,
    client_cn: Option<&str>,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
) -> (Vec<u8>, bool) {
    let mut changed = false;
    let out = route_proto_impl(
        store, method, path, body, is_admin, client_cn, peer_ip, local_ip, &mut changed,
    ).await;
    (out, changed)
}

async fn route_proto_impl(
    store: &StateStore,
    method: &str,
    path: &str,
    body: &[u8],
    is_admin: bool,
    client_cn: Option<&str>,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
    changed: &mut bool,
) -> Vec<u8> {
    use prost::Message as _;
    if let Some(cn) = client_cn {
        touch_ap_contact(store, cn, now_ms());
    }
    match (method, path) {
        ("POST", "/v1/agent/eapol") => {
            let Some(cn) = client_cn else {
                return error_response("403 Forbidden", "client certificate CN required");
            };
            let req = match crate::agent_bus_pb::EapolReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let Some(src) = parse_agent_mac(&req.src) else {
                return error_response("400 Bad Request", "bad src mac");
            };
            let Some(dst) = parse_agent_mac(&req.dst) else {
                return error_response("400 Bad Request", "bad dst mac");
            };
            let iface = if req.iface.is_empty() { None } else { Some(req.iface.as_str()) };
            handle_agent_eapol(store, cn, src, dst, req.frame, iface, true)
        }
        ("POST", "/v1/agent/eap") => {
            let Some(cn) = client_cn else {
                return error_response("403 Forbidden", "client certificate CN required");
            };
            let req = match crate::agent_bus_pb::EapReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let iface = if req.iface.is_empty() { None } else { Some(req.iface.as_str()) };
            handle_agent_eap_raw(store, cn, &req.frame, iface, true).await
        }
        ("POST", "/v1/agent/client") => {
            let req = match crate::agent_bus_pb::ClientAssocReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let conv = ClientAssocRequest {
                mac: req.mac,
                vlan: if req.vlan >= 0 { Some(req.vlan as u16) } else { None },
                band: (!req.band.is_empty()).then_some(req.band),
                ssid: (!req.ssid.is_empty()).then_some(req.ssid),
                iface: (!req.iface.is_empty()).then_some(req.iface),
                authorized: req.authorized,
                new_assoc: req.new_assoc,
                assoc_mono_ms: (req.assoc_mono_ms != 0).then_some(req.assoc_mono_ms),
                sent_mono_ms: (req.sent_mono_ms != 0).then_some(req.sent_mono_ms),
                authorized_mono_ms: (req.authorized_mono_ms != 0).then_some(req.authorized_mono_ms),
                boot_id: (!req.boot_id.is_empty()).then_some(req.boot_id),
                ft: if req.new_assoc || req.ft { Some(req.ft) } else { None },
                akm: (req.akm != 0).then_some(req.akm),
                psk_name: (!req.psk_name.is_empty()).then_some(req.psk_name),
            };
            handle_agent_client(store, &conv, client_cn, true)
        }
        ("POST", "/v1/agent/binding") => {
            let req = match crate::agent_bus_pb::BindingReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let conv = BindingRequest {
                mac: req.mac,
                ipv4: (!req.ipv4.is_empty()).then_some(req.ipv4),
                ipv6: (!req.ipv6.is_empty()).then_some(req.ipv6),
                ap_ip: (!req.ap_ip.is_empty()).then_some(req.ap_ip),
                ttl_ms: (req.ttl_ms != 0).then_some(req.ttl_ms),
            };
            handle_agent_binding(store, conv, is_admin, client_cn, peer_ip, true)
        }
        ("POST", "/v1/agent/auth") => {
            let Some(cn) = client_cn else {
                return error_response("403 Forbidden", "client certificate CN required");
            };
            let req = match crate::agent_bus_pb::AuthReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let Ok(mac) = crate::ha::parse_mac(&req.mac) else {
                return error_response("400 Bad Request", "invalid mac");
            };
            if req.frame.len() < 30 {
                return error_response("400 Bad Request", "short auth frame");
            }
            handle_agent_auth_raw(store, cn, &req.iface, mac, req.frame, true)
        }
        ("POST", "/v1/agent/pmksa/get") => {
            let req = match crate::agent_bus_pb::PmksaGetRequest::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_pmksa_get(store, req.mac, req.iface, client_cn, true)
        }
        ("POST", "/v1/agent/tk") => {
            let req = match crate::agent_bus_pb::TkReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let conv = KeyedTkReport {
                mac: req.mac,
                iface: req.iface,
                tk: crate::dp_protocol::hex_encode(&req.tk),
                aa: (!req.aa.is_empty()).then_some(req.aa),
                suite: (!req.suite.is_empty()).then_some(req.suite),
                ft: req.ft,
            };
            handle_agent_tk(store, conv, client_cn, true)
        }
        ("POST", "/v1/agent/xxkey") => {
            let req = match crate::agent_bus_pb::XxkeyReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let conv = XxKeyReport {
                mac: req.mac,
                iface: req.iface,
                xxkey: crate::dp_protocol::hex_encode(&req.xxkey),
            };
            handle_agent_xxkey(store, conv, client_cn, true)
        }
        ("POST", "/v1/agent/disconnect") => {
            let req = match crate::agent_bus_pb::DisconnectReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let conv = DisconnectReport {
                mac: req.mac,
                iface: (!req.iface.is_empty()).then_some(req.iface),
                reason: req.reason,
            };
            handle_agent_disconnect(store, conv, client_cn, true)
        }
        ("POST", "/v1/agent/bfd") => {
            let req = match crate::agent_bus_pb::BfdReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_bfd(store, BfdReportRequest { peer: req.peer, up: req.up }, client_cn, true)
        }
        ("POST", "/v1/agent/beacon-report") => {
            let req = match crate::agent_bus_pb::BeaconReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let conv = BeaconReportRequest {
                ifname: req.iface,
                client: req.client,
                reports: req.reports.into_iter().map(|r| BeaconReportEntry {
                    bssid: r.bssid,
                    rcpi: r.rcpi,
                    rsni: r.rsni,
                }).collect(),
            };
            handle_agent_beacon(store, conv, client_cn, true)
        }
        ("POST", "/v1/agent/range-report") => {
            let req = match crate::agent_bus_pb::RangeReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let conv = RangeReportRequest {
                iface: req.iface,
                client: req.client,
                ranges: req.ranges.into_iter().map(|r| RangeReportEntry {
                    bssid: r.bssid,
                    distance_mm: r.distance_mm,
                    error_mm: r.error_mm,
                    method: r.method,
                }).collect(),
                report_mode: req.report_mode,
            };
            handle_agent_range(store, conv, client_cn, true)
        }
        ("POST", "/v1/agent/bearing-report") => {
            let req = match crate::agent_bus_pb::BearingReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let conv = BearingReportRequest {
                iface: req.iface,
                client: req.client,
                bearings: req.bearings.into_iter().map(|r| BearingReportEntry {
                    bssid: r.bssid,
                    phase_mdeg: r.phase_mdeg,
                    sigma_mdeg: r.sigma_mdeg,
                    frequency_mhz: r.frequency_mhz,
                    method: r.method,
                }).collect(),
            };
            handle_agent_bearing(store, conv, client_cn, true)
        }
        ("POST", "/v1/agent/keyed") => {
            let req = match crate::agent_bus_pb::KeyedBssList::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let conv = req.entries.into_iter().map(|e| KeyedBssReport {
                ifname: e.ifname,
                mac: e.mac,
            }).collect();
            handle_agent_keyed(store, conv, client_cn, true)
        }
        ("POST", "/v1/agent/bss") => {
            let req = match crate::agent_bus_pb::BssList::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let conv = req.entries.into_iter().map(|e| BssReport {
                ifname: e.ifname,
                mac: e.mac,
            }).collect();
            handle_agent_bss(store, conv, client_cn, true)
        }
        ("POST", "/v1/agent/bss-inventory") => {
            let req = match crate::agent_bus_pb::BssInventoryList::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let conv = req.entries.into_iter().map(|e| BssInventoryReport {
                ifname: e.ifname,
                bssid: e.bssid,
                ssid: e.ssid,
                op_class: e.op_class,
                channel: e.channel,
                ftm_responder: e.ftm_responder,
            }).collect();
            handle_agent_bss_inventory(store, conv, client_cn, true)
        }
        ("POST", "/v1/agent/fingerprint") => {
            let req = match crate::agent_bus_pb::FingerprintReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let events = req.events.into_iter().map(|ev| FingerprintInput {
                kind: FingerprintKind::parse(&ev.r#type),
                vlan: ev.vlan as u16,
                observed_mono_ms: ev.observed_mono_ms,
                frame: ev.frame,
            });
            process_fingerprint_events(store, events, client_cn, true)
        }
        ("POST", "/v1/agent/ops") => {
            let Some(cn) = client_cn else {
                return error_response("403 Forbidden", "client certificate CN required");
            };
            let req = match crate::agent_bus_pb::OpsReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            match crate::ops::handle_agent_ops_pb(store, cn, &req) {
                Ok(()) => {
                    let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: 0, m1_sent: false };
                    response_bytes("200 OK", &prost::Message::encode_to_vec(&msg))
                }
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("POST", "/v1/agent/ap-info") => {
            let req = match crate::agent_bus_pb::ApInfoReport::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let mut value = serde_json::Map::new();
            value.insert("model".into(), serde_json::json!(req.model));
            value.insert("board".into(), serde_json::json!(req.board));
            value.insert("target".into(), serde_json::json!(req.target));
            value.insert("arch".into(), serde_json::json!(req.arch));
            value.insert("mem_kb".into(), serde_json::json!(req.mem_kb));
            let radios: Vec<serde_json::Value> = req.radios.into_iter().map(|r| {
                let ifaces: Vec<serde_json::Value> = r.ifaces.into_iter().map(|i| serde_json::json!({
                    "iface": i.iface,
                    "ssid": i.ssid,
                    "encryption": i.encryption,
                    "disabled": i.disabled,
                })).collect();
                serde_json::json!({
                    "phy": r.phy,
                    "driver": r.driver,
                    "device": r.device,
                    "uci_section": r.uci_section,
                    "band": r.band,
                    "channel_mhz": r.channel_mhz,
                    "width_mhz": r.width_mhz,
                    "ifaces": ifaces,
                })
            }).collect();
            value.insert("radios".into(), serde_json::Value::Array(radios));
            value.insert("floor".into(), serde_json::Value::Null);
            value.insert("position".into(), serde_json::Value::Null);
            value.insert("floorplan_assigned".into(), serde_json::json!(req.floorplan_assigned));
            handle_agent_ap_info(store, serde_json::Value::Object(value), client_cn, true)
        }
        ("GET", "/v1/agent/desired") => {
            let Some(cn) = client_cn else {
                return error_response("403 Forbidden", "client certificate CN required");
            };
            let json = build_desired_state(store, cn);
            let value: serde_json::Value = serde_json::from_slice(&json).unwrap_or(serde_json::Value::Null);
            let msg = desired_value_to_pb(&value);
            response_bytes("200 OK", &prost::Message::encode_to_vec(&msg))
        }
        ("POST", "/v1/state/set") => {
            let req = match crate::agent_bus_pb::StateSetRequest::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let Some(cn) = client_cn else {
                return error_response("403 Forbidden", "client certificate CN required");
            };
            if !req.client.starts_with("ap:") || req.field.is_empty() || req.field.len() > 64 {
                return error_response("400 Bad Request", "invalid state key");
            }
            if !is_admin
                && (req.client != format!("ap:{cn}") || req.field != "pstore")
            {
                return error_response("403 Forbidden", "state key not owned by AP");
            }
            let expires = (req.ttl_ms > 0).then(|| now_ms().saturating_add(req.ttl_ms));
            store.set_local(
                StateKey::UserField { client: req.client, field: req.field },
                serde_json::Value::String(req.value),
                expires,
            );
            let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: 0, m1_sent: false };
            response_bytes("200 OK", &prost::Message::encode_to_vec(&msg))
        }
        ("POST", "/v1/agent/transport") => {
            let Some(cn) = client_cn else {
                return error_response("403 Forbidden", "client certificate CN required");
            };
            let req = match crate::agent_bus_pb::TransportRequest::decode(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let Some(local) = local_ip else {
                return error_response("503 Service Unavailable", "transport unavailable");
            };
            match crate::ap_transport::exchange_pb(store, cn, &req, local) {
                Ok((resp, updated)) => {
                    *changed = updated;
                    response_bytes("200 OK", &prost::Message::encode_to_vec(&resp))
                }
                Err(e) => {
                    eprintln!("agent transport: {e}");
                    error_response("403 Forbidden", "transport unavailable")
                }
            }
        }
        _ => error_response("404 Not Found", "unknown protobuf route"),
    }
}

#[derive(Debug, Deserialize)]
struct PmksaGetReq {
    mac: String,
    iface: String,
}

fn handle_agent_disconnect(store: &StateStore, req: impl std::borrow::Borrow<DisconnectReport>, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
        let req = req.borrow();
    let Some(cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
        if crate::ha::parse_mac(&req.mac).is_err() {
            return error_response("400 Bad Request", "invalid mac");
        }
        let now = now_ms();
        let ttl = Some(now.saturating_add(crate::DAY_MS));
        let prev = store.get(
            &StateKey::UserField { client: req.mac.clone(), field: "last_disconnect".into() },
            now,
        );
        let prev_at = prev.as_ref().and_then(|v| v.get("at_ms")).and_then(serde_json::Value::as_u64);
        let recent = prev_at.is_some_and(|at| now.saturating_sub(at) <= 3_000);
        let prev_reason = prev
            .as_ref()
            .and_then(|v| v.get("reason"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as u32;
        let reason = if recent && req.reason == 0 { prev_reason } else { req.reason };
        store.set_local(
            StateKey::UserField { client: req.mac.clone(), field: "last_disconnect".into() },
            serde_json::json!({
                "at_ms": now,
                "reason": reason,
                "iface": req.iface,
                "ap": cn,
            }),
            ttl,
        );
        if !recent {
            crate::users::client_disconnected(store, &req.mac, now);
            crate::users::bump_counter(store, &req.mac, "disconnect_count");
        }
        eprintln!(
            "disconnect {} on {}/{}: reason={}",
            req.mac,
            cn,
            req.iface.as_deref().unwrap_or("-"),
            reason
        );
        if proto {
            let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: 0, m1_sent: false };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        response("200 OK", &serde_json::json!({"ok": true}))
}

fn handle_agent_bss(store: &StateStore, req: Vec<BssReport>, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
    let Some(cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
        let mut map = serde_json::Map::new();
        for b in req {
            if b.ifname.is_empty() || b.ifname.len() > 32
                || b.ifname.chars().any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            {
                continue;
            }
            let Ok(mac) = crate::ha::parse_mac(&b.mac) else {
                continue;
            };
            map.insert(b.ifname, serde_json::json!(crate::splitmac::mac_str(&mac)));
        }
        let count = map.len();
        let now = now_ms();
        store.set_local(
            StateKey::UserField { client: format!("ap:{cn}"), field: "bss_map".into() },
            serde_json::Value::Object(map),
            Some(now + crate::DAY_MS),
        );
        crate::ft::recompute_for_ap(store, cn, now);
        crate::okc::recompute_for_ap(store, cn, now);
        if proto {
            let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: count as u32, m1_sent: false };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        response("200 OK", &serde_json::json!({"ok": true, "bss": count}))
}

fn handle_agent_bss_inventory(store: &StateStore, req: Vec<BssInventoryReport>, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
    let Some(cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
        let mut entries = Vec::with_capacity(req.len());
        for b in req {
            if b.ifname.is_empty() || b.ifname.len() > 32
                || b.ifname.chars().any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            {
                continue;
            }
            let Ok(mac) = crate::ha::parse_mac(&b.bssid) else {
                continue;
            };
            if b.ssid.len() > 32 || b.ssid.chars().any(char::is_control) {
                continue;
            }
            entries.push(crate::neighbor::BssEntry {
                iface: b.ifname,
                bssid: crate::splitmac::mac_str(&mac),
                ssid: b.ssid,
                op_class: b.op_class.min(u32::from(u8::MAX)),
                channel: b.channel.min(u32::from(u8::MAX)),
                ftm_responder: b.ftm_responder,
            });
        }
        let count = entries.len();
        crate::neighbor::set_ap_bss(store, cn, &entries);
        if proto {
            let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: count as u32, m1_sent: false };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        response("200 OK", &serde_json::json!({"ok": true, "bss": count}))
}

fn handle_agent_beacon(store: &StateStore, req: impl std::borrow::Borrow<BeaconReportRequest>, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
        let req = req.borrow();
    let Some(_cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
        let Ok(client) = crate::ha::parse_mac(&req.client) else {
            return error_response("400 Bad Request", "invalid client mac");
        };
        let client_s = crate::splitmac::mac_str(&client);
        let mut obs = Vec::new();
        for r in &req.reports {
            let Ok(bssid) = crate::ha::parse_mac(&r.bssid) else { continue };
            // RCPI 1..220 valid; 0 = not available
            if r.rcpi == 0 || r.rcpi > 220 {
                continue;
            }
            obs.push(crate::locate::Observation {
                bssid: crate::splitmac::mac_str(&bssid),
                rcpi: r.rcpi,
            });
        }
        let n = obs.len();
        crate::locate::record_observations(store, &client_s, &obs);
        if proto {
            let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: n as u32, m1_sent: false };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        response("200 OK", &serde_json::json!({"ok": true, "obs": n}))
}

fn handle_agent_range(store: &StateStore, req: impl std::borrow::Borrow<RangeReportRequest>, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
    let req = req.borrow();
    let Some(_cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
    let Ok(client) = crate::ha::parse_mac(&req.client) else {
        return error_response("400 Bad Request", "invalid client mac");
    };
    let client_s = crate::splitmac::mac_str(&client);
    let mut obs = Vec::new();
    for r in &req.ranges {
        let Ok(bssid) = crate::ha::parse_mac(&r.bssid) else { continue };
        let Some(method) = crate::locate::normalize_range_method(&r.method) else { continue };
        if r.distance_mm == 0 || r.distance_mm > 4_096_000 {
            continue;
        }
        obs.push(crate::locate::RangeObservation {
            bssid: crate::splitmac::mac_str(&bssid),
            distance_m: f64::from(r.distance_mm) / 1000.0,
            error_m: f64::from(r.error_mm) / 1000.0,
            method,
        });
    }
    let n = obs.len();
    crate::locate::record_range_observations(store, &client_s, &obs);
    if proto {
        let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: n as u32, m1_sent: false };
        return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
    }
    response("200 OK", &serde_json::json!({"ok": true, "ranges": n}))
}

fn handle_agent_bearing(store: &StateStore, req: impl std::borrow::Borrow<BearingReportRequest>, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
    let req = req.borrow();
    let Some(_cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
    let Ok(client) = crate::ha::parse_mac(&req.client) else {
        return error_response("400 Bad Request", "invalid client mac");
    };
    let client_s = crate::splitmac::mac_str(&client);
    let mut obs = Vec::new();
    for b in &req.bearings {
        let Ok(bssid) = crate::ha::parse_mac(&b.bssid) else { continue };
        let Some(method) = crate::locate::normalize_bearing_method(&b.method) else { continue };
        if b.frequency_mhz < 2400 || b.frequency_mhz > 7125 {
            continue;
        }
        let phase_deg = f64::from(b.phase_mdeg) / 1000.0;
        let sigma_deg = f64::from(b.sigma_mdeg) / 1000.0;
        if !(phase_deg.is_finite() && sigma_deg.is_finite() && sigma_deg > 0.0) {
            continue;
        }
        obs.push(crate::locate::BearingObservation {
            bssid: crate::splitmac::mac_str(&bssid),
            phase_deg,
            sigma_deg,
            frequency_mhz: f64::from(b.frequency_mhz),
            method,
        });
    }
    let n = obs.len();
    crate::locate::record_bearing_observations(store, &client_s, &obs);
    if proto {
        let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: n as u32, m1_sent: false };
        return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
    }
    response("200 OK", &serde_json::json!({"ok": true, "bearings": n}))
}

fn handle_agent_tk(store: &StateStore, req: impl std::borrow::Borrow<KeyedTkReport>, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
        let req = req.borrow();
    let Some(cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
        let Ok(mac) = crate::ha::parse_mac(&req.mac) else {
            return error_response("400 Bad Request", "invalid mac");
        };
        let now = now_ms();
        let mac_s = crate::splitmac::mac_str(&mac);
        if crate::users::is_client_blacklisted(store, &mac_s, now) {
            if proto {
                let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: "blacklisted".into(), count: 0, m1_sent: false };
                return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
            }
            return response("200 OK", &serde_json::json!({"ok": true, "ignored": "blacklisted"}));
        }
        let Some(bssid) = crate::ptk::keyed_bssid_for(store, cn, &req.iface, now) else {
            return error_response("400 Bad Request", "not a controller-handshake BSS");
        };
        let tk_bytes = match crate::okc::hex_decode(&req.tk) {
            Some(v) if v.len() == 16 => v,
            _ => return error_response("400 Bad Request", "invalid tk"),
        };
        let mut tk = [0u8; 16];
        tk.copy_from_slice(&tk_bytes);
        if let Some(aa) = req.aa.as_deref() {
            let aa_bytes = crate::ha::parse_mac(aa).ok().or_else(|| {
                crate::okc::hex_decode(aa).and_then(|v| {
                    if v.len() == 6 {
                        let mut m = [0u8; 6];
                        m.copy_from_slice(&v);
                        Some(m)
                    } else {
                        None
                    }
                })
            });
            match aa_bytes {
                Some(m) if m == bssid => {}
                Some(_) => return error_response("400 Bad Request", "aa mismatch"),
                None => return error_response("400 Bad Request", "invalid aa"),
            }
        }
        let suite = match req.suite.as_deref() {
            Some("gcmp") => "gcmp",
            _ => "ccmp",
        };
        let ssid = crate::ptk::find_ap_profile(store, cn, Some(&req.iface), now)
            .map(|(s, _, _)| s)
            .unwrap_or_default();
        let bssid_s = crate::splitmac::mac_str(&bssid);
        crate::ptk::store_tk(store, &mac_s, &bssid_s, &ssid, true, &tk, &[0u8; 16], suite);
        if req.ft {
            crate::users::record_auth(store, &mac_s, cn, "11r", now);
            eprintln!("authorize {} on {}/{}: method=11r", mac_s, cn, req.iface);
        }
        if proto {
            let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: 0, m1_sent: false };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        response("200 OK", &serde_json::json!({"ok": true}))
}

fn handle_agent_xxkey(store: &StateStore, req: impl std::borrow::Borrow<XxKeyReport>, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
        let req = req.borrow();
    let Some(cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
        let Ok(mac) = crate::ha::parse_mac(&req.mac) else {
            return error_response("400 Bad Request", "invalid mac");
        };
        let now = now_ms();
        let mac_s = crate::splitmac::mac_str(&mac);
        if crate::users::is_client_blacklisted(store, &mac_s, now) {
            if proto {
                let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: "blacklisted".into(), count: 0, m1_sent: false };
                return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
            }
            return response("200 OK", &serde_json::json!({"ok": true, "ignored": "blacklisted"}));
        }
        let Some(profile) = crate::ft::profile_for(store, cn, &req.iface, now) else {
            return error_response("400 Bad Request", "unknown profile/iface");
        };
        let is_sae = crate::encryption::is_sae(&profile.encryption);
        let is_owe = crate::encryption::is_owe(&profile.encryption);
        if !(is_sae || is_owe || (profile.controller_handshake && profile.ft)) {
            return error_response("400 Bad Request", "not an SAE/OWE/FT BSS");
        }
        let Some(xxkey) = crate::okc::hex_decode(&req.xxkey) else {
            return error_response("400 Bad Request", "invalid xxkey");
        };
        if xxkey.len() != 32 {
            return error_response("400 Bad Request", "invalid xxkey length");
        }
        let xxkey_hex: String = crate::dp_protocol::hex_encode(&xxkey);
        store.set_local(
            StateKey::UserField { client: mac_s.clone(), field: "ft_xxkey".into() },
            serde_json::json!({
                "ssid": profile.ssid,
                "xxkey": xxkey_hex,
                "ap": cn,
                "iface": req.iface,
                "at_ms": now,
            }),
            Some(now + crate::FT_KEY_LIFETIME_MS),
        );
        if is_sae || is_owe {
            // SAE PMK / OWE PMK (group 19) is the XXKey itself; store it
            // as the client's PMK so the normal PTK path (and FT PMK-R0
            // for SAE) works.
            store.set_local(
                StateKey::Pmk {
                    client: mac_s.clone(),
                    pmkid: profile.ssid.clone(),
                },
                serde_json::json!({"pmk": xxkey_hex, "msk": "", "pmkid": ""}),
                Some(now + crate::FT_KEY_LIFETIME_MS),
            );
            crate::okc::on_pmk_available(store, &mac_s, now);
        }
        if profile.controller_handshake && profile.ft {
            crate::okc::update_ft_pmksa(store, &mac_s, now);
        }
        let mut m1_sent = false;
        if profile.controller_handshake {
            if let Some(f) = crate::ptk::handle_assoc_keyed(
                store, cn, &mac, &req.iface, now,
            ) {
                crate::dataplane::send_raw_client_frame(f);
                m1_sent = true;
            }
        }
        if proto {
            let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: 0, m1_sent };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        response("200 OK", &serde_json::json!({"ok": true, "m1_sent": m1_sent}))
}

fn handle_agent_keyed(store: &StateStore, req: Vec<KeyedBssReport>, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
    let Some(cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
        let mut map = serde_json::Map::new();
        for b in req {
            if crate::ha::parse_mac(&b.mac).is_err() {
                continue;
            }
            map.insert(b.ifname, serde_json::json!(b.mac));
        }
        let keyed_len = map.len();
        store.set_local(
            StateKey::UserField { client: format!("ap:{cn}"), field: "keyed_bss".into() },
            serde_json::Value::Object(map),
            Some(now_ms().saturating_add(crate::DAY_MS)),
        );
        if proto {
            let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: keyed_len as u32, m1_sent: false };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        response("200 OK", &serde_json::json!({"ok": true, "keyed": keyed_len}))
}

fn handle_agent_bfd(store: &StateStore, req: impl std::borrow::Borrow<BfdReportRequest>, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
        let req = req.borrow();
    let Some(cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
        let peer = match IpAddr::from_str(&req.peer) {
            Ok(ip) => normalize_endpoint_ip(ip),
            Err(_) => return error_response("400 Bad Request", "invalid peer"),
        };
        let now = now_ms();
        let ap = format!("ap:{cn}");
        let endpoint_for = |cid: &str| {
            store
                .get(
                    &StateKey::UserField {
                        client: ap.clone(),
                        field: format!("local_endpoint:{cid}"),
                    },
                    now,
                )
                .and_then(|v| v.as_str().map(std::string::ToString::to_string))
                .or_else(|| {
                    if cid == store.controller_id() {
                        store
                            .get(
                                &StateKey::UserField {
                                    client: ap.clone(),
                                    field: "local_endpoint".into(),
                                },
                                now,
                            )
                            .and_then(|v| v.as_str().map(std::string::ToString::to_string))
                    } else {
                        None
                    }
                })
        };
        let self_endpoint = endpoint_for(store.controller_id());
        let target = if let Some(local) = self_endpoint {
            if local == peer {
                Some(store.controller_id().to_string())
            } else {
                let controllers: Vec<String> = store
                    .get(
                        &StateKey::UserField {
                            client: "ha".into(),
                            field: "controllers".into(),
                        },
                        now,
                    )
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                controllers
                    .into_iter()
                    .find(|cid| endpoint_for(cid).as_deref() == Some(peer.as_str()))
            }
        } else {
            Some(store.controller_id().to_string())
        };
        let Some(target) = target else {
            if proto {
                let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: "1".into(), count: 0, m1_sent: false };
                return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
            }
            return response("200 OK", &serde_json::json!({"ok": true, "ignored": true}));
        };
        store.set_local(
            StateKey::UserField {
                client: ap,
                field: format!("bfd:{target}"),
            },
            serde_json::json!(req.up),
            Some(now.saturating_add(3_600_000)),
        );
        if proto {
            let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: 0, m1_sent: false };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        response("200 OK", &serde_json::json!({"ok": true}))
}

fn handle_agent_pmksa_get(store: &StateStore, mac: String, iface: String, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
    let Some(cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
    let req = PmksaGetReq { mac, iface };
        if crate::ha::parse_mac(&req.mac).is_err() {
            return error_response("400 Bad Request", "invalid mac");
        }
        let now = now_ms();
        let pmksa = crate::okc::pmksa_for_target(store, cn, &req.iface, &req.mac, now);
        if proto {
            let mut msg = crate::agent_bus_pb::PmksaGetResponse { ok: true, found: false, pmksa: None };
            if let Some(v) = pmksa {
                let pmk = v.get("pmk").and_then(|x| x.as_str()).and_then(crate::okc::hex_decode).unwrap_or_default();
                let pmkid = v.get("pmkid").and_then(|x| x.as_str()).and_then(crate::okc::hex_decode).unwrap_or_default();
                if pmk.len() == 32 && pmkid.len() == 16 {
                    msg.found = true;
                    msg.pmksa = Some(crate::agent_bus_pb::PmksaInfo {
                        iface: v.get("iface").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        mac: v.get("mac").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        pmk,
                        pmkid,
                        akmp: v.get("akmp").and_then(serde_json::Value::as_u64).unwrap_or(1) as u32,
                        expires_s: v.get("expires_s").and_then(serde_json::Value::as_u64).unwrap_or(DEFAULT_KEY_EXPIRES_S) as u32,
                    });
                }
            }
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        response(
            "200 OK",
            &serde_json::json!({"ok": true, "pmksa": pmksa}),
        )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FingerprintKind {
    Dhcpv4,
    Dhcpv6,
    Rs,
    Ra,
    Arp,
    Nd,
    Mdns,
    Other,
}

impl FingerprintKind {
    fn parse(kind: &str) -> Self {
        match kind {
            "dhcpv4" => Self::Dhcpv4,
            "dhcpv6" => Self::Dhcpv6,
            "rs" => Self::Rs,
            "ra" => Self::Ra,
            "arp" => Self::Arp,
            "nd" => Self::Nd,
            "mdns" => Self::Mdns,
            _ => Self::Other,
        }
    }
}

struct FingerprintInput {
    kind: FingerprintKind,
    vlan: u16,
    observed_mono_ms: Option<u64>,
    frame: Vec<u8>,
}

struct ObservedClock {
    mac: String,
    ap_ok: bool,
    mono_ms: Option<u64>,
    assoc_at: Option<u64>,
}

fn observed_event_time(
    store: &StateStore,
    cn: &str,
    mac: &str,
    observed_mono_ms: Option<u64>,
    at: u64,
    cache: &mut Option<ObservedClock>,
) -> Option<u64> {
    if cache.as_ref().is_none_or(|c| c.mac != mac) {
        let ap_ok = store.user_field_str_eq(mac, "ap", "", cn, at);
        let assoc_at = store.user_field_u64(mac, "assoc_at", "", at);
        let (mono_ms, clock_matches) = if ap_ok {
            let clock = store.with_hot_user_field("assoc_clock", mac, at, |v| {
                (
                    v.get_str("ap") == Some(cn),
                    v.get_u64("mono_ms"),
                    v.get_u64("at_ms"),
                )
            });
            match (clock, assoc_at) {
                (Some((ap_matches, mono, clock_at)), Some(a)) => {
                    (mono, ap_matches && clock_at == Some(a))
                }
                _ => (None, false),
            }
        } else {
            (None, false)
        };
        *cache = Some(ObservedClock {
            mac: mac.to_string(),
            ap_ok: ap_ok && clock_matches,
            mono_ms,
            assoc_at,
        });
    }
    let c = cache.as_ref()?;
    if !c.ap_ok {
        return None;
    }
    let observed = observed_mono_ms?;
    let elapsed = observed.checked_sub(c.mono_ms?)?;
    let time = c.assoc_at?.checked_add(elapsed)?;
    (elapsed <= crate::users::CONNECT_WINDOW_MS && time <= at.saturating_add(1000))
        .then_some(time)
}

fn handle_agent_fingerprint(store: &StateStore, events: Vec<serde_json::Value>, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
    let parsed: Vec<FingerprintInput> = events
        .into_iter()
        .filter_map(|ev| {
            let kind = FingerprintKind::parse(ev.get("type").and_then(serde_json::Value::as_str).unwrap_or(""));
            let vlan = ev.get("vlan").and_then(serde_json::Value::as_u64).unwrap_or(0) as u16;
            let observed_mono_ms = ev.get("observed_mono_ms").and_then(serde_json::Value::as_u64);
            let frame = ev.get("frame").and_then(serde_json::Value::as_str).and_then(|h| hex_decode(h, 4096))?;
            Some(FingerprintInput { kind, vlan, observed_mono_ms, frame })
        })
        .collect();
    process_fingerprint_events(store, parsed, client_cn, proto)
}

fn process_fingerprint_events<I: IntoIterator<Item = FingerprintInput>>(
    store: &StateStore,
    events: I,
    client_cn: Option<&str>,
    proto: bool,
) -> Vec<u8> {
    let Some(cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
    let at = now_ms();
    let mut area: Option<Option<String>> = None;
    let mut accepted = 0usize;
    let mut observed_cache: Option<ObservedClock> = None;
    let mut recorded_mac: Option<([u8; 6], String)> = None;
    let mut dhcp_timings = crate::users::DhcpTimingBatch::new();
    let mut batch = store.batch();
    for ev in events.into_iter().take(64) {
        let frame = &ev.frame;
        let vlan = ev.vlan;
        match ev.kind {
            FingerprintKind::Dhcpv4 => {
                let Some(msg) = crate::ha::parse_dhcpv4(frame) else { continue };
                if recorded_mac.as_ref().is_none_or(|(m, _)| *m != msg.client_mac) {
                    let mac_s = crate::splitmac::mac_str(&msg.client_mac);
                    crate::fingerprint::record_mac_staged_with_str(&mut batch, msg.client_mac, &mac_s);
                    recorded_mac = Some((msg.client_mac, mac_s));
                }
                let Some((_, mac)) = recorded_mac.as_ref() else { continue };
                let mac = mac.as_str();
                let valid = crate::proxy_io::valid_dhcpv4_timing_frame(frame, &msg);
                if let Some(t) = observed_event_time(store, cn, mac, ev.observed_mono_ms, at, &mut observed_cache).filter(|_| valid) {
                    dhcp_timings.record_dhcpv4(store, &batch, mac, msg.client_mac, vlan, &msg, t);
                }
                if msg.op == 1 {
                    crate::fingerprint::record_dhcpv4_staged(&mut batch, mac, &msg);
                } else if msg.op == 2 && msg.msg_type == Some(5) && msg.yiaddr != [0; 4] {
                    let ip = std::net::Ipv4Addr::from(msg.yiaddr);
                    crate::bindings::record_client_addr_staged(
                        &mut batch, mac, "ipv4", &ip.to_string(), Some(at.saturating_add(3_600_000)),
                    );
                }
                accepted += 1;
            }
            FingerprintKind::Dhcpv6 => {
                let Some(msg) = crate::ha::parse_dhcpv6(frame) else { continue };
                let Some(cid) = msg.client_id.as_ref() else { continue };
                let Some(macb) = crate::ha::dhcpv6_client_mac(cid) else { continue };
                if recorded_mac.as_ref().is_none_or(|(m, _)| *m != macb) {
                    let mac_s = crate::splitmac::mac_str(&macb);
                    crate::fingerprint::record_mac_staged_with_str(&mut batch, macb, &mac_s);
                    recorded_mac = Some((macb, mac_s));
                }
                let Some((_, mac)) = recorded_mac.as_ref() else { continue };
                let mac = mac.as_str();
                let valid = crate::proxy_io::valid_dhcpv6_timing_frame(frame, &msg, macb);
                if let Some(t) = observed_event_time(store, cn, mac, ev.observed_mono_ms, at, &mut observed_cache).filter(|_| valid) {
                    dhcp_timings.record_dhcpv6(store, &batch, mac, macb, vlan, &msg, t);
                }
                if matches!(msg.msg_type, 1 | 3 | 4 | 5 | 6 | 11) {
                    crate::fingerprint::record_dhcpv6_staged(&mut batch, mac, &msg);
                }
                accepted += 1;
            }
            FingerprintKind::Rs | FingerprintKind::Ra => {
                let reply = ev.kind == FingerprintKind::Ra;
                if frame.len() < 14 + 40 + 8 {
                    continue;
                }
                let addr = if reply { &frame[..6] } else { &frame[6..12] };
                let Ok(addr) = addr.try_into() else { continue };
                if !crate::proxy_io::valid_nd_timing_frame(frame, reply, addr) {
                    continue;
                }
                let mac = crate::splitmac::mac_str(&addr);
                if let Some(t) = observed_event_time(store, cn, &mac, ev.observed_mono_ms, at, &mut observed_cache) {
                    crate::users::record_local_nd(store, &mac, vlan, t, reply);
                    accepted += 1;
                }
            }
            FingerprintKind::Arp | FingerprintKind::Nd => {
                let macb = if ev.kind == FingerprintKind::Arp {
                    crate::proxy_io::valid_arp_sender_frame(frame)
                } else {
                    crate::proxy_io::valid_client_nd_timing_frame(frame)
                };
                let Some(macb) = macb else { continue };
                let mac = crate::splitmac::mac_str(&macb);
                if let Some(t) = observed_event_time(store, cn, &mac, ev.observed_mono_ms, at, &mut observed_cache) {
                    crate::users::record_first_ts(
                        store, &mac,
                        if ev.kind == FingerprintKind::Arp { "first_arp_at" } else { "first_nd_at" },
                        t,
                    );
                    accepted += 1;
                }
            }
            FingerprintKind::Mdns => {
                if frame.len() < 14 { continue; }
                let mut macb = [0u8; 6];
                macb.copy_from_slice(&frame[6..12]);
                let mac = crate::splitmac::mac_str(&macb);
                if recorded_mac.as_ref().is_none_or(|(m, _)| *m != macb) {
                    crate::fingerprint::record_mac(store, macb);
                    recorded_mac = Some((macb, mac.clone()));
                }
                let area_value = area.get_or_insert_with(|| {
                    let ap_client = format!("ap:{cn}");
                    store
                        .with_hot_user_field("fleet", &ap_client, at, |v| {
                            v.get_str("area").map(String::from)
                        })
                        .flatten()
                });
                crate::fingerprint::record_mdns(store, &mac, frame);
                crate::mdns::record_frame(store, vlan, frame, Some(cn), area_value.as_deref(), at);
                accepted += 1;
            }
            FingerprintKind::Other => {}
        }
    }
    dhcp_timings.flush(&mut batch);
    let _ = batch.commit();
    if proto {
        let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: accepted as u32, m1_sent: false };
        return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
    }
    response("200 OK", &serde_json::json!({"ok": true, "accepted": accepted}))
}
fn handle_agent_ap_info(store: &StateStore, value: serde_json::Value, client_cn: Option<&str>, proto: bool) -> Vec<u8> {
    let Some(cn) = client_cn else {
        return error_response("403 Forbidden", "client certificate CN required");
    };
        if !value.is_object() || !value.get("radios").is_some_and(serde_json::Value::is_array) {
            return error_response("400 Bad Request", "ap_info must contain radios[]");
        }
        let key = StateKey::UserField { client: format!("ap:{cn}"), field: "ap_info".into() };
        let at = now_ms();
        if store.get(&key, at).as_ref() != Some(&value) {
            store.set_local(key, value, None);
            if let Some(text) = store.get(
                &StateKey::UserField { client: "fleet".into(), field: "active".into() },
                at,
            ).and_then(|v| v.as_str().map(String::from)) {
                if let Ok(fleet) = crate::fleet::parse_kdl(&text) {
                    if let Err(e) = crate::fleet::apply_fleet(&fleet, store) {
                        eprintln!("ap_info fleet apply failed: {e}");
                    }
                }
            }
        }
        if proto {
            let msg = crate::agent_bus_pb::GenericResponse { ok: true, ignored: String::new(), count: 0, m1_sent: false };
            return response_bytes("200 OK", &prost::Message::encode_to_vec(&msg));
        }
        response("200 OK", &serde_json::json!({"ok": true}))
}

fn sanitize_desired_profile(v: &mut serde_json::Value) {
    let Some(obj) = v.as_object_mut() else { return };
    // AP RADIUS is gone: never let persisted profile state leak the removed
    // AP-facing RADIUS/DAS fields into desired state or protobuf.
    for field in [
        "radius_server", "radius_secret",
        "auth_server", "auth_port", "auth_secret",
        "acct_server", "acct_port", "acct_secret",
        "dae_client", "dae_port", "dae_secret",
    ] {
        obj.remove(field);
    }
    if !obj
        .get("controller_handshake")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        return;
    }
    let enc = obj
        .get("encryption")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    if crate::encryption::is_psk(&enc) || crate::encryption::is_sae(&enc) {
        // Controller-handshake PSK/SAE profiles are split-MAC: the controller
        // owns all key material and the AP agent/hostapd must never receive
        // keys or private PSK entries.
        obj.insert("key".into(), serde_json::json!(""));
        obj.remove("private_psks");
    }
}

fn build_desired_state(store: &StateStore, cn: &str) -> Vec<u8> {
        let client = format!("ap:{cn}");
        let at = now_ms();
        let blacklist_entries = crate::users::blacklist_entries(store, at);
        let blacklisted: std::collections::HashSet<String> = blacklist_entries
            .iter()
            .map(|e| e.mac.clone())
            .collect();
        let client_ap: std::collections::HashMap<String, String> = store
            .client_field_snapshot("ap", at)
            .into_iter()
            .filter_map(|u| {
                let StateKey::UserField { client, .. } = &u.key else {
                    return None;
                };
                u.value
                    .as_str()
                    .map(|ap| (client.to_ascii_lowercase(), ap.to_string()))
            })
            .collect();
        let client_actions: Vec<serde_json::Value> = crate::users::pending_client_actions(store, at)
            .into_iter()
            .filter(|a| {
                a.get("mac")
                    .and_then(|m| m.as_str())
                    .is_some_and(|mac| {
                        client_ap
                            .get(&mac.to_ascii_lowercase())
                            .is_some_and(|ap| ap == cn)
                    })
            })
            .collect();
        let blacklist: Vec<serde_json::Value> = blacklist_entries
            .iter()
            .map(|e| serde_json::json!({"mac": e.mac}))
            .collect();
        let mut profiles: Vec<serde_json::Value> = Vec::new();
        let mut ap_info = serde_json::Value::Null;
        let mut all_vlans: std::collections::HashMap<String, serde_json::Value> = std::collections::HashMap::new();
        let mut controller_ips: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let mut controller_health: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
        for (vid, field, value) in store.control_prefix_entries("vlan:", at) {
            if field == "config" {
                if let Some(vid) = vid.strip_prefix("vlan:") {
                    all_vlans.insert(vid.to_string(), value);
                }
            }
        }
        for (client_name, field, value) in store.control_prefix_entries("controller:", at) {
            let Some(cid) = client_name.strip_prefix("controller:") else { continue };
            if field == "local_ip" {
                if let Some(ip) = value.as_str() {
                    controller_ips.insert(cid.to_string(), ip.to_string());
                }
            } else if field == "uplink" {
                if let Some(h) = value.as_bool() {
                    controller_health.insert(cid.to_string(), h);
                }
            }
        }
        for (field, mut v) in store.ap_user_fields(cn, "profile:", at) {
            if let Some(iface) = field.strip_prefix("profile:") {
                // Per-interface resolved profile (from fleet.toml)
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("ifaces".into(), serde_json::json!(iface));
                }
                crate::ft::apply_profile_peers(store, cn, &mut v, at);
                sanitize_desired_profile(&mut v);
                profiles.push(v);
            }
        }
        // Per-BSS FTM/NGP responder enablement follows the phy capability the
        // agent reported in its BSS inventory. The agent applies the UCI
        // ftm_responder option only on capable BSSes, so mt76 APs stay quiet.
        let ftm_ifaces: std::collections::HashSet<String> = crate::neighbor::ap_bss(store, cn, at)
            .into_iter()
            .filter(|b| b.ftm_responder)
            .map(|b| b.iface)
            .collect();
        for p in &mut profiles {
            if let Some(o) = p.as_object_mut() {
                let enabled = o.get("ifname").and_then(|v| v.as_str())
                    .is_some_and(|iface| ftm_ifaces.contains(iface));
                o.insert("ftm_responder".into(), serde_json::json!(enabled));
            }
        }
        if let Some(v) = store.get(
            &StateKey::UserField { client: client.clone(), field: "ap_info".into() },
            at,
        ) {
            ap_info = v;
        }
        let assigned = !profiles.is_empty();
        let ap_fleet = store.get(
            &StateKey::UserField { client: client.clone(), field: "fleet".into() },
            at,
        ).unwrap_or(serde_json::Value::Null);
        let controller_pair = store
            .get(
                &StateKey::UserField { client: client.clone(), field: "pair".into() },
                at,
            )
            .unwrap_or(serde_json::Value::Null);
        // Clients associated to this AP with a KCK-verified TK: the agent
        // authorizes these on its controller-handshake BSSes (MAC→BSS mapping
        // is agent-side). Clients on other APs must not leak into this
        // AP's template.
        let authorize: Vec<serde_json::Value> = store
            .client_field_snapshot("tk", at)
            .into_iter()
            .filter_map(|u| {
                let StateKey::UserField { client, .. } = &u.key else {
                    return None;
                };
                if client_ap.get(&client.to_ascii_lowercase()).map(String::as_str) != Some(cn) {
                    return None;
                }
                if blacklisted.contains(&client.to_ascii_lowercase()) {
                    return None;
                }
                if !u.value.get("kck_verified").and_then(serde_json::Value::as_bool).unwrap_or(false) {
                    return None;
                }
                // A TK older than the latest M1 belongs to a previous
                // handshake: don't authorize the AP port for it.
                let tk_at = u.value.get("at_ms").and_then(serde_json::Value::as_u64).unwrap_or(0);
                let m1_at = crate::ptk::m1_at_ms(store, client, at);
                if m1_at > 0 && tk_at < m1_at {
                    return None;
                }
                let method = store
                    .get(
                        &StateKey::UserField { client: client.clone(), field: "auth_method".into() },
                        at,
                    )
                    .and_then(|v| v.as_str().map(String::from))
                    .unwrap_or_else(|| "unknown".into());
                Some(serde_json::json!({ "mac": client, "method": method }))
            })
            .collect();
        let mut controller_uplinks = serde_json::Map::new();
        for (cid, ip) in &controller_ips {
            let healthy = controller_health.get(cid).copied().unwrap_or(true);
            controller_uplinks.insert(ip.clone(), serde_json::json!(healthy));
        }
        let mut used_vlans = serde_json::Map::new();
        for p in &profiles {
            let mut vids: Vec<u64> = Vec::new();
            if let Some(vid) = p.get("vlan").and_then(serde_json::Value::as_u64) {
                vids.push(vid);
            }
            if let Some(arr) = p.get("dynamic_vlans").and_then(|v| v.as_array()) {
                for vid in arr.iter().filter_map(serde_json::Value::as_u64) {
                    vids.push(vid);
                }
            }
            // AP-side tunnel mode is a property of the SSID binding, not
            // the global VLAN declaration. The agent's vlans.runtime
            // still consumes a flat tunnel_mode per VLAN, so synthesize
            // it from the profile that uses the VLAN.
            let profile_mode = p.get("tunnel_mode").and_then(|v| v.as_str());
            for vid in vids {
                let key = vid.to_string();
                if let Some(vc) = all_vlans.get(&key) {
                    // The AP only needs its tunnel identity. Controller ports,
                    // routed-interface DHCP/RA policy, nameservers, and L3
                    // subnets stay on the controller.
                    let mut entry = serde_json::Map::new();
                    if let Some(v) = vc.get("vni") {
                        entry.insert("vni".into(), v.clone());
                    }
                    let mode = profile_mode
                        .or_else(|| vc.get("tunnel_mode").and_then(|v| v.as_str()))
                        .unwrap_or("local-breakout");
                    entry.insert("tunnel_mode".into(), serde_json::json!(mode));
                    used_vlans.insert(key, serde_json::Value::Object(entry));
                }
            }
        }
        // 11k neighbor reports: same-SSID neighbors per BSS (including
        // same-AP other-band BSSes), from the controller-known BSS inventory
        // and floorplan geometry. The agent pushes these into hostapd's
        // neighbor DB (rrm_nr_set).
        let placements = crate::ui::ap_placements_snapshot(store, at);
        let neighbor_positions: std::collections::HashMap<String, (String, f64, f64)> = placements
            .iter()
            .map(|(name, (floor, p))| (name.clone(), (floor.clone(), p.x, p.y)))
            .collect();
        let floor_z: std::collections::HashMap<String, f64> = crate::rf::load_floorplans(store, at)
            .iter()
            .map(|f| (f.floor.clone(), crate::rf::floor_number(f)))
            .collect();
        let neighbors = crate::neighbor::desired_neighbors_json(store, cn, &neighbor_positions, &floor_z, at);
        // 11v BTM steering: clients on this AP that hear a same-SSID
        // candidate better than their serving BSS while the serving signal
        // is weak (RCPI units; dBm = rcpi/2 - 110). Decisions use beacon
        // table reports only — the AP never leaves its channel. The BTM
        // candidate list carries every eligible same-SSID BSS with a BSS
        // Transition Candidate Preference subelement: 6 GHz > 5 GHz > 2.4 GHz,
        // and within a band ranked by rough client position (or observed
        // RCPI when no position fix is available). Fleet steer_btm gates it
        // (default on).
        let steer = ap_fleet.get("steer_btm").and_then(serde_json::Value::as_bool).unwrap_or(true);
        let mut btm: Vec<serde_json::Value> = Vec::new();
        let own_bsses = crate::neighbor::ap_bss(store, cn, at);
        let own_by_bssid: std::collections::HashMap<String, &crate::neighbor::BssEntry> = own_bsses
            .iter()
            .map(|b| (b.bssid.to_ascii_lowercase(), b))
            .collect();
        // Steering candidate metadata by BSSID: op_class/channel (band
        // gate + the NR IE inside the BTM, so the client knows where to
        // probe the target), the owning AP (ping-pong record) and the
        // profile htmode (wide-BW subelement). The steer DECISION is
        // purely RF — the client's own RCPI observations — so this is a
        // plain inventory lookup, NOT the geometry-filtered neighbor
        // list (a BSS the client demonstrably hears must be steerable
        // even if the floorplan model disagrees).
        let mut cand_meta: std::collections::HashMap<String, (crate::neighbor::BssEntry, String, String)> =
            std::collections::HashMap::new();
        for (ap, bsses) in crate::neighbor::all_ap_bss(store, at) {
            let hts = crate::neighbor::ap_htmodes(store, &ap, at);
            for b in bsses {
                let ht = hts.get(&b.iface).cloned().unwrap_or_default();
                cand_meta.insert(b.bssid.to_ascii_lowercase(), (b, ht, ap.clone()));
            }
        }
        // Anchor table for the rough client position used to rank candidates
        // within a band (locate::laterate over the same observations).
        let mut anchors: std::collections::HashMap<String, (String, f64, f64, f64)> =
            std::collections::HashMap::new();
        for (key, (_, _, ap)) in &cand_meta {
            let Some((floor, p)) = placements.get(ap) else { continue };
            let gain = p.antenna_gain_dbi.unwrap_or_else(|| {
                p.antenna_profile.as_deref()
                    .and_then(crate::rf::AntennaProfile::parse)
                    .map_or(3.0, crate::rf::AntennaProfile::default_gain_dbi)
            });
            let eirp = p.tx_power_dbm.unwrap_or(20.0) + gain;
            anchors.insert(key.clone(), (floor.clone(), p.x, p.y, eirp));
        }
        let band_rank = crate::neighbor::band_rank;
        const WEAK_RCPI: u32 = 76; // -72 dBm
        const BETTER_BY_RCPI: u32 = 16; // 8 dB — steer only on certainty
        const GOOD_RCPI: u32 = 88; // -66 dBm
        struct BtmCandidate {
            bssid: String,
            ap: String,
            neighbor: crate::neighbor::NeighborEntry,
            band_rank: u8,
            distance_m: Option<f64>,
            rcpi: Option<u32>,
        }
        for (client, ()) in store.client_field_snapshot("ap", at).iter().filter_map(|u| {
            let StateKey::UserField { client, .. } = &u.key else { return None };
            u.value.as_str().filter(|a| a == &cn).map(|_| (client.clone(), ()))
        }) {
            if !steer {
                continue;
            }
            // Ping-pong blacklist: a client that roamed back to the AP we
            // steered it away from gets no BTM for an hour.
            if let Some(v) = store.get(
                &StateKey::UserField { client: client.clone(), field: "btm_blacklist_until".into() },
                at,
            ) {
                if now_ms() < v.as_u64().unwrap_or(0) {
                    continue;
                }
            }
            let obs = crate::locate::client_observations(store, &client, at);
            if obs.is_empty() {
                continue;
            }
            // Serving BSS: the client's associated iface when known, else the
            // strongest own BSS in the beacon report, else a single-BSS AP.
            let client_iface = store
                .get(&StateKey::UserField { client: client.clone(), field: "iface".into() }, at)
                .and_then(|v| v.as_str().map(String::from));
            let serving = client_iface.as_deref()
                .and_then(|iface| own_bsses.iter().find(|b| b.iface == iface))
                .or_else(|| obs.iter()
                    .filter(|o| own_by_bssid.contains_key(&o.bssid.to_ascii_lowercase()))
                    .max_by_key(|o| o.rcpi)
                    .and_then(|o| own_by_bssid.get(&o.bssid.to_ascii_lowercase()).copied()))
                .or_else(|| if own_bsses.len() == 1 { own_bsses.first() } else { None });
            let Some(serving) = serving else { continue };
            let serving_bssid = serving.bssid.to_ascii_lowercase();
            let Some(own_rcpi) = obs
                .iter()
                .find(|o| o.bssid.eq_ignore_ascii_case(&serving_bssid))
                .map(|o| o.rcpi)
            else { continue };
            if own_rcpi >= WEAK_RCPI {
                continue;
            }
            let serving_ssid = if serving.ssid.is_empty() {
                store.get(&StateKey::UserField { client: client.clone(), field: "ssid".into() }, at)
                    .and_then(|v| v.as_str().map(String::from))
                    .unwrap_or_default()
            } else {
                serving.ssid.clone()
            };
            if serving_ssid.is_empty() {
                continue;
            }
            // Band gate: never steer down (2g < 5g < 6g). A client seen
            // on 5/6 GHz never gets a 2.4 GHz candidate; 6 GHz targets
            // are discoverable via the beacon RNR (built from the same
            // neighbor DB we push) and the NR IE in the BTM itself.
            let client_rank = store
                .get(&StateKey::UserField { client: client.clone(), field: "band".into() }, at)
                .and_then(|v| v.as_str().map(band_rank))
                .unwrap_or_else(|| band_rank(crate::neighbor::op_class_band(serving.op_class)));
            let fix = crate::locate::laterate(&obs, &anchors);
            let obs_map: std::collections::HashMap<String, u32> = obs
                .iter()
                .map(|o| (o.bssid.to_ascii_lowercase(), o.rcpi))
                .collect();
            let mut candidates: Vec<BtmCandidate> = Vec::new();
            for (key, (b, ht, ap)) in &cand_meta {
                if b.bssid.is_empty() || b.channel == 0 || b.op_class == 0 {
                    continue;
                }
                if key == &serving_bssid || b.ssid != serving_ssid {
                    continue;
                }
                let target_rank = band_rank(crate::neighbor::op_class_band(b.op_class));
                if target_rank < client_rank {
                    continue;
                }
                let distance_m = fix.as_ref().and_then(|f| {
                    placements.get(ap).map(|(floor, p)| {
                        let dz = (floor_z.get(&f.floor).copied().unwrap_or(0.0)
                            - floor_z.get(floor).copied().unwrap_or(0.0))
                            .abs();
                        ((f.x - p.x).powi(2) + (f.y - p.y).powi(2) + dz * dz).sqrt()
                    })
                });
                let rcpi = obs_map.get(key).copied();
                let neighbor = crate::neighbor::NeighborEntry {
                    bssid: b.bssid.clone(),
                    ssid: b.ssid.clone(),
                    op_class: b.op_class,
                    channel: b.channel,
                    mode: crate::neighbor::mode_from_htmode(ht),
                    htmode: ht.clone(),
                    ftm_responder: b.ftm_responder,
                };
                candidates.push(BtmCandidate {
                    bssid: key.clone(),
                    ap: ap.clone(),
                    neighbor,
                    band_rank: target_rank,
                    distance_m,
                    rcpi,
                });
            }
            // Require at least one candidate the client demonstrably hears
            // well above the serving BSS.
            if !candidates.iter().any(|c| {
                c.rcpi.is_some_and(|r| r >= GOOD_RCPI && r >= own_rcpi + BETTER_BY_RCPI)
            }) {
                continue;
            }
            let has_fix = fix.is_some();
            candidates.sort_by(|a, b| {
                b.band_rank.cmp(&a.band_rank)
                    .then_with(|| {
                        if has_fix {
                            match (a.distance_m, b.distance_m) {
                                (Some(da), Some(db)) => da
                                    .partial_cmp(&db)
                                    .unwrap_or(std::cmp::Ordering::Equal),
                                (Some(_), None) => std::cmp::Ordering::Less,
                                (None, Some(_)) => std::cmp::Ordering::Greater,
                                (None, None) => cmp_btm_rcpi(a.rcpi, b.rcpi),
                            }
                        } else {
                            cmp_btm_rcpi(a.rcpi, b.rcpi)
                        }
                    })
                    .then_with(|| a.bssid.cmp(&b.bssid))
            });
            let mut reports: Vec<String> = Vec::new();
            let mut primary: Option<(String, String)> = None;
            for (idx, cand) in candidates
                .iter()
                .take(crate::neighbor::MAX_BTM_CANDIDATES)
                .enumerate()
            {
                // Preference values 1–255, 255 most preferred; 0 is excluded
                // (802.11-2020 §11.21.7.3). Candidates are already sorted in
                // descending preference order, so index 0 gets 255.
                let preference = u8::try_from(255usize - idx).unwrap_or(1);
                let report = crate::neighbor::neighbor_report_hex_with_preference(
                    &cand.neighbor,
                    preference,
                );
                if report.is_empty() {
                    continue;
                }
                if primary.is_none() {
                    primary = Some((cand.neighbor.bssid.clone(), cand.ap.clone()));
                }
                reports.push(report);
            }
            let Some((target, to_ap)) = primary else { continue };
            btm.push(serde_json::json!({
                "mac": client.clone(),
                "target": target,
                "neighbor_report": reports[0].clone(),
                "neighbor_reports": reports,
            }));
            // Record the steer for roam-back detection (assoc route).
            store.set_local(
                StateKey::UserField { client: client.clone(), field: "btm_last".into() },
                serde_json::json!({"from": cn, "to": to_ap.clone(), "at": now_ms()}),
                Some(now_ms() + 3_600_000),
            );
        }
        let btm = dedupe_btm(&btm);
        // Per-AP globals from the fleet entry
        let mut ap_ipsec = false;
        let mut min_rate_2g: Option<u32> = None;
        let mut min_rate_5g: Option<u32> = None;
        let mut basic_rate_2g: Option<u32> = None;
        let mut basic_rate_5g: Option<u32> = None;
        let mut beacon_snr_dbm: Option<i64> = None;
        let mut beacon_interval_s: Option<u64> = None;
        let mut beacon_all_clients: Option<bool> = None;
        let loc_req = store
            .get(
                &StateKey::UserField { client: client.clone(), field: "loc_req".into() },
                at,
            )
            .unwrap_or(serde_json::Value::Null);
        let mut mtu: Option<u32> = None;
        let mut extra_uci = serde_json::Map::new();
        if let Some(fleet_v) = store.get(
            &StateKey::UserField { client: client.clone(), field: "fleet".into() },
            at,
        ) {
            ap_ipsec = fleet_v.get("ap_ipsec").and_then(serde_json::Value::as_bool).unwrap_or(false);
            if let Some(v) = fleet_v.get("uci").and_then(|v| v.as_object()) {
                extra_uci.clone_from(v);
            }
            min_rate_2g = fleet_v.get("min_rate_2g").and_then(serde_json::Value::as_u64).map(|v| v as u32);
            min_rate_5g = fleet_v.get("min_rate_5g").and_then(serde_json::Value::as_u64).map(|v| v as u32);
            basic_rate_2g = fleet_v.get("basic_rate_2g").and_then(serde_json::Value::as_u64).map(|v| v as u32);
            basic_rate_5g = fleet_v.get("basic_rate_5g").and_then(serde_json::Value::as_u64).map(|v| v as u32);
            beacon_snr_dbm = fleet_v.get("beacon_snr_dbm").and_then(serde_json::Value::as_i64);
            beacon_interval_s = fleet_v.get("beacon_report_interval_s").and_then(serde_json::Value::as_u64);
            beacon_all_clients = fleet_v.get("beacon_all_clients").and_then(serde_json::Value::as_bool);
            mtu = fleet_v.get("mtu").and_then(serde_json::Value::as_u64).map(|v| v as u32);
        }
        let mut probe_vlans: Vec<u32> = profiles
            .iter()
            .filter_map(|p| {
                if p.get("tunnel_mode").and_then(|v| v.as_str()) == Some("local-breakout") {
                    p.get("vlan").and_then(serde_json::Value::as_u64).map(|v| v as u32)
                } else {
                    None
                }
            })
            .collect();
        probe_vlans.sort_unstable();
        probe_vlans.dedup();
        let probe_domain = crate::ops::probe_domain(store, at);
        let mdns_whitelist_active = ap_fleet.get("mdns_whitelist_active")
            .and_then(serde_json::Value::as_bool).unwrap_or(false);
        let mdns_devices = ap_fleet.get("mdns_devices").cloned()
            .unwrap_or_else(|| serde_json::json!([]));
        let sounding: Vec<serde_json::Value> = crate::sounding::ap_sounding_links(store, cn, at)
            .into_iter()
            .map(|l| serde_json::json!({
                "ifname": l.ifname,
                "local_bssid": l.local_bssid,
                "peer_bssid": l.peer_bssid,
                "ssid": l.ssid,
                "key": l.key,
                "frequency_mhz": l.frequency_mhz,
                "sta_mac": l.sta_mac,
                "target_sta_mac": l.target_sta_mac,
                "band": l.band,
            }))
            .collect();
        
        serde_json::to_vec(&serde_json::json!({
                "ap": cn,
                "ap_info": ap_info,
                "profiles": profiles,
                "vlans": used_vlans,
                "profile_state": if assigned { "assigned" } else { "unassigned" },
                "controller_pair": controller_pair,
                "ap_ipsec": ap_ipsec,
                "ap_wireguard": ap_fleet.get("ap_wireguard").and_then(serde_json::Value::as_bool).unwrap_or(false),
                "min_rate_2g": min_rate_2g,
                "min_rate_5g": min_rate_5g,
                "basic_rate_2g": basic_rate_2g,
                "basic_rate_5g": basic_rate_5g,
                // 11k beacon-report sampling policy (None = agent defaults)
                "beacon_snr_dbm": beacon_snr_dbm,
                "beacon_interval_s": beacon_interval_s,
                "beacon_all_clients": beacon_all_clients,
                "mtu": mtu,
                "uci": extra_uci,
                // Controller-handshake BSSes: clients whose PTK was verified
                // (KCK MIC) and whose TK is live. The agent filters these
                // to its own keyed BSSes and sets the mac80211 authorized
                // flag via the patched hostapd's ubus method.
                "authorize": authorize,
                // Operator MAC blacklist (persistent) and one-shot AP
                // actions (kick / force reauthentication).
                "blacklist": blacklist,
                "client_actions": client_actions,
                "acl_nft": crate::acl::nft_ruleset(store, at, Some(cn)),
                "pmksa": crate::okc::desired_pmksa(store, cn, at),
                // 11k neighbor reports per BSS ifname (empty = none)
                "neighbors": neighbors,
                "probe_vlans": probe_vlans,
                "probe_domain": probe_domain,
                "mdns_whitelist_active": mdns_whitelist_active,
                "mdns_devices": mdns_devices,
                // 11v BTM steering actions (agent dedupes repeats)
                "btm": btm,
                // Pending locate request (mac+seq), null when none
                "loc_req": loc_req,
                "controller_uplinks": controller_uplinks,
                "sounding": sounding,
            }))
            .unwrap_or_default()
}

async fn route_inner(
    store: &StateStore,
    method: &str,
    path: &str,
    body: &[u8],
    is_admin: bool,
    client_cn: Option<&str>,
    peer_ip: Option<IpAddr>,
    config: Option<&ConfigManager>,
) -> Vec<u8> {
    if path.starts_with("/v1/ui/") {
        if !is_admin {
            return error_response("403 Forbidden", "controller certificate required");
        }
        let Some(cfg) = config else {
            return error_response("503 Service Unavailable", "configuration unavailable");
        };
        let redact = query_requests_redaction(path);
        return crate::ui::route_ui_for_role(
            &crate::ui::UiBackend::Local { store, config: cfg },
            method,
            path,
            body,
            redact,
        )
        .await;
    }
    if path.starts_with("/v1/state/") && !is_admin {
        return error_response("403 Forbidden", "controller certificate required");
    }
    if path.starts_with("/v1/agent/") {
        if let Some(cn) = client_cn {
            touch_ap_contact(store, cn, now_ms());
        }
    }
    if method == "GET" {
        if let Some(name) = path.strip_prefix("/v1/state/aps/") {
            if name.is_empty() || name.len() > 128 || name.contains('/') {
                return error_response("400 Bad Request", "invalid ap");
            }
            let detail = crate::telemetry::ap_detail(store, name, now_ms(), 3600).await;
            return response("200 OK", &serde_json::to_value(detail).unwrap_or_default());
        }
    }
    match (method, path) {
        ("POST", "/v1/floorplan/import") => {
            if !is_admin {
                return error_response("403 Forbidden", "controller certificate required");
            }
            match crate::floorplan_import::import_request(body).await {
                Ok(res) => response("200 OK", &serde_json::to_value(res).unwrap_or_default()),
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("GET", "/health") => response(
            "200 OK",
            &serde_json::json!({
                "ok": true,
                "controller_id": store.controller_id(),
                "now_ms": now_ms(),
            }),
        ),
        ("GET", "/metrics") => {
            if !is_admin {
                return error_response("403 Forbidden", "controller certificate required");
            }
            text_response("200 OK", "text/plain; version=0.0.4; charset=utf-8", &crate::metrics::prometheus_async(store).await)
        }
        ("GET", "/v1/state/users") => {
            response("200 OK", &crate::users::users_json(store, now_ms()))
        }
        ("GET", "/v1/state/aps") => {
            response("200 OK", &crate::users::aps_json(store, now_ms()))
        }
        ("GET", "/v1/state/controllers") => {
            response("200 OK", &crate::users::controllers_json(store, now_ms()))
        }
        ("GET", "/v1/state/ops") => {
            response("200 OK", &crate::ops::ops_state_json(store, now_ms()))
        }
        ("GET", "/v1/state/mdns") => {
            response("200 OK", &crate::mdns::snapshot_json(store, now_ms()))
        }
        ("GET", "/v1/state/snapshot") => {
            let updates = store.snapshot(now_ms());
            response("200 OK", &serde_json::json!({"updates": updates}))
        }
        ("POST", "/v1/state/get") => {
            let req: GetRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let at = req.at_ms.unwrap_or_else(now_ms);
            let value = store.get(&req.key, at);
            response("200 OK", &serde_json::json!({"value": value}))
        }
        ("POST", "/v1/state/set") => {
            let req: SetRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let expires = req.ttl_ms.map(|ttl| now_ms().saturating_add(ttl));
            let update = store.set_local_update(req.key, req.value, expires);
            response("200 OK", &serde_json::to_value(update).unwrap_or_default())
        }
        ("POST", "/v1/state/expire") => {
            let now = now_ms();
            let expired = store.expire(now);
            let stale_clients = store.expire_stale_clients(now, crate::CLIENT_STALE_MS);
            response("200 OK", &serde_json::json!({
                "expired": expired,
                "stale_clients": stale_clients,
            }))
        }
        ("POST", "/v1/ha/uplink") => {
            if !is_admin {
                return error_response("403 Forbidden", "controller certificate required");
            }
            let req: UplinkHealthRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            store.set_local(
                StateKey::UserField {
                    client: format!("controller:{}", store.controller_id()),
                    field: "uplink".into(),
                },
                serde_json::json!(req.healthy),
                None,
            );
            response("200 OK", &serde_json::json!({"ok": true, "healthy": req.healthy}))
        }
        ("GET", "/v1/admin/blacklist") => {
            if !is_admin {
                return error_response("403 Forbidden", "controller certificate required");
            }
            let entries = crate::users::blacklist_entries(store, now_ms());
            response("200 OK", &serde_json::json!({"entries": entries}))
        }
        ("POST", "/v1/admin/blacklist/add") => {
            if !is_admin {
                return error_response("403 Forbidden", "controller certificate required");
            }
            let req: ClientActionRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let actor = client_cn.unwrap_or("controller");
            if let Some(cfg) = config {
                if cfg.active_text().is_some() {
                    if let Err(e) = cfg.update_active_blacklist(&req.mac, req.reason.as_deref(), false, actor) {
                        return error_response("400 Bad Request", e);
                    }
                }
            }
            match crate::users::blacklist_client(store, &req.mac, req.reason.as_deref(), actor, now_ms()) {
                Ok(entry) => {
                    eprintln!("blacklist add {} by {} reason={:?}", entry.mac, actor, entry.reason);
                    response("200 OK", &serde_json::json!({"ok": true, "entry": entry}))
                }
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("POST", "/v1/admin/blacklist/remove") => {
            if !is_admin {
                return error_response("403 Forbidden", "controller certificate required");
            }
            let req: ClientActionRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let actor = client_cn.unwrap_or("controller");
            let existed = crate::users::is_client_blacklisted(store, &req.mac, now_ms());
            if let Some(cfg) = config {
                if cfg.active_text().is_some() {
                    if let Err(e) = cfg.update_active_blacklist(&req.mac, None, true, actor) {
                        return error_response("400 Bad Request", e);
                    }
                }
            }
            match crate::users::unblacklist_client(store, &req.mac, now_ms()) {
                Ok(removed) => {
                    let removed = removed || existed;
                    eprintln!("blacklist remove {} by {} removed={}", req.mac, actor, removed);
                    response("200 OK", &serde_json::json!({"ok": true, "removed": removed}))
                }
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("POST", "/v1/admin/client/kick") => {
            if !is_admin {
                return error_response("403 Forbidden", "controller certificate required");
            }
            let req: ClientActionRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let actor = client_cn.unwrap_or("controller");
            match crate::users::kick_client(store, &req.mac, actor, now_ms()) {
                Ok(()) => {
                    eprintln!("kick {} by {}", req.mac, actor);
                    response("200 OK", &serde_json::json!({"ok": true}))
                }
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("POST", "/v1/admin/client/reauth") => {
            if !is_admin {
                return error_response("403 Forbidden", "controller certificate required");
            }
            let req: ClientActionRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let actor = client_cn.unwrap_or("controller");
            match crate::users::force_reauth_client(store, &req.mac, actor, now_ms()) {
                Ok(()) => {
                    eprintln!("reauth {} by {}", req.mac, actor);
                    response("200 OK", &serde_json::json!({"ok": true}))
                }
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("POST", "/v1/agent/ops") => {
            let Some(cn) = client_cn else {
                return error_response("403 Forbidden", "client certificate CN required");
            };
            match crate::ops::handle_agent_ops(store, cn, body) {
                Ok(()) => response("200 OK", &serde_json::json!({"ok": true})),
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("POST", "/v1/agent/ap-info") => {
            let value: serde_json::Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_ap_info(store, value, client_cn, false)
        }
        ("GET", "/v1/agent/desired") => {
            let Some(cn) = client_cn else {
                return error_response("403 Forbidden", "client certificate CN required");
            };
            let body = build_desired_state(store, cn);
            response_bytes("200 OK", &body)
        }
        ("POST", "/v1/agent/fingerprint") => {
            let events: Vec<serde_json::Value> = match serde_json::from_slice::<serde_json::Value>(body) {
                Ok(serde_json::Value::Array(a)) => a,
                Ok(v @ serde_json::Value::Object(_)) => vec![v],
                _ => return error_response("400 Bad Request", "invalid fingerprint event payload"),
            };
            handle_agent_fingerprint(store, events, client_cn, false)
        }
        ("POST", "/v1/agent/binding") => {
            let req: BindingRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_binding(store, req, is_admin, client_cn, peer_ip, false)
        }
        ("POST", "/v1/agent/disconnect") => {
            let req: DisconnectReport = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_disconnect(store, req, client_cn, false)
        }
        ("POST", "/v1/agent/client") => {
            let req: ClientAssocRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_client(store, &req, client_cn, false)
        }
        ("POST", "/v1/agent/bss") => {
            // Agent reports every BSS netdev MAC after a profile apply, so
            // the controller can build hostapd R0KH/R1KH FT peer lists.
            let req: Vec<BssReport> = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_bss(store, req, client_cn, false)
        }
        ("POST", "/v1/agent/bss-inventory") => {
            // Full BSS inventory (ifname, BSSID, SSID, op-class/channel) for
            // 11k neighbor-report computation. Change-detected agent-side;
            // entries expire so dead APs drop out of neighbor lists.
            let req: Vec<BssInventoryReport> = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_bss_inventory(store, req, client_cn, false)
        }
        ("POST", "/v1/agent/beacon-report") => {
            // 11k beacon measurements heard by a client (one entry per
            // neighbor BSS). Feeds the visibility matrix and localization.
            let req: BeaconReportRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_beacon(store, req, client_cn, false)
        }
        ("POST", "/v1/agent/range-report") => {
            // 802.11mc FTM / 802.11az NGP ranges measured by the client to
            // the APs listed in the locate request. Fused with 11k RCPI.
            let req: RangeReportRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_range(store, req, client_cn, false)
        }
        ("POST", "/v1/agent/bearing-report") => {
            // CSI/CFR cross-chain phase vector bearings captured by the
            // serving AP. Fused with RRM and ranging in locate.
            let req: BearingReportRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_bearing(store, req, client_cn, false)
        }
        ("POST", "/v1/agent/tk") => {
            // Controller-handshake FT: hostapd derived the target-BSS PTK/TK
            // during FT reassociation; the agent reports it so the controller
            // dataplane decrypts/encrypts with the per-target-BSS TK.
            let req: KeyedTkReport = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_tk(store, req, client_cn, false)
        }
        ("POST", "/v1/agent/auth") => {
            let Some(cn) = client_cn else {
                return error_response("403 Forbidden", "client certificate CN required");
            };
            let req: AuthFrameReport = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let Ok(mac) = crate::ha::parse_mac(&req.mac) else {
                return error_response("400 Bad Request", "invalid mac");
            };
            let Some(raw) = crate::okc::hex_decode(&req.frame) else {
                return error_response("400 Bad Request", "invalid frame hex");
            };
            if raw.len() < 30 {
                return error_response("400 Bad Request", "short auth frame");
            }
            handle_agent_auth_raw(store, cn, &req.iface, mac, raw, false)
        }
        ("POST", "/v1/agent/xxkey") => {
            // Agent reports the SAE PMK (XXKey) from hostapd after SAE auth.
            // For controller-handshake FT-SAE this seeds the PMKSA/PMK-R0
            // material on every non-split-MAC BSS of the SSID; for AP-handshake
            // SAE it lets the controller track the derived TK and OKC PMKSA.
            let req: XxKeyReport = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_xxkey(store, req, client_cn, false)
        }
        ("POST", "/v1/agent/keyed") => {
            // Agent reports its controller-handshake BSSes (ifname → BSS MAC)
            // after each desired-state apply. Drives the M1/M3 triggers.
            let req: Vec<KeyedBssReport> = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_keyed(store, req, client_cn, false)
        }
        ("POST", "/v1/agent/bfd") => {
            let req: BfdReportRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_bfd(store, req, client_cn, false)
        }
        ("POST", "/v1/agent/eap") => {
            if client_cn.is_none() {
                return error_response("403 Forbidden", "client certificate CN required");
            }
            let cn = client_cn.unwrap();
            let req: EapReport<'_> = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let Some(raw) = crate::dp_protocol::hex_decode(req.frame.trim()) else {
                return error_response("400 Bad Request", "bad frame hex");
            };
            handle_agent_eap_raw(store, cn, &raw, req.iface.as_deref(), false).await
        }
        ("POST", "/v1/agent/eapol") => {
            if client_cn.is_none() {
                return error_response("403 Forbidden", "client certificate CN required");
            }
            let cn = client_cn.unwrap();
            let req: EapolReport = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let hex = |s: &str| -> Option<Vec<u8>> {
                let s = s.trim();
                if s.len() % 2 != 0 { return None; }
                (0..s.len()).step_by(2)
                    .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
                    .collect()
            };
            let parse_mac = |s: &str| -> Option<[u8; 6]> {
                let parts: Vec<&str> = s.split(':').collect();
                if parts.len() != 6 { return None; }
                let mut out = [0u8; 6];
                for (i, p) in parts.iter().enumerate() {
                    out[i] = u8::from_str_radix(p, 16).ok()?;
                }
                Some(out)
            };
            let Some(src) = parse_mac(&req.src) else {
                return error_response("400 Bad Request", "bad src mac");
            };
            let Some(dst) = parse_mac(&req.dst) else {
                return error_response("400 Bad Request", "bad dst mac");
            };
            let Some(frame) = hex(&req.frame) else {
                return error_response("400 Bad Request", "bad frame hex");
            };
            handle_agent_eapol(store, cn, src, dst, frame, req.iface.as_deref(), false)
        }
        ("POST", "/v1/agent/pmksa/get") => {
            // On-demand key service: target AP asks for the cached
            // PMK/XXKey and target-BSSID PMKID when desired-state
            // preprovisioning has not arrived yet (e.g. a client roamed to a
            // non-neighbor AP or before the next desired poll).
            let req: PmksaGetReq = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            handle_agent_pmksa_get(store, req.mac, req.iface, client_cn, false)
        }
        ("POST", "/v1/pmk/get") => {
            let Some(cn) = client_cn else {
                return error_response("403 Forbidden", "client certificate required");
            };
            let req: PmkRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let at = now_ms();
            let controller_cert = is_admin || cn.starts_with("controller");
            let value = if controller_cert {
                store.get(
                    &StateKey::Pmk { client: req.client, pmkid: req.pmkid },
                    at,
                )
            } else {
                let Ok(client) = crate::users::normalize_mac(&req.client) else {
                    return error_response("400 Bad Request", "invalid client mac");
                };
                crate::okc::pmk_for_ap(store, cn, &client, &req.pmkid, at)
            };
            response("200 OK", &serde_json::json!({"value": value}))
        }
        _ => error_response("404 Not Found", "unknown route"),
    }
}

#[cfg(test)]
fn route_config(
    cfg: &ConfigManager,
    method: &str,
    path: &str,
    body: &[u8],
    is_admin: bool,
    actor: Option<&str>,
) -> Vec<u8> {
    route_config_inner(cfg, method, path, body, is_admin, actor, false)
}

fn route_config_inner(
    cfg: &ConfigManager,
    method: &str,
    path: &str,
    body: &[u8],
    is_admin: bool,
    actor: Option<&str>,
    redact: bool,
) -> Vec<u8> {
    if !is_admin {
        return error_response("403 Forbidden", "controller certificate required");
    }
    match (method, path) {
        ("GET", "/v1/config/active") => {
            let text = cfg
                .active_text()
                .map(|t| if redact { crate::config::redact_config_text(&t) } else { t });
            response("200 OK", &serde_json::json!({"config": text}))
        }
        ("GET", "/v1/config/candidate") => {
            let text = cfg
                .candidate_text()
                .map(|t| if redact { crate::config::redact_config_text(&t) } else { t });
            response("200 OK", &serde_json::json!({"config": text}))
        }
        ("POST", "/v1/config/configure") => match cfg.configure() {
            Ok(text) => response("200 OK", &serde_json::json!({"config": text})),
            Err(e) => error_response("400 Bad Request", e),
        },
        ("POST", "/v1/config/load") => {
            #[derive(Deserialize)]
            struct LoadReq { mode: String, text: String }
            let req: LoadReq = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let result = match req.mode.as_str() {
                "override" => cfg.load_override(&req.text),
                "merge" => cfg.load_merge(&req.text),
                other => Err(format!("unknown load mode '{other}' (expected override or merge)")),
            };
            match result {
                Ok(()) => response("200 OK", &serde_json::json!({"ok": true})),
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("POST", "/v1/config/set") => {
            #[derive(Deserialize)]
            struct SetPathReq { path: String, value: String }
            let req: SetPathReq = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            match cfg.set_path(&req.path, &req.value) {
                Ok(_) => response("200 OK", &serde_json::json!({"ok": true})),
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("POST", "/v1/config/delete") => {
            #[derive(Deserialize)]
            struct DeletePathReq { path: String }
            let req: DeletePathReq = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            match cfg.delete_path(&req.path) {
                Ok(_) => response("200 OK", &serde_json::json!({"ok": true})),
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("GET", "/v1/config/compare") => {
            let result = if redact { cfg.compare_redacted() } else { cfg.compare() };
            match result {
                Ok(diff) => response("200 OK", &serde_json::json!({"diff": diff})),
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("POST", "/v1/config/commit") => {
            #[derive(Deserialize)]
            struct CommitReq {
                #[serde(default)]
                check_only: bool,
                comment: Option<String>,
                confirmed_minutes: Option<u64>,
            }
            let req: CommitReq = if body.is_empty() {
                CommitReq { check_only: false, comment: None, confirmed_minutes: None }
            } else {
                match serde_json::from_slice(body) {
                    Ok(r) => r,
                    Err(e) => return error_response("400 Bad Request", e.to_string()),
                }
            };
            if req.check_only {
                match cfg.check_candidate() {
                    Ok(_) => {
                        let warnings = cfg.candidate_warnings();
                        response("200 OK", &serde_json::json!({"ok": true, "check": "passed", "warnings": warnings}))
                    }
                    Err(e) => error_response("400 Bad Request", e),
                }
            } else {
                match cfg.commit(
                    actor.unwrap_or("unknown"),
                    req.comment.as_deref(),
                    req.confirmed_minutes,
                ) {
                    Ok(outcome) => response(
                        "200 OK",
                        &serde_json::json!({"status": "committed", "outcome": outcome}),
                    ),
                    Err(e) => error_response("400 Bad Request", e),
                }
            }
        }
        ("POST", "/v1/config/confirm") => match cfg.confirm() {
            Ok(()) => response("200 OK", &serde_json::json!({"status": "confirmed"})),
            Err(e) => error_response("400 Bad Request", e),
        },
        ("POST", "/v1/config/rollback") => {
            #[derive(Deserialize)]
            struct RollbackReq { #[serde(default)] n: usize }
            let req: RollbackReq = if body.is_empty() {
                RollbackReq { n: 1 }
            } else {
                match serde_json::from_slice(body) {
                    Ok(r) => r,
                    Err(e) => return error_response("400 Bad Request", e.to_string()),
                }
            };
            match cfg.rollback(req.n) {
                Ok(text) => response("200 OK", &serde_json::json!({"config": text})),
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("POST", "/v1/config/discard") => {
            cfg.discard();
            response("200 OK", &serde_json::json!({"status": "discarded"}))
        }
        ("GET", "/v1/config/log") => match cfg.git_log() {
            Ok(log) => response("200 OK", &serde_json::json!({"log": log})),
            Err(e) => error_response("400 Bad Request", e),
        },
        ("GET", "/v1/config/git/status") => match cfg.git_status() {
            Ok(status) => response("200 OK", &serde_json::json!({"status": status})),
            Err(e) => error_response("400 Bad Request", e),
        },
        ("GET", "/v1/config/git/history") => match cfg.git_history() {
            Ok(history) => response("200 OK", &serde_json::json!({"history": history})),
            Err(e) => error_response("400 Bad Request", e),
        },
        ("POST", "/v1/config/git/push") => match cfg.git_push_explicit() {
            Ok(()) => response("200 OK", &serde_json::json!({"status": "pushed"})),
            Err(e) => error_response("400 Bad Request", e),
        },
        ("POST", "/v1/config/git/pull") => match cfg.poll_upstream() {
            Ok(changed) => response(
                "200 OK",
                &serde_json::json!({"changed": changed.is_some()}),
            ),
            Err(e) => error_response("400 Bad Request", e),
        },
        _ => error_response("404 Not Found", "unknown config route"),
    }
}

/// Extract a bearer API key from request headers (`Authorization: Bearer`
/// or `X-Api-Key`).
fn api_bearer(headers: &[(String, String)]) -> Option<String> {
    crate::mcp::bearer_from_headers(headers)
}

/// Authenticate a bearer API key against the active fleet config. Returns
/// `(name, role)` on success. Plaintext keys compare directly (constant-time,
/// no KDF); legacy hashed keys remain accepted.
fn api_key_auth(cfg: &ConfigManager, headers: &[(String, String)]) -> Option<(String, crate::auth::Role)> {
    let secret = api_bearer(headers)?;
    let text = cfg.active_text()?;
    let fleet = crate::fleet::parse_kdl(&text).ok()?;
    crate::auth::verify_api_key_in_fleet(&secret, &fleet)
}

fn path_without_query(path: &str) -> &str {
    path.split_once('?').map_or(path, |(p, _)| p)
}

fn query_requests_redaction(path: &str) -> bool {
    path.split_once('?')
        .is_some_and(|(_, q)| q.split('&').any(|kv| kv == "redact=1" || kv == "redact=true"))
}

/// Which routes a bearer API key may touch.
fn api_role_allows(role: crate::auth::Role, method: &str, path: &str) -> bool {
    let path = path_without_query(path);
    if path.starts_with("/v1/read/") {
        return method == "GET";
    }
    let config_read = matches!(
        path,
        "/v1/config/active" | "/v1/config/candidate" | "/v1/config/compare"
    );
    match role {
        crate::auth::Role::Admin => {
            path.starts_with("/v1/config/")
                || (method == "POST"
                    && matches!(
                        path,
                        "/v1/admin/client/kick"
                            | "/v1/admin/client/reauth"
                            | "/v1/admin/blacklist/add"
                            | "/v1/admin/blacklist/remove"
                    ))
        }
        crate::auth::Role::FullViewer => {
            method == "GET"
                && (config_read
                    || matches!(
                        path,
                        "/v1/config/log"
                            | "/v1/config/git/status"
                            | "/v1/config/git/history"
                    ))
        }
        crate::auth::Role::RedactedViewer => method == "GET" && config_read,
        crate::auth::Role::RedactedBasicOps => {
            (method == "GET" && config_read)
                || (method == "POST"
                    && matches!(path, "/v1/admin/client/kick" | "/v1/admin/client/reauth"))
        }
    }
}

/// Read-only JSON state for API-key/MCP clients. Read-only by construction:
/// no key material beyond what the UI already shows, bounded result sizes.
async fn route_read(
    store: &std::sync::Arc<StateStore>,
    cfg: &ConfigManager,
    path: &str,
    redact_config: bool,
) -> Vec<u8> {
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    let q = |key: &str| {
        query.split('&').filter_map(|kv| kv.split_once('=')).find(|(n, _)| *n == key).map(|(_, v)| v.to_string())
    };
    match route {
        "/v1/read/config" => {
            let redact = redact_config || query_requests_redaction(path);
            let active = cfg.active_text().map(|t| if redact { crate::config::redact_config_text(&t) } else { t });
            let candidate = cfg.candidate_text().map(|t| if redact { crate::config::redact_config_text(&t) } else { t });
            response("200 OK", &serde_json::json!({"config": active, "candidate": candidate}))
        }
        "/v1/read/status" => {
            let at = now_ms();
            let aps = crate::users::build_aps(store, at);
            let mut users: Vec<serde_json::Value> = crate::users::build_users(store, at)
                .into_iter()
                .take(500)
                .filter_map(|u| serde_json::to_value(&u).ok())
                .collect();
            for u in &mut users {
                if let Some(o) = u.as_object_mut() { o.remove("tk"); }
            }
            response("200 OK", &serde_json::json!({ "aps": aps, "clients": users }))
        }
        "/v1/read/client" => {
            let Some(mac) = q("mac").filter(|m| crate::ha::parse_mac(m).is_ok()) else {
                return error_response("400 Bad Request", "mac query parameter required");
            };
            let at = now_ms();
            let mut obj = serde_json::Map::new();
            for u in store.snapshot(at) {
                if let StateKey::UserField { client, field } = &u.key {
                    if client.eq_ignore_ascii_case(&mac) {
                        let mut v = u.value.clone();
                        if field == "tk" {
                            if let Some(o) = v.as_object_mut() { o.remove("tk"); }
                        }
                        obj.insert(field.clone(), v);
                    }
                }
            }
            response("200 OK", &serde_json::Value::Object(obj))
        }
        "/v1/read/locate" => {
            let Some(mac) = q("mac").filter(|m| crate::ha::parse_mac(m).is_ok()) else {
                return error_response("400 Bad Request", "mac query parameter required");
            };
            let canonical = crate::splitmac::mac_str(&crate::ha::parse_mac(&mac).unwrap());
            let at = now_ms();
            let obs = crate::locate::client_observations(store, &canonical, at);
            let ranges = crate::locate::client_range_observations(store, &canonical, at);
            let bearings = crate::locate::client_bearing_observations(store, &canonical, at);
            let bearing_vectors = crate::locate::client_bearing_vectors(store, &canonical, at);
            let serving_ap = store
                .get(
                    &StateKey::UserField { client: canonical.clone(), field: "ap".into() },
                    at,
                )
                .and_then(|v| v.as_str().map(String::from));
            let ap_rssi_dbm = crate::telemetry::latest_station_signal(&canonical).await;
            let anchor_rows = crate::locate::client_anchor_rows(
                store,
                &canonical,
                at,
                serving_ap.as_deref(),
                ap_rssi_dbm,
            );
            let anchors = crate::locate::anchor_table(store, at);
            let fix = crate::locate::localize_with_bearings(store, &obs, &ranges, &bearings, at)
                .or_else(|| crate::locate::laterate(&obs, &anchors));
            let map_svg = fix.as_ref().and_then(|f| locate_map_svg(store, f, at));
            response(
                "200 OK",
                &serde_json::json!({
                    "mac": canonical,
                    "observed": obs.len(),
                    "ranges": ranges.len(),
                    "bearings": bearings.len(),
                    "bearing_vectors": bearing_vectors,
                    "anchor_rows": anchor_rows,
                    "fix": fix,
                    // Schematic floor plan with the position and its certainty
                    // circle drawn on top (none when unfixed / no floor model).
                    "map_svg": map_svg,
                }),
            )
        }
        "/v1/read/mdns" => response("200 OK", &crate::mdns::snapshot_json(store, now_ms())),
        "/v1/read/issues" => {
            let at = now_ms();
            let issues = crate::issues::collect_issues(store, at);
            let mut critical = 0usize;
            let mut warning = 0usize;
            let mut info = 0usize;
            for i in &issues {
                match i.severity.as_str() {
                    "critical" => critical += 1,
                    "warning" => warning += 1,
                    _ => info += 1,
                }
            }
            response("200 OK", &serde_json::json!({
                "at_ms": at,
                "issues": issues,
                "counts": {"critical": critical, "warning": warning, "info": info},
            }))
        }
        "/v1/read/telemetry" => {
            let minutes: u64 = q("minutes").and_then(|v| v.parse().ok()).unwrap_or(DEFAULT_DASHBOARD_MINUTES).clamp(1, MAX_DASHBOARD_MINUTES);
            let d = crate::telemetry::dashboard(store, now_ms(), minutes * 60).await;
            match serde_json::to_value(&d) {
                Ok(mut v) => {
                    if let Some(o) = v.as_object_mut() { o.remove("users"); }
                    response("200 OK", &v)
                }
                Err(e) => error_response("500 Internal Server Error", e.to_string()),
            }
        }
        "/v1/read/logs" => {
            let minutes: u64 = q("minutes").and_then(|v| v.parse().ok()).unwrap_or(DEFAULT_DASHBOARD_MINUTES).clamp(1, MAX_DASHBOARD_MINUTES);
            let limit: u64 = q("limit").and_then(|v| v.parse().ok()).unwrap_or(50).clamp(1, 200);
            let Some(url) = crate::telemetry::clickhouse_url() else {
                return response("200 OK", &serde_json::json!({"logs": [], "telemetry_error": "telemetry backend not configured"}));
            };
            let mut filter = String::new();
            if let Some(qs) = q("q").filter(|s| !s.is_empty()) {
                let esc = qs.replace('\\', "\\\\").replace('\'', "\\'");
                filter = format!(" AND message LIKE '%{esc}%'");
            }
            let sql = format!(
                "SELECT toUnixTimestamp64Milli(ts) AS t, host, event, ifname, message \
                 FROM wavetail.otlp_logs \
                 WHERE ts > now() - INTERVAL {minutes} MINUTE{filter} \
                 ORDER BY ts DESC LIMIT {limit} FORMAT JSONEachRow"
            );
            match crate::persist::clickhouse_post(&url, &sql).await {
                Ok(text) => {
                    let mut logs = Vec::new();
                    for line in text.lines() {
                        let line = line.trim();
                        if line.is_empty() { continue; }
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) { logs.push(v); }
                    }
                    response("200 OK", &serde_json::json!({ "logs": logs }))
                }
                Err(e) => response("200 OK", &serde_json::json!({ "logs": [], "telemetry_error": e })),
            }
        }
        _ => error_response("404 Not Found", "unknown read route"),
    }
}

/// Read-only routes are for operators (API keys / controller cert), not
/// AP agents. APs push their observations through `/v1/agent/*` and pull
/// only their own desired-state template.
async fn handle_read_route(
    store: &Arc<StateStore>,
    config: &ConfigManager,
    method: &str,
    path: &str,
    cn: Option<&str>,
    is_admin: bool,
    api_auth: Option<&(String, crate::auth::Role)>,
    redact_query: bool,
) -> Vec<u8> {
    let path_only = path_without_query(path);
    let read_config = path_only == "/v1/read/config";
    if cn.is_some() && !is_admin && api_auth.is_none() {
        return error_response("403 Forbidden", "access point certificate has no read access");
    }
    if read_config && api_auth.is_none() && !is_admin {
        return error_response("403 Forbidden", "API key required to read configuration");
    }
    if cn.is_none() && api_auth.is_none() {
        return error_response("403 Forbidden", "client certificate or API key required");
    }
    if method != "GET" {
        return error_response("405 Method Not Allowed", "read routes are GET only");
    }
    let redact = if is_admin && api_auth.is_none() {
        redact_query
    } else {
        api_auth
            .is_some_and(|(_, role)| role.needs_redacted_config())
            || redact_query
    };
    route_read(store, config, path, redact).await
}

/// How long a kept-alive connection may sit idle before the server closes
/// it; the agent reuses connections continuously, browsers occasionally.
const KEEP_ALIVE_IDLE: std::time::Duration = std::time::Duration::from_secs(120);

fn resp_is_ok(resp: &[u8]) -> bool {
    resp.starts_with(b"HTTP/1.1 200")
}

fn config_route_changed(path_only: &str, ok: bool) -> bool {
    ok && matches!(
        path_only,
        "/v1/config/commit"
            | "/v1/config/rollback"
            | "/v1/config/git/pull"
            | "/v1/config/confirm"
    )
}

async fn route_one(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    store: &Arc<StateStore>,
    config: &Arc<ConfigManager>,
    cn: Option<&str>,
    is_admin: bool,
    peer_ip: Option<IpAddr>,
) -> Result<(Vec<u8>, bool, ClientPersistence), ()> {
    let Ok((method, path, body, persistence, headers)) = read_request(tls).await else { return Err(()) };
    // Bearer API-key auth (automation/MCP): role gates read/config access
    // and basic client operations; admin keys run the full workflow.
    // Certificate identity (cn) takes precedence when present.
    let api_auth = api_key_auth(config, &headers);
    let api_actor = api_auth.as_ref().map(|(n, _)| format!("api-key:{n}"));
    let path_only = path_without_query(&path);
    let redact_query = query_requests_redaction(&path);
    let (response, config_changed) = if path.starts_with("/v1/read/") {
        (
            handle_read_route(
                store,
                config,
                &method,
                &path,
                cn,
                is_admin,
                api_auth.as_ref(),
                redact_query,
            )
            .await,
            false,
        )
    } else if path == "/v1/agent/transport" && method == "POST" {
        let local = tls.get_ref().0.local_addr().ok()
            .and_then(|a| normalize_endpoint_ip(a.ip()).parse().ok());
        if let (Some(ap), Some(local)) = (cn.filter(|_| !is_admin), local) {
            let ap = ap.to_owned();
            let s = Arc::clone(store);
            match tokio::task::spawn_blocking(move || crate::ap_transport::exchange(&s, &ap, &body, local)).await {
                Ok(Ok((result, updated))) => (response("200 OK", &result), updated),
                Ok(Err(e)) => {
                    eprintln!("agent transport: {e}");
                    (error_response("403 Forbidden", "transport unavailable"), false)
                }
                Err(_) => (error_response("503 Service Unavailable", "transport unavailable"), false),
            }
        } else {
            (error_response("403 Forbidden", "AP certificate required"), false)
        }
    } else if path == "/v1/admin/reload" && method == "POST" {
        if is_admin {
            match config.reload_from_file(cn.unwrap_or("unknown")) {
                Ok(outcome) => (
                    response(
                        "200 OK",
                        &serde_json::json!({"status": "reloaded", "outcome": outcome}),
                    ),
                    true,
                ),
                Err(e) => (error_response("400 Bad Request", e), false),
            }
        } else {
            (error_response("403 Forbidden", "controller certificate required"), false)
        }
    } else if let (true, Some(actor), Some(role)) = (cn.is_none(), api_actor.as_ref(), api_auth.as_ref()) {
        // Bearer-authenticated request: role gates the config workflow and
        // basic client operations.
        if !api_role_allows(role.1, &method, &path) {
            (error_response("403 Forbidden", "api key role does not permit this route"), false)
        } else if path_only.starts_with("/v1/config") {
            let redact = role.1.needs_redacted_config() || redact_query;
            let resp = route_config_inner(config, &method, path_only, &body, true, Some(actor), redact);
            let changed = config_route_changed(path_only, resp_is_ok(&resp));
            (resp, changed)
        } else if path_only.starts_with("/v1/admin/") {
            let resp = route_inner(store, &method, path_only, &body, true, Some(actor), peer_ip, Some(config)).await;
            (resp, false)
        } else {
            (error_response("404 Not Found", "unknown route"), false)
        }
    } else if path_only.starts_with("/v1/config") {
        let resp = route_config_inner(config, &method, path_only, &body, is_admin, cn, redact_query);
        let changed = config_route_changed(path_only, resp_is_ok(&resp));
        (resp, changed)
    } else {
        let resp = route_inner(store, &method, &path, &body, is_admin, cn, peer_ip, Some(config)).await;
        let changed = resp_is_ok(&resp) && path_only == "/v1/ui/config/commit";
        (resp, changed)
    };
    Ok((response, config_changed, persistence))
}

async fn handle_conn(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    store: Arc<StateStore>,
    config: Arc<ConfigManager>,
    lan_ip: String,
) {
    let Ok(mut tls) = acceptor.accept(stream).await else {
        return;
    };
    let cn = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|cert| cert_cn(cert.as_ref()));
    let is_admin = cn.as_deref().is_some_and(|s| s.starts_with("controller"));
    let peer_ip = tls.get_ref().0.peer_addr().ok().map(|a| a.ip());
    let local_ip = tls.get_ref().0.local_addr().ok().map(|a| a.ip());
    // The endpoint identity rides the TLS peer cert and cannot change
    // mid-connection, so it is recorded once and seeds the first reconcile.
    let mut changed = match (cn.as_deref(), peer_ip) {
        (Some(cn), Some(ip)) if !is_admin => record_ap_endpoint(&store, cn, ip, local_ip),
        _ => false,
    };
    // Keep-alive: agents pool connections and send many requests on one TLS
    // session; each request is answered inline. The loop ends when the
    // client asks to close (legacy clients do), on EOF, on an
    // unreadable/oversized request, or on KEEP_ALIVE_IDLE silence.
    for _ in 0..10_000 {
        match tokio::time::timeout(
            KEEP_ALIVE_IDLE,
            route_one(&mut tls, &store, &config, cn.as_deref(), is_admin, peer_ip),
        )
        .await
        {
            Ok(Ok((response, changed_now, persistence))) => {
                if tls.write_all(&response).await.is_err() || tls.flush().await.is_err() {
                    break;
                }
                // A pooled agent connection may remain open indefinitely.
                // Apply endpoint/key changes as soon as the reply is sent.
                if changed || changed_now {
                    changed = false;
                    if let Err(e) = crate::tunnel_state::reconcile(&store, &lan_ip).await {
                        eprintln!("API tunnel reconcile failed: {e}");
                    }
                }
                if persistence == ClientPersistence::Close {
                    break;
                }
            }
            _ => break,
        }
    }
    if changed {
        let _ = crate::tunnel_state::reconcile(&store, &lan_ip).await;
    }
    let _ = tls.shutdown().await;
}

/// Run the admin/API server. Client certificates are verified when presented,
/// but the listener also accepts unauthenticated TLS for the browser UI.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn run_api_server(
    addr: SocketAddr,
    acceptor: TlsAcceptor,
    store: Arc<StateStore>,
    config: Arc<ConfigManager>,
    lan_ip: String,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (tcp, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let store = store.clone();
        let config = config.clone();
        let lan_ip = lan_ip.clone();
        tokio::spawn(async move {
            handle_conn(tcp, acceptor, store, config, lan_ip).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body_json(resp: &[u8]) -> serde_json::Value {
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        serde_json::from_slice(&resp[split + 4..]).unwrap()
    }

    fn status(resp: &[u8]) -> String {
        String::from_utf8_lossy(resp).lines().next().unwrap_or("").to_string()
    }

    #[tokio::test]
    async fn floorplan_import_route_requires_admin_and_runs_worker() {
        let store = StateStore::new("controller0");
        let body = br#"{"format":"svg","filename":"a.svg","data_base64":"PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIxMG0iIGhlaWdodD0iNW0iIHZpZXdCb3g9IjAgMCAxMDAgNTAiPjxsaW5lIHgxPSIwIiB5MT0iMCIgeDI9IjEwMCIgeTI9IjAiLz48L3N2Zz4="}"#;
        let denied = route(&store, "POST", "/v1/floorplan/import", body, false, Some("ap1"), None).await;
        assert!(String::from_utf8_lossy(&denied).contains("403"));
        let ok = route(&store, "POST", "/v1/floorplan/import", body, true, Some("controller0"), None).await;
        let text = String::from_utf8_lossy(&ok);
        assert!(text.contains("200 OK"), "{text}");
        assert!(text.contains("\"floors\""), "{text}");
    }

    #[tokio::test]
    async fn prometheus_metrics_require_admin_and_expose_state() {
        let store = StateStore::new("controller0");
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
            serde_json::json!("10.0.0.1"), None,
        );
        let denied = route(&store, "GET", "/metrics", b"", false, Some("ap1"), None).await;
        assert!(status(&denied).contains("403"));
        let ok = route(&store, "GET", "/metrics", b"", true, Some("controller0"), None).await;
        let text = String::from_utf8_lossy(&ok);
        assert!(text.contains("200 OK"));
        assert!(text.contains("wavetail_controller_up 1"));
        assert!(text.contains("wavetail_ap_status"));
    }

    #[tokio::test]
    async fn health_is_available_to_ap_cert() {
        let store = StateStore::new("controller0");
        let resp = route(&store, "GET", "/health", b"", false, None, None).await;
        assert!(status(&resp).contains("200"));
        assert_eq!(body_json(&resp)["ok"], true);
    }

    #[tokio::test]
    async fn state_routes_require_controller_cert() {
        let store = StateStore::new("controller0");
        let set_body = br#"{"key":{"kind":"user_field","client":"aa","field":"ap"},"value":"ap1"}"#;
        let denied = route(&store, "POST", "/v1/state/set", set_body, false, Some("ap1"), None).await;
        assert!(status(&denied).contains("403"));
        let ok = route(&store, "POST", "/v1/state/set", set_body, true, Some("controller0"), None).await;
        assert!(status(&ok).contains("200"));
        let get_body = br#"{"key":{"kind":"user_field","client":"aa","field":"ap"}}"#;
        let got = route(&store, "POST", "/v1/state/get", get_body, true, Some("controller0"), None).await;
        assert_eq!(body_json(&got)["value"], "ap1");
    }

    #[tokio::test]
    async fn ap_state_set_proto_only_writes_own_ap_key() {
        use prost::Message as _;
        let store = StateStore::new("controller0");
        let req = |client: &str, field: &str| {
            crate::agent_bus_pb::StateSetRequest {
                client: client.into(),
                field: field.into(),
                value: "crash".into(),
                ttl_ms: 1000,
            }
            .encode_to_vec()
        };
        let own = route_proto(
            &store, "POST", "/v1/state/set", &req("ap:ap1", "pstore"),
            false, Some("ap1"), None, None,
        ).await;
        assert!(status(&own).contains("200"));
        assert!(store.get(
            &StateKey::UserField { client: "ap:ap1".into(), field: "pstore".into() },
            now_ms(),
        ).is_some());

        for (client, field) in [("ap:ap2", "pstore"), ("ap:ap1", "profile")] {
            let denied = route_proto(
                &store, "POST", "/v1/state/set", &req(client, field),
                false, Some("ap1"), None, None,
            ).await;
            assert!(status(&denied).contains("403"), "{client}/{field}: {}", String::from_utf8_lossy(&denied));
        }
        assert!(store.get(
            &StateKey::UserField { client: "ap:ap2".into(), field: "pstore".into() },
            now_ms(),
        ).is_none());
        assert!(store.get(
            &StateKey::UserField { client: "ap:ap1".into(), field: "profile".into() },
            now_ms(),
        ).is_none());

        let admin = route_proto(
            &store, "POST", "/v1/state/set", &req("ap:ap2", "pstore"),
            true, Some("controller0"), None, None,
        ).await;
        assert!(status(&admin).contains("200"));
    }

    #[tokio::test]
    async fn proto_transport_reports_wireguard_key_change_for_reconcile() {
        use prost::Message as _;
        let store = StateStore::new("controller0");
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({"ap_wireguard": true}),
            None,
        );
        let root = std::env::temp_dir().join(format!("wavetail-proto-transport-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bin = root.join("bin");
        let key_dir = root.join("transport");
        std::fs::create_dir_all(&bin).unwrap();
        let wg = bin.join("wg");
        let genkey = format!("{}E=", "A".repeat(42));
        let pubkey = format!("{}E=", "B".repeat(42));
        std::fs::write(
            &wg,
            format!(
                "#!/bin/sh\ncase \"$1\" in\n  genkey) printf '%s\\n' '{genkey}' ;;\n  pubkey) printf '%s\\n' '{pubkey}' ;;\n  *) exit 0 ;;\nesac\n",
            ),
        ).unwrap();
        std::fs::set_permissions(&wg, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        struct PathGuard(Option<std::ffi::OsString>);
        impl Drop for PathGuard {
            fn drop(&mut self) {
                if let Some(p) = self.0.take() {
                    std::env::set_var("PATH", p);
                }
            }
        }
        let old_path = std::env::var_os("PATH");
        let mut paths = vec![bin.clone()];
        paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
        std::env::set_var("PATH", std::env::join_paths(paths).unwrap());
        let _path_guard = PathGuard(old_path);
        let _dir_guard = crate::ap_transport::TestTransportDirGuard::new(key_dir);
        let ap_key = format!("{}E=", "C".repeat(42));
        let encode = |key: &str| crate::agent_bus_pb::TransportRequest {
            mode: "wireguard".into(),
            public_key: key.into(),
        }.encode_to_vec();
        let local: IpAddr = "10.0.0.44".parse().unwrap();
        let (resp, changed) = route_proto_changed(
            &store, "POST", "/v1/agent/transport", &encode(&ap_key),
            false, Some("ap1"), None, Some(local),
        ).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&resp));
        assert!(changed, "first AP WireGuard key must trigger tunnel reconcile");
        let stored = store.get(
            &StateKey::UserField { client: "ap:ap1".into(), field: "wireguard_public_key".into() },
            now_ms(),
        );
        assert_eq!(stored.as_ref().and_then(|v| v.as_str()), Some(ap_key.as_str()));
        let (_, changed_again) = route_proto_changed(
            &store, "POST", "/v1/agent/transport", &encode(&ap_key),
            false, Some("ap1"), None, Some(local),
        ).await;
        assert!(!changed_again, "unchanged key must not reconcile again");
        let rotated = format!("{}E=", "D".repeat(42));
        let (_, changed_rotated) = route_proto_changed(
            &store, "POST", "/v1/agent/transport", &encode(&rotated),
            false, Some("ap1"), None, Some(local),
        ).await;
        assert!(changed_rotated, "rotated key must trigger tunnel reconcile");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn pmksa_get_rejects_open_profile_on_ap() {
        let store = StateStore::new("controller0");
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifname": "w2v5", "ssid": "guest", "encryption": "open",
                "ft": true,
            }),
            None,
        );
        let body = br#"{"mac":"02:00:00:00:00:aa","iface":"w2v5"}"#;
        let resp = route(&store, "POST", "/v1/agent/pmksa/get", body, false, Some("ap1"), None).await;
        assert!(status(&resp).contains("200"));
        assert!(body_json(&resp)["pmksa"].is_null());
    }

    #[tokio::test]
    async fn pmk_lookup_for_ap_is_scoped_to_local_keyed_ssids() {
        let store = StateStore::new("controller0");
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifname": "w2v5", "ssid": "lab-psk", "encryption": "wpa2-psk",
            }),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio1".into() },
            serde_json::json!({
                "ifname": "w5v5", "ssid": "guest-open", "encryption": "open",
            }),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifname": "w2v5", "ssid": "other-psk", "encryption": "wpa2-psk",
            }),
            None,
        );
        for (ssid, pmk) in [("lab-psk", "11"), ("guest-open", "22"), ("other-psk", "33")] {
            store.set_local(
                StateKey::Pmk { client: "02:00:00:00:00:aa".into(), pmkid: ssid.into() },
                serde_json::json!({"pmk": pmk}),
                None,
            );
        }
        let ask = |client: &str, ssid: &str| {
            serde_json::json!({"client": client, "pmkid": ssid}).to_string()
        };

        let resp = route(
            &store, "POST", "/v1/pmk/get",
            ask("02:00:00:00:00:aa", "lab-psk").as_bytes(),
            false, Some("ap1"), None,
        ).await;
        assert!(status(&resp).contains("200"));
        assert_eq!(body_json(&resp)["value"]["pmk"], "11");

        for ssid in ["other-psk", "unknown-ssid", "guest-open"] {
            let resp = route(
                &store, "POST", "/v1/pmk/get",
                ask("02:00:00:00:00:aa", ssid).as_bytes(),
                false, Some("ap1"), None,
            ).await;
            assert!(status(&resp).contains("200"));
            assert!(body_json(&resp)["value"].is_null(), "AP1 must not get {ssid}");
        }

        let resp = route(
            &store, "POST", "/v1/pmk/get",
            ask("not-a-mac", "lab-psk").as_bytes(),
            false, Some("ap1"), None,
        ).await;
        assert!(status(&resp).contains("400"));

        // The controller certificate keeps the global PMK lookup for CLI use.
        let resp = route(
            &store, "POST", "/v1/pmk/get",
            ask("02:00:00:00:00:aa", "other-psk").as_bytes(),
            true, Some("controller0"), None,
        ).await;
        assert!(status(&resp).contains("200"));
        assert_eq!(body_json(&resp)["value"]["pmk"], "33");
    }
}

#[cfg(test)]
mod agent_tests {
    use super::*;

    #[tokio::test]
    async fn proto_agent_request_refreshes_last_contact() {
        use prost::Message as _;
        let store = StateStore::new("controller0");
        let before = now_ms();
        let body = crate::agent_bus_pb::BfdReport {
            peer: "10.0.0.45".into(),
            up: true,
        }
        .encode_to_vec();
        let resp = route_proto(
            &store,
            "POST",
            "/v1/agent/bfd",
            &body,
            false,
            Some("ap1"),
            Some("10.0.0.43".parse().unwrap()),
            None,
        )
        .await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
        let last = store
            .ap_field_get("ap1", "last_contact", now_ms())
            .and_then(|v| v.as_u64())
            .expect("protobuf agent request must refresh last_contact");
        assert!(last >= before);
    }

    #[tokio::test]
    async fn proto_client_and_eapol_return_relay_frames_and_push_key_install() {
        use prost::Message as _;
        let store = StateStore::new("relay-api");
        let client = [0x02u8, 0, 0, 0, 0, 0x61];
        let bssid = [0x02u8, 0, 0, 0, 0, 0x62];
        let client_s = crate::splitmac::mac_str(&client);
        let bssid_s = crate::splitmac::mac_str(&bssid);
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": bssid_s}),
            None,
        );
        store.set_local(
            StateKey::UserField {
                client: "ap:ap2".into(),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({
                "ifaces": "default_radio0",
                "ifname": "phy0-ap0",
                "ssid": "wavetail-keyed",
                "encryption": "psk2",
                "key": "hunter2",
                "tunnel_mode": "local-breakout",
                "controller_handshake": true,
            }),
            None,
        );
        crate::agent_bus::clear_pending_pushes(store.controller_id(), "ap2");
        let _ = crate::dataplane::take_test_raw_frames();
        let assoc = crate::agent_bus_pb::ClientAssocReport {
            mac: client_s.clone(),
            vlan: 100,
            band: "2g".into(),
            ssid: "wavetail-keyed".into(),
            iface: "phy0-ap0".into(),
            authorized: false,
            new_assoc: true,
            assoc_mono_ms: 0,
            sent_mono_ms: 0,
            authorized_mono_ms: 0,
            boot_id: String::new(),
            ft: false,
            akm: 0,
            psk_name: String::new(),
        }
        .encode_to_vec();
        let resp = route_proto(
            &store, "POST", "/v1/agent/client", &assoc,
            false, Some("ap2"), None, None,
        ).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let msg = crate::agent_bus_pb::ClientResponse::decode(&resp[split + 4..]).unwrap();
        assert!(msg.ok, "client route ok");
        assert!(msg.m1_sent, "M1 generated");
        assert_eq!(msg.frames.len(), 1, "relayed M1 returned to the agent");
        let m1_raw = msg.frames[0].clone();
        assert_eq!(&m1_raw[24..32], &[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        assert!(crate::dataplane::take_test_raw_frames().is_empty(),
                "non-split relay must not raw-inject M1");
        let ek = crate::ptk::EapolKey::parse(&m1_raw[32..]).unwrap();
        let m1_rc = u64::from_be_bytes(ek.replay);
        let pmk = crate::ptk::pmk_from_psk("hunter2", "wavetail-keyed");
        let snonce = [7u8; 32];
        let ptk = crate::ptk::derive_ptk(&pmk, &bssid, &client, &ek.nonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let rsn = [
            0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x0c, 0x00,
        ];
        let m2 = crate::ptk::build_eapol_key(
            0x0008 | 0x0100 | 2, 16, m1_rc, &snonce, &rsn,
            Some(&kck), bssid, client,
        );
        let report = crate::agent_bus_pb::EapolReport {
            src: client_s.clone(),
            dst: bssid_s.clone(),
            frame: m2[14..].to_vec(),
            iface: "phy0-ap0".into(),
        }
        .encode_to_vec();
        let resp = route_proto(
            &store, "POST", "/v1/agent/eapol", &report,
            false, Some("ap2"), None, None,
        ).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let msg = crate::agent_bus_pb::EapolResponse::decode(&resp[split + 4..]).unwrap();
        assert!(msg.ok, "M2 accepted");
        assert!(msg.authorize.is_empty(), "authorize deferred to M4");
        assert_eq!(msg.frames.len(), 1, "M3 returned to the agent");
        assert_eq!(&msg.frames[0][24..32], &[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        assert!(crate::dataplane::take_test_raw_frames().is_empty(),
                "non-split relay must not raw-inject M3");
        let now = crate::now_ms();
        let m3_rc = store.eapol_tx_replay(&client_s, now).unwrap();
        let m4 = crate::ptk::build_eapol_key(
            0x0008 | 0x0100 | 0x0200 | 2, 16, m3_rc, &[0u8; 32], &[],
            Some(&kck), bssid, client,
        );
        let report4 = crate::agent_bus_pb::EapolReport {
            src: client_s.clone(),
            dst: bssid_s,
            frame: m4[14..].to_vec(),
            iface: "phy0-ap0".into(),
        }
        .encode_to_vec();
        let resp = route_proto(
            &store, "POST", "/v1/agent/eapol", &report4,
            false, Some("ap2"), None, None,
        ).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let msg = crate::agent_bus_pb::EapolResponse::decode(&resp[split + 4..]).unwrap();
        assert!(msg.ok, "M4 accepted");
        assert!(msg.authorize.is_empty(), "hostapd authorize is part of key install");
        assert!(msg.frames.is_empty(), "M4 produces no wire frame");
        let pushes = crate::agent_bus::pending_push_messages(store.controller_id(), "ap2");
        assert_eq!(pushes.len(), 1, "M4 pushes key install: {pushes:?}");
        assert_eq!(pushes[0].0, "/v1/agent/install_key");
        let key = crate::agent_bus_pb::InstallKeyPush::decode(pushes[0].1.as_slice()).unwrap();
        assert_eq!(key.mac, client_s);
        assert_eq!(key.iface, "phy0-ap0");
        assert_eq!(key.suite, "ccmp");
        assert_eq!(key.tk, ptk[32..48].to_vec());
        crate::agent_bus::clear_pending_pushes(store.controller_id(), "ap2");
    }

    #[tokio::test]
    async fn ap_gets_own_desired_profile_only() {
        let store = StateStore::new("controller0");
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ssid": "wavetail-lab", "encryption": "psk2", "key": "secret"}),
            None,
        );
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("200 OK"));
        assert!(text.contains("wavetail-lab"));
        let other = route(&store, "GET", "/v1/agent/desired", b"", false, Some("other-ap"), None).await;
        assert!(!String::from_utf8_lossy(&other).contains("wavetail-lab"));
    }
}

#[cfg(test)]
mod http_tests {
    use super::*;

    fn parse(data: &[u8]) -> Result<(String, String, Vec<u8>), String> {
        // expose read_request logic without TLS by testing the parser inline
        let header_end = data.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no header end")?;
        let header = String::from_utf8_lossy(&data[..header_end]).to_string();
        let mut lines = header.split("\r\n");
        let first = lines.next().ok_or("empty")?;
        let mut parts = first.split_whitespace();
        let method = parts.next().ok_or("no method")?.to_string();
        let path = parts.next().ok_or("no path")?.to_string();
        let mut content_length = 0usize;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = value.trim().parse().map_err(|_| "bad length")?;
                }
            }
        }
        let body_all = &data[header_end + 4..];
        if body_all.len() < content_length {
            return Err("short body".into());
        }
        let body = body_all[..content_length].to_vec();
        Ok((method, path, body))
    }

    #[test]
    fn parses_get_with_no_body() {
        let (method, path, body) = parse(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(method, "GET");
        assert_eq!(path, "/health");
        assert!(body.is_empty());
        // Agents pool connections: responses must advertise keep-alive so
        // the client keeps the TLS session open instead of reconnecting.
        let resp = response("200 OK", &serde_json::json!({"ok": true}));
        let head = String::from_utf8_lossy(&resp).into_owned();
        assert!(head.contains("Connection: keep-alive"), "{head}");
        assert!(!head.contains("Connection: close"), "{head}");
        let err = error_response("400 Bad Request", "nope");
        assert!(String::from_utf8_lossy(&err).contains("Connection: keep-alive"));
        let txt = text_response("200 OK", "text/plain", "x");
        assert!(String::from_utf8_lossy(&txt).contains("Connection: keep-alive"));
    }

    #[test]
    fn parses_post_with_body() {
        let raw = b"POST /v1/state/get HTTP/1.1\r\nContent-Length: 7\r\n\r\n{\"k\":1}";
        let (method, path, body) = parse(raw).unwrap();
        assert_eq!(method, "POST");
        assert_eq!(path, "/v1/state/get");
        assert_eq!(body, b"{\"k\":1}");
    }

    #[test]
    fn agent_connection_records_endpoint() {
        let store = StateStore::new("ctl");
        let ip: IpAddr = "10.0.0.43".parse().unwrap();
        let local: IpAddr = "10.0.0.44".parse().unwrap();
        assert!(record_ap_endpoint(&store, "ap1", ip, Some(local)));
        assert!(!record_ap_endpoint(&store, "ap1", ip, Some(local)));
        let v = store
            .get(
                &StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
                now_ms(),
            )
            .unwrap();
        assert_eq!(v, "10.0.0.43");
        let v = store
            .get(
                &StateKey::UserField { client: "ap:ap1".into(), field: "local_endpoint:ctl".into() },
                now_ms(),
            )
            .unwrap();
        assert_eq!(v, "10.0.0.44");
        let ip6: IpAddr = "2001:db8::43".parse().unwrap();
        let local6: IpAddr = "2001:db8::44".parse().unwrap();
        assert!(record_ap_endpoint(&store, "ap1", ip6, Some(local6)));
        let v = store
            .get(
                &StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
                now_ms(),
            )
            .unwrap();
        assert_eq!(v, "2001:db8::43");
        let v = store
            .get(
                &StateKey::UserField { client: "ap:ap1".into(), field: "local_endpoint:ctl".into() },
                now_ms(),
            )
            .unwrap();
        assert_eq!(v, "2001:db8::44");
        let mapped: IpAddr = "::ffff:10.0.0.44".parse().unwrap();
        assert!(record_ap_endpoint(&store, "ap1", mapped, None));
        let v = store
            .get(
                &StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
                now_ms(),
            )
            .unwrap();
        assert_eq!(v, "10.0.0.44");
    }

    #[test]
    fn header_case_insensitive_content_length() {
        let raw = b"POST /x HTTP/1.1\r\ncontent-length: 3\r\n\r\nabc";
        let (_, _, body) = parse(raw).unwrap();
        assert_eq!(body, b"abc");
    }

    #[test]
    fn missing_header_end_is_error() {
        assert!(parse(b"GET /x HTTP/1.1\r\nHost: x\r\n").is_err());
    }
}

#[cfg(test)]
mod desired_state_tests {
    use super::*;
    use crate::StateKey;

    fn split_body(resp: &[u8]) -> &[u8] {
        match resp.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(i) => &resp[i + 4..],
            None => resp,
        }
    }

    #[tokio::test]
    async fn binding_assigns_deterministic_client_owner() {
        let store = StateStore::new("ctl");
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        let body = br#"{"mac":"02:00:00:00:00:02","ipv4":"10.0.100.50"}"#;
        let peer: std::net::IpAddr = "10.0.0.43".parse().unwrap();
        let resp = route(&store, "POST", "/v1/agent/binding", body, false, Some("ap1"), Some(peer)).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["owner"], "controller1");
        let owner = store
            .get(
                &StateKey::UserField { client: "02:00:00:00:00:02".into(), field: "owner".into() },
                now_ms(),
            )
            .unwrap();
        assert_eq!(owner, "controller1");
        // Owner uplink failure -> healthy peer takes upstream/proxy via EVPN.
        store.set_local(
            StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "controller:controller0".into(), field: "uplink".into() },
            serde_json::json!(true),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "controller:controller1".into(), field: "uplink".into() },
            serde_json::json!(false),
            None,
        );
        let resp = route(&store, "POST", "/v1/agent/binding", body, false, Some("ap1"), Some(peer)).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["owner"], "controller1");
        assert_eq!(json["upstream"]["forward_via"], "controller0");
    }

    #[tokio::test]
    async fn bfd_reports_match_per_controller_local_endpoint() {
        let store = StateStore::new("controller0");
        store.set_local(
            StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "local_endpoint:controller0".into() },
            serde_json::json!("10.0.0.44"),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "local_endpoint:controller1".into() },
            serde_json::json!("10.0.0.45"),
            None,
        );
        let peer: IpAddr = "10.0.0.43".parse().unwrap();
        let other = route(
            &store, "POST", "/v1/agent/bfd",
            br#"{"peer":"10.0.0.45","up":false}"#,
            false, Some("ap1"), Some(peer),
        ).await;
        let split = other.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&other[split + 4..]).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(
            store.get(
                &StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller1".into() },
                now_ms(),
            ),
            Some(serde_json::json!(false)),
            "each controller must accept the AP's BFD report for every peer endpoint"
        );
        let ok = route(
            &store, "POST", "/v1/agent/bfd",
            br#"{"peer":"10.0.0.44","up":true}"#,
            false, Some("ap1"), Some(peer),
        ).await;
        let split = ok.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&ok[split + 4..]).unwrap();
        assert_eq!(json["ok"], true);
        assert!(json.get("ignored").is_none());
        assert_eq!(
            store.get(
                &StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller0".into() },
                now_ms(),
            ),
            Some(serde_json::json!(true))
        );
    }

    #[tokio::test]
    async fn owner_epoch_increments_on_owner_change() {
        let store = StateStore::new("ctl");
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() },
            serde_json::json!(["controller0"]), None,
        );
        let body = br#"{"mac":"02:00:00:00:00:02","ipv4":"10.0.0.9"}"#;
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        let resp = route(&store, "POST", "/v1/agent/binding", body, false, Some("ap1"), Some(peer)).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["owner"], "controller0");
        assert_eq!(json["owner_epoch"], 1);
        // Same owner again: epoch stays 1.
        let resp = route(&store, "POST", "/v1/agent/binding", body, false, Some("ap1"), Some(peer)).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["owner_epoch"], 1);
        // Owner changes: epoch increments.
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() },
            serde_json::json!(["controller1"]), None,
        );
        let resp = route(&store, "POST", "/v1/agent/binding", body, false, Some("ap1"), Some(peer)).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["owner"], "controller1");
        assert_eq!(json["owner_epoch"], 2);
        let epoch = store.get(&StateKey::UserField { client: "02:00:00:00:00:02".into(), field: "owner_epoch".into() }, now_ms()).unwrap();
        assert_eq!(epoch, serde_json::json!(2));
    }

    #[tokio::test]
    async fn agent_ap_info_report_resolves_profiles() {
        let store = StateStore::new("controller0");
        let cfg = r#"site "lab" {
    country "NL"
}
radio-profiles {
    radio-profile "r5" {
        htmode "HE80"
    }
}
ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
    }
}
ap-groups {
    ap-group "g" {
        site "lab"
        radio "5g" {
            ssid "p"
            radio-profile "r5"
        }
    }
}
ap "a1" {
    site "lab"
    ap-group "g"
}
"#;
        store.set_local(
            StateKey::UserField { client: "fleet".into(), field: "active".into() },
            serde_json::json!(cfg),
            None,
        );
        let body = serde_json::json!({"model":"test","radios":[{"phy":"phy24","band":"5g","uci_section":"radio0"}]}).to_string();
        let resp = route(&store, "POST", "/v1/agent/ap-info", body.as_bytes(), false, Some("a1"), None).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"), "{}", String::from_utf8_lossy(&resp));
        let now = crate::now_ms();
        let info = store.get(&StateKey::UserField { client: "ap:a1".into(), field: "ap_info".into() }, now).unwrap();
        assert_eq!(info["model"], "test");
        let prof = store.get(&StateKey::UserField { client: "ap:a1".into(), field: "profile:default_radio0".into() }, now)
            .expect("agent ap_info must trigger profile resolution");
        assert_eq!(prof["band"], "5g");
        assert_eq!(prof["htmode"], "HE80");
        let bad = route(&store, "POST", "/v1/agent/ap-info", br#"{"model":"x"}"#, false, Some("a1"), None).await;
        assert!(String::from_utf8_lossy(&bad).contains("400"));
    }

    #[tokio::test]
    async fn desired_profile_includes_all_fields() {
        let store = StateStore::new("ctl");
        store.set_local(
            StateKey::UserField { client: "ap:dev1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ssid": "net1", "encryption": "psk2", "key": "hunter2", "enabled": true}),
            None,
        );
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("dev1"), None).await;
        let body = String::from_utf8_lossy(&resp);
        for needle in ["net1", "psk2", "hunter2", "default_radio0", "enabled"] {
            assert!(body.contains(needle), "missing {needle} in {body}");        }
    }

    #[tokio::test]
    async fn desired_profile_enables_ftm_responder_only_for_capable_bss() {
        let store = StateStore::new("ctl-ftm");
        store.set_local(
            StateKey::UserField { client: "ap:dev1".into(), field: "profile:w6v5".into() },
            serde_json::json!({"ifaces": "w6v5", "ifname": "w6v5", "ssid": "net", "encryption": "psk2", "key": "hunter2"}),
            None,
        );
        let inv = serde_json::json!([{
            "ifname": "w6v5", "bssid": "02:00:00:00:00:01", "ssid": "net",
            "op_class": 134, "channel": 5, "ftm_responder": true,
        }]).to_string();
        let r = route(&store, "POST", "/v1/agent/bss-inventory", inv.as_bytes(), false, Some("dev1"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 200"));
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("dev1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let desired: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(desired["profiles"][0]["ftm_responder"], true, "{desired}");
    }

    /// Steer environment: two same-SSID 5 GHz APs 5 m apart on one floor,
    /// a client on ap1 with beacon observations, band and steer state.
    async fn steer_setup(tag: &str, client_band: &str, own_rcpi: u32, other_rcpi: u32) -> StateStore {
        let store = StateStore::new(tag);
        for (ap, bssid) in [("ap1", "02:00:00:00:10:01"), ("ap2", "02:00:00:00:10:02")] {
            let body = serde_json::json!([{
                "ifname": "w5", "bssid": bssid, "ssid": "net",
                "op_class": 128, "channel": 36,
            }]).to_string();
            let r = route(&store, "POST", "/v1/agent/bss-inventory", body.as_bytes(), false, Some(ap), None).await;
            assert!(r.starts_with(b"HTTP/1.1 200"));
        }
        let fp = crate::rf::Floorplan {
            floor: "1".into(), site: "s".into(), holes: vec![], name: "F".into(),
            width_m: 50.0, height_m: 50.0, image_svg: None,
            background: None,
            walls: vec![],
            ap_placements: vec![
                placement("ap1", 5.0, 5.0),
                placement("ap2", 10.0, 5.0),
            ],
            areas: Vec::new(),
            default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0,
        };
        crate::rf::save_floorplan(&store, &fp).unwrap();
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ap".into() },
            serde_json::json!("ap1"), None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "band".into() },
            serde_json::json!(client_band), None,
        );
        let rep = serde_json::json!({
            "ifname": "w5", "client": "02:00:00:00:00:01",
            "reports": [
                {"bssid": "02:00:00:00:10:01", "rcpi": own_rcpi},
                {"bssid": "02:00:00:00:10:02", "rcpi": other_rcpi},
            ],
        }).to_string();
        let r = route(&store, "POST", "/v1/agent/beacon-report", rep.as_bytes(), false, Some("ap1"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 200"));
        store
    }

    fn placement(ap: &str, x: f64, y: f64) -> crate::rf::ApPlacement {
        crate::rf::ApPlacement {
            ap: ap.into(), x, y, height_m: 3.0,
            facing_deg: None, azimuth_deg: None, elevation_deg: None,
            tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None,
        }
    }

    async fn desired_btm(store: &StateStore, ap: &str) -> Vec<serde_json::Value> {
        let resp = route(store, "GET", "/v1/agent/desired", b"", false, Some(ap), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let v: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        v["btm"].as_array().cloned().unwrap_or_default()
    }

    #[tokio::test]
    async fn btm_needs_eight_db_and_respects_band_and_blacklist() {
        // 8 dB margin and good target: own 70, other 90 -> steer.
        let store = steer_setup("btm-a", "5g", 70, 90).await;
        let btm = desired_btm(&store, "ap1").await;
        assert_eq!(btm.len(), 1, "{btm:?}");
        assert_eq!(btm[0]["target"], "02:00:00:00:10:02");
        // NR candidate present and client marked steered.
        assert!(btm[0]["neighbor_report"].as_str().is_some_and(|s| s.len() >= 26));
        let last = store.get(&StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "btm_last".into() }, now_ms()).unwrap();
        assert_eq!(last["from"], "ap1");
        assert_eq!(last["to"], "ap2");

        // 7 dB margin: no steer.
        let store = steer_setup("btm-b", "5g", 70, 84).await;
        assert!(desired_btm(&store, "ap1").await.is_empty());

        // 5 GHz client never gets a 2.4 GHz candidate.
        let store = StateStore::new("btm-band");
        for (ap, bssid, oc, ch) in [
            ("ap1", "02:00:00:00:10:01", 128, 36),
            ("ap2", "02:00:00:00:10:02", 81, 6),
        ] {
            let body = serde_json::json!([{
                "ifname": "w", "bssid": bssid, "ssid": "net",
                "op_class": oc, "channel": ch,
            }]).to_string();
            route(&store, "POST", "/v1/agent/bss-inventory", body.as_bytes(), false, Some(ap), None).await;
        }
        let fp = crate::rf::Floorplan {
            floor: "1".into(), site: "s".into(), holes: vec![], name: "F".into(),
            width_m: 50.0, height_m: 50.0, image_svg: None,
            background: None,
            walls: vec![],
            ap_placements: vec![placement("ap1", 5.0, 5.0), placement("ap2", 10.0, 5.0)],
            areas: Vec::new(),
            default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0,
        };
        crate::rf::save_floorplan(&store, &fp).unwrap();
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:02".into(), field: "ap".into() },
            serde_json::json!("ap1"), None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:02".into(), field: "band".into() },
            serde_json::json!("5g"), None,
        );
        let rep = serde_json::json!({
            "ifname": "w", "client": "02:00:00:00:00:02",
            "reports": [
                {"bssid": "02:00:00:00:10:01", "rcpi": 70},
                {"bssid": "02:00:00:00:10:02", "rcpi": 120},
            ],
        }).to_string();
        route(&store, "POST", "/v1/agent/beacon-report", rep.as_bytes(), false, Some("ap1"), None).await;
        // 2.4 GHz op-class 81 targets are below the client's 5g rank: none.
        assert!(desired_btm(&store, "ap1").await.is_empty());

        // Roam-back: steer ap1->ap2, client lands on ap2, returns to ap1
        // => one-hour BTM blacklist, no further steer.
        let store = steer_setup("btm-c", "5g", 70, 90).await;
        assert_eq!(desired_btm(&store, "ap1").await.len(), 1);
        let assoc = |ap: String| {
            let body = serde_json::json!({
                "mac": "02:00:00:00:00:01", "vlan": 1, "band": "5g",
                "iface": "w5", "authorized": true, "new_assoc": true,
            })
            .to_string();
            let store = &store;
            async move {
                route(store, "POST", "/v1/agent/client", body.as_bytes(), false, Some(&ap), None).await
            }
        };
        assoc("ap2".into()).await;
        assoc("ap1".into()).await; // roamed back => blacklist
        let bl = store.get(&StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "btm_blacklist_until".into() }, now_ms()).unwrap();
        assert!(bl.as_u64().unwrap() > now_ms() + 3_500_000, "blacklist ~1h: {bl}");
        assert!(desired_btm(&store, "ap1").await.is_empty(), "blacklisted client must not be steered");
    }

    #[tokio::test]
    async fn btm_steers_up_to_6g_and_never_down_from_6g() {
        // 5 GHz client: a 6 GHz neighbor (op-class 132) with margin is a
        // valid steer target (up-steer).
        let store = StateStore::new("btm-6g-up");
        for (ap, bssid, oc, ch) in [
            ("ap1", "02:00:00:00:10:01", 128, 36), // 5g serving
            ("ap2", "02:00:00:00:10:02", 132, 5),  // 6g neighbor
        ] {
            let body = serde_json::json!([{
                "ifname": "w", "bssid": bssid, "ssid": "net",
                "op_class": oc, "channel": ch,
            }]).to_string();
            route(&store, "POST", "/v1/agent/bss-inventory", body.as_bytes(), false, Some(ap), None).await;
        }
        let fp = crate::rf::Floorplan {
            floor: "1".into(), site: "s".into(), holes: vec![], name: "F".into(),
            width_m: 50.0, height_m: 50.0, image_svg: None,
            background: None,
            walls: vec![],
            ap_placements: vec![placement("ap1", 5.0, 5.0), placement("ap2", 8.0, 5.0)],
            areas: Vec::new(),
            default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0,
        };
        crate::rf::save_floorplan(&store, &fp).unwrap();
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:03".into(), field: "ap".into() },
            serde_json::json!("ap1"), None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:03".into(), field: "band".into() },
            serde_json::json!("5g"), None,
        );
        let rep = serde_json::json!({
            "ifname": "w", "client": "02:00:00:00:00:03",
            "reports": [
                {"bssid": "02:00:00:00:10:01", "rcpi": 70},
                {"bssid": "02:00:00:00:10:02", "rcpi": 100},
            ],
        }).to_string();
        route(&store, "POST", "/v1/agent/beacon-report", rep.as_bytes(), false, Some("ap1"), None).await;
        let btm = desired_btm(&store, "ap1").await;
        assert_eq!(btm.len(), 1, "5g client steers up to 6g: {btm:?}");
        assert_eq!(btm[0]["target"], "02:00:00:00:10:02");

        // 6 GHz client: 5 GHz targets are a down-steer, never emitted.
        let store = StateStore::new("btm-6g-down");
        for (ap, bssid, oc, ch) in [
            ("ap1", "02:00:00:00:10:01", 131, 33), // 6g serving
            ("ap2", "02:00:00:00:10:02", 128, 36), // 5g neighbor
        ] {
            let body = serde_json::json!([{
                "ifname": "w", "bssid": bssid, "ssid": "net",
                "op_class": oc, "channel": ch,
            }]).to_string();
            route(&store, "POST", "/v1/agent/bss-inventory", body.as_bytes(), false, Some(ap), None).await;
        }
        crate::rf::save_floorplan(&store, &fp).unwrap();
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:04".into(), field: "ap".into() },
            serde_json::json!("ap1"), None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:04".into(), field: "band".into() },
            serde_json::json!("6g"), None,
        );
        let rep = serde_json::json!({
            "ifname": "w", "client": "02:00:00:00:00:04",
            "reports": [
                {"bssid": "02:00:00:00:10:01", "rcpi": 70},
                {"bssid": "02:00:00:00:10:02", "rcpi": 120},
            ],
        }).to_string();
        route(&store, "POST", "/v1/agent/beacon-report", rep.as_bytes(), false, Some("ap1"), None).await;
        assert!(desired_btm(&store, "ap1").await.is_empty(), "6g client must not be steered to 5g");
    }

    fn btm_report_bssid_and_pref(hex: &str) -> (String, u8) {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let bssid = bytes[..6]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        let mut pref = 0;
        let mut i = 13;
        while i + 1 < bytes.len() {
            let id = bytes[i];
            let len = bytes[i + 1] as usize;
            if i + 2 + len > bytes.len() {
                break;
            }
            if id == 3 && len == 1 {
                pref = bytes[i + 2];
            }
            i += 2 + len;
        }
        (bssid, pref)
    }

    /// Multi-band client on ap1's 2.4 GHz BSS with same-SSID 2.4/5/6 GHz
    /// candidates at known floorplan positions. Each AP has 0 dBm TX and
    /// 3 dBi gain so the synthetic RCPIs produce a weak serving signal and
    /// strong neighbor signals.
    async fn btm_multi_band_setup(tag: &str, with_placements: bool) -> StateStore {
        let store = StateStore::new(tag);
        for (ap, ifname, bssid, oc, ch) in [
            ("ap1", "w2", "02:00:00:00:20:01", 81, 6),
            ("ap2", "w5n", "02:00:00:00:20:02", 128, 36),
            ("ap3", "w5f", "02:00:00:00:20:03", 128, 40),
            ("ap4", "w6n", "02:00:00:00:20:04", 134, 49),
            ("ap5", "w2n", "02:00:00:00:20:05", 81, 11),
            ("ap6", "w6f", "02:00:00:00:20:06", 134, 53),
        ] {
            let body = serde_json::json!([{
                "ifname": ifname, "bssid": bssid, "ssid": "net",
                "op_class": oc, "channel": ch,
            }]).to_string();
            let r = route(&store, "POST", "/v1/agent/bss-inventory", body.as_bytes(), false, Some(ap), None).await;
            assert!(r.starts_with(b"HTTP/1.1 200"));
        }
        if with_placements {
            let mut placed = Vec::new();
            for (ap, x, y) in [
                ("ap1", 2.0, 5.0),
                ("ap2", 22.0, 5.0),
                ("ap3", 40.0, 5.0),
                ("ap4", 25.0, 5.0),
                ("ap5", 23.0, 5.0),
                ("ap6", 45.0, 5.0),
            ] {
                let mut p = placement(ap, x, y);
                p.tx_power_dbm = Some(0.0);
                p.antenna_gain_dbi = Some(3.0);
                placed.push(p);
            }
            let fp = crate::rf::Floorplan {
                floor: "1".into(), site: "s".into(), holes: vec![], name: "F".into(),
                width_m: 50.0, height_m: 50.0, image_svg: None,
                background: None,
                walls: vec![],
                ap_placements: placed,
                areas: Vec::new(),
                default_wall_profile: None, default_wall_attenuation_db: 3.0,
                floor_attenuation_db: 12.0,
            };
            crate::rf::save_floorplan(&store, &fp).unwrap();
        }
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:21".into(), field: "ap".into() },
            serde_json::json!("ap1"), None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:21".into(), field: "band".into() },
            serde_json::json!("2g"), None,
        );
        // Client near (20, 5): ap1 2.4 serving weak (70), ap2 5g near (128),
        // ap3 5g far (68), ap4 6g near (104), ap5 2.4 near (118),
        // ap6 6g far (62).
        let rep = serde_json::json!({
            "ifname": "w2", "client": "02:00:00:00:00:21",
            "reports": [
                {"bssid": "02:00:00:00:20:01", "rcpi": 70},
                {"bssid": "02:00:00:00:20:02", "rcpi": 128},
                {"bssid": "02:00:00:00:20:03", "rcpi": 68},
                {"bssid": "02:00:00:00:20:04", "rcpi": 104},
                {"bssid": "02:00:00:00:20:05", "rcpi": 118},
                {"bssid": "02:00:00:00:20:06", "rcpi": 62},
            ],
        }).to_string();
        let r = route(&store, "POST", "/v1/agent/beacon-report", rep.as_bytes(), false, Some("ap1"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 200"));
        store
    }

    #[tokio::test]
    async fn btm_candidates_prefer_6g_then_5g_then_2g_and_position() {
        let store = btm_multi_band_setup("btm-multi-pos", true).await;
        let btm = desired_btm(&store, "ap1").await;
        assert_eq!(btm.len(), 1, "{btm:?}");
        let reports: Vec<&str> = btm[0]["neighbor_reports"]
            .as_array()
            .expect("neighbor_reports array")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(reports.len(), 5, "one candidate per other same-SSID BSS: {reports:?}");
        let parsed: Vec<(String, u8)> = reports
            .iter()
            .map(|r| btm_report_bssid_and_pref(r))
            .collect();
        // 6 GHz band first, nearest first; then 5 GHz nearest first; then 2.4.
        assert_eq!(
            parsed,
            vec![
                ("02:00:00:00:20:04".to_string(), 255),
                ("02:00:00:00:20:06".to_string(), 254),
                ("02:00:00:00:20:02".to_string(), 253),
                ("02:00:00:00:20:03".to_string(), 252),
                ("02:00:00:00:20:05".to_string(), 251),
            ],
            "{parsed:?}"
        );
        assert_eq!(btm[0]["target"], "02:00:00:00:20:04");
        assert_eq!(btm[0]["neighbor_report"], reports[0]);
    }

    #[tokio::test]
    async fn btm_candidates_without_position_fallback_to_rcpi_within_band() {
        // No floorplan placements: no laterate fix, so within a band observed
        // RCPI breaks ties while band priority still dominates.
        let store = btm_multi_band_setup("btm-multi-nofix", false).await;
        let btm = desired_btm(&store, "ap1").await;
        assert_eq!(btm.len(), 1, "{btm:?}");
        let parsed: Vec<(String, u8)> = btm[0]["neighbor_reports"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .map(btm_report_bssid_and_pref)
            .collect();
        assert_eq!(
            parsed,
            vec![
                ("02:00:00:00:20:04".to_string(), 255),
                ("02:00:00:00:20:06".to_string(), 254),
                ("02:00:00:00:20:02".to_string(), 253),
                ("02:00:00:00:20:03".to_string(), 252),
                ("02:00:00:00:20:05".to_string(), 251),
            ],
            "{parsed:?}"
        );
    }

    #[test]
    fn desired_btm_proto_carries_candidate_reports() {
        let long = "ab".repeat(200);
        let mut reports = vec![
            "0200000000200400000000".to_string(),
            "0200000000200200000000".to_string(),
        ];
        reports.push(long.clone());
        for _ in 0..10 {
            reports.push("0200000000200300000000".to_string());
        }
        let v = serde_json::json!({
            "btm": [{
                "mac": "02:00:00:00:00:21",
                "target": "02:00:00:00:20:04",
                "neighbor_report": "0200000000200400000000",
                "neighbor_reports": reports
            }]
        });
        let pb = desired_value_to_pb(&v);
        assert_eq!(pb.btm.len(), 1);
        assert_eq!(pb.btm[0].neighbor_report, "0200000000200400000000");
        assert_eq!(pb.btm[0].neighbor_reports.len(), crate::neighbor::MAX_BTM_CANDIDATES);
        assert_eq!(pb.btm[0].neighbor_reports[0], "0200000000200400000000");
        assert_eq!(pb.btm[0].neighbor_reports[2].len(), 255);
        assert!(long.starts_with(&pb.btm[0].neighbor_reports[2]));
    }

    #[test]
    fn btm_dedupe_keeps_one_action_per_client() {
        let mk = |mac: &str, report: &str| {
            serde_json::json!({"mac": mac, "target": "t", "neighbor_report": report})
        };
        let a = mk("02:00:00:00:00:01", "aabb");
        let longer = mk("02:00:00:00:00:01", "aabbccddeeff001122334455667788990011");
        let b = mk("02:00:00:00:00:02", "ccdd");
        // Same client twice: the richer neighbor report wins, order-independent.
        let out = dedupe_btm(&[a.clone(), b.clone(), longer.clone()]);
        assert_eq!(out.len(), 2);
        let first = out.iter().find(|v| v["mac"] == "02:00:00:00:00:01").unwrap();
        assert_eq!(first["neighbor_report"], longer["neighbor_report"]);
        let out2 = dedupe_btm(&[b, longer.clone(), a]);
        assert_eq!(out2.len(), 2);
        let first2 = out2.iter().find(|v| v["mac"] == "02:00:00:00:00:01").unwrap();
        assert_eq!(first2["neighbor_report"], longer["neighbor_report"]);
        // Sorted by MAC for stable agent-side consumption.
        let macs: Vec<&str> = out.iter().filter_map(|v| v["mac"].as_str()).collect();
        assert!(macs.windows(2).all(|w| w[0] <= w[1]));
    }

    #[tokio::test]
    async fn assoc_records_serving_channel_and_width() {
        let store = StateStore::new("assoc-chan");
        let inv = serde_json::json!([{
            "ifname": "w5", "bssid": "02:00:00:00:20:01", "ssid": "net",
            "op_class": 128, "channel": 36,
        }]).to_string();
        route(&store, "POST", "/v1/agent/bss-inventory", inv.as_bytes(), false, Some("ap9"), None).await;
        store.set_local(
            StateKey::UserField { client: "ap:ap9".into(), field: "profile:p".into() },
            serde_json::json!({"ifname": "w5", "htmode": "HE80", "band": "5g"}),
            None,
        );
        let assoc = serde_json::json!({
            "mac": "02:00:00:00:00:09", "vlan": 1, "band": "5g",
            "iface": "w5", "authorized": true,
        }).to_string();
        let r = route(&store, "POST", "/v1/agent/client", assoc.as_bytes(), false, Some("ap9"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        let at = now_ms();
        let g = |f: &str| {
            store
                .get(&StateKey::UserField { client: "02:00:00:00:00:09".into(), field: f.into() }, at)
                .and_then(|v| v.as_u64())
        };
        assert_eq!(g("channel"), Some(36));
        assert_eq!(g("channel_width_mhz"), Some(80));
        // Unknown iface: no channel written (no fabrication).
        let assoc2 = serde_json::json!({
            "mac": "02:00:00:00:00:0a", "vlan": 1, "band": "5g", "iface": "ghost",
        })
        .to_string();
        route(&store, "POST", "/v1/agent/client", assoc2.as_bytes(), false, Some("ap9"), None).await;
        let g2 = store.get(
            &StateKey::UserField { client: "02:00:00:00:00:0a".into(), field: "channel".into() },
            at,
        );
        assert!(g2.is_none());
    }

    #[tokio::test]
    async fn desired_carries_beacon_policy_from_fleet_entry() {
        let store = StateStore::new("ctl");
        store.set_local(
            StateKey::UserField { client: "ap:dev1".into(), field: "fleet".into() },
            serde_json::json!({
                "beacon_snr_dbm": -72,
                "beacon_report_interval_s": 300,
                "beacon_all_clients": true
            }),
            None,
        );
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("dev1"), None).await;
        let v: serde_json::Value = serde_json::from_slice(split_body(&resp)).unwrap();
        assert_eq!(v["beacon_interval_s"], 300);
        assert_eq!(v["beacon_all_clients"], true);
        // Absent fleet entry -> nulls, agent keeps its local defaults.
        let store2 = StateStore::new("ctl2");
        let resp2 = route(&store2, "GET", "/v1/agent/desired", b"", false, Some("dev1"), None).await;
        let v2: serde_json::Value = serde_json::from_slice(split_body(&resp2)).unwrap();
        assert!(v2["beacon_snr_dbm"].is_null());
        assert!(v2["beacon_interval_s"].is_null());
        assert!(v2["beacon_all_clients"].is_null());
    }

    #[tokio::test]
    async fn association_timing_uses_events_and_never_resets_on_polls_or_rekeys() {
        let store = StateStore::new("ctl");
        let mac = "02:00:00:00:00:55";
        let poll = serde_json::json!({"mac":mac, "authorized":true}).to_string();
        route(&store, "POST", "/v1/agent/client", poll.as_bytes(), false, Some("ap1"), None).await;
        store.set_local(StateKey::UserField { client: mac.into(), field: "tk".into() },
            serde_json::json!({"kck_verified":false, "at_ms":now_ms()}), None);
        assert_eq!(crate::users::build_users(&store, now_ms())[0].assoc_ms, None);

        // sta-authorized beat the delayed association post. The AP sends
        // both timestamps without asking for a new controller handshake.
        let fast = serde_json::json!({
            "mac":mac, "authorized":true, "assoc_mono_ms":4000,
            "authorized_mono_ms":4037, "sent_mono_ms":4250,
        }).to_string();
        route(&store, "POST", "/v1/agent/client", fast.as_bytes(), false, Some("ap1"), None).await;
        let first = &crate::users::build_users(&store, now_ms())[0];
        let assoc = first.assoc_ms.unwrap();
        assert_eq!(first.authorized_at_ms, Some(assoc + 37));
        assert_eq!(first.auth_latency_ms, Some(37));
        for body in [&poll, &fast] {
            route(&store, "POST", "/v1/agent/client", body.as_bytes(), false, Some("ap1"), None).await;
        }
        crate::users::record_auth(&store, mac, "ap1", "4wh", assoc + 1_000);
        assert_eq!(crate::users::build_users(&store, now_ms())[0].auth_latency_ms, Some(37));
        crate::users::record_auth(&store, mac, "ap1", "4wh", assoc + 21);
        crate::users::record_auth(&store, mac, "ap1", "4wh", assoc + 1_500);
        crate::users::record_first_ts(&store, mac, "authorized_at_ms", assoc + 1_700);
        let later = &crate::users::build_users(&store, now_ms())[0];
        assert_eq!(later.assoc_ms, Some(assoc));
        assert_eq!(later.auth_latency_ms, Some(21));
        assert_eq!(later.authorized_at_ms, Some(assoc + 37));
        let in_two_days = now_ms() + 2 * 86_400_000;
        for (field, t) in [("assoc_at", assoc), ("auth_at_ms", assoc + 21)] {
            assert_eq!(store.get(&StateKey::UserField { client: mac.into(), field: field.into() }, in_two_days),
                Some(serde_json::json!(t)));
        }
    }

    #[tokio::test]
    async fn local_breakout_timing_only_counts_directed_ra_after_rs() {
        let store = StateStore::new("ctl");
        let mac = "02:00:00:00:00:55";
        let macb = crate::ha::parse_mac(mac).unwrap();
        let assoc = serde_json::json!({
            "mac":mac, "vlan":100, "new_assoc":true, "assoc_mono_ms":5000, "sent_mono_ms":5300,
        }).to_string();
        route(&store, "POST", "/v1/agent/client", assoc.as_bytes(), false, Some("ap1"), None).await;
        let event = |t, reply: bool, multicast: bool| {
            let mut frame = [0u8; 14 + 40 + 16];
            frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
            frame[14] = 0x60;
            frame[18..20].copy_from_slice(&(if reply { 16u16 } else { 8 }).to_be_bytes());
            frame[14 + 6] = 58;
            frame[14 + 7] = 255;
            let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            let dst = if reply {
                [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
            } else {
                [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
            };
            frame[22..38].copy_from_slice(&src);
            frame[38..54].copy_from_slice(&dst);
            if reply {
                frame[..6].copy_from_slice(&macb);
                frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xfe]);
            } else {
                frame[..6].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 2]);
                frame[6..12].copy_from_slice(&macb);
            }
            if multicast {
                frame[..6].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
            }
            frame[54] = if reply { 134 } else { 133 };
            let plen = if reply { 16 } else { 8 };
            frame[54 + 2..54 + 4].fill(0);
            let csum = crate::ha::icmpv6_checksum(&src, &dst, &frame[54..54 + plen]);
            frame[54 + 2..54 + 4].copy_from_slice(&csum.to_be_bytes());
            let hex: String = crate::dp_protocol::hex_encode(&frame);
            serde_json::json!({
                "type":if reply { "ra" } else { "rs" }, "vlan":100, "observed_mono_ms":t, "frame":hex,
            })
        };
        let batch = serde_json::json!([
            event(5010, true, false), event(5020, false, true), event(5030, true, true),
        ]).to_string();
        route(&store, "POST", "/v1/agent/fingerprint", batch.as_bytes(), false, Some("ap1"), None).await;
        let row = &crate::users::build_users(&store, now_ms() + 10_000)[0];
        assert_eq!(row.rs_delay_ms, Some(20));
        assert_eq!(row.ra_delay_ms, None);
        assert!(!row.trouble.iter().any(|t| t == "rs_timeout"));
        let mut bad_ra = event(5040, true, false);
        let hex = bad_ra["frame"].as_str().unwrap().to_string();
        let mut bytes: Vec<u8> = hex.as_bytes().chunks_exact(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect();
        bytes[54 + 2] ^= 1;
        bad_ra["frame"] = serde_json::Value::String(
            crate::dp_protocol::hex_encode(&bytes),
        );
        route(&store, "POST", "/v1/agent/fingerprint",
            serde_json::json!([bad_ra]).to_string().as_bytes(), false, Some("ap1"), None).await;
        assert_eq!(crate::users::build_users(&store, now_ms())[0].ra_delay_ms, None);
        let batch = serde_json::json!([event(5050, true, false), event(5100, true, false)]).to_string();
        route(&store, "POST", "/v1/agent/fingerprint", batch.as_bytes(), false, Some("ap1"), None).await;
        let row = &crate::users::build_users(&store, now_ms())[0];
        assert_eq!(row.ra_delay_ms, Some(50));
        assert_eq!(row.rs_to_ra_ms, Some(30));
    }

    #[tokio::test]
    async fn local_breakout_first_arp_and_nd_events_are_first_only() {
        let store = StateStore::new("ctl");
        let mac = "02:00:00:00:00:55";
        let macb = crate::ha::parse_mac(mac).unwrap();
        let assoc = serde_json::json!({
            "mac":mac, "vlan":100, "new_assoc":true, "assoc_mono_ms":5000, "sent_mono_ms":5300,
        }).to_string();
        route(&store, "POST", "/v1/agent/client", assoc.as_bytes(), false, Some("ap1"), None).await;
        let mut arp = [0u8; 42];
        arp[0..6].copy_from_slice(&[0xff; 6]);
        arp[6..12].copy_from_slice(&macb);
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        arp[14..16].copy_from_slice(&1u16.to_be_bytes());
        arp[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        arp[18] = 6; arp[19] = 4;
        arp[20..22].copy_from_slice(&1u16.to_be_bytes());
        arp[22..28].copy_from_slice(&macb);
        arp[28..32].copy_from_slice(&[10, 0, 100, 50]);
        arp[38..42].copy_from_slice(&[10, 0, 100, 1]);
        let arp_hex: String = crate::dp_protocol::hex_encode(&arp);
        let mut bad_arp = arp;
        bad_arp[11] ^= 1;
        let bad_arp_hex: String = crate::dp_protocol::hex_encode(&bad_arp);
        let target = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut ns = [0u8; 14 + 40 + 32];
        ns[0..6].copy_from_slice(&[0x33, 0x33, 0xff, target[13], target[14], target[15]]);
        ns[6..12].copy_from_slice(&macb);
        ns[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        ns[14] = 0x60;
        ns[18..20].copy_from_slice(&32u16.to_be_bytes());
        ns[20] = 58; ns[21] = 255;
        ns[22..38].copy_from_slice(&src);
        let dst = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, target[13], target[14], target[15]];
        ns[38..54].copy_from_slice(&dst);
        ns[54] = 135;
        ns[62..78].copy_from_slice(&target);
        ns[78] = 1; ns[79] = 1;
        ns[80..86].copy_from_slice(&macb);
        let csum = crate::ha::icmpv6_checksum(&src, &dst, &ns[54..86]);
        ns[56..58].copy_from_slice(&csum.to_be_bytes());
        let ns_hex: String = crate::dp_protocol::hex_encode(&ns);
        let batch = serde_json::json!([
            {"type":"arp","vlan":100,"observed_mono_ms":5050,"frame":bad_arp_hex},
            {"type":"arp","vlan":100,"observed_mono_ms":5100,"frame":arp_hex},
            {"type":"nd","vlan":100,"observed_mono_ms":5200,"frame":ns_hex},
        ]).to_string();
        route(&store, "POST", "/v1/agent/fingerprint", batch.as_bytes(), false, Some("ap1"), None).await;
        let row = &crate::users::build_users(&store, now_ms())[0];
        let assoc_at = row.assoc_ms.unwrap();
        assert_eq!(row.first_arp_ms, Some(assoc_at + 100));
        assert_eq!(row.first_nd_ms, Some(assoc_at + 200));
        let later = serde_json::json!([
            {"type":"arp","vlan":100,"observed_mono_ms":5500,"frame":arp_hex},
            {"type":"nd","vlan":100,"observed_mono_ms":5600,"frame":ns_hex},
        ]).to_string();
        route(&store, "POST", "/v1/agent/fingerprint", later.as_bytes(), false, Some("ap1"), None).await;
        let row = &crate::users::build_users(&store, now_ms())[0];
        assert_eq!(row.first_arp_ms, Some(assoc_at + 100));
        assert_eq!(row.first_nd_ms, Some(assoc_at + 200));
    }

    #[tokio::test]
    async fn agent_fingerprint_endpoint_records_local_breakout_dhcp_and_desired_mdns_policy() {
        let store = StateStore::new("ctl");
        let mac = "02:00:00:00:00:55";
        let macb = crate::ha::parse_mac(mac).unwrap();
        let finish_ipv4 = |f: &mut [u8]| {
            let ip = &mut f[14..];
            ip[10] = 0; ip[11] = 0;
            let mut sum = 0u32;
            for w in ip[..20].chunks_exact(2) {
                sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
            }
            while sum >> 16 != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        };
        let mut f = vec![0u8; 14 + 20 + 8 + 240 + 32];
        f[0..6].copy_from_slice(&[0xff; 6]);
        f[6..12].copy_from_slice(&macb);
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut f[14..];
        ip[0] = 0x45; ip[9] = 17;
        ip[12..16].copy_from_slice(&[0, 0, 0, 0]);
        ip[16..20].copy_from_slice(&[255, 255, 255, 255]);
        let udp = &mut ip[20..];
        udp[0..2].copy_from_slice(&68u16.to_be_bytes());
        udp[2..4].copy_from_slice(&67u16.to_be_bytes());
        let bootp = &mut udp[8..];
        bootp[0] = 1; bootp[1] = 1; bootp[2] = 6;
        bootp[28..34].copy_from_slice(&macb);
        bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        let opts = [53u8, 1, 1, 55, 2, 1, 3, 60, 12, b'a', b'n', b'd', b'r', b'o', b'i', b'd', b'-', b'd', b'h', b'c', b'p', 255];
        bootp[240..240 + opts.len()].copy_from_slice(&opts);
        let flen = 14 + 20 + 8 + 240 + opts.len();
        f.truncate(flen);
        let ip_len = (flen - 14) as u16;
        f[14 + 2..14 + 4].copy_from_slice(&ip_len.to_be_bytes());
        let udp_len = (flen - 14 - 20) as u16;
        f[14 + 20 + 4..14 + 20 + 6].copy_from_slice(&udp_len.to_be_bytes());
        finish_ipv4(&mut f);
        let hex: String = crate::dp_protocol::hex_encode(&f);
        let assoc = serde_json::json!({"mac":mac, "new_assoc":true, "vlan":5,
            "assoc_mono_ms":5000, "sent_mono_ms":5300}).to_string();
        route(&store, "POST", "/v1/agent/client", assoc.as_bytes(), false, Some("ap1"), None).await;
        let body = serde_json::json!([{"type":"dhcpv4","vlan":5,"observed_mono_ms":5020,"frame":hex}]).to_string();
        let resp = route(&store, "POST", "/v1/agent/fingerprint", body.as_bytes(), false, Some("ap1"), None).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&resp));
        let fp = store.get(
            &StateKey::UserField { client: mac.into(), field: "dhcp_fingerprint".into() },
            now_ms(),
        ).expect("dhcp fingerprint stored");
        assert_eq!(fp["vendor_class"], "android-dhcp");
        assert_eq!(fp["option55"], serde_json::json!([1, 3]));
        assert!(store.get(&StateKey::UserField { client: mac.into(), field: "dhcpv4_start".into() }, now_ms()).is_some());

        // Even when delivered in one batch, use each frame's observation
        // time, ignoring observations from before the association.
        let store = StateStore::new("ctl");
        let assoc = serde_json::json!({
            "mac":mac, "vlan":5, "new_assoc":true, "assoc_mono_ms":5000, "sent_mono_ms":5300,
        }).to_string();
        route(&store, "POST", "/v1/agent/client", assoc.as_bytes(), false, Some("ap1"), None).await;
        let other_ap = serde_json::json!({"type":"dhcpv4","vlan":5,"observed_mono_ms":5020,"frame":hex}).to_string();
        route(&store, "POST", "/v1/agent/fingerprint", other_ap.as_bytes(), false, Some("ap2"), None).await;
        f[11] ^= 1;
        let other_client: String = crate::dp_protocol::hex_encode(&f);
        f[14 + 20 + 8] = 2;
        f[14 + 20 + 8 + 242] = 5;
        f[14 + 20 + 8 + 16..14 + 20 + 8 + 20].copy_from_slice(&[10, 0, 0, 7]);
        f[14 + 12..14 + 16].copy_from_slice(&[10, 0, 0, 1]);
        f[14 + 20..14 + 24].copy_from_slice(&[0, 67, 0, 68]);
        finish_ipv4(&mut f);
        let ack: String = crate::dp_protocol::hex_encode(&f);
        let batch = serde_json::json!([
            {"type":"dhcpv4","vlan":5,"observed_mono_ms":4999,"frame":hex},
            {"type":"dhcpv4","vlan":6,"observed_mono_ms":5020,"frame":hex},
            {"type":"dhcpv4","vlan":5,"observed_mono_ms":5030,"frame":other_client},
            {"type":"dhcpv4","vlan":5,"observed_mono_ms":5100,"frame":hex},
            {"type":"dhcpv4","vlan":5,"observed_mono_ms":5133,"frame":ack},
        ]).to_string();
        route(&store, "POST", "/v1/agent/fingerprint", batch.as_bytes(), false, Some("ap1"), None).await;
        let row = &crate::users::build_users(&store, now_ms())[0];
        assert_eq!(row.dhcpv4_requests, Some(1));
        assert_eq!(row.dhcpv4_start_delay_ms, Some(100));
        assert_eq!(row.dhcpv4_handshake_ms, Some(33));
        assert_eq!(row.ipv4_ms, Some(133));

        // Desired state carries the AP's effective mDNS whitelist for local breakout.
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({
                "area": "lobby",
                "mdns_whitelist_active": true,
                "mdns_devices": [{"mac":"aa:bb:cc:dd:ee:ff","services":["_ipp._tcp"]}]
            }),
            None,
        );
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["mdns_whitelist_active"], true);
        assert_eq!(json["mdns_devices"][0]["mac"], "aa:bb:cc:dd:ee:ff");
        assert_eq!(json["mdns_devices"][0]["services"], serde_json::json!(["_ipp._tcp"]));
    }

    #[tokio::test]
    async fn desired_state_lists_kck_verified_clients_for_authorize() {
        let store = StateStore::new("ctl");
        // Verified TK for one client, unverified for another.
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "ap".into() },
            serde_json::json!("dev1"),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() },
            serde_json::json!({"tk": "00".repeat(16), "aa": "02:00:00:00:00:02",
                               "kck_verified": true, "suite": "ccmp", "at_ms": 1000u64}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:09".into(), field: "ap".into() },
            serde_json::json!("dev1"),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:09".into(), field: "tk".into() },
            serde_json::json!({"tk": "11".repeat(16), "aa": "02:00:00:00:00:02",
                               "kck_verified": false, "suite": "ccmp"}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "auth_method".into() },
            serde_json::json!("okc"),
            None,
        );
        // A verified client on another AP must not appear in dev1's template.
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:02".into(), field: "ap".into() },
            serde_json::json!("dev2"),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:02".into(), field: "tk".into() },
            serde_json::json!({"tk": "22".repeat(16), "aa": "02:00:00:00:00:03",
                               "kck_verified": true, "suite": "ccmp", "at_ms": 1000u64}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:02".into(), field: "auth_method".into() },
            serde_json::json!("4wh"),
            None,
        );
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("dev1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        let authorize = json["authorize"].as_array().expect("authorize array");
        let macs: Vec<&str> = authorize
            .iter()
            .filter_map(|m| m.get("mac").and_then(|m| m.as_str()))
            .collect();
        assert_eq!(macs, vec!["02:00:00:00:00:01"], "only local KCK-verified clients authorize");
        assert_eq!(authorize[0]["method"], "okc", "authorize action carries method");
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("dev2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        let macs: Vec<&str> = json["authorize"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m.get("mac").and_then(|m| m.as_str()))
            .collect();
        assert_eq!(macs, vec!["02:00:00:00:00:02"], "dev2 sees only its own client");
        // A TK older than the latest M1 is from a previous handshake and
        // must not authorize the new association.
        store.set_local(
            StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
            serde_json::json!({"at_ms": 2000u64}),
            None,
        );
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("dev1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert!(json["authorize"].as_array().unwrap().is_empty(),
                "stale TK older than M1 must not authorize: {}", json["authorize"]);
        // A fresh M1 older than the TK (new handshake completed) authorizes again.
        store.set_local(
            StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
            serde_json::json!({"at_ms": 500u64}),
            None,
        );
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("dev1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["authorize"].as_array().unwrap().len(), 1,
                   "TK newer than M1 must authorize: {}", json["authorize"]);
    }

    #[tokio::test]
    async fn dynamic_vlan_assoc_reports_preserve_override_and_validate_vlan() {
        let store = StateStore::new("dvlan-api");
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "profile:wavetail_5g_102".into() },
            serde_json::json!({
                "ifaces": "wavetail_5g_102", "ifname": "w5v102", "vlan": 102,
                "dynamic_vlan": true, "dynamic_vlans": [100, 102],
                "ssid": "gr", "encryption": "wpa2-enterprise", "key": "",
            }),
            None,
        );
        // A delayed new_assoc report must not wipe the RADIUS-assigned VLAN.
        let mac1 = "02:00:00:00:00:11";
        store.set_local(
            StateKey::UserField { client: mac1.into(), field: "radius_vlan".into() },
            serde_json::json!(100),
            None,
        );
        store.set_local(
            StateKey::UserField { client: mac1.into(), field: "vlan".into() },
            serde_json::json!(100),
            None,
        );
        let body = serde_json::json!({
            "mac": mac1, "vlan": 102, "band": "5g", "iface": "w5v102",
            "authorized": true, "new_assoc": true,
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/client", body.as_bytes(), false, Some("ap2"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        assert_eq!(crate::users::radius_vlan_for(&store, mac1, crate::now_ms()), Some(100));
        assert_eq!(
            store.get(
                &StateKey::UserField { client: mac1.into(), field: "vlan".into() },
                crate::now_ms(),
            ),
            Some(serde_json::json!(100))
        );
        // Forged out-of-allowlist AP-reported VLAN falls back to static 102.
        let mac2 = "02:00:00:00:00:12";
        let body = serde_json::json!({
            "mac": mac2, "vlan": 999, "band": "5g", "iface": "w5v102",
            "authorized": true, "new_assoc": true,
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/client", body.as_bytes(), false, Some("ap2"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        assert_eq!(
            store.get(
                &StateKey::UserField { client: mac2.into(), field: "vlan".into() },
                crate::now_ms(),
            ),
            Some(serde_json::json!(102))
        );
        // An allowlisted dynamic VLAN reported on an AP_VLAN iface is kept.
        let body = serde_json::json!({
            "mac": mac2, "vlan": 100, "band": "5g", "iface": "w5v102",
            "authorized": true,
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/client", body.as_bytes(), false, Some("ap2"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        assert_eq!(
            store.get(
                &StateKey::UserField { client: mac2.into(), field: "vlan".into() },
                crate::now_ms(),
            ),
            Some(serde_json::json!(100))
        );
    }

    #[tokio::test]
    async fn keyed_registry_stores_and_drives_m1() {
        let store = StateStore::new("keyed-api");
        // Register a keyed BSS.
        let body = br#"[{"ifname":"phy0-ap0","mac":"02:00:00:00:00:02"}]"#;
        let resp = route(&store, "POST", "/v1/agent/keyed", body, false, Some("ap2"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"), "keyed registry: {}", String::from_utf8_lossy(&resp));
        // Associate: keyed BSS + PSK profile -> M1 injected (channel not
        // initialized in tests: send_raw_client_frame no-ops) and reported.
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-keyed", "encryption": "psk2", "key": "hunter2"}),
            None,
        );
        let body = br#"{"mac":"02:00:00:00:00:01","vlan":100,"band":"2g","iface":"phy0-ap0"}"#;
        let resp = route(&store, "POST", "/v1/agent/client", body, false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], true, "keyed assoc must trigger M1: {json}");
        // The M1 state is recorded for the M2 path.
        let m1 = store
            .get(
                &StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
                crate::now_ms(),
            )
            .expect("m1 recorded");
        assert_eq!(m1["bssid"], "02:00:00:00:00:02");
        // Fresh verified TK newer than the recorded M1: a periodic poll
        // must not rotate M1 while the AP-side authorize is pending.
        let m1_at = m1["at_ms"].as_u64().expect("m1 timestamp");
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() },
            serde_json::json!({"tk": "00".repeat(16), "aa": "02:00:00:00:00:02",
                               "kck_verified": true, "suite": "ccmp", "at_ms": m1_at + 1}),
            None,
        );
        let body = br#"{"mac":"02:00:00:00:00:01","vlan":100,"band":"2g","iface":"phy0-ap0"}"#;
        let resp = route(&store, "POST", "/v1/agent/client", body, false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], false, "fresh TK must suppress poll M1 rotation: {json}");
        // New association: a previous session's TK is invalidated and a
        // fresh M1 is sent even though the old TK was KCK-verified. The
        // disconnect event is newer than the old TK.
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "last_disconnect".into() },
            serde_json::json!({"at_ms": m1_at + 2}),
            None,
        );
        let body = br#"{"mac":"02:00:00:00:00:01","vlan":100,"band":"2g","iface":"phy0-ap0","new_assoc":true}"#;
        let resp = route(&store, "POST", "/v1/agent/client", body, false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], true, "new association must send M1: {json}");
        let old_tk = store.get(
            &StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() },
            crate::now_ms(),
        ).unwrap();
        assert_eq!(old_tk["kck_verified"], false, "old TK must be invalidated on new association");
        // Already-authorized client: no fresh M1 on the poll (would rekey).
        let body = br#"{"mac":"02:00:00:00:00:01","vlan":100,"band":"2g","iface":"phy0-ap0","authorized":true}"#;
        let resp = route(&store, "POST", "/v1/agent/client", body, false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], false, "authorized client must not get a fresh M1: {json}");
        // Unkeyed AP: no M1.
        let body = br#"{"mac":"02:00:00:00:00:09","vlan":100,"band":"2g","iface":"phy0-ap0"}"#;
        let resp = route(&store, "POST", "/v1/agent/client", body, false, Some("ap1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], false);
    }

    // 802.11-2020 11.3.5.3 l)/p): association success deletes the old PTKSA
    // and starts a new 4-way handshake; 12.7.6.5 installs the new PTK on M4.
    // A delayed association report for an already-completed handshake must
    // not delete the fresh PTKSA.
    #[tokio::test]
    async fn delayed_new_assoc_preserves_fresh_verified_tk() {
        let store = StateStore::new("delayed-assoc-tk");
        let keyed = br#"[{"ifname":"phy0-ap0","mac":"02:00:00:00:00:02"}]"#;
        let resp = route(&store, "POST", "/v1/agent/keyed", keyed, false, Some("ap2"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-keyed", "encryption": "psk2", "key": "hunter2"}),
            None,
        );
        let now = crate::now_ms();
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() },
            serde_json::json!({"tk": "00".repeat(16), "aa": "02:00:00:00:00:02",
                               "kck_verified": true, "suite": "ccmp", "at_ms": now}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
            serde_json::json!({"at_ms": now.saturating_sub(100), "rc": 1}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "last_disconnect".into() },
            serde_json::json!({"at_ms": now.saturating_sub(2_000)}),
            None,
        );
        let body = br#"{"mac":"02:00:00:00:00:01","vlan":100,"band":"2g","iface":"phy0-ap0","new_assoc":true}"#;
        let resp = route(&store, "POST", "/v1/agent/client", body, false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], false, "delayed new_assoc must keep live TK: {json}");
        let tk = store.get(
            &StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() },
            crate::now_ms(),
        ).expect("tk kept");
        assert_eq!(tk["kck_verified"], true, "live TK must remain verified: {tk}");
    }

    // 802.11-2020 12.7.6.4/12.7.6.5: M1/M2/M3/M4 establish a new PTK; a stale
    // verified TK from a previous session must not suppress a fresh M1.
    #[tokio::test]
    async fn stale_verified_tk_does_not_suppress_poll_m1() {
        let store = StateStore::new("stale-tk-poll");
        let keyed = br#"[{"ifname":"phy0-ap0","mac":"02:00:00:00:00:02"}]"#;
        let resp = route(&store, "POST", "/v1/agent/keyed", keyed, false, Some("ap2"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-keyed", "encryption": "psk2", "key": "hunter2"}),
            None,
        );
        let poll = br#"{"mac":"02:00:00:00:00:01","vlan":100,"band":"2g","iface":"phy0-ap0"}"#;
        // A verified TK left over from an earlier session, with no recorded
        // M1, must not suppress M1 on a periodic poll.
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() },
            serde_json::json!({"tk": "00".repeat(16), "aa": "02:00:00:00:00:02",
                               "kck_verified": true, "suite": "ccmp",
                               "at_ms": crate::now_ms().saturating_sub(FRESH_TK_MS * 10)}),
            None,
        );
        let resp = route(&store, "POST", "/v1/agent/client", poll, false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], true, "stale verified TK must not suppress poll M1: {json}");
        // A just-completed handshake still suppresses M1 rotation while the
        // AP-side authorize is pending.
        let m1_at = store
            .get(
                &StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
                crate::now_ms(),
            )
            .expect("m1 recorded")["at_ms"]
            .as_u64()
            .expect("m1 timestamp");
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() },
            serde_json::json!({"tk": "00".repeat(16), "aa": "02:00:00:00:00:02",
                               "kck_verified": true, "suite": "ccmp", "at_ms": m1_at + 1}),
            None,
        );
        let resp = route(&store, "POST", "/v1/agent/client", poll, false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], false, "fresh TK must suppress poll M1 rotation: {json}");
    }

    #[tokio::test]
    async fn keyed_m1_only_generated_by_client_owner_controller() {
        let store = StateStore::new("controller1");
        let keyed = br#"[{"ifname":"phy0-ap0","mac":"02:00:00:00:00:aa"}]"#;
        let resp = route(&store, "POST", "/v1/agent/keyed", keyed, false, Some("ap2"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-keyed", "encryption": "psk2", "key": "hunter2"}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "pair".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        // 02:00:00:00:00:01 hashes to controller0; this controller must not
        // generate an M1 that would race the owner's ANonce.
        let body = br#"{"mac":"02:00:00:00:00:01","vlan":100,"band":"2g","iface":"phy0-ap0","new_assoc":true}"#;
        let resp = route(&store, "POST", "/v1/agent/client", body, false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], false, "non-owner must not inject M1: {json}");
        assert!(store.get(
            &StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
            crate::now_ms(),
        ).is_none());
        // 02:00:00:00:00:02 hashes to controller1, the local owner.
        let body = br#"{"mac":"02:00:00:00:00:02","vlan":100,"band":"2g","iface":"phy0-ap0","new_assoc":true}"#;
        let resp = route(&store, "POST", "/v1/agent/client", body, false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], true, "owner must inject M1: {json}");
    }

    #[tokio::test]
    async fn open_keyed_profile_records_open_bss_without_m1() {
        let store = StateStore::new("open-api");
        let keyed = br#"[{"ifname":"phy0-ap0","mac":"02:00:00:00:00:02"}]"#;
        let resp = route(&store, "POST", "/v1/agent/keyed", keyed, false, Some("ap2"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "open-net", "encryption": "open", "key": "",
                               "controller_handshake": true}),
            None,
        );
        let _ = crate::dataplane::take_test_raw_frames();
        let body = br#"{"mac":"02:00:00:00:00:01","vlan":100,"band":"2g","iface":"phy0-ap0","new_assoc":true}"#;
        let resp = route(&store, "POST", "/v1/agent/client", body, false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], false, "open BSS has no M1: {json}");
        assert!(crate::dataplane::take_test_raw_frames().is_empty());
        let open = crate::splitmac::lookup_open(
            &store,
            "02:00:00:00:00:01",
            crate::now_ms(),
        )
        .expect("open_bss marker");
        assert_eq!(open.bssid, [0x02, 0, 0, 0, 0, 2]);

        // Switching the profile to protected clears the open marker on the
        // next association report.
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "open-net", "encryption": "wpa2-psk", "key": "k",
                               "controller_handshake": true}),
            None,
        );
        let body = br#"{"mac":"02:00:00:00:00:01","vlan":100,"band":"2g","iface":"phy0-ap0","new_assoc":true}"#;
        let _ = route(&store, "POST", "/v1/agent/client", body, false, Some("ap2"), None).await;
        assert!(crate::splitmac::lookup_open(&store, "02:00:00:00:00:01", crate::now_ms()).is_none());
    }

    #[tokio::test]
    async fn enhanced_open_xxkey_report_triggers_owe_m1() {
        let store = StateStore::new("owe-api");
        let keyed = br#"[{"ifname":"phy0-ap0","mac":"02:00:00:00:00:02"}]"#;
        let resp = route(&store, "POST", "/v1/agent/keyed", keyed, false, Some("ap2"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "owe-net", "encryption": "enhanced-open", "key": "",
                               "controller_handshake": true}),
            None,
        );
        let _ = crate::dataplane::take_test_raw_frames();
        let assoc = br#"{"mac":"02:00:00:00:00:01","vlan":100,"band":"2g","iface":"phy0-ap0","new_assoc":true}"#;
        let resp = route(&store, "POST", "/v1/agent/client", assoc, false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], false, "OWE waits for the hostapd PMK report: {json}");
        let xxkey = "66".repeat(32);
        let body = serde_json::json!({
            "mac": "02:00:00:00:00:01",
            "iface": "phy0-ap0",
            "xxkey": xxkey,
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/xxkey", body.as_bytes(), false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], true, "OWE PMK report triggers M1: {json}");
        let frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(frames.len(), 1, "one OWE M1 injected");
        let ek = crate::ptk::EapolKey::parse(&frames[0][32..]).unwrap();
        assert_eq!((ek.key_info & 7) as u8, 0, "OWE descriptor version 0");
    }

    #[tokio::test]
    async fn transition_pair_routes_open_and_owe_bsses_independently() {
        let store = StateStore::new("transition-api");
        let keyed = br#"[
            {"ifname":"w5v102","mac":"02:00:00:00:00:10"},
            {"ifname":"w5v102_owe","mac":"02:00:00:00:00:20"}
        ]"#;
        let resp = route(&store, "POST", "/v1/agent/keyed", keyed, false, Some("ap2"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "profile:wavetail_5g_102".into() },
            serde_json::json!({"ifaces": "wavetail_5g_102", "ifname": "w5v102",
                               "ssid": "trans", "encryption": "open", "key": "",
                               "owe_transition_ifname": "w5v102_owe",
                               "transition_role": "open",
                               "controller_handshake": true}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "profile:wavetail_5g_102_owe".into() },
            serde_json::json!({"ifaces": "wavetail_5g_102_owe", "ifname": "w5v102_owe",
                               "ssid": "transOWE", "encryption": "enhanced-open", "key": "",
                               "owe_transition_ifname": "w5v102",
                               "transition_role": "owe", "hidden_ssid": true,
                               "controller_handshake": true}),
            None,
        );
        let _ = crate::dataplane::take_test_raw_frames();
        let open_assoc = serde_json::json!({
            "mac": "02:00:00:00:00:01", "vlan": 102, "band": "5g",
            "iface": "w5v102", "authorized": false, "new_assoc": true,
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/client", open_assoc.as_bytes(), false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], false, "visible open BSS has no M1: {json}");
        let open = crate::splitmac::lookup_open(&store, "02:00:00:00:00:01", crate::now_ms())
            .expect("visible open marker");
        assert_eq!(open.bssid, [0x02, 0, 0, 0, 0, 0x10]);

        let owe_assoc = serde_json::json!({
            "mac": "02:00:00:00:00:02", "vlan": 102, "band": "5g",
            "iface": "w5v102_owe", "authorized": false, "new_assoc": true,
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/client", owe_assoc.as_bytes(), false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], false, "hidden OWE BSS waits for PMK: {json}");
        assert!(crate::splitmac::lookup_open(&store, "02:00:00:00:00:02", crate::now_ms()).is_none());
        let body = serde_json::json!({
            "mac": "02:00:00:00:00:02",
            "iface": "w5v102_owe",
            "xxkey": "77".repeat(32),
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/xxkey", body.as_bytes(), false, Some("ap2"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(json["m1_sent"], true, "hidden OWE BSS starts M1 after PMK: {json}");
        let frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(frames.len(), 1, "one OWE M1 injected for hidden BSS");
        let ek = crate::ptk::EapolKey::parse(&frames[0][32..]).unwrap();
        assert_eq!(&frames[0][10..16], &[0x02, 0, 0, 0, 0, 0x20], "M1 from hidden BSSID");
        assert_eq!((ek.key_info & 7) as u8, 0);
    }

    #[tokio::test]
    async fn desired_includes_only_vlans_used_by_ap_profiles() {
        let store = StateStore::new("ctl");
        store.set_local(
            StateKey::UserField { client: "ap:dev1".into(), field: "profile:wavetail_5g_100".into() },
            serde_json::json!({"ifaces":"wavetail_5g_100","ifname":"w5v100","vlan":100,"tunnel_mode":"vxlan","ssid":"vx","encryption":"psk2","key":"k"}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:dev1".into(), field: "profile:wavetail_5g_102".into() },
            serde_json::json!({"ifaces":"wavetail_5g_102","ifname":"w5v102","vlan":102,"dynamic_vlan":true,"dynamic_vlans":[100,101],"tunnel_mode":"gre-raw-crypted","ssid":"gr","encryption":"psk2","key":"k"}),
            None,
        );
        for vid in [100, 101, 102, 999] {
            store.set_local(
                StateKey::UserField { client: format!("vlan:{vid}"), field: "config".into() },
                serde_json::json!({
                    "vlan": vid, "vni": vid, "controller_ports": [],
                    "routed_interface": {"subnet_ipv4": format!("10.0.{vid}.0/24"), "dhcp": true}
                }),
                None,
            );
        }
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("dev1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let body: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert!(body["vlans"].get("100").is_some());
        assert!(body["vlans"].get("101").is_some(), "dynamic VLAN allowlist must provision VLAN 101");
        assert!(body["vlans"].get("102").is_some());
        assert!(body["vlans"].get("999").is_none(), "unused VLANs must not leak to AP");
        assert_eq!(body["vlans"]["101"]["tunnel_mode"], "gre-raw-crypted",
            "AP VLAN tunnel mode must come from the profile, not global vlans");
        assert_eq!(body["vlans"]["101"]["vni"], 101);
        assert!(body["vlans"]["101"].get("subnet").is_none(),
            "AP VLANs carry no L3 subnet: {}", body["vlans"]["101"]);
        assert!(body["vlans"]["101"].get("controller_ports").is_none(),
            "controller port bindings are controller-side: {}", body["vlans"]["101"]);
        assert!(body["vlans"]["101"].get("routed_interface").is_none(),
            "full routed-interface policy is controller-side: {}", body["vlans"]["101"]);
        assert!(body["vlans"]["101"].get("name").is_none(), "{}", body["vlans"]["101"]);
        assert_eq!(body["profiles"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn desired_includes_controller_uplink_health_by_ip() {
        let store = StateStore::new("ctl");
        for (cid, ip, healthy) in [
            ("controller0", "10.0.0.44", false),
            ("controller1", "10.0.0.45", true),
        ] {
            store.set_local(
                StateKey::UserField { client: format!("controller:{cid}"), field: "local_ip".into() },
                serde_json::json!(ip),
                None,
            );
            store.set_local(
                StateKey::UserField { client: format!("controller:{cid}"), field: "uplink".into() },
                serde_json::json!(healthy),
                None,
            );
        }
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("dev1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let body: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(body["controller_uplinks"]["10.0.0.44"], serde_json::json!(false));
        assert_eq!(body["controller_uplinks"]["10.0.0.45"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn unknown_ap_gets_unassigned_profile() {
        let store = StateStore::new("ctl");
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ghost"), None).await;
        let body = String::from_utf8_lossy(&resp);
        assert!(body.contains("\"profiles\":[]"), "got: {body}");
        assert!(body.contains("unassigned"), "got: {body}");
    }

    #[tokio::test]
    async fn ap_with_ap_info_but_no_profile_is_unassigned() {
        let store = StateStore::new("ctl");
        store.set_local(
            StateKey::UserField { client: "ap:lonely".into(), field: "ap_info".into() },
            serde_json::json!({"model": "test"}),
            None,
        );
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("lonely"), None).await;
        let body = String::from_utf8_lossy(&resp);
        assert!(body.contains("unassigned"));
        assert!(body.contains("test"));
        assert!(body.contains("\"profiles\":[]"));
    }

    #[tokio::test]
    async fn admin_cert_can_set_profile() {
        let store = StateStore::new("ctl");
        let body = br#"{"key":{"kind":"user_field","client":"ap:x","field":"profile:default_radio0"},"value":{"ssid":"s"}}"#;
        let resp = route(&store, "POST", "/v1/state/set", body, true, Some("controller0"), None).await;
        assert!(String::from_utf8_lossy(&resp).contains("200"));
        let get = route(&store, "GET", "/v1/agent/desired", b"", false, Some("x"), None).await;
        assert!(String::from_utf8_lossy(&get).contains("\"ssid\":\"s\""));
    }

    #[tokio::test]
    async fn desired_state_carries_only_own_area_mdns_and_no_floorplan_data() {
        let store = StateStore::new("ctl");
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({
                "area": "lobby",
                "floor": "1", "position": "2000,5000", "height": 3000.0,
                "mdns_whitelist_active": true,
                "mdns_devices": [
                    {"mac": "aa:bb:cc:dd:ee:01", "services": ["_ipp._tcp"], "vlans": [5]}
                ],
            }),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "fleet".into() },
            serde_json::json!({
                "area": "warehouse",
                "floor": "2", "position": "8000,9000", "height": 4000.0,
                "mdns_whitelist_active": true,
                "mdns_devices": [
                    {"mac": "aa:bb:cc:dd:ee:02", "services": ["_http._tcp"], "vlans": [6]}
                ],
            }),
            None,
        );
        let fp = crate::rf::Floorplan {
            floor: "1".into(), site: "s".into(), holes: vec![], name: "F".into(),
            width_m: 50.0, height_m: 50.0,
            image_svg: Some("<svg>TOP-SECRET-FLOORPLAN</svg>".into()),
            background: None,
            walls: vec![], ap_placements: vec![],
            areas: Vec::new(), default_wall_profile: None,
            default_wall_attenuation_db: 3.0, floor_attenuation_db: 12.0,
        };
        crate::rf::save_floorplan(&store, &fp).unwrap();
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let text = String::from_utf8_lossy(&resp[split + 4..]).to_string();
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        let mdns = body["mdns_devices"].as_array().unwrap();
        assert_eq!(mdns.len(), 1, "{mdns:?}");
        assert_eq!(mdns[0]["mac"], "aa:bb:cc:dd:ee:01");
        assert!(!text.contains("warehouse"), "other area leaked: {text}");
        assert!(!text.contains("TOP-SECRET-FLOORPLAN"), "floorplan image leaked: {text}");
        assert!(body.get("floorplan").is_none() && body.get("areas").is_none());
    }

    #[tokio::test]
    async fn desired_state_scopes_clients_actions_and_pmksa_to_this_ap() {
        let store = StateStore::new("ctl");
        for (ap, field, ssid, enc, ifname) in [
            ("ap1", "profile:default_radio0", "lab-psk", "wpa2-psk", "w2v5"),
            ("ap1", "profile:default_radio1", "guest", "open", "w5v5"),
            ("ap2", "profile:default_radio0", "other-psk", "wpa2-psk", "w2v5"),
        ] {
            store.set_local(
                StateKey::UserField { client: format!("ap:{ap}"), field: field.into() },
                serde_json::json!({
                    "ifname": ifname, "ssid": ssid, "encryption": enc, "key": "k",
                }),
                None,
            );
        }
        let c1 = "02:00:00:00:00:a1";
        let c2 = "02:00:00:00:00:a2";
        for (mac, ap) in [(c1, "ap1"), (c2, "ap2")] {
            store.set_local(
                StateKey::UserField { client: mac.into(), field: "ap".into() },
                serde_json::json!(ap),
                None,
            );
            store.set_local(
                StateKey::UserField { client: mac.into(), field: "tk".into() },
                serde_json::json!({"kck_verified": true, "at_ms": 1u64}),
                None,
            );
            store.set_local(
                StateKey::UserField { client: mac.into(), field: "auth_method".into() },
                serde_json::json!("4wh"),
                None,
            );
            crate::users::queue_client_action(&store, mac, "kick", "test", now_ms()).unwrap();
        }
        for (ap, iface) in [
            ("ap1", "w2v5"),
            ("ap1", "w5v5"),
            ("ap1", "w2v5_foreign"),
            ("ap2", "w2v5"),
        ] {
            store.set_pmksa_record(
                ap,
                c1,
                iface,
                crate::PmksaRecord {
                    iface: iface.into(),
                    mac: c1.into(),
                    pmk: [0x11; 32],
                    pmkid: [0x22; 16],
                    akmp: 1,
                    expires_s: 43200,
                },
                None,
            );
        }
        async fn desired(store: &StateStore, ap: &str) -> serde_json::Value {
            let resp = route(store, "GET", "/v1/agent/desired", b"", false, Some(ap), None).await;
            let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            serde_json::from_slice(&resp[split + 4..]).unwrap()
        }
        let d1 = desired(&store, "ap1").await;
        let auth1: Vec<&str> = d1["authorize"].as_array().unwrap().iter()
            .filter_map(|m| m["mac"].as_str()).collect();
        assert_eq!(auth1, vec![c1]);
        assert_eq!(d1["client_actions"].as_array().unwrap().len(), 1);
        assert_eq!(d1["client_actions"][0]["mac"], c1);
        let pm1: Vec<&str> = d1["pmksa"].as_array().unwrap().iter()
            .filter_map(|p| p["iface"].as_str()).collect();
        assert_eq!(pm1, vec!["w2v5"], "only local keyed SSID PMKSA");
        let mut prof1: Vec<&str> = d1["profiles"].as_array().unwrap().iter()
            .filter_map(|p| p["ssid"].as_str()).collect();
        prof1.sort_unstable();
        assert_eq!(prof1, vec!["guest", "lab-psk"]);
        assert!(!prof1.contains(&"other-psk"), "other AP's profile must not leak");

        let d2 = desired(&store, "ap2").await;
        let auth2: Vec<&str> = d2["authorize"].as_array().unwrap().iter()
            .filter_map(|m| m["mac"].as_str()).collect();
        assert_eq!(auth2, vec![c2]);
        assert_eq!(d2["client_actions"].as_array().unwrap().len(), 1);
        assert_eq!(d2["client_actions"][0]["mac"], c2);
        let pm2: Vec<&str> = d2["pmksa"].as_array().unwrap().iter()
            .filter_map(|p| p["iface"].as_str()).collect();
        assert_eq!(pm2, vec!["w2v5"]);
        let prof2: Vec<&str> = d2["profiles"].as_array().unwrap().iter()
            .filter_map(|p| p["ssid"].as_str()).collect();
        assert_eq!(prof2, vec!["other-psk"]);
    }

    #[tokio::test]
    async fn desired_state_drops_ap_radius_fields() {
        let store = StateStore::new("ctl");
        store.set_local(
            StateKey::UserField {
                client: "ap:ap1".into(),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({
                "ifname": "w2v5", "ssid": "corp", "encryption": "wpa3-enterprise",
                "controller_handshake": true,
                "radius_server": "10.0.0.44", "radius_secret": "old-secret",
                "auth_server": "10.0.0.44", "auth_port": "1812", "auth_secret": "old-secret",
                "acct_server": "10.0.0.44", "acct_port": "1813", "acct_secret": "old-secret",
                "dae_client": "10.0.0.44", "dae_port": "3799", "dae_secret": "old-secret",
            }),
            None,
        );
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let v: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        let p = &v["profiles"][0];
        for field in [
            "radius_server", "radius_secret",
            "auth_server", "auth_port", "auth_secret",
            "acct_server", "acct_port", "acct_secret",
            "dae_client", "dae_port", "dae_secret",
            "splitmac",
        ] {
            assert!(p.get(field).is_none(), "desired profile must not carry {field}: {p}");
        }
        assert_eq!(p["controller_handshake"], true);
    }

    #[tokio::test]
    async fn desired_state_includes_active_sounding_cycle() {
        let store = StateStore::new("ctl");
        for (ap, iface, bssid) in [
            ("ap1", "w5a", "02:00:00:00:00:01"),
            ("ap2", "w5b", "02:00:00:00:00:02"),
        ] {
            store.set_local(
                StateKey::UserField { client: format!("ap:{ap}"), field: format!("profile:{iface}") },
                serde_json::json!({
                    "ifaces": iface, "ifname": iface, "ssid": "lab",
                    "encryption": "wpa2-psk", "key": "secret-key"
                }),
                None,
            );
            crate::neighbor::set_ap_bss(&store, ap, &[crate::neighbor::BssEntry {
                iface: iface.into(),
                bssid: bssid.into(),
                ssid: "lab".into(),
                op_class: 115,
                channel: 36,
                ftm_responder: false,
            }]);
            store.set_local(
                StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
                serde_json::json!({"floor": "0", "position": "1000,1000"}),
                None,
            );
        }
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let desired: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        let sounding = desired["sounding"].as_array().expect("sounding array");
        assert_eq!(sounding.len(), 1, "one sounding radio for ap1: {sounding:?}");
        assert_eq!(sounding[0]["ifname"], "w5a");
        assert_eq!(sounding[0]["local_bssid"], "02:00:00:00:00:01");
        assert_eq!(sounding[0]["peer_bssid"], "02:00:00:00:00:02");
        assert_eq!(sounding[0]["ssid"], "lab");
        assert_eq!(sounding[0]["key"], "secret-key");
        assert_eq!(sounding[0]["frequency_mhz"], 5180);
        assert_eq!(sounding[0]["band"], "5g");
        assert_eq!(sounding[0]["target_sta_mac"],
            crate::sounding::sounding_sta_mac("ap2", "ap1", 115, 36));
    }
}

#[cfg(test)]
mod config_api_tests {
    use super::*;
    use crate::config::{ConfigManager, GitConfig, GitMode};

    const CFG: &str = r#"site "lab" {
}

ssid-profiles {
    ssid-profile "p" {
        ssid "ssid"
        encryption "psk2"
        key "psk-public"
        tunnel-mode "vxlan"
    }
}

ap-groups {
    ap-group "g" {
        country "NL"
        radio "2g" {
            ssid "p"
        }
    }
}

ap "ap1" {
    ap-group "g"
}
"#;

    fn manager(tag: &str) -> (Arc<ConfigManager>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("wavetail-api-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(StateStore::new("controller0"));
        let mgr = Arc::new(ConfigManager::new(
            store,
            dir.join("fleet.kdl"),
            GitConfig {
                dir: Some(dir.join("git")),
                mode: GitMode::Local,
                remote: None,
                branch: "main".into(),
                push: false,
                poll_s: 60,
            },
        ));
        std::fs::write(&mgr.fleet_path, CFG).unwrap();
        mgr.startup().unwrap();
        (mgr, dir)
    }

    fn json_body(resp: &[u8]) -> serde_json::Value {
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        serde_json::from_slice(&resp[split + 4..]).unwrap()
    }

    #[tokio::test]
    async fn ui_proxy_route_serves_local_ui_and_requires_controller_cert() {
        let (mgr, dir) = manager("ui-proxy");
        let resp = route_inner(
            &mgr.store,
            "GET",
            "/v1/ui/overview",
            b"",
            true,
            Some("controller0"),
            None,
            Some(&mgr),
        )
        .await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        let body = json_body(&resp);
        assert!(body.get("vlan_names").is_some(), "{body}");
        let denied = route_inner(
            &mgr.store,
            "GET",
            "/v1/ui/overview",
            b"",
            false,
            Some("ap1"),
            None,
            Some(&mgr),
        )
        .await;
        assert!(String::from_utf8_lossy(&denied).starts_with("HTTP/1.1 403"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn config_routes_require_admin_and_workflow() {
        let (mgr, dir) = manager("flow");
        let denied = route_config(&mgr, "GET", "/v1/config/active", b"", false, Some("ap1"));
        assert!(String::from_utf8_lossy(&denied).contains("403"));

        let active = route_config(&mgr, "GET", "/v1/config/active", b"", true, Some("controller0"));
        assert!(json_body(&active)["config"].as_str().unwrap().contains("psk-public"));

        let conf = route_config(&mgr, "POST", "/v1/config/configure", b"{}", true, Some("controller0"));
        assert!(String::from_utf8_lossy(&conf).contains("200"));

        let changed = CFG.replace("ssid \"ssid\"", "ssid \"changed\"");
        let load = serde_json::json!({"mode": "override", "text": changed}).to_string();
        let r = route_config(&mgr, "POST", "/v1/config/load", load.as_bytes(), true, Some("controller0"));
        assert!(String::from_utf8_lossy(&r).contains("200"));

        let cmp = route_config(&mgr, "GET", "/v1/config/compare", b"", true, Some("controller0"));
        assert!(json_body(&cmp)["diff"].as_str().unwrap().contains("changed"));

        let check = route_config(&mgr, "POST", "/v1/config/commit", br#"{"check_only":true}"#, true, Some("controller0"));
        assert!(String::from_utf8_lossy(&check).contains("passed"));
        let active_before = route_config(&mgr, "GET", "/v1/config/active", b"", true, Some("controller0"));
        assert!(json_body(&active_before)["config"].as_str().unwrap().contains("ssid \"ssid\""));

        let commit = route_config(&mgr, "POST", "/v1/config/commit", br#"{"comment":"api commit"}"#, true, Some("controller0"));
        assert!(String::from_utf8_lossy(&commit).contains("committed"));
        let active_after = route_config(&mgr, "GET", "/v1/config/active", b"", true, Some("controller0"));
        assert!(json_body(&active_after)["config"].as_str().unwrap().contains("ssid \"changed\""));
        let history = route_config(&mgr, "GET", "/v1/config/git/history", b"", true, Some("controller0"));
        let history_text = json_body(&history)["history"].as_str().unwrap_or("").to_string();
        assert!(history_text.contains("api commit"));
        assert!(history_text.contains("diff --git a/fleet.kdl b/fleet.kdl"));

        let rb = route_config(&mgr, "POST", "/v1/config/rollback", br#"{"n":1}"#, true, Some("controller0"));
        assert!(json_body(&rb)["config"].as_str().unwrap().contains("ssid \"ssid\""));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn config_set_and_delete_routes_edit_candidate() {
        let (mgr, dir) = manager("set");
        let _ = route_config(&mgr, "POST", "/v1/config/configure", b"{}", true, Some("controller0"));
        let set = serde_json::json!({"path": "ssid-profile.p.ssid", "value": "set-ssid"}).to_string();
        let r = route_config(&mgr, "POST", "/v1/config/set", set.as_bytes(), true, Some("controller0"));
        assert!(String::from_utf8_lossy(&r).contains("200"));
        let cand = route_config(&mgr, "GET", "/v1/config/candidate", b"", true, Some("controller0"));
        assert!(json_body(&cand)["config"].as_str().unwrap().contains("set-ssid"));
        let del = br#"{"path":"ssid-profile.p.key"}"#;
        let r = route_config(&mgr, "POST", "/v1/config/delete", del, true, Some("controller0"));
        assert!(String::from_utf8_lossy(&r).contains("200"));
        let cand = route_config(&mgr, "GET", "/v1/config/candidate", b"", true, Some("controller0"));
        assert!(!json_body(&cand)["config"].as_str().unwrap().contains("psk-public"));
        let _ = std::fs::remove_dir_all(dir);
    }
    #[tokio::test]
    async fn ft_peer_config_is_injected_into_desired_profiles() {
        let store = StateStore::new("ft-api");
        for (ap, ifname, mac) in [
            ("ap1", "w2v5", "02:00:00:00:11:01"),
            ("ap2", "w2v5", "02:00:00:00:11:02"),
        ] {
            store.set_local(
                StateKey::UserField {
                    client: format!("ap:{ap}"),
                    field: "profile:default_radio0".into(),
                },
                serde_json::json!({
                    "ifaces": "default_radio0",
                    "ifname": ifname,
                    "profile_name": "ft-psk",
                    "ssid": "ft-ssid",
                    "encryption": "psk2",
                    "key": "k",
                    "ft": true,
                }),
                None,
            );
            store.set_local(
                StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
                serde_json::json!({}),
                None,
            );
            let body = serde_json::json!([{"ifname": ifname, "mac": mac}]).to_string();
            let resp = route(&store, "POST", "/v1/agent/bss", body.as_bytes(), false, Some(ap), None).await;
            assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"), "{}", String::from_utf8_lossy(&resp));
        }
        let fp = crate::rf::Floorplan {
            floor: "1".into(), site: "s".into(), holes: vec![], name: "F1".into(),
            width_m: 50.0, height_m: 50.0, image_svg: None,
            background: None,
            walls: vec![],
            ap_placements: vec![
                crate::rf::ApPlacement {
                    ap: "ap1".into(), x: 5.0, y: 5.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: None, elevation_deg: None,
                    tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None,
                },
                crate::rf::ApPlacement {
                    ap: "ap2".into(), x: 10.0, y: 5.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: None, elevation_deg: None,
                    tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None,
                },
            ],
            areas: Vec::new(),
            default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0,
        };
        crate::rf::save_floorplan(&store, &fp).unwrap();
        let desired = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let body = json_body(&desired);
        let p = &body["profiles"][0];
        assert_eq!(p["mobility_domain"], crate::ft::mobility_domain_hex("ft-ssid"));
        assert_eq!(p["r0kh_id"], "ap1-w2v5");
        assert_eq!(p["ft_iface"], "br100");
        assert!(p.get("rrb_key").is_none(), "no RRB key in desired state");
        assert!(p.get("r0kh").is_none(), "no RRB peers in desired state");
        assert!(p.get("r1kh").is_none(), "no RRB peers in desired state");
        // Association refreshes peer config state for the anchor and neighbor.
        let assoc = serde_json::json!({
            "mac": "02:00:00:00:00:30", "vlan": 5, "band": "2g",
            "iface": "w2v5", "authorized": false, "new_assoc": true,
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/client", assoc.as_bytes(), false, Some("ap1"), None).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
        assert!(store.get(
            &StateKey::UserField { client: "ap:ap2".into(), field: "ft_peer:w2v5".into() },
            now_ms(),
        ).is_some());
    }

    #[tokio::test]
    async fn agent_disconnect_route_records_reason_and_fast_reconnects() {
        let store = StateStore::new("disconnect-api");
        let mac = "02:00:00:00:00:71";
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "tk".into() },
            serde_json::json!({"kck_verified": true}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "client_role".into() },
            serde_json::json!("managed"),
            None,
        );
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "radius_vlan".into() },
            serde_json::json!(105),
            None,
        );
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "vlan".into() },
            serde_json::json!(105),
            None,
        );
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "open_bss".into() },
            serde_json::json!(true),
            None,
        );
        store.set_local(
            StateKey::Pmk { client: mac.into(), pmkid: "w2v5".into() },
            serde_json::json!({"pmk": "11".repeat(32)}),
            None,
        );
        let body = serde_json::json!({
            "mac": mac, "iface": "w2v5", "reason": 15,
        }).to_string();
        let r = route(&store, "POST", "/v1/agent/disconnect", body.as_bytes(), false, Some("ap1"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        assert_eq!(
            store.get(&StateKey::UserField { client: mac.into(), field: "tk".into() }, now_ms())
                .unwrap()["kck_verified"],
            false,
            "disconnect must invalidate PTKSA"
        );
        for field in ["client_role", "radius_vlan", "vlan", "open_bss"] {
            assert!(store.get(
                &StateKey::UserField { client: mac.into(), field: field.into() },
                now_ms(),
            ).unwrap().is_null(), "disconnect must clear {field}");
        }
        assert!(store.get(&StateKey::UserField { client: mac.into(), field: "session_reset".into() }, now_ms()).is_some(),
            "disconnect must withdraw client from active table");
        assert!(store.get(
            &StateKey::Pmk { client: mac.into(), pmkid: "w2v5".into() },
            now_ms(),
        ).is_some(), "disconnect must preserve PMK/PMKSA for fast reconnect");
        let d = store.get(
            &StateKey::UserField { client: mac.into(), field: "last_disconnect".into() },
            now_ms(),
        ).expect("disconnect recorded");
        assert_eq!(d["reason"], 15);
        assert_eq!(
            store.get(&StateKey::UserField { client: mac.into(), field: "disconnect_count".into() }, now_ms()),
            Some(serde_json::json!(1))
        );
        // Poll fallback with unknown reason arriving right after the event
        // must not double-count or erase the known reason.
        let dup = serde_json::json!({"mac": mac, "iface": "w2v5", "reason": 0}).to_string();
        let r = route(&store, "POST", "/v1/agent/disconnect", dup.as_bytes(), false, Some("ap1"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 200"));
        let d = store.get(
            &StateKey::UserField { client: mac.into(), field: "last_disconnect".into() },
            now_ms(),
        ).unwrap();
        assert_eq!(d["reason"], 15);
        assert_eq!(
            store.get(&StateKey::UserField { client: mac.into(), field: "disconnect_count".into() }, now_ms()),
            Some(serde_json::json!(1))
        );
        // Fast reassociation within 30s bumps the roam-flap counter.
        let assoc = serde_json::json!({
            "mac": mac, "vlan": 5, "band": "2g", "authorized": true, "new_assoc": true,
        }).to_string();
        let r = route(&store, "POST", "/v1/agent/client", assoc.as_bytes(), false, Some("ap1"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        assert_eq!(
            store.get(&StateKey::UserField { client: mac.into(), field: "fast_reconnects".into() }, now_ms()),
            Some(serde_json::json!(1))
        );
    }

    #[tokio::test]
    async fn read_issues_route_returns_sorted_issues() {
        let store = std::sync::Arc::new(StateStore::new("read-issues"));
        store.set_local(
            StateKey::UserField { client: "controller:controller0".into(), field: "uplink".into() },
            serde_json::json!(false), None,
        );
        let (cfg, _dir) = manager("read-issues");
        let resp = route_read(&store, &cfg, "/v1/read/issues", false).await;
        let body = json_body(&resp);
        assert_eq!(body["counts"]["critical"], 1, "{body}");
        assert_eq!(body["issues"][0]["kind"], "controller_uplink_down", "{body}");
    }

    #[tokio::test]
    async fn agent_ops_and_desired_probe_config_are_wired() {
        let store = StateStore::new("ops-api");
        store.set_local(
            StateKey::UserField { client: "site:lab".into(), field: "probe_domain".into() },
            serde_json::json!("probe.test"),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0", "ifname": "w2v5", "ssid": "local",
                "encryption": "psk2", "key": "k", "vlan": 5,
                "tunnel_mode": "local-breakout", "band": "2g",
            }),
            None,
        );
        let desired = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let body: serde_json::Value = serde_json::from_slice(
            &desired[desired.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..]
        ).unwrap();
        assert_eq!(body["probe_vlans"], serde_json::json!([5]));
        assert_eq!(body["probe_domain"], "probe.test");

        let ops = serde_json::json!({
            "link": {"iface": "eth0", "carrier": true, "speed_mbps": 1000, "mtu": 1500},
            "mtu_path": 1500,
            "mtu_expected": 9000,
            "probes": [{"vlan": 5, "probe": "dhcp", "ok": true, "offered_ip": "10.0.0.5"}]
        }).to_string();
        let r = route(&store, "POST", "/v1/agent/ops", ops.as_bytes(), false, Some("ap1"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        let mtu = store.get(
            &StateKey::UserField { client: "ap:ap1".into(), field: "mtu_probe".into() },
            now_ms(),
        ).unwrap();
        assert_eq!(mtu["degraded"], true);
        let state = route(&store, "GET", "/v1/state/ops", b"", true, Some("controller0"), None).await;
        let sb: serde_json::Value = serde_json::from_slice(
            &state[state.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..]
        ).unwrap();
        assert!(sb["vlans"].as_array().unwrap().iter().any(|v| v["vlan"] == "5"));
        assert!(sb.get("switches").is_some());
    }

    #[tokio::test]
    async fn admin_blacklist_kick_and_reauth_feed_desired_state() {
        let store = StateStore::new("blacklist-api");
        let mac = "02:00:00:00:00:70";
        let body_of = |resp: &[u8]| -> serde_json::Value {
            let i = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            serde_json::from_slice(&resp[i + 4..]).unwrap()
        };
        let add = br#"{"mac":"02:00:00:00:00:70","reason":"lost"}"#;
        let denied = route(&store, "POST", "/v1/admin/blacklist/add", add, false, Some("ap1"), None).await;
        assert!(String::from_utf8_lossy(&denied).contains("403 Forbidden"));

        let r = route(&store, "POST", "/v1/admin/blacklist/add", add, true, Some("controller0"), None).await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        let body: serde_json::Value = body_of(&r);
        assert_eq!(body["entry"]["mac"], mac);
        assert_eq!(body["entry"]["reason"], "lost");

        let list = route(&store, "GET", "/v1/admin/blacklist", b"", true, Some("controller0"), None).await;
        let list_v: serde_json::Value = body_of(&list);
        assert_eq!(list_v["entries"].as_array().unwrap().len(), 1);

        // A verified TK for a blacklisted client must not be authorized on
        // controller-handshake BSSes, and the desired state carries the block.
        for client in [mac, "02:00:00:00:00:72"] {
            store.set_local(
                StateKey::UserField { client: client.into(), field: "ap".into() },
                serde_json::json!("ap1"),
                None,
            );
        }
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "tk".into() },
            serde_json::json!({"kck_verified": true, "at_ms": now_ms(), "tk": "ab".repeat(16)}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "auth_method".into() },
            serde_json::json!("eap"), None,
        );
        // Uppercase state key must also be excluded by the case-insensitive
        // blacklist check in the desired authorize filter.
        let mac_upper = "02:00:00:00:00:72";
        let r = route(
            &store, "POST", "/v1/admin/blacklist/add",
            br#"{"mac":"02:00:00:00:00:72"}"#, true, Some("controller0"), None,
        ).await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"));
        store.set_local(
            StateKey::UserField { client: mac_upper.to_ascii_uppercase(), field: "tk".into() },
            serde_json::json!({"kck_verified": true, "at_ms": now_ms(), "tk": "cd".repeat(16)}),
            None,
        );
        let desired = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let dv: serde_json::Value = body_of(&desired);
        assert_eq!(dv["blacklist"][0]["mac"], mac);
        assert!(dv["authorize"].as_array().unwrap().is_empty(), "blacklisted clients not authorized: {dv}");

        // Kick queues a one-shot action; force-reauth invalidates session
        // material and queues the reauth action with a newer sequence.
        let kick = route(&store, "POST", "/v1/admin/client/kick", br#"{"mac":"02:00:00:00:00:70"}"#, true, Some("controller0"), None).await;
        assert!(String::from_utf8_lossy(&kick).starts_with("HTTP/1.1 200"));
        let desired = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let dv: serde_json::Value = body_of(&desired);
        assert_eq!(dv["client_actions"][0]["action"], "kick");
        let seq1 = dv["client_actions"][0]["seq"].as_u64().unwrap();
        let reauth = route(&store, "POST", "/v1/admin/client/reauth", br#"{"mac":"02:00:00:00:00:70"}"#, true, Some("controller0"), None).await;
        assert!(String::from_utf8_lossy(&reauth).starts_with("HTTP/1.1 200"));
        let desired = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let dv: serde_json::Value = body_of(&desired);
        assert_eq!(dv["client_actions"][0]["action"], "reauth");
        assert!(dv["client_actions"][0]["seq"].as_u64().unwrap() > seq1);
        let tk = store.get(&StateKey::UserField { client: mac.into(), field: "tk".into() }, now_ms() + 1).unwrap();
        assert_eq!(tk["kck_verified"], false, "reauth invalidates TK: {tk}");

        // A blacklisted association report queues another kick.
        let assoc = serde_json::json!({"mac": mac, "new_assoc": true}).to_string();
        let r = route(&store, "POST", "/v1/agent/client", assoc.as_bytes(), false, Some("ap1"), None).await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"));
        let desired = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let dv: serde_json::Value = body_of(&desired);
        assert_eq!(dv["client_actions"][0]["action"], "kick");

        let rm = route(&store, "POST", "/v1/admin/blacklist/remove", br#"{"mac":"02:00:00:00:00:70"}"#, true, Some("controller0"), None).await;
        let rv: serde_json::Value = body_of(&rm);
        assert_eq!(rv["removed"], true);
        let _ = route(&store, "POST", "/v1/admin/blacklist/remove", br#"{"mac":"02:00:00:00:00:72"}"#, true, Some("controller0"), None).await;
        let desired = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let dv: serde_json::Value = body_of(&desired);
        assert!(dv["blacklist"].as_array().unwrap().is_empty());

        let bad = route(&store, "POST", "/v1/admin/blacklist/add", br#"{"mac":"bad"}"#, true, Some("controller0"), None).await;
        assert!(String::from_utf8_lossy(&bad).starts_with("HTTP/1.1 400"));
    }

    #[tokio::test]
    async fn keyed_ft_tk_and_xxkey_routes_wire_target_bss_keys() {
        let store = StateStore::new("keyed-ft-api");
        let bss = r#"[{"ifname":"w2v5","mac":"02:00:00:00:20:01"}]"#;
        let r = route(&store, "POST", "/v1/agent/bss", bss.as_bytes(), false, Some("ap1"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        let keyed = r#"[{"ifname":"w2v5","mac":"02:00:00:00:20:01"}]"#;
        let r = route(&store, "POST", "/v1/agent/keyed", keyed.as_bytes(), false, Some("ap1"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 200"));
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0", "ifname": "w2v5", "ssid": "ft-sae",
                "encryption": "sae", "key": "k", "ft": true, "okc": true,
                "controller_handshake": true,
            }),
            None,
        );
        // Target-BSS TK reported by the agent after hostapd FT reassociation.
        let tk_body = serde_json::json!({
            "mac": "02:00:00:00:00:60", "iface": "w2v5",
            "tk": "ab".repeat(16), "suite": "gcmp", "aa": "02:00:00:00:20:01",
            "ft": true,
        }).to_string();
        let r = route(&store, "POST", "/v1/agent/tk", tk_body.as_bytes(), false, Some("ap1"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        let tk = crate::splitmac::lookup_tk(&store, "02:00:00:00:00:60", now_ms()).expect("TK");
        assert_eq!(tk.aa, [0x02, 0, 0, 0, 0x20, 0x01]);
        assert_eq!(tk.suite, "gcmp");
        assert_eq!(
            store
                .get(
                    &StateKey::UserField { client: "02:00:00:00:00:60".into(), field: "auth_method".into() },
                    now_ms(),
                )
                .and_then(|v| v.as_str().map(String::from)),
            Some("11r".to_string())
        );
        // AA mismatch is rejected (wrong BSS binding).
        let bad = serde_json::json!({
            "mac": "02:00:00:00:00:60", "iface": "w2v5",
            "tk": "cd".repeat(16), "suite": "ccmp", "aa": "02:00:00:00:20:02",
        }).to_string();
        let r = route(&store, "POST", "/v1/agent/tk", bad.as_bytes(), false, Some("ap1"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 400"), "{}", String::from_utf8_lossy(&r));

        // SAE PMK reported by the agent: stored for SAE/FT-SAE derivation and
        // used to build the initial M1 on a controller-handshake SAE BSS.
        let xx = serde_json::json!({
            "mac": "02:00:00:00:00:61", "iface": "w2v5", "xxkey": "55".repeat(32),
        }).to_string();
        let r = route(&store, "POST", "/v1/agent/xxkey", xx.as_bytes(), false, Some("ap1"), None).await;
        let body = json_body(&r);
        assert_eq!(body["ok"], true, "{body}");
        assert_eq!(body["m1_sent"], true, "keyed SAE PMK must trigger M1: {body}");
        let pmk = store.get(
            &StateKey::Pmk { client: "02:00:00:00:00:61".into(), pmkid: "ft-sae".into() },
            now_ms(),
        ).expect("SAE PMK stored");
        assert_eq!(pmk["pmk"], "55".repeat(32));
        let m1 = store.get(
            &StateKey::UserField { client: "eapol:02:00:00:00:00:61".into(), field: "m1".into() },
            now_ms(),
        ).expect("M1 recorded");
        assert_eq!(m1["bssid"], "02:00:00:00:20:01");
        // Association with ft=true records the FT AKM selection.
        let assoc = serde_json::json!({
            "mac": "02:00:00:00:00:62", "vlan": 5, "band": "2g",
            "iface": "w2v5", "authorized": false, "new_assoc": true, "ft": true,
        }).to_string();
        let r = route(&store, "POST", "/v1/agent/client", assoc.as_bytes(), false, Some("ap1"), None).await;
        assert!(r.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        let aft = store.get(
            &StateKey::UserField { client: "02:00:00:00:00:62".into(), field: "assoc_ft".into() },
            now_ms(),
        ).unwrap();
        assert_eq!(aft, serde_json::json!(true));
    }

    #[test]
    fn api_key_bearer_parsing_roles_and_read_routes() {
        let hdrs = vec![
            ("authorization".to_string(), "Bearer wfk_abc".to_string()),
            ("x-api-key".to_string(), "wfk_alt".to_string()),
        ];
        assert_eq!(api_bearer(&hdrs).as_deref(), Some("wfk_abc"));
        assert_eq!(api_bearer(&[("x-api-key".into(), "wfk_alt".into())]).as_deref(), Some("wfk_alt"));
        assert_eq!(api_bearer(&[]), None);
        assert_eq!(api_bearer(&[("authorization".into(), "Basic zzz".into())]), None);
        use crate::auth::Role;
        // redacted viewer: reads + redacted config only
        assert!(api_role_allows(Role::RedactedViewer, "GET", "/v1/read/status"));
        assert!(api_role_allows(Role::RedactedViewer, "GET", "/v1/config/active"));
        assert!(!api_role_allows(Role::RedactedViewer, "POST", "/v1/config/set"));
        assert!(!api_role_allows(Role::RedactedViewer, "GET", "/v1/config/log"));
        // full viewer: full read-only config including history/log
        assert!(api_role_allows(Role::FullViewer, "GET", "/v1/config/active"));
        assert!(api_role_allows(Role::FullViewer, "GET", "/v1/config/log"));
        assert!(!api_role_allows(Role::FullViewer, "POST", "/v1/config/set"));
        // basic operations: redacted config reads + kick/reauth
        assert!(api_role_allows(Role::RedactedBasicOps, "POST", "/v1/admin/client/kick"));
        assert!(api_role_allows(Role::RedactedBasicOps, "POST", "/v1/admin/client/reauth"));
        assert!(!api_role_allows(Role::RedactedBasicOps, "POST", "/v1/admin/blacklist/add"));
        assert!(!api_role_allows(Role::RedactedBasicOps, "POST", "/v1/config/set"));
        // admin: full config workflow + admin client actions
        assert!(api_role_allows(Role::Admin, "POST", "/v1/config/set"));
        assert!(api_role_allows(Role::Admin, "POST", "/v1/config/commit"));
        assert!(api_role_allows(Role::Admin, "GET", "/v1/read/logs?q=x"));
        assert!(api_role_allows(Role::Admin, "POST", "/v1/admin/blacklist/add"));
        assert!(!api_role_allows(Role::Admin, "POST", "/v1/agent/client"));
    }

    #[tokio::test]
    async fn read_routes_serve_status_client_and_logs() {
        let store = std::sync::Arc::new(StateStore::new("read"));
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
            serde_json::json!("10.0.0.1"), None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            serde_json::json!({"model":"t","radios":[]}), None,
        );
        let mac = "02:00:00:00:00:42";
        store.set_local(StateKey::UserField { client: mac.into(), field: "ap".into() }, serde_json::json!("ap1"), None);
        store.set_local(StateKey::UserField { client: mac.into(), field: "ssid".into() }, serde_json::json!("lab"), None);
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "tk".into() },
            serde_json::json!({"tk":"aabb","kck_verified":true}), None,
        );
        let (cfg, _dir) = manager("read-api");
        let resp = route_read(&store, &cfg, "/v1/read/status", false).await;
        let body = json_body(&resp);
        assert!(body["aps"].as_array().is_some_and(|a| !a.is_empty()), "{body}");
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
        let raw_cfg = route_read(&store, &cfg, "/v1/read/config", false).await;
        let raw_text = json_body(&raw_cfg)["config"].as_str().unwrap_or("").to_string();
        assert!(raw_text.contains("psk-public"), "{raw_text}");
        let redacted_cfg = route_read(&store, &cfg, "/v1/read/config", true).await;
        let redacted_text = json_body(&redacted_cfg)["config"].as_str().unwrap_or("").to_string();
        assert!(!redacted_text.contains("psk-public"), "{redacted_text}");
        assert!(redacted_text.contains("key \"***\""), "{redacted_text}");
        let query_redacted = route_read(&store, &cfg, "/v1/read/config?redact=1", false).await;
        let query_text = json_body(&query_redacted)["config"].as_str().unwrap_or("").to_string();
        assert!(!query_text.contains("psk-public"), "{query_text}");
        let active_red = route_config_inner(&cfg, "GET", "/v1/config/active", b"", true, Some("controller0"), true);
        let active_text = json_body(&active_red)["config"].as_str().unwrap_or("").to_string();
        assert!(!active_text.contains("psk-public"), "{active_text}");
        assert!(active_text.contains("key \"***\""), "{active_text}");
        let active_full = route_config_inner(&cfg, "GET", "/v1/config/active", b"", true, Some("controller0"), false);
        assert!(json_body(&active_full)["config"].as_str().unwrap_or("").contains("psk-public"));
        let resp = route_read(&store, &cfg, "/v1/read/client?mac=02:00:00:00:00:42", false).await;
        let body = json_body(&resp);
        assert_eq!(body["ap"], "ap1");
        assert_eq!(body["ssid"], "lab");
        // tk object exposed, raw key bytes stripped.
        assert!(body["tk"].get("tk").is_none(), "{body}");
        assert_eq!(body["tk"]["kck_verified"], true);
        cfg.configure().unwrap();
        let changed = CFG
            .replace("ssid \"ssid\"", "ssid \"changed\"")
            .replace("key \"psk-public\"", "key \"new-secret\"");
        cfg.load_override(&changed).unwrap();
        let cmp_red = route_config_inner(&cfg, "GET", "/v1/config/compare", b"", true, Some("controller0"), true);
        let diff = json_body(&cmp_red)["diff"].as_str().unwrap_or("").to_string();
        assert!(!diff.contains("new-secret"), "{diff}");
        assert!(!diff.contains("psk-public"), "{diff}");
        assert!(diff.contains("ssid \"changed\""), "{diff}");
        assert!(diff.contains("key \"***\""), "{diff}");
        let bad = route_read(&store, &cfg, "/v1/read/client", false).await;
        assert!(String::from_utf8_lossy(&bad).contains("400"));
        let mdns = route_read(&store, &cfg, "/v1/read/mdns", false).await;
        assert!(String::from_utf8_lossy(&mdns).starts_with("HTTP/1.1 200"));
        // logs without a backend degrade to an explicit telemetry_error.
        let saved = crate::telemetry::clickhouse_url();
        crate::telemetry::set_clickhouse_url(None);
        let resp = route_read(&store, &cfg, "/v1/read/logs?minutes=5", false).await;
        let body = json_body(&resp);
        assert!(body["telemetry_error"].is_string(), "{body}");
        crate::telemetry::set_clickhouse_url(saved);
        let unknown = route_read(&store, &cfg, "/v1/read/nope", false).await;
        assert!(String::from_utf8_lossy(&unknown).contains("404"));
    }

    #[tokio::test]
    async fn ap_certificate_has_no_read_route_access() {
        let (mgr, dir) = manager("ap-read-denied");
        let store = mgr.store.clone();
        let paths = [
            "/v1/read/status",
            "/v1/read/client?mac=02:00:00:00:00:42",
            "/v1/read/locate?mac=02:00:00:00:00:42",
            "/v1/read/mdns",
            "/v1/read/issues",
            "/v1/read/telemetry",
            "/v1/read/logs",
            "/v1/read/config",
        ];
        for path in paths {
            let resp = handle_read_route(
                &store, &mgr, "GET", path, Some("ap1"), false, None, false,
            ).await;
            assert!(
                String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 403"),
                "AP cert must not read {path}: {}",
                String::from_utf8_lossy(&resp)
            );
        }
        let controller = handle_read_route(
            &store, &mgr, "GET", "/v1/read/status", Some("controller0"), true, None, false,
        ).await;
        assert!(String::from_utf8_lossy(&controller).starts_with("HTTP/1.1 200"));
        let api = ("mcp".to_string(), crate::auth::Role::RedactedViewer);
        let api_resp = handle_read_route(
            &store, &mgr, "GET", "/v1/read/status", None, false, Some(&api), false,
        ).await;
        assert!(String::from_utf8_lossy(&api_resp).starts_with("HTTP/1.1 200"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ap_certificate_cannot_access_operator_routes() {
        let (mgr, dir) = manager("ap-operator-denied");
        let store = mgr.store.clone();
        let config = route_config_inner(
            &mgr, "GET", "/v1/config/active", b"", false, Some("ap1"), false,
        );
        assert!(String::from_utf8_lossy(&config).starts_with("HTTP/1.1 403"));
        for (method, path, body) in [
            ("GET", "/v1/ui/overview", &b""[..]),
            ("GET", "/metrics", &b""[..]),
            ("POST", "/v1/state/get", br#"{"key":{"kind":"user_field","client":"aa","field":"ap"}}"#),
            ("POST", "/v1/admin/blacklist/add", br#"{"mac":"02:00:00:00:00:99"}"#),
            ("POST", "/v1/admin/client/kick", br#"{"mac":"02:00:00:00:00:99"}"#),
            ("POST", "/v1/ha/uplink", br#"{"healthy":true}"#),
            ("POST", "/v1/floorplan/import", br"{}"),
        ] {
            let resp = route_inner(
                &store, method, path, body, false, Some("ap1"), None, Some(&mgr),
            ).await;
            assert!(
                String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 403"),
                "AP cert must not access {method} {path}: {}",
                String::from_utf8_lossy(&resp)
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

}


#[cfg(test)]
mod blacklist_config_api_tests {
    use super::*;
    use crate::config::{ConfigManager, GitConfig, GitMode};
    use std::sync::Arc;

    #[tokio::test]
    async fn admin_blacklist_updates_config_and_hides_user_row() {
        let dir = std::env::temp_dir().join(format!("wavetail-blacklist-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(StateStore::new("controller0"));
        let mgr = Arc::new(ConfigManager::new(
            store.clone(),
            dir.join("fleet.kdl"),
            GitConfig { dir: Some(dir.join("git")), mode: GitMode::Local, remote: None, branch: "main".into(), push: false, poll_s: 60 },
        ));
        let cfg = "site \"lab\" {\n}\n";
        std::fs::write(&mgr.fleet_path, cfg).unwrap();
        mgr.startup().unwrap();
        let mac = "02:00:00:00:00:73";
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "ap".into() },
            serde_json::json!("ap1"), None,
        );
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "last_seen".into() },
            serde_json::json!(now_ms()), None,
        );
        let body = serde_json::json!({"mac": mac, "reason": "lost"}).to_string();
        let resp = route_inner(&store, "POST", "/v1/admin/blacklist/add", body.as_bytes(), true, Some("controller0"), None, Some(&mgr)).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&resp));
        assert!(mgr.active_text().unwrap().contains("02:00:00:00:00:73"), "{}", mgr.active_text().unwrap());
        assert!(crate::users::is_client_blacklisted(&store, mac, now_ms()));
        assert!(crate::users::build_users(&store, now_ms()).iter().all(|u| u.mac != mac));
        let body = serde_json::json!({"mac": mac}).to_string();
        let resp = route_inner(&store, "POST", "/v1/admin/blacklist/remove", body.as_bytes(), true, Some("controller0"), None, Some(&mgr)).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&resp));
        assert!(!mgr.active_text().unwrap().contains("02:00:00:00:00:73"), "{}", mgr.active_text().unwrap());
        assert!(!crate::users::is_client_blacklisted(&store, mac, now_ms()));
        let _ = std::fs::remove_dir_all(dir);
    }
}


#[cfg(test)]
mod state_ap_expire_tests {
    use super::*;

    #[tokio::test]
    async fn state_ap_detail_and_full_expire_sweep() {
        let store = StateStore::new("controller0");
        let now = now_ms();
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() },
            serde_json::json!("10.0.0.43"), None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            serde_json::json!({"model":"Test AP","radios":[{"phy":"phy0","band":"2g"}]}), None,
        );
        let resp = route(&store, "GET", "/v1/state/aps/ap1", b"", true, Some("controller0"), None).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
        let i = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let body: serde_json::Value = serde_json::from_slice(&resp[i + 4..]).unwrap();
        assert_eq!(body["name"], "ap1");
        assert_eq!(body["found"], true);
        assert_eq!(body["model"], "Test AP");

        let stale = "02:00:00:00:00:55";
        // Backdate the version timestamp so the stale-client sweep withdraws it.
        store.apply_remote(crate::StateUpdate {
            key: StateKey::UserField { client: stale.into(), field: "ap".into() },
            value: serde_json::json!("ap1"),
            version: crate::Version {
                timestamp_ms: now.saturating_sub(crate::CLIENT_STALE_MS + 60_000),
                controller_id: "t".into(), seq: 1,
            },
            expires_at_ms: None,
        });
        let resp = route(&store, "POST", "/v1/state/expire", b"{}", true, Some("controller0"), None).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
        let i = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let body: serde_json::Value = serde_json::from_slice(&resp[i + 4..]).unwrap();
        assert_eq!(body["stale_clients"], 1);
        assert!(store.get(&StateKey::UserField { client: stale.into(), field: "ap".into() }, now_ms()).is_none());
    }
}

#[cfg(test)]
mod private_psk_api_tests {
    use super::*;
    use crate::{StateKey, StateStore};

    #[tokio::test]
    async fn assoc_report_applies_matched_private_psk_policy() {
        let store = StateStore::new("ppsk-api");
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0",
                "ifname": "phy0-ap0",
                "ssid": "Corp",
                "encryption": "wpa2-psk",
                "key": "fallback-pass",
                "vlan": 105,
                "dynamic_vlan": true,
                "dynamic_vlans": [105, 106],
                "private_psks": [
                    {"name": "alice", "mac": "02:00:00:00:00:01", "key": "alice-pass",
                     "vlan": 105, "client_role": "iot"}
                ],
            }),
            None,
        );
        let role = crate::fleet::ClientRoleConfig {
            base_acl: crate::acl::ACL_OUTBOUND_ONLY.into(),
            vlan: Some(106),
            rules: vec![],
        };
        store.set_local(
            StateKey::UserField { client: "client-role:iot".into(), field: "config".into() },
            serde_json::to_value(&role).unwrap(),
            None,
        );
        let mac = "02:00:00:00:00:01";
        let body = serde_json::json!({
            "mac": mac, "vlan": 105, "band": "2g", "iface": "phy0-ap0",
            "authorized": true, "new_assoc": true, "psk_name": "alice",
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/client", body.as_bytes(), false, Some("ap1"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&resp));
        let at = crate::now_ms();
        assert_eq!(
            store
                .get(&StateKey::UserField { client: mac.into(), field: "psk_name".into() }, at)
                .and_then(|v| v.as_str().map(String::from)),
            Some("alice".into())
        );
        assert_eq!(crate::users::client_role_for(&store, mac, at).as_deref(), Some("iot"));
        assert_eq!(crate::users::radius_vlan_for(&store, mac, at), Some(106));
        assert_eq!(
            store.get(&StateKey::UserField { client: mac.into(), field: "vlan".into() }, at),
            Some(serde_json::json!(106))
        );

        // A new association without a matched PPSK clears the stale role/VLAN.
        let body = serde_json::json!({
            "mac": mac, "vlan": 105, "band": "2g", "iface": "phy0-ap0",
            "authorized": true, "new_assoc": true,
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/client", body.as_bytes(), false, Some("ap1"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        assert!(crate::users::client_role_for(&store, mac, at).is_none());
        assert_eq!(crate::users::radius_vlan_for(&store, mac, at), None);
        assert_eq!(
            store.get(&StateKey::UserField { client: mac.into(), field: "vlan".into() }, at),
            Some(serde_json::json!(105))
        );
    }

    async fn post_auth_frame(store: &StateStore, frame: Vec<u8>) -> Vec<u8> {
        let body = serde_json::json!({
            "mac": "02:00:00:00:00:11",
            "iface": "phy0-ap0",
            "frame": crate::dp_protocol::hex_encode(&frame),
        }).to_string();
        let resp = route(store, "POST", "/v1/agent/auth", body.as_bytes(), false, Some("ap1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert!(String::from_utf8_lossy(&resp[..split]).contains(" 200 "));
        let json: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        let hex = json["frame"].as_str().unwrap();
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    }

    #[tokio::test]
    async fn controller_sae_auth_route_stores_pmk_and_private_psk_policy() {
        let store = StateStore::new("sae-auth-api");
        let bssid = [0x02u8, 0, 0, 0, 0, 0x22];
        let client = [0x02u8, 0, 0, 0, 0, 0x11];
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0",
                "ifname": "phy0-ap0",
                "ssid": "ppsk-sae",
                "encryption": "wpa3-sae",
                "key": "fallback-pass",
                "vlan": 105,
                "dynamic_vlan": true,
                "dynamic_vlans": [105, 106],
                "controller_handshake": true,
                "private_psks": [
                    {"name": "alice", "mac": "02:00:00:00:00:11", "key": "alice-pass",
                     "vlan": 105, "client_role": "iot"}
                ],
            }),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "keyed_bss".into() },
            serde_json::json!({ "phy0-ap0": "02:00:00:00:00:22" }),
            None,
        );
        let role = crate::fleet::ClientRoleConfig {
            base_acl: crate::acl::ACL_OUTBOUND_ONLY.into(),
            vlan: Some(106),
            rules: vec![],
        };
        store.set_local(
            StateKey::UserField { client: "client-role:iot".into(), field: "config".into() },
            serde_json::to_value(&role).unwrap(),
            None,
        );
        let mut c = crate::sae::TestSaeClient::new(
            bssid, client, "ppsk-sae", b"alice-pass", true,
        );
        let resp1 = post_auth_frame(&store, c.commit_frame()).await;
        c.absorb_server_commit(&resp1).unwrap();
        let resp2 = post_auth_frame(&store, c.confirm_frame(1)).await;
        assert!(c.verify_server_confirm(&resp2, 1));
        let at = crate::now_ms();
        let pmk = store
            .get(&StateKey::Pmk { client: "02:00:00:00:00:11".into(), pmkid: "ppsk-sae".into() }, at)
            .expect("SAE PMK stored");
        let want_pmk = crate::dp_protocol::hex_encode(&c.pmk.unwrap());
        assert_eq!(pmk["pmk"], want_pmk);
        assert_eq!(
            store
                .get(&StateKey::UserField { client: "02:00:00:00:00:11".into(), field: "psk_name".into() }, at)
                .and_then(|v| v.as_str().map(String::from)),
            Some("alice".into())
        );
        assert_eq!(crate::users::client_role_for(&store, "02:00:00:00:00:11", at).as_deref(), Some("iot"));
        assert_eq!(crate::users::radius_vlan_for(&store, "02:00:00:00:00:11", at), Some(106));

        // The desired state sent to the untrusted AP carries no key material.
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let desired: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        let prof = &desired["profiles"][0];
        assert_eq!(prof["key"], "");
        assert!(prof.get("private_psks").is_none(), "{prof}");

        // Association report must preserve the SAE-matched PPSK policy.
        let assoc = serde_json::json!({
            "mac": "02:00:00:00:00:11", "vlan": 105, "band": "2g",
            "iface": "phy0-ap0", "authorized": false, "new_assoc": true,
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/client", assoc.as_bytes(), false, Some("ap1"), None).await;
        assert!(resp.starts_with(b"HTTP/1.1 200"));
        let at = crate::now_ms();
        assert_eq!(
            store
                .get(&StateKey::UserField { client: "02:00:00:00:00:11".into(), field: "psk_name".into() }, at)
                .and_then(|v| v.as_str().map(String::from)),
            Some("alice".into())
        );
        assert_eq!(crate::users::client_role_for(&store, "02:00:00:00:00:11", at).as_deref(), Some("iot"));
        assert_eq!(crate::users::radius_vlan_for(&store, "02:00:00:00:00:11", at), Some(106));
    }

    #[tokio::test]
    async fn keyed_wpa2_psk_desired_profile_carries_no_key_material() {
        let store = StateStore::new("keyed-wpa2-keyless");
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0",
                "ifname": "phy0-ap0",
                "ssid": "ppsk-wpa2",
                "encryption": "wpa2-psk",
                "key": "fallback-pass",
                "controller_handshake": true,
                "ft": true,
                "private_psks": [
                    {"name": "alice", "key": "alice-pass", "mac": "02:00:00:00:00:11"}
                ],
            }),
            None,
        );
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let desired: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        let prof = &desired["profiles"][0];
        assert_eq!(prof["key"], "");
        assert!(prof.get("private_psks").is_none(), "{prof}");
        assert!(prof.get("rrb_key").is_none(), "no RRB key in desired state: {prof}");
        assert!(prof.get("r0kh").is_none(), "no RRB peers in desired state: {prof}");
        assert!(prof.get("r1kh").is_none(), "no RRB peers in desired state: {prof}");
        assert!(prof.get("ft_key").is_none(), "no FT key in desired state: {prof}");
        assert_eq!(prof["mobility_domain"], crate::ft::mobility_domain_hex("ppsk-wpa2"));
        assert_eq!(prof["r0kh_id"], crate::ft::controller_handshake_r0kh_id("ppsk-wpa2"));
        assert_eq!(prof["ft_iface"], "br100");
        // The controller still holds the keys for M2 candidate verification.
        let stored = store
            .get(
                &StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
                crate::now_ms(),
            )
            .unwrap();
        assert_eq!(stored["key"], "fallback-pass");
        assert_eq!(stored["private_psks"][0]["key"], "alice-pass");
    }

    #[tokio::test]
    async fn local_breakout_ppsk_desired_profile_keeps_ap_key_material() {
        let store = StateStore::new("local-breakout-ppsk");
        for (iface, enc) in [("w2v5", "wpa2-psk"), ("w5v5", "wpa3-sae")] {
            store.set_local(
                StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: format!("profile:{iface}"),
                },
                serde_json::json!({
                    "ifaces": iface,
                    "ifname": iface,
                    "ssid": format!("ppsk-{iface}"),
                    "encryption": enc,
                    "key": "fallback-pass",
                    "tunnel_mode": "local-breakout",
                    "controller_handshake": false,
                    "private_psks": [
                        {"name": "alice", "key": "alice-pass", "mac": "02:00:00:00:00:11",
                         "vlan": 105, "client_role": "iot"}
                    ],
                }),
                None,
            );
        }
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let desired: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        let profiles = desired["profiles"].as_array().unwrap();
        assert_eq!(profiles.len(), 2);
        for prof in profiles {
            assert_eq!(prof["tunnel_mode"], "local-breakout", "{prof}");
            assert_eq!(prof["key"], "fallback-pass", "{prof}");
            let ppsk = &prof["private_psks"][0];
            assert_eq!(ppsk["name"], "alice", "{prof}");
            assert_eq!(ppsk["key"], "alice-pass", "{prof}");
            assert_eq!(ppsk["vlan"], 105, "{prof}");
            assert_eq!(ppsk["client_role"], "iot", "{prof}");
        }
    }

    #[tokio::test]
    async fn agent_bearing_report_records_bearings_and_read_locate_exposes_count() {
        let store = std::sync::Arc::new(StateStore::new("bearing-api"));
        let dir = std::env::temp_dir().join(format!("wavetail-bearing-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = std::sync::Arc::new(ConfigManager::new(
            std::sync::Arc::new(StateStore::new("controller0")),
            dir.join("fleet.kdl"),
            crate::config::GitConfig {
                dir: Some(dir.join("git")),
                mode: crate::config::GitMode::Local,
                remote: None,
                branch: "main".into(),
                push: false,
                poll_s: 60,
            },
        ));
        std::fs::write(&cfg.fleet_path, "site \"s\" {}\n").unwrap();
        cfg.startup().unwrap();
        let mac = "02:00:00:00:00:01";
        let body = serde_json::json!({
            "iface": "w5v5",
            "client": mac,
            "bearings": [
                {"bssid": "02:00:00:00:00:02", "phase_mdeg": 45000, "sigma_mdeg": 12000,
                 "frequency_mhz": 5180, "method": "cfr"},
                {"bssid": "02:00:00:00:00:03", "phase_mdeg": -12000, "sigma_mdeg": 8000,
                 "frequency_mhz": 2437, "method": "mt76"},
                {"bssid": "not-a-mac", "phase_mdeg": 1000, "sigma_mdeg": 8000,
                 "frequency_mhz": 2437, "method": "csi"},
                {"bssid": "02:00:00:00:00:04", "phase_mdeg": 1000, "sigma_mdeg": 8000,
                 "frequency_mhz": 100, "method": "csi"}
            ],
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/bearing-report", body.as_bytes(), false, Some("ap1"), None).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&resp));
        let now = crate::now_ms();
        let bearings = crate::locate::client_bearing_observations(&store, mac, now);
        assert_eq!(bearings.len(), 2, "invalid MAC/frequency must be dropped");
        assert!(bearings.iter().any(|b| b.method == "cfr" && (b.phase_deg - 45.0).abs() < 1e-9));
        assert!(bearings.iter().any(|b| b.method == "csi" && (b.phase_deg + 12.0).abs() < 1e-9));
        let resp = route_read(&store, &cfg, &format!("/v1/read/locate?mac={mac}"), false).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let v: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(v["bearings"], 2);
    }

    #[tokio::test]
    async fn agent_range_report_records_ranges_and_read_locate_exposes_count() {
        let store = std::sync::Arc::new(StateStore::new("range-api"));
        let dir = std::env::temp_dir().join(format!("wavetail-range-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = std::sync::Arc::new(ConfigManager::new(
            std::sync::Arc::new(StateStore::new("controller0")),
            dir.join("fleet.kdl"),
            crate::config::GitConfig {
                dir: Some(dir.join("git")),
                mode: crate::config::GitMode::Local,
                remote: None,
                branch: "main".into(),
                push: false,
                poll_s: 60,
            },
        ));
        std::fs::write(&cfg.fleet_path, "site \"s\" {}\n").unwrap();
        cfg.startup().unwrap();
        let mac = "02:00:00:00:00:01";
        let body = serde_json::json!({
            "iface": "w6v5",
            "client": mac,
            "report_mode": 0,
            "ranges": [
                {"bssid": "02:00:00:00:00:02", "distance_mm": 4500, "error_mm": 1000, "method": "ftm"},
                {"bssid": "02:00:00:00:00:03", "distance_mm": 2500, "error_mm": 500, "method": "11az"},
                {"bssid": "not-a-mac", "distance_mm": 1000, "error_mm": 0, "method": "ftm"},
            ],
        }).to_string();
        let resp = route(&store, "POST", "/v1/agent/range-report", body.as_bytes(), false, Some("ap1"), None).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&resp));
        let now = crate::now_ms();
        let ranges = crate::locate::client_range_observations(&store, mac, now);
        assert_eq!(ranges.len(), 2, "invalid BSSID must be dropped");
        assert!(ranges.iter().any(|r| r.method == "ngp" && (r.distance_m - 2.5).abs() < 1e-9));
        assert!(ranges.iter().any(|r| r.method == "ftm" && (r.distance_m - 4.5).abs() < 1e-9));
        let resp = route_read(&store, &cfg, &format!("/v1/read/locate?mac={mac}"), false).await;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let v: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
        assert_eq!(v["ranges"], 2);
    }
}

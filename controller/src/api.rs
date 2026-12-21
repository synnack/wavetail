use crate::{binding, now_ms, StateKey, StateStore};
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
const MAX_BODY: usize = 4 * 1024 * 1024;

fn cert_cn(der: &[u8]) -> Option<String> {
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
    /// EAPoL frame body hex (starts at the 802.1X version byte)
    frame: String,
    #[serde(default)]
    iface: Option<String>,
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

fn response(status: &str, body: &serde_json::Value) -> Vec<u8> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut out = Vec::with_capacity(bytes.len() + 128);
    out.extend_from_slice(
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&bytes);
    out
}

fn error_response(status: &str, msg: impl Into<String>) -> Vec<u8> {
    response(status, &serde_json::json!({"error": msg.into()}))
}

async fn read_request(stream: &mut tokio_rustls::server::TlsStream<TcpStream>) -> Result<(String, String, Vec<u8>), String> {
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
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().map_err(|_| "bad content-length")?;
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
    Ok((method, path, body))
}

async fn route(store: &StateStore, method: &str, path: &str, body: &[u8], is_admin: bool, client_cn: Option<&str>, peer_ip: Option<IpAddr>) -> Vec<u8> {
    if path.starts_with("/v1/state/") && !is_admin {
        return error_response("403 Forbidden", "controller certificate required");
    }
    match (method, path) {
        ("GET", "/health") => response(
            "200 OK",
            &serde_json::json!({
                "ok": true,
                "controller_id": store.controller_id(),
                "now_ms": now_ms(),
                "bindings_programmed": binding::programmed_count(),
            }),
        ),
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
            let update = store.set_local(req.key, req.value, expires);
            response("200 OK", &serde_json::to_value(update).unwrap_or_default())
        }
        ("POST", "/v1/state/expire") => {
            let expired = store.expire(now_ms());
            let stale = binding::expire_stale(std::time::Duration::from_secs(1800));
            response("200 OK", &serde_json::json!({"expired": expired, "stale_bindings": stale}))
        }
        ("GET", "/v1/agent/desired") => {
            let Some(cn) = client_cn else {
                return error_response("403 Forbidden", "client certificate CN required");
            };
            let client = format!("ap:{}", cn);
            let at = now_ms();
            let mut profile = serde_json::Value::Null;
            let mut profiles: Vec<serde_json::Value> = Vec::new();
            let mut ap_info = serde_json::Value::Null;
            for update in store.snapshot(at) {
                if let StateKey::UserField { client: c, field } = &update.key {
                    if c != &client {
                        continue;
                    }
                    if let Some(iface) = field.strip_prefix("profile:") {
                        // Per-interface resolved profile (from fleet.toml)
                        let mut v = update.value.clone();
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert("ifaces".into(), serde_json::json!(iface));
                        }
                        profiles.push(v);
                    } else if field == "profile" {
                        profile = update.value;
                    } else if field == "ap_info" {
                        ap_info = update.value;
                    }
                }
            }
            // Legacy single profile = first resolved binding (compat)
            if profile.is_null() {
                if let Some(first) = profiles.first() {
                    profile = first.clone();
                }
            }
            let assigned = !profile.is_null();
            // Per-AP globals from the fleet entry
            let mut ap_ipsec = false;
            let mut min_rate_2g: Option<u32> = None;
            let mut min_rate_5g: Option<u32> = None;
            let mut extra_uci = serde_json::Map::new();
            for update in store.snapshot(at) {
                if let StateKey::UserField { client: c, field } = &update.key {
                    if c == &client && field == "fleet" {
                        if let Some(v) = update.value.get("ap_ipsec").and_then(|v| v.as_bool()) {
                            ap_ipsec = v;
                        }
                        if let Some(v) = update.value.get("uci").and_then(|v| v.as_object()) {
                            extra_uci = v.clone();
                        }
                        min_rate_2g = update.value.get("min_rate_2g").and_then(|v| v.as_u64()).map(|v| v as u32);
                        min_rate_5g = update.value.get("min_rate_5g").and_then(|v| v.as_u64()).map(|v| v as u32);
                        break;
                    }
                }
            }
            response(
                "200 OK",
                &serde_json::json!({
                    "ap": cn,
                    "ap_info": ap_info,
                    "profile": profile,
                    "profiles": profiles,
                    "profile_state": if assigned { "assigned" } else { "unassigned" },
                    "ap_ipsec": ap_ipsec,
                    "min_rate_2g": min_rate_2g,
                    "min_rate_5g": min_rate_5g,
                    "uci": extra_uci,
                }),
            )
        }
        ("POST", "/v1/agent/pstore") => {
            // Crash log upload from an AP's boot (ramoops dump). Body is raw
            // text; store under /var/lib/wifictl/pstore/ named by AP + time.
            if client_cn.is_none() {
                return error_response("403 Forbidden", "client certificate CN required");
            }
            let cn = client_cn.unwrap().to_string();
            let dir = "/var/lib/wifictl/pstore";
            let _ = std::fs::create_dir_all(dir);
            let fname = format!(
                "{dir}/{}-{}.log",
                cn.replace(['/', ':'], "_"),
                now_ms()
            );
            match std::fs::write(&fname, body) {
                Ok(_) => response("200 OK", &serde_json::json!({"ok": true, "file": fname})),
                Err(e) => error_response("500 Internal Server Error", &e.to_string()),
            }
        }
        ("POST", "/v1/agent/binding") => {
            if client_cn.is_none() {
                return error_response("403 Forbidden", "client certificate CN required");
            }
            let req: BindingRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let ap_ip_s = if is_admin {
                req.ap_ip.clone().unwrap_or_default()
            } else {
                peer_ip.map(|ip| ip.to_string()).or(req.ap_ip.clone()).unwrap_or_default()
            };
            let Ok(ap_ip) = IpAddr::from_str(&ap_ip_s) else {
                return error_response("400 Bad Request", "invalid or missing ap_ip");
            };
            let ttl = req.ttl_ms.unwrap_or(3600_000);
            let expires = Some(now_ms().saturating_add(ttl));
            let mut stored_ip: Option<IpAddr> = None;
            if let Some(v4) = req.ipv4.as_deref() {
                let Ok(ip) = IpAddr::from_str(v4) else {
                    return error_response("400 Bad Request", "invalid ipv4");
                };
                store.set_local(
                    StateKey::UserField { client: req.mac.clone(), field: "ipv4".into() },
                    serde_json::json!(ip.to_string()),
                    expires,
                );
                stored_ip = Some(ip);
            }
            if let Some(v6) = req.ipv6.as_deref() {
                let Ok(ip) = IpAddr::from_str(v6) else {
                    return error_response("400 Bad Request", "invalid ipv6");
                };
                store.set_local(
                    StateKey::UserField { client: req.mac.clone(), field: "ipv6".into() },
                    serde_json::json!(ip.to_string()),
                    expires,
                );
                if stored_ip.is_none() {
                    stored_ip = Some(ip);
                }
            }
            let Some(ip) = stored_ip else {
                return error_response("400 Bad Request", "ipv4 or ipv6 required");
            };
            // The AP's identity is its certificate CN (e.g. "u6plus-01") —
            // stable across DHCP changes, unlike its current IP.
            let ap_id = match client_cn {
                Some(cn) => cn.to_string(),
                None => ap_ip.to_string(),
            };
            store.set_local(
                StateKey::UserField { client: req.mac.clone(), field: "ap".into() },
                serde_json::json!(ap_id),
                expires,
            );
            // The binding lives in the user table only. The kernel FDB is
            // populated by dynamic learning on vxlan100 (the edge port) and
            // advertised by FRR — programming it here created static pins
            // that outlived the client and fought the dataplane on roaming.
            let _ = (&req.mac, ip, ap_ip); // binding context logged via store
            response(
                "200 OK",
                &serde_json::json!({"ok": true, "programmed": false, "mac": req.mac, "ip": ip.to_string(), "ap_ip": ap_ip.to_string()}),
            )
        }
        ("POST", "/v1/agent/eapol") => {
            if client_cn.is_none() {
                return error_response("403 Forbidden", "client certificate CN required");
            }
            let cn = client_cn.unwrap().to_string();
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
            match crate::ptk::handle_eapol(store, &cn, &src, &dst, &frame, req.iface.as_deref()) {
                Ok(result) => response("200 OK", &result),
                Err(e) => error_response("400 Bad Request", e),
            }
        }
        ("POST", "/v1/pmk/get") => {
            let req: PmkRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return error_response("400 Bad Request", e.to_string()),
            };
            let key = StateKey::Pmk { client: req.client, pmkid: req.pmkid };
            let value = store.get(&key, now_ms());
            response("200 OK", &serde_json::json!({"value": value}))
        }
        _ => error_response("404 Not Found", "unknown route"),
    }
}

async fn handle_conn(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    store: Arc<StateStore>,
    fleet_path: String,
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
    let is_admin = cn.as_deref().map(|s| s.starts_with("controller")).unwrap_or(false);
    let peer_ip = tls.get_ref().0.peer_addr().ok().map(|a| a.ip());
    let response = match read_request(&mut tls).await {
        Ok((method, path, body)) if path == "/v1/admin/reload" && method == "POST" && is_admin => {
            let result = crate::fleet::load_fleet(&fleet_path, &store).await;
            match result {
                Ok(_) => {
                    crate::tunnel_state::reconcile(&store, &lan_ip).await;
                    response("200 OK", &serde_json::json!({"status": "reloaded"}))
                }
                Err(e) => error_response("500 Internal Server Error", &e),
            }
        }
        Ok((method, path, body)) => route(&store, &method, &path, &body, is_admin, cn.as_deref(), peer_ip).await,
        Err(e) => error_response("400 Bad Request", e),
    };
    let _ = tls.write_all(&response).await;
    let _ = tls.flush().await;
    let _ = tls.shutdown().await;
}

/// Run the mTLS admin API. Every client must present a certificate signed by
/// the controller CA.
pub async fn run_api_server(
    addr: SocketAddr,
    acceptor: TlsAcceptor,
    store: Arc<StateStore>,
    fleet_path: String,
    lan_ip: String,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (tcp, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let store = store.clone();
        let fleet_path = fleet_path.clone();
        let lan_ip = lan_ip.clone();
        tokio::spawn(async move {
            handle_conn(tcp, acceptor, store, fleet_path, lan_ip).await;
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
        let denied = route(&store, "POST", "/v1/state/set", set_body, false, Some("u6plus-01"), None).await;
        assert!(status(&denied).contains("403"));
        let ok = route(&store, "POST", "/v1/state/set", set_body, true, Some("controller0"), None).await;
        assert!(status(&ok).contains("200"));
        let get_body = br#"{"key":{"kind":"user_field","client":"aa","field":"ap"}}"#;
        let got = route(&store, "POST", "/v1/state/get", get_body, true, Some("controller0"), None).await;
        assert_eq!(body_json(&got)["value"], "ap1");
    }

    #[tokio::test]
    async fn pmk_lookup_is_available_to_ap_cert() {
        let store = StateStore::new("controller0");
        let update = store.set_local(
            StateKey::Pmk { client: "aa:bb".into(), pmkid: "deadbeef".into() },
            serde_json::json!({"pmk": "00"}),
            None,
        );
        let _ = update;
        let body = br#"{"client":"aa:bb","pmkid":"deadbeef"}"#;
        let resp = route(&store, "POST", "/v1/pmk/get", body, false, Some("u6plus-01"), None).await;
        assert!(status(&resp).contains("200"));
        assert_eq!(body_json(&resp)["value"]["pmk"], "00");
    }
}

#[cfg(test)]
mod agent_tests {
    use super::*;

    #[tokio::test]
    async fn ap_gets_own_desired_profile_only() {
        let store = StateStore::new("controller0");
        store.set_local(
            StateKey::UserField { client: "ap:u6plus-01".into(), field: "profile".into() },
            serde_json::json!({"ssid": "wifictl-lab", "encryption": "psk2", "key": "secret"}),
            None,
        );
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("u6plus-01"), None).await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("200 OK"));
        assert!(text.contains("wifictl-lab"));
        let other = route(&store, "GET", "/v1/agent/desired", b"", false, Some("other-ap"), None).await;
        assert!(String::from_utf8_lossy(&other).contains("\"profile\":null"));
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
        let body = data[header_end + 4..].to_vec();
        Ok((method, path, body))
    }

    #[test]
    fn parses_get_with_no_body() {
        let (method, path, body) = parse(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(method, "GET");
        assert_eq!(path, "/health");
        assert!(body.is_empty());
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

    #[tokio::test]
    async fn desired_profile_includes_all_fields() {
        let store = StateStore::new("ctl");
        store.set_local(
            StateKey::UserField { client: "ap:dev1".into(), field: "profile".into() },
            serde_json::json!({"ifaces": "default_radio0", "ssid": "net1", "encryption": "psk2", "key": "hunter2", "enabled": true}),
            None,
        );
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("dev1"), None).await;
        let body = String::from_utf8_lossy(&resp);
        for needle in ["net1", "psk2", "hunter2", "default_radio0", "enabled"] {
            assert!(body.contains(needle), "missing {needle} in {body}");
        }
    }

    #[tokio::test]
    async fn unknown_ap_gets_unassigned_profile() {
        let store = StateStore::new("ctl");
        let resp = route(&store, "GET", "/v1/agent/desired", b"", false, Some("ghost"), None).await;
        let body = String::from_utf8_lossy(&resp);
        assert!(body.contains("\"profile\":null"), "got: {body}");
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
        assert!(body.contains("\"profile\":null"));
    }

    #[tokio::test]
    async fn admin_cert_can_set_profile() {
        let store = StateStore::new("ctl");
        let body = br#"{"key":{"kind":"user_field","client":"ap:x","field":"profile"},"value":{"ssid":"s"}}"#;
        let resp = route(&store, "POST", "/v1/state/set", body, true, Some("controller0"), None).await;
        assert!(String::from_utf8_lossy(&resp).contains("200"));
        let get = route(&store, "GET", "/v1/agent/desired", b"", false, Some("x"), None).await;
        assert!(String::from_utf8_lossy(&get).contains("\"ssid\":\"s\""));
    }
}

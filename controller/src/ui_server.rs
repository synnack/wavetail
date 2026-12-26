//! Standalone browser-facing admin UI server (`wifictl-ui`).
//!
//! Runs in its own process, separate from the controller control plane. It
//! authenticates users (local RBAC sessions; OIDC hooks), serves the static UI,
//! and reaches the controller only through its strict-mTLS API.

use crate::auth::{AuthState, AuthUser, Role, CSRF_COOKIE, SESSION_COOKIE};
use crate::remote::RemoteController;
use crate::{now_ms, StateStore};
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const MAX_HEADER: usize = 64 * 1024;
const MAX_BODY: usize = 64 * 1024 * 1024;

pub struct UiServer {
    pub store: Arc<StateStore>,
    pub remote: Arc<RemoteController>,
    pub auth: Arc<AuthState>,
    pub audit_log: Option<PathBuf>,
    pub oidc: Option<Arc<crate::oidc::OidcClient>>,
    pub oidc_pending: std::sync::Mutex<HashMap<String, u64>>,
}

pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub peer: String,
}

/// Static brand assets (WaveTail logo set), embedded in the binary.
/// Dark variants have cream fur for dark surfaces; light variants have
/// charcoal fur for light surfaces. The lockups add the wordmark.
fn static_asset(path_only: &str) -> Option<(&'static str, &'static [u8])> {
    let svg = "image/svg+xml";
    match path_only {
        "/favicon.svg" => Some((svg, include_bytes!("ui/wavetail-favicon.svg"))),
        "/brand-mark-light.svg" => Some((svg, include_bytes!("ui/wavetail-mark-light.svg"))),
        "/brand-mark-dark.svg" => Some((svg, include_bytes!("ui/wavetail-mark-dark.svg"))),
        "/brand-lockup-light.svg" => Some((svg, include_bytes!("ui/wavetail-dashboard-light.svg"))),
        "/brand-lockup-dark.svg" => Some((svg, include_bytes!("ui/wavetail-dashboard-dark.svg"))),
        "/ui.css" => Some(("text/css", include_bytes!("ui/ui.css"))),
        "/ui.js" => Some(("application/javascript", include_bytes!("ui/ui.js"))),
        _ => None,
    }
}

const STRICT_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

fn security_headers() -> Vec<(String, String)> {
    vec![
        ("X-Content-Type-Options".into(), "nosniff".into()),
        ("X-Frame-Options".into(), "DENY".into()),
        ("Referrer-Policy".into(), "no-referrer".into()),
        ("Content-Security-Policy".into(), STRICT_CSP.into()),
        ("Cache-Control".into(), "no-store".into()),
    ]
}

pub fn http_response(status: &str, content_type: &str, body: &[u8], extra: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 512);
    out.extend_from_slice(
        format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len()).as_bytes()
    );
    for (k, v) in security_headers() {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    for (k, v) in extra {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn add_security_headers(mut resp: Vec<u8>) -> Vec<u8> {
    let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") else { return resp; };
    let mut headers = Vec::new();
    for (k, v) in security_headers() {
        headers.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    // `pos` is the CRLF terminating the last existing header line; insert
    // after that line terminator and before the blank line, never inside the
    // `Connection: close` value or before the final CRLF.
    resp.splice(pos + 2..pos + 2, headers);
    resp
}

fn json_response(status: &str, body: &serde_json::Value, extra: &[(String, String)]) -> Vec<u8> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    http_response(status, "application/json", &bytes, extra)
}
fn error_json(status: &str, msg: impl Into<String>) -> Vec<u8> {
    json_response(status, &serde_json::json!({"error": msg.into()}), &[])
}

fn parse_cookies(header: Option<&String>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Some(h) = header else { return out };
    for part in h.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            out.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    out
}

pub async fn read_request<R: AsyncReadExt + Unpin>(stream: &mut R, peer: String) -> Result<HttpRequest, String> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break pos; }
        if buf.len() >= MAX_HEADER { return Err("header too large".into()); }
        let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 { return Err("unexpected eof".into()); }
        buf.extend_from_slice(&tmp[..n]);
    };
    let header = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header.split("\r\n");
    let first = lines.next().ok_or("empty request")?;
    let mut parts = first.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_string();
    let path = parts.next().ok_or("missing path")?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length = headers.get("content-length").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
    if content_length > MAX_BODY { return Err("body too large".into()); }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 { return Err("unexpected eof in body".into()); }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Ok(HttpRequest { method, path, headers, body, peer })
}

fn cookie_header(name: &str, value: &str, max_age: u64, http_only: bool) -> (String, String) {
    let mut v = format!("{name}={value}; Path=/; Secure; SameSite=Strict; Max-Age={max_age}");
    if http_only { v.push_str("; HttpOnly"); }
    ("Set-Cookie".into(), v)
}

fn clear_cookie(name: &str, http_only: bool) -> (String, String) {
    cookie_header(name, "", 0, http_only)
}

fn session_of(req: &HttpRequest, auth: &AuthState) -> Option<crate::auth::Session> {
    let cookies = parse_cookies(req.headers.get("cookie"));
    auth.decode_session(cookies.get(SESSION_COOKIE)?)
}

impl UiServer {
    fn audit(&self, req: &HttpRequest, actor: &str, status: &str, detail: &str) {
        let line = format!("{} peer={} actor={} {} {} -> {} {}\n", now_ms(), req.peer, actor, req.method, req.path, status, detail);
        if let Some(path) = &self.audit_log {
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                let _ = f.write_all(line.as_bytes());
                return;
            }
        }
        eprintln!("audit: {}", line.trim_end());
    }

    /// Streamable-HTTP MCP endpoint at /mcp: JSON-RPC over POST, bearer
    /// API key or UI session for auth. Read-only tools only.
    async fn handle_mcp(&self, req: HttpRequest, session: Option<crate::auth::Session>) -> Vec<u8> {
        let headers: Vec<(String, String)> =
            req.headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let authorized = session.is_some()
            || crate::mcp::bearer_from_headers(&headers)
                .and_then(|secret| crate::mcp::verify_api_key(&self.store, &secret))
                .is_some();
        if !authorized {
            return error_json("401 Unauthorized", "API key or session required");
        }
        match req.method.as_str() {
            "POST" => {}
            // No SSE stream is offered: polling POST is the whole transport.
            "GET" | "DELETE" | "HEAD" => {
                return http_response("405 Method Not Allowed", "application/json",
                    b"{\"error\":\"POST JSON-RPC only; no SSE stream\"}", &[]);
            }
            _ => return error_json("405 Method Not Allowed", "method not allowed"),
        }
        match crate::mcp::dispatch_streamable_http(&self.remote, &req.body).await {
            Ok((200, Some(v))) => json_response("200 OK", &v, &[]),
            Ok((202, _)) => http_response("202 Accepted", "application/json", b"", &[]),
            Ok(_) => unreachable!(),
            Err(e) => error_json("400 Bad Request", e),
        }
    }

    async fn handle(&self, req: HttpRequest) -> Vec<u8> {
        let (path_only, _) = match req.path.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (req.path.as_str(), None),
        };
        let cookies = parse_cookies(req.headers.get("cookie"));
        let session = session_of(&req, &self.auth);

        if req.method == "GET" && (path_only == "/ui" || path_only == "/ui/" || path_only == "/") {
            return http_response("200 OK", "text/html; charset=utf-8", include_bytes!("ui.html"), &[]);
        }
        if req.method == "GET" {
            if let Some((content_type, body)) = static_asset(path_only) {
                return http_response("200 OK", content_type, body, &[]);
            }
        }
        if req.method == "GET" && path_only == "/v1/ui/auth-info" {
            return json_response("200 OK", &serde_json::json!({
                "local": true,
                "oidc": self.oidc.is_some(),
                "oidc_login": "/v1/ui/oidc/login",
            }), &[]);
        }
        if req.method == "GET" && path_only == "/v1/ui/oidc/login" {
            let Some(oidc) = &self.oidc else { return error_json("404 Not Found", "OIDC not configured"); };
            let mut state_b = [0u8; 16];
            let mut nonce_b = [0u8; 16];
            let rng = ring::rand::SystemRandom::new();
            use ring::rand::SecureRandom;
            if rng.fill(&mut state_b).is_err() || rng.fill(&mut nonce_b).is_err() {
                return error_json("500 Internal Server Error", "rng failed");
            }
            let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
            let state = hex(&state_b);
            let nonce = hex(&nonce_b);
            {
                let mut p = self.oidc_pending.lock().unwrap();
                let now = now_ms();
                p.retain(|_, exp| *exp > now);
                p.insert(state.clone(), now + 300_000);
            }
            match oidc.authorization_url(&state, &nonce).await {
                Ok(url) => return http_response("302 Found", "text/plain", b"", &[("Location".into(), url)]),
                Err(e) => {
                    self.audit(&req, "-", "502 Bad Gateway", &format!("oidc discovery: {e}"));
                    return error_json("502 Bad Gateway", e);
                }
            }
        }
        if req.method == "GET" && path_only == "/v1/ui/oidc/callback" {
            let Some(oidc) = &self.oidc else { return error_json("404 Not Found", "OIDC not configured"); };
            let query = req.path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut code = None;
            let mut state = None;
            for part in query.split('&') {
                if let Some((k, v)) = part.split_once('=') {
                    let v = crate::ui::percent_decode_public(v);
                    match k {
                        "code" => code = Some(v),
                        "state" => state = Some(v),
                        _ => {}
                    }
                }
            }
            let Some(state) = state else { return error_json("400 Bad Request", "missing state"); };
            let valid = {
                let mut p = self.oidc_pending.lock().unwrap();
                let now = now_ms();
                p.retain(|_, exp| *exp > now);
                p.remove(&state).is_some()
            };
            if !valid { return error_json("400 Bad Request", "invalid or expired state"); }
            let Some(code) = code else { return error_json("400 Bad Request", "missing code"); };
            match oidc.exchange(&code).await {
                Ok(id) => {
                    let user = AuthUser { username: id.username.clone(), role: id.role };
                    let Ok(sess) = self.auth.create_session(&user) else { return error_json("500 Internal Server Error", "session failed"); };
                    let token = self.auth.encode_session(&sess);
                    let max_age = self.auth.session_ttl_ms / 1000;
                    let cookies = vec![
                        cookie_header(SESSION_COOKIE, &token, max_age, true),
                        cookie_header(CSRF_COOKIE, &sess.csrf, max_age, false),
                    ];
                    self.audit(&req, &id.username, "302 Found", "oidc login");
                    return http_response("302 Found", "text/plain", b"", &[("Location".into(), "/ui".into()), cookies[0].clone(), cookies[1].clone()]);
                }
                Err(e) => {
                    self.audit(&req, "-", "502 Bad Gateway", &format!("oidc exchange: {e}"));
                    return error_json("502 Bad Gateway", e);
                }
            }
        }
        if path_only == "/mcp" {
            return self.handle_mcp(req, session).await;
        }
        if req.method == "POST" && path_only == "/v1/ui/login" {
            #[derive(serde::Deserialize)]
            struct Login { username: String, password: String }
            let login: Login = match serde_json::from_slice(&req.body) {
                Ok(l) => l,
                Err(e) => return error_json("400 Bad Request", e.to_string()),
            };
            let Some(user) = self.auth.authenticate(&login.username, &login.password) else {
                self.audit(&req, &login.username, "401 Unauthorized", "login failed");
                return error_json("401 Unauthorized", "invalid credentials");
            };
            let Ok(sess) = self.auth.create_session(&user) else {
                return error_json("500 Internal Server Error", "session creation failed");
            };
            let token = self.auth.encode_session(&sess);
            let max_age = self.auth.session_ttl_ms / 1000;
            let cookies = vec![
                cookie_header(SESSION_COOKIE, &token, max_age, true),
                cookie_header(CSRF_COOKIE, &sess.csrf, max_age, false),
            ];
            self.audit(&req, &user.username, "200 OK", "login");
            return json_response("200 OK", &serde_json::json!({"ok": true, "username": user.username, "role": user.role.as_str(), "csrf": sess.csrf}), &cookies);
        }
        if req.method == "POST" && path_only == "/v1/ui/logout" {
            let actor = session.as_ref().map(|s| s.username.as_str()).unwrap_or("-");
            if let Some(s) = &session {
                if !self.auth.csrf_ok(s, req.headers.get("x-csrf-token").map(|x| x.as_str())) {
                    return error_json("403 Forbidden", "CSRF token required");
                }
            }
            self.audit(&req, actor, "200 OK", "logout");
            let cookies = vec![clear_cookie(SESSION_COOKIE, true), clear_cookie(CSRF_COOKIE, false)];
            return json_response("200 OK", &serde_json::json!({"ok": true}), &cookies);
        }
        if req.method == "GET" && path_only == "/v1/ui/me" {
            let Some(s) = session else { return error_json("401 Unauthorized", "login required"); };
            return json_response("200 OK", &serde_json::json!({
                "username": s.username, "role": s.role.as_str(), "csrf": s.csrf,
            }), &[]);
        }
        // Everything else under /v1/ui requires an authenticated session.
        if !path_only.starts_with("/v1/ui/") {
            return error_json("404 Not Found", "not found");
        }
        let Some(sess) = session else {
            return error_json("401 Unauthorized", "login required");
        };
        let mutating = !matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS");
        if mutating {
            if !sess.role.can_write() {
                self.audit(&req, &sess.username, "403 Forbidden", "role cannot write");
                return error_json("403 Forbidden", "operator or admin role required");
            }
            if !self.auth.csrf_ok(&sess, req.headers.get("x-csrf-token").map(|x| x.as_str())) {
                self.audit(&req, &sess.username, "403 Forbidden", "csrf");
                return error_json("403 Forbidden", "CSRF token required");
            }
            if path_only == "/v1/ui/config/commit" && !sess.role.can_commit() {
                self.audit(&req, &sess.username, "403 Forbidden", "commit requires admin");
                return error_json("403 Forbidden", "admin role required to commit");
            }
        }
        let backend = crate::ui::UiBackend::Remote { store: &self.store, client: &self.remote };
        let resp = crate::ui::route_ui(&backend, &req.method, &req.path, &req.body).await;
        let resp = add_security_headers(resp);
        let status = String::from_utf8_lossy(&resp).lines().next().unwrap_or("HTTP/1.1 500").to_string();
        let status = status.strip_prefix("HTTP/1.1 ").unwrap_or(&status).to_string();
        let detail = if mutating { "mutation" } else { "" };
        self.audit(&req, &sess.username, &status, detail);
        resp
    }
}

pub async fn run_ui_server(
    addr: SocketAddr,
    acceptor: TlsAcceptor,
    server: Arc<UiServer>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (tcp, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let server = server.clone();
        tokio::spawn(async move {
            let Ok(mut tls) = acceptor.accept(tcp).await else { return; };
            let req = match read_request(&mut tls, peer.ip().to_string()).await {
                Ok(r) => r,
                Err(e) => {
                    let resp = error_json("400 Bad Request", e);
                    let _ = tls.write_all(&resp).await;
                    return;
                }
            };
            let resp = server.handle(req).await;
            let _ = tls.write_all(&resp).await;
            let _ = tls.flush().await;
            let _ = tls.shutdown().await;
        });
    }
}

/// Sync the UI process's read cache from the controller state snapshot.
pub async fn sync_loop(store: Arc<StateStore>, remote: Arc<RemoteController>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
    loop {
        tick.tick().await;
        match remote.json("GET", "/v1/state/snapshot", None).await {
            Ok(v) => {
                if let Some(arr) = v.get("updates").and_then(|u| u.as_array()) {
                    for u in arr {
                        if let Ok(update) = serde_json::from_value::<crate::StateUpdate>(u.clone()) {
                            store.apply_remote(update);
                        }
                    }
                }
            }
            Err(e) => eprintln!("ui state sync error: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{hash_password, User};

    fn auth() -> Arc<AuthState> {
        let hash = hash_password("pw").unwrap();
        Arc::new(AuthState::new(vec![
            User { username: "admin".into(), password_hash: hash.clone(), role: "admin".into(), disabled: false },
            User { username: "viewer".into(), password_hash: hash, role: "viewer".into(), disabled: false },
        ], vec![9u8; 32], 60_000).unwrap())
    }

    #[test]
    fn cookies_and_security_headers_are_parsed_and_emitted() {
        let c = parse_cookies(Some(&"a=1; wifictl_session=abc".to_string()));
        assert_eq!(c.get("a").map(String::as_str), Some("1"));
        assert_eq!(c.get("wifictl_session").map(String::as_str), Some("abc"));
        let resp = http_response("200 OK", "text/plain", b"ok", &[]);
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("Content-Security-Policy:"));
        assert!(text.contains(STRICT_CSP));
        assert!(text.contains("trusted-types 'none'"));
        assert!(!text.contains("unsafe-inline"));
        assert!(text.contains("X-Frame-Options: DENY"));
        assert!(text.contains("X-Content-Type-Options: nosniff"));
        let (head, body) = text.split_once("\r\n\r\n").expect("http_response terminator");
        assert_eq!(body, "ok");
        assert!(head.lines().any(|l| l == "Connection: close"), "Connection header malformed: {head}");
        assert!(head.lines().skip(1).all(|l| l.contains(':')), "malformed header line: {head}");
    }

    #[test]
    fn brand_assets_are_served_as_svg() {
        for path in ["/favicon.svg", "/brand-mark-light.svg", "/brand-mark-dark.svg", "/brand-lockup-light.svg", "/brand-lockup-dark.svg"] {
            let (ct, body) = static_asset(path).unwrap_or_else(|| panic!("{path} missing"));
            assert_eq!(ct, "image/svg+xml", "{path} wrong content type");
            assert!(body.starts_with(b"<svg"), "{path} is not an svg document");
            assert!(body.windows(6).any(|w| w == b"<title"), "{path} missing accessibility title");
        }
        assert_eq!(static_asset("/ui.css").unwrap().0, "text/css");
        assert_eq!(static_asset("/ui.js").unwrap().0, "application/javascript");
        let html = include_str!("ui.html");
        assert!(html.contains("<link rel=\"stylesheet\" href=\"/ui.css\">"));
        assert!(html.contains("<script src=\"/ui.js\" defer></script>"));
        assert!(!html.contains("<style"));
        assert!(!html.contains("style="));
        assert!(!html.contains("onclick="));
        assert!(!html.contains("onchange="));
        assert!(!html.contains("data:image"));
        let js = include_str!("ui/ui.js");
        for sink in ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "trustedTypes.createPolicy", "createPolicy("] {
            assert!(!js.contains(sink), "ui.js still uses Trusted Types sink/policy: {sink}");
        }
        for marker in ["rf-legend", "rf-ap-overlay", "rf-summary"] {
            assert!(html.contains(marker), "ui.html missing RF overlay element: {marker}");
        }
        assert!(html.contains("id=\"fp-floor\" size=\"8\" placeholder=\"0\" value=\"0\""), "default floor id must be 0");
        assert!(js.contains("currentFloor = '0'"), "default current floor must be 0");
        assert!(js.contains("DOMParser"), "floorplan preview must render the sanitized SVG");
        assert!(js.contains("if (!fp.image_svg || fpEditMode)"), "imported SVG background must not be obscured by traced wall overlay");
        assert!(js.contains("a.ap === p.ap && a.band === activeBand"), "AP marker label must use the selected RF band");
        assert!(js.contains("Computing channel / TX-power plan") && js.contains("scrollIntoView"), "plan action must show progress and reveal its result");
        for marker in ["renderWallInspector", "renderApInspector", "wallAtCanvasPoint", "apAtCanvasPoint", "toggleProbe", "togglePlaceAp", "placeApAt", "moveApOnPlan", "moveApToFloor", "returnApToInventory", "startSimAnimation", "startWaveAnimation", "drawWaveFrame", "/v1/ui/rf/wave", "requestAnimationFrame"] {
            assert!(js.contains(marker), "ui.js missing interactive floorplan behavior: {marker}");
        }
        assert!(html.contains("id=\"fp-wall-inspector\""), "ui.html missing wall inspector");
        assert!(html.contains("id=\"fp-ap-inspector\""), "ui.html missing AP inspector");
        assert!(html.contains("id=\"fp-ap-azimuth\"") && html.contains("id=\"fp-ap-elevation\""), "AP orientation controls missing");
        assert!(html.contains("id=\"fp-ap-elevation\" type=\"number\" step=\"5\" min=\"-90\" max=\"90\" value=\"-90\""), "default AP elevation must be -90");
        assert!(html.contains("length m <input id=\"fp-width\""), "X dimension label must be length");
        assert!(html.contains("width m <input id=\"fp-height\""), "Y dimension label must be width, not height");
        assert!(html.contains("id=\"fp-probe-btn\""), "ui.html missing probe control");
        assert!(html.contains("width=\"2000\" height=\"1375\""), "floorplan canvas must use the large read-only canvas");
        for marker in ["drawRfHeatmap", "imageSmoothingEnabled", "rfColor", "refreshRfApOptions"] {
            assert!(js.contains(marker), "ui.js missing RF overlay behavior: {marker}");
        }
        assert!(include_str!("ui/ui.css").contains(".rf-legend-bar"), "RF legend style missing");
        assert!(static_asset("/brand.svg").is_none());
        assert!(static_asset("/brand-lockup-dark.svg/extra").is_none());
        // The page itself must reference the assets so they are actually used.
        let html = include_str!("ui.html");
        for marker in ["/favicon.svg", "/brand-lockup-dark.svg", "/brand-mark-light.svg"] {
            assert!(html.contains(marker), "ui.html missing asset reference: {marker}");
        }
    }

    #[test]
    fn route_responses_get_security_headers() {
        let resp = add_security_headers(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec(),
        );
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains(STRICT_CSP), "route response missing strict CSP");
        assert!(text.contains("X-Frame-Options: DENY"));
        // Regression: security headers must be inserted as complete header
        // lines before the blank-line terminator, not into the last header or
        // into the response body (which broke JSON parsing in the browser).
        let (head, body) = text.split_once("\r\n\r\n").expect("response terminator");
        assert_eq!(body, "{}", "response body corrupted: {body:?}");
        assert!(head.lines().any(|l| l == "Connection: close"), "Connection header corrupted: {head}");
        assert!(head.lines().any(|l| l == "Content-Type: application/json"));
        assert!(head.lines().any(|l| l.starts_with("Content-Security-Policy: ")));
        assert!(!text.contains("closeX-"), "security header concatenated onto Connection");
        assert_eq!(body.parse::<serde_json::Value>().unwrap(), serde_json::json!({}));
    }

    #[test]
    fn login_cookie_is_http_only_and_csrf_is_readable() {
        let (k, v) = cookie_header(SESSION_COOKIE, "tok", 60, true);
        assert_eq!(k, "Set-Cookie");
        assert!(v.contains("HttpOnly"));
        assert!(v.contains("SameSite=Strict"));
        let (_, cv) = cookie_header(CSRF_COOKIE, "csrf", 60, false);
        assert!(!cv.contains("HttpOnly"));
    }

    #[test]
    fn role_helpers_and_auth_reject_bad_credentials() {
        let a = auth();
        assert!(a.authenticate("admin", "pw").is_some());
        assert!(a.authenticate("viewer", "bad").is_none());
        assert_eq!(Role::parse("admin").unwrap(), Role::Admin);
        assert!(!Role::Viewer.can_write());
    }
}

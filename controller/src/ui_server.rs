//! Standalone browser-facing admin UI server (`wavetail-ui`).
//!
//! Runs in its own process, separate from the controller control plane. It
//! authenticates users (local RBAC sessions; OIDC hooks), serves the static UI,
//! and reaches the controller only through its strict-mTLS API.

use crate::auth::{AuthState, AuthUser, Role, CSRF_COOKIE, SESSION_COOKIE};
use crate::remote::RemoteController;
use crate::now_ms;
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const MAX_HEADER: usize = 64 * 1024;
const MAX_BODY: usize = 64 * 1024 * 1024;
const OIDC_STATE_COOKIE: &str = "wavetail_oidc_state";
const MAX_OIDC_PENDING: usize = 4096;

pub struct UiServer {
    pub remote: Arc<RemoteController>,
    pub auth: Arc<AuthState>,
    pub audit_log: Option<PathBuf>,
    pub oidc: Option<Arc<crate::oidc::OidcClient>>,
    pub oidc_pending: std::sync::Mutex<HashMap<String, (u64, String, String)>>,
    pub oidc_attempts: std::sync::Mutex<HashMap<String, (u64, u64)>>,
}

pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub peer: String,
}

/// Static brand assets (`WaveTail` logo set), embedded in the binary.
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

#[must_use] pub fn http_response(status: &str, content_type: &str, body: &[u8], extra: &[(String, String)]) -> Vec<u8> {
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

#[cfg(test)]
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
fn error_json_extra(status: &str, msg: impl Into<String>, extra: &[(String, String)]) -> Vec<u8> {
    json_response(status, &serde_json::json!({"error": msg.into()}), extra)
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

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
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
    let mut content_length: Option<usize> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { continue; };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if name == "transfer-encoding" {
            return Err("Transfer-Encoding is not supported".into());
        }
        if name == "content-length" {
            let n = value.parse::<usize>().map_err(|_| "invalid Content-Length".to_string())?;
            if let Some(prev) = content_length {
                if prev != n { return Err("conflicting Content-Length headers".into()); }
            }
            content_length = Some(n);
        }
        headers.insert(name, value);
    }
    let content_length = content_length.unwrap_or(0);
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

/// OIDC state binding cookie: `HttpOnly`, Secure, SameSite=Lax, scoped to
/// the callback path (`OpenID` Connect Core 1.0 §3.1.2.1/§3.1.2.2, RFC 6749
/// §4.1.1/§10.12).
fn oidc_state_cookie(state: &str, max_age: u64) -> (String, String) {
    (
        "Set-Cookie".into(),
        format!("{OIDC_STATE_COOKIE}={state}; Path=/v1/ui/oidc; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}"),
    )
}

fn session_of(req: &HttpRequest, auth: &AuthState) -> Option<crate::auth::Session> {
    let cookies = parse_cookies(req.headers.get("cookie"));
    auth.decode_session(cookies.get(SESSION_COOKIE)?)
}

fn audit_token(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn audit_detail(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn insert_oidc_pending(
    pending: &mut HashMap<String, (u64, String, String)>,
    state: String,
    nonce: String,
    verifier: String,
    now: u64,
    max: usize,
) {
    pending.retain(|_, (exp, _, _)| *exp > now);
    if pending.len() >= max {
        if let Some(oldest) = pending
            .iter()
            .min_by_key(|(_, (exp, _, _))| *exp)
            .map(|(k, _)| k.clone())
        {
            pending.remove(&oldest);
        }
    }
    pending.insert(state, (now + 300_000, nonce, verifier));
}

fn allow_oidc_login_attempt(attempts: &mut HashMap<String, (u64, u64)>, peer: &str, now: u64) -> bool {
    attempts.retain(|_, (window, _)| now.saturating_sub(*window) < 60_000);
    let entry = attempts.entry(peer.to_string()).or_insert((now, 0));
    if now.saturating_sub(entry.0) >= 60_000 {
        *entry = (now, 0);
    }
    if entry.1 >= 60 {
        return false;
    }
    entry.1 += 1;
    true
}

fn is_basic_ops_ui_path(method: &str, path_only: &str) -> bool {
    if method != "POST" {
        return false;
    }
    let decoded = crate::ui::percent_decode_public(path_only);
    let segs: Vec<&str> = decoded.trim_matches('/').split('/').collect();
    matches!(segs.as_slice(),
        ["v1", "ui", "sta", _, "kick" | "reauth"] |
        ["v1", "ui", "locate", _])
}

fn role_allows_ui_mutation(role: Role, method: &str, path_only: &str) -> bool {
    role.can_write() || (role.can_basic_ops() && is_basic_ops_ui_path(method, path_only))
}

fn with_redact_query(path: &str) -> String {
    if path.contains('?') {
        format!("{path}&redact=1")
    } else {
        format!("{path}?redact=1")
    }
}

fn status_line_for(code: u16) -> &'static str {
    match code {
        200 => "200 OK",
        201 => "201 Created",
        202 => "202 Accepted",
        204 => "204 No Content",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        409 => "409 Conflict",
        413 => "413 Payload Too Large",
        422 => "422 Unprocessable Entity",
        429 => "429 Too Many Requests",
        502 => "502 Bad Gateway",
        503 => "503 Service Unavailable",
        _ => "500 Internal Server Error",
    }
}

async fn verify_remote_api_key(
    remote: &RemoteController,
    secret: &str,
) -> Option<(String, Role)> {
    let v = remote.json("GET", "/v1/config/active", None).await.ok()?;
    let text = v.get("config").and_then(|c| c.as_str())?;
    let fleet = crate::fleet::parse_kdl(text).ok()?;
    crate::auth::verify_api_key_in_fleet(secret, &fleet)
}

impl UiServer {
    fn audit(&self, req: &HttpRequest, actor: &str, status: &str, detail: &str) {
        let line = format!(
            "{} peer={} actor={} {} {} -> {} {}\n",
            now_ms(),
            audit_token(&req.peer),
            audit_token(actor),
            audit_token(&req.method),
            audit_token(&req.path),
            audit_token(status),
            audit_detail(detail),
        );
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
        let api_key_role = if session.is_none() {
            if let Some(secret) = crate::mcp::bearer_from_headers(&headers) {
                verify_remote_api_key(&self.remote, &secret)
                    .await
                    .map(|(_, role)| role)
            } else {
                None
            }
        } else {
            None
        };
        let (authorized, role) = if let Some(sess) = &session {
            (true, sess.role)
        } else if let Some(role) = api_key_role {
            (true, role)
        } else {
            (false, Role::RedactedViewer)
        };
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
        match crate::mcp::dispatch_streamable_http(&self.remote, &req.body, role.needs_redacted_config()).await {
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
        // OIDC authorization request: generate random state/nonce/PKCE
        // verifier and redirect to the provider (OIDC Core §3.1.2.1,
        // RFC 6749 §4.1.1, RFC 7636 §4.1-§4.3).
        if req.method == "GET" && path_only == "/v1/ui/oidc/login" {
            let Some(oidc) = &self.oidc else { return error_json("404 Not Found", "OIDC not configured"); };
            {
                let mut attempts = self.oidc_attempts.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if !allow_oidc_login_attempt(&mut attempts, &req.peer, now_ms()) {
                    return error_json("429 Too Many Requests", "too many OIDC login attempts");
                }
            }
            let mut state_b = [0u8; 16];
            let mut nonce_b = [0u8; 16];
            let mut verifier_b = [0u8; 32];
            let rng = ring::rand::SystemRandom::new();
            use ring::rand::SecureRandom;
            if rng.fill(&mut state_b).is_err() || rng.fill(&mut nonce_b).is_err() || rng.fill(&mut verifier_b).is_err() {
                return error_json("500 Internal Server Error", "rng failed");
            }
            let hex = crate::dp_protocol::hex_encode;
            let state = hex(&state_b);
            let nonce = hex(&nonce_b);
            let verifier = hex(&verifier_b);
            let challenge = crate::oidc::pkce_s256_challenge(&verifier);
            {
                let mut p = self.oidc_pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                insert_oidc_pending(&mut p, state.clone(), nonce.clone(), verifier, now_ms(), MAX_OIDC_PENDING);
            }
            match oidc.authorization_url(&state, &nonce, &challenge).await {
                Ok(url) => {
                    let state_cookie = oidc_state_cookie(&state, 300);
                    return http_response(
                        "302 Found",
                        "text/plain",
                        b"",
                        &[("Location".into(), url), state_cookie],
                    );
                }
                Err(e) => {
                    self.oidc_pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&state);
                    self.audit(&req, "-", "502 Bad Gateway", &format!("oidc discovery: {e}"));
                    return error_json("502 Bad Gateway", "OIDC discovery failed");
                }
            }
        }
        // OIDC authorization-code callback: verify state cookie/query
        // binding (OIDC Core §3.1.2.1, RFC 6749 §4.1.2/§10.12), consume the
        // pending nonce/verifier once, and exchange the code (OIDC Core
        // §3.1.3.1, RFC 7636 §4.5).
        if req.method == "GET" && path_only == "/v1/ui/oidc/callback" {
            let Some(oidc) = &self.oidc else { return error_json("404 Not Found", "OIDC not configured"); };
            let query = req.path.split_once('?').map_or("", |(_, q)| q);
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
            let Some(state_cookie) = cookies.get(OIDC_STATE_COOKIE) else {
                return error_json("400 Bad Request", "missing OIDC state cookie");
            };
            if !crate::wire::constant_time_eq(state_cookie.as_bytes(), state.as_bytes()) {
                return error_json("400 Bad Request", "invalid OIDC state cookie");
            }
            let clear_state = oidc_state_cookie("", 0);
            let pending = {
                let mut p = self.oidc_pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = now_ms();
                p.retain(|_, (exp, _, _)| *exp > now);
                p.remove(&state)
                    .and_then(|(exp, nonce, verifier)| (exp > now).then_some((nonce, verifier)))
            };
            let Some((nonce, verifier)) = pending else {
                return error_json_extra("400 Bad Request", "invalid or expired state", &[clear_state]);
            };
            let Some(code) = code else {
                return error_json_extra("400 Bad Request", "missing code", &[clear_state]);
            };
            match oidc.exchange(&code, &nonce, &verifier).await {
                Ok(id) => {
                    let user = AuthUser { username: id.username.clone(), role: id.role };
                    let Ok(sess) = self.auth.create_session(&user) else {
                        return error_json_extra("500 Internal Server Error", "session failed", &[clear_state]);
                    };
                    let token = self.auth.encode_session(&sess);
                    let max_age = self.auth.session_ttl_ms / 1000;
                    let cookies = [cookie_header(SESSION_COOKIE, &token, max_age, true),
                        cookie_header(CSRF_COOKIE, &sess.csrf, max_age, false),
                        clear_state];
                    self.audit(&req, &id.username, "302 Found", "oidc login");
                    return http_response("302 Found", "text/plain", b"", &[
                        ("Location".into(), "/ui".into()),
                        cookies[0].clone(),
                        cookies[1].clone(),
                        cookies[2].clone(),
                    ]);
                }
                Err(e) => {
                    self.audit(&req, "-", "502 Bad Gateway", &format!("oidc exchange: {e}"));
                    return error_json_extra("502 Bad Gateway", "OIDC login failed", &[clear_state]);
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
            let actor = session.as_ref().map_or("-", |s| s.username.as_str());
            if let Some(s) = &session {
                if !self.auth.csrf_ok(s, req.headers.get("x-csrf-token").map(std::string::String::as_str)) {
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
            if !role_allows_ui_mutation(sess.role, &req.method, path_only) {
                self.audit(&req, &sess.username, "403 Forbidden", "role cannot write");
                return error_json("403 Forbidden", "admin or redacted-viewer+basic-operations role required");
            }
            if !self.auth.csrf_ok(&sess, req.headers.get("x-csrf-token").map(std::string::String::as_str)) {
                self.audit(&req, &sess.username, "403 Forbidden", "csrf");
                return error_json("403 Forbidden", "CSRF token required");
            }
            if path_only == "/v1/ui/config/commit" && !sess.role.can_commit() {
                self.audit(&req, &sess.username, "403 Forbidden", "commit requires admin");
                return error_json("403 Forbidden", "admin role required to commit");
            }
        }
        let proxy_path = if sess.role.needs_redacted_config() {
            with_redact_query(&req.path)
        } else {
            req.path.clone()
        };
        let (status, content_type, body) = match self
            .remote
            .raw_request(&req.method, &proxy_path, &req.body, "application/json")
            .await
        {
            Ok(v) => v,
            Err(e) => {
                self.audit(&req, &sess.username, "502 Bad Gateway", "controller proxy failed");
                return error_json("502 Bad Gateway", e);
            }
        };
        let status_line = status_line_for(status);
        let content_type = if content_type.is_empty() {
            "application/json"
        } else {
            content_type.as_str()
        };
        let resp = http_response(status_line, content_type, &body, &[]);
        let detail = if mutating { "mutation" } else { "" };
        self.audit(&req, &sess.username, status_line, detail);
        resp
    }
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{hash_password, User};

    fn auth() -> Arc<AuthState> {
        let hash = hash_password("pw").unwrap();
        Arc::new(AuthState::new(vec![
            User { username: "admin".into(), password_hash: hash.clone(), role: "admin".into(), disabled: false },
            User { username: "viewer".into(), password_hash: hash, role: "redacted-viewer".into(), disabled: false },
        ], vec![9u8; 32], 60_000).unwrap())
    }

    #[test]
    fn cookies_and_security_headers_are_parsed_and_emitted() {
        let c = parse_cookies(Some(&"a=1; wavetail_session=abc".to_string()));
        assert_eq!(c.get("a").map(String::as_str), Some("1"));
        assert_eq!(c.get("wavetail_session").map(String::as_str), Some("abc"));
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
        assert!(js.contains("if (!(fp.background || fp.image_svg) || fpEditMode)"), "imported SVG background must not be obscured by traced wall overlay");
        assert!(js.contains("(length '+fp.width_mm+' mm × width '+fp.height_mm+' mm)"), "floorplan header must use millimetre API fields");
        for marker in [
            "b == null ? '-' :",
            "m && m.airtime_utilization != null ? m.airtime_utilization.toFixed(2)",
            "Number.isFinite(p.value) ? p.value : 0",
            "Number(simData.frequency_mhz ?? 0).toFixed(0)",
            "Number(anim.time_ns || 0).toFixed(1)",
        ] {
            assert!(js.contains(marker), "ui.js numeric formatter must tolerate missing fields: {marker}");
        }
        assert!(js.contains("a.ap === p.ap && a.band === activeBand"), "AP marker label must use the selected RF band");
        assert!(js.contains("Computing channel / TX-power plan") && js.contains("scrollIntoView"), "plan action must show progress and reveal its result");
        for marker in ["renderWallInspector", "renderApInspector", "wallAtCanvasPoint", "apAtCanvasPoint", "toggleProbe", "togglePlaceAp", "placeApAt", "moveApOnPlan", "moveApToFloor", "returnApToInventory", "startSimAnimation", "startWaveAnimation", "drawWaveFrame", "/v1/ui/rf/wave", "requestAnimationFrame"] {
            assert!(js.contains(marker), "ui.js missing interactive floorplan behavior: {marker}");
        }
        assert!(html.contains("id=\"fp-wall-inspector\""), "ui.html missing wall inspector");
        assert!(html.contains("id=\"fp-ap-inspector\""), "ui.html missing AP inspector");
        assert!(html.contains("id=\"fp-area-inspector\""), "ui.html missing area boundary inspector");
        assert!(html.contains("draw-area-polygon") && html.contains("save-area-polygon")
            && html.contains("assign-area-polygon"), "area polygon drawing controls missing");
        for marker in ["toggleAreaDraw", "drawAreaPolygons", "areaAtCanvasPoint", "saveAreaPolygon", "assignAreaPolygon", "renderAreaInspector", "pointInPolygonScreen"] {
            assert!(js.contains(marker), "ui.js missing area polygon behavior: {marker}");
        }
        assert!(html.contains("id=\"fp-ap-azimuth\"") && html.contains("id=\"fp-ap-elevation\""), "AP orientation controls missing");
        assert!(html.contains("id=\"fp-ap-elevation\" type=\"number\" step=\"5\" min=\"-90\" max=\"90\" value=\"-90\""), "default AP elevation must be -90");
        assert!(html.contains("length mm <input id=\"fp-width\""), "X dimension label must be length");
        assert!(html.contains("width mm <input id=\"fp-height\""), "Y dimension label must be width, not height");
        assert!(html.contains("id=\"fp-probe-btn\""), "ui.html missing probe control");
        assert!(html.contains("id=\"fp-clear-sim-btn\"") && html.contains("clear-simulation"),
            "ui.html missing clear-simulation control");
        assert!(!html.contains("toggle-drag") && !js.contains("toggleDrag"),
            "floorplan drag-and-drop must be always on, not a toggle mode");
        assert!(html.contains("data-fp-step=\"walls\"") && html.contains("Model walls")
            && html.contains("data-fp-step=\"areas\"") && html.contains("Define areas")
            && html.contains("data-fp-step=\"aps\"") && html.contains("Place access points"),
            "floorplan edit mode must be split into Model walls / Define areas / Place access points");
        assert!(js.contains("function setFpStep(") && js.contains("function updateFpStepUi(")
            && js.contains("focusFpStep("), "floorplan step switching behavior missing");
        assert!(js.contains("wallEndpointAtCanvasPoint") && js.contains("kind: 'wall_endpoint'"),
            "wall endpoint drag behavior missing");
        assert!(html.contains("id=\"fp-area-polygon-select\" data-change=\"fp-area-select\"")
            && !html.contains("id=\"fp-area-del\""),
            "area editor must merge area selection/definition with boundary editing");
        for marker in ["clearSimulation", "dragTarget", "mousedown", "mousemove", "mouseup"] {
            assert!(js.contains(marker), "ui.js missing drag/clear-sim behavior: {marker}");
        }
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
        assert!(!Role::RedactedViewer.can_write());
        assert!(Role::parse("redacted-viewer+basic-operations").unwrap().can_basic_ops());
    }

    fn run_cmd(prog: &str, args: &[&str]) {
        let status = std::process::Command::new(prog).args(args).status().unwrap();
        assert!(status.success(), "{prog} {args:?} failed");
    }

    fn test_pki() -> (PathBuf, PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "wavetail-ui-oidc-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_key = dir.join("ca.key");
        let ca_crt = dir.join("ca.crt");
        let srv_key = dir.join("server.key");
        let srv_csr = dir.join("server.csr");
        let srv_crt = dir.join("server.crt");
        let ext = dir.join("ext.cnf");
        std::fs::write(&ext, "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();
        let p = |path: &std::path::Path| path.to_string_lossy().to_string();
        run_cmd("openssl", &["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", &p(&ca_key)]);
        run_cmd("openssl", &["req", "-x509", "-new", "-key", &p(&ca_key), "-subj", "/CN=test-ca", "-days", "1", "-out", &p(&ca_crt), "-addext", "basicConstraints=critical,CA:TRUE"]);
        run_cmd("openssl", &["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", &p(&srv_key)]);
        run_cmd("openssl", &["req", "-new", "-key", &p(&srv_key), "-subj", "/CN=localhost", "-out", &p(&srv_csr)]);
        run_cmd("openssl", &["x509", "-req", "-in", &p(&srv_csr), "-CA", &p(&ca_crt), "-CAkey", &p(&ca_key), "-set_serial", "0x1234", "-days", "1", "-sha256", "-extfile", &p(&ext), "-out", &p(&srv_crt)]);
        (ca_crt, srv_crt, srv_key)
    }

    fn spawn_mock_idp() -> (String, tokio::task::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let base_c = base.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break; };
                let base_c = base_c.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let Ok(n) = stream.read(&mut tmp).await else { return; };
                        if n == 0 { return; }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") { break; }
                    }
                    let text = String::from_utf8_lossy(&buf);
                    let path = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
                    let (status, body) = if path.starts_with("/.well-known/openid-configuration") {
                        ("200 OK", serde_json::json!({
                            "issuer": base_c,
                            "authorization_endpoint": format!("{base_c}/authorize"),
                            "token_endpoint": format!("{base_c}/token"),
                            "userinfo_endpoint": format!("{base_c}/userinfo"),
                            "jwks_uri": format!("{base_c}/jwks"),
                        }).to_string())
                    } else {
                        ("400 Bad Request", "{}".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (base, handle)
    }

    #[tokio::test]
    async fn ui_proxy_forwards_to_controller_with_redaction_query() {
        let (ca, cert, key) = test_pki();
        let server_cfg = crate::transport::ui_server_config(&cert, &key).unwrap();
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = tls.read(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = text.lines().next().unwrap_or("").to_string();
            let body = serde_json::json!({"forwarded": first}).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(resp.as_bytes()).await.unwrap();
            let _ = tls.shutdown().await;
            first
        });
        let remote = Arc::new(RemoteController::new(
            &format!("https://localhost:{}", addr.port()),
            &cert,
            &key,
            &ca,
        ).unwrap());
        let auth_state = auth();
        let user = auth_state.authenticate("viewer", "pw").unwrap();
        let sess = auth_state.create_session(&user).unwrap();
        let token = auth_state.encode_session(&sess);
        let server = UiServer {
            remote,
            auth: auth_state,
            audit_log: None,
            oidc: None,
            oidc_pending: std::sync::Mutex::new(HashMap::new()),
            oidc_attempts: std::sync::Mutex::new(HashMap::new()),
        };
        let req = HttpRequest {
            method: "GET".into(),
            path: "/v1/ui/overview?q=abc".into(),
            headers: HashMap::from([(
                "cookie".to_string(),
                format!("{SESSION_COOKIE}={token}"),
            )]),
            body: Vec::new(),
            peer: "127.0.0.1".into(),
        };
        let resp = server.handle(req).await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("Content-Security-Policy:"), "{text}");
        assert!(text.contains("/v1/ui/overview?q=abc&redact=1"), "{text}");
        assert_eq!(
            mock.await.unwrap(),
            "GET /v1/ui/overview?q=abc&redact=1 HTTP/1.1"
        );
    }

    #[tokio::test]
    async fn oidc_login_sets_state_cookie_and_callback_consumes_nonce_once() {
        let (base, idp) = spawn_mock_idp();
        let (ca, cert, key) = test_pki();
        let remote = Arc::new(RemoteController::new("https://127.0.0.1:7444", &cert, &key, &ca).unwrap());
        let auth_state = auth();
        let oidc = Arc::new(crate::oidc::OidcClient::new(crate::oidc::OidcConfig {
            issuer: base.clone(),
            client_id: "wavetail-ui".into(),
            client_secret: "secret".into(),
            redirect_uri: format!("{base}/v1/ui/oidc/callback"),
            ca_file: None,
            role_claim: None,
            trusted_audiences: Vec::new(),
        }).unwrap());
        let server = UiServer {
            remote,
            auth: auth_state,
            audit_log: None,
            oidc: Some(oidc),
            oidc_pending: std::sync::Mutex::new(HashMap::new()),
            oidc_attempts: std::sync::Mutex::new(HashMap::new()),
        };
        let req = |path: &str, cookie: Option<&str>| HttpRequest {
            method: "GET".into(),
            path: path.into(),
            headers: cookie.map(|c| HashMap::from([("cookie".to_string(), c.to_string())])).unwrap_or_default(),
            body: Vec::new(),
            peer: "127.0.0.1".into(),
        };
        let resp = server.handle(req("/v1/ui/oidc/login", None)).await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 302 Found"), "{text}");
        assert!(text.contains(&format!("Location: {base}/authorize?")), "{text}");
        assert!(text.contains("Set-Cookie: wavetail_oidc_state="), "{text}");
        assert!(text.contains("Path=/v1/ui/oidc"), "{text}");
        assert!(text.contains("HttpOnly"), "{text}");
        assert!(text.contains("SameSite=Lax"), "{text}");
        let state_line = text
            .lines()
            .find(|l| l.starts_with("Set-Cookie: wavetail_oidc_state="))
            .unwrap();
        let state = state_line
            .strip_prefix("Set-Cookie: wavetail_oidc_state=")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        assert_eq!(state.len(), 32);
        {
            let pending = server.oidc_pending.lock().unwrap();
            let (exp, nonce, verifier) = pending.get(&state).expect("state stored");
            assert!(*exp > now_ms());
            assert_eq!(nonce.len(), 32);
            assert_eq!(verifier.len(), 64);
        }
        let callback = format!("/v1/ui/oidc/callback?code=bad&state={state}");
        let resp = server.handle(req(&callback, None)).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400"), "{}", String::from_utf8_lossy(&resp));
        assert!(server.oidc_pending.lock().unwrap().contains_key(&state), "missing cookie must not consume state");
        let resp = server.handle(req(&callback, Some("wavetail_oidc_state=wrong"))).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400"), "{}", String::from_utf8_lossy(&resp));
        assert!(server.oidc_pending.lock().unwrap().contains_key(&state), "wrong cookie must not consume state");
        let resp = server.handle(req(&callback, Some(&format!("wavetail_oidc_state={state}")))).await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway"), "{text}");
        assert!(text.contains("Set-Cookie: wavetail_oidc_state=; Path=/v1/ui/oidc"), "{text}");
        assert!(text.contains("Max-Age=0"), "{text}");
        assert!(!server.oidc_pending.lock().unwrap().contains_key(&state), "state must be consumed");
        let resp = server.handle(req(&callback, Some(&format!("wavetail_oidc_state={state}")))).await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 400 Bad Request"), "{text}");
        assert!(text.contains("invalid or expired state"), "{text}");
        idp.abort();
    }

    #[test]
    fn oidc_pending_evicts_oldest_and_rate_limits_logins() {
        let mut pending = HashMap::new();
        insert_oidc_pending(&mut pending, "s1".into(), "n1".into(), "v1".into(), 100, 2);
        insert_oidc_pending(&mut pending, "s2".into(), "n2".into(), "v2".into(), 101, 2);
        insert_oidc_pending(&mut pending, "s3".into(), "n3".into(), "v3".into(), 102, 2);
        assert_eq!(pending.len(), 2);
        assert!(!pending.contains_key("s1"), "oldest pending state must be evicted");
        assert!(pending.contains_key("s2") && pending.contains_key("s3"));

        assert_eq!(audit_token("bob peer=x"), "bob%20peer%3Dx");

        let mut attempts = HashMap::new();
        assert!(allow_oidc_login_attempt(&mut attempts, "127.0.0.1", 1000));
        for _ in 1..60 {
            assert!(allow_oidc_login_attempt(&mut attempts, "127.0.0.1", 1000));
        }
        assert!(!allow_oidc_login_attempt(&mut attempts, "127.0.0.1", 1000));
        assert!(allow_oidc_login_attempt(&mut attempts, "127.0.0.2", 1000));
        assert!(allow_oidc_login_attempt(&mut attempts, "127.0.0.1", 61_001));
        assert!(is_basic_ops_ui_path("POST", "/v1/ui/sta/02:00:00:00:00:01/kick"));
        assert!(is_basic_ops_ui_path("POST", "/v1/ui/sta/02%3A00%3A00%3A00%3A00%3A01/reauth"));
        assert!(is_basic_ops_ui_path("POST", "/v1/ui/locate/02:00:00:00:00:01"));
        assert!(is_basic_ops_ui_path("POST", "/v1/ui/locate/02%3A00%3A00%3A00%3A00%3A01"));
        assert!(!is_basic_ops_ui_path("POST", "/v1/ui/sta/02:00:00:00:00:01/blacklist"));
        assert!(!is_basic_ops_ui_path("POST", "/v1/ui/config/commit"));
        assert!(!role_allows_ui_mutation(Role::RedactedViewer, "POST", "/v1/ui/sta/aa/kick"));
        assert!(!role_allows_ui_mutation(Role::FullViewer, "POST", "/v1/ui/sta/aa/kick"));
        assert!(role_allows_ui_mutation(Role::RedactedBasicOps, "POST", "/v1/ui/sta/aa/kick"));
        assert!(role_allows_ui_mutation(Role::RedactedBasicOps, "POST", "/v1/ui/sta/aa/reauth"));
        assert!(!role_allows_ui_mutation(Role::RedactedBasicOps, "POST", "/v1/ui/sta/aa/blacklist"));
        assert!(!role_allows_ui_mutation(Role::RedactedBasicOps, "POST", "/v1/ui/config/commit"));
        assert!(role_allows_ui_mutation(Role::Admin, "POST", "/v1/ui/config/commit"));
    }
}

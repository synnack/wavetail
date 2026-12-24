//! Minimal OIDC authorization-code login for the standalone UI process.
//! Uses discovery + token exchange + userinfo (no JWT parsing dependency);
//! the token endpoint and userinfo are fetched over verified TLS.

use crate::auth::Role;
use crate::remote::HttpClient;
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Debug, Clone, Deserialize)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub role_claim: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Discovery {
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
}

#[derive(Debug, Clone, Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct Claims {
    sub: Option<String>,
    preferred_username: Option<String>,
    email: Option<String>,
    name: Option<String>,
    role: Option<String>,
    roles: Option<Vec<String>>,
    groups: Option<Vec<String>>,
    wifictl_role: Option<String>,
}

pub struct OidcIdentity {
    pub username: String,
    pub role: Role,
}

pub struct OidcClient {
    cfg: OidcConfig,
    http: HttpClient,
    discovery: Mutex<Option<Discovery>>,
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn parse_role(claims: &Claims, role_claim: Option<&str>) -> Role {
    let mut vals: Vec<String> = Vec::new();
    if let Some(r) = &claims.role { vals.push(r.clone()); }
    if let Some(r) = &claims.wifictl_role { vals.push(r.clone()); }
    if let Some(v) = claims.roles.as_ref() { vals.extend(v.clone()); }
    if let Some(v) = claims.groups.as_ref() { vals.extend(v.clone()); }
    if let Some(claim) = role_claim {
        if let Some(r) = match claim {
            "role" => claims.role.clone(),
            "wifictl_role" => claims.wifictl_role.clone(),
            _ => None,
        } { vals.push(r); }
    }
    let lower: Vec<String> = vals.into_iter().map(|v| v.to_ascii_lowercase()).collect();
    if lower.iter().any(|v| v == "admin" || v == "administrator" || v.ends_with("/admin")) {
        Role::Admin
    } else if lower.iter().any(|v| v == "operator" || v == "editor" || v.ends_with("/operator")) {
        Role::Operator
    } else {
        Role::Viewer
    }
}

impl OidcClient {
    pub fn new(cfg: OidcConfig) -> Result<Self, String> {
        let http = HttpClient::new(cfg.ca_file.as_deref())?;
        Ok(Self { cfg, http, discovery: Mutex::new(None) })
    }

    async fn discovery(&self) -> Result<Discovery, String> {
        if let Some(d) = self.discovery.lock().unwrap().clone() {
            return Ok(d);
        }
        let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer.trim_end_matches('/'));
        let (status, body) = self.http.request("GET", &url, &[], None).await?;
        if status != 200 { return Err(format!("OIDC discovery HTTP {status}")); }
        let d: Discovery = serde_json::from_str(&body).map_err(|e| format!("OIDC discovery JSON: {e}"))?;
        *self.discovery.lock().unwrap() = Some(d.clone());
        Ok(d)
    }

    pub async fn authorization_url(&self, state: &str, nonce: &str) -> Result<String, String> {
        let d = self.discovery().await?;
        let sep = if d.authorization_endpoint.contains('?') { '&' } else { '?' };
        Ok(format!(
            "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}",
            d.authorization_endpoint,
            url_encode(&self.cfg.client_id),
            url_encode(&self.cfg.redirect_uri),
            url_encode("openid profile email"),
            url_encode(state),
            url_encode(nonce),
        ))
    }

    pub async fn exchange(&self, code: &str) -> Result<OidcIdentity, String> {
        let d = self.discovery().await?;
        let form = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}",
            url_encode(code),
            url_encode(&self.cfg.redirect_uri),
            url_encode(&self.cfg.client_id),
            url_encode(&self.cfg.client_secret),
        );
        let headers = vec![("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string())];
        let (status, body) = self.http.request("POST", &d.token_endpoint, &headers, Some(form.as_bytes())).await?;
        if status != 200 { return Err(format!("OIDC token HTTP {status}")); }
        let tok: TokenResponse = serde_json::from_str(&body).map_err(|e| format!("OIDC token JSON: {e}"))?;
        let auth = vec![("Authorization".to_string(), format!("Bearer {}", tok.access_token))];
        let (status, body) = self.http.request("GET", &d.userinfo_endpoint, &auth, None).await?;
        if status != 200 { return Err(format!("OIDC userinfo HTTP {status}")); }
        let claims: Claims = serde_json::from_str(&body).map_err(|e| format!("OIDC userinfo JSON: {e}"))?;
        let username = claims.preferred_username.clone()
            .or(claims.email.clone())
            .or(claims.name.clone())
            .or(claims.sub.clone())
            .ok_or("OIDC userinfo has no username/subject")?;
        let role = parse_role(&claims, self.cfg.role_claim.as_deref());
        Ok(OidcIdentity { username, role })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_mapping_uses_claims_and_defaults_to_viewer() {
        let admin = Claims { roles: Some(vec!["wifictl-admin".into(), "admin".into()]), ..Default::default() };
        assert_eq!(parse_role(&admin, None), Role::Admin);
        let op = Claims { groups: Some(vec!["/team/operator".into()]), ..Default::default() };
        assert_eq!(parse_role(&op, None), Role::Operator);
        let none = Claims { email: Some("x@example.com".into()), ..Default::default() };
        assert_eq!(parse_role(&none, None), Role::Viewer);
        let claim = Claims { role: Some("operator".into()), ..Default::default() };
        assert_eq!(parse_role(&claim, None), Role::Operator);
    }

    #[test]
    fn url_encoding_escapes_redirects_and_states() {
        assert_eq!(url_encode("https://a/b?x=1"), "https%3A%2F%2Fa%2Fb%3Fx%3D1");
        assert_eq!(url_encode("safe-._~"), "safe-._~");
    }
}

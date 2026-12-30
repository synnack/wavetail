//! OIDC authorization-code login for the standalone UI process.
//!
//! Follows `OpenID` Connect Core 1.0 for the authorization-code flow:
//! discovery, state/nonce, token exchange, JWKS signature verification of the
//! ID token, `issuer/audience/expiry/iat/nonce/at_hash` validation, and
//! userinfo `sub` binding. No JWT library is used; ring verifies RSA/ECDSA
//! signatures directly.
//!
//! Protocol references: `OpenID` Connect Core 1.0 §3.1.2/§3.1.3/§3.1.3.6/
//! §3.1.3.7/§5.3, `OpenID` Connect Discovery 1.0 §3/§4, RFC 6749 §2.3.1/
//! §3.1.2/§4.1.1-§4.1.4, RFC 7515 §3.1/§4.1/§5.2/§7.1, RFC 7517 §4/§5,
//! RFC 7518 §3/§6.3, RFC 7519 §4.1/§7.2, RFC 7636 §4.1-§4.6, RFC 3986
//! §2.1/§2.3, and RFC 4648 §5 (base64url).

use crate::auth::Role;
use crate::remote::HttpClient;
use ring::digest;
use ring::signature::{self, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_USERNAME_LEN: usize = 128;
const CLOCK_SKEW_S: u64 = 60;
const MAX_TOKEN_LEN: usize = 32 * 1024;
const MAX_JWKS_KEYS: usize = 64;
const MAX_ID_TOKEN_AGE_S: u64 = 3600;
const MAX_ACCESS_TOKEN_LEN: usize = 16 * 1024;

#[derive(Clone, Deserialize)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub role_claim: Option<String>,
    /// Additional `aud` values the client trusts beyond its own `client_id`
    /// (`OpenID` Connect Core 1.0 §3.1.3.7).
    #[serde(default)]
    pub trusted_audiences: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    jwks_uri: String,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
struct TokenResponse {
    access_token: String,
    id_token: String,
    #[serde(default)]
    token_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "use")]
    use_: Option<String>,
    #[serde(default)]
    key_ops: Option<Vec<String>>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    crit: Option<Vec<String>>,
    #[serde(default)]
    b64: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn contains(&self, client_id: &str) -> bool {
        match self {
            Audience::One(v) => v == client_id,
            Audience::Many(v) => v.iter().any(|x| x == client_id),
        }
    }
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
    wavetail_role: Option<String>,
    iss: Option<String>,
    aud: Option<Audience>,
    exp: Option<u64>,
    iat: Option<u64>,
    nbf: Option<u64>,
    nonce: Option<String>,
    azp: Option<String>,
    at_hash: Option<String>,
    #[serde(flatten)]
    extra: HashMap<String, Value>,
}

#[derive(Debug)]
pub struct OidcIdentity {
    pub username: String,
    pub role: Role,
}

pub struct OidcClient {
    cfg: OidcConfig,
    http: HttpClient,
    discovery: Mutex<Option<std::sync::Arc<Discovery>>>,
    discovery_fetch: tokio::sync::Mutex<()>,
}

/// Percent-encode a URI component (RFC 3986 §2.1/§2.3 unreserved set).
fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// application/x-www-form-urlencoded encoding (RFC 6749 §4.1.3).
fn form_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// HTTP Basic client authentication (RFC 6749 §2.3.1, §3.2.1): form-encode
/// `client_id/client_secret` before base64.
fn basic_auth_header(client_id: &str, client_secret: &str) -> String {
    let raw = format!("{}:{}", form_encode(client_id), form_encode(client_secret));
    format!("Basic {}", b64_standard_encode(raw.as_bytes()))
}

fn valid_bearer_token(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_ACCESS_TOKEN_LEN {
        return false;
    }
    // Printable ASCII without whitespace/control characters: compatible with
    // RFC 6749 opaque tokens while preventing Authorization header injection.
    s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// RFC 7636 §4.2 S256 code challenge for a PKCE code verifier:
/// `BASE64URL(SHA256(ASCII(code_verifier)))`.
#[must_use] pub fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = digest::digest(&digest::SHA256, verifier.as_bytes());
    b64url_encode(digest.as_ref())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Base64/base64url encoding without padding for URL-safe form
/// (RFC 4648 §4/§5; RFC 7515 §2 base64url).
fn encode_base64(bytes: &[u8], standard: bool) -> String {
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let alphabet = if standard { STD } else { URL };
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    let mut idx = 0;
    while idx < bytes.len() {
        let byte_a = u32::from(bytes[idx]);
        let byte_b = if idx + 1 < bytes.len() { u32::from(bytes[idx + 1]) } else { 0 };
        let byte_c = if idx + 2 < bytes.len() { u32::from(bytes[idx + 2]) } else { 0 };
        let group = (byte_a << 16) | (byte_b << 8) | byte_c;
        out.push(alphabet[((group >> 18) & 63) as usize] as char);
        out.push(alphabet[((group >> 12) & 63) as usize] as char);
        if idx + 1 < bytes.len() {
            out.push(alphabet[((group >> 6) & 63) as usize] as char);
        } else if standard {
            out.push('=');
        }
        if idx + 2 < bytes.len() {
            out.push(alphabet[(group & 63) as usize] as char);
        } else if standard {
            out.push('=');
        }
        idx += 3;
    }
    out
}

fn b64url_encode(bytes: &[u8]) -> String {
    encode_base64(bytes, false)
}

fn b64_standard_encode(bytes: &[u8]) -> String {
    encode_base64(bytes, true)
}

/// Strict unpadded base64url decode (RFC 4648 §3.3/§5, RFC 7515 §2).
fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() > 1024 * 1024 {
        return Err("base64url value too large".into());
    }
    if s.len() % 4 == 1 {
        return Err("invalid base64url length".into());
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => return Err("base64url padding is not allowed".into()),
            _ => return Err("invalid base64url character".into()),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
            acc &= if bits == 0 { 0 } else { (1u32 << bits) - 1 };
        }
    }
    if bits >= 6 {
        return Err("invalid base64url length".into());
    }
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return Err("non-zero base64url padding bits".into());
    }
    Ok(out)
}

fn der_len(n: usize) -> Result<Vec<u8>, String> {
    if n < 0x80 {
        Ok(vec![n as u8])
    } else if n <= 0xff {
        Ok(vec![0x81, n as u8])
    } else if n <= 0xffff {
        Ok(vec![0x82, (n >> 8) as u8, n as u8])
    } else {
        Err("DER length too large".into())
    }
}

fn der_positive_int(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let v = &bytes[start..];
    if v.is_empty() {
        return Err("empty RSA integer".into());
    }
    let mut body = Vec::with_capacity(v.len() + 1);
    if v[0] & 0x80 != 0 {
        body.push(0);
    }
    body.extend_from_slice(v);
    let mut out = vec![0x02];
    out.extend_from_slice(&der_len(body.len())?);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Build a PKCS#1 `RSAPublicKey` DER from JWK n/e (RFC 7517 §4, RFC 7518
/// §6.3.1) for ring's RSA verifier.
fn der_rsa_public_key(n: &[u8], e: &[u8]) -> Result<Vec<u8>, String> {
    let ni = der_positive_int(n)?;
    let ei = der_positive_int(e)?;
    let mut body = Vec::with_capacity(ni.len() + ei.len());
    body.extend_from_slice(&ni);
    body.extend_from_slice(&ei);
    let mut out = vec![0x30];
    out.extend_from_slice(&der_len(body.len())?);
    out.extend_from_slice(&body);
    Ok(out)
}

fn digest_alg_for(alg: &str) -> Option<&'static digest::Algorithm> {
    match alg {
        "RS256" | "PS256" | "ES256" => Some(&digest::SHA256),
        "RS384" | "PS384" | "ES384" => Some(&digest::SHA384),
        "RS512" | "PS512" => Some(&digest::SHA512),
        _ => None,
    }
}

fn alg_supported(alg: &str) -> bool {
    matches!(
        alg,
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384"
    )
}

/// Compute `at_hash`: left half of the hash of `access_token`, base64url encoded
/// (`OpenID` Connect Core 1.0 §3.1.3.6/§3.1.3.7).
fn at_hash_for(alg: &str, access_token: &str) -> Result<String, String> {
    let d = digest_alg_for(alg).ok_or_else(|| format!("unsupported ID token alg '{alg}'"))?;
    let h = digest::digest(d, access_token.as_bytes());
    let bytes = h.as_ref();
    Ok(b64url_encode(&bytes[..bytes.len() / 2]))
}

/// Select a JWK by `use/key_ops/alg/kid` (RFC 7517 §4.2-§4.5, RFC 7515 §4.1).
fn jwk_matches_header(jwk: &Jwk, header: &JwtHeader) -> bool {
    if let Some(use_) = &jwk.use_ {
        if use_ != "sig" {
            return false;
        }
    }
    if let Some(ops) = &jwk.key_ops {
        if !ops.iter().any(|op| op == "verify") {
            return false;
        }
    }
    if let Some(alg) = &jwk.alg {
        if alg != &header.alg {
            return false;
        }
    }
    if let Some(kid) = &header.kid {
        if jwk.kid.as_deref() != Some(kid.as_str()) {
            return false;
        }
    }
    true
}

/// Verify a JWS signature with a JWK (RFC 7515 §5.2, RFC 7518 §3.3/§3.4:
/// RS256/384/512, PS256/384/512, ES256/384).
fn verify_jwk_signature(
    jwk: &Jwk,
    alg: &str,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<bool, String> {
    let verify = |algorithm: &'static dyn signature::VerificationAlgorithm,
                  key: &[u8]|
     -> bool {
        UnparsedPublicKey::new(algorithm, key)
            .verify(signing_input, signature)
            .is_ok()
    };
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            if jwk.kty != "RSA" {
                return Ok(false);
            }
            let n = b64url_decode(jwk.n.as_deref().ok_or("RSA JWK missing n")?)?;
            let e = b64url_decode(jwk.e.as_deref().ok_or("RSA JWK missing e")?)?;
            let der = der_rsa_public_key(&n, &e)?;
            let alg_ref: &'static dyn signature::VerificationAlgorithm = match alg {
                "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
                "PS384" => &signature::RSA_PSS_2048_8192_SHA384,
                "PS512" => &signature::RSA_PSS_2048_8192_SHA512,
                _ => unreachable!(),
            };
            Ok(verify(alg_ref, &der))
        }
        "ES256" | "ES384" => {
            if jwk.kty != "EC" {
                return Ok(false);
            }
            let (want_crv, scalar_len, alg_ref): (&str, usize, &'static dyn signature::VerificationAlgorithm) =
                if alg == "ES256" {
                    ("P-256", 32, &signature::ECDSA_P256_SHA256_FIXED)
                } else {
                    ("P-384", 48, &signature::ECDSA_P384_SHA384_FIXED)
                };
            if jwk.crv.as_deref() != Some(want_crv) {
                return Ok(false);
            }
            let x = b64url_decode(jwk.x.as_deref().ok_or("EC JWK missing x")?)?;
            let y = b64url_decode(jwk.y.as_deref().ok_or("EC JWK missing y")?)?;
            if x.len() != scalar_len || y.len() != scalar_len || signature.len() != scalar_len * 2 {
                return Ok(false);
            }
            let mut key = Vec::with_capacity(1 + scalar_len * 2);
            key.push(0x04);
            key.extend_from_slice(&x);
            key.extend_from_slice(&y);
            Ok(verify(alg_ref, &key))
        }
        _ => Err(format!("unsupported ID token alg '{alg}'")),
    }
}

/// Validate ID Token claims per `OpenID` Connect Core 1.0 §3.1.3.7 and
/// RFC 7519 §4.1: iss, sub, aud/azp, exp/iat/nbf with skew, nonce, `at_hash`.
fn validate_claims(
    claims: &Claims,
    cfg: &OidcConfig,
    alg: &str,
    expected_nonce: &str,
    access_token: &str,
) -> Result<(), String> {
    if claims.iss.as_deref() != Some(cfg.issuer.as_str()) {
        return Err("OIDC id_token issuer mismatch".into());
    }
    if claims.sub.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Err("OIDC id_token missing sub".into());
    }
    let aud = claims.aud.as_ref().ok_or("OIDC id_token missing aud")?;
    if !aud.contains(&cfg.client_id) {
        return Err("OIDC id_token audience mismatch".into());
    }
    if let Audience::Many(values) = aud {
        // OIDC Core §3.1.3.7: additional audiences are allowed when trusted
        // by the client; duplicates of client_id are harmless.
        if values.iter().any(|v| {
            v != &cfg.client_id && !cfg.trusted_audiences.iter().any(|t| t == v)
        }) {
            return Err("OIDC id_token contains untrusted additional audience".into());
        }
    }
    if let Some(azp) = &claims.azp {
        if azp != &cfg.client_id {
            return Err("OIDC id_token azp mismatch".into());
        }
    }
    let now = now_secs();
    let exp = claims.exp.ok_or("OIDC id_token missing exp")?;
    if now > exp.saturating_add(CLOCK_SKEW_S) {
        return Err("OIDC id_token expired".into());
    }
    let iat = claims.iat.ok_or("OIDC id_token missing iat")?;
    if iat > now.saturating_add(CLOCK_SKEW_S) {
        return Err("OIDC id_token iat is in the future".into());
    }
    if iat.saturating_add(MAX_ID_TOKEN_AGE_S) < now {
        return Err("OIDC id_token iat is too old".into());
    }
    if let Some(nbf) = claims.nbf {
        if nbf > now.saturating_add(CLOCK_SKEW_S) {
            return Err("OIDC id_token not yet valid".into());
        }
    }
    let nonce_ok = claims
        .nonce
        .as_deref()
        .is_some_and(|n| crate::wire::constant_time_eq(n.as_bytes(), expected_nonce.as_bytes()));
    if !nonce_ok {
        return Err("OIDC id_token nonce mismatch".into());
    }
    if let Some(at_hash) = &claims.at_hash {
        let want = at_hash_for(alg, access_token)?;
        if !crate::wire::constant_time_eq(want.as_bytes(), at_hash.as_bytes()) {
            return Err("OIDC id_token at_hash mismatch".into());
        }
    }
    Ok(())
}

/// Parse and verify a compact JWS ID Token (RFC 7515 §3.1/§7.1, §4.1;
/// RFC 7519 §7.2) and validate its claims (OIDC Core §3.1.3.7).
fn verify_id_token(
    token: &str,
    cfg: &OidcConfig,
    jwks: &Jwks,
    expected_nonce: &str,
    access_token: &str,
) -> Result<Claims, String> {
    if token.len() > MAX_TOKEN_LEN {
        return Err("OIDC id_token too large".into());
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err("OIDC id_token must have three JWT parts".into());
    }
    let header_bytes = b64url_decode(parts[0])?;
    let payload_bytes = b64url_decode(parts[1])?;
    let signature = b64url_decode(parts[2])?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| format!("OIDC id_token header JSON: {e}"))?;
    if header.alg.eq_ignore_ascii_case("none") || header.alg.is_empty() {
        return Err("OIDC id_token alg 'none' is not allowed".into());
    }
    if !alg_supported(&header.alg) {
        return Err(format!("unsupported ID token alg '{}'", header.alg));
    }
    if let Some(crit) = &header.crit {
        if !crit.is_empty() {
            return Err("OIDC id_token has unsupported critical header parameters".into());
        }
    }
    if header.b64 == Some(false) {
        return Err("OIDC id_token unencoded payload (b64=false) is not supported".into());
    }
    if let Some(typ) = &header.typ {
        if !typ.eq_ignore_ascii_case("JWT") {
            return Err(format!("OIDC id_token unexpected typ '{typ}'"));
        }
    }
    if jwks.keys.len() > MAX_JWKS_KEYS {
        return Err("OIDC JWKS has too many keys".into());
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let mut verified = false;
    let mut last_err = None;
    for jwk in &jwks.keys {
        if !jwk_matches_header(jwk, &header) {
            continue;
        }
        match verify_jwk_signature(jwk, &header.alg, signing_input.as_bytes(), &signature) {
            Ok(true) => {
                verified = true;
                break;
            }
            Ok(false) => {}
            Err(e) => last_err = Some(e),
        }
    }
    if !verified {
        return Err(last_err.unwrap_or_else(|| "OIDC id_token signature invalid".into()));
    }
    let claims: Claims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("OIDC id_token payload JSON: {e}"))?;
    validate_claims(&claims, cfg, &header.alg, expected_nonce, access_token)?;
    Ok(claims)
}

fn claim_values(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        _ => Vec::new(),
    }
}

fn claim_values_by_name(claims: &Claims, name: &str) -> Vec<String> {
    match name {
        "sub" => claims.sub.iter().cloned().collect(),
        "preferred_username" => claims.preferred_username.iter().cloned().collect(),
        "email" => claims.email.iter().cloned().collect(),
        "name" => claims.name.iter().cloned().collect(),
        "role" => claims.role.iter().cloned().collect(),
        "roles" => claims.roles.clone().unwrap_or_default(),
        "groups" => claims.groups.clone().unwrap_or_default(),
        "wavetail_role" => claims.wavetail_role.iter().cloned().collect(),
        other => claims.extra.get(other).map(claim_values).unwrap_or_default(),
    }
}

fn parse_role(claims: &Claims, role_claim: Option<&str>) -> Role {
    let claim_name = role_claim.unwrap_or("wavetail_role");
    let lower: Vec<String> = claim_values_by_name(claims, claim_name)
        .into_iter()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .collect();
    if lower.iter().any(|v| v == "admin" || v == "administrator" || v.ends_with("/admin")) {
        Role::Admin
    } else if lower.iter().any(|v| {
        v == "redacted-viewer+basic-operations"
            || v == "basic-operations"
            || v == "operator"
            || v == "editor"
            || v.ends_with("/redacted-viewer+basic-operations")
            || v.ends_with("/operator")
    }) {
        Role::RedactedBasicOps
    } else if lower.iter().any(|v| v == "full-viewer" || v.ends_with("/full-viewer")) {
        Role::FullViewer
    } else {
        Role::RedactedViewer
    }
}

fn authority_host(authority: &str) -> &str {
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if authority.starts_with('[') {
        match authority.find(']') {
            Some(i) => &authority[..=i],
            None => "",
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => h,
            _ => authority,
        }
    }
}

/// Require HTTPS (or HTTP only for localhost) with no control/whitespace
/// characters (`OpenID` Connect Discovery 1.0 §3; RFC 6749 §1.6/§3.1.2.1;
/// RFC 3986 §3).
fn url_is_secure(url: &str) -> bool {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        return false;
    };
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host = authority_host(authority);
    if host.is_empty() {
        return false;
    }
    if scheme == "https" {
        true
    } else {
        matches!(host, "localhost" | "127.0.0.1" | "[::1]")
    }
}

/// Validate discovery metadata (`OpenID` Connect Discovery 1.0 §3/§4):
/// issuer equality and secure, fragment-free endpoint URLs.
fn validate_discovery(d: &Discovery, expected_issuer: &str) -> Result<(), String> {
    if d.issuer != expected_issuer {
        return Err("OIDC discovery issuer mismatch".into());
    }
    let mut endpoints = vec![
        ("authorization_endpoint", d.authorization_endpoint.as_str()),
        ("token_endpoint", d.token_endpoint.as_str()),
        ("jwks_uri", d.jwks_uri.as_str()),
    ];
    if let Some(endpoint) = d.userinfo_endpoint.as_deref() {
        endpoints.push(("userinfo_endpoint", endpoint));
    }
    for (name, endpoint) in endpoints {
        if endpoint.is_empty() || !url_is_secure(endpoint) || endpoint.contains('#') {
            return Err(format!("OIDC discovery {name} must be a secure URL"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenAuth {
    Basic,
    Post,
}

/// Select `client_secret_basic/client_secret_post` from
/// `token_endpoint_auth_methods_supported` (`OpenID` Connect Discovery 1.0 §3,
/// RFC 6749 §2.3.1/§3.2.1).
fn token_auth_method(d: &Discovery) -> Result<TokenAuth, String> {
    match &d.token_endpoint_auth_methods_supported {
        None => Ok(TokenAuth::Basic),
        Some(methods) if methods.iter().any(|m| m == "client_secret_basic") => Ok(TokenAuth::Basic),
        Some(methods) if methods.iter().any(|m| m == "client_secret_post") => Ok(TokenAuth::Post),
        Some(_) => Err("OIDC provider does not support client_secret_basic or client_secret_post".into()),
    }
}

fn sanitize_username(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("OIDC username is empty".into());
    }
    if s.len() > MAX_USERNAME_LEN {
        return Err("OIDC username too long".into());
    }
    if s.chars().any(char::is_control) {
        return Err("OIDC username contains control characters".into());
    }
    Ok(s.to_string())
}

impl OidcClient {
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn new(cfg: OidcConfig) -> Result<Self, String> {
        if cfg.issuer.trim().is_empty() || cfg.client_id.is_empty() || cfg.client_secret.is_empty() || cfg.redirect_uri.is_empty() {
            return Err("OIDC issuer, client_id, client_secret and redirect_uri are required".into());
        }
        if !url_is_secure(&cfg.issuer) {
            return Err("OIDC issuer must use https (except localhost)".into());
        }
        if cfg.issuer.contains('?') || cfg.issuer.contains('#') {
            return Err("OIDC issuer must not contain a query or fragment".into());
        }
        if !url_is_secure(&cfg.redirect_uri) {
            return Err("OIDC redirect_uri must use https (except localhost)".into());
        }
        if cfg.redirect_uri.contains('#') {
            return Err("OIDC redirect_uri must not contain a fragment".into());
        }
        let http = HttpClient::new(cfg.ca_file.as_deref())?;
        Ok(Self { cfg, http, discovery: Mutex::new(None), discovery_fetch: tokio::sync::Mutex::new(()) })
    }

    async fn discovery(&self) -> Result<std::sync::Arc<Discovery>, String> {
        if let Some(d) = self.discovery.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone() {
            return Ok(d);
        }
        let _guard = self.discovery_fetch.lock().await;
        if let Some(d) = self.discovery.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone() {
            return Ok(d);
        }
        let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer.trim_end_matches('/'));
        let (status, body) = self.http.request("GET", &url, &[], None).await?;
        if status != 200 { return Err(format!("OIDC discovery HTTP {status}")); }
        let d: Discovery = serde_json::from_str(&body).map_err(|e| format!("OIDC discovery JSON: {e}"))?;
        validate_discovery(&d, &self.cfg.issuer)?;
        let d = std::sync::Arc::new(d);
        *self.discovery.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(d.clone());
        Ok(d)
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    /// Build the authorization-code request URL (`OpenID` Connect Core 1.0
    /// §3.1.2.1, RFC 6749 §4.1.1, RFC 7636 §4.3): `response_type=code`,
    /// `client_id`, `redirect_uri`, scope, state, nonce, S256 `code_challenge`.
    pub async fn authorization_url(&self, state: &str, nonce: &str, code_challenge: &str) -> Result<String, String> {
        let d = self.discovery().await?;
        let sep = if d.authorization_endpoint.contains('?') { '&' } else { '?' };
        Ok(format!(
            "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            d.authorization_endpoint,
            url_encode(&self.cfg.client_id),
            url_encode(&self.cfg.redirect_uri),
            url_encode("openid profile email"),
            url_encode(state),
            url_encode(nonce),
            url_encode(code_challenge),
        ))
    }

    async fn fetch_jwks(&self, jwks_uri: &str) -> Result<Jwks, String> {
        let (status, body) = self.http.request("GET", jwks_uri, &[], None).await?;
        if status != 200 { return Err(format!("OIDC JWKS HTTP {status}")); }
        let jwks: Jwks = serde_json::from_str(&body).map_err(|e| format!("OIDC JWKS JSON: {e}"))?;
        if jwks.keys.is_empty() {
            return Err("OIDC JWKS has no keys".into());
        }
        Ok(jwks)
    }

    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    /// Exchange an authorization code for tokens and validate the result
    /// (`OpenID` Connect Core 1.0 §3.1.3/§3.1.3.1-§3.1.3.7/§5.3.1-§5.3.4,
    /// RFC 6749 §4.1.3/§4.1.4, RFC 7636 §4.5/§4.6).
    pub async fn exchange(&self, code: &str, expected_nonce: &str, code_verifier: &str) -> Result<OidcIdentity, String> {
        let d = self.discovery().await?;
        let auth_method = token_auth_method(&d)?;
        let mut headers = vec![
            ("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        let form = match auth_method {
            TokenAuth::Basic => {
                headers.push((
                    "Authorization".to_string(),
                    basic_auth_header(&self.cfg.client_id, &self.cfg.client_secret),
                ));
                format!(
                    "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
                    form_encode(code),
                    form_encode(&self.cfg.redirect_uri),
                    form_encode(code_verifier),
                )
            }
            TokenAuth::Post => format!(
                "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}&code_verifier={}",
                form_encode(code),
                form_encode(&self.cfg.redirect_uri),
                form_encode(&self.cfg.client_id),
                form_encode(&self.cfg.client_secret),
                form_encode(code_verifier),
            ),
        };
        let (status, body) = self.http.request("POST", &d.token_endpoint, &headers, Some(form.as_bytes())).await?;
        if status != 200 { return Err(format!("OIDC token HTTP {status}")); }
        let tok: TokenResponse = serde_json::from_str(&body).map_err(|e| format!("OIDC token JSON: {e}"))?;
        if tok.access_token.is_empty() || tok.id_token.is_empty() {
            return Err("OIDC token response missing access_token or id_token".into());
        }
        if !valid_bearer_token(&tok.access_token) {
            return Err("OIDC access_token has invalid characters".into());
        }
        let token_type = tok.token_type.as_deref().ok_or("OIDC token response missing token_type")?;
        if !token_type.eq_ignore_ascii_case("bearer") {
            return Err(format!("OIDC token_type '{token_type}' is not Bearer"));
        }
        let jwks = self.fetch_jwks(&d.jwks_uri).await?;
        let id_claims = verify_id_token(
            &tok.id_token,
            &self.cfg,
            &jwks,
            expected_nonce,
            &tok.access_token,
        )?;
        let user_claims: Claims = if let Some(endpoint) = &d.userinfo_endpoint {
            let auth = vec![("Authorization".to_string(), format!("Bearer {}", tok.access_token))];
            let (status, body) = self.http.request("GET", endpoint, &auth, None).await?;
            if status != 200 { return Err(format!("OIDC userinfo HTTP {status}")); }
            let claims: Claims = serde_json::from_str(&body).map_err(|e| format!("OIDC userinfo JSON: {e}"))?;
            let id_sub = id_claims.sub.as_deref().ok_or("OIDC id_token missing sub")?;
            if claims.sub.as_deref() != Some(id_sub) {
                return Err("OIDC userinfo sub does not match id_token".into());
            }
            claims
        } else {
            Claims::default()
        };
        let username = [
            user_claims.preferred_username.as_deref(),
            id_claims.preferred_username.as_deref(),
            user_claims.email.as_deref(),
            id_claims.email.as_deref(),
            user_claims.name.as_deref(),
            id_claims.name.as_deref(),
            id_claims.sub.as_deref(),
        ]
        .into_iter()
        .flatten()
        .find_map(|s| sanitize_username(s).ok())
        .ok_or("OIDC userinfo has no usable username/subject")?;
        let role = std::cmp::max(
            parse_role(&id_claims, self.cfg.role_claim.as_deref()),
            parse_role(&user_claims, self.cfg.role_claim.as_deref()),
        );
        Ok(OidcIdentity { username, role })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, RsaKeyPair};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const RSA_TEST_PKCS8_B64: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCmd/YHKZPiUpKnFW+4Bq/rYYmI/nJ+gsPxCJaV4KxYCdZu9KzI/ZNX4VpUjEzxl0hUQFJ2WSiRVSCA2Yipqh2HVJJJuRp/cT97Zkt1Fa1n4cr+qMg6+fnId5c2Ci2NXOLDAd/MQ64GKdEFf4qcFKBuv1IriFFFUtOHHWuY4IMWl56EGg4pOog7sPBHotmxQv/aqG3h3RiPrYWQMFZqTW13SjM6CAg2Yzlw5ZChs0DTZPPMS4yVCVw0P/QTnqplGgA6JywehmnXGbe+ADpQ39xkbsaknbUEIxYTEiS5lI52XDb6XJKyYBgd/ggW4LtWZGVuFR8UeBeH3ZWJkmhI1g7BAgMBAAECggEATtuV/xeZmAVgtmjHtwfn7xuR4QUULMz6UCSu3QoE6mGipIYgkcfZtDArL9EUo/9zwoGD7s9Wkd4fGxqxjBnrig+siuL2Y/e8SFMRnMHrlsHV/SPsUk/XnTjVt0JECOq++vzYzPUkq4PEohOkkEKPK1dTcA7P3QSa8q8jqNR2FM1ypPJiK0yCddmpQfhPr5pE3x0tzWOHTsRXTkz/MlcSn4AxrpTaPVrqDmx1qhK/IvmpBsjGD2IdYRorhpDAmmCXkua+fhGvwOpJWKOsb7LbZ9Yz+7lKKipKKQfrYxY5WZoCrW4QiO9w6IgsQKOGrhuSAw7GOpHTwjzGX9+UjMxntwKBgQDlAy9/XjSWThsqe+0LL/mgyIh0eKI1aykrTDqtA6i5H8FaSfvAk3At2CAYSJlj/HBbbKuZJf8T4usy9GNJtKJaW76+SzhR3DrxMFTpH/hZmPKlS/OfNcpr3ey03VCfRsuCggWHOPVRXsRW+lNlRptuZJs5uG0lDLXeVgxm69K25wKBgQC6FfY2ZiLzwoPwmoOjDsmlUKMaK/SnoQznth5LMTL2ztJ4UDhny0d0sFJbExoPD1OWszc8ml38LlKLHPZGb+7QmXLNpSBOKMI3ucfjh29e2m4G6ywZpRinJU0MDzqGtO/EJ4YCjmhKnuik4VTYNv4Ukq/EwI5zeer/69IxzAdgFwKBgQCJxSrT0taL/Zz2J+toqYnhIgKFHvVmcXso4wkBgIwGIoZtTMi5B3ma+sQEF9i/f+QP/AYXcfZL/l1EICWC97ob5cmQLSxKgtSquEq8nFEJhaujqVd8Vh3aWn3GKMYRq8NOVe4BdVCPjRVMxfdZm+pxtPB0/vAaM9VNVjLLz97JzQKBgDNRvzc9b8I+ENkYI9miSGY5GOIs4Sohtkdo6G3gQafjXhQkO4oUe75oqi3H1NX2ah0Ti9ZA1E6qD8Wh1SGT2Q7aYtjoA0LK5tUrfT74qPRF1TY/QUhJScU++kKrKH7iA4XbSJAH6ic6L/rY0edXMzdFRQhD+oVKSE8QIEXveNE9AoGAFXsAFSwM018PRjKRjIgcZ1YbK+182Dpw4a85JetWa4jvvBje8KaI4JNcCbDPRsLYKqDjVsqqmOOjhw0wWr3HaWUcHrTdjVTlgnsf/zPjEbax9AKakz0UoeshjXCnxWpsP6JUrvLTCXoDwk18Ju9SMiQRP/pwxJe+w6zW86kV3zQ=";

    fn test_cfg() -> OidcConfig {
        OidcConfig {
            issuer: "https://issuer.example".into(),
            client_id: "wavetail-ui".into(),
            client_secret: "secret".into(),
            redirect_uri: "https://ui.example/v1/ui/oidc/callback".into(),
            ca_file: None,
            role_claim: None,
            trusted_audiences: Vec::new(),
        }
    }

    fn rsa_test_keypair() -> RsaKeyPair {
        let der_b64 = RSA_TEST_PKCS8_B64.trim_end_matches('=').replace('+', "-").replace('/', "_");
        let der = b64url_decode(&der_b64).unwrap();
        RsaKeyPair::from_pkcs8(&der).unwrap()
    }

    fn claims_json(nonce: &str, alg: &str, access_token: &str) -> Value {
        let now = now_secs();
        let mut obj = serde_json::json!({
            "iss": "https://issuer.example",
            "sub": "user-123",
            "aud": "wavetail-ui",
            "exp": now + 600,
            "iat": now - 10,
            "nonce": nonce,
            "preferred_username": "alice",
            "wavetail_role": "redacted-viewer+basic-operations",
        });
        if alg != "ES256" && alg != "ES384" {
            obj["at_hash"] = Value::String(at_hash_for(alg, access_token).unwrap());
        }
        obj
    }

    fn sign_rsa(kp: &RsaKeyPair, header: &Value, payload: &Value) -> String {
        let h = b64url_encode(serde_json::to_string(header).unwrap().as_bytes());
        let p = b64url_encode(serde_json::to_string(payload).unwrap().as_bytes());
        let input = format!("{h}.{p}");
        let mut sig = vec![0u8; kp.public().modulus_len()];
        let rng = SystemRandom::new();
        kp.sign(&signature::RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut sig).unwrap();
        format!("{input}.{}", b64url_encode(&sig))
    }

    fn rsa_jwk(kp: &RsaKeyPair, kid: &str) -> Jwk {
        let comps: signature::RsaPublicKeyComponents<Vec<u8>> = kp.public().into();
        Jwk {
            kty: "RSA".into(),
            kid: Some(kid.into()),
            alg: Some("RS256".into()),
            use_: Some("sig".into()),
            key_ops: None,
            n: Some(b64url_encode(&comps.n)),
            e: Some(b64url_encode(&comps.e)),
            crv: None, x: None, y: None,
        }
    }

    fn rsa_jwk_json(kp: &RsaKeyPair, kid: &str) -> Value {
        let comps: signature::RsaPublicKeyComponents<Vec<u8>> = kp.public().into();
        serde_json::json!({
            "kty": "RSA",
            "kid": kid,
            "alg": "RS256",
            "use": "sig",
            "n": b64url_encode(&comps.n),
            "e": b64url_encode(&comps.e),
        })
    }

    #[test]
    fn role_mapping_uses_configured_claim_and_defaults_to_viewer() {
        let admin = Claims { wavetail_role: Some("admin".into()), ..Default::default() };
        assert_eq!(parse_role(&admin, None), Role::Admin);
        let full = Claims { wavetail_role: Some("full-viewer".into()), ..Default::default() };
        assert_eq!(parse_role(&full, None), Role::FullViewer);
        let op = Claims { wavetail_role: Some("operator".into()), ..Default::default() };
        assert_eq!(parse_role(&op, None), Role::RedactedBasicOps);
        let none = Claims { email: Some("x@example.com".into()), ..Default::default() };
        assert_eq!(parse_role(&none, None), Role::RedactedViewer);
        // Arbitrary groups/roles claims do not grant privileges unless selected.
        let groups = Claims { groups: Some(vec!["/admin".into()]), ..Default::default() };
        assert_eq!(parse_role(&groups, None), Role::RedactedViewer);
        assert_eq!(parse_role(&groups, Some("groups")), Role::Admin);
        let roles = Claims { roles: Some(vec!["admin".into()]), ..Default::default() };
        assert_eq!(parse_role(&roles, None), Role::RedactedViewer);
        assert_eq!(parse_role(&roles, Some("roles")), Role::Admin);
        let custom = Claims {
            extra: HashMap::from([("wavetail_roles".to_string(), Value::String("admin".into()))]),
            ..Default::default()
        };
        assert_eq!(parse_role(&custom, Some("wavetail_roles")), Role::Admin);
        let email = Claims { email: Some("admin".into()), ..Default::default() };
        assert_eq!(parse_role(&email, Some("email")), Role::Admin);
    }

    #[test]
    fn form_encoding_basic_auth_pkce_and_bearer_token_validation() {
        assert_eq!(form_encode("a b+c/d=e%f"), "a+b%2Bc%2Fd%3De%25f");
        let header = basic_auth_header("id with space", "s:e+c/r=e%t");
        let expected = format!("Basic {}", b64_standard_encode(b"id+with+space:s%3Ae%2Bc%2Fr%3De%25t"));
        assert_eq!(header, expected);
        assert_eq!(
            pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert!(valid_bearer_token("access-1"));
        assert!(valid_bearer_token("a.b_c-d~e+/f=="));
        assert!(valid_bearer_token("opaque%:*'()"));
        assert!(!valid_bearer_token(""));
        assert!(!valid_bearer_token("abc\r\nX-Evil: 1"));
        assert!(!valid_bearer_token("has space"));
        let mut cfg = test_cfg();
        cfg.redirect_uri = "https://ui.example/cb#frag".into();
        let err = OidcClient::new(cfg).err().unwrap();
        assert!(err.contains("fragment"), "{err}");
    }

    #[test]
    fn url_encoding_escapes_redirects_and_states() {
        assert_eq!(url_encode("https://a/b?x=1"), "https%3A%2F%2Fa%2Fb%3Fx%3D1");
        assert_eq!(url_encode("safe-._~"), "safe-._~");
    }

    #[test]
    fn base64url_roundtrip_and_strict_padding_bits() {
        for v in [b"".as_slice(), b"a", b"ab", b"abc", b"\xff\x00\x7f"] {
            let enc = b64url_encode(v);
            assert_eq!(b64url_decode(&enc).unwrap(), v);
        }
        assert_eq!(b64url_decode("AA").unwrap(), vec![0]);
        assert!(b64url_decode("A").is_err());
        assert!(b64url_decode("AB").is_err());
        assert!(b64url_decode("AA==").is_err());
        assert!(b64url_decode("A=").is_err());
        assert_eq!(b64_standard_encode(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn rsa_id_token_validation_checks_signature_and_claims() {
        let kp = rsa_test_keypair();
        let jwk = rsa_jwk(&kp, "k1");
        let jwks = Jwks { keys: vec![jwk] };
        let cfg = test_cfg();
        let header = serde_json::json!({"alg":"RS256","kid":"k1","typ":"JWT"});
        let payload = claims_json("nonce-1", "RS256", "access-1");
        let token = sign_rsa(&kp, &header, &payload);
        let claims = verify_id_token(&token, &cfg, &jwks, "nonce-1", "access-1").unwrap();
        assert_eq!(claims.sub.as_deref(), Some("user-123"));
        assert_eq!(parse_role(&claims, None), Role::RedactedBasicOps);
        assert!(verify_id_token(&token, &cfg, &jwks, "wrong", "access-1").is_err());

        let mut wrong_aud = payload.clone();
        wrong_aud["aud"] = Value::String("other".into());
        assert!(verify_id_token(&sign_rsa(&kp, &header, &wrong_aud), &cfg, &jwks, "nonce-1", "access-1").is_err());
        let mut wrong_iss = payload.clone();
        wrong_iss["iss"] = Value::String("https://evil.example".into());
        assert!(verify_id_token(&sign_rsa(&kp, &header, &wrong_iss), &cfg, &jwks, "nonce-1", "access-1").is_err());
        let mut expired = payload.clone();
        expired["exp"] = Value::Number((now_secs() - 600).into());
        assert!(verify_id_token(&sign_rsa(&kp, &header, &expired), &cfg, &jwks, "nonce-1", "access-1").is_err());
        let mut missing_iat = payload.clone();
        missing_iat.as_object_mut().unwrap().remove("iat");
        assert!(verify_id_token(&sign_rsa(&kp, &header, &missing_iat), &cfg, &jwks, "nonce-1", "access-1").is_err());
        let mut future_iat = payload.clone();
        future_iat["iat"] = Value::Number((now_secs() + 600).into());
        assert!(verify_id_token(&sign_rsa(&kp, &header, &future_iat), &cfg, &jwks, "nonce-1", "access-1").is_err());
        let mut old_iat = payload.clone();
        old_iat["iat"] = Value::Number((now_secs() - 7200).into());
        assert!(verify_id_token(&sign_rsa(&kp, &header, &old_iat), &cfg, &jwks, "nonce-1", "access-1").is_err());
        let mut future_nbf = payload.clone();
        future_nbf["nbf"] = Value::Number((now_secs() + 600).into());
        assert!(verify_id_token(&sign_rsa(&kp, &header, &future_nbf), &cfg, &jwks, "nonce-1", "access-1").is_err());
        let mut missing_sub = payload.clone();
        missing_sub.as_object_mut().unwrap().remove("sub");
        assert!(verify_id_token(&sign_rsa(&kp, &header, &missing_sub), &cfg, &jwks, "nonce-1", "access-1").is_err());
        let mut bad_hash = payload.clone();
        bad_hash["at_hash"] = Value::String("bogus".into());
        assert!(verify_id_token(&sign_rsa(&kp, &header, &bad_hash), &cfg, &jwks, "nonce-1", "access-1").is_err());

        let mut multi_aud = payload.clone();
        multi_aud["aud"] = serde_json::json!(["wavetail-ui", "other"]);
        assert!(verify_id_token(&sign_rsa(&kp, &header, &multi_aud), &cfg, &jwks, "nonce-1", "access-1").is_err());
        let mut trusted_cfg = cfg.clone();
        trusted_cfg.trusted_audiences = vec!["other".into()];
        assert!(verify_id_token(&sign_rsa(&kp, &header, &multi_aud), &trusted_cfg, &jwks, "nonce-1", "access-1").is_ok());
        let mut multi_aud_azp = multi_aud.clone();
        multi_aud_azp["azp"] = Value::String("wavetail-ui".into());
        assert!(verify_id_token(&sign_rsa(&kp, &header, &multi_aud_azp), &trusted_cfg, &jwks, "nonce-1", "access-1").is_ok());
        let mut multi_aud_same = payload.clone();
        multi_aud_same["aud"] = serde_json::json!(["wavetail-ui", "wavetail-ui"]);
        assert!(verify_id_token(&sign_rsa(&kp, &header, &multi_aud_same), &cfg, &jwks, "nonce-1", "access-1").is_ok());
        multi_aud_same["azp"] = Value::String("wavetail-ui".into());
        assert!(verify_id_token(&sign_rsa(&kp, &header, &multi_aud_same), &cfg, &jwks, "nonce-1", "access-1").is_ok());
        let mut wrong_azp = multi_aud_same.clone();
        wrong_azp["azp"] = Value::String("other".into());
        assert!(verify_id_token(&sign_rsa(&kp, &header, &wrong_azp), &cfg, &jwks, "nonce-1", "access-1").is_err());

        let none_header = serde_json::json!({"alg":"none"});
        let h = b64url_encode(serde_json::to_string(&none_header).unwrap().as_bytes());
        let p = b64url_encode(serde_json::to_string(&payload).unwrap().as_bytes());
        assert!(verify_id_token(&format!("{h}.{p}."), &cfg, &jwks, "nonce-1", "access-1").is_err());

        let at_header = serde_json::json!({"alg":"RS256","kid":"k1","typ":"at+jwt"});
        assert!(verify_id_token(&sign_rsa(&kp, &at_header, &payload), &cfg, &jwks, "nonce-1", "access-1").is_err());
        let crit_header = serde_json::json!({"alg":"RS256","kid":"k1","crit":["exp"]});
        assert!(verify_id_token(&sign_rsa(&kp, &crit_header, &payload), &cfg, &jwks, "nonce-1", "access-1").is_err());
        let b64_header = serde_json::json!({"alg":"RS256","kid":"k1","b64":false});
        assert!(verify_id_token(&sign_rsa(&kp, &b64_header, &payload), &cfg, &jwks, "nonce-1", "access-1").is_err());

        let tampered = format!("{}.x", token.split_once('.').unwrap().0);
        assert!(verify_id_token(&tampered, &cfg, &jwks, "nonce-1", "access-1").is_err());

        let mut wrong_use = rsa_jwk(&kp, "k1");
        wrong_use.use_ = Some("enc".into());
        let bad_jwks = Jwks { keys: vec![wrong_use] };
        assert!(verify_id_token(&token, &cfg, &bad_jwks, "nonce-1", "access-1").is_err());
        let mut wrong_ops = rsa_jwk(&kp, "k1");
        wrong_ops.key_ops = Some(vec!["sign".into()]);
        let bad_jwks = Jwks { keys: vec![wrong_ops] };
        assert!(verify_id_token(&token, &cfg, &bad_jwks, "nonce-1", "access-1").is_err());
        let mut bad_n = rsa_jwk(&kp, "k1");
        bad_n.n = Some("!!!not-base64!!!".into());
        let bad_jwks = Jwks { keys: vec![bad_n] };
        assert!(verify_id_token(&token, &cfg, &bad_jwks, "nonce-1", "access-1").is_err());
    }

    #[test]
    fn ecdsa_id_token_validation() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        ).unwrap();
        let pubkey = kp.public_key().as_ref();
        assert_eq!(pubkey[0], 0x04);
        let jwk = Jwk {
            kty: "EC".into(),
            kid: Some("e1".into()),
            alg: Some("ES256".into()),
            use_: Some("sig".into()),
            key_ops: None,
            n: None, e: None,
            crv: Some("P-256".into()),
            x: Some(b64url_encode(&pubkey[1..33])),
            y: Some(b64url_encode(&pubkey[33..65])),
        };
        let jwks = Jwks { keys: vec![jwk] };
        let header = serde_json::json!({"alg":"ES256","kid":"e1"});
        let payload = claims_json("nonce-e", "ES256", "access-e");
        let h = b64url_encode(serde_json::to_string(&header).unwrap().as_bytes());
        let p = b64url_encode(serde_json::to_string(&payload).unwrap().as_bytes());
        let input = format!("{h}.{p}");
        let sig = kp.sign(&rng, input.as_bytes()).unwrap();
        let token = format!("{input}.{}", b64url_encode(sig.as_ref()));
        let cfg = test_cfg();
        assert!(verify_id_token(&token, &cfg, &jwks, "nonce-e", "access-e").is_ok());
        assert!(verify_id_token(&token, &cfg, &jwks, "wrong", "access-e").is_err());
    }

    fn serve_listener<F>(listener: TcpListener, handler: F) -> tokio::task::JoinHandle<()>
    where
        F: Fn(&str, &str, &HashMap<String, String>, &str) -> (u16, String) + Send + Sync + 'static,
    {
        let handler: Arc<F> = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { break; };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let _ = handle_mock_conn(stream, handler).await;
                });
            }
        })
    }

    async fn handle_mock_conn<F>(mut stream: TcpStream, handler: Arc<F>) -> Result<(), String>
    where
        F: Fn(&str, &str, &HashMap<String, String>, &str) -> (u16, String) + Send + Sync,
    {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > 64 * 1024 {
                return Err("mock header too large".into());
            }
            let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("mock eof".into());
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = header_text.split("\r\n");
        let first = lines.next().ok_or("mock missing request line")?;
        let mut parts = first.split_whitespace();
        let method = parts.next().ok_or("mock missing method")?.to_string();
        let path = parts.next().ok_or("mock missing path")?.to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let content_length = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = buf[header_end + 4..].to_vec();
        while body.len() < content_length {
            let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_length);
        let body_text = String::from_utf8_lossy(&body).to_string();
        let (status, response_body) = handler(&method, &path, &headers, &body_text);
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            404 => "Not Found",
            405 => "Method Not Allowed",
            _ => "Error",
        };
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
            response_body.len()
        );
        stream.write_all(response.as_bytes()).await.map_err(|e| e.to_string())?;
        let _ = stream.shutdown().await;
        Ok(())
    }

    fn mock_cfg(base: &str) -> OidcConfig {
        OidcConfig {
            issuer: base.to_string(),
            client_id: "wavetail-ui".into(),
            client_secret: "secret".into(),
            redirect_uri: format!("{base}/v1/ui/oidc/callback"),
            ca_file: None,
            role_claim: None,
            trusted_audiences: Vec::new(),
        }
    }

    #[tokio::test]
    async fn oidc_exchange_validates_tokens_and_binds_userinfo_subject() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let kp = rsa_test_keypair();
        let header = serde_json::json!({"alg":"RS256","kid":"k1","typ":"JWT"});
        let mut payload = claims_json("nonce-1", "RS256", "access-1");
        payload["iss"] = Value::String(base.clone());
        let token = sign_rsa(&kp, &header, &payload);
        let jwks = serde_json::json!({"keys": [rsa_jwk_json(&kp, "k1")]}).to_string();
        let base_c = base.clone();
        let token_c = token.clone();
        let jwks_c = jwks.clone();
        let handle = serve_listener(listener, move |method, path, headers, body| {
            match path {
                "/.well-known/openid-configuration" => (
                    200,
                    serde_json::json!({
                        "issuer": base_c,
                        "authorization_endpoint": format!("{base_c}/authorize"),
                        "token_endpoint": format!("{base_c}/token"),
                        "userinfo_endpoint": format!("{base_c}/userinfo"),
                        "jwks_uri": format!("{base_c}/jwks"),
                        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                    }).to_string(),
                ),
                "/token" => {
                    if method != "POST" {
                        return (405, "{}".into());
                    }
                    let expected = format!("Basic {}", b64_standard_encode(b"wavetail-ui:secret"));
                    if headers.get("authorization") != Some(&expected) {
                        return (401, "{}".into());
                    }
                    if !body.contains("code=code-1") || !body.contains("code_verifier=verifier-1") || body.contains("client_secret") {
                        return (400, "{}".into());
                    }
                    (200, serde_json::json!({
                        "access_token": "access-1",
                        "id_token": token_c,
                        "token_type": "Bearer",
                    }).to_string())
                }
                "/jwks" => (200, jwks_c.clone()),
                "/userinfo" => {
                    if headers.get("authorization").map(String::as_str) != Some("Bearer access-1") {
                        return (401, "{}".into());
                    }
                    (200, serde_json::json!({
                        "sub": "user-123",
                        "preferred_username": "alice",
                        "wavetail_role": "operator",
                    }).to_string())
                }
                _ => (404, "{}".into()),
            }
        });
        let client = OidcClient::new(mock_cfg(&base)).unwrap();
        let identity = client.exchange("code-1", "nonce-1", "verifier-1").await.unwrap();
        assert_eq!(identity.username, "alice");
        assert_eq!(identity.role, Role::RedactedBasicOps);
        assert!(client.exchange("code-1", "wrong-nonce", "verifier-1").await.is_err());
        handle.abort();
    }

    #[tokio::test]
    async fn oidc_exchange_supports_client_secret_post_and_rejects_bad_discovery_or_userinfo() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let kp = rsa_test_keypair();
        let header = serde_json::json!({"alg":"RS256","kid":"k1"});
        let mut payload = claims_json("nonce-2", "RS256", "access-2");
        payload["iss"] = Value::String(base.clone());
        let token = sign_rsa(&kp, &header, &payload);
        let jwks = serde_json::json!({"keys": [rsa_jwk_json(&kp, "k1")]}).to_string();
        let base_c = base.clone();
        let token_c = token.clone();
        let jwks_c = jwks.clone();
        let handle = serve_listener(listener, move |_method, path, _headers, body| {
            match path {
                "/.well-known/openid-configuration" => (
                    200,
                    serde_json::json!({
                        "issuer": base_c,
                        "authorization_endpoint": format!("{base_c}/authorize"),
                        "token_endpoint": format!("{base_c}/token"),
                        "userinfo_endpoint": format!("{base_c}/userinfo"),
                        "jwks_uri": format!("{base_c}/jwks"),
                        "token_endpoint_auth_methods_supported": ["client_secret_post"],
                    }).to_string(),
                ),
                "/token" => {
                    if !body.contains("client_id=wavetail-ui") || !body.contains("client_secret=secret") || !body.contains("code_verifier=verifier-2") {
                        return (400, "{}".into());
                    }
                    (200, serde_json::json!({
                        "access_token": "access-2",
                        "id_token": token_c,
                        "token_type": "Bearer",
                    }).to_string())
                }
                "/jwks" => (200, jwks_c.clone()),
                "/userinfo" => (200, serde_json::json!({"sub": "user-123"}).to_string()),
                _ => (404, "{}".into()),
            }
        });
        let client = OidcClient::new(mock_cfg(&base)).unwrap();
        let identity = client.exchange("code-2", "nonce-2", "verifier-2").await.unwrap();
        assert_eq!(identity.username, "alice");
        assert_eq!(identity.role, Role::RedactedBasicOps);
        handle.abort();

        // Discovery issuer mismatch.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let base_c = base.clone();
        let handle = serve_listener(listener, move |_method, _path, _headers, _body| {
            (200, serde_json::json!({
                "issuer": "http://127.0.0.1:1",
                "authorization_endpoint": format!("{base_c}/authorize"),
                "token_endpoint": format!("{base_c}/token"),
                "userinfo_endpoint": format!("{base_c}/userinfo"),
                "jwks_uri": format!("{base_c}/jwks"),
            }).to_string())
        });
        let client = OidcClient::new(mock_cfg(&base)).unwrap();
        let err = client.exchange("code", "nonce", "verifier").await.unwrap_err();
        assert!(err.contains("issuer mismatch"), "{err}");
        handle.abort();

        // Userinfo subject differs from the ID token subject.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let kp = rsa_test_keypair();
        let header = serde_json::json!({"alg":"RS256","kid":"k1"});
        let mut payload = claims_json("nonce-3", "RS256", "access-3");
        payload["iss"] = Value::String(base.clone());
        let token = sign_rsa(&kp, &header, &payload);
        let jwks = serde_json::json!({"keys": [rsa_jwk_json(&kp, "k1")]}).to_string();
        let base_c = base.clone();
        let token_c = token.clone();
        let jwks_c = jwks.clone();
        let handle = serve_listener(listener, move |_method, path, _headers, _body| {
            match path {
                "/.well-known/openid-configuration" => (
                    200,
                    serde_json::json!({
                        "issuer": base_c,
                        "authorization_endpoint": format!("{base_c}/authorize"),
                        "token_endpoint": format!("{base_c}/token"),
                        "userinfo_endpoint": format!("{base_c}/userinfo"),
                        "jwks_uri": format!("{base_c}/jwks"),
                    }).to_string(),
                ),
                "/token" => (200, serde_json::json!({
                    "access_token": "access-3",
                    "id_token": token_c,
                    "token_type": "Bearer",
                }).to_string()),
                "/jwks" => (200, jwks_c.clone()),
                "/userinfo" => (200, serde_json::json!({"sub": "someone-else"}).to_string()),
                _ => (404, "{}".into()),
            }
        });
        let client = OidcClient::new(mock_cfg(&base)).unwrap();
        let err = client.exchange("code-3", "nonce-3", "verifier-3").await.unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        handle.abort();
    }

    #[tokio::test]
    async fn oidc_exchange_requires_token_type_and_handles_missing_userinfo_endpoint() {
        // Missing token_type must be rejected.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let base_c = base.clone();
        let handle = serve_listener(listener, move |_method, path, _headers, _body| {
            match path {
                "/.well-known/openid-configuration" => (
                    200,
                    serde_json::json!({
                        "issuer": base_c,
                        "authorization_endpoint": format!("{base_c}/authorize"),
                        "token_endpoint": format!("{base_c}/token"),
                        "jwks_uri": format!("{base_c}/jwks"),
                    }).to_string(),
                ),
                "/token" => (200, serde_json::json!({
                    "access_token": "access-4",
                    "id_token": "not-used",
                }).to_string()),
                _ => (404, "{}".into()),
            }
        });
        let client = OidcClient::new(mock_cfg(&base)).unwrap();
        let err = client.exchange("code-4", "nonce-4", "verifier-4").await.unwrap_err();
        assert!(err.contains("token_type"), "{err}");
        handle.abort();

        // Discovery without userinfo_endpoint falls back to ID token claims.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let kp = rsa_test_keypair();
        let header = serde_json::json!({"alg":"RS256","kid":"k1"});
        let mut payload = claims_json("nonce-5", "RS256", "access-5");
        payload["iss"] = Value::String(base.clone());
        let token = sign_rsa(&kp, &header, &payload);
        let jwks = serde_json::json!({"keys": [rsa_jwk_json(&kp, "k1")]}).to_string();
        let base_c = base.clone();
        let token_c = token.clone();
        let jwks_c = jwks.clone();
        let handle = serve_listener(listener, move |_method, path, _headers, _body| {
            match path {
                "/.well-known/openid-configuration" => (
                    200,
                    serde_json::json!({
                        "issuer": base_c,
                        "authorization_endpoint": format!("{base_c}/authorize"),
                        "token_endpoint": format!("{base_c}/token"),
                        "jwks_uri": format!("{base_c}/jwks"),
                    }).to_string(),
                ),
                "/token" => (200, serde_json::json!({
                    "access_token": "access-5",
                    "id_token": token_c,
                    "token_type": "Bearer",
                }).to_string()),
                "/jwks" => (200, jwks_c.clone()),
                _ => (404, "{}".into()),
            }
        });
        let client = OidcClient::new(mock_cfg(&base)).unwrap();
        let identity = client.exchange("code-5", "nonce-5", "verifier-5").await.unwrap();
        assert_eq!(identity.username, "alice");
        assert_eq!(identity.role, Role::RedactedBasicOps);
        handle.abort();
    }
}

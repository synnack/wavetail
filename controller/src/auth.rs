//! Web UI authentication primitives: local break-glass accounts with
//! Argon2id password hashes (legacy PBKDF2 hashes accepted for verification),
//! HMAC-signed stateless sessions, CSRF tokens and RBAC.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use ring::constant_time::verify_slices_are_equal;
use ring::hmac;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::num::NonZeroU32;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SESSION_COOKIE: &str = "wavetail_session";
pub const CSRF_COOKIE: &str = "wavetail_csrf";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    RedactedViewer,
    FullViewer,
    RedactedBasicOps,
    Admin,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::RedactedViewer => "redacted-viewer",
            Role::FullViewer => "full-viewer",
            Role::RedactedBasicOps => "redacted-viewer+basic-operations",
            Role::Admin => "admin",
        }
    }
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "redacted-viewer" => Ok(Role::RedactedViewer),
            "full-viewer" => Ok(Role::FullViewer),
            "redacted-viewer+basic-operations" => Ok(Role::RedactedBasicOps),
            "admin" => Ok(Role::Admin),
            other => Err(format!("unknown role '{other}'")),
        }
    }
    pub fn needs_redacted_config(&self) -> bool {
        matches!(self, Role::RedactedViewer | Role::RedactedBasicOps)
    }
    pub fn can_view_full_config(&self) -> bool {
        matches!(self, Role::FullViewer | Role::Admin)
    }
    pub fn can_basic_ops(&self) -> bool {
        matches!(self, Role::RedactedBasicOps | Role::Admin)
    }
    pub fn can_write(&self) -> bool {
        matches!(self, Role::Admin)
    }
    pub fn can_commit(&self) -> bool {
        matches!(self, Role::Admin)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct User {
    pub username: String,
    pub password_hash: String,
    pub role: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UsersFile {
    #[serde(default)]
    pub users: Vec<User>,
}

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub username: String,
    pub role: Role,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub username: String,
    pub role: Role,
    pub expires_ms: u64,
    pub csrf: String,
}

pub struct AuthState {
    /// Immutable snapshot replaced wholesale on config reload. The read lock
    /// only protects the Arc swap, never password hashing.
    users: RwLock<Arc<HashMap<String, User>>>,
    secret: Vec<u8>,
    pub session_ttl_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes { s.push_str(&format!("{:02x}", b)); }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 { return Err("odd hex length".into()); }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or("bad hex")?;
        let lo = (pair[1] as char).to_digit(16).ok_or("bad hex")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn valid_hex(s: &str) -> bool {
    !s.is_empty() && s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

const PBKDF2_ITERATIONS: u32 = 100_000;
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

/// Hash a password with Argon2id (PHC string format).
pub fn hash_password(password: &str) -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    rng.fill(&mut salt).map_err(|_| "rng failed")?;
    let salt = SaltString::encode_b64(&salt).map_err(|e| format!("salt: {e}"))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("password hash: {e}"))
}

fn verify_pbkdf2(password: &str, encoded: &str) -> bool {
    let parts: Vec<&str> = encoded.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2-sha256" { return false; }
    let Ok(iters) = parts[1].parse::<u32>() else { return false };
    if iters > MAX_PBKDF2_ITERATIONS { return false; }
    let Some(iters) = NonZeroU32::new(iters) else { return false };
    let Ok(salt) = hex_decode(parts[2]) else { return false };
    let Ok(expected) = hex_decode(parts[3]) else { return false };
    let mut got = vec![0u8; expected.len()];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, iters, &salt, password.as_bytes(), &mut got);
    verify_slices_are_equal(&got, &expected).is_ok()
}

/// Verify Argon2id (and legacy PBKDF2) password hashes.
pub fn verify_password(password: &str, encoded: &str) -> bool {
    if encoded.starts_with("$argon2") {
        let Ok(parsed) = PasswordHash::new(encoded) else { return false; };
        Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok()
    } else if encoded.starts_with("pbkdf2-sha256$") {
        verify_pbkdf2(password, encoded)
    } else {
        false
    }
}

/// Config validation helper: accept Argon2 PHC hashes and legacy PBKDF2.
pub fn valid_password_hash(encoded: &str) -> bool {
    if encoded.starts_with("$argon2") {
        PasswordHash::new(encoded).is_ok()
    } else if encoded.starts_with("pbkdf2-sha256$") {
        let parts: Vec<&str> = encoded.split('$').collect();
        if parts.len() != 4 || parts[0] != "pbkdf2-sha256" { return false; }
        let Ok(iters) = parts[1].parse::<u32>() else { return false };
        iters > 0
            && iters <= MAX_PBKDF2_ITERATIONS
            && valid_hex(parts[2])
            && valid_hex(parts[3])
    } else {
        false
    }
}

/// Verify a bearer API key. Plaintext keys are compared in constant time
/// without any KDF; legacy hashed API keys remain accepted.
/// Generate a fresh random API key token (128-bit hex). Returned to the
/// operator once by the CLI; stored plaintext in fleet.kdl by design.
pub fn generate_api_key() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "API key RNG failure".to_string())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn verify_api_key_secret(secret: &str, key: &crate::fleet::ApiKeyConfig) -> bool {
    if !key.key.is_empty() {
        verify_slices_are_equal(secret.as_bytes(), key.key.as_bytes()).is_ok()
    } else if let Some(h) = key.key_hash.as_deref().filter(|h| !h.is_empty()) {
        verify_password(secret, h)
    } else {
        false
    }
}

pub fn load_users_file(path: &std::path::Path) -> Result<Vec<User>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("users file {}: {e}", path.display()))?;
    let parsed: UsersFile = toml::from_str(&text).map_err(|e| format!("users file parse: {e}"))?;
    for u in &parsed.users {
        if u.username.trim().is_empty() || !u.username.chars().all(|c| c.is_ascii_alphanumeric() || "._@-".contains(c)) {
            return Err(format!("invalid username '{}'", u.username));
        }
        Role::parse(&u.role)?;
        if !valid_password_hash(&u.password_hash) {
            return Err(format!("user '{}': password_hash must be argon2id or legacy pbkdf2-sha256", u.username));
        }
    }
    Ok(parsed.users)
}

fn encode_session_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'~' | b'@') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn decode_session_component(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() { return None; }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

impl AuthState {
    pub fn new(users: Vec<User>, secret: Vec<u8>, session_ttl_ms: u64) -> Result<Self, String> {
        if secret.len() < 32 {
            return Err("session_secret must be at least 32 bytes".into());
        }
        let map = Self::build_user_map(users)?;
        Ok(Self { users: RwLock::new(Arc::new(map)), secret, session_ttl_ms })
    }

    fn build_user_map(users: Vec<User>) -> Result<HashMap<String, User>, String> {
        let mut map = HashMap::new();
        for u in users {
            if u.username.trim().is_empty() || !u.username.chars().all(|c| c.is_ascii_alphanumeric() || "._@-".contains(c)) {
                return Err(format!("invalid username '{}'", u.username));
            }
            Role::parse(&u.role)?;
            if !valid_password_hash(&u.password_hash) {
                return Err(format!("user '{}': password_hash must be argon2id or legacy pbkdf2-sha256", u.username));
            }
            if map.insert(u.username.clone(), u).is_some() {
                return Err("duplicate UI username".into());
            }
        }
        Ok(map)
    }

    pub fn replace_users(&self, users: Vec<User>) -> Result<(), String> {
        let map = Self::build_user_map(users)?;
        *self.users.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(map);
        Ok(())
    }

    pub fn users_from_fleet_text(text: &str) -> Result<Vec<User>, String> {
        let fleet = crate::fleet::parse_kdl(text).map_err(|e| format!("fleet parse: {e}"))?;
        Ok(fleet.ui_users.into_iter().map(|(username, u)| User {
            username,
            password_hash: u.password_hash,
            role: u.role,
            disabled: u.disabled,
        }).collect())
    }

    pub fn authenticate(&self, username: &str, password: &str) -> Option<AuthUser> {
        // Snapshot the immutable user map under a very short read lock, then
        // run the memory-hard KDF completely outside any lock.
        let users = self.users.read().unwrap_or_else(|e| e.into_inner()).clone();
        let user = users.get(username)?;
        if user.disabled { return None; }
        let hash = user.password_hash.clone();
        let role_s = user.role.clone();
        let username = user.username.clone();
        if !verify_password(password, &hash) { return None; }
        let role = Role::parse(&role_s).ok()?;
        Some(AuthUser { username, role })
    }

    fn sign(&self, data: &str) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.secret);
        let tag = hmac::sign(&key, data.as_bytes());
        hex_encode(tag.as_ref())
    }

    pub fn create_session(&self, user: &AuthUser) -> Result<Session, String> {
        let rng = SystemRandom::new();
        let mut nonce = [0u8; 16];
        rng.fill(&mut nonce).map_err(|_| "rng failed")?;
        let expires_ms = now_ms().saturating_add(self.session_ttl_ms);
        let csrf = hex_encode(&nonce);
        Ok(Session { username: user.username.clone(), role: user.role, expires_ms, csrf })
    }

    pub fn encode_session(&self, s: &Session) -> String {
        let payload = format!(
            "v1.{}.{}.{}.{}",
            encode_session_component(&s.username),
            s.role.as_str(),
            s.expires_ms,
            s.csrf,
        );
        let sig = self.sign(&payload);
        format!("{payload}.{sig}")
    }

    pub fn decode_session(&self, token: &str) -> Option<Session> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 6 || parts[0] != "v1" { return None; }
        let payload = parts[..5].join(".");
        let expected = self.sign(&payload);
        if verify_slices_are_equal(expected.as_bytes(), parts[5].as_bytes()).is_err() { return None; }
        let expires_ms: u64 = parts[3].parse().ok()?;
        if expires_ms <= now_ms() { return None; }
        let role = Role::parse(parts[2]).ok()?;
        let username = decode_session_component(parts[1])?;
        if username.is_empty() { return None; }
        Some(Session {
            username,
            role,
            expires_ms,
            csrf: parts[4].to_string(),
        })
    }

    pub fn csrf_ok(&self, session: &Session, header: Option<&str>) -> bool {
        let Some(h) = header else { return false; };
        !session.csrf.is_empty() && verify_slices_are_equal(session.csrf.as_bytes(), h.as_bytes()).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> AuthState {
        let hash = hash_password("correct horse").unwrap();
        let users = vec![
            User { username: "admin".into(), password_hash: hash, role: "admin".into(), disabled: false },
        ];
        AuthState::new(users, vec![7u8; 32], 60_000).unwrap()
    }

    #[test]
    fn password_hash_verifies_and_rejects_wrong_password() {
        let h = hash_password("secret").unwrap();
        assert!(h.starts_with("$argon2id$"), "{h}");
        assert!(verify_password("secret", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("secret", "plaintext"));
        assert!(valid_password_hash(&h));
        // Legacy PBKDF2 hashes remain verifiable.
        let salt = [7u8; 16];
        let mut out = [0u8; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(100_000).unwrap(),
            &salt,
            b"legacy",
            &mut out,
        );
        let legacy = format!("pbkdf2-sha256$100000${}${}", hex_encode(&salt), hex_encode(&out));
        assert!(verify_password("legacy", &legacy));
        assert!(!verify_password("wrong", &legacy));
        assert!(valid_password_hash(&legacy));
        // Non-ASCII input must not panic in hex decoding or validation.
        assert!(!verify_password("x", "pbkdf2-sha256$100000$aéa$aa"));
        assert!(!valid_password_hash("pbkdf2-sha256$100000$aéa$aa"));
        assert!(!valid_password_hash("pbkdf2-sha256$0$aa$bb"));
        assert!(!valid_password_hash("pbkdf2-sha256$999999999$aa$bb"));
        assert!(!valid_password_hash("pbkdf2-sha256$100000$zz$bb"));
        assert!(valid_password_hash("pbkdf2-sha256$100000$aa$bb"));
    }

    #[test]
    fn api_key_plaintext_and_legacy_hash_verify() {
        let plain = crate::fleet::ApiKeyConfig {
            key: "wfk-plain-token".into(),
            key_hash: None,
            role: "redacted-viewer".into(),
        };
        assert!(verify_api_key_secret("wfk-plain-token", &plain));
        assert!(!verify_api_key_secret("wrong", &plain));
        let h = hash_password("legacy-secret").unwrap();
        let legacy = crate::fleet::ApiKeyConfig {
            key: String::new(),
            key_hash: Some(h),
            role: "redacted-viewer".into(),
        };
        assert!(verify_api_key_secret("legacy-secret", &legacy));
        assert!(!verify_api_key_secret("wrong", &legacy));
    }

    #[test]
    fn session_is_signed_expiring_and_csrf_checked() {
        let auth = state();
        let user = auth.authenticate("admin", "correct horse").unwrap();
        assert_eq!(user.role, Role::Admin);
        assert!(auth.authenticate("admin", "bad").is_none());
        let s = auth.create_session(&user).unwrap();
        let token = auth.encode_session(&s);
        let decoded = auth.decode_session(&token).unwrap();
        assert_eq!(decoded.username, "admin");
        assert_eq!(decoded.role, Role::Admin);
        assert!(auth.csrf_ok(&decoded, Some(&decoded.csrf)));
        assert!(!auth.csrf_ok(&decoded, Some("wrong")));
        assert!(!auth.csrf_ok(&decoded, None));
        let mut tampered = token.clone();
        tampered.push('0');
        assert!(auth.decode_session(&tampered).is_none());
        let mut expired = s.clone();
        expired.expires_ms = 0;
        let expired_token = auth.encode_session(&expired);
        assert!(auth.decode_session(&expired_token).is_none());
    }

    #[test]
    fn session_username_with_dots_and_unicode_roundtrips() {
        let auth = state();
        for name in ["alice.smith", "a+b@example.com", "用户 name"] {
            let s = Session {
                username: name.into(),
                role: Role::RedactedBasicOps,
                expires_ms: now_ms() + 60_000,
                csrf: "abcd".into(),
            };
            let token = auth.encode_session(&s);
            assert_eq!(token.split('.').count(), 6, "encoded token must have 6 parts: {token}");
            let decoded = auth.decode_session(&token).expect("session decodes");
            assert_eq!(decoded.username, name);
        }
    }

    #[test]
    fn users_can_be_replaced_from_fleet_config() {
        let auth = AuthState::new(vec![], vec![3u8; 32], 60_000).unwrap();
        let hash = hash_password("fleetpw").unwrap();
        let kdl = format!("site \"lab\" {{}}\nui-users {{\n    ui-user \"ops\" {{\n        password-hash \"{hash}\"\n        role \"redacted-viewer+basic-operations\"\n    }}\n}}\n");
        let users = AuthState::users_from_fleet_text(&kdl).unwrap();
        auth.replace_users(users).unwrap();
        let u = auth.authenticate("ops", "fleetpw").unwrap();
        assert_eq!(u.role, Role::RedactedBasicOps);
        assert!(auth.authenticate("ops", "wrong").is_none());
    }

    #[test]
    fn roles_are_ordered_for_rbac() {
        assert!(Role::Admin.can_write() && Role::Admin.can_commit());
        assert!(Role::Admin.can_basic_ops() && Role::Admin.can_view_full_config());
        assert!(Role::RedactedBasicOps.can_basic_ops() && !Role::RedactedBasicOps.can_write());
        assert!(Role::RedactedBasicOps.needs_redacted_config());
        assert!(Role::FullViewer.can_view_full_config() && !Role::FullViewer.can_basic_ops());
        assert!(Role::RedactedViewer.needs_redacted_config() && !Role::RedactedViewer.can_basic_ops());
        assert!(Role::Admin > Role::RedactedBasicOps && Role::RedactedBasicOps > Role::FullViewer && Role::FullViewer > Role::RedactedViewer);
        for name in ["redacted-viewer", "full-viewer", "redacted-viewer+basic-operations", "admin"] {
            assert_eq!(Role::parse(name).unwrap().as_str(), name);
        }
        assert!(Role::parse("viewer").is_err());
        assert!(Role::parse("operator").is_err());
    }
}

#[cfg(test)]
mod api_key_generate_tests {
    use super::*;

    #[test]
    fn generated_api_keys_are_hex_and_unique() {
        let a = generate_api_key().unwrap();
        let b = generate_api_key().unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}

use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(test)]
#[macro_export]
macro_rules! assert_f64_eq {
    ($left:expr, $right:expr) => {{
        let (left, right) = ($left, $right);
        assert!((left - right).abs() <= 1e-9, "{left} != {right}");
    }};
    ($left:expr, $right:expr, $($arg:tt)+) => {{
        let (left, right) = ($left, $right);
        assert!((left - right).abs() <= 1e-9, $($arg)+);
    }};
}

pub mod sae;
pub mod api;
pub mod agent_bus;
pub mod agent_bus_pb;
pub mod peer_pb;
#[cfg(test)]
mod agent_bus_tests;
pub mod auth;
pub mod bench;
pub mod bindings;
pub mod acl;
pub mod config;
pub mod dataplane;
pub mod dp_worker;
pub mod dp_supervisor;
pub mod dp_protocol;
pub mod eap_relay;
pub mod encryption;
pub mod evpn;
pub mod fingerprint;
pub mod fast_md5;
pub mod fleet;
pub mod floorplan_import;
pub mod ft;
pub mod ft_keys;
pub mod ha;
pub mod issues;

pub mod locate;
pub mod mcp;
pub mod managed_dhcp;
pub mod mdns;
pub mod metrics;
pub mod neighbor;
pub mod proxy;
pub mod proxy_io;
#[cfg(test)]
pub(crate) mod proxy_integration_tests;
pub mod ptk;
pub mod peer;
pub mod oidc;
pub mod okc;
pub mod ops;
pub mod persist;
pub mod radius;
pub mod radius_proxy;
pub mod remote;
pub mod rf;
pub mod splitmac;
pub mod syslog;
pub mod transport;
pub mod telemetry;
pub mod tunnel_state;
mod ap_transport;
pub mod ui;
pub mod ui_server;
pub mod users;
pub mod wire;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub timestamp_ms: u64,
    pub controller_id: Arc<str>,
    pub seq: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FastHasher(u64);

impl Default for FastHasher {
    fn default() -> Self {
        Self(0x51_7c_c1_b7_27_22_0a_95)
    }
}

impl FastHasher {
    #[inline]
    fn add(&mut self, v: u64) {
        const K: u64 = 0x51_7c_c1_b7_27_22_0a_95;
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(K);
    }
}

impl std::hash::Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            self.add(u64::from_ne_bytes(bytes[..8].try_into().unwrap()));
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            self.add(u64::from(u32::from_ne_bytes(bytes[..4].try_into().unwrap())));
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            self.add(u64::from(u16::from_ne_bytes(bytes[..2].try_into().unwrap())));
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.add(u64::from(b));
        }
    }
    #[inline]
    fn write_u8(&mut self, i: u8) { self.add(u64::from(i)); }
    #[inline]
    fn write_u16(&mut self, i: u16) { self.add(u64::from(i)); }
    #[inline]
    fn write_u32(&mut self, i: u32) { self.add(u64::from(i)); }
    #[inline]
    fn write_u64(&mut self, i: u64) { self.add(i); }
    #[inline]
    fn write_usize(&mut self, i: usize) { self.add(i as u64); }
    #[inline]
    fn write_i64(&mut self, i: i64) { self.add(i as u64); }
}

pub(crate) type FastBuild = std::hash::BuildHasherDefault<FastHasher>;
pub(crate) type FastMap<K, V> = dashmap::DashMap<K, V, FastBuild>;
type PmksaKeyIndex = FastMap<
    String,
    std::collections::HashMap<
        String,
        std::collections::HashMap<String, Arc<StateKey>, FastBuild>,
        FastBuild,
    >,
>;
type ProfileInfoMap = std::collections::HashMap<
    String,
    std::collections::HashMap<String, Option<Arc<crate::ft::ProfileInfo>>>,
>;
type ProfileTargetMap = std::collections::HashMap<
    String,
    std::collections::HashMap<String, Option<Arc<crate::ft::ProfileTargetResult>>>,
>;
type CachedProfiles = Option<(u64, ProfileInfoMap)>;
type CachedTargets = Option<(u64, ProfileTargetMap)>;


#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StateKey {
    UserField { client: String, field: String },
    Pmk { client: String, pmkid: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StateUpdate {
    pub key: StateKey,
    pub value: serde_json::Value,
    pub version: Version,
    pub expires_at_ms: Option<u64>,
}

/// Peer-sync update carrying the typed in-memory value instead of
/// materializing JSON on the hot PMK/state replication path.
#[derive(Clone, Debug)]
pub struct TypedStateUpdate {
    pub key: StateKey,
    pub value: StateValue,
    pub version: Version,
    pub expires_at_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IdentityRecord {
    pub radius_user: Option<String>,
    pub outer_identity: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PmkRecord {
    pub pmk: [u8; 32],
    pub msk: Vec<u8>,
    pub pmkid: [u8; 16],
}

#[derive(Clone, Debug, PartialEq)]
pub struct PmksaRecord {
    pub iface: String,
    pub mac: String,
    pub pmk: [u8; 32],
    pub pmkid: [u8; 16],
    pub akmp: u32,
    pub expires_s: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct M1Record {
    pub bssid: String,
    pub anonce: [u8; 32],
    pub client: String,
    pub rc: u64,
    pub at_ms: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AcctRecord {
    pub session_id: String,
    pub ap: String,
    pub bssid: String,
    pub ssid: String,
    pub started_ms: u64,
    pub base_in: u64,
    pub base_out: u64,
    pub last_ms: u64,
    pub in_octets: u64,
    pub out_octets: u64,
    pub open: bool,
    pub terminate_cause: Option<String>,
    pub session_time_s: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RadiusSessionRecord {
    pub status: String,
    pub acct_session_id: String,
    pub input_octets: u64,
    pub output_octets: u64,
    pub session_time_s: u64,
    pub terminate_cause: Option<String>,
}

/// In-memory state value. Hot EAP/accounting records are stored as typed
/// structs; cold/configuration records stay as generic JSON. JSON is only
/// materialized at API/UI/peer-sync/ClickHouse boundaries.
#[derive(Clone, Debug, PartialEq)]
pub enum StateValue {
    Json(serde_json::Value),
    Null,
    Bool(bool),
    U64(u64),
    Identity(IdentityRecord),
    EapAuthAt(u64),
    Pmk(PmkRecord),
    Pmksa(PmksaRecord),
    M1(M1Record),
    TxReplay(u64),
    Acct(AcctRecord),
    RadiusSession(RadiusSessionRecord),
}

fn json_u64(v: &serde_json::Value, key: &str) -> Option<u64> {
    v.get(key)?.as_u64()
}
fn json_opt_string(v: &serde_json::Value, key: &str) -> Result<Option<String>, ()> {
    match v.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(()),
    }
}
fn hex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    let bytes = crate::dp_protocol::hex_decode(s)?;
    bytes.try_into().ok()
}

impl StateValue {
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn from_value(key: &StateKey, value: serde_json::Value) -> StateValue {
        match key {
            StateKey::Pmk { .. } => {
                if let Some(obj) = value.as_object() {
                    let keys_ok = obj.keys().all(|k| matches!(k.as_str(), "pmk" | "msk" | "pmkid"));
                    if keys_ok {
                        if let (Some(pmk), Some(pmkid)) = (
                            obj.get("pmk").and_then(|v| v.as_str()).and_then(hex_array::<32>),
                            obj.get("pmkid").and_then(|v| v.as_str()).and_then(hex_array::<16>),
                        ) {
                            let msk = obj
                                .get("msk")
                                .and_then(|v| v.as_str())
                                .and_then(crate::dp_protocol::hex_decode)
                                .unwrap_or_default();
                            return StateValue::Pmk(PmkRecord { pmk, msk, pmkid });
                        }
                    }
                }
                StateValue::Json(value)
            }
            StateKey::UserField { client, field } => {
                if field == "identity" {
                    if let Some(obj) = value.as_object() {
                        let keys_ok = obj.keys().all(|k| matches!(k.as_str(), "radius_user" | "outer_identity"));
                        if keys_ok {
                            if let (Ok(ru), Ok(oi)) = (
                                json_opt_string(&value, "radius_user"),
                                json_opt_string(&value, "outer_identity"),
                            ) {
                                return StateValue::Identity(IdentityRecord {
                                    radius_user: ru,
                                    outer_identity: oi,
                                });
                            }
                        }
                    }
                } else if field == "eap_auth_at" {
                    if let Some(n) = value.as_u64() {
                        return StateValue::EapAuthAt(n);
                    }
                } else if field == "m1" && client.starts_with("eapol:") {
                    if let Some(obj) = value.as_object() {
                        let keys_ok = obj.keys().all(|k| matches!(k.as_str(), "bssid" | "anonce" | "client" | "rc" | "at_ms"));
                        if keys_ok {
                            if let (Some(bssid), Some(anonce), Some(client_s), Some(rc), Some(at_ms)) = (
                                obj.get("bssid").and_then(|v| v.as_str()).map(String::from),
                                obj.get("anonce").and_then(|v| v.as_str()).and_then(hex_array::<32>),
                                obj.get("client").and_then(|v| v.as_str()).map(String::from),
                                json_u64(&value, "rc"),
                                json_u64(&value, "at_ms"),
                            ) {
                                return StateValue::M1(M1Record { bssid, anonce, client: client_s, rc, at_ms });
                            }
                        }
                    }
                } else if field == "tx_replay" && client.starts_with("eapol:") {
                    if let Some(n) = value.as_u64() {
                        return StateValue::TxReplay(n);
                    }
                } else if field == "acct" {
                    if let Some(obj) = value.as_object() {
                        let keys_ok = obj.keys().all(|k| matches!(k.as_str(),
                            "session_id" | "ap" | "bssid" | "ssid" | "started_ms" | "base_in" | "base_out"
                            | "last_ms" | "in_octets" | "out_octets" | "open" | "terminate_cause" | "session_time_s"));
                        if keys_ok {
                            if let (Some(session_id), Some(ap), Some(bssid), Some(ssid), Some(started_ms),
                                Some(base_in), Some(base_out), Some(last_ms), Some(in_octets), Some(out_octets),
                                Some(open)) = (
                                obj.get("session_id").and_then(|v| v.as_str()).map(String::from),
                                obj.get("ap").and_then(|v| v.as_str()).map(String::from),
                                obj.get("bssid").and_then(|v| v.as_str()).map(String::from),
                                obj.get("ssid").and_then(|v| v.as_str()).map(String::from),
                                json_u64(&value, "started_ms"),
                                json_u64(&value, "base_in"),
                                json_u64(&value, "base_out"),
                                json_u64(&value, "last_ms"),
                                json_u64(&value, "in_octets"),
                                json_u64(&value, "out_octets"),
                                obj.get("open").and_then(serde_json::Value::as_bool),
                            ) {
                                let terminate_cause = obj.get("terminate_cause").and_then(|v| v.as_str()).map(String::from);
                                let session_time_s = json_u64(&value, "session_time_s");
                                return StateValue::Acct(AcctRecord {
                                    session_id, ap, bssid, ssid, started_ms, base_in, base_out,
                                    last_ms, in_octets, out_octets, open, terminate_cause, session_time_s,
                                });
                            }
                        }
                    }
                } else if field == "radius_session" {
                    if let Some(obj) = value.as_object() {
                        let keys_ok = obj.keys().all(|k| matches!(k.as_str(),
                            "status" | "acct_session_id" | "input_octets" | "output_octets"
                            | "session_time_s" | "terminate_cause"));
                        if keys_ok {
                            if let (Some(status), Some(acct_session_id), Some(input_octets),
                                Some(output_octets), Some(session_time_s)) = (
                                obj.get("status").and_then(|v| v.as_str()).map(String::from),
                                obj.get("acct_session_id").and_then(|v| v.as_str()).map(String::from),
                                json_u64(&value, "input_octets"),
                                json_u64(&value, "output_octets"),
                                json_u64(&value, "session_time_s"),
                            ) {
                                let terminate_cause = obj.get("terminate_cause").and_then(|v| v.as_str()).map(String::from);
                                return StateValue::RadiusSession(RadiusSessionRecord {
                                    status, acct_session_id, input_octets, output_octets,
                                    session_time_s, terminate_cause,
                                });
                            }
                        }
                    }
                } else if client.starts_with("ap:") && field.starts_with("pmksa:") {
                    if let Some(obj) = value.as_object() {
                        let keys_ok = obj.keys().all(|k| matches!(k.as_str(),
                            "iface" | "mac" | "pmk" | "pmkid" | "akmp" | "expires_s"));
                        if keys_ok {
                            if let (Some(iface), Some(mac), Some(pmk), Some(pmkid), Some(akmp), Some(expires_s)) = (
                                obj.get("iface").and_then(|v| v.as_str()).map(String::from),
                                obj.get("mac").and_then(|v| v.as_str()).map(String::from),
                                obj.get("pmk").and_then(|v| v.as_str()).and_then(hex_array::<32>),
                                obj.get("pmkid").and_then(|v| v.as_str()).and_then(hex_array::<16>),
                                json_u64(&value, "akmp").map(|n| n as u32),
                                json_u64(&value, "expires_s").map(|n| n as u32),
                            ) {
                                return StateValue::Pmksa(PmksaRecord { iface, mac, pmk, pmkid, akmp, expires_s });
                            }
                        }
                    }
                }
                match value {
                    serde_json::Value::Null => StateValue::Null,
                    serde_json::Value::Bool(b) => StateValue::Bool(b),
                    serde_json::Value::Number(ref n) if n.as_u64().is_some() => {
                        StateValue::U64(n.as_u64().unwrap())
                    }
                    other => StateValue::Json(other),
                }
            }
        }
    }

    #[must_use] pub fn to_json(&self) -> serde_json::Value {
        match self {
            StateValue::Json(v) => v.clone(),
            StateValue::Null => serde_json::Value::Null,
            StateValue::Bool(b) => serde_json::Value::Bool(*b),
            StateValue::U64(n) | StateValue::EapAuthAt(n) | StateValue::TxReplay(n) => serde_json::json!(n),
            StateValue::Identity(r) => {
                let mut m = serde_json::Map::new();
                m.insert("radius_user".into(), r.radius_user.as_ref().map_or(serde_json::Value::Null, |s| serde_json::json!(s)));
                m.insert("outer_identity".into(), r.outer_identity.as_ref().map_or(serde_json::Value::Null, |s| serde_json::json!(s)));
                serde_json::Value::Object(m)
            }
            StateValue::Pmk(r) => {
                let mut m = serde_json::Map::new();
                m.insert("pmk".into(), serde_json::json!(crate::dp_protocol::hex_encode(&r.pmk)));
                m.insert("msk".into(), serde_json::json!(crate::dp_protocol::hex_encode(&r.msk)));
                m.insert("pmkid".into(), serde_json::json!(crate::dp_protocol::hex_encode(&r.pmkid)));
                serde_json::Value::Object(m)
            }
            StateValue::Pmksa(r) => {
                let mut m = serde_json::Map::new();
                m.insert("iface".into(), serde_json::json!(r.iface));
                m.insert("mac".into(), serde_json::json!(r.mac));
                m.insert("pmk".into(), serde_json::json!(crate::dp_protocol::hex_encode(&r.pmk)));
                m.insert("pmkid".into(), serde_json::json!(crate::dp_protocol::hex_encode(&r.pmkid)));
                m.insert("akmp".into(), serde_json::json!(r.akmp));
                m.insert("expires_s".into(), serde_json::json!(r.expires_s));
                serde_json::Value::Object(m)
            }
            StateValue::M1(r) => {
                let mut m = serde_json::Map::new();
                m.insert("bssid".into(), serde_json::json!(r.bssid));
                m.insert("anonce".into(), serde_json::json!(crate::dp_protocol::hex_encode(&r.anonce)));
                m.insert("client".into(), serde_json::json!(r.client));
                m.insert("rc".into(), serde_json::json!(r.rc));
                m.insert("at_ms".into(), serde_json::json!(r.at_ms));
                serde_json::Value::Object(m)
            }
            StateValue::Acct(r) => {
                let mut m = serde_json::Map::new();
                m.insert("session_id".into(), serde_json::json!(r.session_id));
                m.insert("ap".into(), serde_json::json!(r.ap));
                m.insert("bssid".into(), serde_json::json!(r.bssid));
                m.insert("ssid".into(), serde_json::json!(r.ssid));
                m.insert("started_ms".into(), serde_json::json!(r.started_ms));
                m.insert("base_in".into(), serde_json::json!(r.base_in));
                m.insert("base_out".into(), serde_json::json!(r.base_out));
                m.insert("last_ms".into(), serde_json::json!(r.last_ms));
                m.insert("in_octets".into(), serde_json::json!(r.in_octets));
                m.insert("out_octets".into(), serde_json::json!(r.out_octets));
                m.insert("open".into(), serde_json::json!(r.open));
                if let Some(t) = &r.terminate_cause {
                    m.insert("terminate_cause".into(), serde_json::json!(t));
                }
                if let Some(t) = r.session_time_s {
                    m.insert("session_time_s".into(), serde_json::json!(t));
                }
                serde_json::Value::Object(m)
            }
            StateValue::RadiusSession(r) => {
                let mut m = serde_json::Map::new();
                m.insert("status".into(), serde_json::json!(r.status));
                m.insert("acct_session_id".into(), serde_json::json!(r.acct_session_id));
                m.insert("input_octets".into(), serde_json::json!(r.input_octets));
                m.insert("output_octets".into(), serde_json::json!(r.output_octets));
                m.insert("session_time_s".into(), serde_json::json!(r.session_time_s));
                if let Some(t) = &r.terminate_cause {
                    m.insert("terminate_cause".into(), serde_json::json!(t));
                }
                serde_json::Value::Object(m)
            }
        }
    }

    #[must_use] pub fn as_str(&self) -> Option<&str> {
        match self {
            StateValue::Json(serde_json::Value::String(s)) => Some(s),
            _ => None,
        }
    }

    #[must_use] pub fn as_u64(&self) -> Option<u64> {
        match self {
            StateValue::U64(n) | StateValue::EapAuthAt(n) | StateValue::TxReplay(n) => Some(*n),
            StateValue::Json(v) => v.as_u64(),
            _ => None,
        }
    }
    #[must_use] pub fn as_bool(&self) -> Option<bool> {
        match self {
            StateValue::Bool(b) => Some(*b),
            StateValue::Json(v) => v.as_bool(),
            _ => None,
        }
    }
    #[must_use] pub fn get_str(&self, key: &str) -> Option<&str> {
        match self {
            StateValue::Json(v) => v.get(key).and_then(|x| x.as_str()),
            StateValue::Identity(r) => match key {
                "radius_user" => r.radius_user.as_deref(),
                "outer_identity" => r.outer_identity.as_deref(),
                _ => None,
            },
            StateValue::Pmksa(r) => match key {
                "iface" => Some(r.iface.as_str()),
                "mac" => Some(r.mac.as_str()),
                _ => None,
            },
            StateValue::M1(r) => match key {
                "bssid" => Some(r.bssid.as_str()),
                "client" => Some(r.client.as_str()),
                _ => None,
            },
            StateValue::Acct(r) => match key {
                "session_id" => Some(r.session_id.as_str()),
                "ap" => Some(r.ap.as_str()),
                "bssid" => Some(r.bssid.as_str()),
                "ssid" => Some(r.ssid.as_str()),
                "terminate_cause" => r.terminate_cause.as_deref(),
                _ => None,
            },
            StateValue::RadiusSession(r) => match key {
                "status" => Some(r.status.as_str()),
                "acct_session_id" => Some(r.acct_session_id.as_str()),
                "terminate_cause" => r.terminate_cause.as_deref(),
                _ => None,
            },
            _ => None,
        }
    }
    #[must_use] pub fn get_u64(&self, key: &str) -> Option<u64> {
        match self {
            StateValue::Json(v) => v.get(key).and_then(serde_json::Value::as_u64),
            StateValue::M1(r) => match key { "rc" => Some(r.rc), "at_ms" => Some(r.at_ms), _ => None },
            StateValue::Acct(r) => match key {
                "started_ms" => Some(r.started_ms),
                "base_in" => Some(r.base_in),
                "base_out" => Some(r.base_out),
                "last_ms" => Some(r.last_ms),
                "in_octets" => Some(r.in_octets),
                "out_octets" => Some(r.out_octets),
                "session_time_s" => r.session_time_s,
                _ => None,
            },
            StateValue::RadiusSession(r) => match key {
                "input_octets" => Some(r.input_octets),
                "output_octets" => Some(r.output_octets),
                "session_time_s" => Some(r.session_time_s),
                _ => None,
            },
            StateValue::Pmksa(r) => match key {
                "akmp" => Some(u64::from(r.akmp)),
                "expires_s" => Some(u64::from(r.expires_s)),
                _ => None,
            },
            _ => None,
        }
    }
    #[must_use] pub fn get_bool(&self, key: &str) -> Option<bool> {
        match self {
            StateValue::Json(v) => v.get(key).and_then(serde_json::Value::as_bool),
            StateValue::Acct(r) if key == "open" => Some(r.open),
            _ => None,
        }
    }
    #[must_use] pub fn as_object(&self) -> Option<&serde_json::Map<String, serde_json::Value>> {
        match self {
            StateValue::Json(serde_json::Value::Object(m)) => Some(m),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
struct StoredValue {
    value: Arc<StateValue>,
    version: Version,
    expires_at_ms: Option<u64>,
    persist_dirty: bool,
}

#[derive(Default)]
struct MutationCounts {
    mutation: u64,
    tk: u64,
    crypto: u64,
    owner: u64,
    acl: u64,
    client: u64,
    config: u64,
}

#[derive(Clone, Debug)]
struct PendingUpdate {
    key: Arc<StateKey>,
    value: Arc<StateValue>,
    version: Version,
    expires_at_ms: Option<u64>,
}

#[must_use] pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Coarse wall-clock milliseconds for per-packet expiry checks in the
/// dataplane. On Linux this uses the vDSO coarse realtime clock (~1-4ms
/// resolution) which is much cheaper than `SystemTime::now()`.
#[inline]
#[must_use] pub fn now_ms_coarse() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut ts) };
        if rc == 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1000)
                .saturating_add((ts.tv_nsec as u64) / 1_000_000);
        }
    }
    now_ms()
}

/// Clients with no state activity for this long are considered gone: their
/// client entries and PMKs are withdrawn entirely (see
/// [`StateStore::expire_stale_clients`]). `crate::users::build_users` uses
/// the same window to keep the client table limited to active associations.
pub const CLIENT_STALE_MS: u64 = 15 * 60 * 1000;

/// One day in milliseconds. Default lifetime of per-client session state
/// (timings, PSK/RADIUS fields, PMKs) that must survive across
/// associations but not forever.
pub const HOUR_MS: u64 = 60 * 60 * 1000;
pub const DAY_MS: u64 = 24 * 3600 * 1000;

/// Unified lifetime of the FT/OKC PMKSA hierarchy (802.11-2020
/// §12.7.1.6.1: MPMK/PMK-R0/PMK-R1/PTK share one lifetime; hostapd
/// PMKSA expiry, M3 TIE[`KeyLifetime`], and controller state must agree).
pub const FT_KEY_LIFETIME_S: u32 = 43_200;
pub const FT_KEY_LIFETIME_MS: u64 = 43_200 * 1000;

/// Two days in milliseconds. Lifetime of derived key material that is
/// expensive to recompute (PTKs kept for roaming clients).
pub const TWO_DAY_MS: u64 = 48 * 3600 * 1000;

/// Valid 802.1Q VLAN identifier range (0 = untagged/PVID, 1 = default,
/// 4095 reserved for FCS/signalling).
pub const VLAN_ID_MAX: u16 = 4094;

/// IANA-assigned VXLAN UDP destination port (RFC 7348).
pub const VXLAN_DST_PORT: u16 = 4789;

/// Plain Ethernet MTU. Default MTU for newly created tunnel devices.
pub const ETH_MTU: u32 = 1500;

/// Jumbo underlay MTU pushed to tunnel/bridge devices so split-MAC raw
/// frames and outer VXLAN/GRE headers fit without inner fragmentation.
pub const UNDERLAY_JUMBO_MTU: u32 = 9000;

/// Default per-AP MTU from fleet config: 1500 (Ethernet) + outer GRE
/// (24) or VXLAN (50) + headroom for split-MAC raw 802.11 chunks.
pub const DEFAULT_AP_MTU: u32 = 2030;

/// nftables base priorities for the transport guard rules (GRE/VXLAN
/// bypass so cached-tunnel-route traffic skips the `IPsec` policy lookup).
pub const NFT_GUARD_PREF_GRE: &str = "15180";
pub const NFT_GUARD_PREF_VXLAN: &str = "15181";

pub(crate) fn is_client_mac(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 17 {
        return false;
    }
    for (i, c) in b.iter().enumerate() {
        if i % 3 == 2 {
            if *c != b':' {
                return false;
            }
        } else if !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Per-client association activity. RADIUS accounting records (`acct` and
/// `radius_session`) are written by the controller's accounting sweep while a
/// keyed session is open; they must not keep an otherwise-gone client alive
/// past the association idle window. If a client has only accounting state,
/// `radius_session` (proxied AP accounting) still counts, but a client with an
/// `acct` record is keyed and its association is tracked by the other fields.
#[derive(Default)]
pub(crate) struct ClientActivity {
    all: u64,
    non_acct: u64,
    has_non_acct: bool,
    has_acct: bool,
    radius: u64,
}

impl ClientActivity {
    pub(crate) fn record(&mut self, field: &str, value_u64: Option<u64>, version_ts: u64) {
        match field {
            "acct" => {
                self.has_acct = true;
                return;
            }
            "radius_session" => {
                self.radius = self.radius.max(version_ts);
                self.all = self.all.max(version_ts);
                return;
            }
            _ => {}
        }
        let mut act = version_ts;
        if field == "last_seen" {
            if let Some(v) = value_u64 {
                act = act.max(v);
            }
        }
        self.all = self.all.max(act);
        self.non_acct = self.non_acct.max(act);
        self.has_non_acct = true;
    }

    pub(crate) fn record_pmk(&mut self, version_ts: u64) {
        self.all = self.all.max(version_ts);
        self.non_acct = self.non_acct.max(version_ts);
        self.has_non_acct = true;
    }

    pub(crate) fn activity_ms(&self) -> u64 {
        if self.has_non_acct {
            self.non_acct
        } else if self.has_acct {
            // A keyed session with only accounting records left: no
            // association activity, so let stale withdrawal finish it.
            0
        } else {
            self.all.max(self.radius)
        }
    }
}

fn owner_relevant_key(key: &StateKey) -> bool {
    matches!(key, StateKey::UserField { client, field } if
        field == "owner" || field == "ap" ||
        (client.starts_with("ap:") &&
            (field == "pair" || field.starts_with("bfd:"))) ||
        (client == "ha" && field == "controllers") ||
        (client.starts_with("controller:") && field == "uplink"))
}

fn client_relevant_key(key: &StateKey) -> bool {
    match key {
        StateKey::UserField { client, field } => {
            if client == "ha" || client == "ra" || client.starts_with("controller:") {
                return true;
            }
            if client.starts_with("ap:") {
                return matches!(field.as_str(), "endpoint" | "fleet" | "pair" | "bss_map")
                    || field.starts_with("profile:")
                    || field.starts_with("bfd:")
                    || field.starts_with("ft_peer:")
                    || field.starts_with("pmksa:");
            }
            is_client_mac(client)
                && matches!(
                    field.as_str(),
                    "ipv4" | "ipv6" | "ap" | "iface" | "owner" | "owner_epoch" | "vlan" | "band" | "ssid" | "first_ipv4" | "first_ipv6" | "last_seen" | "tk" | "ft_xxkey" | "assoc_ft" | "assoc_akm"
                    | "assoc_at" | "assoc_clock" | "authorized_at_ms" | "pending_auth"
                    | "dhcpv4_xid" | "dhcpv4_start" | "dhcpv4_offer" | "dhcpv4_ack" | "dhcpv4_nak" | "dhcpv4_requests"
                    | "dhcpv6_xid" | "dhcpv6_start" | "dhcpv6_adv" | "dhcpv6_reply" | "dhcpv6_nolease" | "dhcpv6_requests"
                    | "rs" | "ra" | "rs_count" | "local_rs"
                    | "eap_start_at" | "eap_auth_at" | "auth_method" | "auth_at_ms" | "auth_failures"
                    | "first_arp_at" | "first_nd_at"
                    | "last_disconnect" | "disconnect_count" | "fast_reconnects"
                    | "session_reset" | "client_role"
                    | "oui_vendor" | "mac_randomized" | "dhcp_fingerprint" | "dhcpv6_fingerprint" | "mdns_fingerprint"
                )
        }
        StateKey::Pmk { .. } => false,
    }
}

/// In-memory live state. Updates are LWW per key (timestamp, controller id,
/// sequence) and queued for the peer publisher. No consensus / no persistence.
/// Field-index maps hold one entry per distinct field name (~30 total), so
/// the default CPU-scaled `DashMap` shard count (8 on a 2-core controller)
/// collides many fields on one lock. More shards keeps hot lookups and new
/// key inserts from blocking unrelated fields.
const FIELD_INDEX_SHARDS: usize = 256;
const PERSIST_QUEUE_SHARDS: usize = 16;
type PersistQueue = Mutex<VecDeque<Arc<StateKey>>>;
const PENDING_QUEUE_SHARDS: usize = 16;
type PendingQueue = Mutex<VecDeque<PendingUpdate>>;

pub struct StateStore {
    controller_id: Arc<str>,
    map: FastMap<Arc<StateKey>, StoredValue>,
    seq: AtomicU64,
    pending: [PendingQueue; PENDING_QUEUE_SHARDS],
    pending_notify: tokio::sync::Notify,
    /// Unpersisted changed keys, pushed once when a map entry transitions
    /// clean -> dirty. Values are read from `map` at flush time so a state
    /// write does not clone a `StoredValue` into a second map.
    persist_queue: [PersistQueue; PERSIST_QUEUE_SHARDS],
    dirty: AtomicBool,
    mutation_seq: AtomicU64,
    config_mutation_seq: AtomicU64,
    client_mutation_seq: AtomicU64,
    /// Incremented only when a client's `tk` state changes (local or remote),
    /// so dataplane caches keyed by client MAC can invalidate immediately on
    /// rekey/reassociation instead of serving the previous session's TK.
    tk_mutation_seq: AtomicU64,
    /// Incremented when either `tk` or `open_bss` changes; the dataplane's
    /// unified crypto cache (kind + TK) invalidates on this counter.
    crypto_mutation_seq: AtomicU64,
    /// Incremented when a client's owner/AP, AP BFD health, controller uplink
    /// health, or controller pair changes, so dataplane workers reshard
    /// crypto ownership and stop two controllers from sending the same PTK
    /// with independent PN spaces.
    owner_mutation_seq: AtomicU64,
    /// Incremented when a client role assignment or role definition changes.
    acl_mutation_seq: AtomicU64,
    /// AP-scoped config fields (profiles, BSS maps, fleet, `keyed_bss`...),
    /// keyed by AP name then field. Kept separate from per-client PMKSA
    /// records so a profile lookup never walks millions of PMKSA entries.
    ap_config_entries: FastMap<String, FastMap<String, StoredValue>>,
    /// AP-scoped per-client PMKSA records: AP name -> field -> value.
    ap_pmksa_entries: FastMap<String, FastMap<String, StoredValue>>,
    /// Client MAC -> AP PMKSA state keys for direct per-client clear/prune.
    pmksa_by_client: FastMap<String, Vec<Arc<StateKey>>>,
    /// AP name -> ifname/ifaces alias -> profile field name. O(1) profile
    /// lookup on assoc/EAP/crypto hot paths without walking all profiles.
    ap_profile_by_iface: FastMap<String, FastMap<String, String>>,
    /// Index of managed `DHCPv4` leases (client "dhcp4:<vlan>").
    dhcp_entries: FastMap<StateKey, StoredValue>,
    /// Index of floorplan configuration entries (client "floorplan:<floor>").
    floorplan_entries: FastMap<StateKey, StoredValue>,
    /// Index of PMK records for client-only fallback lookup at fleet scale.
    pmk_entries: FastMap<Arc<StateKey>, StoredValue>,
    /// Client MAC -> PMKID set, so per-client PMK lookups/clears do not scan
    /// every PMK record in the store.
    pmk_ids_by_client: FastMap<String, std::collections::HashSet<String>>,
    /// Client MAC -> SSID/PMKID -> canonical PMK `StateKey` Arc.
    pmk_key_index: FastMap<String, std::collections::HashMap<String, Arc<StateKey>, FastBuild>>,
    /// AP name -> client MAC -> iface -> canonical PMKSA `StateKey` Arc.
    pmksa_key_index: PmksaKeyIndex,
    /// Control/config entries that are neither client-MAC, AP, DHCP nor
    /// floorplan scoped (vlans, controllers, roles, blacklist, RA cache...),
    /// keyed by client id then field for direct dictionary lookup.
    control_entries: FastMap<String, FastMap<String, StoredValue>>,
    /// Field name -> set of client ids for the few fields that are enumerated
    /// on the hot path (crypto, ACL, ...). Values stay in `map`; this index
    /// only avoids scanning all client fields to find one field.
    field_keys: FastMap<String, HashSet<String, FastBuild>>,
    /// Field name -> client id -> canonical Arc<StateKey>. Lets hot getters
    /// and repeated setters avoid allocating client/field Strings just to
    /// probe the main map. EAPOL-scoped keys (`eapol:<mac>`) are indexed under
    /// `eapol:<field>` keyed by the bare MAC.
    field_key_index: FastMap<String, std::collections::HashMap<String, Arc<StateKey>, FastBuild>>,
    /// Coalesced client-MAC change sets for incremental consumers. Each
    /// consumer drains its own set; no full-state snapshot per request.
    crypto_dirty: Mutex<HashSet<String>>,
    acl_dirty: Mutex<HashSet<String>>,
    acl_roles_dirty: AtomicBool,
    proxy_dirty: Mutex<HashSet<String>>,
    proxy_ra_dirty: Mutex<HashSet<StateKey>>,
    proxy_full_dirty: AtomicBool,
    /// Cached floorplan neighbor topology (invalidated by config mutations,
    /// expiry, and time-based entry expiry).
    pub(crate) topology_cache: Mutex<Option<crate::ft::TopologyCache>>,
    /// AP name -> (`config_mutation_seq`, `last_refresh_ms`) for FT peer state.
    pub(crate) ft_peer_cache: Mutex<std::collections::HashMap<String, (u64, u64)>>,
    /// (`config_mutation_seq`, ap -> iface -> profile) cache for FT/OKC/M1
    /// hot paths that previously cloned the profile JSON on every auth.
    pub(crate) ft_profile_cache: Mutex<CachedProfiles>,
    /// Cached OKC/keyed FT target lists per (AP, iface), keyed by config seq.
    pub(crate) okc_target_cache: Mutex<CachedTargets>,
    pub(crate) keyed_target_cache: Mutex<CachedTargets>,
}

const TTL_REFRESH_SLACK_MS: u64 = 60_000;

fn snapshot_client_field(field: &str) -> bool {
    matches!(
        field,
        "tk" | "open_bss" | "gtk" | "vlan" | "raw_chunk_size" | "client_role" | "ap"
            | "ipv4" | "ipv6" | "owner" | "band"
    )
}

fn proxy_client_field(field: &str) -> bool {
    matches!(field, "ipv4" | "ipv6" | "ap" | "owner" | "vlan" | "band")
}

/// Staged local state mutation batch. Keys remain individually addressable in
/// the store, but an Access-Accept can stage all its writes and commit them
/// with one version, one pending-queue lock, and one peer wakeup.
pub struct StateBatch<'a> {
    store: &'a StateStore,
    updates: Vec<(Arc<StateKey>, StateValue, Option<u64>)>,
}

impl StateBatch<'_> {
    fn user_key(&self, client: &str, field: &str) -> Arc<StateKey> {
        self.store.hot_user_key(field, client).unwrap_or_else(|| {
            Arc::new(StateKey::UserField {
                client: client.to_string(),
                field: field.to_string(),
            })
        })
    }

    fn push_update(&mut self, key: Arc<StateKey>, value: StateValue, expires_at_ms: Option<u64>) {
        if let Some(pos) = self.updates.iter().position(|(k, _, _)| k == &key) {
            self.updates[pos] = (key, value, expires_at_ms);
        } else {
            self.updates.push((key, value, expires_at_ms));
        }
    }

    fn staged_key_matches(hot: Option<&Arc<StateKey>>, key: &Arc<StateKey>, client: &str, field: &str) -> bool {
        if let Some(hot) = hot {
            Arc::ptr_eq(key, hot) || key == hot
        } else {
            matches!(key.as_ref(), StateKey::UserField { client: c, field: f } if c == client && f == field)
        }
    }

    pub(crate) fn get_user_field(
        &self,
        client: &str,
        field: &str,
        at_ms: u64,
    ) -> Option<serde_json::Value> {
        let hot = self.store.hot_user_key(field, client);
        for (key, value, expires_at_ms) in self.updates.iter().rev() {
            if Self::staged_key_matches(hot.as_ref(), key, client, field) {
                if expires_at_ms.is_some_and(|exp| exp <= at_ms) {
                    return None;
                }
                return Some(value.to_json());
            }
        }
        self.store.get_hot_user_field(field, client, at_ms)
    }

    pub(crate) fn user_field_str_eq(
        &self,
        client: &str,
        field: &str,
        at_ms: u64,
        expected: &str,
    ) -> bool {
        let hot = self.store.hot_user_key(field, client);
        for (key, value, expires_at_ms) in self.updates.iter().rev() {
            if Self::staged_key_matches(hot.as_ref(), key, client, field) {
                if expires_at_ms.is_some_and(|exp| exp <= at_ms) {
                    return false;
                }
                return value.as_str() == Some(expected);
            }
        }
        self.store.user_field_str_eq(client, field, "", expected, at_ms)
    }

    pub(crate) fn get_user_field_u64(
        &self,
        client: &str,
        field: &str,
        at_ms: u64,
    ) -> Option<u64> {
        let hot = self.store.hot_user_key(field, client);
        for (key, value, expires_at_ms) in self.updates.iter().rev() {
            if Self::staged_key_matches(hot.as_ref(), key, client, field) {
                if expires_at_ms.is_some_and(|exp| exp <= at_ms) {
                    return None;
                }
                return value.as_u64();
            }
        }
        self.store.user_field_u64(client, field, "", at_ms)
    }

    /// Mutate a staged JSON object field in place. Avoids cloning the whole
    /// fingerprint object for every DHCP packet in the same report batch.
    pub(crate) fn update_user_json_field(
        &mut self,
        client: &str,
        field: &str,
        at_ms: u64,
        expires_at_ms: Option<u64>,
        f: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
    ) {
        let hot = self.store.hot_user_key(field, client);
        if let Some(pos) = self.updates.iter().position(|(k, _, _)| {
            Self::staged_key_matches(hot.as_ref(), k, client, field)
        }) {
            if let StateValue::Json(serde_json::Value::Object(map)) = &mut self.updates[pos].1 {
                f(map);
            } else {
                let mut map = serde_json::Map::new();
                f(&mut map);
                self.updates[pos].1 = StateValue::Json(serde_json::Value::Object(map));
            }
            self.updates[pos].2 = expires_at_ms;
            return;
        }
        let mut map = match self.store.get_hot_user_field(field, client, at_ms) {
            Some(serde_json::Value::Object(map)) => map,
            _ => serde_json::Map::new(),
        };
        f(&mut map);
        self.set_user_field_json_if_changed(
            client,
            field,
            serde_json::Value::Object(map),
            expires_at_ms,
        );
    }

    pub(crate) fn set_user_field_json_if_changed(
        &mut self,
        client: &str,
        field: &str,
        value: serde_json::Value,
        expires_at_ms: Option<u64>,
    ) -> bool {
        let state = match value {
            serde_json::Value::Null => StateValue::Null,
            serde_json::Value::Bool(b) => StateValue::Bool(b),
            serde_json::Value::Number(ref n) if n.as_u64().is_some() => {
                StateValue::U64(n.as_u64().unwrap_or(0))
            }
            other => StateValue::Json(other),
        };
        self.set_user_field_state_if_changed(client, field, state, expires_at_ms)
    }

    pub fn set_user_field_state_if_changed(
        &mut self,
        client: &str,
        field: &str,
        value: StateValue,
        expires_at_ms: Option<u64>,
    ) -> bool {
        if let Some(key) = self.store.hot_user_key(field, client) {
            if let Some(pos) = self.updates.iter().position(|(k, _, _)| {
                Arc::ptr_eq(k, &key) || k == &key
            }) {
                if self.updates[pos].1 == value && self.updates[pos].2 == expires_at_ms {
                    return false;
                }
                self.updates[pos] = (key, value, expires_at_ms);
                return true;
            }
            if let Some(existing) = self.store.map.get(&key) {
                if existing.value.as_ref() == &value && existing.expires_at_ms == expires_at_ms {
                    return false;
                }
            }
            self.updates.push((key, value, expires_at_ms));
            return true;
        }
        if matches!(value, StateValue::Null) && expires_at_ms.is_none() {
            return false;
        }
        let key = Arc::new(StateKey::UserField {
            client: client.to_string(),
            field: field.to_string(),
        });
        self.push_update(key, value, expires_at_ms);
        true
    }

    pub fn set_identity_record(
        &mut self,
        client: &str,
        record: IdentityRecord,
        expires_at_ms: Option<u64>,
    ) {
        let value = StateValue::Identity(record);
        let key = self.user_key(client, "identity");
        if let Some(existing) = self.store.map.get(&key) {
            if existing.value.as_ref() == &value {
                return;
            }
        }
        self.push_update(key, value, expires_at_ms);
    }

    pub fn set_eap_auth_at(&mut self, client: &str, at_ms: u64, expires_at_ms: Option<u64>) {
        let key = self.user_key(client, "eap_auth_at");
        self.push_update(key, StateValue::EapAuthAt(at_ms), expires_at_ms);
    }

    pub fn set_pmk_record(
        &mut self,
        client: &str,
        ssid: &str,
        record: PmkRecord,
        expires_at_ms: Option<u64>,
    ) {
        let key = self.store.hot_pmk_key(client, ssid).unwrap_or_else(|| {
            Arc::new(StateKey::Pmk {
                client: client.to_string(),
                pmkid: ssid.to_string(),
            })
        });
        self.push_update(key, StateValue::Pmk(record), expires_at_ms);
    }

    pub fn set_pmksa_record(
        &mut self,
        ap_cn: &str,
        client_s: &str,
        iface: &str,
        record: PmksaRecord,
        expires_at_ms: Option<u64>,
    ) {
        let key = self
            .store
            .hot_pmksa_key(ap_cn, client_s, iface)
            .unwrap_or_else(|| {
                Arc::new(StateKey::UserField {
                    client: format!("ap:{ap_cn}"),
                    field: format!("pmksa:{client_s}:{iface}"),
                })
            });
        self.push_update(key, StateValue::Pmksa(record), expires_at_ms);
    }

    pub fn set_m1_record(&mut self, client: &str, record: M1Record, expires_at_ms: Option<u64>) {
        let key = self.store.hot_user_key("eapol:m1", client).unwrap_or_else(|| {
            Arc::new(StateKey::UserField {
                client: format!("eapol:{client}"),
                field: "m1".into(),
            })
        });
        self.push_update(key, StateValue::M1(record), expires_at_ms);
    }

    pub fn set_state_key(
        &mut self,
        key: StateKey,
        value: StateValue,
        expires_at_ms: Option<u64>,
    ) {
        self.push_update(Arc::new(key), value, expires_at_ms);
    }

    #[must_use] pub fn commit(self) -> usize {
        #[cfg(test)]
        let t0 = crate::eap_relay::thread_cpu_ns();
        let applied = self.store.apply_batch_arc(self.updates);
        #[cfg(test)]
        if applied > 0 {
            crate::eap_relay::STATE_WRITE_NS.fetch_add(
                crate::eap_relay::thread_cpu_ns().saturating_sub(t0),
                Ordering::Relaxed,
            );
            crate::eap_relay::STATE_WRITES.fetch_add(applied as u64, Ordering::Relaxed);
        }
        applied
    }
}

impl StateStore {
    pub fn new(controller_id: impl Into<String>) -> Self {
        Self {
            controller_id: Arc::from(controller_id.into()),
            map: FastMap::with_hasher(FastBuild::default()),
            seq: AtomicU64::new(0),
            pending: std::array::from_fn(|_| Mutex::new(VecDeque::new())),
            pending_notify: tokio::sync::Notify::new(),
            persist_queue: std::array::from_fn(|_| Mutex::new(VecDeque::new())),
            dirty: AtomicBool::new(false),
            mutation_seq: AtomicU64::new(0),
            config_mutation_seq: AtomicU64::new(0),
            client_mutation_seq: AtomicU64::new(0),
            tk_mutation_seq: AtomicU64::new(0),
            crypto_mutation_seq: AtomicU64::new(0),
            owner_mutation_seq: AtomicU64::new(0),
            acl_mutation_seq: AtomicU64::new(0),
            ap_config_entries: FastMap::with_hasher(FastBuild::default()),
            ap_pmksa_entries: FastMap::with_hasher(FastBuild::default()),
            pmksa_by_client: FastMap::with_hasher(FastBuild::default()),
            ap_profile_by_iface: FastMap::with_hasher(FastBuild::default()),
            dhcp_entries: FastMap::with_hasher(FastBuild::default()),
            floorplan_entries: FastMap::with_hasher(FastBuild::default()),
            pmk_entries: FastMap::with_hasher(FastBuild::default()),
            pmk_ids_by_client: FastMap::with_hasher(FastBuild::default()),
            pmk_key_index: FastMap::with_hasher(FastBuild::default()),
            pmksa_key_index: FastMap::with_hasher(FastBuild::default()),
            control_entries: FastMap::with_hasher(FastBuild::default()),
            field_keys: FastMap::with_hasher_and_shard_amount(FastBuild::default(), FIELD_INDEX_SHARDS),
            field_key_index: FastMap::with_hasher_and_shard_amount(FastBuild::default(), FIELD_INDEX_SHARDS),
            crypto_dirty: Mutex::new(HashSet::new()),
            acl_dirty: Mutex::new(HashSet::new()),
            acl_roles_dirty: AtomicBool::new(false),
            proxy_dirty: Mutex::new(HashSet::new()),
            proxy_ra_dirty: Mutex::new(HashSet::new()),
            proxy_full_dirty: AtomicBool::new(false),
            topology_cache: Mutex::new(None),
            ft_peer_cache: Mutex::new(std::collections::HashMap::new()),
            ft_profile_cache: Mutex::new(None),
            okc_target_cache: Mutex::new(None),
            keyed_target_cache: Mutex::new(None),
        }
    }

    pub fn controller_id(&self) -> &str {
        &self.controller_id
    }

    /// Incremented only when floorplan or AP position state changes.
    pub fn config_mutation_seq(&self) -> u64 {
        self.config_mutation_seq.load(Ordering::SeqCst)
    }

    /// Apply a local mutation and queue it for the peer sync.
    pub fn set_local(
        &self,
        key: StateKey,
        value: serde_json::Value,
        expires_at_ms: Option<u64>,
    ) {
        let value = StateValue::from_value(&key, value);
        self.apply_new_local(key, value, expires_at_ms, true, true);
    }

    fn apply_new_local(
        &self,
        key: StateKey,
        value: StateValue,
        expires_at_ms: Option<u64>,
        queue: bool,
        track: bool,
    ) -> bool {
        self.apply_new_local_arc(Arc::new(key), value, expires_at_ms, queue, track)
    }

    fn apply_new_local_arc(
        &self,
        key_arc: Arc<StateKey>,
        value: StateValue,
        expires_at_ms: Option<u64>,
        queue: bool,
        track: bool,
    ) -> bool {
        #[cfg(test)]
        let t0 = crate::eap_relay::thread_cpu_ns();
        let version = Version {
            timestamp_ms: now_ms(),
            controller_id: self.controller_id.clone(),
            seq: self.seq.fetch_add(1, Ordering::SeqCst) + 1,
        };
        let applied = self.apply_local_arc(key_arc, value, version, expires_at_ms, queue, track);
        #[cfg(test)]
        if queue && track {
            crate::eap_relay::STATE_WRITE_NS.fetch_add(
                crate::eap_relay::thread_cpu_ns().saturating_sub(t0),
                Ordering::Relaxed,
            );
            crate::eap_relay::STATE_WRITES.fetch_add(1, Ordering::Relaxed);
        }
        applied
    }

    fn hot_user_key(&self, field: &str, client: &str) -> Option<Arc<StateKey>> {
        self.field_key_index.get(field)?.get(client).cloned()
    }

    pub(crate) fn get_hot_user_field(
        &self,
        field: &str,
        client: &str,
        at_ms: u64,
    ) -> Option<serde_json::Value> {
        let key = self.hot_user_key(field, client)?;
        let entry = self.map.get(&key)?;
        if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
            return None;
        }
        Some(entry.value.to_json())
    }

    pub(crate) fn with_hot_user_field<R>(
        &self,
        field: &str,
        client: &str,
        at_ms: u64,
        f: impl FnOnce(&StateValue) -> R,
    ) -> Option<R> {
        let key = self.hot_user_key(field, client)?;
        let entry = self.map.get(&key)?;
        if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
            return None;
        }
        Some(f(&entry.value))
    }

    pub(crate) fn user_field_str_eq(
        &self,
        client: &str,
        field: &str,
        sub: &str,
        expected: &str,
        at_ms: u64,
    ) -> bool {
        self.with_hot_user_field(field, client, at_ms, |v| {
            if sub.is_empty() {
                v.as_str() == Some(expected)
            } else {
                v.get_str(sub) == Some(expected)
            }
        })
        .unwrap_or(false)
    }

    pub(crate) fn set_user_field_json_if_changed(
        &self,
        client: &str,
        field: &str,
        value: serde_json::Value,
        expires_at_ms: Option<u64>,
    ) -> bool {
        let state = match value {
            serde_json::Value::Null => StateValue::Null,
            serde_json::Value::Bool(b) => StateValue::Bool(b),
            serde_json::Value::Number(ref n) if n.as_u64().is_some() => {
                StateValue::U64(n.as_u64().unwrap_or(0))
            }
            other => StateValue::Json(other),
        };
        self.set_user_field_state_if_changed(client, field, state, expires_at_ms)
    }

    fn index_user_key(&self, key_arc: &Arc<StateKey>) {
        let StateKey::UserField { client, field } = key_arc.as_ref() else {
            return;
        };
        if field.starts_with("pmksa:") {
            return;
        }
        if let Some(raw) = client.strip_prefix("eapol:") {
            let idx_field = format!("eapol:{field}");
            if let Some(mut inner) = self.field_key_index.get_mut(&idx_field) {
                inner.insert(raw.to_string(), key_arc.clone());
            } else {
                self.field_key_index
                    .entry(idx_field)
                    .or_default()
                    .insert(raw.to_string(), key_arc.clone());
            }
            return;
        }
        if let Some(mut inner) = self.field_key_index.get_mut(field.as_str()) {
            inner.insert(client.clone(), key_arc.clone());
        } else {
            self.field_key_index
                .entry(field.clone())
                .or_default()
                .insert(client.clone(), key_arc.clone());
        }
    }

    fn remove_user_key_index(&self, client: &str, field: &str) {
        if field.starts_with("pmksa:") {
            return;
        }
        if let Some(raw) = client.strip_prefix("eapol:") {
            let idx_field = format!("eapol:{field}");
            if let Some(mut inner) = self.field_key_index.get_mut(&idx_field) {
                inner.remove(raw);
            }
        } else if let Some(mut inner) = self.field_key_index.get_mut(field) {
            inner.remove(client);
        }
    }

    fn hot_pmk_key(&self, client: &str, ssid: &str) -> Option<Arc<StateKey>> {
        self.pmk_key_index
            .get(client)?
            .get(ssid)
            .cloned()
    }

    pub(crate) fn pmk_count_for_client(&self, client: &str) -> usize {
        self.pmk_ids_by_client.get(client).map_or(0, |v| v.len())
    }

    pub(crate) fn pmk_get_hot(
        &self,
        client: &str,
        ssid: &str,
        at_ms: u64,
    ) -> Option<serde_json::Value> {
        let key = self.hot_pmk_key(client, ssid)?;
        let entry = self.map.get(&key)?;
        if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
            return None;
        }
        Some(entry.value.to_json())
    }

    fn index_pmk_key(&self, key_arc: &Arc<StateKey>) {
        let StateKey::Pmk { client, pmkid } = key_arc.as_ref() else { return };
        self.pmk_key_index
            .entry(client.clone())
            .or_default()
            .insert(pmkid.clone(), key_arc.clone());
    }

    fn remove_pmk_key_index(&self, client: &str, pmkid: &str) {
        if let Some(mut inner) = self.pmk_key_index.get_mut(client) {
            inner.remove(pmkid);
        }
    }

    pub(crate) fn hot_pmksa_key(&self, ap_cn: &str, client_s: &str, iface: &str) -> Option<Arc<StateKey>> {
        self.pmksa_key_index
            .get(ap_cn)?
            .get(client_s)?
            .get(iface)
            .cloned()
    }

    fn index_pmksa_key(&self, key_arc: &Arc<StateKey>) {
        let StateKey::UserField { client, field } = key_arc.as_ref() else { return };
        let Some(ap) = client.strip_prefix("ap:") else { return };
        let Some(rest) = field.strip_prefix("pmksa:") else { return };
        let Some((mac, iface)) = rest.rsplit_once(':') else { return };
        self.pmksa_key_index
            .entry(ap.to_string())
            .or_default()
            .entry(mac.to_string())
            .or_default()
            .insert(iface.to_string(), key_arc.clone());
    }

    fn remove_pmksa_key_index(&self, key: &StateKey) {
        let StateKey::UserField { client, field } = key else { return };
        let Some(ap) = client.strip_prefix("ap:") else { return };
        let Some(rest) = field.strip_prefix("pmksa:") else { return };
        let Some((mac, iface)) = rest.rsplit_once(':') else { return };
        if let Some(mut by_client) = self.pmksa_key_index.get_mut(ap) {
            if let Some(by_iface) = by_client.get_mut(mac) {
                by_iface.remove(iface);
            }
        }
    }

    /// Like `set_local`, but returns the produced update (used by state API
    /// and tests that need the version).
    pub fn set_local_update(
        &self,
        key: StateKey,
        value: serde_json::Value,
        expires_at_ms: Option<u64>,
    ) -> StateUpdate {
        let version = Version {
            timestamp_ms: now_ms(),
            controller_id: self.controller_id.clone(),
            seq: self.seq.fetch_add(1, Ordering::SeqCst) + 1,
        };
        let update = StateUpdate {
            key: key.clone(),
            value: value.clone(),
            version: version.clone(),
            expires_at_ms,
        };
        let state_value = StateValue::from_value(&key, value);
        self.apply_local(key, state_value, version, expires_at_ms, true, true);
        update
    }

    /// Apply a local write only when the JSON value changes; expiry refresh
    /// alone does not force a version bump/peer update.
    pub fn set_local_if_value_changed(
        &self,
        key: StateKey,
        value: serde_json::Value,
        expires_at_ms: Option<u64>,
    ) -> bool {
        let new_value = StateValue::from_value(&key, value);
        if let Some(existing) = self.map.get(&key) {
            if existing.value.as_ref() == &new_value {
                return false;
            }
        }
        self.apply_new_local(key, new_value, expires_at_ms, true, true);
        true
    }

    pub(crate) fn batch(&self) -> StateBatch<'_> {
        StateBatch { store: self, updates: Vec::with_capacity(8) }
    }

    /// Apply an already-typed local value without JSON conversion.
    pub fn set_state_local(
        &self,
        key: StateKey,
        value: StateValue,
        expires_at_ms: Option<u64>,
    ) {
        self.apply_new_local(key, value, expires_at_ms, true, true);
    }

    /// Apply an already-typed local value only when it differs.
    pub fn set_state_if_changed(
        &self,
        key: StateKey,
        value: StateValue,
        expires_at_ms: Option<u64>,
    ) -> bool {
        if let Some(existing) = self.map.get(&key) {
            if existing.value.as_ref() == &value {
                return false;
            }
        }
        self.apply_new_local(key, value, expires_at_ms, true, true);
        true
    }

    pub fn set_identity_record(
        &self,
        client: &str,
        record: IdentityRecord,
        expires_at_ms: Option<u64>,
    ) -> bool {
        let value = StateValue::Identity(record);
        if let Some(key) = self.hot_user_key("identity", client) {
            if let Some(existing) = self.map.get(&key) {
                if existing.value.as_ref() == &value {
                    return false;
                }
            }
            self.apply_new_local_arc(key, value, expires_at_ms, true, true);
            return true;
        }
        self.set_state_if_changed(
            StateKey::UserField { client: client.to_string(), field: "identity".into() },
            value,
            expires_at_ms,
        )
    }

    pub fn set_pmk_record(
        &self,
        client: &str,
        ssid: &str,
        record: PmkRecord,
        expires_at_ms: Option<u64>,
    ) {
        let value = StateValue::Pmk(record);
        if let Some(key) = self.hot_pmk_key(client, ssid) {
            self.apply_new_local_arc(key, value, expires_at_ms, true, true);
            return;
        }
        self.set_state_local(
            StateKey::Pmk { client: client.to_string(), pmkid: ssid.to_string() },
            value,
            expires_at_ms,
        );
    }

    pub fn set_eap_auth_at(&self, client: &str, at_ms: u64, expires_at_ms: Option<u64>) {
        let value = StateValue::EapAuthAt(at_ms);
        if let Some(key) = self.hot_user_key("eap_auth_at", client) {
            self.apply_new_local_arc(key, value, expires_at_ms, true, true);
            return;
        }
        self.set_state_local(
            StateKey::UserField { client: client.to_string(), field: "eap_auth_at".into() },
            value,
            expires_at_ms,
        );
    }

    /// Direct M1 record read without materializing JSON/hex on the accept
    /// hot path. Returns (anonce, rc, `at_ms`).
    pub fn m1_lookup(&self, client: &str, at_ms: u64) -> Option<([u8; 32], u64, u64)> {
        let key = self.hot_user_key("eapol:m1", client)?;
        let entry = self.map.get(&key)?;
        if entry.expires_at_ms.is_some_and(|e| e <= at_ms) {
            return None;
        }
        if let StateValue::M1(r) = entry.value.as_ref() {
            return Some((r.anonce, r.rc, r.at_ms));
        }
        let v = entry.value.to_json();
        let rc = v.get("rc").and_then(serde_json::Value::as_u64).unwrap_or(0);
        let at_ms = v.get("at_ms").and_then(serde_json::Value::as_u64).unwrap_or(0);
        let Some(anonce_s) = v.get("anonce").and_then(|a| a.as_str()) else {
            // Invalidation tombstone: no ANonce, but preserve the replay
            // counter so the next handshake bumps it.
            return if at_ms == 0 { Some(([0u8; 32], rc, 0)) } else { None };
        };
        if anonce_s.len() != 64 {
            return None;
        }
        let mut anonce = [0u8; 32];
        for i in 0..32 {
            anonce[i] = u8::from_str_radix(&anonce_s[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some((anonce, rc, at_ms))
    }

    pub fn set_m1_record(&self, client: &str, record: M1Record, expires_at_ms: Option<u64>) {
        let value = StateValue::M1(record);
        if let Some(key) = self.hot_user_key("eapol:m1", client) {
            self.apply_new_local_arc(key, value, expires_at_ms, true, true);
            return;
        }
        self.set_state_local(
            StateKey::UserField { client: format!("eapol:{client}"), field: "m1".into() },
            value,
            expires_at_ms,
        );
    }

    pub fn eapol_tx_replay(&self, client: &str, at_ms: u64) -> Option<u64> {
        let key = self.hot_user_key("eapol:tx_replay", client)?;
        let entry = self.map.get(&key)?;
        if entry.expires_at_ms.is_some_and(|e| e <= at_ms) {
            return None;
        }
        entry.value.as_u64()
    }

    pub fn set_tx_replay(&self, client: &str, rc: u64, expires_at_ms: Option<u64>) {
        let value = StateValue::TxReplay(rc);
        if let Some(key) = self.hot_user_key("eapol:tx_replay", client) {
            self.apply_new_local_arc(key, value, expires_at_ms, true, true);
            return;
        }
        self.set_state_local(
            StateKey::UserField { client: format!("eapol:{client}"), field: "tx_replay".into() },
            value,
            expires_at_ms,
        );
    }

    pub fn set_u64_field(&self, client: &str, field: &str, value: u64, expires_at_ms: Option<u64>) {
        self.set_state_local(
            StateKey::UserField { client: client.to_string(), field: field.to_string() },
            StateValue::U64(value),
            expires_at_ms,
        );
    }

    pub fn set_null_field(&self, client: &str, field: &str) {
        self.set_state_local(
            StateKey::UserField { client: client.to_string(), field: field.to_string() },
            StateValue::Null,
            None,
        );
    }

    pub fn set_acct_record(&self, client: &str, record: AcctRecord, expires_at_ms: Option<u64>) {
        self.set_state_local(
            StateKey::UserField { client: client.to_string(), field: "acct".into() },
            StateValue::Acct(record),
            expires_at_ms,
        );
    }

    pub fn set_radius_session_record(
        &self,
        client: &str,
        record: RadiusSessionRecord,
        expires_at_ms: Option<u64>,
    ) {
        self.set_state_local(
            StateKey::UserField { client: client.to_string(), field: "radius_session".into() },
            StateValue::RadiusSession(record),
            expires_at_ms,
        );
    }

    /// Specialized PMKSA record write: avoids generic key parsing/index
    /// scanning and shares the Arc<StateKey> with the per-client index.
    pub fn set_pmksa(
        &self,
        ap_cn: &str,
        client_s: &str,
        iface: &str,
        value: serde_json::Value,
        expires_at_ms: Option<u64>,
    ) {
        let key = StateKey::UserField {
            client: format!("ap:{ap_cn}"),
            field: format!("pmksa:{client_s}:{iface}"),
        };
        let state_value = StateValue::from_value(&key, value);
        self.set_pmksa_state(ap_cn, client_s, iface, state_value, expires_at_ms);
    }

    pub fn set_pmksa_record(
        &self,
        ap_cn: &str,
        client_s: &str,
        iface: &str,
        record: PmksaRecord,
        expires_at_ms: Option<u64>,
    ) {
        self.set_pmksa_state(
            ap_cn,
            client_s,
            iface,
            StateValue::Pmksa(record),
            expires_at_ms,
        );
    }

    fn set_pmksa_state(
        &self,
        ap_cn: &str,
        client_s: &str,
        iface: &str,
        state_value: StateValue,
        expires_at_ms: Option<u64>,
    ) {
        let key = self.hot_pmksa_key(ap_cn, client_s, iface).unwrap_or_else(|| {
            Arc::new(StateKey::UserField {
                client: format!("ap:{ap_cn}"),
                field: format!("pmksa:{client_s}:{iface}"),
            })
        });
        self.apply_new_local_arc(key, state_value, expires_at_ms, true, true);
    }

    /// Compare the stored RADIUS identity without building/cloning a JSON
    /// value or version (lets repeated reauth skip the identity write).
    pub fn identity_matches(
        &self,
        client: &str,
        radius_user: &str,
        outer_identity: &str,
        at_ms: u64,
    ) -> bool {
        let Some(key) = self.hot_user_key("identity", client) else { return false };
        let Some(entry) = self.map.get(&key) else { return false };
        if entry.expires_at_ms.is_some_and(|e| e <= at_ms) {
            return false;
        }
        let a = entry.value.get_str("radius_user").unwrap_or("");
        let b = entry.value.get_str("outer_identity").unwrap_or("");
        a == radius_user && b == outer_identity
    }

    /// Read one boolean sub-field of a client field without cloning the
    /// whole JSON object (hot EAP/assoc checks).
    pub fn user_field_bool(
        &self,
        client: &str,
        field: &str,
        sub: &str,
        at_ms: u64,
    ) -> Option<bool> {
        let key = self.hot_user_key(field, client)?;
        let entry = self.map.get(&key)?;
        if entry.expires_at_ms.is_some_and(|e| e <= at_ms) {
            return None;
        }
        if sub.is_empty() { entry.value.as_bool() } else { entry.value.get_bool(sub) }
    }

    pub fn user_field_u64(
        &self,
        client: &str,
        field: &str,
        sub: &str,
        at_ms: u64,
    ) -> Option<u64> {
        let key = self.hot_user_key(field, client)?;
        let entry = self.map.get(&key)?;
        if entry.expires_at_ms.is_some_and(|e| e <= at_ms) {
            return None;
        }
        if sub.is_empty() { entry.value.as_u64() } else { entry.value.get_u64(sub) }
    }

    /// Apply a local write only when the value or expiry actually changes.
    /// Avoids version churn, peer traffic, and index dirtying for idempotent
    /// per-association field writes at 40k auth/s.
    pub fn set_local_if_changed(
        &self,
        key: StateKey,
        value: serde_json::Value,
        expires_at_ms: Option<u64>,
    ) -> bool {
        let new_value = StateValue::from_value(&key, value);
        match self.map.get(&key) {
            Some(existing) => {
                if existing.value.as_ref() == &new_value && existing.expires_at_ms == expires_at_ms {
                    return false;
                }
            }
            None if matches!(new_value, StateValue::Null) && expires_at_ms.is_none() => {
                // No stale row to tombstone when the field was never set.
                return false;
            }
            None => {}
        }
        self.apply_new_local(key, new_value, expires_at_ms, true, true);
        true
    }

    /// Typed hot user-field write that skips unchanged values/expiries and
    /// never creates an absent null tombstone. Reuses the indexed key Arc.
    pub fn set_user_field_state_if_changed(
        &self,
        client: &str,
        field: &str,
        value: StateValue,
        expires_at_ms: Option<u64>,
    ) -> bool {
        if let Some(key) = self.hot_user_key(field, client) {
            if let Some(existing) = self.map.get(&key) {
                if existing.value.as_ref() == &value && existing.expires_at_ms == expires_at_ms {
                    return false;
                }
            }
            self.apply_new_local_arc(key, value, expires_at_ms, true, true);
            return true;
        }
        if matches!(value, StateValue::Null) && expires_at_ms.is_none() {
            return false;
        }
        self.apply_new_local(
            StateKey::UserField {
                client: client.to_string(),
                field: field.to_string(),
            },
            value,
            expires_at_ms,
            true,
            true,
        );
        true
    }

    /// Like `set_user_field_state_if_changed`, but skips a rewrite when only
    /// the expiry would be extended by less than the refresh slack.
    pub(crate) fn set_user_field_state_if_changed_refresh(
        &self,
        client: &str,
        field: &str,
        value: StateValue,
        expires_at_ms: Option<u64>,
    ) -> bool {
        if let Some(key) = self.hot_user_key(field, client) {
            if let Some(existing) = self.map.get(&key) {
                if existing.value.as_ref() == &value {
                    match (existing.expires_at_ms, expires_at_ms) {
                        (Some(old), Some(new))
                            if old >= new.saturating_sub(TTL_REFRESH_SLACK_MS) =>
                        {
                            return false;
                        }
                        (None, None) => return false,
                        _ => {}
                    }
                }
            }
            self.apply_new_local_arc(key, value, expires_at_ms, true, true);
            return true;
        }
        self.set_user_field_state_if_changed(client, field, value, expires_at_ms)
    }

    /// Like `set_user_field_state_if_changed_refresh` for string values,
    /// avoiding a new String allocation when the value is unchanged.
    pub(crate) fn set_user_field_str_if_changed_refresh(
        &self,
        client: &str,
        field: &str,
        value: &str,
        expires_at_ms: Option<u64>,
    ) -> bool {
        if let Some(key) = self.hot_user_key(field, client) {
            if let Some(existing) = self.map.get(&key) {
                if existing.value.as_str() == Some(value) {
                    match (existing.expires_at_ms, expires_at_ms) {
                        (Some(old), Some(new))
                            if old >= new.saturating_sub(TTL_REFRESH_SLACK_MS) =>
                        {
                            return false;
                        }
                        (None, None) => return false,
                        _ => {}
                    }
                }
            }
            self.apply_new_local_arc(
                key,
                StateValue::Json(serde_json::Value::String(value.to_string())),
                expires_at_ms,
                true,
                true,
            );
            return true;
        }
        self.set_user_field_state_if_changed(
            client,
            field,
            StateValue::Json(serde_json::Value::String(value.to_string())),
            expires_at_ms,
        )
    }

    /// Local replacement that does not queue the update for peer sync. Used
    /// by dataplane worker processes to mirror their shard's crypto snapshot
    /// into a process-local `StateStore` without growing a pending queue.
    pub fn replace_local(
        &self,
        key: StateKey,
        value: serde_json::Value,
        expires_at_ms: Option<u64>,
    ) {
        let version = Version {
            timestamp_ms: now_ms(),
            controller_id: self.controller_id.clone(),
            seq: self.seq.fetch_add(1, Ordering::SeqCst) + 1,
        };
        let state_value = StateValue::from_value(&key, value);
        self.apply_local(key, state_value, version, expires_at_ms, false, false);
    }

    /// Apply an update received from the peer. Does not re-queue it.
    pub fn apply_remote(&self, update: StateUpdate) -> bool {
        let state_value = StateValue::from_value(&update.key, update.value);
        self.apply_local(
            update.key,
            state_value,
            update.version,
            update.expires_at_ms,
            false,
            true,
        )
    }

    /// Apply a typed update received from the peer without JSON conversion.
    pub(crate) fn apply_remote_typed(&self, update: TypedStateUpdate) -> bool {
        self.apply_local(
            update.key,
            update.value,
            update.version,
            update.expires_at_ms,
            false,
            true,
        )
    }

    fn apply_local(
        &self,
        key: StateKey,
        value: StateValue,
        version: Version,
        expires_at_ms: Option<u64>,
        queue: bool,
        track: bool,
    ) -> bool {
        self.apply_local_arc(Arc::new(key), value, version, expires_at_ms, queue, track)
    }

    fn apply_local_arc(
        &self,
        key_arc: Arc<StateKey>,
        value: StateValue,
        version: Version,
        expires_at_ms: Option<u64>,
        queue: bool,
        track: bool,
    ) -> bool {
        let stored = StoredValue {
            value: Arc::new(value),
            version,
            expires_at_ms,
            persist_dirty: false,
        };
        let mut counts = MutationCounts::default();
        let applied = self.apply_stored_arc(key_arc, stored, expires_at_ms, queue, track, &mut counts);
        if applied {
            self.apply_mutation_counts(&counts);
        }
        applied
    }

    fn apply_mutation_counts(&self, counts: &MutationCounts) {
        if counts.mutation == 0 {
            return;
        }
        self.dirty.store(true, Ordering::SeqCst);
        self.mutation_seq.fetch_add(counts.mutation, Ordering::SeqCst);
        if counts.tk != 0 {
            self.tk_mutation_seq.fetch_add(counts.tk, Ordering::SeqCst);
        }
        if counts.crypto != 0 {
            self.crypto_mutation_seq.fetch_add(counts.crypto, Ordering::SeqCst);
        }
        if counts.owner != 0 {
            self.owner_mutation_seq.fetch_add(counts.owner, Ordering::SeqCst);
        }
        if counts.acl != 0 {
            self.acl_mutation_seq.fetch_add(counts.acl, Ordering::SeqCst);
        }
        if counts.client != 0 {
            self.client_mutation_seq.fetch_add(counts.client, Ordering::SeqCst);
        }
        if counts.config != 0 {
            self.config_mutation_seq.fetch_add(counts.config, Ordering::SeqCst);
        }
    }

    fn apply_stored_arc(
        &self,
        key_arc: impl std::borrow::Borrow<Arc<StateKey>>,
        stored: impl std::borrow::Borrow<StoredValue>,
        expires_at_ms: Option<u64>,
        queue: bool,
        track: bool,
        counts: &mut MutationCounts,
    ) -> bool {
        let key_arc = key_arc.borrow();
        let stored = stored.borrow();
        let mut value_changed = true;
        let mut persist_dirty_changed = false;
        let should_apply = {
            use dashmap::mapref::entry::Entry;
            match self.map.entry(key_arc.clone()) {
                Entry::Occupied(mut e) => {
                    if stored.version > e.get().version {
                        let was_dirty = e.get().persist_dirty;
                        value_changed = e.get().value != stored.value;
                        let mut next = stored.clone();
                        next.persist_dirty = track || was_dirty;
                        persist_dirty_changed = track && !was_dirty;
                        e.insert(next);
                        true
                    } else {
                        false
                    }
                }
                Entry::Vacant(e) => {
                    let mut next = stored.clone();
                    next.persist_dirty = track;
                    persist_dirty_changed = track;
                    e.insert(next);
                    self.index_user_key(key_arc);
                    self.index_pmk_key(key_arc);
                    self.index_pmksa_key(key_arc);
                    true
                }
            }
        };
        if should_apply {
            if persist_dirty_changed {
                self.persist_shard(key_arc)
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push_back(key_arc.clone());
            }
            if queue {
                let was_empty = {
                    let mut pending = self.pending_shard(key_arc).lock().unwrap();
                    let was_empty = pending.is_empty();
                    pending.push_back(PendingUpdate {
                        key: key_arc.clone(),
                        value: stored.value.clone(),
                        version: stored.version.clone(),
                        expires_at_ms,
                    });
                    was_empty
                };
                if was_empty {
                    self.pending_notify.notify_one();
                }
            }
            counts.mutation += 1;
            match key_arc.as_ref() {
                StateKey::UserField { client, field } => {
                    let is_ap = client.strip_prefix("ap:");
                    let is_mac = is_client_mac(client);
                    let field_str = field.as_str();
                    let field_is_tk = field_str == "tk";
                    if field_is_tk {
                        counts.tk += 1;
                    }
                    if field_is_tk
                        || matches!(field_str, "open_bss" | "vlan" | "raw_chunk_size")
                        || (is_ap.is_some()
                            && (field_str == "fleet"
                                || field_str == "endpoint"
                                || field.starts_with("profile:")))
                    {
                        counts.crypto += 1;
                    }
                    let owner_key = field_str == "owner"
                        || field_str == "ap"
                        || (is_ap.is_some()
                            && (field_str == "pair" || field.starts_with("bfd:")))
                        || (client == "ha" && field_str == "controllers")
                        || (client.starts_with("controller:") && field_str == "uplink");
                    if value_changed && owner_key {
                        counts.owner += 1;
                    }
                    if field_str == "client_role"
                        || (client.starts_with("client-role:") && field_str == "config")
                    {
                        counts.acl += 1;
                    }
                    let client_relevant = if client == "ha" || client == "ra" || client.starts_with("controller:") {
                        true
                    } else if is_ap.is_some() {
                        matches!(field_str, "endpoint" | "fleet" | "pair" | "bss_map")
                            || field.starts_with("profile:")
                            || field.starts_with("bfd:")
                            || field.starts_with("ft_peer:")
                            || field.starts_with("pmksa:")
                    } else {
                        is_mac
                            && matches!(
                                field_str,
                                "ipv4" | "ipv6" | "ap" | "iface" | "owner" | "owner_epoch" | "vlan" | "band" | "ssid" | "first_ipv4" | "first_ipv6" | "last_seen" | "tk" | "ft_xxkey" | "assoc_ft" | "assoc_akm"
                                    | "assoc_at" | "assoc_clock" | "authorized_at_ms" | "pending_auth"
                                    | "dhcpv4_xid" | "dhcpv4_start" | "dhcpv4_offer" | "dhcpv4_ack" | "dhcpv4_nak" | "dhcpv4_requests"
                                    | "dhcpv6_xid" | "dhcpv6_start" | "dhcpv6_adv" | "dhcpv6_reply" | "dhcpv6_nolease" | "dhcpv6_requests"
                                    | "rs" | "ra" | "rs_count" | "local_rs"
                                    | "eap_start_at" | "eap_auth_at" | "auth_method" | "auth_at_ms" | "auth_failures"
                                    | "first_arp_at" | "first_nd_at"
                                    | "last_disconnect" | "disconnect_count" | "fast_reconnects"
                                    | "session_reset" | "client_role"
                                    | "oui_vendor" | "mac_randomized" | "dhcp_fingerprint" | "dhcpv6_fingerprint" | "mdns_fingerprint"
                            )
                    };
                    if client_relevant {
                        counts.client += 1;
                    }
                    if let Some(ap) = is_ap {
                        let bucket = if field.starts_with("pmksa:") {
                            &self.ap_pmksa_entries
                        } else {
                            &self.ap_config_entries
                        };
                        bucket
                            .entry(ap.to_string())
                            .or_default()
                            .insert(field.clone(), stored.clone());
                        if field.starts_with("profile:") {
                            let aliases = self.ap_profile_by_iface.entry(ap.to_string()).or_default();
                            if let Some(v) = stored.value.get_str("ifname") {
                                aliases.insert(v.to_string(), field.clone());
                            }
                            if let Some(v) = stored.value.get_str("ifaces") {
                                aliases.insert(v.to_string(), field.clone());
                            }
                        }
                        if let Some(rest) = field.strip_prefix("pmksa:") {
                            if rest.len() > 17 && rest.as_bytes()[17] == b':' {
                                let mut entry = self
                                    .pmksa_by_client
                                    .entry(rest[..17].to_string())
                                    .or_default();
                                if !entry.iter().any(|k| k.as_ref() == key_arc.as_ref()) {
                                    entry.push(key_arc.clone());
                                }
                            }
                        }
                    } else if client.starts_with("dhcp4:") {
                        self.dhcp_entries.insert(key_arc.as_ref().clone(), stored.clone());
                    } else if client.starts_with("floorplan:") {
                        self.floorplan_entries.insert(key_arc.as_ref().clone(), stored.clone());
                    } else if !client.starts_with("eapol:") && !is_mac {
                        self.control_entries
                            .entry(client.clone())
                            .or_default()
                            .insert(field.clone(), stored.clone());
                    }
                    if snapshot_client_field(field) {
                        if let Some(mut set) = self.field_keys.get_mut(field_str) {
                            set.insert(client.clone());
                        } else {
                            self.field_keys
                                .entry(field.clone())
                                .or_default()
                                .insert(client.clone());
                        }
                    }
                    if track {
                        if matches!(field_str, "tk" | "open_bss" | "vlan" | "raw_chunk_size") {
                            if let Ok(mut set) = self.crypto_dirty.lock() {
                                if !set.contains(client) {
                                    set.insert(client.clone());
                                }
                            }
                        }
                        if field_str == "client_role" {
                            if let Ok(mut set) = self.acl_dirty.lock() {
                                if !set.contains(client) {
                                    set.insert(client.clone());
                                }
                            }
                        }
                        if client.starts_with("client-role:") && field_str == "config" {
                            self.acl_roles_dirty.store(true, Ordering::SeqCst);
                        }
                        if matches!(field_str, "ipv4" | "ipv6" | "ap" | "owner" | "vlan" | "band") {
                            if let Ok(mut set) = self.proxy_dirty.lock() {
                                if !set.contains(client) {
                                    set.insert(client.clone());
                                }
                            }
                        }
                        if client == "ra" {
                            if let Ok(mut set) = self.proxy_ra_dirty.lock() {
                                if !set.contains(key_arc.as_ref()) {
                                    set.insert(key_arc.as_ref().clone());
                                }
                            }
                        }
                        if (is_ap.is_some()
                            && (field_str == "pair"
                                || field_str == "fleet"
                                || field.starts_with("bfd:")))
                            || (client == "ha" && field_str == "controllers")
                            || (client.starts_with("controller:")
                                && (field_str == "uplink"
                                    || field_str == "local_ip"
                                    || field_str.starts_with("local_endpoint:")))
                        {
                            self.proxy_full_dirty.store(true, Ordering::SeqCst);
                        }
                    }
                    if client.starts_with("floorplan:")
                        || (is_ap.is_some()
                            && (matches!(field_str, "fleet" | "bss_map" | "bss" | "keyed_bss")
                                || field.starts_with("profile:")))
                    {
                        counts.config += 1;
                    }
                }
                StateKey::Pmk { client, pmkid } => {
                    // Hold the per-client index shard across both inserts so
                    // pmk_keys_for_client sees a consistent key set.
                    let mut ids = self.pmk_ids_by_client.entry(client.clone()).or_default();
                    ids.insert(pmkid.clone());
                    self.pmk_entries.insert(key_arc.clone(), stored.clone());
                }
            }
        }
        should_apply
    }

    fn apply_batch_arc(
        &self,
        updates: Vec<(Arc<StateKey>, StateValue, Option<u64>)>,
    ) -> usize {
        if updates.is_empty() {
            return 0;
        }
        // StateBatch coalesces duplicate keys when staging updates.
        let version = Version {
            timestamp_ms: now_ms(),
            controller_id: self.controller_id.clone(),
            seq: self.seq.fetch_add(1, Ordering::SeqCst) + 1,
        };
        let mut applied = 0usize;
        let mut counts = MutationCounts::default();
        let mut pending_updates = Vec::with_capacity(updates.len());
        for (key_arc, value, expires_at_ms) in updates {
            let stored = StoredValue {
                value: Arc::new(value),
                version: version.clone(),
                expires_at_ms,
                persist_dirty: false,
            };
            let value_arc = stored.value.clone();
            if self.apply_stored_arc(key_arc.clone(), stored, expires_at_ms, false, true, &mut counts) {
                applied += 1;
                pending_updates.push(PendingUpdate {
                    key: key_arc,
                    value: value_arc,
                    version: version.clone(),
                    expires_at_ms,
                });
            }
        }
        self.apply_mutation_counts(&counts);
        if !pending_updates.is_empty() {
            let mut notify = false;
            for update in pending_updates {
                let was_empty = {
                    let mut pending = self.pending_shard(&update.key).lock().unwrap();
                    let was_empty = pending.is_empty();
                    pending.push_back(update);
                    was_empty
                };
                notify |= was_empty;
            }
            if notify {
                self.pending_notify.notify_one();
            }
        }
        applied
    }

    fn note_key_change(&self, key: &StateKey) {
        let StateKey::UserField { client, field } = key else { return };
        if matches!(field.as_str(), "tk" | "open_bss" | "vlan" | "raw_chunk_size") {
            if let Ok(mut set) = self.crypto_dirty.lock() {
                if !set.contains(client) {
                    set.insert(client.clone());
                }
            }
        }
        if field == "client_role" {
            if let Ok(mut set) = self.acl_dirty.lock() {
                if !set.contains(client) {
                    set.insert(client.clone());
                }
            }
        }
        if client.starts_with("client-role:") && field == "config" {
            self.acl_roles_dirty.store(true, Ordering::SeqCst);
        }
        if proxy_client_field(field) {
            if let Ok(mut set) = self.proxy_dirty.lock() {
                if !set.contains(client) {
                    set.insert(client.clone());
                }
            }
        }
        if client == "ra" {
            if let Ok(mut set) = self.proxy_ra_dirty.lock() {
                if !set.contains(key) {
                    set.insert(key.clone());
                }
            }
        }
        if (client.starts_with("ap:")
            && (field == "pair" || field == "fleet" || field.starts_with("bfd:")))
            || (client == "ha" && field == "controllers")
            || (client.starts_with("controller:")
                && (field == "uplink"
                    || field == "local_ip"
                    || field.starts_with("local_endpoint:")))
        {
            self.proxy_full_dirty.store(true, Ordering::SeqCst);
        }
    }

    fn remove_key_indexes(&self, key: &StateKey) {
        if owner_relevant_key(key) {
            self.owner_mutation_seq.fetch_add(1, Ordering::SeqCst);
        }
        if let StateKey::UserField { client, field } = key {
            self.remove_user_key_index(client, field);
            if field.starts_with("pmksa:") {
                self.remove_pmksa_key_index(key);
            }
            if let Some(ap) = client.strip_prefix("ap:") {
                if field.starts_with("profile:") {
                    let old = self
                        .ap_config_entries
                        .get(ap)
                        .and_then(|m| m.get(field).map(|v| v.value.to_json()));
                    if let (Some(aliases), Some(old)) = (self.ap_profile_by_iface.get(ap), old) {
                        for key in ["ifname", "ifaces"] {
                            if let Some(alias) = old.get(key).and_then(|v| v.as_str()) {
                                let matches = aliases
                                    .get(alias)
                                    .is_some_and(|f| f.value().as_str() == field.as_str());
                                if matches {
                                    aliases.remove(alias);
                                }
                            }
                        }
                    }
                }
                let bucket = if field.starts_with("pmksa:") {
                    &self.ap_pmksa_entries
                } else {
                    &self.ap_config_entries
                };
                if let Some(map) = bucket.get(ap) {
                    map.remove(field);
                }
                if let Some(rest) = field.strip_prefix("pmksa:") {
                    if rest.len() > 17 && rest.as_bytes()[17] == b':' {
                        let client_key = rest[..17].to_string();
                        let mut remove_entry = false;
                        if let Some(mut keys) = self.pmksa_by_client.get_mut(&client_key) {
                            keys.retain(|k| k.as_ref() != key);
                            remove_entry = keys.is_empty();
                        }
                        if remove_entry {
                            self.pmksa_by_client.remove(&client_key);
                        }
                    }
                }
            } else if !client.starts_with("dhcp4:")
                && !client.starts_with("floorplan:")
                && !is_client_mac(client)
            {
                if let Some(map) = self.control_entries.get(client) {
                    map.remove(field);
                }
            }
            if snapshot_client_field(field) {
                if let Some(mut set) = self.field_keys.get_mut(field) {
                    set.remove(client);
                }
            }
        }
        self.dhcp_entries.remove(key);
        self.floorplan_entries.remove(key);
        if matches!(key, StateKey::Pmk { .. }) {
            self.remove_pmk(key);
        } else {
            self.pmk_entries.remove(key);
        }
    }

    pub fn take_crypto_dirty(&self) -> Vec<String> {
        self.crypto_dirty
            .lock()
            .map(|mut s| std::mem::take(&mut *s).into_iter().collect())
            .unwrap_or_default()
    }

    pub fn take_acl_dirty(&self) -> (Vec<String>, bool) {
        let clients = self
            .acl_dirty
            .lock()
            .map(|mut s| std::mem::take(&mut *s).into_iter().collect())
            .unwrap_or_default();
        let roles = self.acl_roles_dirty.swap(false, Ordering::SeqCst);
        (clients, roles)
    }

    pub fn take_proxy_dirty(&self) -> (Vec<String>, Vec<StateKey>, bool) {
        let clients = self
            .proxy_dirty
            .lock()
            .map(|mut s| std::mem::take(&mut *s).into_iter().collect())
            .unwrap_or_default();
        let ra = self
            .proxy_ra_dirty
            .lock()
            .map(|mut s| std::mem::take(&mut *s).into_iter().collect())
            .unwrap_or_default();
        let full = self.proxy_full_dirty.swap(false, Ordering::SeqCst);
        (clients, ra, full)
    }

    /// Snapshot only one client field, using the field-key index instead of
    /// scanning all 80k clients' fields.
    pub fn client_field_snapshot(&self, field: &str, at_ms: u64) -> Vec<StateUpdate> {
        let mut out = Vec::new();
        let Some(clients) = self.field_keys.get(field) else { return out };
        let clients: Vec<String> = clients.iter().cloned().collect();
        for client in clients {
            let key = StateKey::UserField { client, field: field.to_string() };
            if let Some(entry) = self.map.get(&key) {
                if entry.expires_at_ms.is_some_and(|x| x <= at_ms) {
                    continue;
                }
                out.push(StateUpdate {
                    key,
                    value: entry.value.to_json(),
                    version: entry.version.clone(),
                    expires_at_ms: entry.expires_at_ms,
                });
            }
        }
        out
    }

    /// Exact dictionary lookup of all control fields for one client id
    /// (e.g. "blacklist", "`client_action`", "vlan:100", "controller:controller0").
    pub fn user_field_entries(
        &self,
        client: &str,
        at_ms: u64,
    ) -> Vec<(String, serde_json::Value)> {
        let Some(map) = self.control_entries.get(client) else { return Vec::new() };
        let mut out = Vec::new();
        for entry in map.iter() {
            if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
                continue;
            }
            out.push((entry.key().clone(), entry.value.to_json()));
        }
        out
    }

    /// Control entries whose client id starts with `client_prefix`
    /// (e.g. "vlan:", "material:"). Control clients are few; this never
    /// touches client/AP state.
    pub fn control_prefix_entries(
        &self,
        client_prefix: &str,
        at_ms: u64,
    ) -> Vec<(String, String, serde_json::Value)> {
        let mut out = Vec::new();
        for client in &self.control_entries {
            if !client.key().starts_with(client_prefix) {
                continue;
            }
            let client_name = client.key().clone();
            for entry in client.value() {
                if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
                    continue;
                }
                out.push((client_name.clone(), entry.key().clone(), entry.value.to_json()));
            }
        }
        out
    }

    /// Monotonic counter incremented whenever a state entry changes.
    pub fn mutation_seq(&self) -> u64 {
        self.mutation_seq.load(Ordering::SeqCst)
    }

    /// Counter for proxy/client-table relevant updates only (excludes PMKs,
    /// RADIUS accounting chatter, telemetry, etc.).
    pub fn client_mutation_seq(&self) -> u64 {
        self.client_mutation_seq.load(Ordering::SeqCst)
    }

    /// Monotonic counter incremented whenever any client `tk` entry changes.
    pub fn tk_mutation_seq(&self) -> u64 {
        self.tk_mutation_seq.load(Ordering::SeqCst)
    }

    /// Monotonic counter incremented whenever a client's dataplane crypto
    /// state (`tk` or `open_bss`) changes.
    pub fn crypto_mutation_seq(&self) -> u64 {
        self.crypto_mutation_seq.load(Ordering::SeqCst)
    }

    pub fn owner_mutation_seq(&self) -> u64 {
        self.owner_mutation_seq.load(Ordering::SeqCst)
    }

    /// Force dataplane workers to reshard crypto ownership. Used after a
    /// bulk state load so workers receive the final owner/TK snapshot once
    /// every replicated field is present.
    pub fn request_crypto_resync(&self) {
        self.owner_mutation_seq.fetch_add(1, Ordering::SeqCst);
    }

    pub fn acl_mutation_seq(&self) -> u64 {
        self.acl_mutation_seq.load(Ordering::SeqCst)
    }

    pub fn get(&self, key: &StateKey, at_ms: u64) -> Option<serde_json::Value> {
        let entry = self.map.get(key)?;
        if let Some(exp) = entry.expires_at_ms {
            if exp <= at_ms {
                return None;
            }
        }
        Some(entry.value.to_json())
    }

    /// Like `get`, but also returns the transport version that produced the
    /// value (used for audit metadata, not for config revisioning).
    pub fn get_update(&self, key: &StateKey, at_ms: u64) -> Option<StateUpdate> {
        let entry = self.map.get(key)?;
        if let Some(exp) = entry.expires_at_ms {
            if exp <= at_ms {
                return None;
            }
        }
        Some(StateUpdate {
            key: key.clone(),
            value: entry.value.to_json(),
            version: entry.version.clone(),
            expires_at_ms: entry.expires_at_ms,
        })
    }

    /// AP-scoped user fields with a given prefix (profiles, `bss_map`, etc).
    pub fn ap_user_fields(
        &self,
        ap_cn: &str,
        field_prefix: &str,
        at_ms: u64,
    ) -> Vec<(String, serde_json::Value)> {
        let bucket = if field_prefix.starts_with("pmksa:") {
            &self.ap_pmksa_entries
        } else {
            &self.ap_config_entries
        };
        let Some(map) = bucket.get(ap_cn) else { return Vec::new() };
        let mut out = Vec::new();
        for entry in map.iter() {
            if !entry.key().starts_with(field_prefix) {
                continue;
            }
            if let Some(exp) = entry.expires_at_ms {
                if exp <= at_ms {
                    continue;
                }
            }
            out.push((entry.key().clone(), entry.value.to_json()));
        }
        out
    }

    /// Number of indexed PMKSA keys for one client (fast prune skip check).
    pub fn pmksa_count_for_client(&self, client: &str) -> usize {
        self.pmksa_by_client.get(client).map_or(0, |v| v.len())
    }

    /// All live AP-scoped PMKSA keys targeting one client MAC. Direct
    /// dictionary lookup by client; never scans AP or client state.
    pub fn pmksa_keys_for_client(&self, client: &str, at_ms: u64) -> Vec<StateKey> {
        let Some(keys) = self.pmksa_by_client.get(client) else { return Vec::new() };
        let mut out = Vec::new();
        for key in keys.iter() {
            if let Some(entry) = self.map.get(key) {
                if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
                    continue;
                }
                out.push(key.as_ref().clone());
            }
        }
        out
    }

    /// Direct dictionary lookup of one AP profile by netdev name or uci
    /// iface alias. Returns the live resolved profile value.
    pub fn ap_profile_by_iface(
        &self,
        ap_cn: &str,
        iface: &str,
        at_ms: u64,
    ) -> Option<serde_json::Value> {
        let aliases = self.ap_profile_by_iface.get(ap_cn)?;
        let config = self.ap_config_entries.get(ap_cn)?;
        let field = aliases.get(iface)?;
        let entry = config.get(field.value().as_str())?;
        if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
            return None;
        }
        Some(entry.value.to_json())
    }

    /// One string field of the live AP profile for an iface/alias, without
    /// cloning the whole profile JSON on the per-EAP-round hot path.
    pub fn ap_profile_str(
        &self,
        ap_cn: &str,
        iface: &str,
        key: &str,
        at_ms: u64,
    ) -> Option<String> {
        let aliases = self.ap_profile_by_iface.get(ap_cn)?;
        let config = self.ap_config_entries.get(ap_cn)?;
        let field = aliases.get(iface)?;
        let entry = config.get(field.value().as_str())?;
        if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
            return None;
        }
        entry.value.get_str(key).map(String::from)
    }

    /// Direct lookup of a non-client control field (e.g. "blacklist"/mac)
    /// without constructing a `StateKey` or allocating client/field strings.
    pub fn control_field(
        &self,
        client: &str,
        field: &str,
        at_ms: u64,
    ) -> Option<serde_json::Value> {
        let map = self.control_entries.get(client)?;
        let entry = map.get(field)?;
        if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
            return None;
        }
        Some(entry.value.to_json())
    }

    /// Direct lookup of an AP-scoped field without StateKey/String
    /// allocations on the agent/EAP hot path.
    pub fn ap_field_get(
        &self,
        ap_cn: &str,
        field: &str,
        at_ms: u64,
    ) -> Option<serde_json::Value> {
        let bucket = if field.starts_with("pmksa:") {
            &self.ap_pmksa_entries
        } else {
            &self.ap_config_entries
        };
        let map = bucket.get(ap_cn)?;
        let entry = map.get(field)?;
        if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
            return None;
        }
        Some(entry.value.to_json())
    }

    pub(crate) fn ap_field_with<R>(
        &self,
        ap_cn: &str,
        field: &str,
        at_ms: u64,
        f: impl FnOnce(&StateValue) -> R,
    ) -> Option<R> {
        let bucket = if field.starts_with("pmksa:") {
            &self.ap_pmksa_entries
        } else {
            &self.ap_config_entries
        };
        let map = bucket.get(ap_cn)?;
        let entry = map.get(field)?;
        if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
            return None;
        }
        Some(f(&entry.value))
    }

    pub(crate) fn ap_field_mac_in_map(
        &self,
        ap_cn: &str,
        field: &str,
        map_key: &str,
        at_ms: u64,
    ) -> Option<[u8; 6]> {
        self.ap_field_with(ap_cn, field, at_ms, |value| {
            value
                .get_str(map_key)
                .and_then(crate::splitmac::parse_mac)
        })
        .flatten()
    }

    /// Look up `map_key` inside an AP field that holds a JSON object, e.g.
    /// `keyed_bss/bss_map` ifname -> MAC, without cloning the whole map.
    pub fn ap_field_str_in_map(
        &self,
        ap_cn: &str,
        field: &str,
        map_key: &str,
        at_ms: u64,
    ) -> Option<String> {
        let map = self.ap_config_entries.get(ap_cn)?;
        let entry = map.get(field)?;
        if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
            return None;
        }
        entry.value.get_str(map_key).map(String::from)
    }

    /// AP-scoped field keys whose field name starts with `field_prefix`.
    /// Direct dictionary lookup by AP; never scans client state.
    pub fn ap_user_field_keys(&self, field_prefix: &str, at_ms: u64) -> Vec<StateKey> {
        let bucket = if field_prefix.starts_with("pmksa:") {
            &self.ap_pmksa_entries
        } else {
            &self.ap_config_entries
        };
        let mut out = Vec::new();
        for ap in bucket {
            for entry in ap.value() {
                if !entry.key().starts_with(field_prefix) {
                    continue;
                }
                if let Some(exp) = entry.expires_at_ms {
                    if exp <= at_ms {
                        continue;
                    }
                }
                out.push(StateKey::UserField {
                    client: format!("ap:{}", ap.key()),
                    field: entry.key().clone(),
                });
            }
        }
        out
    }

    /// Distinct AP names present in AP-scoped state.
    pub fn ap_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .ap_config_entries
            .iter()
            .map(|e| e.key().clone())
            .collect();
        for ap in &self.ap_pmksa_entries {
            if !out.contains(ap.key()) {
                out.push(ap.key().clone());
            }
        }
        out.sort();
        out.dedup();
        out
    }

    fn remove_pmk(&self, key: &StateKey) {
        let StateKey::Pmk { client, pmkid } = key else {
            return;
        };
        self.remove_pmk_key_index(client, pmkid);
        if let Some(mut ids) = self.pmk_ids_by_client.get_mut(client) {
            self.pmk_entries.remove(key);
            ids.remove(pmkid);
            let empty = ids.is_empty();
            drop(ids);
            if empty {
                self.pmk_ids_by_client.remove_if(client, |_, set| set.is_empty());
            }
        } else {
            self.pmk_entries.remove(key);
        }
    }

    /// State keys of all live PMK records for one client.
    pub fn pmk_keys_for_client(&self, client: &str, at_ms: u64) -> Vec<StateKey> {
        let Some(ids) = self.pmk_ids_by_client.get(client) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for pmkid in ids.iter() {
            let key = StateKey::Pmk { client: client.to_string(), pmkid: pmkid.clone() };
            if let Some(entry) = self.pmk_entries.get(&key) {
                if entry.expires_at_ms.is_some_and(|exp| exp <= at_ms) {
                    continue;
                }
                out.push(key);
            }
        }
        out
    }

    /// Earliest expiry among floorplan and AP fleet-position entries that
    /// feed the neighbor topology cache. None means all are non-expiring.
    pub(crate) fn topology_min_expiry(&self, at_ms: u64) -> Option<u64> {
        let mut min: Option<u64> = None;
        let mut note = |exp: u64| {
            if exp > at_ms {
                min = Some(min.map_or(exp, |m| m.min(exp)));
            }
        };
        for entry in &self.floorplan_entries {
            if let Some(exp) = entry.expires_at_ms {
                note(exp);
            }
        }
        for ap in &self.ap_config_entries {
            if let Some(entry) = ap.value().get("fleet") {
                if let Some(exp) = entry.expires_at_ms {
                    note(exp);
                }
            }
        }
        min
    }

    /// PMK records for one client (fallback lookup without scanning all state).
    pub fn pmk_updates_for_client(&self, client: &str, at_ms: u64) -> Vec<StateUpdate> {
        let mut out = Vec::new();
        for key in self.pmk_keys_for_client(client, at_ms) {
            if let Some(entry) = self.pmk_entries.get(&key) {
                out.push(StateUpdate {
                    key,
                    value: entry.value.to_json(),
                    version: entry.version.clone(),
                    expires_at_ms: entry.expires_at_ms,
                });
            }
        }
        out
    }

    /// Snapshot only client/proxy/AP relevant entries. This keeps the proxy
    /// slow path off the full telemetry/PMK state map at fleet scale.
    pub fn client_snapshot(&self, at_ms: u64) -> Vec<StateUpdate> {
        let mut out = Vec::new();
        for entry in &self.map {
            if !client_relevant_key(entry.key()) {
                continue;
            }
            if let Some(exp) = entry.expires_at_ms {
                if exp <= at_ms {
                    continue;
                }
            }
            out.push(StateUpdate {
                key: entry.key().as_ref().clone(),
                value: entry.value.to_json(),
                version: entry.version.clone(),
                expires_at_ms: entry.expires_at_ms,
            });
        }
        out
    }

    /// Snapshot floorplan configuration entries only.
    pub fn floorplan_snapshot(&self, at_ms: u64) -> Vec<StateUpdate> {
        let mut out = Vec::new();
        for entry in &self.floorplan_entries {
            if let Some(exp) = entry.expires_at_ms {
                if exp <= at_ms { continue; }
            }
            out.push(StateUpdate {
                key: entry.key().clone(),
                value: entry.value.to_json(),
                version: entry.version.clone(),
                expires_at_ms: entry.expires_at_ms,
            });
        }
        out
    }

    /// Snapshot managed `DHCPv4` lease records only.
    pub fn dhcp_snapshot(&self, at_ms: u64) -> Vec<StateUpdate> {
        let mut out = Vec::new();
        for entry in &self.dhcp_entries {
            if let Some(exp) = entry.expires_at_ms {
                if exp <= at_ms { continue; }
            }
            out.push(StateUpdate {
                key: entry.key().clone(),
                value: entry.value.to_json(),
                version: entry.version.clone(),
                expires_at_ms: entry.expires_at_ms,
            });
        }
        out
    }

    /// Return and remove expired entries. Called periodically by the controller.
    pub fn expire(&self, at_ms: u64) -> usize {
        let keys: Vec<(StateKey, Version)> = self
            .map
            .iter()
            .filter(|e| e.expires_at_ms.is_some_and(|x| x <= at_ms))
            .map(|e| (e.key().as_ref().clone(), e.version.clone()))
            .collect();
        let mut removed = 0usize;
        for (k, version) in &keys {
            let entry = match self.map.entry(Arc::new(k.clone())) {
                dashmap::Entry::Occupied(e) => e,
                dashmap::Entry::Vacant(_) => continue,
            };
            // Only remove the exact expired version; a concurrent refresh
            // must survive. Holding the map shard guard across index updates
            // serializes against apply_update's map.insert.
            if entry.get().version != *version {
                continue;
            }
            self.remove_key_indexes(k);
            if client_relevant_key(k) {
                self.client_mutation_seq.fetch_add(1, Ordering::SeqCst);
                if matches!(k, StateKey::UserField { field, .. } if field == "client_role") {
                    self.acl_mutation_seq.fetch_add(1, Ordering::SeqCst);
                }
            }
            self.note_key_change(k);
            if matches!(k, StateKey::UserField { client, field }
                if client.starts_with("floorplan:")
                    || (client.starts_with("ap:")
                        && (field == "fleet"
                            || field == "bss_map"
                            || field == "bss"
                            || field == "keyed_bss"
                            || field.starts_with("profile:"))))
            {
                self.config_mutation_seq.fetch_add(1, Ordering::SeqCst);
            }
            entry.remove();
            removed += 1;
        }
        removed
    }

    /// Withdraw all state for client MACs whose last activity is older than
    /// `stale_ms`. Activity is the newest write to any of the client's
    /// association entries: a refreshed `last_seen` value where present, else
    /// the entry version timestamp. RADIUS accounting refreshes (`acct`,
    /// `radius_session`) do not extend the window.
    ///
    /// The controller does not store an explicit 802.11 State 3/4 variable:
    /// association is inferred from `assoc_at` being newer than
    /// `last_disconnect`, with `tk`/`open_bss` distinguishing RSNA-established
    /// (State 4) from pending RSNA (State 3). Expiry is driven by AP-reported
    /// liveness rather than that inferred state, so an incomplete record with
    /// no serving AP cannot live forever.
    /// Removes the client's
    /// `UserField` entries (bindings, TK, identity, sessions — everything),
    /// its PMKs, its `eapol:` handshake state and the AP-scoped `pmksa:`
    /// entries targeting it. Orphaned AP PMKSA/EAPOL entries and GTKs for
    /// BSSIDs no longer present on any AP are pruned as well.
    /// Returns the number of keys removed.
    pub fn expire_stale_clients(&self, at_ms: u64, stale_ms: u64) -> usize {
        let mut activities: std::collections::HashMap<String, ClientActivity> = std::collections::HashMap::new();
        for e in &self.map {
            match e.key().as_ref() {
                StateKey::UserField { client, field } if is_client_mac(client) => {
                    activities
                        .entry(client.to_ascii_lowercase())
                        .or_default()
                        .record(field, e.value.as_u64(), e.version.timestamp_ms);
                }
                StateKey::Pmk { client, .. } if is_client_mac(client) => {
                    activities
                        .entry(client.to_ascii_lowercase())
                        .or_default()
                        .record_pmk(e.version.timestamp_ms);
                }
                _ => {}
            }
        }
        let known: std::collections::HashSet<String> = activities.keys().cloned().collect();
        // 802.11-2020 11.3.1 defines association per STA-AP pair and
        // 11.3.5.1/11.3.5.8/11.3.5.9 end it on disassociation; AP polling
        // refreshes `last_seen`/`ap` every 30 s. If no association evidence
        // arrives for a full stale window, drop the record even if the
        // disconnect event was lost or the serving AP disappeared.
        let stale: std::collections::HashSet<String> = activities
            .iter()
            .filter(|(_, act)| at_ms.saturating_sub(act.activity_ms()) > stale_ms)
            .map(|(k, _)| k.clone())
            .collect();

        // Preserve an open accounting session until the accounting sweep
        // sends its Stop; otherwise the RADIUS session would never close.
        let mut open_acct: std::collections::HashSet<String> = std::collections::HashSet::new();
        for e in &self.map {
            if let StateKey::UserField { client, field } = e.key().as_ref() {
                if field == "acct"
                    && is_client_mac(client)
                    && stale.contains(&client.to_ascii_lowercase())
                    && e.value.get_bool("open").unwrap_or(false)
                {
                    open_acct.insert(client.to_ascii_lowercase());
                }
            }
        }

        // BSSIDs still present on an AP; GTKs for any other BSSID are stale.
        let mut live_bssids: std::collections::HashSet<String> = std::collections::HashSet::new();
        for e in &self.map {
            if let Some(exp) = e.expires_at_ms {
                if exp <= at_ms {
                    continue;
                }
            }
            if let StateKey::UserField { client, field } = e.key().as_ref() {
                if client.starts_with("ap:") && matches!(field.as_str(), "bss_map" | "keyed_bss") {
                    if let Some(obj) = e.value.as_object() {
                        for v in obj.values() {
                            if let Some(mac) = v.as_str() {
                                live_bssids.insert(mac.to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }

        let keys: Vec<(StateKey, Version)> = self
            .map
            .iter()
            .filter_map(|e| {
                let k = e.key();
                let selected = match k.as_ref() {
                    StateKey::UserField { client, field } => {
                        let lc = client.to_ascii_lowercase();
                        if is_client_mac(client) {
                            if stale.contains(&lc)
                                && !(field == "acct" && open_acct.contains(&lc))
                            {
                                Some(k.as_ref().clone())
                            } else {
                                None
                            }
                        } else if let Some(mac) = client.strip_prefix("eapol:") {
                            if is_client_mac(mac) {
                                let lm = mac.to_ascii_lowercase();
                                if stale.contains(&lm)
                                    || (!known.contains(&lm)
                                        && at_ms.saturating_sub(e.version.timestamp_ms) > stale_ms)
                                {
                                    Some(k.as_ref().clone())
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else if client.starts_with("ap:") {
                            let mut hit = false;
                            if let Some(rest) = field.strip_prefix("pmksa:") {
                                if rest.len() > 17 && rest.as_bytes().get(17) == Some(&b':') {
                                    let mac = &rest[..17];
                                    if is_client_mac(mac) {
                                        let lm = mac.to_ascii_lowercase();
                                        if stale.contains(&lm)
                                            || (!known.contains(&lm)
                                                && at_ms.saturating_sub(e.version.timestamp_ms) > stale_ms)
                                        {
                                            hit = true;
                                        }
                                    }
                                }
                            }
                            if hit { Some(k.as_ref().clone()) } else { None }
                        } else if let Some(bssid) = client.strip_prefix("gtk:") {
                            if is_client_mac(bssid)
                                && !live_bssids.contains(&bssid.to_ascii_lowercase())
                                && at_ms.saturating_sub(e.version.timestamp_ms) > stale_ms
                            {
                                Some(k.as_ref().clone())
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    StateKey::Pmk { client, .. } if is_client_mac(client) => {
                        if stale.contains(&client.to_ascii_lowercase()) {
                            Some(k.as_ref().clone())
                        } else {
                            None
                        }
                    }
                    StateKey::Pmk { .. } => None,
                };
                selected.map(|k| (k, e.version.clone()))
            })
            .collect();
        let mut removed = 0usize;
        for (k, version) in &keys {
            let entry = match self.map.entry(Arc::new(k.clone())) {
                dashmap::Entry::Occupied(e) => e,
                dashmap::Entry::Vacant(_) => continue,
            };
            if entry.get().version != *version {
                continue;
            }
            self.remove_key_indexes(k);
            if client_relevant_key(k) {
                self.client_mutation_seq.fetch_add(1, Ordering::SeqCst);
                if matches!(k, StateKey::UserField { field, .. } if field == "client_role") {
                    self.acl_mutation_seq.fetch_add(1, Ordering::SeqCst);
                }
            }
            self.note_key_change(k);
            if matches!(k, StateKey::UserField { client, field }
                if client.starts_with("floorplan:")
                    || (client.starts_with("ap:")
                        && (field == "fleet"
                            || field == "bss_map"
                            || field == "bss"
                            || field == "keyed_bss"
                            || field.starts_with("profile:"))))
            {
                self.config_mutation_seq.fetch_add(1, Ordering::SeqCst);
            }
            entry.remove();
            removed += 1;
        }
        removed
    }

    /// Drain up to `limit` queued updates for transmission to the peer.
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn drain_pending(&self, limit: usize) -> Vec<StateUpdate> {
        let mut out = Vec::new();
        let mut remaining = limit;
        for shard in &self.pending {
            if remaining == 0 {
                break;
            }
            let mut q = shard.lock().unwrap();
            let n = q.len().min(remaining);
            remaining -= n;
            out.extend(q.drain(..n).map(|p| StateUpdate {
                key: (*p.key).clone(),
                value: p.value.to_json(),
                version: p.version.clone(),
                expires_at_ms: p.expires_at_ms,
            }));
        }
        out
    }

    /// Drain queued peer updates retaining their typed in-memory values.
    pub(crate) fn drain_pending_typed(&self, limit: usize) -> Vec<TypedStateUpdate> {
        let mut out = Vec::new();
        let mut remaining = limit;
        for shard in &self.pending {
            if remaining == 0 {
                break;
            }
            let mut q = shard.lock().unwrap();
            let n = q.len().min(remaining);
            remaining -= n;
            out.extend(q.drain(..n).map(|p| TypedStateUpdate {
                key: (*p.key).clone(),
                value: (*p.value).clone(),
                version: p.version.clone(),
                expires_at_ms: p.expires_at_ms,
            }));
        }
        out
    }

    /// Resolves when a local write queues a peer update, so peer sync can
    /// forward PMK/state changes immediately instead of polling.
    pub async fn pending_notified(&self) {
        self.pending_notify.notified().await;
    }

    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn pending_len(&self) -> usize {
        self.pending
            .iter()
            .map(|shard| shard.lock().unwrap().len())
            .sum()
    }

    /// Queue every live record for re-transmission to the peer. Called after
    /// loading state from `ClickHouse` at startup so a restarted controller
    /// re-publishes anything the peer may have missed while it was down.
    /// Harmless for records the peer already has: LWW makes re-delivery a no-op.
    /// # Panics
    ///
    /// Panics if an internal invariant is violated.
    pub fn requeue_all(&self) -> usize {
        let snap = self.snapshot_typed(now_ms());
        for u in snap {
            let key = Arc::new(u.key);
            let mut q = self.pending_shard(&key).lock().unwrap();
            q.push_back(PendingUpdate {
                key,
                value: Arc::new(u.value),
                version: u.version,
                expires_at_ms: u.expires_at_ms,
            });
        }
        self.pending_len()
    }

    /// Drain up to `limit` dirty persistence entries, keeping the latest
    /// coalesced value per key. Returns typed updates to avoid JSON work for
    /// the entire state map on each flush interval.
    fn queue_shard_index(key: &StateKey) -> usize {
        let (first, last) = match key {
            StateKey::UserField { client, field } => (client.as_bytes(), field.as_bytes()),
            StateKey::Pmk { client, pmkid } => (client.as_bytes(), pmkid.as_bytes()),
        };
        usize::from(last.last().copied().unwrap_or(0))
            ^ (usize::from(first.first().copied().unwrap_or(0)) << 3)
            ^ (usize::from(first.last().copied().unwrap_or(0)) << 6)
            ^ (usize::from(last.first().copied().unwrap_or(0)) << 9)
    }

    fn persist_shard(&self, key: &Arc<StateKey>) -> &PersistQueue {
        let idx = Self::queue_shard_index(key) & (PERSIST_QUEUE_SHARDS - 1);
        &self.persist_queue[idx]
    }

    fn pending_shard(&self, key: &Arc<StateKey>) -> &PendingQueue {
        let idx = Self::queue_shard_index(key) & (PENDING_QUEUE_SHARDS - 1);
        &self.pending[idx]
    }

    pub(crate) fn drain_persist_dirty(&self, limit: usize) -> Vec<TypedStateUpdate> {
        if limit == 0 {
            return Vec::new();
        }
        let mut keys: Vec<Arc<StateKey>> = Vec::new();
        let mut remaining = limit;
        for shard in &self.persist_queue {
            if remaining == 0 {
                break;
            }
            let mut queue = shard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let count = remaining.min(queue.len());
            keys.extend(queue.drain(..count));
            remaining -= count;
        }
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            let Some(mut stored) = self.map.get_mut(&key) else {
                continue;
            };
            if !stored.persist_dirty {
                continue;
            }
            stored.persist_dirty = false;
            out.push(TypedStateUpdate {
                key: (*key).clone(),
                value: (*stored.value).clone(),
                version: stored.version.clone(),
                expires_at_ms: stored.expires_at_ms,
            });
        }
        out
    }

    pub(crate) fn requeue_persist_dirty(&self, updates: Vec<TypedStateUpdate>) {
        for u in updates {
            let key = Arc::new(u.key);
            let needs_push = {
                let Some(mut stored) = self.map.get_mut(&key) else {
                    continue;
                };
                if stored.persist_dirty {
                    false
                } else {
                    stored.persist_dirty = true;
                    true
                }
            };
            if needs_push {
                self.persist_shard(&key)
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push_back(key);
            }
        }
    }

    pub(crate) fn clear_persist_dirty(&self) {
        for shard in &self.persist_queue {
            shard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
        for mut stored in self.map.iter_mut() {
            stored.persist_dirty = false;
        }
    }

    pub fn has_persist_dirty(&self) -> bool {
        self.persist_queue.iter().any(|shard| {
            !shard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        })
    }

    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::SeqCst)
    }

    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::SeqCst);
    }

    pub fn mark_clean(&self) {
        self.dirty.store(false, Ordering::SeqCst);
    }

    /// Snapshot for reconnect anti-entropy (all non-expired entries).
    pub fn snapshot(&self, at_ms: u64) -> Vec<StateUpdate> {
        self.map
            .iter()
            .filter(|e| e.expires_at_ms.is_none_or(|x| x > at_ms))
            .map(|e| StateUpdate {
                key: e.key().as_ref().clone(),
                value: e.value.to_json(),
                version: e.version.clone(),
                expires_at_ms: e.expires_at_ms,
            })
            .collect()
    }

    /// Typed snapshot for peer replication without JSON materialization.
    pub(crate) fn snapshot_typed(&self, at_ms: u64) -> Vec<TypedStateUpdate> {
        self.map
            .iter()
            .filter(|e| e.expires_at_ms.is_none_or(|x| x > at_ms))
            .map(|e| TypedStateUpdate {
                key: e.key().as_ref().clone(),
                value: e.value.as_ref().clone(),
                version: e.version.clone(),
                expires_at_ms: e.expires_at_ms,
            })
            .collect()
    }
}

#[cfg(test)]
mod roaming_tests;
#[cfg(test)]
mod scale_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn field(client: &str, field: &str) -> StateKey {
        StateKey::UserField {
            client: client.into(),
            field: field.into(),
        }
    }

    #[test]
    fn latest_timestamp_wins() {
        let a = StateStore::new("a");
        let b = StateStore::new("b");
        let k = field("aa:bb", "ap");
        let old = StateUpdate {
            key: k.clone(),
            value: json!("ap1"),
            version: Version { timestamp_ms: 10, controller_id: "a".into(), seq: 1 },
            expires_at_ms: None,
        };
        let new = StateUpdate {
            key: k.clone(),
            value: json!("ap2"),
            version: Version { timestamp_ms: 20, controller_id: "b".into(), seq: 1 },
            expires_at_ms: None,
        };
        a.apply_remote(old);
        a.apply_remote(new);
        assert_eq!(a.get(&k, 0), Some(json!("ap2")));
        let _ = b;
    }

    #[test]
    fn pmk_latest_wins_one_per_client() {
        let s = StateStore::new("a");
        // Same key (client only) — new auth replaces old PMK via LWW
        let k = StateKey::Pmk { client: "aa:bb".into(), pmkid: "current".into() };
        s.set_local(k.clone(), json!("pmk-old"), Some(100));
        assert_eq!(s.get(&k, 0), Some(json!("pmk-old")));
        // A new capture (or peer update) replaces the old PMK
        let update = StateUpdate {
            key: k.clone(),
            value: json!("pmk-new"),
            version: Version { timestamp_ms: now_ms() + 1, controller_id: "b".into(), seq: 1 },
            expires_at_ms: Some(200),
        };
        assert!(s.apply_remote(update));
        assert_eq!(s.get(&k, 0), Some(json!("pmk-new")));
    }

    #[test]
    fn expires_and_queues_local_updates() {
        let s = StateStore::new("a");
        let k = field("aa:bb", "ipv4");
        s.set_local(k.clone(), json!("10.0.0.2"), Some(5));
        assert_eq!(s.pending_len(), 1);
        assert_eq!(s.get(&k, 4), Some(json!("10.0.0.2")));
        assert_eq!(s.get(&k, 5), None);
        assert_eq!(s.expire(5), 1);
        assert_eq!(s.snapshot(0).len(), 0);
    }
}

#[cfg(test)]
mod state_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn typed_hot_state_records_roundtrip_and_indexes() {
        let s = StateStore::new("typed");
        let now = now_ms();
        let mac = "02:00:00:00:00:42";
        assert!(s.set_identity_record(
            mac,
            IdentityRecord {
                radius_user: Some("alice@example.org".into()),
                outer_identity: Some("anon@example.org".into()),
            },
            Some(now + 60_000),
        ));
        assert!(s.identity_matches(mac, "alice@example.org", "anon@example.org", now));
        assert!(!s.identity_matches(mac, "bob@example.org", "anon@example.org", now));
        s.set_eap_auth_at(mac, now, Some(now + 60_000));
        assert_eq!(
            s.get(&StateKey::UserField { client: mac.into(), field: "eap_auth_at".into() }, now),
            Some(json!(now))
        );
        s.set_pmk_record(
            mac,
            "wavetail-eap",
            PmkRecord { pmk: [0x11; 32], msk: vec![0x22; 32], pmkid: [0x33; 16] },
            Some(now + 60_000),
        );
        let pmk = s.get(&StateKey::Pmk { client: mac.into(), pmkid: "wavetail-eap".into() }, now).unwrap();
        assert_eq!(pmk["pmk"], json!("11".repeat(32)));
        assert_eq!(pmk["msk"], json!("22".repeat(32)));
        assert_eq!(pmk["pmkid"], json!("33".repeat(16)));
        s.set_m1_record(
            mac,
            M1Record {
                bssid: "02:00:00:00:00:02".into(),
                anonce: [0x44; 32],
                client: mac.into(),
                rc: 7,
                at_ms: now,
            },
            Some(now + 60_000),
        );
        assert_eq!(s.m1_lookup(mac, now), Some(([0x44; 32], 7, now)));
        s.set_pmksa_record(
            "ap1",
            mac,
            "w2v5",
            PmksaRecord {
                iface: "w2v5".into(),
                mac: mac.into(),
                pmk: [0x55; 32],
                pmkid: [0x66; 16],
                akmp: 1,
                expires_s: 43200,
            },
            Some(now + 60_000),
        );
        assert_eq!(s.pmksa_count_for_client(mac), 1);
        let key = StateKey::UserField {
            client: "ap:ap1".into(),
            field: format!("pmksa:{mac}:w2v5"),
        };
        let v = s.get(&key, now).unwrap();
        assert_eq!(v["pmk"], json!("55".repeat(32)));
        assert_eq!(v["pmkid"], json!("66".repeat(16)));
        // Peer snapshot serializes the same JSON shape and re-imports typed.
        let snap = s.snapshot(now);
        let other = StateStore::new("other");
        for u in snap {
            assert!(other.apply_remote(u));
        }
        assert_eq!(
            other.get(&key, now).unwrap()["iface"],
            json!("w2v5")
        );
        assert_eq!(other.m1_lookup(mac, now), Some(([0x44; 32], 7, now)));
    }

    #[test]
    fn staged_batch_commits_once_dedups_and_indexes_reuse_keys() {
        let s = StateStore::new("batch");
        let now = now_ms();
        let mac = "02:00:00:00:00:77";
        let mut batch = s.batch();
        batch.set_identity_record(
            mac,
            IdentityRecord {
                radius_user: Some("alice".into()),
                outer_identity: Some("anon".into()),
            },
            Some(now + 60_000),
        );
        batch.set_eap_auth_at(mac, now, Some(now + 60_000));
        batch.set_pmk_record(
            mac,
            "wavetail-eap",
            PmkRecord { pmk: [1u8; 32], msk: vec![2, 3], pmkid: [4u8; 16] },
            Some(now + 60_000),
        );
        batch.set_pmksa_record(
            "ap1",
            mac,
            "w2v5",
            PmksaRecord {
                iface: "w2v5".into(),
                mac: mac.into(),
                pmk: [5u8; 32],
                pmkid: [6u8; 16],
                akmp: 1,
                expires_s: 43200,
            },
            Some(now + 60_000),
        );
        batch.set_m1_record(
            mac,
            M1Record {
                bssid: "02:00:00:00:00:02".into(),
                anonce: [7u8; 32],
                client: mac.into(),
                rc: 1,
                at_ms: now,
            },
            Some(now + 60_000),
        );
        assert!(!batch.set_user_field_state_if_changed(
            mac,
            "client_role",
            StateValue::Null,
            None
        ));
        let mutation_before = s.mutation_seq();
        assert_eq!(batch.commit(), 5);
        assert_eq!(s.mutation_seq(), mutation_before + 5);
        assert_eq!(s.pending_len(), 5);
        let pending = s.drain_pending_typed(10);
        assert_eq!(pending.len(), 5);
        let seq = pending[0].version.seq;
        assert!(pending.iter().all(|u| u.version.seq == seq), "batch shares one version");
        assert!(s.identity_matches(mac, "alice", "anon", now));
        assert_eq!(
            s.get(&StateKey::UserField { client: mac.into(), field: "eap_auth_at".into() }, now),
            Some(json!(now))
        );
        assert!(s.hot_pmk_key(mac, "wavetail-eap").is_some());
        assert!(s.hot_pmksa_key("ap1", mac, "w2v5").is_some());

        // Dropping a staged batch leaves the store untouched.
        let mut uncommitted = s.batch();
        uncommitted.set_eap_auth_at(mac, now + 9, None);
        drop(uncommitted);
        assert_eq!(
            s.get(&StateKey::UserField { client: mac.into(), field: "eap_auth_at".into() }, now),
            Some(json!(now))
        );

        // Duplicate keys in one batch keep the last staged value.
        let mut dup = s.batch();
        dup.set_eap_auth_at(mac, now + 2, None);
        dup.set_eap_auth_at(mac, now + 3, None);
        assert_eq!(dup.commit(), 1);
        assert_eq!(
            s.get(&StateKey::UserField { client: mac.into(), field: "eap_auth_at".into() }, now),
            Some(json!(now + 3))
        );

        // Repeated PMK/PMKSA writes reuse canonical key Arcs (no new key alloc).
        let pmk_key_1 = s.hot_pmk_key(mac, "wavetail-eap").unwrap();
        s.set_pmk_record(
            mac,
            "wavetail-eap",
            PmkRecord { pmk: [9u8; 32], msk: vec![8], pmkid: [7u8; 16] },
            None,
        );
        let pmk_key_2 = s.hot_pmk_key(mac, "wavetail-eap").unwrap();
        assert!(Arc::ptr_eq(&pmk_key_1, &pmk_key_2));
        let pmksa_key_1 = s.hot_pmksa_key("ap1", mac, "w2v5").unwrap();
        s.set_pmksa_record(
            "ap1",
            mac,
            "w2v5",
            PmksaRecord {
                iface: "w2v5".into(),
                mac: mac.into(),
                pmk: [3u8; 32],
                pmkid: [4u8; 16],
                akmp: 1,
                expires_s: 43200,
            },
            None,
        );
        let pmksa_key_2 = s.hot_pmksa_key("ap1", mac, "w2v5").unwrap();
        assert!(Arc::ptr_eq(&pmksa_key_1, &pmksa_key_2));
    }

    #[tokio::test]
    async fn pending_notify_wakes_peer_on_local_write() {
        let s = std::sync::Arc::new(StateStore::new("a"));
        let k = StateKey::UserField { client: "aa:bb".into(), field: "pmk".into() };
        let notify = tokio::spawn({
            let s = s.clone();
            async move {
                s.pending_notified().await;
                s.drain_pending(8).len()
            }
        });
        tokio::task::yield_now().await;
        s.set_local(k, json!("v"), None);
        let n = tokio::time::timeout(std::time::Duration::from_millis(100), notify)
            .await
            .expect("pending notify must wake promptly")
            .unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn snapshot_excludes_expired() {
        let s = StateStore::new("a");
        let k1 = StateKey::UserField { client: "x".into(), field: "alive".into() };
        let k2 = StateKey::UserField { client: "x".into(), field: "dead".into() };
        s.set_local(k1.clone(), json!("v"), Some(now_ms() + 60_000));
        s.set_local(k2.clone(), json!("v"), Some(now_ms() - 1));
        let snap = s.snapshot(now_ms());
        let keys: Vec<_> = snap.iter().map(|u| &u.key).collect();
        assert!(keys.contains(&&k1));
        assert!(!keys.contains(&&k2));
    }

    #[test]
    fn pending_queue_drains_across_all_shards() {
        const KEYS: usize = 128;
        let s = StateStore::new("a");
        for i in 0..KEYS {
            s.set_local(
                StateKey::UserField { client: format!("q:{i:03}"), field: "f".into() },
                json!(i),
                None,
            );
        }
        assert_eq!(s.pending_len(), KEYS);
        let drained = s.drain_pending(KEYS * 2);
        assert_eq!(drained.len(), KEYS);
        assert_eq!(s.pending_len(), 0);
    }

    #[test]
    fn drain_pending_clears_queue() {
        let s = StateStore::new("a");
        let k = StateKey::UserField { client: "x".into(), field: "f".into() };
        s.set_local(k.clone(), json!("1"), None);
        s.set_local(k.clone(), json!("2"), None);
        assert_eq!(s.pending_len(), 2);
        let drained = s.drain_pending(10);
        assert_eq!(drained.len(), 2);
        assert_eq!(s.pending_len(), 0);
    }

    #[test]
    fn stale_clients_are_fully_withdrawn_including_pmks() {
        let s = StateStore::new("a");
        let now = now_ms();
        let mac_old = "02:00:00:00:00:01";
        let mac_new = "02:00:00:00:00:02";
        let set = |store: &StateStore, client: &str, field: &str, v: serde_json::Value, ts: u64| {
            store.apply_remote(StateUpdate {
                key: StateKey::UserField { client: client.into(), field: field.into() },
                value: v,
                version: Version { timestamp_ms: ts, controller_id: "a".into(), seq: 1 },
                expires_at_ms: None,
            });
        };
        // Old client: bindings, TK, never-expiring identity/session, PMKs —
        // its newest write is 16 minutes back, beyond the 15-min window.
        set(&s, mac_old, "ap", json!("ap1"), now - 20 * 60 * 1000);
        set(&s, mac_old, "last_seen", json!(now - 20 * 60 * 1000), now - 20 * 60 * 1000);
        set(&s, mac_old, "tk", json!({"tk": "aa"}), now - 16 * 60 * 1000);
        set(&s, mac_old, "identity", json!({"radius_user": "alice"}), now - 30 * 60 * 1000);
        set(&s, mac_old, "radius_session", json!({"status": "Start"}), now - 30 * 60 * 1000);
        s.apply_remote(StateUpdate {
            key: StateKey::Pmk { client: mac_old.into(), pmkid: String::new() },
            value: json!({"pmk": "00"}), version: Version { timestamp_ms: now - 30 * 60 * 1000, controller_id: "a".into(), seq: 1 }, expires_at_ms: None,
        });
        // AP-scoped PMKSA and EAPOL handshake state for the old client.
        set(&s, "ap:ap1", &format!("pmksa:{mac_old}:w5"), json!({"mac": mac_old}), now - 30 * 60 * 1000);
        set(&s, &format!("eapol:{mac_old}"), "m1", json!({"at_ms": 0}), now - 30 * 60 * 1000);
        // Orphan AP PMKSA (no client state at all) and stale GTK for a BSSID
        // no longer present on any AP.
        let mac_gone = "02:00:00:00:00:99";
        let bss_orphan = "02:00:00:00:00:a1";
        let bss_live = "02:00:00:00:00:a2";
        set(&s, "ap:ap1", &format!("pmksa:{mac_gone}:w5"), json!({"mac": mac_gone}), now - 20 * 60 * 1000);
        set(&s, &format!("gtk:{bss_orphan}"), "gtk", json!({"gtk": "aa"}), now - 20 * 60 * 1000);
        set(&s, &format!("gtk:{bss_live}"), "gtk", json!({"gtk": "bb"}), now - 20 * 60 * 1000);
        set(&s, "ap:ap1", "bss_map", json!({"w5": bss_live}), now);
        // Fresh client: nothing of it may be touched.
        set(&s, mac_new, "ap", json!("ap1"), now);
        // Non-MAC clients (APs, controllers) must never be withdrawn.
        let ap_key = StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() };
        s.apply_remote(StateUpdate {
            key: ap_key.clone(), value: json!("10.0.0.1"),
            version: Version { timestamp_ms: now - 90 * 60 * 1000, controller_id: "a".into(), seq: 1 }, expires_at_ms: None,
        });

        let removed = s.expire_stale_clients(now, crate::CLIENT_STALE_MS);

        assert_eq!(removed, 10, "old client state plus orphaned PMKSA/EAPOL/GTK must go: {removed}");
        for field in ["ap", "last_seen", "tk", "identity", "radius_session"] {
            let k = StateKey::UserField { client: mac_old.into(), field: field.into() };
            assert_eq!(s.get(&k, now), None, "{field} must be withdrawn");
        }
        assert_eq!(s.get(&StateKey::Pmk { client: mac_old.into(), pmkid: String::new() }, now), None);
        assert_eq!(s.get(&StateKey::UserField { client: "ap:ap1".into(), field: format!("pmksa:{mac_old}:w5") }, now), None);
        assert_eq!(s.get(&StateKey::UserField { client: format!("eapol:{mac_old}"), field: "m1".into() }, now), None);
        assert_eq!(s.get(&StateKey::UserField { client: "ap:ap1".into(), field: format!("pmksa:{mac_gone}:w5") }, now), None);
        assert_eq!(s.get(&StateKey::UserField { client: format!("gtk:{bss_orphan}"), field: "gtk".into() }, now), None);
        assert!(s.get(&StateKey::UserField { client: format!("gtk:{bss_live}"), field: "gtk".into() }, now).is_some(),
            "GTK for a BSS still present on an AP must survive");
        assert!(s.get(&StateKey::UserField { client: mac_new.into(), field: "ap".into() }, now).is_some());
        assert_eq!(s.get(&ap_key, now).as_ref().and_then(|v| v.as_str()), Some("10.0.0.1"), "AP state must survive");
        // The withdrawn client's rows vanish from the user table.
        let rows = crate::users::build_users(&s, now);
        assert!(rows.iter().all(|u| u.mac != mac_old));
        assert!(rows.iter().any(|u| u.mac == mac_new));
    }

    #[test]
    fn associated_client_expires_without_ap_or_poll_liveness() {
        // 802.11-2020 11.3.1/11.3.5.1: association is per STA-AP pair.
        // An association record whose serving AP binding is gone is
        // incomplete; without poll liveness it must expire after the stale
        // window, whether it reached State 3 or State 4.
        let s = StateStore::new("a");
        let now = now_ms();
        let old = now - 20 * 60 * 1000;
        let mac = "02:00:00:00:00:11";
        let set = |store: &StateStore, field: &str, v: serde_json::Value, ts: u64| {
            store.apply_remote(StateUpdate {
                key: StateKey::UserField { client: mac.into(), field: field.into() },
                value: v,
                version: Version { timestamp_ms: ts, controller_id: "a".into(), seq: 1 },
                expires_at_ms: None,
            });
        };
        set(&s, "assoc_at", json!(old), old);
        set(&s, "last_seen", json!(old), old);
        set(&s, "tk", json!({"tk": "aa", "kck_verified": true}), old);
        assert!(crate::users::build_users(&s, now).iter().all(|u| u.mac != mac),
            "association without an AP must not be presented as active");
        assert!(s.expire_stale_clients(now, crate::CLIENT_STALE_MS) >= 3,
            "orphaned association state must expire after the stale window");
        assert!(s.get(&StateKey::UserField { client: mac.into(), field: "assoc_at".into() }, now).is_none());

        // A live association is kept alive by AP poll refreshes (`last_seen`
        // updated every 30 s), and still expires once the AP stops reporting
        // even if no disconnect event arrives.
        let mac2 = "02:00:00:00:00:12";
        let set2 = |store: &StateStore, field: &str, v: serde_json::Value, ts: u64| {
            store.apply_remote(StateUpdate {
                key: StateKey::UserField { client: mac2.into(), field: field.into() },
                value: v,
                version: Version { timestamp_ms: ts, controller_id: "a".into(), seq: 1 },
                expires_at_ms: None,
            });
        };
        set2(&s, "ap", json!("ap1"), now);
        set2(&s, "assoc_at", json!(old), old);
        set2(&s, "last_seen", json!(now), now);
        set2(&s, "tk", json!({"tk": "bb", "kck_verified": true}), old);
        assert_eq!(s.expire_stale_clients(now, crate::CLIENT_STALE_MS), 0);
        assert!(crate::users::build_users(&s, now).iter().any(|u| u.mac == mac2));
        let later = now + crate::CLIENT_STALE_MS + 60_000;
        assert!(s.expire_stale_clients(later, crate::CLIENT_STALE_MS) >= 4,
            "associated client must expire after the AP stops refreshing it");
        assert!(crate::users::build_users(&s, later).iter().all(|u| u.mac != mac2));

        // State 3 (pending RSNA, no TK) and State 4 (RSNA established, TK)
        // both expire on the same stale window when liveness stops.
        for (mac, tk) in [("02:00:00:00:00:13", None), ("02:00:00:00:00:14", Some(json!({"tk": "cc", "kck_verified": true})))] {
            let s2 = StateStore::new("a");
            let put = |field: &str, v: serde_json::Value| {
                s2.apply_remote(StateUpdate {
                    key: StateKey::UserField { client: mac.into(), field: field.into() },
                    value: v,
                    version: Version { timestamp_ms: old, controller_id: "a".into(), seq: 1 },
                    expires_at_ms: None,
                });
            };
            put("ap", json!("ap1"));
            put("assoc_at", json!(old));
            put("last_seen", json!(old));
            if let Some(tk) = tk { put("tk", tk); }
            assert!(s2.expire_stale_clients(now, crate::CLIENT_STALE_MS) >= 3,
                "State 3/4 client must expire when AP liveness stops: {mac}");
        }
    }

    #[test]
    fn accounting_refreshes_do_not_keep_stale_client_alive() {
        let s = StateStore::new("a");
        let now = now_ms();
        let mac = "02:00:00:00:00:07";
        let set = |store: &StateStore, field: &str, v: serde_json::Value, ts: u64| {
            store.apply_remote(StateUpdate {
                key: StateKey::UserField { client: mac.into(), field: field.into() },
                value: v,
                version: Version { timestamp_ms: ts, controller_id: "a".into(), seq: 1 },
                expires_at_ms: None,
            });
        };
        set(&s, "tk", json!({"tk": "aa", "kck_verified": true}), now - 20 * 60 * 1000);
        set(&s, "identity", json!({"radius_user": "alice"}), now - 20 * 60 * 1000);
        // Controller accounting keeps refreshing these for the still-open
        // session, but the association has been idle past the window.
        set(&s, "acct", json!({"open": true, "session_id": "s1"}), now);
        set(&s, "radius_session", json!({"status": "Start"}), now);

        assert_eq!(s.expire_stale_clients(now, crate::CLIENT_STALE_MS), 3);
        assert_eq!(s.get(&StateKey::UserField { client: mac.into(), field: "tk".into() }, now), None);
        assert_eq!(s.get(&StateKey::UserField { client: mac.into(), field: "radius_session".into() }, now), None);
        // The open accounting record is kept so the sweep can send Stop.
        assert!(s.get(&StateKey::UserField { client: mac.into(), field: "acct".into() }, now).is_some());
        assert!(crate::users::build_users(&s, now).iter().all(|u| u.mac != mac),
            "accounting-only state must not resurrect a ghost user row");

        // Once Stop has been recorded, the accounting record is withdrawn too.
        set(&s, "acct", json!({"open": false, "session_id": "s1"}), now + 1);
        assert_eq!(s.expire_stale_clients(now + 1, crate::CLIENT_STALE_MS), 1);
        assert_eq!(s.get(&StateKey::UserField { client: mac.into(), field: "acct".into() }, now + 1), None);
    }

    #[test]
    fn stale_client_window_matches_active_table_window() {
        // A client whose only activity is an old-but-not-stale write stays
        // visible: the table and the withdrawer must agree on the boundary.
        let s = StateStore::new("a");
        let now = now_ms();
        s.apply_remote(StateUpdate {
            key: StateKey::UserField { client: "02:00:00:00:00:03".into(), field: "identity".into() },
            value: json!({"radius_user": "bob"}),
            version: Version { timestamp_ms: now - crate::CLIENT_STALE_MS + 1000, controller_id: "a".into(), seq: 1 },
            expires_at_ms: None,
        });
        assert_eq!(s.expire_stale_clients(now, crate::CLIENT_STALE_MS), 0);
        let rows = crate::users::build_users(&s, now);
        assert_eq!(rows.len(), 1, "recent-but-idle client stays in the table");
    }

    #[test]
    fn ttl_refresh_slack_skips_redundant_expiry_rewrites() {
        let s = StateStore::new("a");
        let client = "02:00:00:00:00:01";
        let field = "ap";
        let now = now_ms();
        assert!(s.set_user_field_state_if_changed_refresh(
            client, field, StateValue::Json(serde_json::json!("ap1")), Some(now + 3_600_000),
        ));
        let seq = s.seq.load(Ordering::Relaxed);
        // Same value with an expiry extension inside the refresh slack must
        // not churn a new version or peer update.
        assert!(!s.set_user_field_state_if_changed_refresh(
            client, field, StateValue::Json(serde_json::json!("ap1")), Some(now + 3_600_010),
        ));
        assert_eq!(s.seq.load(Ordering::Relaxed), seq);
        // A real change still writes.
        assert!(s.set_user_field_state_if_changed_refresh(
            client, field, StateValue::Json(serde_json::json!("ap2")), Some(now + 3_600_010),
        ));
    }

    #[test]
    fn string_refresh_skips_unchanged_and_ap_map_mac_parses_without_string() {
        let s = StateStore::new("a");
        let client = "02:00:00:00:00:01";
        let now = now_ms();
        assert!(s.set_user_field_str_if_changed_refresh(
            client, "iface", "w2v5", Some(now + 3_600_000),
        ));
        let seq = s.seq.load(Ordering::Relaxed);
        assert!(!s.set_user_field_str_if_changed_refresh(
            client, "iface", "w2v5", Some(now + 3_600_010),
        ));
        assert_eq!(s.seq.load(Ordering::Relaxed), seq);
        assert!(s.set_user_field_str_if_changed_refresh(
            client, "iface", "w2v6", Some(now + 3_600_010),
        ));
        s.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "keyed_bss".into() },
            serde_json::json!({"w2v5": "02:00:00:00:00:02"}),
            None,
        );
        assert_eq!(
            s.ap_field_mac_in_map("ap1", "keyed_bss", "w2v5", now),
            Some([0x02, 0, 0, 0, 0, 0x02]),
        );
    }

    #[test]
    fn owner_epoch_is_client_relevant() {
        let s = StateStore::new("a");
        let before = s.client_mutation_seq();
        s.set_local(
            StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "owner_epoch".into() },
            json!(3),
            None,
        );
        assert!(s.client_mutation_seq() > before);
        assert!(s.client_snapshot(now_ms()).iter().any(|u| {
            matches!(&u.key, StateKey::UserField { field, .. } if field == "owner_epoch")
        }));
    }

    #[test]
    fn timing_telemetry_fields_are_client_relevant() {
        let s = StateStore::new("a");
        for field in [
            "assoc_clock", "authorized_at_ms", "pending_auth",
            "dhcpv4_xid", "dhcpv6_xid", "local_rs",
            "eap_start_at", "eap_auth_at", "first_arp_at", "first_nd_at",
        ] {
            let before = s.client_mutation_seq();
            s.set_local(
                StateKey::UserField { client: "02:00:00:00:00:01".into(), field: field.into() },
                json!(1),
                None,
            );
            assert!(s.client_mutation_seq() > before, "{field}");
            assert!(s.client_snapshot(now_ms()).iter().any(|u| {
                matches!(&u.key, StateKey::UserField { field: f, .. } if f == field)
            }), "{field}");
        }
    }

    #[test]
    fn owner_mutation_seq_tracks_only_real_ownership_changes() {
        let s = StateStore::new("controller0");
        let before = s.owner_mutation_seq();
        let owner = StateKey::UserField { client: "c1".into(), field: "owner".into() };
        s.set_local(owner.clone(), serde_json::json!("controller0"), None);
        assert_eq!(s.owner_mutation_seq(), before + 1);
        // Same-value refresh (TTL extension) must not trigger a full crypto resync.
        s.set_local(owner.clone(), serde_json::json!("controller0"), Some(now_ms() + 60_000));
        assert_eq!(s.owner_mutation_seq(), before + 1);
        s.set_local(owner, serde_json::json!("controller1"), None);
        assert_eq!(s.owner_mutation_seq(), before + 2);
        let bfd = StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller0".into() };
        s.set_local(bfd.clone(), serde_json::json!(false), None);
        assert_eq!(s.owner_mutation_seq(), before + 3);
        s.set_local(bfd, serde_json::json!(false), None);
        assert_eq!(s.owner_mutation_seq(), before + 3);
        s.request_crypto_resync();
        assert_eq!(s.owner_mutation_seq(), before + 4);
    }

    #[test]
    fn tk_mutation_seq_tracks_only_tk_updates() {
        let s = StateStore::new("a");
        let before = s.tk_mutation_seq();
        let crypto_before = s.crypto_mutation_seq();
        let tk_key = StateKey::UserField { client: "c1".into(), field: "tk".into() };
        s.set_local(
            StateKey::UserField { client: "c1".into(), field: "identity".into() },
            json!({"radius_user": "x"}),
            None,
        );
        assert_eq!(s.tk_mutation_seq(), before, "unrelated fields must not invalidate TK caches");
        assert_eq!(s.crypto_mutation_seq(), crypto_before);
        s.set_local(tk_key.clone(), json!({"tk": "00"}), None);
        assert_eq!(s.tk_mutation_seq(), before + 1);
        assert_eq!(s.crypto_mutation_seq(), crypto_before + 1);
        let mut upd = s.get_update(&tk_key, now_ms()).unwrap();
        upd.version.seq += 1;
        upd.value = json!({"tk": "11"});
        assert!(s.apply_remote(upd));
        assert_eq!(s.tk_mutation_seq(), before + 2, "remote TK updates must invalidate too");
        assert_eq!(s.crypto_mutation_seq(), crypto_before + 2);
        s.set_local(
            StateKey::UserField { client: "c1".into(), field: "open_bss".into() },
            json!({"bssid": "02:00:00:00:00:02"}),
            None,
        );
        assert_eq!(s.crypto_mutation_seq(), crypto_before + 3,
                   "open_bss updates must invalidate the unified crypto cache");
        assert_eq!(s.tk_mutation_seq(), before + 2);
    }

    #[test]
    fn lww_tiebreaks_by_controller_id_then_seq() {
        let s = StateStore::new("z"); // "z" > "a" alphabetically
        let k = StateKey::UserField { client: "x".into(), field: "f".into() };
        let old = StateUpdate {
            key: k.clone(),
            value: json!("from-a"),
            version: Version { timestamp_ms: 100, controller_id: "a".into(), seq: 99 },
            expires_at_ms: None,
        };
        let new = StateUpdate {
            key: k.clone(),
            value: json!("from-z"),
            version: Version { timestamp_ms: 100, controller_id: "z".into(), seq: 1 },
            expires_at_ms: None,
        };
        s.apply_remote(old);
        s.apply_remote(new);
        assert_eq!(s.get(&k, 0), Some(json!("from-z")));
    }

    #[test]
    fn multiple_clients_dont_interfere() {
        let s = StateStore::new("a");
        let k1 = StateKey::UserField { client: "aa".into(), field: "ap".into() };
        let k2 = StateKey::UserField { client: "bb".into(), field: "ap".into() };
        s.set_local(k1.clone(), json!("ap-aa"), None);
        s.set_local(k2.clone(), json!("ap-bb"), None);
        assert_eq!(s.get(&k1, 0), Some(json!("ap-aa")));
        assert_eq!(s.get(&k2, 0), Some(json!("ap-bb")));
    }

    #[test]
    fn pmk_client_index_tracks_updates_expiry_and_stale_cleanup() {
        let s = StateStore::new("a");
        let mac = "02:00:00:00:00:01";
        let k1 = StateKey::Pmk { client: mac.into(), pmkid: "ssid1".into() };
        let k2 = StateKey::Pmk { client: mac.into(), pmkid: "ssid2".into() };
        let now = crate::now_ms();
        s.set_local(k1.clone(), json!({"pmk": "aa"}), Some(now + 500));
        s.set_local(k2.clone(), json!({"pmk": "bb"}), None);
        assert_eq!(s.pmk_keys_for_client(mac, now).len(), 2);
        assert_eq!(s.pmk_updates_for_client(mac, now).len(), 2);
        // Expiry removes the entry from both the value map and the index.
        s.expire(now + 500);
        let keys = s.pmk_keys_for_client(mac, now);
        assert_eq!(keys, vec![k2.clone()]);
        assert_eq!(s.pmk_updates_for_client(mac, now).len(), 1);
        // Updating an existing key keeps it indexed.
        s.set_local(k2.clone(), json!({"pmk": "cc"}), None);
        assert_eq!(s.pmk_keys_for_client(mac, now), vec![k2.clone()]);
        // Stale-client sweep removes the last key and its index entry.
        s.set_local(
            StateKey::UserField { client: mac.into(), field: "last_seen".into() },
            json!(1),
            None,
        );
        s.expire_stale_clients(now + 1000, 10);
        assert!(s.pmk_keys_for_client(mac, now + 1000).is_empty());
        assert!(s.pmk_ids_by_client.get(mac).is_none());
    }

    #[test]
    fn expire_does_not_drop_concurrently_refreshed_entries() {
        let s = std::sync::Arc::new(StateStore::new("a"));
        let mac = "02:00:00:00:00:01";
        let fp = StateKey::UserField { client: "floorplan:1".into(), field: "config".into() };
        let pmk = StateKey::Pmk { client: mac.into(), pmkid: "ssid".into() };
        s.set_local(fp.clone(), json!({"v": 0}), Some(1));
        s.set_local(pmk.clone(), json!({"pmk": "00"}), Some(1));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = s.clone();
        let stop2 = stop.clone();
        let fp2 = fp.clone();
        let pmk2 = pmk.clone();
        let writer = std::thread::spawn(move || {
            for i in 1..3000u64 {
                let exp = crate::now_ms() + 3_600_000;
                s2.set_local(fp2.clone(), json!({"v": i}), Some(exp));
                s2.set_local(pmk2.clone(), json!({"pmk": "aa"}), Some(exp));
            }
            stop2.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = s.expire(crate::now_ms());
        }
        writer.join().unwrap();
        let now = crate::now_ms();
        assert!(s.get(&fp, now).is_some(), "fresh floorplan update must survive expire");
        assert_eq!(s.floorplan_snapshot(now).len(), 1);
        assert_eq!(s.pmk_keys_for_client(mac, now), vec![pmk.clone()]);
        assert_eq!(s.pmk_updates_for_client(mac, now).len(), 1);
    }

    #[test]
    fn topology_expiry_and_removal_bump_config_seq() {
        let s = StateStore::new("a");
        let fp = StateKey::UserField { client: "floorplan:1".into(), field: "config".into() };
        s.set_local(fp.clone(), json!({}), Some(1000));
        let fleet = StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() };
        s.set_local(fleet.clone(), json!({}), Some(2000));
        assert_eq!(s.topology_min_expiry(0), Some(1000));
        let seq = s.config_mutation_seq();
        s.expire(1000);
        assert!(s.config_mutation_seq() > seq, "floorplan expiry invalidates topology");
        assert_eq!(s.topology_min_expiry(1000), Some(2000));
        let seq = s.config_mutation_seq();
        s.expire(2000);
        assert!(s.config_mutation_seq() > seq, "fleet position expiry invalidates topology");
        assert_eq!(s.topology_min_expiry(2000), None);
    }
}

//! Controller-as-NAS EAP relay for controller-handshake enterprise BSSes.
//!
//! The controller is the authenticator: split-MAC BSSes deliver EAPOL over the
//! raw path, while non-split-MAC BSSes relay EAP/EAPOL through the AP agent.
//! The relay terminates EAP toward the RADIUS server configured on the active
//! SSID profile (`radius-server` / `radius-secret`) and on Access-Accept
//! captures the MSK/PMK, triggers the 4-way handshake with our own M1, and
//! opens the accounting session.
//!
//! The PMK never reaches the AP. The agent and hostapd see nothing but
//! ciphertext and relayed EAP frames.

use crate::radius::{
    self, set_message_authenticator, sign_request_authenticator,
    Packet, ATTR_CALLED_STATION_ID, ATTR_CALLING_STATION_ID,
    ATTR_EAP_MESSAGE, ATTR_NAS_IDENTIFIER, ATTR_STATE, ATTR_USER_NAME, ACCESS_ACCEPT,
    ACCESS_CHALLENGE, ACCESS_REJECT, ACCOUNTING_REQUEST, ACCOUNTING_RESPONSE,
    ATTR_ACCT_DELAY_TIME, ATTR_ACCT_INPUT_OCTETS, ATTR_ACCT_OUTPUT_OCTETS, ATTR_ACCT_SESSION_ID,
    ATTR_ACCT_SESSION_TIME, ATTR_ACCT_STATUS_TYPE, ATTR_ACCT_TERMINATE_CAUSE,
    ATTR_FRAMED_MTU, ATTR_SESSION_TIMEOUT,
};
use crate::{StateKey, StateStore};
use dashmap::{DashMap, DashSet};
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::{TlsConnector, client::TlsStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// Controller-as-NAS relay configuration shared by every SSID. The upstream
/// RADIUS server and shared secret come from the active SSID profile's
/// `radius-server` / `radius-secret` fields.
#[derive(Clone)]
pub struct EapRelayConfig {
    pub nas_identifier: String,
    pub timeout: Duration,
}

#[derive(Clone)]
struct RadiusTarget {
    upstream: SocketAddr,
    acct_upstream: SocketAddr,
    secret: Arc<Vec<u8>>,
    radsec: bool,
    tls_name: String,
    tls: Option<Arc<tokio_rustls::rustls::ClientConfig>>,
}

type RadSecClientKey = (String, String, String);
type RadSecClientCache = Mutex<HashMap<RadSecClientKey, Arc<tokio_rustls::rustls::ClientConfig>>>;
static RADSEC_CLIENTS: OnceLock<RadSecClientCache> = OnceLock::new();

fn radsec_client(
    ca: &str,
    cert: &str,
    key: &str,
) -> Result<Arc<tokio_rustls::rustls::ClientConfig>, String> {
    let cache_key = (ca.to_string(), cert.to_string(), key.to_string());
    if let Some(cfg) = RADSEC_CLIENTS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .ok()
        .and_then(|m| m.get(&cache_key).cloned())
    {
        return Ok(cfg);
    }
    let ca = (!ca.trim().is_empty()).then(|| std::path::Path::new(ca.trim()));
    let cert = (!cert.trim().is_empty()).then(|| std::path::Path::new(cert.trim()));
    let key = (!key.trim().is_empty()).then(|| std::path::Path::new(key.trim()));
    let cfg = crate::transport::client_config_optional_client(ca, cert, key)?;
    if let Ok(mut map) = RADSEC_CLIENTS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        map.insert(cache_key, cfg.clone());
    }
    Ok(cfg)
}

#[cfg(test)]
static TEST_TARGET: Mutex<Option<RadiusTarget>> = Mutex::new(None);

#[cfg(test)]
pub fn test_set_target(
    upstream: SocketAddr,
    acct_upstream: SocketAddr,
    secret: &[u8],
) {
    *TEST_TARGET.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(RadiusTarget {
        upstream,
        acct_upstream,
        secret: Arc::new(secret.to_vec()),
        radsec: false,
        tls_name: String::new(),
        tls: None,
    });
}

/// Resolve the RADIUS upstream for an SSID from the profile's configured
/// `radius-server` / `radius-secret` and optional `radius_port` /
/// `radius_transport` (or resolved from its `radius-profile`). UDP defaults to
/// 1812 auth / 1813 accounting; RadSec defaults to TLS/TCP 2083 and uses the
/// same endpoint for auth and accounting.
fn parse_radius_server(
    server: &str,
    explicit_port: Option<u16>,
    transport: &str,
) -> Result<(SocketAddr, SocketAddr, bool, String), String> {
    let s = server.trim();
    if s.is_empty() {
        return Err("empty radius-server".into());
    }
    let (s, scheme_radsec) = if let Some(rest) = s.strip_prefix("radsec://") {
        (rest, true)
    } else if let Some(rest) = s.strip_prefix("tls://") {
        (rest, true)
    } else if let Some(rest) = s.strip_prefix("udp://") {
        (rest, false)
    } else if let Some(rest) = s.strip_prefix("radius://") {
        (rest, false)
    } else {
        (s, false)
    };
    let radsec = scheme_radsec || transport.eq_ignore_ascii_case("radsec");
    let default_port = if radsec { 2083 } else { 1812 };
    let (host, port) = if let Ok(sa) = s.parse::<SocketAddr>() {
        (sa.ip().to_string(), explicit_port.unwrap_or(sa.port()))
    } else if let Ok(ip) = s.parse::<IpAddr>() {
        (ip.to_string(), explicit_port.unwrap_or(default_port))
    } else if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest
            .split_once(']')
            .ok_or_else(|| format!("invalid radius-server '{server}'"))?;
        let port = if let Some(port) = explicit_port {
            port
        } else if let Some(p) = p.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| format!("invalid radius-server port '{server}'"))?
        } else {
            default_port
        };
        (h.to_string(), port)
    } else if let Some((h, p)) = s.rsplit_once(':') {
        match (h.contains(':'), p.parse::<u16>()) {
            (false, Ok(port)) => (h.to_string(), explicit_port.unwrap_or(port)),
            _ => (s.to_string(), explicit_port.unwrap_or(default_port)),
        }
    } else {
        (s.to_string(), explicit_port.unwrap_or(default_port))
    };
    let ip = if let Ok(ip) = host.parse::<IpAddr>() {
        ip
    } else {
        (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| format!("resolve radius-server '{server}': {e}"))?
            .next()
            .ok_or_else(|| format!("resolve radius-server '{server}': no addresses"))?
            .ip()
    };
    let acct_port = if radsec {
        port
    } else {
        port.checked_add(1).unwrap_or(port)
    };
    Ok((
        SocketAddr::new(ip, port),
        SocketAddr::new(ip, acct_port),
        radsec,
        host,
    ))
}

fn resolve_radius_target(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    at: u64,
) -> Option<RadiusTarget> {
    if let Some(profile) = crate::ft::profile_for(store, ap_cn, iface, at) {
        let server = profile.radius_server.trim();
        if !server.is_empty() && !profile.radius_secret.is_empty() {
            if let Ok((upstream, acct_upstream, radsec, host)) = parse_radius_server(
                server,
                profile.radius_port,
                &profile.radius_transport,
            ) {
                let tls = if radsec {
                    match radsec_client(
                        &profile.radius_ca,
                        &profile.radius_cert,
                        &profile.radius_key,
                    ) {
                        Ok(tls) => Some(tls),
                        Err(e) => {
                            eprintln!("eap-relay: RadSec profile TLS config failed: {e}");
                            return None;
                        }
                    }
                } else {
                    None
                };
                let tls_name = profile
                    .radius_server_name
                    .clone()
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or(host);
                return Some(RadiusTarget {
                    upstream,
                    acct_upstream,
                    secret: Arc::new(profile.radius_secret.as_bytes().to_vec()),
                    radsec,
                    tls_name,
                    tls,
                });
            }
        }
    }
    #[cfg(test)]
    if let Some(t) = TEST_TARGET
        .lock()
        .ok()
        .and_then(|g| g.clone())
    {
        return Some(t);
    }
    None
}

static CONFIG: std::sync::RwLock<Option<Arc<EapRelayConfig>>> = std::sync::RwLock::new(None);
/// Tokio runtime handle for fire-and-forget relay work arriving from
/// non-async threads (the in-process dataplane OS threads). Captured when
/// `init` runs inside the controller's Tokio runtime.
static RUNTIME_HANDLE: Mutex<Option<tokio::runtime::Handle>> = Mutex::new(None);

fn runtime_handle() -> Option<tokio::runtime::Handle> {
    tokio::runtime::Handle::try_current()
        .ok()
        .or_else(|| RUNTIME_HANDLE.lock().ok().and_then(|g| g.clone()))
}

/// Capture the controller runtime handle at startup so non-async threads
/// (in-process dataplane) can spawn async EAP exchanges before relay config
/// is installed.
pub fn capture_runtime_handle() {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        *RUNTIME_HANDLE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle);
    }
}

/// Test serialization lock: CONFIG / the upstream socket / the session map
/// are process-global, so tests touching them must not run in parallel.
#[cfg(test)]
pub static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
pub(crate) static MOCK_PROCESS_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static MOCK_SEND_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static MOCK_DRAIN_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static MOCK_PACKETS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static MOCK_THREAD_CPU_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) fn thread_cpu_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    if rc == 0 {
        (ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64
    } else {
        0
    }
}
#[cfg(test)]
pub(crate) static HANDLE_BUILD_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static HANDLE_EXCHANGE_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static HANDLE_VERIFY_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static HANDLE_ACCEPT_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static HANDLE_TOTAL_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static ACC_POLICY_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static ACC_PMK_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static ACC_OKC_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static ACC_M1_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static ACC_ACCT_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static SOCK_CREATE_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static STATE_WRITE_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static STATE_WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static ACCT_TASK_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static SETUP_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static ENCODE_REQ_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static CAP_EXTRACT_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static CAP_DERIVE_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static CAP_JSON_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static OKC_DERIVE_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static OKC_JSON_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static OKC_MISC_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static ACCT_WIRE_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static ACCT_STORE_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static REACTOR_USED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static REACTOR_FALLBACK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static REACTOR_IO_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static REACTOR_SEND_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static REACTOR_RECV_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static REACTOR_SEND_MSGS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static REACTOR_RECV_MSGS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static ASYNC_COMPLETIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(test)]
pub(crate) static ASYNC_COMPLETION_NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();

#[cfg(test)]
pub(crate) fn async_completion_notify() -> &'static tokio::sync::Notify {
    ASYNC_COMPLETION_NOTIFY.get_or_init(tokio::sync::Notify::new)
}

#[cfg(test)]
type AsyncCompletionHook = Arc<dyn Fn([u8; 6]) + Send + Sync>;
#[cfg(test)]
static ASYNC_COMPLETION_HOOK: Mutex<Option<AsyncCompletionHook>> = Mutex::new(None);

#[cfg(test)]
pub(crate) fn set_async_completion_hook(hook: Option<AsyncCompletionHook>) {
    *ASYNC_COMPLETION_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
}

/// Accessor for cross-module tests (agent bus drives /v1/agent/eap) that
/// must serialize against the `eap_relay` tests.
#[cfg(test)]
pub async fn test_lock() -> tokio::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().await
}

/// Test-only config install with an explicit exchange timeout (the agent
/// bus tests point the relay at a silent socket to model a slow upstream).
#[cfg(test)]
pub fn test_init_timeout(upstream: std::net::SocketAddr, timeout: std::time::Duration) {
    test_set_target(upstream, upstream, b"test-secret-please-ignore");
    init(EapRelayConfig {
        nas_identifier: "test-nas".into(),
        timeout,
    });
}

#[cfg(test)]
pub fn test_init_target(
    upstream: std::net::SocketAddr,
    acct_upstream: std::net::SocketAddr,
    secret: &[u8],
    timeout: std::time::Duration,
) {
    test_set_target(upstream, acct_upstream, secret);
    init(EapRelayConfig {
        nas_identifier: "test-nas".into(),
        timeout,
    });
}

#[cfg(test)]
fn skip_accept_step(name: &str) -> bool {
    std::env::var_os(name).is_some()
}

/// Test-only reset: drop the config, session map and session sockets so a
/// cross-module test (agent bus) cannot leak state into `eap_relay` tests.
#[cfg(test)]
pub fn test_reset() {
    *CONFIG.write().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    *TEST_TARGET.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    test_sessions().clear();
    generations().clear();
    session_socks().clear();
    if let Ok(mut pool) = session_sock_pool().lock() {
        pool.clear();
    }
    EAP_SWEEPER_EPOCH.fetch_add(1, Ordering::AcqRel);
    retransmit_notify().notify_one();
    *RUNTIME_HANDLE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    *ASYNC_COMPLETION_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    let old = take_reactor();
    drop(old);
    REACTOR_WORKER_COUNT.store(DEFAULT_REACTOR_WORKERS, Ordering::Relaxed);
    reset_slot_pool();
    ASYNC_COMPLETIONS.store(0, std::sync::atomic::Ordering::Relaxed);
    if let Some(inflight) = ASYNC_INFLIGHT.get() {
        inflight.clear();
    }
    ASYNC_INFLIGHT_COUNT.store(0, std::sync::atomic::Ordering::Release);
}

/// Install the relay config with the default reactor worker count.
pub fn init(cfg: EapRelayConfig) {
    init_with_workers(cfg, DEFAULT_REACTOR_WORKERS);
}

/// Install the relay config with a controller-budgeted reactor worker count.
pub fn init_with_workers(cfg: EapRelayConfig, reactor_workers: usize) {
    REACTOR_WORKER_COUNT.store(reactor_workers.max(1), Ordering::Relaxed);
    let old = take_reactor();
    drop(old);
    reset_slot_pool();
    *CONFIG
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(cfg));
    // A new config may point at a different upstream; every cached session
    // socket is connected to the old target. In-flight exchanges keep their
    // Arc alive and finish against the old target; new rounds bind fresh.
    session_socks().clear();
    if let Ok(mut pool) = session_sock_pool().lock() {
        pool.clear();
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        spawn_eap_retransmit_sweeper(&handle);
        *RUNTIME_HANDLE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle);
    }
}

pub fn configured() -> Option<Arc<EapRelayConfig>> {
    CONFIG.read().ok()?.clone()
}

/// One EAP session: client mid-authentication against one BSS.
#[derive(Clone)]
pub struct EapSession {
    /// RADIUS State attribute from the last Access-Challenge.
    pub state: Option<Vec<u8>>,
    /// Encoded last Access-Request (State included), so a client EAP
    /// retransmit can be replayed to the server verbatim.
    pub last_request: Vec<u8>,
    /// EAP identity (User-Name) from the first Response/Identity. `FreeRADIUS`
    /// matches its EAP session on User-Name as well as State, and only the
    /// identity message carries a name — later EAP messages must reuse it.
    pub user_name: Arc<str>,
    /// SSID of the BSS this session started on, reused for Called-Station-Id
    /// on subsequent rounds instead of re-resolving the AP profile.
    pub ssid: Arc<str>,
    /// Fingerprint of the last EAP message for retransmit detection without
    /// copying/parsing the previous Access-Request on every round.
    pub last_eap_hash: u64,
    pub last_eap_len: usize,
    /// EAP Identifier from the last server Request, which the next client
    /// Response must echo (RFC 3579 §2.2).
    pub expected_eap_id: Option<u8>,
    /// BSSID this session belongs to, for authenticator-side retransmits.
    pub bssid: [u8; 6],
    /// Non-split-MAC controller-handshake BSS: retransmits go to this AP
    /// agent instead of the raw split-MAC path.
    pub relay_controller: String,
    pub relay_ap: String,
    pub relay_iface: String,
    /// Last EAP-Request sent to the peer (RFC 3748 §4.3[b], RFC 3579 §2.3).
    pub last_eap_request: Vec<u8>,
    /// Next retransmission deadline in `now_ms` terms; 0 = timer disarmed.
    pub retransmit_at_ms: u64,
    /// Current retransmission period in milliseconds.
    pub retransmit_period_ms: u64,
    /// Number of retransmissions already sent for this Request.
    pub retransmit_count: u8,
    /// Last time this session was created, refreshed by a client response or
    /// an Access-Challenge; used to expire sessions whose retransmit timer is
    /// disarmed while an upstream exchange fails or a client vanishes.
    pub last_ms: u64,
}

/// client MAC -> session. In-memory by design: a controller restart drops
/// mid-auth sessions, which clients heal by retransmitting EAP-Response/ID.
static SESSIONS: OnceLock<DashMap<[u8; 6], Arc<EapSession>>> = OnceLock::new();
/// Per-client reset generation: an in-flight RADIUS exchange captures the
/// generation at entry and drops its result if a new association, EAPOL-
/// Start, kick/blacklist or forced reauth reset the session meanwhile.
/// `DashMap` keeps this off the global mutex on the concurrent EAP hot path.
const MAX_EAP_GENERATIONS: usize = 4096;
static GENERATIONS: OnceLock<DashMap<[u8; 6], (u64, u64)>> = OnceLock::new();

fn sessions() -> &'static DashMap<[u8; 6], Arc<EapSession>> {
    SESSIONS.get_or_init(DashMap::new)
}

fn generations() -> &'static DashMap<[u8; 6], (u64, u64)> {
    GENERATIONS.get_or_init(DashMap::new)
}

fn generation_of(client: impl std::borrow::Borrow<[u8; 6]>) -> u64 {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    generations().get(client).map_or(0, |v| v.0)
}

/// Current reset generation for a client. Used by the EAP relay to
/// cancel an in-flight Access-Request after kick/reauth/blacklist.
#[must_use] pub fn session_generation(client: &[u8; 6]) -> u64 {
    generation_of(client)
}

/// Drop any in-flight EAP relay session for this client (new association /
/// EAPOL-Start): stale RADIUS State/identity must not leak into a new EAP run.
pub fn reset_session(client: &[u8; 6]) {
    sessions().remove(client);
    drop_session_socket(client);
    let now = crate::now_ms();
    let gens = generations();
    if gens.len() >= MAX_EAP_GENERATIONS {
        gens.retain(|_, (_, at)| now.saturating_sub(*at) < crate::CLIENT_STALE_MS);
    }
    let mut g = gens.entry(*client).or_insert((0, now));
    g.0 = g.0.wrapping_add(1);
    g.1 = now;
}

/// True while an EAP exchange is in flight for this client (a RADIUS
/// challenge/state is stored awaiting the next client response).
#[must_use] pub fn session_active(client: &[u8; 6]) -> bool {
    sessions().contains_key(client)
}

/// Test hook: direct access to the session map.
#[must_use] pub fn test_sessions() -> &'static DashMap<[u8; 6], Arc<EapSession>> {
    sessions()
}

static EAP_RETRANSMIT_NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();

fn retransmit_notify() -> &'static tokio::sync::Notify {
    EAP_RETRANSMIT_NOTIFY.get_or_init(tokio::sync::Notify::new)
}

fn notify_retransmit_schedule() {
    retransmit_notify().notify_one();
}

fn spawn_eap_retransmit_sweeper(handle: &tokio::runtime::Handle) {
    let epoch = EAP_SWEEPER_EPOCH.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    let notify = retransmit_notify();
    notify.notify_one();
    handle.spawn(async move {
        loop {
            if EAP_SWEEPER_EPOCH.load(Ordering::Acquire) != epoch {
                break;
            }
            let now = crate::now_ms();
            let next = eap_retransmit_sweep(now);
            let sleep_ms = next.map_or(60_000, |at| at.saturating_sub(now).max(1));
            tokio::select! {
                () = tokio::time::sleep(Duration::from_millis(sleep_ms)) => {}
                () = notify.notified() => {}
            }
        }
    });
}

/// Retransmit EAP-Requests whose timer expired (RFC 3748 §4.3[b], RFC 3579
/// §2.3), backing off up to `RTOmax` and sending EAP-Failure after the retry
/// counter is exhausted (RFC 3748 §4.1). Returns the next scheduled deadline
/// so the sweeper can sleep until it instead of polling.
fn eap_retransmit_sweep(now: u64) -> Option<u64> {
    struct EapSend {
        client: [u8; 6],
        frame: Vec<u8>,
        relay_controller: String,
        relay_ap: String,
        relay_iface: String,
    }
    let mut to_send: Vec<EapSend> = Vec::new();
    let mut expired: Vec<[u8; 6]> = Vec::new();
    let mut next_deadline: Option<u64> = None;
    let consider = |at: u64, next: &mut Option<u64>| {
        if at != 0 && next.is_none_or(|cur| at < cur) {
            *next = Some(at);
        }
    };
    for mut entry in sessions().iter_mut() {
        let client = *entry.key();
        let sess = Arc::make_mut(entry.value_mut());
        if sess.retransmit_at_ms == 0 {
            let expire_at = sess.last_ms.saturating_add(EAP_SESSION_IDLE_MS);
            if now >= expire_at {
                expired.push(client);
            } else {
                consider(expire_at, &mut next_deadline);
            }
            continue;
        }
        if now < sess.retransmit_at_ms {
            consider(sess.retransmit_at_ms, &mut next_deadline);
            continue;
        }
        if sess.retransmit_count >= EAP_RETRANSMIT_MAX_RETRIES {
            let id = sess.last_eap_request.get(1).copied().unwrap_or(1);
            let fail = [4u8, id, 0, 4];
            to_send.push(EapSend {
                client,
                frame: eapol_frame(client, sess.bssid, &fail),
                relay_controller: sess.relay_controller.clone(),
                relay_ap: sess.relay_ap.clone(),
                relay_iface: sess.relay_iface.clone(),
            });
            sess.retransmit_at_ms = 0;
            expired.push(client);
            continue;
        }
        to_send.push(EapSend {
            client,
            frame: eapol_frame(client, sess.bssid, &sess.last_eap_request),
            relay_controller: sess.relay_controller.clone(),
            relay_ap: sess.relay_ap.clone(),
            relay_iface: sess.relay_iface.clone(),
        });
        sess.retransmit_count = sess.retransmit_count.saturating_add(1);
        let cap = EAP_RETRANSMIT_MAX_MS.max(sess.retransmit_period_ms);
        let next = sess.retransmit_period_ms.saturating_mul(2).min(cap);
        sess.retransmit_period_ms = next;
        sess.retransmit_at_ms = now.saturating_add(next);
        consider(sess.retransmit_at_ms, &mut next_deadline);
    }
    for client in expired {
        sessions().remove(&client);
        drop_session_socket(client);
    }
    for send in to_send {
        if !send.relay_ap.is_empty() && !send.relay_iface.is_empty() {
            crate::agent_bus::push_eapol_tx(
                &send.relay_controller,
                &send.relay_ap,
                &send.relay_iface,
                &crate::splitmac::mac_str(&send.client),
                send.frame,
            );
        } else {
            crate::dataplane::send_raw_client_frame(send.frame);
        }
    }
    next_deadline
}

#[cfg(test)]
pub(crate) fn eap_retransmit_tick(now: u64) {
    let _ = eap_retransmit_sweep(now);
}

static RADIUS_IDS: OnceLock<Mutex<HashMap<SocketAddr, u8>>> = OnceLock::new();
const EAP_RETRANSMIT_INITIAL_MS: u64 = 1_000;
const EAP_RETRANSMIT_MIN_MS: u64 = 200;
const EAP_RETRANSMIT_MAX_MS: u64 = 20_000;
const EAP_RETRANSMIT_MAX_RETRIES: u8 = 4;
/// Upper bound for a session with no armed retransmit timer (for example
/// while an upstream RADIUS exchange is in flight or after it failed). Keeps
/// the in-memory session map bounded when a client disappears.
const EAP_SESSION_IDLE_MS: u64 = 120_000;
static EAP_SWEEPER_EPOCH: AtomicU64 = AtomicU64::new(0);

fn radius_ids() -> &'static Mutex<HashMap<SocketAddr, u8>> {
    RADIUS_IDS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Allocate the next RADIUS Identifier for a specific upstream server.
/// Identifiers are independent per server and wrap naturally after 255
/// (RFC 2865 §3: the Identifier matches responses to requests).
fn next_radius_id(target: SocketAddr) -> u8 {
    let mut ids = radius_ids()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = ids.entry(target).or_insert(0);
    let out = *id;
    *id = id.wrapping_add(1);
    out
}

const RNG_BUF_LEN: usize = 4096;
const RADIUS_AUTH_LEN: usize = 16;
const ACCT_STATUS_START: u32 = 1;
const ACCT_STATUS_STOP: u32 = 2;
const ACCT_STATUS_INTERIM_UPDATE: u32 = 3;
const ACCT_TERMINATE_USER_REQUEST: u32 = 1;
const ACCT_TERMINATE_IDLE_TIMEOUT: u32 = 4;
const ACCT_INTERIM_INTERVAL_MS: u64 = 300_000;
const ACCT_SWEEP_INTERVAL_SECS: u64 = 60;

fn random_u8() -> Result<u8, String> {
    Ok(random16()?[0])
}

fn identity_request_eap() -> [u8; 5] {
    // RFC 3748 §5.1: EAP-Request/Identity. Use a fresh Identifier per
    // exchange instead of a fixed constant so concurrent sessions cannot be
    // confused with each other.
    let id = random_u8().unwrap_or(1);
    [1, id, 0, 5, 1]
}

fn random16() -> Result<[u8; RADIUS_AUTH_LEN], String> {
    use std::cell::RefCell;
    use ring::rand::SecureRandom;
    static RNG: OnceLock<ring::rand::SystemRandom> = OnceLock::new();
    thread_local! {
        // Bulk-fill 4 KiB per getrandom call instead of one syscall per
        // RADIUS Request Authenticator.
        static BUF: RefCell<([u8; RNG_BUF_LEN], usize)> = const { RefCell::new(([0u8; RNG_BUF_LEN], RNG_BUF_LEN)) };
    }
    BUF.with(|cell| {
        let mut g = cell.borrow_mut();
        if g.1 + RADIUS_AUTH_LEN > g.0.len() {
            let rng = RNG.get_or_init(ring::rand::SystemRandom::new);
            rng.fill(&mut g.0).map_err(|_| "RNG failure".to_string())?;
            g.1 = 0;
        }
        let mut out = [0u8; RADIUS_AUTH_LEN];
        out.copy_from_slice(&g.0[g.1..g.1 + RADIUS_AUTH_LEN]);
        g.1 += RADIUS_AUTH_LEN;
        Ok(out)
    })
}

/// Map a keyed BSS MAC back to (`ap_cn`, ifname) by scanning the registries.
pub fn find_keyed_ap_by_bssid(store: &StateStore, bssid: &[u8; 6]) -> Option<(String, String)> {
    let want = crate::splitmac::mac_str(bssid);
    let now = crate::now_ms();
    for ap_cn in store.ap_names() {
        let key = StateKey::UserField {
            client: format!("ap:{ap_cn}"),
            field: "keyed_bss".into(),
        };
        let Some(v) = store.get(&key, now) else { continue };
        let Some(obj) = v.as_object() else { continue };
        for (ifname, mac) in obj {
            if let Some(m) = mac.as_str() {
                if m.eq_ignore_ascii_case(&want) {
                    return Some((ap_cn, ifname.clone()));
                }
            }
        }
    }
    None
}

/// Parse an 802.11 data MPDU into (client TA, BSSID RA, `EAPoL` packet type,
/// `EAPoL` body) if it is an `EAPoL` frame. ToDS=1 frames from a client:
/// addr1 = BSSID, addr2 = client (802.11-2020 §9.2.4.1.4/§9.2.4.3,
/// §9.3.2.1.1/§9.3.2.1.4 LLC/SNAP `EtherType` 0x888e). Type 0 = EAP packet,
/// 1 = EAPOL-Start, 3 = EAPOL-Key (802.11-2020 §6.3.22/§12.7.2).
/// Parse a `ToDS` 802.11 data MPDU carrying `EAPoL` and return the full
/// `EAPoL` frame (802.1X header + body) together with (TA, RA, packet type).
/// EAPoL-Key needs the header for `ptk::handle_eapol`; EAP relay callers
/// use `parse_eapol_from_80211_any` to get the body only.
type ParsedEapol80211 = ([u8; 6], [u8; 6], u8, Vec<u8>);
type PreparedEapExchange = (Arc<EapRelayConfig>, EapPrepared, Option<(usize, u8)>);

/// Extract the full `EAPoL` frame from a `ToDS` data MPDU (802.11-2020
/// §9.2.4.1.4 ToDS/FromDS, §9.3.2.1.1 data frame, §9.3.2.1.4 LLC/SNAP).
#[must_use] pub fn parse_eapol_frame_from_80211(raw: &[u8]) -> Option<ParsedEapol80211> {
    if raw.len() < 24 {
        return None;
    }
    let fc = u16::from_le_bytes([raw[0], raw[1]]);
    if fc & 0x0100 == 0 {
        return None; // not ToDS
    }
    if fc & 0x4000 != 0 {
        return None; // protected frames are data, never EAPoL
    }
    let mut off = 24;
    let qos = fc & 0x0080 != 0;
    if qos {
        off += 2; // QoS Control (802.11-2020 §9.2.4.5)
        if fc & 0x8000 != 0 {
            off += 4; // HT Control, +HTC (802.11-2020 §9.2.4.1.10/§9.2.4.6)
        }
    }
    if raw.len() < off + 8 {
        return None;
    }
    let llc = &raw[off..off + 8];
    if llc[..8] != [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e] {
        return None;
    }
    let eapol = &raw[off + 8..];
    // EAPoL header: version(1) packet_type(1) body_len(2).
    if eapol.len() < 4 {
        return None;
    }
    let body_len = u16::from_be_bytes([eapol[2], eapol[3]]) as usize;
    if eapol.len() < 4 + body_len {
        return None;
    }
    let mut ta = [0u8; 6];
    ta.copy_from_slice(&raw[10..16]);
    let mut ra = [0u8; 6];
    ra.copy_from_slice(&raw[4..10]);
    Some((ta, ra, eapol[1], eapol[..4 + body_len].to_vec()))
}

/// As [`parse_eapol_frame_from_80211`], returning the `EAPoL` body after the
/// 4-byte 802.1X header.
#[must_use] pub fn parse_eapol_from_80211_any(raw: &[u8]) -> Option<ParsedEapol80211> {
    let (ta, ra, typ, eapol) = parse_eapol_frame_from_80211(raw)?;
    Some((ta, ra, typ, eapol[4..].to_vec()))
}

/// Parse an 802.11 data MPDU into (client TA, BSSID RA, EAP body) if it is
/// an `EAPoL` frame carrying an EAP packet (type 0) (802.11-2020 §9.3.2.1.4,
/// §12.7.2; EAP packet format RFC 3748 §4).
#[must_use] pub fn parse_eapol_from_80211(raw: &[u8]) -> Option<([u8; 6], [u8; 6], Vec<u8>)> {
    let (ta, ra, typ, body) = parse_eapol_from_80211_any(raw)?;
    if typ != 0 || body.len() < 4 {
        return None;
    }
    Some((ta, ra, body))
}

/// Build an `EAPoL` Ethernet frame (dst, src, 0x888e, EAP packet). Also used
/// by `ptk::handle_assoc_keyed` for the initial EAP-Request/Identity.
/// `FromDS` data MPDU with LLC/SNAP 0x888e (802.11-2020 §9.2.4.1.4,
/// §9.3.2.1.1/§9.3.2.1.4, §12.7.2; EAP-Request/Identity RFC 3748 §5.1).
pub(crate) fn eapol_frame(client: impl std::borrow::Borrow<[u8; 6]>, bssid: impl std::borrow::Borrow<[u8; 6]>, eap: &[u8]) -> Vec<u8> {
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    // Build the 802.11 data MPDU directly (FromDS, unprotected) instead of
    // allocating an Ethernet frame and copying it into a second buffer.
    let mut f = Vec::with_capacity(24 + 8 + 4 + eap.len());
    f.extend_from_slice(&[0x08, 0x02, 0, 0]);
    f.extend_from_slice(client);
    f.extend_from_slice(bssid);
    f.extend_from_slice(bssid);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
    f.push(2); // EAPoL version 2001
    f.push(0); // EAP packet
    f.extend_from_slice(&(eap.len() as u16).to_be_bytes());
    f.extend_from_slice(eap);
    f
}

/// Build the EAP-Request/Identity frame for a keyed BSS. Reuse the pending
/// identity request when an EAP session already exists (for example the
/// EAPOL-Start responder created it), otherwise use a fresh Identifier.
#[must_use] pub fn identity_request_frame(
    client: impl std::borrow::Borrow<[u8; 6]>,
    bssid: impl std::borrow::Borrow<[u8; 6]>,
) -> Vec<u8> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
    if let Some(sess) = sessions().get(client) {
        if sess.bssid == *bssid
            && sess.last_eap_request.len() == 5
            && sess.last_eap_request[0] == 1
            && sess.last_eap_request[4] == 1
        {
            return eapol_frame(client, bssid, &sess.last_eap_request);
        }
    }
    eapol_frame(client, bssid, &identity_request_eap())
}

/// Per-session upstream sockets. `FreeRADIUS` keys an EAP conversation by the
/// source (IP, port) of the UDP packets — a fresh ephemeral port per request
/// would orphan the conversation mid-handshake — so the socket lives for the
/// whole conversation and is keyed by client MAC. Different clients use
/// different sockets, so concurrent conversations never share a lock or an
/// id space: the old single global socket serialized every exchange behind
/// one mutex (and capped in-flight exchanges at the 256-entry RADIUS id
/// space); per-session sockets remove both ceilings.
///
/// The sockets are async Tokio sockets: a slow upstream parks a task, not a
/// thread, so a 1024-client storm never grows the OS thread count.
type SessionSock = Arc<tokio::net::UdpSocket>;

static SESSION_SOCKS: OnceLock<DashMap<[u8; 6], (SocketAddr, SessionSock)>> = OnceLock::new();
static SESSION_SOCK_POOL: OnceLock<Mutex<Vec<(SocketAddr, SessionSock)>>> = OnceLock::new();

// ---- Shared-socket batched RADIUS reactor --------------------------------
//
// One shared pool of connected UDP sockets is registered in an epoll fd that
// a single Tokio task watches via AsyncFd. Requests are batched per socket
// with sendmmsg and replies drained with recvmmsg, eliminating per-exchange
// Tokio socket registration, timers, and syscall-per-packet overhead.

const DEFAULT_REACTOR_WORKERS: usize = 3;
const REACTOR_SOCKETS_PER_WORKER: usize = 6;
const REACTOR_IDS: usize = 256;
static REACTOR_WORKER_COUNT: AtomicUsize = AtomicUsize::new(DEFAULT_REACTOR_WORKERS);

fn reactor_workers() -> usize {
    REACTOR_WORKER_COUNT.load(Ordering::Relaxed).max(1)
}

/// Upstream RADIUS exchanges are retried this many times before the EAP
/// conversation is failed with an Access-Reject.
const EAP_UPSTREAM_RETRIES: usize = 3;

/// Batch the per-packet EAP reactor queue: drain up to this many queued
/// packets in one reactor wakeup, but stop after this many consecutive
/// empty polls so a trickle stream doesn't add full-batch latency.
const EAP_BATCH_MAX: usize = 2000;
const EAP_BATCH_MAX_IDLE_POLLS: usize = 4;
const EAP_BATCH_POLL_US: u64 = 20;
const EAP_BATCH_WAIT_MS: u64 = 2;

/// Lowercase hex nibbles, shared by every MAC/bytes formatter here.
const HEX_LC: &[u8; 16] = b"0123456789abcdef";

struct ReactorQueued {
    sock: u16,
    id: u8,
    deadline: std::time::Instant,
}

struct ReactorSlotState {
    request: Vec<u8>,
    result: Option<Result<Vec<u8>, String>>,
    waker: Option<std::task::Waker>,
}

struct ReactorSlots {
    worker_id: usize,
    states: Vec<Mutex<ReactorSlotState>>,
}

enum EapCompletion {
    InjectRaw([u8; 6]),
    Oneshot(tokio::sync::oneshot::Sender<Vec<Vec<u8>>>),
}

struct FusedEapJob {
    store: Arc<StateStore>,
    ap_cn: String,
    iface: String,
    client: [u8; 6],
    bssid: [u8; 6],
    eap: Vec<u8>,
    completion: EapCompletion,
}

struct FusedEapPending {
    store: Arc<StateStore>,
    cfg: Arc<EapRelayConfig>,
    ap_cn: String,
    iface: String,
    prep: EapPrepared,
    completion: EapCompletion,
    #[cfg(test)]
    ex_t0: std::time::Instant,
}

fn deliver_eap_completion(completion: EapCompletion, frames: Vec<Vec<u8>>) {
    match completion {
        EapCompletion::InjectRaw(client) => {
            for frame in frames {
                crate::dataplane::send_raw_client_frame(frame);
            }
            async_inflight_remove(client);
            #[cfg(test)]
            {
                ASYNC_COMPLETIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let hook = ASYNC_COMPLETION_HOOK
                    .lock()
                    .ok()
                    .and_then(|g| g.clone());
                if let Some(hook) = hook {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        hook(client);
                    }));
                }
                if let Some(n) = ASYNC_COMPLETION_NOTIFY.get() {
                    n.notify_one();
                }
            }
        }
        EapCompletion::Oneshot(tx) => {
            let _ = tx.send(frames);
        }
    }
}

type CompletedFused = (usize, FusedEapPending, Result<Vec<u8>, String>);

struct PendingFused(Vec<Option<FusedEapPending>>);

impl PendingFused {
    fn new(len: usize) -> Self {
        Self((0..len).map(|_| None).collect())
    }
}

impl std::ops::Deref for PendingFused {
    type Target = [Option<FusedEapPending>];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for PendingFused {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for PendingFused {
    fn drop(&mut self) {
        for job in self.0.iter_mut().filter_map(std::option::Option::take) {
            deliver_eap_completion(job.completion, Vec::new());
        }
    }
}

struct ReactorQueue {
    worker_id: usize,
    queue: Mutex<Vec<ReactorQueued>>,
    eap_queue: Mutex<Vec<FusedEapJob>>,
    slots: Arc<ReactorSlots>,
    wake_pending: std::sync::atomic::AtomicBool,
    shutdown: std::sync::atomic::AtomicBool,
    eventfd: std::os::fd::OwnedFd,
}

struct ReactorHandle {
    upstream: SocketAddr,
    workers: Vec<Arc<ReactorQueue>>,
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl Drop for ReactorHandle {
    fn drop(&mut self) {
        for worker in &self.workers {
            worker.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
            wake_reactor(worker);
        }
        let threads = std::mem::take(
            &mut *self
                .threads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for thread in threads {
            let _ = thread.join();
        }
        for worker in &self.workers {
            let jobs: Vec<FusedEapJob> = {
                let mut q = worker
                    .eap_queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                q.drain(..).collect()
            };
            for job in jobs {
                deliver_eap_completion(job.completion, Vec::new());
            }
        }
    }
}

fn take_reactor() -> Option<ReactorHandle> {
    REACTOR
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
}

struct ReactorExchangeFuture {
    slots: Arc<ReactorSlots>,
    slot: usize,
}

impl std::future::Future for ReactorExchangeFuture {
    type Output = Result<Vec<u8>, String>;

    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> {
        let mut st = self.slots.states[self.slot]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(res) = st.result.take() {
            return std::task::Poll::Ready(res);
        }
        st.waker = Some(cx.waker().clone());
        std::task::Poll::Pending
    }
}

static REACTOR: Mutex<Option<ReactorHandle>> = Mutex::new(None);
static SLOT_POOL: OnceLock<Mutex<Vec<Vec<u8>>>> = OnceLock::new();

fn slot_pool() -> &'static Mutex<Vec<Vec<u8>>> {
    SLOT_POOL.get_or_init(|| Mutex::new(Vec::new()))
}

fn reset_slot_pool() {
    let count = reactor_workers() * REACTOR_SOCKETS_PER_WORKER;
    if let Ok(mut pools) = slot_pool().lock() {
        pools.clear();
        pools.reserve(count);
        for _ in 0..count {
            let mut ids: Vec<u8> = (0..REACTOR_IDS).map(|i| i as u8).collect();
            ids.reverse();
            pools.push(ids);
        }
    }
}

fn client_slot_hash(client: impl std::borrow::Borrow<[u8; 6]>) -> usize {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    let mut h = 0x9e37_79b9_7f4a_7c15_u64;
    for &b in client {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h as usize
}

fn client_worker(client: impl std::borrow::Borrow<[u8; 6]>) -> usize {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    client_slot_hash(client) % reactor_workers()
}

fn alloc_reactor_slot(client: impl std::borrow::Borrow<[u8; 6]>) -> Option<(usize, u8)> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    let mut pools = slot_pool().lock().ok()?;
    let workers = reactor_workers();
    let hash = client_slot_hash(client);
    let worker = hash % workers;
    let base = worker * REACTOR_SOCKETS_PER_WORKER;
    let preferred = (hash / workers) % REACTOR_SOCKETS_PER_WORKER;
    for off in 0..REACTOR_SOCKETS_PER_WORKER {
        let local = (preferred + off) % REACTOR_SOCKETS_PER_WORKER;
        let idx = base + local;
        if let Some(id) = pools[idx].pop() {
            return Some((idx, id));
        }
    }
    None
}

fn release_reactor_slot(sock: usize, id: u8) {
    if let Ok(mut pools) = slot_pool().lock() {
        if let Some(pool) = pools.get_mut(sock) {
            pool.push(id);
        }
    }
}

fn reactor_slot_for(upstream: SocketAddr, client: impl std::borrow::Borrow<[u8; 6]>) -> Option<(usize, u8)> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    let mut guard = REACTOR.lock().ok()?;
    match guard.as_ref() {
        Some(handle) if handle.upstream != upstream => return None,
        Some(_) => {}
        None => {
            *guard = spawn_reactor(upstream);
        }
    }
    let handle = guard.as_ref()?;
    if handle.upstream != upstream {
        return None;
    }
    let worker = client_worker(client);
    let inner = handle.workers.get(worker)?;
    if inner.shutdown.load(std::sync::atomic::Ordering::SeqCst) {
        return None;
    }
    drop(guard);
    let r = alloc_reactor_slot(client);
    #[cfg(test)]
    if r.is_none() { eprintln!("reactor: no slot"); }
    r
}

fn wake_reactor(inner: &ReactorQueue) {
    use std::os::fd::AsRawFd;
    if !inner.wake_pending.swap(true, std::sync::atomic::Ordering::SeqCst) {
        let one: u64 = 1;
        unsafe {
            libc::write(
                inner.eventfd.as_raw_fd(),
                (&raw const one).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            );
        }
    }
}

fn enqueue_fused_eap(job: FusedEapJob) -> Result<(), FusedEapJob> {
    let worker = client_worker(job.client);
    let Ok(guard) = REACTOR.lock() else { return Err(job) };
    let Some(handle) = guard.as_ref() else { return Err(job) };
    let Some(inner) = handle.workers.get(worker) else { return Err(job) };
    if inner.shutdown.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(job);
    }
    let inner = inner.clone();
    inner
        .eap_queue
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(job);
    drop(guard);
    wake_reactor(&inner);
    Ok(())
}

fn fail_reactor_slot(slots: &ReactorSlots, slot: usize, err: String) {
    let mut st = slots.states[slot]
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if st.result.is_none() {
        st.result = Some(Err(err));
        if let Some(w) = st.waker.take() {
            w.wake();
        }
    }
}

fn spawn_reactor(upstream: SocketAddr) -> Option<ReactorHandle> {
    use std::os::fd::FromRawFd;
    let worker_count = reactor_workers();
    let mut workers: Vec<Arc<ReactorQueue>> = Vec::with_capacity(worker_count);
    for worker_id in 0..worker_count {
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            for worker in &workers {
                worker.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
                wake_reactor(worker);
            }
            return None;
        }
        let eventfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let slots = Arc::new(ReactorSlots {
            worker_id,
            states: (0..REACTOR_SOCKETS_PER_WORKER * REACTOR_IDS)
                .map(|_| {
                    Mutex::new(ReactorSlotState {
                        request: Vec::new(),
                        result: None,
                        waker: None,
                    })
                })
                .collect(),
        });
        workers.push(Arc::new(ReactorQueue {
            worker_id,
            queue: Mutex::new(Vec::new()),
            eap_queue: Mutex::new(Vec::new()),
            slots,
            wake_pending: std::sync::atomic::AtomicBool::new(false),
            shutdown: std::sync::atomic::AtomicBool::new(false),
            eventfd,
        }));
    }
    reset_slot_pool();
    let mut threads = Vec::with_capacity(worker_count);
    for inner in &workers {
        let inner_thread = inner.clone();
        let spawned = std::thread::Builder::new()
            .name(format!("eap-radius-reactor-{}", inner.worker_id))
            .spawn(move || {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    reactor_thread_main(&inner_thread, upstream);
                }));
                inner_thread
                    .shutdown
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                // Complete every outstanding exchange so callers cannot hang.
                for st in &inner_thread.slots.states {
                    let mut st = st.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if st.result.is_none() {
                        st.result = Some(Err("reactor unavailable".into()));
                        if let Some(w) = st.waker.take() {
                            w.wake();
                        }
                    }
                }
                let jobs: Vec<FusedEapJob> = {
                    let mut q = inner_thread
                        .eap_queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    q.drain(..).collect()
                };
                for job in jobs {
                    deliver_eap_completion(job.completion, Vec::new());
                }
                let mut q = inner_thread
                    .queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                q.clear();
            });
        if let Ok(handle) = spawned { threads.push(handle) } else {
            for worker in &workers {
                worker.shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
                wake_reactor(worker);
                for st in &worker.slots.states {
                    let mut st = st.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    st.result = Some(Err("reactor unavailable".into()));
                }
            }
            for handle in threads {
                let _ = handle.join();
            }
            return None;
        }
    }
    Some(ReactorHandle {
        upstream,
        workers,
        threads: Mutex::new(threads),
    })
}

fn make_reactor_socket(upstream: SocketAddr) -> Result<std::net::UdpSocket, String> {
    let bind: SocketAddr = if upstream.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = std::net::UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    sock.set_nonblocking(true).map_err(|e| e.to_string())?;
    sock.connect(upstream).map_err(|e| e.to_string())?;
    Ok(sock)
}

struct ReactorSendScratch {
    by_socket: Vec<Vec<ReactorQueued>>,
    slots: Vec<usize>,
    iovecs: Vec<libc::iovec>,
    msgs: Vec<libc::mmsghdr>,
    failed: Vec<usize>,
}

struct ReactorRecvScratch {
    _iovecs: Vec<libc::iovec>,
    msgs: Vec<libc::mmsghdr>,
}

const REACTOR_EVENTFD_TOKEN: u64 = REACTOR_SOCKETS_PER_WORKER as u64;

fn prepare_fused_eap_job(
    inner: &Arc<ReactorQueue>,
    deadlines: &mut [Option<std::time::Instant>],
    eap_pending: &mut [Option<FusedEapPending>],
    job: FusedEapJob,
) -> Option<ReactorQueued> {
    let Some((cfg, mut prep, slot_opt)) =
        prepare_eap_response(&job.store, &job.ap_cn, &job.iface, job.client, job.bssid, &job.eap)
    else {
        deliver_eap_completion(job.completion, Vec::new());
        return None;
    };
    let Some(slot) = slot_opt else {
        // Replay / no reactor slot: fall back to the async exchange path.
        #[cfg(test)]
        REACTOR_FALLBACK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(handle) = runtime_handle() else {
            deliver_eap_completion(job.completion, Vec::new());
            return None;
        };
        handle.spawn(async move {
            let prep = prep;
            let target = prep.target.clone();
            let resp = radius_exchange(&cfg, &target, &prep.client, &prep.encoded).await;
            let frames = complete_eap_response(
                &job.store,
                Some(&job.store),
                &cfg,
                &job.ap_cn,
                &job.iface,
                prep,
                resp,
            );
            deliver_eap_completion(job.completion, frames);
        });
        return None;
    };
    #[cfg(test)]
    REACTOR_USED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let local_sock = slot.0 % REACTOR_SOCKETS_PER_WORKER;
    debug_assert_eq!(slot.0 / REACTOR_SOCKETS_PER_WORKER, inner.worker_id);
    let slot_idx = local_sock * REACTOR_IDS + slot.1 as usize;
    {
        let mut st = inner.slots.states[slot_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.result = None;
        st.waker = None;
        st.request = std::mem::take(&mut prep.encoded);
    }
    let deadline = std::time::Instant::now() + cfg.timeout;
    deadlines[slot_idx] = Some(deadline);
    eap_pending[slot_idx] = Some(FusedEapPending {
        store: job.store,
        cfg,
        ap_cn: job.ap_cn,
        iface: job.iface,
        prep,
        completion: job.completion,
        #[cfg(test)]
        ex_t0: std::time::Instant::now(),
    });
    Some(ReactorQueued {
        sock: local_sock as u16,
        id: slot.1,
        deadline,
    })
}

fn reactor_thread_main(inner: &Arc<ReactorQueue>, upstream: SocketAddr) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let mut sockets = Vec::with_capacity(REACTOR_SOCKETS_PER_WORKER);
    for _ in 0..REACTOR_SOCKETS_PER_WORKER {
        match make_reactor_socket(upstream) {
            Ok(s) => sockets.push(s),
            Err(e) => {
                #[cfg(test)]
                eprintln!("reactor: socket create failed: {e}");
                #[cfg(not(test))]
                let _ = e;
                return;
            }
        }
    }
    let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if epfd < 0 {
        return;
    }
    unsafe {
        let flags = libc::fcntl(epfd, libc::F_GETFL);
        libc::fcntl(epfd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    for (idx, sock) in sockets.iter().enumerate() {
        let mut ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: idx as u64,
        };
        if unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, sock.as_raw_fd(), &mut ev) } < 0 {
            unsafe { libc::close(epfd) };
            return;
        }
    }
    {
        let mut ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: REACTOR_EVENTFD_TOKEN,
        };
        if unsafe {
            libc::epoll_ctl(
                epfd,
                libc::EPOLL_CTL_ADD,
                inner.eventfd.as_raw_fd(),
                &mut ev,
            )
        } < 0
        {
            unsafe { libc::close(epfd) };
            return;
        }
    }
    let _owned = unsafe { OwnedFd::from_raw_fd(epfd) };
    let mut deadlines: Vec<Option<std::time::Instant>> =
        vec![None; REACTOR_SOCKETS_PER_WORKER * REACTOR_IDS];
    let mut pending_waiters = 0usize;
    let mut next_deadline: Option<std::time::Instant> = None;
    const RECV_BATCH: usize = 128;
    let mut recv_bufs: Vec<[u8; 4096]> = vec![[0u8; 4096]; RECV_BATCH];
    let mut epoll_events: Vec<libc::epoll_event> = vec![unsafe { std::mem::zeroed() }; 64];
    let mut send_scratch = ReactorSendScratch {
        by_socket: (0..REACTOR_SOCKETS_PER_WORKER).map(|_| Vec::new()).collect(),
        slots: Vec::new(),
        iovecs: Vec::new(),
        msgs: Vec::new(),
        failed: Vec::new(),
    };
    let mut eap_pending = PendingFused::new(REACTOR_SOCKETS_PER_WORKER * REACTOR_IDS);
    let mut completed_fused: Vec<(usize, FusedEapPending, Result<Vec<u8>, String>)> = Vec::new();
    let mut recv_scratch = {
        let mut recv_iovecs: Vec<libc::iovec> = recv_bufs
            .iter_mut()
            .map(|b| libc::iovec {
                iov_base: b.as_mut_ptr().cast::<libc::c_void>(),
                iov_len: b.len(),
            })
            .collect();
        let mut recv_msgs: Vec<libc::mmsghdr> = (0..RECV_BATCH)
            .map(|_| unsafe { std::mem::zeroed() })
            .collect();
        for i in 0..RECV_BATCH {
            recv_msgs[i].msg_hdr.msg_iov = &mut recv_iovecs[i];
            recv_msgs[i].msg_hdr.msg_iovlen = 1;
        }
        ReactorRecvScratch { _iovecs: recv_iovecs, msgs: recv_msgs }
    };

    loop {
        if inner.shutdown.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        inner.wake_pending.store(false, std::sync::atomic::Ordering::SeqCst);
        let mut batch = {
            let mut q = inner.queue.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *q)
        };
        let eap_jobs = {
            let mut q = inner.eap_queue.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *q)
        };
        for job in eap_jobs {
            if let Some(q) = prepare_fused_eap_job(
                inner,
                &mut deadlines,
                &mut eap_pending,
                job,
            ) {
                batch.push(q);
            }
        }
        if !batch.is_empty() && batch.len() < EAP_BATCH_MAX {
            let started = std::time::Instant::now();
            let max_wait = std::time::Duration::from_millis(EAP_BATCH_WAIT_MS);
            let mut idle = 0usize;
            while batch.len() < EAP_BATCH_MAX && started.elapsed() < max_wait && idle < EAP_BATCH_MAX_IDLE_POLLS {
                std::thread::sleep(std::time::Duration::from_micros(EAP_BATCH_POLL_US));
                let more = {
                    let mut q = inner.queue.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    std::mem::take(&mut *q)
                };
                if more.is_empty() {
                    idle += 1;
                } else {
                    batch.extend(more);
                    idle = 0;
                }
            }
        }
        if !batch.is_empty() {
            #[cfg(test)]
            let io_t0 = thread_cpu_ns();
            let (added, earliest) = reactor_send_batch(
                &sockets,
                &inner.slots,
                &mut deadlines,
                batch,
                &mut send_scratch,
            );
            pending_waiters += added;
            if added > 0 {
                next_deadline = Some(match next_deadline {
                    Some(d) => d.min(earliest),
                    None => earliest,
                });
            }
            for slot in send_scratch.failed.drain(..) {
                if let Some(job) = eap_pending[slot].take() {
                    deadlines[slot] = None;
                    finish_fused_eap(
                        &inner.slots,
                        slot,
                        slot / REACTOR_IDS,
                        (slot % REACTOR_IDS) as u8,
                        job,
                        Err("send failed".into()),
                    );
                }
            }
            #[cfg(test)]
            REACTOR_IO_NS.fetch_add(
                thread_cpu_ns().saturating_sub(io_t0),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        if inner.shutdown.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        let timeout_ms = if pending_waiters > 0 {
            match next_deadline {
                Some(d) => {
                    let now = std::time::Instant::now();
                    if d > now {
                        d.duration_since(now).as_millis().min(i32::MAX as u128) as i32
                    } else {
                        0
                    }
                }
                None => -1,
            }
        } else {
            -1
        };
        let n = unsafe {
            libc::epoll_wait(
                epfd,
                epoll_events.as_mut_ptr(),
                epoll_events.len() as libc::c_int,
                timeout_ms,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if n == 0 {
            let now = std::time::Instant::now();
            let mut expired = 0usize;
            let mut earliest: Option<std::time::Instant> = None;
            for (slot, deadline) in deadlines.iter_mut().enumerate() {
                let Some(d) = *deadline else { continue };
                if d <= now {
                    *deadline = None;
                    if let Some(job) = eap_pending[slot].take() {
                        finish_fused_eap(
                            &inner.slots,
                            slot,
                            slot / REACTOR_IDS,
                            (slot % REACTOR_IDS) as u8,
                            job,
                            Err("timeout".into()),
                        );
                    } else {
                        fail_reactor_slot(&inner.slots, slot, "timeout".into());
                    }
                    expired += 1;
                } else {
                    earliest = Some(match earliest {
                        Some(e) => e.min(d),
                        None => d,
                    });
                }
            }
            pending_waiters = pending_waiters.saturating_sub(expired);
            next_deadline = if pending_waiters == 0 { None } else { earliest };
            continue;
        }
        for ev in epoll_events.iter().take(n as usize) {
            let token = ev.u64;
            if token == REACTOR_EVENTFD_TOKEN {
                let mut val: u64 = 0;
                unsafe {
                    libc::read(
                        inner.eventfd.as_raw_fd(),
                        (&raw mut val).cast::<libc::c_void>(),
                        std::mem::size_of::<u64>(),
                    );
                }
                continue;
            }
            let sock_idx = token as usize;
            if sock_idx >= sockets.len() {
                continue;
            }
            let fd = sockets[sock_idx].as_raw_fd();
            #[cfg(test)]
            let io_t0 = thread_cpu_ns();
            let drained = reactor_drain_socket(
                fd,
                sock_idx,
                &inner.slots,
                &mut deadlines,
                &mut eap_pending,
                &mut completed_fused,
                &mut recv_bufs,
                &mut recv_scratch,
            );
            #[cfg(test)]
            REACTOR_IO_NS.fetch_add(
                thread_cpu_ns().saturating_sub(io_t0),
                std::sync::atomic::Ordering::Relaxed,
            );
            pending_waiters = pending_waiters.saturating_sub(drained);
            if pending_waiters == 0 {
                next_deadline = None;
            }
        }
        // Two-phase completion: after draining every ready socket, finish
        // the completed exchanges on this reactor worker so the two reactor
        // threads parallelize state/accept CPU alongside the Tokio worker.
        for item in completed_fused.drain(..) {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                finish_completed_fused(&inner.slots, item);
            }));
        }
    }
}

fn finish_completed_fused(slots: &ReactorSlots, item: CompletedFused) {
    let (slot, job, resp) = item;
    finish_fused_eap(
        slots,
        slot,
        slot / REACTOR_IDS,
        (slot % REACTOR_IDS) as u8,
        job,
        resp,
    );
}

fn finish_fused_eap(
    slots: &ReactorSlots,
    slot_idx: usize,
    sock_idx: usize,
    id: u8,
    job: FusedEapPending,
    resp: Result<Vec<u8>, String>,
) {
    #[cfg(test)]
    let ex_t0 = job.ex_t0;
    let FusedEapPending {
        store,
        cfg,
        ap_cn,
        iface,
        mut prep,
        completion,
        ..
    } = job;
    {
        let mut st = slots.states[slot_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prep.encoded = std::mem::take(&mut st.request);
        st.result = None;
        st.waker = None;
    }
    release_reactor_slot(
        slots.worker_id * REACTOR_SOCKETS_PER_WORKER + sock_idx,
        id,
    );
    #[cfg(test)]
    {
        HANDLE_EXCHANGE_NS.fetch_add(
            ex_t0.elapsed().as_nanos() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
    let frames = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        complete_eap_response(
            &store,
            Some(&store),
            &cfg,
            &ap_cn,
            &iface,
            prep,
            resp,
        )
    }))
    .unwrap_or_default();
    deliver_eap_completion(completion, frames);
}

fn reactor_send_batch(
    sockets: &[std::net::UdpSocket],
    slots: &ReactorSlots,
    deadlines: &mut [Option<std::time::Instant>],
    batch: Vec<ReactorQueued>,
    scratch: &mut ReactorSendScratch,
) -> (usize, std::time::Instant) {
    use std::os::fd::AsRawFd;
    let by_socket = &mut scratch.by_socket;
    let slots_scratch = &mut scratch.slots;
    let iovecs_scratch = &mut scratch.iovecs;
    let msgs_scratch = &mut scratch.msgs;
    for q in by_socket.iter_mut() {
        q.clear();
    }
    scratch.failed.clear();
    for req in batch {
        let idx = req.sock as usize;
        if idx < by_socket.len() {
            by_socket[idx].push(req);
        }
    }
    let mut added = 0usize;
    let mut earliest = std::time::Instant::now() + std::time::Duration::from_secs(3600);
    for (idx, requests) in by_socket.iter_mut().enumerate() {
        if requests.is_empty() {
            continue;
        }
        slots_scratch.clear();
        iovecs_scratch.clear();
        msgs_scratch.clear();
        for req in requests.iter() {
            let slot = idx * REACTOR_IDS + req.id as usize;
            deadlines[slot] = Some(req.deadline);
            if req.deadline < earliest {
                earliest = req.deadline;
            }
            slots_scratch.push(slot);
            added += 1;
        }
        for slot in slots_scratch.iter() {
            let st = slots.states[*slot]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            iovecs_scratch.push(libc::iovec {
                iov_base: st.request.as_ptr() as *mut libc::c_void,
                iov_len: st.request.len(),
            });
        }
        for iov in iovecs_scratch.iter_mut().take(requests.len()) {
            let mut msg: libc::mmsghdr = unsafe { std::mem::zeroed() };
            msg.msg_hdr.msg_iov = iov;
            msg.msg_hdr.msg_iovlen = 1;
            msgs_scratch.push(msg);
        }
        let fd = sockets[idx].as_raw_fd();
        let sent = unsafe {
            libc::sendmmsg(fd, msgs_scratch.as_mut_ptr(), requests.len() as libc::c_uint, 0)
        };
        #[cfg(test)]
        {
            REACTOR_SEND_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            REACTOR_SEND_MSGS.fetch_add(requests.len() as u64, std::sync::atomic::Ordering::Relaxed);
        }
        let sent_count = if sent < 0 { 0 } else { sent as usize };
        for &slot in slots_scratch.iter().take(requests.len()).skip(sent_count) {
            let (ptr, len) = {
                let st = slots.states[slot]
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (st.request.as_ptr(), st.request.len())
            };
            let r = unsafe { libc::send(fd, ptr.cast::<libc::c_void>(), len, 0) };
            if r < 0 {
                let err = std::io::Error::last_os_error().to_string();
                deadlines[slot] = None;
                scratch.failed.push(slot);
                fail_reactor_slot(slots, slot, err);
                added = added.saturating_sub(1);
            }
        }
    }
    (added, earliest)
}

fn reactor_drain_socket(
    fd: i32,
    sock_idx: usize,
    slots: &ReactorSlots,
    deadlines: &mut [Option<std::time::Instant>],
    eap_pending: &mut [Option<FusedEapPending>],
    completed_fused: &mut Vec<CompletedFused>,
    recv_bufs: &mut [[u8; 4096]],
    scratch: &mut ReactorRecvScratch,
) -> usize {
    let count = recv_bufs.len();
    let msgs = &mut scratch.msgs;
    let mut drained = 0usize;
    loop {
        for m in msgs.iter_mut() {
            m.msg_len = 0;
            m.msg_hdr.msg_namelen = 0;
            m.msg_hdr.msg_name = std::ptr::null_mut();
        }
        let r = unsafe {
            libc::recvmmsg(
                fd,
                msgs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        #[cfg(test)]
        REACTOR_RECV_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if r <= 0 {
            break;
        }
        #[cfg(test)]
        REACTOR_RECV_MSGS.fetch_add(r as u64, std::sync::atomic::Ordering::Relaxed);
        for i in 0..r as usize {
            let len = msgs[i].msg_len as usize;
            if len < 2 {
                continue;
            }
            let id = recv_bufs[i][1] as usize;
            let slot = sock_idx * REACTOR_IDS + id;
            if deadlines[slot].is_none() {
                continue;
            }
            deadlines[slot] = None;
            if let Some(job) = eap_pending[slot].take() {
                completed_fused.push((slot, job, Ok(recv_bufs[i][..len].to_vec())));
                drained += 1;
                continue;
            }
            let waker = {
                let mut st = slots.states[slot]
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if st.result.is_some() {
                    None
                } else {
                    st.result = Some(Ok(recv_bufs[i][..len].to_vec()));
                    st.waker.take()
                }
            };
            if let Some(w) = waker {
                w.wake();
            }
            drained += 1;
        }
        if (r as usize) < count {
            break;
        }
    }
    drained
}

async fn radius_exchange_reactor(
    cfg: &EapRelayConfig,
    target: &RadiusTarget,
    slot: (usize, u8),
    request: &mut Vec<u8>,
) -> Result<Vec<u8>, String> {
    let want_id = *request.get(1).ok_or("empty request")?;
    let worker = slot.0 / REACTOR_SOCKETS_PER_WORKER;
    let local_sock = slot.0 % REACTOR_SOCKETS_PER_WORKER;
    let inner = {
        let guard = REACTOR.lock().map_err(|_| "reactor lock poisoned".to_string())?;
        let handle = guard.as_ref().ok_or("reactor unavailable")?;
        if handle.upstream != target.upstream {
            return Err("reactor target mismatch".into());
        }
        handle
            .workers
            .get(worker)
            .ok_or_else(|| "reactor worker unavailable".to_string())?
            .clone()
    };
    let slots = inner.slots.clone();
    let slot_idx = local_sock * REACTOR_IDS + slot.1 as usize;
    let mut last_err = String::new();
    for _attempt in 0..=EAP_UPSTREAM_RETRIES {
        if inner.shutdown.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("reactor unavailable".into());
        }
        {
            let mut st = slots.states[slot_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.result = None;
            st.waker = None;
            st.request = std::mem::take(request);
        }
        {
            let mut q = inner.queue.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            q.push(ReactorQueued {
                sock: local_sock as u16,
                id: want_id,
                deadline: std::time::Instant::now() + cfg.timeout,
            });
        }
        wake_reactor(&inner);
        if inner.shutdown.load(std::sync::atomic::Ordering::SeqCst) {
            fail_reactor_slot(&slots, slot_idx, "reactor unavailable".into());
        }
        let res = ReactorExchangeFuture { slots: slots.clone(), slot: slot_idx }.await;
        {
            let mut st = slots.states[slot_idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *request = std::mem::take(&mut st.request);
        }
        match res {
            Ok(resp) => {
                if resp.len() > 1 && resp[0] >= ACCESS_ACCEPT && resp[1] == want_id {
                    return Ok(resp);
                }
                last_err = format!("unexpected reactor reply id {}", resp.get(1).copied().unwrap_or(0));
            }
            Err(e) => {
                last_err = if e == "timeout" {
                    format!("upstream timeout (want_id {want_id}, peer {})", target.upstream)
                } else {
                    e
                };
            }
        }
    }
    Err(last_err)
}

fn session_socks() -> &'static DashMap<[u8; 6], (SocketAddr, SessionSock)> {
    SESSION_SOCKS.get_or_init(DashMap::new)
}

fn session_sock_pool() -> &'static Mutex<Vec<(SocketAddr, SessionSock)>> {
    SESSION_SOCK_POOL.get_or_init(|| Mutex::new(Vec::new()))
}

/// Bound on retained idle sockets; beyond peak concurrency the rest are
/// closed instead of growing FDs without limit.
const MAX_POOLED_SESSION_SOCKETS: usize = 8192;

fn new_session_socket(target: &RadiusTarget) -> Result<SessionSock, String> {
    let bind: SocketAddr = if target.upstream.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let std_sock = std::net::UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    std_sock.set_nonblocking(true).map_err(|e| e.to_string())?;
    std_sock.connect(target.upstream).map_err(|e| e.to_string())?;
    let sock = tokio::net::UdpSocket::from_std(std_sock).map_err(|e| e.to_string())?;
    Ok(Arc::new(sock))
}

/// Drop a client's session socket (error/reset): close it rather than
/// pooling so a late datagram from the abandoned conversation cannot leak
/// into the next one.
fn drop_session_socket(client: impl std::borrow::Borrow<[u8; 6]>) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    session_socks().remove(client);
}

/// Terminal outcome (Access-Accept/Reject): return the conversation socket
/// to the idle pool after draining any stale datagrams. Steady-state
/// reauthentication storms then reuse sockets instead of doing
/// bind+connect+epoll-register per authentication.
fn release_session_socket(client: impl std::borrow::Borrow<[u8; 6]>) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    let Some((_, (target, sock))) = session_socks().remove(client) else { return };
    let mut buf = [0u8; 4096];
    loop {
        match sock.try_recv(&mut buf) {
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(_) => return,
        }
    }
    if let Ok(mut pool) = session_sock_pool().lock() {
        if pool.len() < MAX_POOLED_SESSION_SOCKETS {
            pool.push((target, sock));
        }
    }
}

/// Fetch-or-create the per-session upstream socket for a client. The socket
/// lives for the whole EAP conversation (`FreeRADIUS` keys it by source port)
/// and is pooled on terminal outcomes or closed on errors / config reload.
fn session_socket_arc(target: &RadiusTarget, client: impl std::borrow::Borrow<[u8; 6]>) -> Result<SessionSock, String> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    if let Some(existing) = session_socks().get(client) {
        if existing.0 == target.upstream {
            return Ok(existing.1.clone());
        }
        drop(existing);
        session_socks().remove(client);
    }
    let pooled = session_sock_pool()
        .lock()
        .ok()
        .and_then(|mut pool| {
            while let Some((upstream, sock)) = pool.pop() {
                if upstream == target.upstream {
                    return Some(sock);
                }
            }
            None
        });
    let sock = if let Some(s) = pooled { s } else {
        #[cfg(test)]
        let ct0 = thread_cpu_ns();
        let s = new_session_socket(target)?;
        #[cfg(test)]
        SOCK_CREATE_NS.fetch_add(thread_cpu_ns().saturating_sub(ct0), std::sync::atomic::Ordering::Relaxed);
        s
    };
    Ok(session_socks()
        .entry(*client)
        .or_insert((target.upstream, sock))
        .1
        .clone())
}

fn tls_server_name(host: &str) -> Result<ServerName<'static>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid RadSec server name '{host}': {e}"))
}

async fn radsec_connect(
    cfg: &EapRelayConfig,
    target: &RadiusTarget,
) -> Result<TlsStream<TcpStream>, String> {
    let Some(tls) = target.tls.clone() else {
        return Err("RadSec client TLS config missing".into());
    };
    let connector = TlsConnector::from(tls);
    let server_name = tls_server_name(&target.tls_name)?;
    let tcp = tokio::time::timeout(cfg.timeout, TcpStream::connect(target.upstream))
        .await
        .map_err(|_| format!("radsec connect timeout (peer {})", target.upstream))?
        .map_err(|e| format!("radsec connect {}: {e}", target.upstream))?;
    tokio::time::timeout(cfg.timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| format!("radsec TLS timeout (peer {})", target.upstream))?
        .map_err(|e| format!("radsec TLS {}: {e}", target.upstream))
}

async fn radsec_exchange_once(
    cfg: &EapRelayConfig,
    target: &RadiusTarget,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    if request.len() < 4 {
        return Err("short RADIUS request".into());
    }
    let mut tls = radsec_connect(cfg, target).await?;
    tokio::time::timeout(cfg.timeout, async {
        tls.write_all(request).await?;
        tls.flush().await?;
        let mut hdr = [0u8; 4];
        tls.read_exact(&mut hdr).await?;
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        if !(crate::radius::RADIUS_HEADER_LEN..=4096).contains(&len) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid RadSec RADIUS length {len}"),
            ));
        }
        let mut pkt = vec![0u8; len];
        pkt[..4].copy_from_slice(&hdr);
        tls.read_exact(&mut pkt[4..]).await?;
        Ok::<Vec<u8>, std::io::Error>(pkt)
    })
    .await
    .map_err(|_| format!("radsec timeout (peer {})", target.upstream))?
    .map_err(|e| format!("radsec exchange {}: {e}", target.upstream))
}

async fn radius_exchange_radsec(
    cfg: &EapRelayConfig,
    target: &RadiusTarget,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    let want_id = *request.get(1).ok_or("empty request")?;
    let mut last_err = String::new();
    for attempt in 0..=EAP_UPSTREAM_RETRIES {
        match radsec_exchange_once(cfg, target, request).await {
            Ok(resp) => {
                if resp.len() > 1 && resp[0] >= ACCESS_ACCEPT && resp[1] == want_id {
                    return Ok(resp);
                }
                last_err = format!(
                    "unexpected RadSec reply id {}",
                    resp.get(1).copied().unwrap_or(0)
                );
            }
            Err(e) => {
                last_err = e;
                if attempt == EAP_UPSTREAM_RETRIES {
                    break;
                }
            }
        }
    }
    Err(last_err)
}

async fn radius_exchange(
    cfg: &EapRelayConfig,
    target: &RadiusTarget,
    client: &[u8; 6],
    request: &[u8],
) -> Result<Vec<u8>, String> {
    // Match the response to THIS request: RADIUS responses echo the request
    // id. The session socket can carry stale datagrams from earlier rounds
    // (or retransmit duplicates) — skip until the id matches.
    if target.radsec {
        return radius_exchange_radsec(cfg, target, request).await;
    }
    let want_id = *request.get(1).ok_or("empty request")?;
    // RFC 2865 §2.4: a RADIUS client MUST retransmit; a storm of 1024
    // simultaneous bursts WILL lose datagrams somewhere (kernel socket
    // buffers, busy upstream). The retransmit reuses the identical request
    // bytes — same id, same authenticator — so FreeRADIUS dedupes cleanly
    // and the EAP conversation state is untouched.
    let sock_arc = session_socket_arc(target, client)?;
    let sock = &*sock_arc;
    let mut last_err = String::new();
    for attempt in 0..=EAP_UPSTREAM_RETRIES {
        match exchange_one(sock, cfg, target, request, want_id).await {
            Ok(r) => return Ok(r),
            Err(e) if e.starts_with("upstream timeout") && attempt < EAP_UPSTREAM_RETRIES => {
                last_err = e;
                continue;
            }
            Err(e) => {
                // A timed-out or failed exchange orphans the conversation's
                // port anyway; drop the socket so the retry starts clean.
                drop_session_socket(client);
                return Err(e);
            }
        }
    }
    drop_session_socket(client);
    Err(last_err)
}

async fn exchange_one(
    sock: &tokio::net::UdpSocket,
    cfg: &EapRelayConfig,
    target: &RadiusTarget,
    request: &[u8],
    want_id: u8,
) -> Result<Vec<u8>, String> {
    // Try the non-blocking fast path first: on a ready UDP socket this
    // avoids a task yield + wakeup per exchange.
    match sock.try_send(request) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            sock.send(request).await.map_err(|e| e.to_string())?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
            sock.send(request).await.map_err(|e| e.to_string())?;
        }
        Err(e) => return Err(e.to_string()),
    }
    let deadline = tokio::time::Instant::now() + cfg.timeout;
    let mut buf = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(format!("upstream timeout (want_id {want_id}, peer {})", target.upstream));
        }
        #[cfg(test)]
        let no_timeout = {
            static NO_TIMEOUT: OnceLock<bool> = OnceLock::new();
            *NO_TIMEOUT.get_or_init(|| std::env::var_os("EAP_NO_TIMEOUT").is_some())
        };
        #[cfg(not(test))]
        let no_timeout = false;
        let recv_res = if no_timeout {
            sock.recv(&mut buf).await.map_err(|_| "timeout".to_string())
        } else {
            match tokio::time::timeout(remaining, sock.recv(&mut buf)).await {
                Ok(r) => r.map_err(|e| e.to_string()),
                Err(_) => Err("timeout".to_string()),
            }
        };
        match recv_res {
            Ok(n) => {
                // id at offset 1; code at 0. Skip non-matching stale datagrams.
                if n > 1 && buf[0] >= ACCESS_ACCEPT && buf[1] == want_id {
                    return Ok(buf[..n].to_vec());
                }
                #[cfg(feature = "eap_relay_debug")]
                eprintln!("eap-relay-dbg: skipping stale datagram id={:?}", buf.get(1));
            }
            Err(e) if e == "timeout" => {
                return Err(format!("upstream timeout (want_id {want_id}, peer {})", target.upstream));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Drop any queued datagrams on all session sockets (stale responses from a
/// previous controller run or timed-out exchange).
fn drain_upstream(_cfg: &EapRelayConfig) {
    let sockets: Vec<SessionSock> = session_socks().iter().map(|e| e.value().1.clone()).collect();
    let mut buf = [0u8; 4096];
    for sock in sockets {
        while sock.try_recv(&mut buf).is_ok() {}
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn write_mac_colon_array(out: &mut [u8; 17], mac: impl std::borrow::Borrow<[u8; 6]>) {
        let mac = std::borrow::Borrow::<[u8; 6]>::borrow(&mac);
    for (i, &b) in mac.iter().enumerate() {
        if i > 0 {
            out[i * 3 - 1] = b':';
        }
        out[i * 3] = HEX_LC[(b >> 4) as usize];
        out[i * 3 + 1] = HEX_LC[(b & 0x0f) as usize];
    }
}

fn push_mac_colon(out: &mut Vec<u8>, mac: impl std::borrow::Borrow<[u8; 6]>) {
        let mac = std::borrow::Borrow::<[u8; 6]>::borrow(&mac);
    for (i, &b) in mac.iter().enumerate() {
        if i > 0 {
            out.push(b':');
        }
        out.push(HEX_LC[(b >> 4) as usize]);
        out.push(HEX_LC[(b & 0x0f) as usize]);
    }
}

fn mac_colon_bytes(mac: impl std::borrow::Borrow<[u8; 6]>) -> Vec<u8> {
        let mac = std::borrow::Borrow::<[u8; 6]>::borrow(&mac);
    let mut out = Vec::with_capacity(17);
    push_mac_colon(&mut out, mac);
    out
}

fn called_station_bytes(bssid: impl std::borrow::Borrow<[u8; 6]>, ssid: &str) -> Vec<u8> {
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
    let mut out = Vec::with_capacity(18 + ssid.len());
    push_mac_colon(&mut out, bssid);
    out.push(b':');
    out.extend_from_slice(ssid.as_bytes());
    out
}

/// Build an Access-Request carrying one EAP message, as the NAS
/// (RFC 3579: random Request Authenticator + mandatory Message-Authenticator;
/// EAP-Message longer than 253 bytes is fragmented across attributes).
/// Public for tests: `test_access_request` wraps it with a secret.
fn build_access_request(
    client: impl std::borrow::Borrow<[u8; 6]>,
    bssid: impl std::borrow::Borrow<[u8; 6]>,
    ssid: &str,
    user_name: &str,
    eap: &[u8],
    state: Option<&[u8]>,
    nas_identifier: &str,
    secret: &[u8],
    id: u8,
) -> Result<Packet, String> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
    let mut p = Packet {
        code: crate::radius::ACCESS_REQUEST,
        id,
        authenticator: random16()?,
        attrs: Vec::new(),
    };
    if !user_name.is_empty() {
        p.attrs.push(crate::radius::Attribute {
            typ: ATTR_USER_NAME,
            value: user_name.as_bytes().to_vec(),
        });
    }
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_NAS_IDENTIFIER,
        value: nas_identifier.as_bytes().to_vec(),
    });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_FRAMED_MTU,
        value: crate::radius::EAP_FRAMED_MTU.to_be_bytes().to_vec(),
    });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_CALLING_STATION_ID,
        value: mac_colon_bytes(client),
    });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_CALLED_STATION_ID,
        value: called_station_bytes(bssid, ssid),
    });
    for chunk in eap.chunks(crate::radius::EAP_ATTR_MAX_LEN) {
        p.attrs.push(crate::radius::Attribute {
            typ: ATTR_EAP_MESSAGE,
            value: chunk.to_vec(),
        });
    }
    if let Some(st) = state {
        p.attrs.push(crate::radius::Attribute {
            typ: ATTR_STATE,
            value: st.to_vec(),
        });
    }
    let () = set_message_authenticator(&mut p, None, secret);
    Ok(p)
}

/// The user name carried in an EAP-Response/Identity (RFC 3748 §5.1), if any.
fn eap_identity(eap: &[u8]) -> Option<String> {
    // EAP: code(1) id(1) len(2) type(1) identity(>=1) (RFC 3748 §5.1: UTF-8).
    if eap.len() < 6 || eap[0] != 2 || eap[4] != 1 {
        return None;
    }
    let identity = std::str::from_utf8(&eap[5..]).ok()?;
    (!identity.trim().is_empty()).then(|| identity.to_string())
}

/// Handle one `EAPoL` frame from the air for a keyed BSS. Returns the `EAPoL`
/// frames to inject toward the client (and triggers M1 on Access-Accept).
pub async fn handle_eap_response(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    client: [u8; 6],
    bssid: [u8; 6],
    eap: &[u8],
) -> Vec<Vec<u8>> {
    handle_eap_response_inner(store, None, ap_cn, iface, client, bssid, eap).await
}

struct EapPrepared {
    client: [u8; 6],
    bssid: [u8; 6],
    eap_len: usize,
    eap_hash: u64,
    gen_before: u64,
    session: Option<Arc<EapSession>>,
    ssid: Arc<str>,
    user_name: Arc<str>,
    encoded: Vec<u8>,
    req_auth: [u8; 16],
    target: RadiusTarget,
    now: u64,
    #[cfg(test)]
    handle_t0: u64,
}

fn prepare_eap_response(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    client: [u8; 6],
    bssid: [u8; 6],
    eap: &[u8],
) -> Option<PreparedEapExchange> {

    let cfg = configured()?;
    if !crate::radius::eap_packet_valid(eap, Some(2)) {
        return None;
    }
    if eap.get(4) == Some(&1) && eap_identity(eap).is_none() {
        return None;
    }
    #[cfg(test)]
    let handle_t0 = thread_cpu_ns();
    let now = crate::now_ms();
    let target = resolve_radius_target(store, ap_cn, iface, now)?;
    let mut client_s_buf = [0u8; 17];
    write_mac_colon_array(&mut client_s_buf, client);
    let client_s = std::str::from_utf8(&client_s_buf).expect("mac ascii");
    let eap_hash = fnv1a(eap);
    let blacklisted_now = |at: u64| {
        store
            .control_field("blacklist", client_s, at)
            .is_some_and(|v| !v.is_null())
    };
    if blacklisted_now(now) {
        return None;
    }
    let gen_before = generation_of(client);

    let session = sessions().get(&client).map(|s| s.clone());
    let state = session.as_ref().and_then(|s| s.state.as_deref());
    let eap_len = eap.len();

    let ssid_arc: Arc<str> = match session.as_ref().map(|s| s.ssid.as_ref()) {
        Some(s) if !s.is_empty() => session.as_ref().expect("session").ssid.clone(),
        _ => Arc::from(
            crate::ft::profile_for(store, ap_cn, iface, now)
                .map(|p| p.ssid.clone())
                .unwrap_or_default(),
        ),
    };
    let user_name_arc: Arc<str> = match session
        .as_ref()
        .map(|s| &s.user_name)
        .filter(|u| !u.is_empty())
    {
        Some(u) => u.clone(),
        None => match eap_identity(eap) {
            Some(u) => Arc::from(u),
            None => Arc::from(client_s),
        },
    };
    let ssid: &str = &ssid_arc;
    let user_name: &str = &user_name_arc;

    #[cfg(test)]
    {
        let now_cpu = thread_cpu_ns();
        SETUP_NS.fetch_add(now_cpu.saturating_sub(handle_t0), std::sync::atomic::Ordering::Relaxed);
        let _ = now_cpu;
    }
    // EAP retransmission: replay the identical RADIUS request/id for a
    // repeated EAP-Response (RFC 3748 §4.3, RFC 3579 §2.3, RFC 2865 §5.24
    // State continuity).
    let is_replay = session
        .as_ref()
        .is_some_and(|s| {
            s.last_eap_len == eap_len
                && s.last_eap_hash == eap_hash
                && s.last_request.len() >= crate::radius::RADIUS_HEADER_LEN
        });
    if !is_replay
        && session
            .as_ref()
            .and_then(|s| s.expected_eap_id)
            .is_some_and(|id| id != eap[1])
    {
        return None;
    }
    // A valid EAP-Response satisfies the pending Request: stop its
    // retransmission timer while the next RADIUS exchange runs.
    if let Some(mut entry) = sessions().get_mut(&client) {
        let sess = Arc::make_mut(&mut *entry);
        sess.retransmit_at_ms = 0;
        sess.last_ms = now;
    }
    let reactor_slot = if is_replay || target.radsec {
        None
    } else {
        reactor_slot_for(target.upstream, client)
    };
    let id = reactor_slot.map_or_else(|| next_radius_id(target.upstream), |(_, id)| id);
    // Client retransmitting the same EAP-Response? Replay the identical
    // RADIUS request (same authenticator/id) so the server dedupes cleanly.
    let (encoded, req_auth): (Vec<u8>, [u8; 16]) = match session.as_ref() {
        Some(s) if is_replay => {
            let mut auth = [0u8; RADIUS_AUTH_LEN];
            auth.copy_from_slice(&s.last_request[4..crate::radius::RADIUS_HEADER_LEN]);
            (s.last_request.clone(), auth)
        }
        _ => {
            let auth = match random16() {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("eap-relay: {e}");
                    return None;
                }
            };
            let bytes = radius::encode_access_request(
                id,
                auth,
                client_s,
                &bssid,
                ssid,
                user_name,
                eap,
                state,
                &cfg.nas_identifier,
                &target.secret,
            );
            (bytes, auth)
        }
    };
    #[cfg(test)]
    {
        let end = thread_cpu_ns();
        ENCODE_REQ_NS.fetch_add(end.saturating_sub(handle_t0), std::sync::atomic::Ordering::Relaxed);
        HANDLE_BUILD_NS.fetch_add(end.saturating_sub(handle_t0), std::sync::atomic::Ordering::Relaxed);
    }
    Some((
        cfg,
        EapPrepared {
            client,
            bssid,
            eap_len,
            eap_hash,
            gen_before,
            session,
            ssid: ssid_arc,
            user_name: user_name_arc,
            encoded,
            req_auth,
            target,
            now,
            #[cfg(test)]
            handle_t0,
        },
        reactor_slot,
    ))
}
fn complete_eap_response(
    store: &StateStore,
    store_owned: Option<&Arc<StateStore>>,
    _cfg: &EapRelayConfig,
    ap_cn: &str,
    iface: &str,
    prep: EapPrepared,
    resp_result: Result<Vec<u8>, String>,
) -> Vec<Vec<u8>> {
    #[cfg(test)]
    let handle_t0 = prep.handle_t0;
    let EapPrepared {
        client,
        bssid,
        eap_len,
        eap_hash,
        gen_before,
        session,
        ssid,
        user_name,
        encoded,
        req_auth,
        target,
        now,
        ..
    } = prep;
    let mut client_s_buf = [0u8; 17];
    write_mac_colon_array(&mut client_s_buf, client);
    let client_s = std::str::from_utf8(&client_s_buf).expect("mac ascii");
    let blacklisted_now = |at: u64| {
        store
            .control_field("blacklist", client_s, at)
            .is_some_and(|v| !v.is_null())
    };
    // Parse/verify the upstream response: Response Authenticator (RFC 2865
    // §3), Message-Authenticator when present (RFC 3579 §3.2), then dispatch
    // Access-Challenge/Accept/Reject (RFC 2865 §4.2-§4.4, RFC 3579 §2.1).
    let resp = match resp_result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("eap-relay: upstream exchange failed: {e}");
            return Vec::new();
        }
    };
    #[cfg(test)]
    let ver_t0 = thread_cpu_ns();
    if resp.len() < crate::radius::RADIUS_HEADER_LEN {
        return Vec::new();
    }
    let resp_code = resp[0];
    let resp_id = resp[1];
    if resp_id != encoded[1] || !radius::verify_response_authenticator_raw(&resp, &req_auth, &target.secret) {
        eprintln!("eap-relay: bad upstream response authenticator");
        return Vec::new();
    }
    let mut ma_off: Option<usize> = None;
    let mut has_tunnel = false;
    let mut has_filter = false;
    let mut session_timeout: Option<u32> = None;
    let mut eap_out = Vec::new();
    let mut new_state: Option<Vec<u8>> = None;
    let mut pos = 20usize;
    while pos + 2 <= resp.len() {
        let typ = resp[pos];
        let alen = resp[pos + 1] as usize;
        if alen < 2 || pos + alen > resp.len() {
            break;
        }
        let value = &resp[pos + 2..pos + alen];
        match typ {
            ATTR_EAP_MESSAGE => eap_out.extend_from_slice(value),
            ATTR_STATE => new_state = Some(value.to_vec()),
            ATTR_SESSION_TIMEOUT if value.len() == 4 => {
                session_timeout = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            }
            crate::radius::ATTR_MESSAGE_AUTHENTICATOR if alen == 18 => {
                ma_off = Some(pos + 2);
            }
            crate::radius::ATTR_FILTER_ID => has_filter = true,
            crate::radius::ATTR_TUNNEL_TYPE
            | crate::radius::ATTR_TUNNEL_MEDIUM_TYPE
            | crate::radius::ATTR_TUNNEL_PRIVATE_GROUP_ID => has_tunnel = true,
            _ => {}
        }
        pos += alen;
    }
    if let Some(ma_off) = ma_off {
        if !radius::verify_message_authenticator_raw_at(&resp, ma_off, Some(&req_auth), &target.secret) {
            eprintln!("eap-relay: bad upstream Message-Authenticator");
            return Vec::new();
        }
    } else if !eap_out.is_empty() {
        eprintln!("eap-relay: upstream EAP response missing Message-Authenticator");
        return Vec::new();
    }
    if !eap_out.is_empty() {
        let expected_code = match resp_code {
            ACCESS_CHALLENGE => 1,
            ACCESS_ACCEPT => 3,
            ACCESS_REJECT => 4,
            _ => 0,
        };
        if expected_code == 0 || !radius::eap_packet_valid(&eap_out, Some(expected_code)) {
            eprintln!("eap-relay: malformed upstream EAP response");
            return Vec::new();
        }
    }
    #[cfg(test)]
    {
        HANDLE_VERIFY_NS.fetch_add(thread_cpu_ns().saturating_sub(ver_t0), std::sync::atomic::Ordering::Relaxed);
    }
    #[cfg(test)]
    let acc_t0 = thread_cpu_ns();
    let ret = match resp_code {
        // Access-Challenge continues the EAP conversation with State
        // (RFC 2865 §4.4/§5.24, RFC 3579 §2.1/§3.1).
        ACCESS_CHALLENGE => {
            // A blacklist/reauth/new-association reset may have happened while
            // the RADIUS exchange was in flight: do not continue the session.
            if blacklisted_now(crate::now_ms()) || generation_of(client) != gen_before {
                drop_session_socket(client);
                sessions().remove(&client);
                return Vec::new();
            }
            // Keep the session socket: the conversation continues on the
            // same (ip, port) so FreeRADIUS keeps matching its EAP session.
            if eap_out.is_empty() {
                return Vec::new();
            }
            let period = session_timeout.map_or(EAP_RETRANSMIT_INITIAL_MS, |s| {
                u64::from(s)
                    .saturating_mul(1000)
                    .max(EAP_RETRANSMIT_MIN_MS)
            });
            let timer_now = crate::now_ms();
            let relayed = crate::ft::profile_for(store, ap_cn, iface, timer_now)
                .is_some_and(|p| crate::ft::is_agent_relayed(&p));
            let relay_controller = if relayed { store.controller_id().to_string() } else { String::new() };
            let relay_ap = if relayed { ap_cn.to_string() } else { String::new() };
            let relay_iface = if relayed { iface.to_string() } else { String::new() };
            {
                let user_name_arc = session
                    .as_ref().map_or_else(|| user_name.clone(), |s| s.user_name.clone());
                let ssid_arc = session
                    .as_ref().map_or_else(|| ssid.clone(), |s| s.ssid.clone());
                drop(session);
                if let Some(mut entry) = sessions().get_mut(&client) {
                    let sess = Arc::make_mut(&mut *entry);
                    sess.state = new_state;
                    sess.last_request = encoded;
                    sess.user_name = user_name_arc;
                    sess.ssid = ssid_arc;
                    sess.last_eap_hash = eap_hash;
                    sess.last_eap_len = eap_len;
                    sess.expected_eap_id = Some(eap_out[1]);
                    sess.bssid = bssid;
                    sess.relay_controller = relay_controller;
                    sess.relay_ap = relay_ap;
                    sess.relay_iface = relay_iface;
                    sess.last_eap_request.clone_from(&eap_out);
                    sess.retransmit_at_ms = timer_now.saturating_add(period);
                    sess.retransmit_period_ms = period;
                    sess.retransmit_count = 0;
                    sess.last_ms = timer_now;
                } else {
                    sessions().insert(
                        client,
                        Arc::new(EapSession {
                            state: new_state,
                            last_request: encoded,
                            user_name: user_name_arc,
                            ssid: ssid_arc,
                            last_eap_hash: eap_hash,
                            last_eap_len: eap_len,
                            expected_eap_id: Some(eap_out[1]),
                            bssid,
                            relay_controller,
                            relay_ap,
                            relay_iface,
                            last_eap_request: eap_out.clone(),
                            retransmit_at_ms: timer_now.saturating_add(period),
                            retransmit_period_ms: period,
                            retransmit_count: 0,
                            last_ms: timer_now,
                        }),
                    );
                }
            }
            notify_retransmit_schedule();
            vec![eapol_frame(client, bssid, &eap_out)]
        }
        // Access-Accept completes EAP (RFC 2865 §4.2, RFC 3579 §2.6.3),
        // carries EAP-Success (RFC 3748 §4.2), optional tunnel/role
        // attributes (RFC 2868 §3.1-§3.6, RFC 2865 §5.11), and MS-MPPE keys
        // (RFC 2548 §2.4.2/§2.4.3).
        ACCESS_ACCEPT => {
            // Conversation complete: the session socket goes with it.
            release_session_socket(client);
            #[cfg(test)]
            let pol_t0 = thread_cpu_ns();
            let accept_profile = crate::ft::profile_for(store, ap_cn, iface, now);
            let policy = accept_profile
                .as_ref()
                .and_then(|p| p.dynamic_vlan.clone());
            #[cfg(test)]
            ACC_POLICY_NS.fetch_add(thread_cpu_ns().saturating_sub(pol_t0), std::sync::atomic::Ordering::Relaxed);
            let (tunnel, role_name_res) = if has_tunnel || has_filter {
                let Ok(resp_pkt) = Packet::parse(&resp) else {
                    return Vec::new();
                };
                (
                    radius::parse_tunnel_vlan(&resp_pkt),
                    resp_pkt.filter_id(),
                )
            } else {
                (Ok(None), Ok(None))
            };
            if let Err(e) = &role_name_res {
                eprintln!("eap-relay: invalid Filter-Id: {e}");
            }
            let role_name = role_name_res.as_ref().ok().cloned().flatten();
            let role_check = match (&role_name_res, &role_name) {
                (Ok(_), Some(r)) => crate::acl::validate_role_for_policy(store, r, policy.as_ref(), now),
                (Ok(_), None) => Ok(None),
                (Err(e), _) => Err(e.clone()),
            };
            let valid = match &tunnel {
                Err(e) => {
                    eprintln!("eap-relay: invalid tunnel VLAN attributes: {e}");
                    false
                }
                Ok(None) => true,
                Ok(Some(vid)) => match &policy {
                    Some(p) if p.dynamic_vlan && p.allowed.contains(vid) => true,
                    Some(p) if p.dynamic_vlan => {
                        eprintln!("eap-relay: dynamic VLAN {vid} not in profile allowlist");
                        false
                    }
                    Some(_) => {
                        eprintln!("eap-relay: dynamic VLAN {vid} sent for profile without dynamic-vlan");
                        false
                    }
                    None => {
                        eprintln!("eap-relay: dynamic VLAN {vid} sent but no matching profile policy");
                        false
                    }
                },
            };
            let valid = valid && role_check.is_ok();
            if let Err(e) = &role_check {
                eprintln!("eap-relay: {e}");
            }
            if !valid {
                sessions().remove(&client);
                crate::users::invalidate_client_sessions(store, client_s, crate::now_ms());
                crate::users::bump_counter(store, client_s, "auth_failures");
                // RFC 3579 §2.6.3: do not manufacture an EAP-Failure to
                // override the server's Access-Accept. The local reject is
                // enforced in controller state; no contradictory EAP packet
                // is injected toward the supplicant.
                return Vec::new();
            }
            let mut batch = store.batch();
            crate::users::stage_client_role(&mut batch, client_s, role_name.as_deref());
            // Capture the MSK/PMK from Access-Accept for controller-handshake keying.
            #[cfg(test)]
            let skip_pmk = skip_accept_step("EAP_SKIP_PMK");
            #[cfg(not(test))]
            let skip_pmk = false;
            let mut captured_pmk = None;
            if !skip_pmk {
                #[cfg(test)]
                let pmk_t0 = thread_cpu_ns();
                match radius::capture_pmk_from_accept_wire_staged(
                    &resp,
                    &encoded,
                    &target.secret,
                    &req_auth,
                    store,
                    &mut batch,
                ) {
                    Ok(v) => captured_pmk = v,
                    Err(e) => eprintln!("eap-relay: key capture error: {e}"),
                }
                #[cfg(test)]
                ACC_PMK_NS.fetch_add(thread_cpu_ns().saturating_sub(pmk_t0), std::sync::atomic::Ordering::Relaxed);
            }
            if blacklisted_now(crate::now_ms()) || generation_of(client) != gen_before {
                crate::users::invalidate_client_sessions(store, client_s, crate::now_ms());
                return Vec::new();
            }
            if let Ok(v) = tunnel {
                let policy_dynamic = policy.as_ref().is_some_and(|p| p.dynamic_vlan);
                let role_vlan = role_check.as_ref().ok().copied().flatten();
                if role_vlan.is_some() || v.is_some() || policy_dynamic {
                    crate::users::stage_radius_vlan(
                        &mut batch,
                        client_s,
                        policy.as_ref(),
                        role_vlan.or(v),
                        now,
                    );
                }
            }
            if blacklisted_now(crate::now_ms()) || generation_of(client) != gen_before {
                crate::users::invalidate_client_sessions(store, client_s, crate::now_ms());
                return Vec::new();
            }
            #[cfg(test)]
            let skip_okc = skip_accept_step("EAP_SKIP_OKC");
            #[cfg(not(test))]
            let skip_okc = false;
            let ft_targets = if accept_profile
                .as_ref()
                .is_some_and(|p| p.controller_handshake && p.ft)
            {
                crate::ft::ft_targets(store, ap_cn, iface, now)
            } else {
                None
            };
            if !skip_okc {
                #[cfg(test)]
                let okc_t0 = thread_cpu_ns();
                if let Some(c) = &captured_pmk {
                    crate::okc::on_pmk_available_with_keys_staged(
                        store,
                        &mut batch,
                        client_s,
                        ap_cn,
                        iface,
                        now,
                        &c.pmk,
                        c.xxkey.as_ref(),
                        accept_profile.as_ref(),
                        ft_targets.as_ref(),
                        client,
                    );
                } else {
                    crate::okc::on_pmk_available_staged(store, &mut batch, client_s, now);
                }
                #[cfg(test)]
                ACC_OKC_NS.fetch_add(thread_cpu_ns().saturating_sub(okc_t0), std::sync::atomic::Ordering::Relaxed);
            }
            sessions().remove(&client);
            let mut out = Vec::new();
            // RFC 3579: an Access-Accept for EAP carries the EAP-Success
            // EAP-Message. Relay it before M1 so the supplicant completes
            // EAP cleanly (required by PEAP/TTLS and more robust than
            // relying on the EAPOL-Key lower-layer-success shortcut).
            if !eap_out.is_empty() {
                out.push(eapol_frame(client, bssid, &eap_out));
            }
            #[cfg(test)]
            let skip_m1 = skip_accept_step("EAP_SKIP_M1");
            #[cfg(not(test))]
            let skip_m1 = false;
            if !skip_m1 {
                #[cfg(test)]
                let m1_t0 = thread_cpu_ns();
                let m1 = match &captured_pmk {
                    Some(c) => crate::ptk::handle_assoc_keyed_with_pmk_staged(
                        store,
                        &mut batch,
                        ap_cn,
                        client,
                        iface,
                        now,
                        &c.pmk,
                        bssid,
                        client_s,
                        accept_profile.as_ref(),
                        ft_targets.as_ref().map(|(_, t)| t),
                    ),
                    None => crate::ptk::handle_assoc_keyed(store, ap_cn, &client, iface, now),
                };
                if let Some(m1) = m1 {
                    out.push(m1);
                }
                #[cfg(test)]
                ACC_M1_NS.fetch_add(thread_cpu_ns().saturating_sub(m1_t0), std::sync::atomic::Ordering::Relaxed);
            }
            if blacklisted_now(crate::now_ms()) || generation_of(client) != gen_before {
                crate::users::invalidate_client_sessions(store, client_s, crate::now_ms());
                return Vec::new();
            }
            let _ = batch.commit();
            #[cfg(test)]
            let skip_acct = skip_accept_step("EAP_SKIP_ACCT");
            #[cfg(not(test))]
            let skip_acct = false;
            if !skip_acct {
                #[cfg(test)]
                let acct_t0 = thread_cpu_ns();
                let already_open = store
                    .user_field_bool(client_s, "acct", "open", now)
                    .unwrap_or(false);
                if !already_open {
                    match store_owned {
                        Some(owned) => spawn_accounting_session(
                            owned.clone(),
                            ap_cn.to_string(),
                            iface.to_string(),
                            client,
                            bssid,
                            now,
                            ssid.as_ref().to_string(),
                        ),
                        None => open_acct_session_nowait(store, ap_cn, iface, client, bssid, now, ssid.as_ref()),
                    }
                }
                #[cfg(test)]
                ACC_ACCT_NS.fetch_add(thread_cpu_ns().saturating_sub(acct_t0), std::sync::atomic::Ordering::Relaxed);
            }
            out
        }
        // Access-Reject relays the server's EAP-Message (if any); RFC 3579
        // §2.6.3 forbids manufacturing an EAP-Failure for a bare Reject.
        ACCESS_REJECT => {
            let Ok(resp) = Packet::parse(&resp) else {
                return Vec::new();
            };
            let req_pkt = Packet::parse(&encoded).ok();
            release_session_socket(client);
            sessions().remove(&client);
            let policy = crate::fleet::dynamic_vlan_policy_for_profile(store, ap_cn, iface, now);
            crate::users::clear_client_role(store, client_s);
            crate::users::apply_radius_vlan(store, client_s, policy.as_ref(), None, now);
            // Record identities even on reject: the user table should show
            // failed attempts (outer identity + whatever User-Name came back).
            let outer = crate::splitmac::mac_str(&client);
            store.set_local(
                StateKey::UserField {
                    client: client_s.to_string(),
                    field: "identity".into(),
                },
                json!({
                    "radius_user": resp.get_string(ATTR_USER_NAME)
                        .or_else(|| req_pkt.as_ref().and_then(|r| r.get_string(ATTR_USER_NAME)))
                        .unwrap_or_else(|| outer.clone()),
                    "outer_identity": req_pkt
                        .as_ref()
                        .and_then(|r| r.get_string(ATTR_USER_NAME))
                        .unwrap_or(outer),
                    "rejected": true,
                    "at_ms": now,
                }),
                Some(now + 7 * crate::DAY_MS),
            );
            crate::users::bump_counter(store, client_s, "auth_failures");
            eprintln!("eap-relay: {client_s} rejected by upstream");
            if eap_out.is_empty() {
                Vec::new()
            } else {
                vec![eapol_frame(client, bssid, &eap_out)]
            }
        }
        _ => Vec::new(),
    };
    #[cfg(test)]
    {
        HANDLE_ACCEPT_NS.fetch_add(thread_cpu_ns().saturating_sub(acc_t0), std::sync::atomic::Ordering::Relaxed);
        HANDLE_TOTAL_NS.fetch_add(thread_cpu_ns().saturating_sub(handle_t0), std::sync::atomic::Ordering::Relaxed);
    }
    ret
}

async fn handle_eap_response_inner(
    store: &StateStore,
    store_owned: Option<&Arc<StateStore>>,
    ap_cn: &str,
    iface: &str,
    client: [u8; 6],
    bssid: [u8; 6],
    eap: &[u8],
) -> Vec<Vec<u8>> {
    let Some((cfg, mut prep, reactor_slot)) =
        prepare_eap_response(store, ap_cn, iface, client, bssid, eap)
    else {
        return Vec::new();
    };
    #[cfg(test)]
    let ex_t0 = std::time::Instant::now();
    let target = prep.target.clone();
    let resp = if let Some(slot) = reactor_slot {
        #[cfg(test)]
        REACTOR_USED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let r = radius_exchange_reactor(&cfg, &target, slot, &mut prep.encoded).await;
        release_reactor_slot(slot.0, slot.1);
        r
    } else {
        #[cfg(test)]
        REACTOR_FALLBACK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        radius_exchange(&cfg, &target, &prep.client, &prep.encoded).await
    };
    #[cfg(test)]
    {
        HANDLE_EXCHANGE_NS.fetch_add(ex_t0.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);
    }
    complete_eap_response(store, store_owned, &cfg, ap_cn, iface, prep, resp)
}

/// Answer an EAPOL-Start from a keyed client with EAP-Request/Identity
/// (RFC 3748 §5.1): the supplicant sends EAPOL-Start right after
/// association and times out within seconds if no request follows.
#[must_use] pub fn respond_start(client: &[u8; 6], bssid: &[u8; 6]) -> Option<Vec<u8>> {
    respond_start_for(client, bssid, "", "", "")
}

#[must_use]
pub fn respond_start_for(
    client: &[u8; 6],
    bssid: &[u8; 6],
    controller_id: &str,
    ap_cn: &str,
    iface: &str,
) -> Option<Vec<u8>> {
    configured()?;
    let eap = identity_request_eap();
    let now = crate::now_ms();
    drop_session_socket(*client);
    sessions().insert(
        *client,
        Arc::new(EapSession {
            state: None,
            last_request: Vec::new(),
            user_name: Arc::from(""),
            ssid: Arc::from(""),
            last_eap_hash: 0,
            last_eap_len: 0,
            expected_eap_id: Some(eap[1]),
            bssid: *bssid,
            relay_controller: controller_id.to_string(),
            relay_ap: ap_cn.to_string(),
            relay_iface: iface.to_string(),
            last_eap_request: eap.to_vec(),
            retransmit_at_ms: now.saturating_add(EAP_RETRANSMIT_INITIAL_MS),
            retransmit_period_ms: EAP_RETRANSMIT_INITIAL_MS,
            retransmit_count: 0,
            last_ms: now,
        }),
    );
    notify_retransmit_schedule();
    Some(eapol_frame(client, bssid, &eap))
}

/// Feed an EAP frame from the air into the relay. Returns frames to inject.
pub async fn submit(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    client: [u8; 6],
    bssid: [u8; 6],
    eap: Vec<u8>,
) -> Vec<Vec<u8>> {
    handle_eap_response(store, ap_cn, iface, client, bssid, &eap).await
}

/// Like `submit`, but with an owned `Arc<StateStore>` so terminal accounting
/// can run as a detached task instead of blocking EAP-Success/M1.
pub async fn submit_owned(
    store: Arc<StateStore>,
    ap_cn: &str,
    iface: &str,
    client: [u8; 6],
    bssid: [u8; 6],
    eap: Vec<u8>,
) -> Vec<Vec<u8>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let job = FusedEapJob {
        store: store.clone(),
        ap_cn: ap_cn.to_string(),
        iface: iface.to_string(),
        client,
        bssid,
        eap,
        completion: EapCompletion::Oneshot(tx),
    };
    match enqueue_fused_eap(job) {
        Ok(()) => rx.await.unwrap_or_default(),
        Err(job) => {
            handle_eap_response_inner(&store, Some(&store), ap_cn, iface, client, bssid, &job.eap).await
        }
    }
}

/// Clients with an async exchange in flight: a retransmitted EAP-Response
/// arriving mid-exchange must not start a second concurrent exchange for the
/// same conversation (EAP is strict request/response; the supplicant
/// retransmits and the in-flight exchange answers it).
static ASYNC_INFLIGHT: OnceLock<DashSet<[u8; 6]>> = OnceLock::new();
static ASYNC_INFLIGHT_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// How many exchanges may run concurrently. Above this, duplicate work is
/// dropped — degradation, not failure.
const ASYNC_MAX_INFLIGHT: usize = 4096;

fn async_inflight_remove(client: impl std::borrow::Borrow<[u8; 6]>) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    if let Some(inflight) = ASYNC_INFLIGHT.get() {
        if inflight.remove(client).is_some() {
            ASYNC_INFLIGHT_COUNT.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

/// Fire-and-forget EAP exchange for the packet hot path: spawns an async task
/// on the Tokio runtime (no OS thread per request/session) and injects the
/// resulting frames via the raw `EAPoL` TX path on completion. The calling
/// thread (dataplane or supervisor loop) returns immediately — a slow
/// upstream can no longer stall other clients' frames.
///
/// Returns true when the frame was queued or was a duplicate of an exchange
/// already in flight (the caller should drop it; the supplicant retransmit
/// covers it). Returns false only when no Tokio runtime handle is available
/// (caller may process inline).
pub fn submit_async(
    store: impl std::borrow::Borrow<Arc<StateStore>>,
    ap_cn: String,
    iface: String,
    client: [u8; 6],
    bssid: [u8; 6],
    eap: Vec<u8>,
) -> bool {
        let store = store.borrow();
    let inflight = ASYNC_INFLIGHT.get_or_init(DashSet::new);
    loop {
        let cur = ASYNC_INFLIGHT_COUNT.load(std::sync::atomic::Ordering::Acquire);
        if cur >= ASYNC_MAX_INFLIGHT {
            return true;
        }
        if ASYNC_INFLIGHT_COUNT
            .compare_exchange_weak(
                cur,
                cur + 1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
        {
            break;
        }
    }
    if !inflight.insert(client) {
        ASYNC_INFLIGHT_COUNT.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        return true;
    }
    let job = FusedEapJob {
        store: store.clone(),
        ap_cn,
        iface,
        client,
        bssid,
        eap,
        completion: EapCompletion::InjectRaw(client),
    };
    let job = match enqueue_fused_eap(job) {
        Ok(()) => return true,
        Err(job) => job,
    };
    let Some(handle) = runtime_handle() else {
        async_inflight_remove(client);
        return false;
    };
    handle.spawn(async move {
        let out = handle_eap_response_inner(
            &job.store,
            Some(&job.store),
            &job.ap_cn,
            &job.iface,
            job.client,
            job.bssid,
            &job.eap,
        )
        .await;
        for frame in out {
            crate::dataplane::send_raw_client_frame(frame);
        }
        async_inflight_remove(job.client);
    });
    true
}

/// Blocking wrapper for sync callers with no Tokio runtime handle (unit
/// tests / early startup). Production paths spawn onto the runtime instead.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn submit_blocking(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    client: [u8; 6],
    bssid: [u8; 6],
    eap: Vec<u8>,
) -> Vec<Vec<u8>> {
    static FALLBACK: OnceLock<Mutex<tokio::runtime::Runtime>> = OnceLock::new();
    let rt = FALLBACK.get_or_init(|| {
        Mutex::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("eap fallback runtime"),
        )
    });
    let rt = rt.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    rt.block_on(submit(store, ap_cn, iface, client, bssid, eap))
}

/// Drain stale upstream datagrams (call from main before serving traffic).
pub fn warm_up() {
    if let Some(cfg) = configured() {
        drain_upstream(&cfg);
    }
}

/// Build an Access-Request carrying one EAP message, as the NAS
/// (RFC 3579: random Request Authenticator + mandatory Message-Authenticator;
/// EAP-Message longer than 253 bytes is fragmented across attributes).
/// Public for tests: `test_access_request` wraps it with a fixed identity.
/// # Panics
///
/// Panics if an internal invariant is violated.
#[must_use] pub fn test_access_request(
    client: &[u8; 6],
    bssid: &[u8; 6],
    ssid: &str,
    user_name: &str,
    eap: &[u8],
    state: Option<&[u8]>,
    secret: &[u8],
    id: u8,
) -> Packet {
    build_access_request(client, bssid, ssid, user_name, eap, state, "wavetail-test", secret, id)
        .expect("RNG failure")
}

// --- Accounting (controller is the session owner for keyed BSSes) ----------

/// Timing telemetry: per-session octets/duration live in state under the
/// `acct` field, and are mirrored into `radius_session` so `wavetail show
/// users` and `ClickHouse` see keyed sessions exactly like proxied ones.
#[derive(Clone)]
struct AcctSession {
    session_id: String,
    #[allow(dead_code)]
    bssid: [u8; 6],
    ssid: String,
    started_ms: u64,
    base_in: u64,
    base_out: u64,
}

fn acct_key(client: &str) -> StateKey {
    StateKey::UserField { client: client.to_string(), field: "acct".into() }
}

/// Reuse an unacknowledged Start session record so retries keep the same
/// `Acct-Session-Id` (RFC 2866 §3/§5.1) and only update `Acct-Delay-Time` and the
/// Request Authenticator. A closed record (with `terminate_cause`) starts a new
/// session instead.
fn pending_acct_session(
    value: Option<&serde_json::Value>,
    bssid: [u8; 6],
    default_ssid: &str,
) -> Option<AcctSession> {
    let v = value?;
    if v.get("open").and_then(serde_json::Value::as_bool) != Some(false) {
        return None;
    }
    if v.get("terminate_cause").is_some_and(|t| !t.is_null()) {
        return None;
    }
    let session_id = v.get("session_id")?.as_str()?.to_string();
    if session_id.is_empty() {
        return None;
    }
    let started_ms = v.get("started_ms")?.as_u64()?;
    let base_in = v.get("base_in")?.as_u64()?;
    let base_out = v.get("base_out")?.as_u64()?;
    let ssid = v
        .get("ssid")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(default_ssid)
        .to_string();
    Some(AcctSession { session_id, bssid, ssid, started_ms, base_in, base_out })
}

fn store_pending_acct(
    store: &StateStore,
    client: &str,
    ap_cn: &str,
    bssid: impl std::borrow::Borrow<[u8; 6]>,
    s: &AcctSession,
    now: u64,
) {
    let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
    store.set_acct_record(
        client,
        crate::AcctRecord {
            session_id: s.session_id.clone(),
            ap: ap_cn.to_string(),
            bssid: crate::splitmac::mac_str(bssid),
            ssid: s.ssid.clone(),
            started_ms: s.started_ms,
            base_in: s.base_in,
            base_out: s.base_out,
            last_ms: now,
            in_octets: 0,
            out_octets: 0,
            open: false,
            terminate_cause: None,
            session_time_s: None,
        },
        Some(now + crate::TWO_DAY_MS),
    );
}

/// Build an Accounting-Request (RFC 2866 §4.1/§5.1-§5.10): status type,
/// session id, user/calling/called station, NAS identifier, session time,
/// input/output octets, terminate cause, and delay time.
fn build_accounting_packet(
    cfg: &EapRelayConfig,
    secret: &[u8],
    client: impl std::borrow::Borrow<[u8; 6]>,
    bssid: impl std::borrow::Borrow<[u8; 6]>,
    ssid: &str,
    session: &AcctSession,
    status_type: u32,
    terminate: Option<u32>,
    in_octets: u64,
    out_octets: u64,
    id: u8,
    now: u64,
    delay_s: u32,
) -> Result<Packet, String> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
    let elapsed_s = ((now.saturating_sub(session.started_ms)) / 1000) as u32;
    let mut p = Packet {
        code: ACCOUNTING_REQUEST,
        id,
        authenticator: random16()?,
        attrs: Vec::new(),
    };
    let be32 = |v: u32| v.to_be_bytes().to_vec();
    p.attrs.push(crate::radius::Attribute { typ: ATTR_ACCT_STATUS_TYPE, value: be32(status_type) });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_ACCT_SESSION_ID,
        value: session.session_id.as_bytes().to_vec(),
    });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_USER_NAME,
        value: crate::splitmac::mac_str(client).as_bytes().to_vec(),
    });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_CALLING_STATION_ID,
        value: mac_colon_bytes(client),
    });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_CALLED_STATION_ID,
        value: called_station_bytes(bssid, ssid),
    });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_NAS_IDENTIFIER,
        value: cfg.nas_identifier.as_bytes().to_vec(),
    });
    // Timing telemetry: session duration + per-session octet deltas.
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_ACCT_SESSION_TIME,
        value: be32(elapsed_s),
    });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_ACCT_INPUT_OCTETS,
        value: be32(in_octets.min(u64::from(u32::MAX)) as u32),
    });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_ACCT_OUTPUT_OCTETS,
        value: be32(out_octets.min(u64::from(u32::MAX)) as u32),
    });
    if let Some(t) = terminate {
        p.attrs.push(crate::radius::Attribute {
            typ: ATTR_ACCT_TERMINATE_CAUSE,
            value: be32(t),
        });
    }
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_ACCT_DELAY_TIME,
        value: be32(delay_s),
    });
    sign_request_authenticator(&mut p, secret);
    Ok(p)
}

async fn radius_exchange_acct(
    cfg: &EapRelayConfig,
    radius_target: &RadiusTarget,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    if radius_target.radsec {
        return radsec_exchange_once(cfg, radius_target, request).await;
    }
    let target = radius_target.acct_upstream;
    let bind: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = tokio::net::UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    sock.connect(target).await.map_err(|e| e.to_string())?;
    sock.send(request).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    loop {
        match tokio::time::timeout(cfg.timeout, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                buf.truncate(n);
                return Ok(buf);
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err(format!("acct timeout (peer {target})")),
        }
    }
}

async fn send_acct(cfg: &EapRelayConfig, target: &RadiusTarget, pkt: &Packet) -> bool {
    let id = pkt.id;
    let encoded = pkt.encode();
    // Accounting to a different port: use a throwaway socket (no EAP state).
    match radius_exchange_acct(cfg, target, &encoded).await {
        Ok(resp) => match Packet::parse(&resp) {
            Ok(r) => {
                // A stray datagram must not count as delivered: verify the
                // Response Authenticator (RFC 2866 §3/§4.2: MD5 of the
                // response with the request authenticator and secret) before
                // treating it as ACK.
                let req_auth = {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&pkt.authenticator);
                    a
                };
                if r.code == ACCOUNTING_RESPONSE
                    && r.id == id
                    && crate::radius::verify_response_authenticator(&r, &req_auth, &target.secret)
                {
                    true
                } else {
                    eprintln!("eap-relay: unexpected/unauthenticated acct response code {}", r.code);
                    false
                }
            }
            Err(_) => false,
        },
        Err(e) => {
            eprintln!("eap-relay: acct send failed: {e}");
            false
        }
    }
}

fn store_session(
    store: &StateStore,
    client: &str,
    ap_cn: &str,
    bssid: impl std::borrow::Borrow<[u8; 6]>,
    ssid: &str,
    s: &AcctSession,
    in_o: u64,
    out_o: u64,
    open: bool,
    terminate: Option<&'static str>,
    now: u64,
) {
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
    let session_time_s = (now.saturating_sub(s.started_ms)) / 1000;
    // Generous TTL (48h) so a long RADIUS outage cannot accumulate unbounded
    // open-session rows; interim updates refresh it via this same path.
    store.set_acct_record(
        client,
        crate::AcctRecord {
            session_id: s.session_id.clone(),
            ap: ap_cn.to_string(),
            bssid: crate::splitmac::mac_str(bssid),
            ssid: ssid.to_string(),
            started_ms: s.started_ms,
            base_in: s.base_in,
            base_out: s.base_out,
            last_ms: now,
            in_octets: in_o,
            out_octets: out_o,
            open,
            terminate_cause: terminate.map(String::from),
            session_time_s: terminate.map(|_| session_time_s),
        },
        Some(now + crate::TWO_DAY_MS),
    );
    // Mirror into radius_session for the central user table.
    store.set_radius_session_record(
        client,
        crate::RadiusSessionRecord {
            status: if open { "Start" } else { "Stop" }.to_string(),
            acct_session_id: s.session_id.clone(),
            input_octets: in_o,
            output_octets: out_o,
            session_time_s,
            terminate_cause: terminate.map(String::from),
        },
        Some(now + crate::DAY_MS),
    );
}

/// Open an accounting session (Start, RFC 2866 §5.1) for a freshly
/// authenticated client.
pub async fn open_acct_session(
    store: &StateStore,
    ap_cn: &str,
    client: &[u8; 6],
    bssid: &[u8; 6],
    now: u64,
) -> bool {
    let Some(cfg) = configured() else { return false };
    let client_s = crate::splitmac::mac_str(client);
    let now_v = store.get(&acct_key(&client_s), now);
    if now_v
        .as_ref()
        .and_then(|v| v.get("open").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
    {
        return false; // already open
    }
    let iface = crate::ptk::keyed_bss_registry(store, ap_cn, now)
        .into_iter()
        .find(|(_, m)| m.eq_ignore_ascii_case(&crate::splitmac::mac_str(bssid)))
        .map(|(i, _)| i)
        .unwrap_or_default();
    let Some(target) = resolve_radius_target(store, ap_cn, &iface, now) else { return false };
    let default_ssid = crate::ptk::find_ap_profile(store, ap_cn, Some(&iface), now)
        .map(|(s, _, _)| s)
        .unwrap_or_default();
    let (session, delay_s) = if let Some(s) = pending_acct_session(now_v.as_ref(), *bssid, &default_ssid) {
        let delay = ((now.saturating_sub(s.started_ms)) / 1000) as u32;
        (s, delay)
    } else {
        let (cur_in, cur_out) = crate::dataplane::octets_for(client);
        (
            AcctSession {
                session_id: format!("{now:016x}"),
                bssid: *bssid,
                ssid: default_ssid,
                started_ms: now,
                base_in: cur_in,
                base_out: cur_out,
            },
            0,
        )
    };
    let Ok(pkt) = build_accounting_packet(
        &cfg, &target.secret, client, bssid, &session.ssid, &session, ACCT_STATUS_START, None, 0, 0,
        next_radius_id(target.acct_upstream), now, delay_s,
    ) else {
        return false;
    };
    if send_acct(&cfg, &target, &pkt).await {
        store_session(store, &client_s, ap_cn, bssid, &session.ssid, &session, 0, 0, true, None, now);
        true
    } else {
        store_pending_acct(store, &client_s, ap_cn, bssid, &session, now);
        false
    }
}

static ACCT_PERMITS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();

fn spawn_accounting_session(
    store: Arc<StateStore>,
    ap_cn: String,
    iface: String,
    client: [u8; 6],
    bssid: [u8; 6],
    now: u64,
    ssid: String,
) {
    let sem = ACCT_PERMITS.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(4096)));
    let Ok(permit) = sem.clone().try_acquire_owned() else { return };
    let Some(handle) = runtime_handle() else { return };
    handle.spawn(async move {
        let _permit = permit;
        #[cfg(test)]
        let t0 = thread_cpu_ns();
        open_acct_session_with_profile(&store, &ap_cn, &iface, client, bssid, now, &ssid).await;
        #[cfg(test)]
        ACCT_TASK_NS.fetch_add(thread_cpu_ns().saturating_sub(t0), std::sync::atomic::Ordering::Relaxed);
    });
}

async fn open_acct_session_with_profile(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    client: impl std::borrow::Borrow<[u8; 6]>,
    bssid: impl std::borrow::Borrow<[u8; 6]>,
    now: u64,
    ssid: &str,
) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
    let Some(cfg) = configured() else { return };
    let Some(target) = resolve_radius_target(store, ap_cn, iface, now) else { return };
    let client_s = crate::splitmac::mac_str(client);
    let now_v = store.get(&acct_key(&client_s), now);
    if now_v
        .as_ref()
        .and_then(|v| v.get("open").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
    {
        return;
    }
    let (session, delay_s) = if let Some(s) = pending_acct_session(now_v.as_ref(), *bssid, ssid) {
        let delay = ((now.saturating_sub(s.started_ms)) / 1000) as u32;
        (s, delay)
    } else {
        let (cur_in, cur_out) = crate::dataplane::octets_for(client);
        (
            AcctSession {
                session_id: format!("{now:016x}"),
                bssid: *bssid,
                ssid: ssid.to_string(),
                started_ms: now,
                base_in: cur_in,
                base_out: cur_out,
            },
            0,
        )
    };
    #[cfg(test)]
    let wire_t0 = thread_cpu_ns();
    let called = {
        let mut c = Vec::with_capacity(18 + session.ssid.len());
        push_mac_colon(&mut c, bssid);
        c.push(b':');
        c.extend_from_slice(session.ssid.as_bytes());
        String::from_utf8(c).unwrap_or_default()
    };
    let elapsed_s = ((now.saturating_sub(session.started_ms)) / 1000) as u32;
    let wire = radius::encode_accounting_request(
        next_radius_id(target.acct_upstream),
        1,
        &session.session_id,
        &client_s,
        &client_s,
        &called,
        &cfg.nas_identifier,
        elapsed_s,
        0,
        0,
        None,
        delay_s,
        &target.secret,
    );
    let sent = if target.radsec {
        match build_accounting_packet(
            &cfg, &target.secret, client, bssid, &session.ssid, &session,
            ACCT_STATUS_START, None, 0, 0,
            next_radius_id(target.acct_upstream), now, delay_s,
        ) {
            Ok(pkt) => send_acct(&cfg, &target, &pkt).await,
            Err(_) => false,
        }
    } else {
        send_acct_encoded_nowait(&target, &wire)
    };
    if !sent {
        store_pending_acct(store, &client_s, ap_cn, bssid, &session, now);
        return;
    }
    #[cfg(test)]
    {
        ACCT_WIRE_NS.fetch_add(thread_cpu_ns().saturating_sub(wire_t0), std::sync::atomic::Ordering::Relaxed);
        let st0 = thread_cpu_ns();
        store_session(store, &client_s, ap_cn, bssid, &session.ssid, &session, 0, 0, true, None, now);
        ACCT_STORE_NS.fetch_add(thread_cpu_ns().saturating_sub(st0), std::sync::atomic::Ordering::Relaxed);
    }
    #[cfg(not(test))]
    store_session(store, &client_s, ap_cn, bssid, &session.ssid, &session, 0, 0, true, None, now);
}

/// Fire-and-forget accounting Start for the EAP accept hot path: the client's
/// EAP-Success/M1 must not wait for an accounting round trip. The session is
/// recorded immediately and the Accounting-Request is sent on a thread-local
/// send-only socket; the periodic accounting sweep owns retries/Interim/Stop.
fn open_acct_session_nowait(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    client: impl std::borrow::Borrow<[u8; 6]>,
    bssid: impl std::borrow::Borrow<[u8; 6]>,
    now: u64,
    ssid: &str,
) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
    let Some(cfg) = configured() else { return };
    let Some(target) = resolve_radius_target(store, ap_cn, iface, now) else { return };
    let client_s = crate::splitmac::mac_str(client);
    let now_v = store.get(&acct_key(&client_s), now);
    if now_v
        .as_ref()
        .and_then(|v| v.get("open").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
    {
        return;
    }
    let (session, delay_s) = if let Some(s) = pending_acct_session(now_v.as_ref(), *bssid, ssid) {
        let delay = ((now.saturating_sub(s.started_ms)) / 1000) as u32;
        (s, delay)
    } else {
        let (cur_in, cur_out) = crate::dataplane::octets_for(client);
        (
            AcctSession {
                session_id: format!("{now:016x}"),
                bssid: *bssid,
                ssid: ssid.to_string(),
                started_ms: now,
                base_in: cur_in,
                base_out: cur_out,
            },
            0,
        )
    };
    let Ok(pkt) = build_accounting_packet(
        &cfg, &target.secret, client, bssid, &session.ssid, &session, ACCT_STATUS_START, None, 0, 0,
        next_radius_id(target.acct_upstream), now, delay_s,
    ) else {
        return;
    };
    if send_acct_nowait(&target, &pkt) {
        store_session(store, &client_s, ap_cn, bssid, &session.ssid, &session, 0, 0, true, None, now);
    } else {
        store_pending_acct(store, &client_s, ap_cn, bssid, &session, now);
    }
}

fn send_acct_nowait(target: &RadiusTarget, pkt: &Packet) -> bool {
    send_acct_encoded_nowait(target, &pkt.encode())
}

fn send_acct_encoded_nowait(target: &RadiusTarget, encoded: &[u8]) -> bool {
    if target.radsec {
        return false;
    }
    use std::cell::RefCell;
    thread_local! {
        static SOCK: RefCell<Option<(SocketAddr, std::net::UdpSocket)>> = const { RefCell::new(None) };
    }
    SOCK.with(|cell| {
        let mut guard = cell.borrow_mut();
        let needs_bind = guard
            .as_ref().is_none_or(|(t, _)| *t != target.acct_upstream);
        if needs_bind {
            let bind: SocketAddr = if target.acct_upstream.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            match std::net::UdpSocket::bind(bind) {
                Ok(sock) => *guard = Some((target.acct_upstream, sock)),
                Err(e) => {
                    eprintln!("eap-relay: accounting socket bind failed: {e}");
                    *guard = None;
                    return false;
                }
            }
        }
        if let Some((_, sock)) = guard.as_ref() {
            match sock.send_to(encoded, target.acct_upstream) {
                Ok(n) if n == encoded.len() => return true,
                Ok(n) => {
                    eprintln!("eap-relay: short accounting send ({n}/{})", encoded.len());
                    return false;
                }
                Err(e) => {
                    eprintln!("eap-relay: accounting send failed: {e}");
                    return false;
                }
            }
        }
        false
    })
}

/// One accounting sweep over live keyed clients: Start for new sessions,
/// Interim-Update (RFC 2866 §5.1/§5.2-§5.10) for live ones, Stop with
/// Terminate-Cause Idle Timeout for dead ones. Returns the number of RADIUS
/// packets sent.
pub async fn accounting_tick(store: &StateStore, now: u64) -> usize {
    let Some(cfg) = configured() else { return 0 };
    let mut sent = 0;
    let snap = store.snapshot(now);
    // keyed BSS MAC -> (ap_cn, ssid-resolving ifname)
    let keyed: HashMap<String, (String, String)> = {
        let mut m = HashMap::new();
        for u in &snap {
            let StateKey::UserField { client, field } = &u.key else {
                continue;
            };
            if field != "keyed_bss" || !client.starts_with("ap:") {
                continue;
            }
            let ap_cn = client.trim_start_matches("ap:").to_string();
            if let Some(obj) = u.value.as_object() {
                for (ifname, mac) in obj {
                    if let Some(mac) = mac.as_str() {
                        m.insert(mac.to_lowercase(), (ap_cn.clone(), ifname.clone()));
                    }
                }
            }
        }
        m
    };
    // Association activity per client, ignoring accounting-only refreshes so
    // a stale TK cannot keep a gone client's RADIUS session alive forever.
    let mut activities: HashMap<String, crate::ClientActivity> = HashMap::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if crate::is_client_mac(client) {
                activities
                    .entry(client.to_ascii_lowercase())
                    .or_default()
                    .record(field, u.value.as_u64(), u.version.timestamp_ms);
            }
        }
    }
    // Live keyed TKs: client -> (bssid, baseline from acct record).
    struct Live {
        mac: [u8; 6],
        bssid: [u8; 6],
        ap_cn: String,
        iface: String,
        open: Option<serde_json::Value>,
    }
    let mut live: HashMap<String, Live> = HashMap::new();
    for u in &snap {
        let StateKey::UserField { client, field } = &u.key else {
            continue;
        };
        if field != "tk" {
            continue;
        }
        if !u.value.get("kck_verified").and_then(serde_json::Value::as_bool).unwrap_or(false) {
            continue;
        }
        let activity = activities
            .get(&client.to_ascii_lowercase())
            .map_or(0, super::ClientActivity::activity_ms);
        if now.saturating_sub(activity) > crate::CLIENT_STALE_MS {
            continue;
        }
        let Some(aa) = u.value.get("aa").and_then(|a| a.as_str()) else {
            continue;
        };
        let Some((ap_cn, iface)) = keyed.get(&aa.to_lowercase()) else {
            continue;
        };
        let Ok(mac) = crate::ha::parse_mac(client) else {
            continue;
        };
        let Ok(bssid) = crate::ha::parse_mac(aa) else {
            continue;
        };
        let open = store.get(&acct_key(client), now);
        live.insert(
            client.clone(),
            Live { mac, bssid, ap_cn: ap_cn.clone(), iface: iface.clone(), open },
        );
    }
    let now_v = now;
    for (client_s, l) in &live {
        let open_v = l.open.clone();
        let open = open_v
            .as_ref()
            .and_then(|v| v.get("open").and_then(serde_json::Value::as_bool))
            .unwrap_or(false);
        if !open {
            if open_acct_session(store, &l.ap_cn, &l.mac, &l.bssid, now_v).await {
                sent += 1;
            }
            continue;
        }
        // Interim at most every 5 min (hostapd's default interim interval).
        let last = open_v
            .as_ref()
            .and_then(|v| v.get("last_ms").and_then(serde_json::Value::as_u64))
            .unwrap_or(now_v);
        if now_v.saturating_sub(last) < ACCT_INTERIM_INTERVAL_MS {
            continue;
        }
        let session = AcctSession {
            session_id: open_v.as_ref().and_then(|v| v.get("session_id").and_then(|s| s.as_str())).unwrap_or("").to_string(),
            bssid: l.bssid,
            ssid: open_v.as_ref().and_then(|v| v.get("ssid").and_then(|s| s.as_str())).unwrap_or("").to_string(),
            started_ms: open_v.as_ref().and_then(|v| v.get("started_ms").and_then(serde_json::Value::as_u64)).unwrap_or(now_v),
            base_in: open_v.as_ref().and_then(|v| v.get("base_in").and_then(serde_json::Value::as_u64)).unwrap_or(0),
            base_out: open_v.as_ref().and_then(|v| v.get("base_out").and_then(serde_json::Value::as_u64)).unwrap_or(0),
        };
        let Some(target) = resolve_radius_target(store, &l.ap_cn, &l.iface, now_v) else { continue };
        let (cur_in, cur_out) = crate::dataplane::octets_for(&l.mac);
        let (in_o, out_o) =
            (cur_in.saturating_sub(session.base_in), cur_out.saturating_sub(session.base_out));
        let Ok(pkt) = build_accounting_packet(
            &cfg, &target.secret, l.mac, l.bssid, &session.ssid, &session, ACCT_STATUS_INTERIM_UPDATE, None, in_o, out_o,
            next_radius_id(target.acct_upstream), now_v, 0,
        ) else {
            continue;
        };
        if send_acct(&cfg, &target, &pkt).await {
            store_session(
                store, client_s, &l.ap_cn, l.bssid, &session.ssid, &session, in_o, out_o,
                true, None, now_v,
            );
            sent += 1;
        }
    }
    // Dead sessions: Stop with Idle Timeout (4), preserving final octets.
    for u in &snap {
        let StateKey::UserField { client, field } = &u.key else {
            continue;
        };
        if field != "acct" || live.contains_key(client) {
            continue;
        }
        if !u.value.get("open").and_then(serde_json::Value::as_bool).unwrap_or(false) {
            continue;
        }
        let bssid = u
            .value
            .get("bssid")
            .and_then(|b| b.as_str())
            .and_then(|b| crate::ha::parse_mac(b).ok())
            .unwrap_or([0u8; 6]);
        let ssid = u.value.get("ssid").and_then(|s| s.as_str()).unwrap_or("");
        let session = AcctSession {
            session_id: u.value.get("session_id").and_then(|s| s.as_str()).unwrap_or("").to_string(),
            bssid,
            ssid: ssid.to_string(),
            started_ms: u.value.get("started_ms").and_then(serde_json::Value::as_u64).unwrap_or(now),
            base_in: u.value.get("base_in").and_then(serde_json::Value::as_u64).unwrap_or(0),
            base_out: u.value.get("base_out").and_then(serde_json::Value::as_u64).unwrap_or(0),
        };
        let (cur_in, cur_out) = match crate::ha::parse_mac(client) {
            Ok(m) => crate::dataplane::octets_for(&m),
            Err(_) => (0, 0),
        };
        let in_o = cur_in.saturating_sub(session.base_in);
        let out_o = cur_out.saturating_sub(session.base_out);
        let Ok(client_mac) = crate::ha::parse_mac(client) else { continue };
        let bssid_s = crate::splitmac::mac_str(&bssid);
        let Some((ap_cn, iface)) = keyed.get(&bssid_s.to_lowercase()) else { continue };
        let Some(target) = resolve_radius_target(store, ap_cn, iface, now) else { continue };
        let (cause, cause_name, requested) = match store.user_field_u64(client, "acct_terminate_cause", "", now) {
            Some(1) => (ACCT_TERMINATE_USER_REQUEST, "User Request", true),
            _ => (ACCT_TERMINATE_IDLE_TIMEOUT, "Idle Timeout", false),
        };
        let Ok(pkt) = build_accounting_packet(
            &cfg, &target.secret, client_mac, bssid, ssid, &session, ACCT_STATUS_STOP, Some(cause), in_o, out_o,
            next_radius_id(target.acct_upstream), now, 0,
        ) else {
            continue;
        };
        if send_acct(&cfg, &target, &pkt).await {
            store_session(
                store, client, ap_cn, bssid, ssid, &session, in_o, out_o, false,
                Some(cause_name), now,
            );
            if requested {
                store.set_local(
                    crate::StateKey::UserField { client: client.clone(), field: "acct_terminate_cause".into() },
                    serde_json::Value::Null,
                    None,
                );
            }
            sent += 1;
        }
    }
    sent
}

/// Request an immediate accounting sweep (used on EAPOL-Logoff so the Stop
/// with User Request cause is sent promptly instead of waiting for the
/// periodic 60 s sweep).
pub fn request_accounting_tick(store: &Arc<StateStore>) {
    if configured().is_none() {
        return;
    }
    let Some(handle) = runtime_handle() else { return; };
    let store = store.clone();
    handle.spawn(async move {
        accounting_tick(&store, crate::now_ms()).await;
    });
}

/// Background accounting sweep for keyed BSSes (5-minute interim cadence;
/// the sweep itself runs every `interval` and rate-limits internally).
pub fn spawn_accounting(store: Arc<StateStore>) {
    if configured().is_none() {
        return;
    }
    if let Some(handle) = runtime_handle() {
        handle.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(ACCT_SWEEP_INTERVAL_SECS)).await;
                accounting_tick(&store, crate::now_ms()).await;
            }
        });
    }
}

#[cfg(test)]
pub(crate) mod eap_relay_tests {
    use super::*;
    use crate::radius::{
        sign_response_authenticator, verify_message_authenticator, verify_response_authenticator,
    };
    use std::net::UdpSocket;

    const SECRET: &[u8] = b"relay-test-secret";
    const CLIENT: [u8; 6] = [0x02, 0xaa, 0xbb, 0x00, 0x00, 0x01];
    const BSSID: [u8; 6] = [0x02, 0xaa, 0xbb, 0x00, 0x00, 0x10];

    fn store() -> Arc<crate::StateStore> {
        Arc::new(crate::StateStore::new("test-relay"))
    }

    fn eap_identity_resp(id: u8, identity: &str) -> Vec<u8> {
        // EAP-Response/Identity: code=2, id, len, type=1, identity
        let mut e = vec![2, id, 0, 0, 1];
        e.extend_from_slice(identity.as_bytes());
        let len = e.len() as u16;
        e[2..4].copy_from_slice(&len.to_be_bytes());
        e
    }

    // --- parse_eapol_from_80211 ------------------------------------------------

    fn eapol_data_frame(ta: [u8; 6], ra: [u8; 6], eap: &[u8], qos: bool) -> Vec<u8> {
        let mut f = Vec::new();
        let fc: u16 = 0x0101 | if qos { 0x0080 } else { 0 }; // ToDS, data (+QoS)
        f.extend_from_slice(&fc.to_le_bytes());
        f.extend_from_slice(&[0, 0]); // duration
        f.extend_from_slice(&ra);
        f.extend_from_slice(&ta);
        f.extend_from_slice(&BSSID);
        f.extend_from_slice(&[0, 0]); // seq ctrl
        if qos {
            f.extend_from_slice(&[0, 0]);
        }
        f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e]);
        f.push(2); // EAPoL version
        f.push(0); // EAP packet
        f.extend_from_slice(&(eap.len() as u16).to_be_bytes());
        f.extend_from_slice(eap);
        f
    }

    #[test]
    fn parse_eapol_roundtrip_and_rejects() {
        let eap = eap_identity_resp(1, "user@realm");
        let raw = eapol_data_frame(CLIENT, BSSID, &eap, false);
        let (ta, ra, body) = parse_eapol_from_80211(&raw).expect("parses");
        assert_eq!(ta, CLIENT);
        assert_eq!(ra, BSSID);
        assert_eq!(body, eap);
        // QoS variant parses too
        let (ta2, _, body2) = parse_eapol_from_80211(&eapol_data_frame(CLIENT, BSSID, &eap, true)).unwrap();
        assert_eq!((ta2, body2.as_slice()), (CLIENT, eap.as_slice()));
        // Non-EAPoL ethertype rejected
        let mut not_eapol = raw.clone();
        let llc_off = 24;
        not_eapol[llc_off + 6] = 0x88;
        not_eapol[llc_off + 7] = 0x8d;
        assert!(parse_eapol_from_80211(&not_eapol).is_none());
        // FromDS (AP->client) frame rejected: we only relay client frames
        let mut fromds = eapol_data_frame(CLIENT, BSSID, &eap, false);
        fromds[1] = 0x02; // FromDS bit instead of ToDS
        fromds[0] = 0x08;
        assert!(parse_eapol_from_80211(&fromds).is_none());
        // Truncated header / truncated body rejected, not panicking
        assert!(parse_eapol_from_80211(&raw[..10]).is_none());
        let mut short = eapol_data_frame(CLIENT, BSSID, &eap, false);
        short.truncate(short.len() - 2);
        assert!(parse_eapol_from_80211(&short).is_none());
        // Protected data frames are never EAPoL
        let mut prot = eapol_data_frame(CLIENT, BSSID, &eap, false);
        prot[1] |= 0x40;
        assert!(parse_eapol_from_80211(&prot).is_none());
    }

    // --- build_access_request --------------------------------------------------

    #[test]
    fn access_request_is_well_formed_and_verified() {
        let eap = eap_identity_resp(2, "walter");
        let p = test_access_request(
            &CLIENT, &BSSID, "wavetail-eap", "walter", &eap, Some(&[9, 9]), SECRET, 5,
        );
        let bytes = p.encode();
        let parsed = Packet::parse(&bytes).unwrap();
        assert_eq!(parsed.code, crate::radius::ACCESS_REQUEST);
        assert_eq!(parsed.id, 5);
        assert_eq!(parsed.get_string(ATTR_USER_NAME).unwrap(), "walter");
        assert_eq!(parsed.get_string(ATTR_NAS_IDENTIFIER).unwrap(), "wavetail-test");
        assert_eq!(
            parsed.get_string(ATTR_CALLING_STATION_ID).unwrap(),
            crate::splitmac::mac_str(&CLIENT)
        );
        let called = parsed.get_string(ATTR_CALLED_STATION_ID).unwrap();
        assert!(called.starts_with(&crate::splitmac::mac_str(&BSSID)));
        assert!(called.ends_with(":wavetail-eap"));
        assert_eq!(parsed.get_all(ATTR_EAP_MESSAGE), vec![eap.as_slice()]);
        assert_eq!(parsed.get(ATTR_STATE).unwrap(), &[9, 9]);
        // RFC 3579 §2.4: advertise the link EAP MTU via Framed-MTU.
        assert_eq!(
            parsed.get(ATTR_FRAMED_MTU),
            Some(crate::radius::EAP_FRAMED_MTU.to_be_bytes().as_slice())
        );
        // RFC 3579: Message-Authenticator mandatory in Access-Requests w/ EAP
        assert!(parsed.message_authenticator_attr().is_some());
        assert!(verify_message_authenticator(&parsed, None, SECRET));
    }

    #[test]
    fn encoded_access_request_includes_framed_mtu() {
        let eap = eap_identity_resp(1, "walter");
        let bytes = crate::radius::encode_access_request(
            7,
            [0x11; 16],
            "02:aa:bb:00:00:01",
            &BSSID,
            "wavetail-eap",
            "walter",
            &eap,
            None,
            "wavetail-test",
            SECRET,
        );
        let parsed = Packet::parse(&bytes).unwrap();
        assert_eq!(
            parsed.get(ATTR_FRAMED_MTU),
            Some(crate::radius::EAP_FRAMED_MTU.to_be_bytes().as_slice())
        );
    }

    #[test]
    fn access_request_fragments_long_eap() {
        // 600-byte EAP identity -> 3 EAP-Message attributes of <=253 bytes
        let eap = eap_identity_resp(3, &"x".repeat(590));
        let p = test_access_request(&CLIENT, &BSSID, "s", "longuser", &eap, None, SECRET, 6);
        let chunks = p.get_all(ATTR_EAP_MESSAGE);
        assert!(chunks.len() >= 3);
        assert!(chunks.iter().all(|c| c.len() <= 253));
        let joined: Vec<u8> = chunks.concat();
        assert_eq!(joined, eap);
    }

    // --- eap_identity ----------------------------------------------------------

    #[test]
    fn eap_identity_extracts_and_validates() {
        assert_eq!(eap_identity(&eap_identity_resp(1, "alice")).unwrap(), "alice");
        // Non-identity EAP type
        assert!(eap_identity(&[2, 1, 0, 5, 2, 0xff]).is_none());
        // Not a Response
        assert!(eap_identity(&[1, 1, 0, 5, 1, b'a']).is_none());
        // Too short / truncated / invalid UTF-8 / whitespace-only identities.
        assert!(eap_identity(&[2, 1, 0]).is_none());
        assert!(eap_identity(&[2, 1, 0, 5, 1]).is_none());
        assert!(eap_identity(&[2, 1, 0, 7, 1, 0xff, 0xfe]).is_none());
        assert!(eap_identity(&[2, 1, 0, 6, 1, b' ']).is_none());
    }

    // --- session map lifecycle -------------------------------------------------

    #[test]
    fn reset_session_advances_generation_to_cancel_inflight_exchange() {
        let c = [0x02, 0xaa, 0xbb, 0x00, 0x00, 0x7f];
        let g0 = generation_of(c);
        reset_session(&c);
        assert_eq!(generation_of(c), g0.wrapping_add(1));
        reset_session(&c);
        assert_eq!(generation_of(c), g0.wrapping_add(2));
    }

    #[test]
    fn reset_session_prunes_stale_generation_entries() {
        let gens = generations();
        for i in 0..MAX_EAP_GENERATIONS {
            let mut c = [0xfe, 0xee, 0, 0, 0, 0];
            c[4] = (i >> 8) as u8;
            c[5] = i as u8;
            gens.insert(c, (1, 0));
        }
        let c = [0x02, 0xaa, 0xbb, 0x00, 0x00, 0x7e];
        reset_session(&c);
        assert!(gens.get(&[0xfe, 0xee, 0, 0, 0, 0]).is_none(), "stale generations pruned");
        assert_eq!(generation_of(c), 1);
    }

    #[test]
    fn parse_eapol_any_reports_type_and_body() {
        // EAPOL-Start: type 1, empty body.
        let mut raw = eapol_data_frame(CLIENT, BSSID, &[], false);
        // overwrite EAPoL header: version 2, type 1, len 0
        let eapol_off = 24 + 8;
        raw[eapol_off] = 2;
        raw[eapol_off + 1] = 1;
        raw[eapol_off + 2] = 0;
        raw[eapol_off + 3] = 0;
        let (ta, ra, typ, body) = parse_eapol_from_80211_any(&raw).unwrap();
        assert_eq!((ta, ra, typ), (CLIENT, BSSID, 1));
        assert!(body.is_empty());
        // EAP packet: type 0, body = EAP bytes; the EAP-only wrapper accepts it.
        let eap = eap_identity_resp(1, "x");
        let raw = eapol_data_frame(CLIENT, BSSID, &eap, false);
        let (_, _, typ, body) = parse_eapol_from_80211_any(&raw).unwrap();
        assert_eq!(typ, 0);
        assert_eq!(body, eap);
        let (_, _, eap_only) = parse_eapol_from_80211(&raw).unwrap();
        assert_eq!(eap_only, eap);
        // Full-frame parser keeps the 4-byte EAPoL header (needed for EAPoL-Key).
        let (_, _, typ, full) = parse_eapol_frame_from_80211(&raw).unwrap();
        assert_eq!(typ, 0);
        assert_eq!(&full[..4], &[2, 0, 0, eap.len() as u8]);
        assert_eq!(&full[4..], eap);
    }

    #[test]
    fn parse_eapol_frame_keeps_key_header_for_m2() {
        let mut raw = eapol_data_frame(CLIENT, BSSID, &[], false);
        let off = 24 + 8;
        raw[off] = 2; // EAPoL version
        raw[off + 1] = 3; // EAPoL-Key
        raw[off + 2] = 0;
        raw[off + 3] = 95; // body len
        raw.extend_from_slice(&[0u8; 95]);
        let (ta, ra, typ, full) = parse_eapol_frame_from_80211(&raw).unwrap();
        assert_eq!((ta, ra, typ), (CLIENT, BSSID, 3));
        assert_eq!(full.len(), 99);
        assert_eq!(&full[..4], &[2, 3, 0, 95]);
    }

    #[test]
    fn parse_eapol_ht_order_variant() {
        let eap = eap_identity_resp(1, "htorder");
        // 802.11-2020 §9.2.4.1.10/§9.2.4.6: +HTC QoS Data adds a 4-octet HT
        // Control field after the 2-octet QoS Control field.
        let mut raw = eapol_data_frame(CLIENT, BSSID, &eap, true);
        raw[1] |= 0x80; // +HTC (Order) bit
        raw.splice(26..26, [0xde, 0xad, 0xbe, 0xef]);
        let (ta, _, body) = parse_eapol_from_80211(&raw).expect("parses with HT Control");
        assert_eq!(ta, CLIENT);
        assert_eq!(body, eap);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn radsec_profile_authenticates_with_server_cert_and_secret() {
        let _g = TEST_LOCK.lock().await;
        test_reset();
        let tmp = std::env::temp_dir().join(format!("radsec-eap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let pki = tmp.join("pki");
        std::fs::create_dir_all(&pki).unwrap();
        let ca_key = pki.join("ca.key");
        let ca_crt = pki.join("ca.crt");
        let key = pki.join("server.key");
        let csr = pki.join("server.csr");
        let crt = pki.join("server.crt");
        let ext = pki.join("ext.cnf");
        std::fs::write(&ext, "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();
        let s = |p: &std::path::Path| p.to_string_lossy().to_string();
        for cmd in [
            format!("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out {}", s(&ca_key)),
            format!("openssl req -x509 -new -key {} -subj /CN=test-ca -days 30 -out {} -addext basicConstraints=critical,CA:TRUE", s(&ca_key), s(&ca_crt)),
            format!("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out {}", s(&key)),
            format!("openssl req -new -key {} -subj /CN=localhost -out {}", s(&key), s(&csr)),
            format!("openssl x509 -req -in {} -CA {} -CAkey {} -set_serial 0x42 -days 30 -sha256 -extfile {} -out {}", s(&csr), s(&ca_crt), s(&ca_key), s(&ext), s(&crt)),
        ] {
            let mut it = cmd.split_whitespace();
            let prog = it.next().unwrap();
            let mut c = std::process::Command::new(prog);
            for a in it { c.arg(a); }
            assert!(c.status().unwrap().success(), "{cmd}");
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(
            crate::transport::ui_server_config(&crt, &key).unwrap(),
        );
        let secret = b"radsec-secret".to_vec();
        let mock_secret = secret.clone();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut hdr = [0u8; 4];
            tls.read_exact(&mut hdr).await.unwrap();
            let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
            let mut pkt = vec![0u8; len];
            pkt[..4].copy_from_slice(&hdr);
            tls.read_exact(&mut pkt[4..]).await.unwrap();
            let req = Packet::parse(&pkt).unwrap();
            assert!(verify_message_authenticator(&req, None, &mock_secret));
            let mut ch = Packet {
                code: ACCESS_CHALLENGE,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            ch.add(ATTR_EAP_MESSAGE, vec![1, 2, 0, 5, 1]);
            ch.add(ATTR_STATE, vec![1, 2, 3, 4]);
            set_message_authenticator(&mut ch, Some(&req.authenticator), &mock_secret);
            sign_response_authenticator(&mut ch, &req.authenticator, &mock_secret);
            tls.write_all(&ch.encode()).await.unwrap();
            tls.flush().await.unwrap();
        });
        let store = store();
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap2".into(), field: "keyed_bss".into() },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&BSSID)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({
                "ifaces": "default_radio0", "ifname": "w2v5",
                "ssid": "wavetail-eap", "encryption": "wpa2-enterprise", "key": "",
                "radius_server": addr.to_string(),
                "radius_secret": "radsec-secret",
                "radius_transport": "radsec",
                "radius_ca": ca_crt.to_string_lossy(),
            }),
            None,
        );
        init(EapRelayConfig {
            nas_identifier: "test-nas".into(),
            timeout: Duration::from_secs(2),
        });
        let out = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter")).await;
        srv.await.unwrap();
        assert_eq!(out.len(), 1, "RadSec challenge relayed");
        test_reset();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parse_radius_server_uses_standard_or_explicit_ports() {
        let (auth, acct, radsec, _) = parse_radius_server("10.0.0.44", None, "udp").unwrap();
        assert_eq!(auth, "10.0.0.44:1812".parse::<SocketAddr>().unwrap());
        assert_eq!(acct, "10.0.0.44:1813".parse::<SocketAddr>().unwrap());
        assert!(!radsec);
        let (auth, acct, radsec, _) = parse_radius_server("127.0.0.1:18120", None, "udp").unwrap();
        assert_eq!(auth.port(), 18120);
        assert_eq!(acct.port(), 18121);
        assert!(!radsec);
        let (auth, acct, radsec, _) = parse_radius_server("udp://127.0.0.1:18120", None, "udp").unwrap();
        assert_eq!(auth.port(), 18120);
        assert_eq!(acct.port(), 18121);
        assert!(!radsec);
        let (auth, acct, radsec, _) = parse_radius_server("[::1]:1812", None, "udp").unwrap();
        assert!(auth.is_ipv6());
        assert_eq!(auth.port(), 1812);
        assert_eq!(acct.port(), 1813);
        assert!(!radsec);
        let (auth, acct, radsec, name) = parse_radius_server("localhost", None, "radsec").unwrap();
        assert!(radsec);
        assert_eq!(auth.port(), 2083);
        assert_eq!(acct, auth);
        assert_eq!(name, "localhost");
        assert!(parse_radius_server("", None, "udp").is_err());
    }

    #[tokio::test]
    async fn profile_radius_server_and_secret_select_upstream() {
        let _g = TEST_LOCK.lock().await;
        test_reset();
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let secret = b"profile-secret".to_vec();
        let mock_secret = secret.clone();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            let req = Packet::parse(&buf[..n]).unwrap();
            assert!(verify_message_authenticator(&req, None, &mock_secret));
            let mut ch = Packet {
                code: ACCESS_CHALLENGE,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            ch.add(ATTR_EAP_MESSAGE, vec![1, 2, 0, 5, 1]);
            ch.add(ATTR_STATE, vec![1, 2, 3, 4]);
            set_message_authenticator(&mut ch, Some(&req.authenticator), &mock_secret);
            sign_response_authenticator(&mut ch, &req.authenticator, &mock_secret);
            srv.send_to(&ch.encode(), peer).unwrap();
        });
        let store = store();
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "keyed_bss".into(),
            },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&BSSID)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({
                "ifaces": "default_radio0",
                "ifname": "w2v5",
                "ssid": "wavetail-eap",
                "encryption": "wpa2-enterprise",
                "key": "",
                "radius_server": addr.to_string(),
                "radius_secret": "profile-secret",
            }),
            None,
        );
        // A different fallback target proves the profile fields win.
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        test_set_target(dead, dead, b"wrong-fallback-secret");
        init(EapRelayConfig {
            nas_identifier: "test-nas".into(),
            timeout: Duration::from_millis(1000),
        });
        let out = submit(
            &store, "ap2", "w2v5", CLIENT, BSSID,
            eap_identity_resp(1, "walter"),
        ).await;
        h.join().unwrap();
        assert_eq!(out.len(), 1, "profile RADIUS server answered the EAP request");
        test_reset();
    }

    #[test]
    fn session_store_roundtrip() {
        let map = test_sessions();
        let st = vec![1, 2, 3];
        map.insert(
            CLIENT,
            Arc::new(EapSession {
                state: Some(st.clone()),
                last_request: vec![0xaa],
                user_name: "alice".into(),
                ssid: "s".into(),
                last_eap_hash: 0,
                last_eap_len: 0,
                expected_eap_id: None,
                bssid: BSSID,
                relay_controller: String::new(),
                relay_ap: String::new(),
                relay_iface: String::new(),
                last_eap_request: Vec::new(),
                retransmit_at_ms: 0,
                retransmit_period_ms: EAP_RETRANSMIT_INITIAL_MS,
                retransmit_count: 0,
                last_ms: crate::now_ms(),
            }),
        );
        let got = map.get(&CLIENT).unwrap().state.clone();
        assert_eq!(got, Some(st));
        map.remove(&CLIENT);
        assert!(map.get(&CLIENT).is_none());
    }

    // --- Access-Accept key capture through the relay path ----------------------

    fn access_accept_with_msk(id: u8, req_auth: &[u8; 16]) -> Packet {
        let mut resp = Packet {
            code: ACCESS_ACCEPT,
            id,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        resp.add(ATTR_USER_NAME, b"walter".to_vec());
        resp.add(ATTR_EAP_MESSAGE, vec![3, 1, 0, 4]); // EAP-Success (RFC 3579)
        let recv = vec![0x11u8; 32];
        let send = vec![0x22u8; 32];
        crate::radius::replace_mppe_keys(&mut resp, SECRET, req_auth, &recv, &send).unwrap();
        resp
    }

    /// Finish a server-side response exactly like `FreeRADIUS` would: Response
    /// Authenticator = HMAC-MD5(secret, response-with-request-auth), then the
    /// Message-Authenticator over the same.
    fn finalize_server_response(resp: &mut Packet, req_auth: &[u8; 16]) {
        set_message_authenticator(resp, Some(req_auth), SECRET);
        sign_response_authenticator(resp, req_auth, SECRET);
        // verify our own construction the way the relay will
        assert!(verify_response_authenticator(resp, req_auth, SECRET));
        assert!(verify_message_authenticator(resp, Some(req_auth), SECRET));
    }

    #[tokio::test]
    async fn upstream_timeout_keeps_session_and_client_can_retry() {
        // RADIUS upstream black-holed mid-conversation: the relay must NOT
        // tear down the EAP session (the client would loop forever
        // re-authenticating) and must not inject garbage. A client
        // retransmit later retries against a recovered upstream.
        let _g = TEST_LOCK.lock().await;
        let store = store();
        // Registry: ap2's BSS must be a known keyed BSS for the M1 path.
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "keyed_bss".into(),
            },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&BSSID)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "w2v5",
                               "ssid": "wavetail-eap", "encryption": "wpa2", "key": ""}),
            None,
        );
        // Round 1 succeeds against a mock: session created with State.
        let (mock, mock_addr) = spawn_mock_radius_rounds(1);
        let cfg = install_cfg(mock_addr);
        let out1 = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter")).await;
        assert_eq!(out1.len(), 1, "challenge relayed");
        {
            let map = test_sessions();
            let s = map.get(&CLIENT).expect("session after challenge");
            assert_eq!(s.user_name.as_ref(), "walter");
        }
        mock.join().unwrap();

        // Upstream goes dark: the client's answer times out, no frames
        // injected, and — critically — the session SURVIVES with its State.
        let (_dead, dead_addr) = spawn_silent_radius();
        test_set_target(dead_addr, dead_addr, SECRET);
        init(EapRelayConfig {
            nas_identifier: "test-nas".into(),
            timeout: Duration::from_millis(150),
        });
        let out2 = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_md5_resp()).await;
        assert!(out2.is_empty(), "no frames on upstream timeout: {out2:?}");
        {
            let map = test_sessions();
            let s = map.get(&CLIENT).expect("session must survive upstream timeout");
            assert_eq!(s.user_name.as_ref(), "walter", "identity retained");
            assert_eq!(s.state.as_deref(), Some(&[0xde, 0xad, 0xbe, 0xef][..]), "server State retained");
        }
        // Upstream comes back (fresh mock): the client's retransmitted
        // answer drives a full new conversation — the relay replays round 1
        // (fresh challenge), the client answers again, Accept follows.
        let (srv2, addr2) = spawn_mock_radius();
        test_set_target(addr2, addr2, SECRET);
        init(EapRelayConfig {
            nas_identifier: "test-nas".into(),
            timeout: Duration::from_millis(2000),
        });
        let replay = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_md5_resp()).await;
        assert_eq!(replay.len(), 1, "fresh challenge on retry");
        // A fresh (non-identical) answer avoids the relay's identical-EAP
        // replay path, so the mock sees a distinct round-2 request.
        let mut answer2 = eap_md5_resp();
        answer2[5] = 0x99;
        let out3 = submit(&store, "ap2", "w2v5", CLIENT, BSSID, answer2).await;
        eprintln!("DEBUG out3 frames: {} frames, first EAPoL type byte: {}",
                  out3.len(), out3.first().map_or(255, |f| f[33]));
        srv2.join().unwrap();
        assert_eq!(out3.len(), 2, "EAP-Success then M1 after recovery");
        assert!(store
            .get(
                &crate::StateKey::Pmk {
                    client: crate::splitmac::mac_str(&CLIENT),
                    pmkid: "wavetail-eap".into(),
                },
                crate::now_ms(),
            )
            .is_some(), "pmk captured on the retried exchange");
        let _ = cfg;
    }

    fn eap_md5_resp() -> Vec<u8> {
        vec![2, 2, 0, 10, 4, 16, 1, 2, 3, 4]
    }

    /// Binds a UDP socket and never answers: a black-holed upstream.
    fn spawn_silent_radius() -> (UdpSocket, SocketAddr) {
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        (srv, addr)
    }

    #[tokio::test]
    async fn respond_start_yields_identity_request() {
        let _g = TEST_LOCK.lock().await;
        test_reset();
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        install_cfg(srv.local_addr().unwrap());
        let raw = respond_start(&CLIENT, &BSSID).expect("configured relay answers Start");
        // FromDS data frame: addr1=client, addr2=BSSID, LLC/SNAP 888e, EAPoL.
        assert_eq!(&raw[4..10], &CLIENT);
        assert_eq!(&raw[10..16], &BSSID);
        assert_eq!(&raw[24..32], &[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        // EAPoL: version, type 0 (EAP), len=5, then EAP-Request/Identity
        assert_eq!(raw[32], 2);
        assert_eq!(raw[33], 0);
        assert_eq!(u16::from_be_bytes([raw[34], raw[35]]), 5);
        assert_eq!(raw[36], 1, "EAP-Request");
        assert_eq!(raw[37], test_sessions().get(&CLIENT).unwrap().expected_eap_id.unwrap());
        assert_eq!(&raw[38..41], &[0, 5, 1], "length 5, type Identity");
        test_reset();
    }

    #[test]
    fn accept_response_verifies_and_yields_keys() {
        let req_auth = [0x44u8; 16];
        let mut resp = access_accept_with_msk(9, &req_auth);
        finalize_server_response(&mut resp, &req_auth);
        let (r, s) = crate::radius::extract_msk(&resp, SECRET, &req_auth).unwrap().unwrap();
        assert_eq!(r, vec![0x11u8; 32]);
        assert_eq!(s, vec![0x22u8; 32]);
    }

    // --- upstream socket config swap -------------------------------------------

    #[tokio::test]
    async fn config_socket_reuse_and_rebuild() {
        let _g = TEST_LOCK.lock().await;
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let mktarget = |upstream| RadiusTarget {
            upstream,
            acct_upstream: upstream,
            secret: Arc::new(SECRET.to_vec()),
            radsec: false,
            tls_name: String::new(),
            tls: None,
        };
        let target = mktarget(addr);
        // Same target: one session socket per client, reused across calls.
        let a = {
            let g = session_socket_arc(&target, CLIENT).unwrap();
            g.local_addr().unwrap()
        };
        let b = {
            let g = session_socket_arc(&target, CLIENT).unwrap();
            g.local_addr().unwrap()
        };
        assert_eq!(a, b);
        // A second client gets its own socket (independent conversations).
        let b2 = {
            let g = session_socket_arc(&target, [0x02, 0, 0, 0, 0, 9]).unwrap();
            g.local_addr().unwrap()
        };
        assert_ne!(a, b2);
        // Different target: every cached socket is dropped and rebound.
        let srv2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target2 = mktarget(srv2.local_addr().unwrap());
        let c = {
            let g = session_socket_arc(&target2, CLIENT).unwrap();
            g.local_addr().unwrap()
        };
        assert_ne!(a, c);
        // ...and back again.
        let d = {
            let g = session_socket_arc(&target, CLIENT).unwrap();
            g.local_addr().unwrap()
        };
        assert_ne!(c, d);
    }

    // --- end-to-end relay conversation against a mock RADIUS server ------------

    /// Mock `FreeRADIUS`: EAP-Request/Identity Challenge, then an Access-Accept
    /// carrying an MSK. Asserts the relay's requests authenticate and carry
    /// the accumulated EAP conversation + State.
    pub(crate) fn spawn_mock_radius() -> (std::thread::JoinHandle<()>, SocketAddr) {
        spawn_mock_radius_rounds(2)
    }

    /// Mock `FreeRADIUS` answering `rounds` rounds of the scripted identity
    /// conversation. The socket is closed when the script ends so a caller
    /// that stops mid-conversation cannot hang on `join()`.
    fn spawn_mock_radius_rounds(rounds: usize) -> (std::thread::JoinHandle<()>, SocketAddr) {
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            // Round 1: Access-Request w/ EAP-Response/Identity -> Challenge
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            let req = Packet::parse(&buf[..n]).expect("relay req 1");
            assert_eq!(req.code, crate::radius::ACCESS_REQUEST);
            assert!(verify_message_authenticator(&req, None, SECRET));
            assert_eq!(req.get_string(ATTR_USER_NAME).unwrap(), "walter");
            let mut ch = Packet {
                code: ACCESS_CHALLENGE,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            ch.add(ATTR_EAP_MESSAGE, vec![1, 2, 0, 5, 1]); // EAP-Request/Identity
            ch.add(ATTR_STATE, vec![0xde, 0xad, 0xbe, 0xef]);
            set_message_authenticator(&mut ch, Some(&req.authenticator), SECRET);
            sign_response_authenticator(&mut ch, &req.authenticator, SECRET);
            srv.send_to(&ch.encode(), peer).unwrap();

            if rounds < 2 {
                return; // socket closed with the thread: recv never blocks
            }
            // Round 2: Access-Request echoes State -> Accept with MSK
            let (n2, peer2) = srv.recv_from(&mut buf).unwrap();
            let req2 = Packet::parse(&buf[..n2]).expect("relay req 2");
            eprintln!("DEBUG mock2 req2 state={:?} user={:?} id={}",
                      req2.get(ATTR_STATE), req2.get_string(ATTR_USER_NAME), req2.id);
            assert_eq!(req2.get(ATTR_STATE).unwrap(), &[0xde, 0xad, 0xbe, 0xef]);
            // FreeRADIUS matches the EAP session on User-Name as well as
            // State: the later EAP messages must carry the original identity.
            assert_eq!(req2.get_string(ATTR_USER_NAME).unwrap(), "walter");
            assert!(verify_message_authenticator(&req2, None, SECRET));
            let mut acc = access_accept_with_msk(req2.id, &req2.authenticator);
            set_message_authenticator(&mut acc, Some(&req2.authenticator), SECRET);
            sign_response_authenticator(&mut acc, &req2.authenticator, SECRET);
            srv.send_to(&acc.encode(), peer2).unwrap();
        });
        (h, addr)
    }

    fn install_cfg(upstream: SocketAddr) -> EapRelayConfig {
        install_cfg_timeout(upstream, Duration::from_millis(2000))
    }

    fn install_cfg_timeout(upstream: SocketAddr, timeout: Duration) -> EapRelayConfig {
        install_cfg_targets(upstream, upstream, timeout)
    }

    fn install_cfg_targets(
        upstream: SocketAddr,
        acct_upstream: SocketAddr,
        timeout: Duration,
    ) -> EapRelayConfig {
        let cfg = EapRelayConfig {
            nas_identifier: "test-nas".into(),
            timeout,
        };
        test_set_target(upstream, acct_upstream, SECRET);
        init(cfg.clone());
        cfg
    }

    #[tokio::test]
    async fn full_eap_conversation_captures_pmk_and_opens_m1_path() {
        let _g = TEST_LOCK.lock().await;
        let (srv, addr) = spawn_mock_radius();
        let cfg = install_cfg(addr);
        let store = store();
        // Registry: the BSS must be a known keyed BSS for the M1 path.
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "keyed_bss".into(),
            },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&BSSID)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "w2v5",
                               "ssid": "wavetail-eap", "encryption": "wpa2", "key": ""}),
            None,
        );

        // 1) Client identity response enters the relay
        let eap = eap_identity_resp(1, "walter");
        let out = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap.clone()).await;
        // Relay must forward the server's EAP-Request/Identity to the client
        assert_eq!(out.len(), 1, "challenge EAPoL injected");
        // Session recorded with the server State for round 2
        {
            let map = test_sessions();
            let s = map.get(&CLIENT).expect("session tracked");
            assert_eq!(s.state.as_deref(), Some(&[0xde, 0xad, 0xbe, 0xef][..]));
        }

        // 2) Client answers the challenge (EAP-Response/MD5) -> Access-Accept
        //    path: PMK captured, session closed, M1 queued for the keyed BSS.
        let md5_resp: Vec<u8> = vec![2, 2, 0, 10, 4, 16, 1, 2, 3, 4]; // EAP-Response/MD5
        let out2 = submit(&store, "ap2", "w2v5", CLIENT, BSSID, md5_resp).await;
        srv.join().unwrap();
        // Access-Accept carries EAP-Success: relay it before M1 so any EAP
        // method (TLS, PEAPv0/MSCHAPv2, TTLS/GTC/PAP) completes cleanly.
        assert_eq!(out2.len(), 2, "expected EAP-Success then M1");
        assert_eq!(&out2[0][24..32], &[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        assert_eq!(out2[0][32], 2); // EAPoL version
        assert_eq!(out2[0][33], 0); // EAPoL type EAP
        assert_eq!(out2[0][36], 3); // EAP Success
        assert_eq!(out2[1][33], 3); // EAPoL-Key M1 follows
        // PMK captured into state, keyed by (client, ssid)
        let pmk = store.get(
            &crate::StateKey::Pmk {
                client: crate::splitmac::mac_str(&CLIENT),
                pmkid: "wavetail-eap".into(),
            },
            crate::now_ms(),
        );
        let pmk = pmk.expect("pmk captured from Access-Accept");
        let pmk_hex = pmk.get("pmk").and_then(|v| v.as_str()).expect("pmk hex");
        assert_eq!(pmk_hex.len(), 64); // 32-byte MSK-derived PMK
        // Session closed on Accept
        assert!(test_sessions().get(&CLIENT).is_none());
        let _ = cfg;
    }

    #[tokio::test]
    async fn fused_owned_submit_completes_on_reactor_and_returns_frames() {
        let _g = TEST_LOCK.lock().await;
        let (srv, addr) = spawn_mock_radius();
        install_cfg(addr);
        let store = store();
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "keyed_bss".into(),
            },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&BSSID)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "w2v5",
                               "ssid": "wavetail-eap", "encryption": "wpa2", "key": ""}),
            None,
        );
        let out = submit_owned(
            store.clone(),
            "ap2",
            "w2v5",
            CLIENT,
            BSSID,
            eap_identity_resp(1, "walter"),
        )
        .await;
        assert_eq!(out.len(), 1, "challenge relayed from fused reactor");
        let out2 = submit_owned(
            store.clone(),
            "ap2",
            "w2v5",
            CLIENT,
            BSSID,
            vec![2, 2, 0, 10, 4, 16, 1, 2, 3, 4],
        )
        .await;
        srv.join().unwrap();
        assert_eq!(out2.len(), 2, "EAP-Success + M1 from fused reactor");
        assert_eq!(out2[1][33], 3, "M1 follows EAP-Success");
        let pmk = store
            .get(
                &crate::StateKey::Pmk {
                    client: crate::splitmac::mac_str(&CLIENT),
                    pmkid: "wavetail-eap".into(),
                },
                crate::now_ms(),
            )
            .expect("pmk captured from fused Access-Accept");
        assert_eq!(
            pmk.get("pmk").and_then(|v| v.as_str()).map(str::len),
            Some(64)
        );
    }

    #[tokio::test]
    async fn access_reject_relays_eap_failure() {
        let _g = TEST_LOCK.lock().await;
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            let req = Packet::parse(&buf[..n]).expect("relay req");
            let mut rej = Packet {
                code: ACCESS_REJECT,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            rej.add(ATTR_EAP_MESSAGE, vec![4, 1, 0, 4]); // EAP-Failure
            set_message_authenticator(&mut rej, Some(&req.authenticator), SECRET);
            sign_response_authenticator(&mut rej, &req.authenticator, SECRET);
            srv.send_to(&rej.encode(), peer).unwrap();
        });
        let cfg = install_cfg(addr);
        let store = store();
        let eap = eap_identity_resp(1, "walter");
        let out = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap).await;
        h.join().unwrap();
        assert_eq!(out.len(), 1, "Access-Reject must emit EAPoL EAP-Failure");
        assert_eq!(&out[0][24..32], &[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        assert_eq!(out[0][33], 0); // EAPoL type EAP
        assert_eq!(out[0][36], 4); // EAP-Failure
        let _ = cfg;
    }

    fn spawn_mock_radius_vlan(group: Option<&'static [u8]>) -> (std::thread::JoinHandle<()>, SocketAddr) {
        spawn_mock_radius_vlan_role(group, None)
    }

    fn spawn_mock_radius_vlan_role(group: Option<&'static [u8]>, filter_id: Option<&'static [u8]>) -> (std::thread::JoinHandle<()>, SocketAddr) {
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            let req = Packet::parse(&buf[..n]).expect("relay req 1");
            let mut ch = Packet {
                code: ACCESS_CHALLENGE,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            ch.add(ATTR_EAP_MESSAGE, vec![1, 2, 0, 5, 1]);
            ch.add(ATTR_STATE, vec![0xde, 0xad, 0xbe, 0xef]);
            set_message_authenticator(&mut ch, Some(&req.authenticator), SECRET);
            sign_response_authenticator(&mut ch, &req.authenticator, SECRET);
            srv.send_to(&ch.encode(), peer).unwrap();

            let (n2, peer2) = srv.recv_from(&mut buf).unwrap();
            let req2 = Packet::parse(&buf[..n2]).expect("relay req 2");
            let mut acc = access_accept_with_msk(req2.id, &req2.authenticator);
            if let Some(g) = group {
                acc.add(crate::radius::ATTR_TUNNEL_TYPE, vec![0, 0, 0, 13]);
                acc.add(crate::radius::ATTR_TUNNEL_MEDIUM_TYPE, vec![0, 0, 0, 6]);
                acc.add(crate::radius::ATTR_TUNNEL_PRIVATE_GROUP_ID, g.to_vec());
            }
            if let Some(f) = filter_id {
                acc.add(crate::radius::ATTR_FILTER_ID, f.to_vec());
            }
            set_message_authenticator(&mut acc, Some(&req2.authenticator), SECRET);
            sign_response_authenticator(&mut acc, &req2.authenticator, SECRET);
            srv.send_to(&acc.encode(), peer2).unwrap();
        });
        (h, addr)
    }

    fn seed_keyed_profile(store: &Arc<crate::StateStore>, dynamic: bool, allowed: &[u16]) {
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "keyed_bss".into(),
            },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&BSSID)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({
                "ifaces": "default_radio0", "ifname": "w2v5",
                "ssid": "wavetail-eap", "encryption": "wpa2-enterprise", "key": "",
                "vlan": 102, "dynamic_vlan": dynamic, "dynamic_vlans": allowed,
            }),
            None,
        );
    }

    #[tokio::test]
    async fn dynamic_vlan_accept_assigns_vlan_and_invalid_rejects_with_eap_failure() {
        let _g = TEST_LOCK.lock().await;
        let md5_resp: Vec<u8> = vec![2, 2, 0, 10, 4, 16, 1, 2, 3, 4];

        // Valid allowlisted VLAN is recorded before M1/accounting.
        let (srv, addr) = spawn_mock_radius_vlan(Some(b"100"));
        install_cfg(addr);
        let store1 = store();
        seed_keyed_profile(&store1, true, &[100, 102]);
        let out = submit(&store1, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter")).await;
        assert_eq!(out.len(), 1);
        let out2 = submit(&store1, "ap2", "w2v5", CLIENT, BSSID, md5_resp.clone()).await;
        srv.join().unwrap();
        assert_eq!(out2.len(), 2, "EAP-Success + M1");
        assert_eq!(out2[1][33], 3, "M1 follows EAP-Success");
        assert_eq!(
            crate::users::radius_vlan_for(&store1, &crate::splitmac::mac_str(&CLIENT), crate::now_ms()),
            Some(100)
        );
        assert_eq!(
            store1.get(
                &crate::StateKey::UserField {
                    client: crate::splitmac::mac_str(&CLIENT),
                    field: "vlan".into(),
                },
                crate::now_ms(),
            ),
            Some(serde_json::json!(100))
        );

        // Undeclared VLAN fails closed: no manufactured EAP packet, no M1,
        // no PMK/VLAN state.
        let (srv, addr) = spawn_mock_radius_vlan(Some(b"101"));
        install_cfg(addr);
        let store2 = store();
        seed_keyed_profile(&store2, true, &[100, 102]);
        let _ = submit(&store2, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter")).await;
        let out2 = submit(&store2, "ap2", "w2v5", CLIENT, BSSID, md5_resp).await;
        srv.join().unwrap();
        assert!(out2.is_empty(), "no manufactured EAP-Failure or M1");
        assert!(test_sessions().get(&CLIENT).is_none());
        assert!(store2
            .get(
                &crate::StateKey::Pmk {
                    client: crate::splitmac::mac_str(&CLIENT),
                    pmkid: "wavetail-eap".into(),
                },
                crate::now_ms(),
            )
            .is_none());
        assert_eq!(
            crate::users::radius_vlan_for(&store2, &crate::splitmac::mac_str(&CLIENT), crate::now_ms()),
            None
        );
    }

    #[tokio::test]
    async fn role_filter_id_sets_role_and_vlan_override() {
        let _g = TEST_LOCK.lock().await;
        let md5_resp: Vec<u8> = vec![2, 2, 0, 10, 4, 16, 1, 2, 3, 4];
        let (srv, addr) = spawn_mock_radius_vlan_role(None, Some(b"managed"));
        install_cfg(addr);
        let store1 = store();
        seed_keyed_profile(&store1, true, &[100, 102, 105]);
        let role = crate::fleet::ClientRoleConfig {
            base_acl: "outbound-only".into(),
            vlan: Some(105),
            rules: vec![],
        };
        store1.set_local(
            crate::StateKey::UserField { client: "client-role:managed".into(), field: "config".into() },
            serde_json::to_value(&role).unwrap(),
            None,
        );
        let out = submit(&store1, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter")).await;
        assert_eq!(out.len(), 1);
        let out2 = submit(&store1, "ap2", "w2v5", CLIENT, BSSID, md5_resp).await;
        srv.join().unwrap();
        assert_eq!(out2.len(), 2, "EAP-Success + M1");
        let mac = crate::splitmac::mac_str(&CLIENT);
        assert_eq!(crate::users::client_role_for(&store1, &mac, crate::now_ms()).as_deref(), Some("managed"));
        assert_eq!(crate::users::radius_vlan_for(&store1, &mac, crate::now_ms()), Some(105));
    }

    // --- reauthentication storm: 1024 concurrent TTLS/PAP conversations ----

    /// Concurrent mock RADIUS: one socket, `readers` threads draining it in
    /// parallel, answering `sessions` conversations of `rounds_per_session`
    /// rounds each, arriving interleaved. Conversations are demultiplexed by
    /// the State attribute (tag) the relay echoes back on every round after
    /// the first — the relay allocates a fresh RADIUS id per exchange and
    /// (with per-session sockets) a fresh source port per conversation, so
    /// neither id nor port identifies a session. `delay_us` models real
    /// upstream latency; the reader pool keeps mock throughput above the
    /// storm's request rate so the test measures the relay, not the mock.
    struct MockRadiusState {
        rounds: std::collections::HashMap<[u8; 4], usize>,
        next_tag: u32,
        done: usize,
        open: usize,
        peak_open: usize,
    }

    fn mock_process_datagram(
        data: &[u8],
        state: &std::sync::Mutex<MockRadiusState>,
        done_count: &std::sync::atomic::AtomicUsize,
        peak_open: &std::sync::atomic::AtomicUsize,
        rounds_per_session: usize,
    ) -> Option<(Vec<u8>, bool)> {
        use std::sync::atomic::Ordering;
        let req = Packet::parse(data).ok()?;
        if req.code != crate::radius::ACCESS_REQUEST {
            if req.code == 4 {
                let mut acc = Packet {
                    code: 5, // Accounting-Response
                    id: req.id,
                    authenticator: [0; 16],
                    attrs: Vec::new(),
                };
                sign_response_authenticator(&mut acc, &req.authenticator, SECRET);
                return Some((acc.encode(), false));
            }
            return None;
        }
        let is_first_round = req.get(ATTR_STATE).is_none();
        let tag: [u8; 4];
        let round;
        let finished;
        {
            let mut st = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            tag = if let Some(s) = req.get(ATTR_STATE) { s.try_into().unwrap() } else {
                let t = st.next_tag.to_be_bytes();
                st.next_tag += 1;
                st.open += 1;
                if st.open > st.peak_open {
                    st.peak_open = st.open;
                    peak_open.store(st.peak_open, Ordering::Relaxed);
                }
                t
            };
            if is_first_round && (!verify_message_authenticator(&req, None, SECRET) || req.get_string(ATTR_USER_NAME).as_deref() != Some("walter")) {
                return None;
            }
            let r = st.rounds.entry(tag).or_insert(0);
            *r += 1;
            round = *r;
            finished = round >= rounds_per_session;
        }
        if finished {
            let mut acc = access_accept_with_msk(req.id, &req.authenticator);
            set_message_authenticator(&mut acc, Some(&req.authenticator), SECRET);
            sign_response_authenticator(&mut acc, &req.authenticator, SECRET);
            let bytes = acc.encode();
            let mut st = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            st.rounds.remove(&tag);
            st.done += 1;
            st.open = st.open.saturating_sub(1);
            done_count.store(st.done, Ordering::Relaxed);
            Some((bytes, true))
        } else {
            let mut ch = Packet {
                code: ACCESS_CHALLENGE,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            ch.add(ATTR_EAP_MESSAGE, vec![1, (round + 1) as u8, 0, 5, 1]);
            ch.add(ATTR_STATE, tag.to_vec());
            set_message_authenticator(&mut ch, Some(&req.authenticator), SECRET);
            sign_response_authenticator(&mut ch, &req.authenticator, SECRET);
            Some((ch.encode(), true))
        }
    }

    fn mock_sockaddr_in(peer: SocketAddr) -> Option<libc::sockaddr_in> {
        match peer.ip() {
            std::net::IpAddr::V4(ip) => Some(libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: peer.port().to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip.octets()) },
                sin_zero: [0; 8],
            }),
            std::net::IpAddr::V6(_) => None,
        }
    }

    fn mock_send_batches(
        sockets: &[std::net::UdpSocket],
        out: Vec<Vec<(Vec<u8>, SocketAddr)>>,
    ) {
        use std::os::fd::AsRawFd;
        for (idx, items) in out.into_iter().enumerate() {
            if items.is_empty() {
                continue;
            }
            let mut addrs: Vec<libc::sockaddr_in> = Vec::with_capacity(items.len());
            let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(items.len());
            let mut all_v4 = true;
            for (data, peer) in &items {
                let Some(sa) = mock_sockaddr_in(*peer) else {
                    all_v4 = false;
                    break;
                };
                addrs.push(sa);
                iovecs.push(libc::iovec {
                    iov_base: data.as_ptr() as *mut libc::c_void,
                    iov_len: data.len(),
                });
            }
            if !all_v4 {
                for (data, peer) in &items {
                    let _ = sockets[idx].send_to(data, peer);
                }
                continue;
            }
            let count = items.len();
            let mut msgs: Vec<libc::mmsghdr> = (0..count)
                .map(|_| unsafe { std::mem::zeroed() })
                .collect();
            for i in 0..count {
                msgs[i].msg_hdr.msg_name =
                    (&raw mut addrs[i]).cast::<libc::c_void>();
                msgs[i].msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                msgs[i].msg_hdr.msg_iov = &mut iovecs[i];
                msgs[i].msg_hdr.msg_iovlen = 1;
            }
            let sent = unsafe {
                libc::sendmmsg(
                    sockets[idx].as_raw_fd(),
                    msgs.as_mut_ptr(),
                    count as libc::c_uint,
                    0,
                )
            };
            let start = if sent < 0 { 0 } else { sent as usize };
            for item in items.iter().take(count).skip(start) {
                let _ = sockets[idx].send_to(&item.0, item.1);
            }
        }
    }

    fn mock_radius_worker(
        sockets: impl AsRef<[std::net::UdpSocket]>,
        state: impl std::borrow::Borrow<std::sync::Arc<std::sync::Mutex<MockRadiusState>>>,
        done_count: impl std::borrow::Borrow<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
        peak_open: impl std::borrow::Borrow<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
        stop: impl std::borrow::Borrow<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        rounds_per_session: usize,
        delay_us: u64,
        others: Vec<std::thread::JoinHandle<()>>,
    ) {
        let sockets = sockets.as_ref();
        let state = state.borrow();
        let done_count = done_count.borrow();
        let peak_open = peak_open.borrow();
        let stop = stop.borrow();
        use std::cmp::Reverse;
        use std::collections::{BinaryHeap, VecDeque};
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering;
        use std::time::{Duration, Instant};
        #[cfg(test)]
        let mock_cpu0 = thread_cpu_ns();
        for sock in sockets {
            sock.set_nonblocking(true).expect("mock socket nonblocking");
        }
        let mut pfds: Vec<libc::pollfd> = sockets
            .iter()
            .map(|sock| libc::pollfd {
                fd: sock.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        const RB: usize = 64;
        let mut recv_bufs: Vec<[u8; 4096]> = vec![[0u8; 4096]; RB];
        let mut recv_names: Vec<libc::sockaddr_storage> =
            (0..RB).map(|_| unsafe { std::mem::zeroed() }).collect();
        let mut recv_iovecs: Vec<libc::iovec> = recv_bufs
            .iter_mut()
            .map(|b| libc::iovec {
                iov_base: b.as_mut_ptr().cast::<libc::c_void>(),
                iov_len: b.len(),
            })
            .collect();
        let mut recv_msgs: Vec<libc::mmsghdr> = (0..RB)
            .map(|_| unsafe { std::mem::zeroed() })
            .collect();
        for i in 0..RB {
            recv_msgs[i].msg_hdr.msg_name =
                (&raw mut recv_names[i]).cast::<libc::c_void>();
            recv_msgs[i].msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            recv_msgs[i].msg_hdr.msg_iov = &mut recv_iovecs[i];
            recv_msgs[i].msg_hdr.msg_iovlen = 1;
        }
        let mut pending: VecDeque<(usize, Vec<u8>, SocketAddr)> = VecDeque::new();
        // (ready_at, seq, sock_idx, response, peer) for simulated latency.
        type DelayedRadiusResponse = (std::time::Instant, u64, usize, Vec<u8>, SocketAddr);
        let mut delayed: BinaryHeap<Reverse<DelayedRadiusResponse>> =
            BinaryHeap::new();
        let mut seq = 0u64;
        let delay = Duration::from_micros(delay_us);
        while !stop.load(Ordering::Relaxed) {
            let timeout_ms = if pending.is_empty() {
                match delayed.peek() {
                    Some(Reverse((ready_at, _, _, _, _))) => {
                        let remaining = ready_at.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            0
                        } else {
                            ((remaining.as_micros() + 999) / 1000).min(100) as i32
                        }
                    }
                    None => 100,
                }
            } else {
                0
            };
            for pfd in &mut pfds {
                pfd.revents = 0;
            }
            let ready = unsafe {
                libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms)
            };
            if ready > 0 {
                #[cfg(test)]
                let drain_t0 = Instant::now();
                for (idx, pfd) in pfds.iter().enumerate() {
                    if pfd.revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) == 0 {
                        continue;
                    }
                    let fd = sockets[idx].as_raw_fd();
                    loop {
                        for m in &mut recv_msgs {
                            m.msg_len = 0;
                            m.msg_hdr.msg_namelen =
                                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                        }
                        let r = unsafe {
                            libc::recvmmsg(
                                fd,
                                recv_msgs.as_mut_ptr(),
                                RB as libc::c_uint,
                                libc::MSG_DONTWAIT,
                                std::ptr::null_mut(),
                            )
                        };
                        if r <= 0 {
                            break;
                        }
                        for i in 0..r as usize {
                            let len = recv_msgs[i].msg_len as usize;
                            let sin: libc::sockaddr_in = unsafe {
                                std::ptr::read(
                                    (&raw const recv_names[i]).cast::<libc::sockaddr_in>(),
                                )
                            };
                            let peer = SocketAddr::new(
                                std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                                    sin.sin_addr.s_addr.to_ne_bytes(),
                                )),
                                u16::from_be(sin.sin_port),
                            );
                            pending.push_back((idx, recv_bufs[i][..len].to_vec(), peer));
                        }
                        if (r as usize) < RB {
                            break;
                        }
                    }
                }
                #[cfg(test)]
                MOCK_DRAIN_NS.fetch_add(drain_t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
            }
            if !pending.is_empty() {
                let mut out: Vec<Vec<(Vec<u8>, SocketAddr)>> =
                    (0..sockets.len()).map(|_| Vec::new()).collect();
                while let Some((idx, data, peer)) = pending.pop_front() {
                    #[cfg(test)]
                    let proc_t0 = Instant::now();
                    let processed = mock_process_datagram(
                        &data, state, done_count, peak_open, rounds_per_session,
                    );
                    #[cfg(test)]
                    {
                        MOCK_PROCESS_NS.fetch_add(proc_t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                        MOCK_PACKETS.fetch_add(1, Ordering::Relaxed);
                    }
                    if let Some((resp, delayed_reply)) = processed {
                        if delayed_reply && delay_us > 0 {
                            seq += 1;
                            delayed.push(Reverse((Instant::now() + delay, seq, idx, resp, peer)));
                        } else {
                            out[idx].push((resp, peer));
                        }
                    }
                }
                #[cfg(test)]
                let send_t0 = Instant::now();
                mock_send_batches(sockets, out);
                #[cfg(test)]
                MOCK_SEND_NS.fetch_add(send_t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                continue;
            }
            if let Some(Reverse((ready_at, _, _, _, _))) = delayed.peek() {
                if *ready_at <= Instant::now() {
                    let now = Instant::now();
                    let mut out: Vec<Vec<(Vec<u8>, SocketAddr)>> =
                        (0..sockets.len()).map(|_| Vec::new()).collect();
                    while let Some(Reverse((ready_at, _, _, _, _))) = delayed.peek() {
                        if *ready_at > now {
                            break;
                        }
                        let Reverse((_, _, idx, resp, peer)) = delayed.pop().unwrap();
                        out[idx].push((resp, peer));
                    }
                    #[cfg(test)]
                    let send_t0 = Instant::now();
                    mock_send_batches(sockets, out);
                    #[cfg(test)]
                    MOCK_SEND_NS.fetch_add(send_t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                    continue;
                }
            }
        }
        #[cfg(test)]
        MOCK_THREAD_CPU_NS.fetch_add(
            thread_cpu_ns().saturating_sub(mock_cpu0),
            Ordering::Relaxed,
        );
        for j in others {
            let _ = j.join();
        }
    }

    pub(crate) fn prewarm_session_sockets(count: usize) {
        let target = TEST_TARGET
            .lock()
            .unwrap()
            .clone()
            .expect("test target configured");
        for _ in 0..count {
            let sock = new_session_socket(&target).expect("prewarm socket");
            session_sock_pool().lock().unwrap().push((target.upstream, sock));
        }
    }

    fn bind_mock_radius_socket(addr: SocketAddr) -> std::net::UdpSocket {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .expect("mock radius socket");
        // SO_REUSEPORT: each bounded mock worker owns its own socket on the
        // same address. Separate sockets avoid sharing one file description
        // across epoll instances, and the kernel spreads client conversations
        // across workers by 4-tuple.
        let one: libc::c_int = 1;
        let rc = unsafe {
            use std::os::fd::AsRawFd;
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                (&raw const one).cast::<libc::c_void>(),
                std::mem::size_of_val(&one) as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "mock radius SO_REUSEPORT failed");
        let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
        let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
        sock.bind(&addr.into()).expect("mock radius bind");
        sock.set_nonblocking(true).expect("mock radius nonblocking");
        sock.into()
    }

    pub(crate) fn spawn_concurrent_radius(
        sessions: usize,
        rounds_per_session: usize,
        delay_us: u64,
    ) -> (std::thread::JoinHandle<()>, SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        use std::sync::{Arc as StdArc, Mutex as StdMutex};

        // Bounded worker pool (<4): 3 mock RADIUS workers, never one OS
        // thread per conversation. Multiple SO_REUSEPORT sockets multiply the
        // kernel receive-buffer budget so a client burst is not dropped
        // before the workers drain it.
        const WORKERS: usize = 3;
        const PACKETS_PER_SOCKET: usize = 128;
        const MAX_SOCKETS: usize = 256;
        let socket_count = sessions.max(1).div_ceil(PACKETS_PER_SOCKET)
            .clamp(WORKERS, MAX_SOCKETS);
        let probe = bind_mock_radius_socket("127.0.0.1:0".parse().unwrap());
        let addr = probe.local_addr().unwrap();
        let state = StdArc::new(StdMutex::new(MockRadiusState {
            rounds: std::collections::HashMap::new(),
            next_tag: 0,
            done: 0,
            open: 0,
            peak_open: 0,
        }));
        let done_count = StdArc::new(AtomicUsize::new(0));
        let peak_open = StdArc::new(AtomicUsize::new(0));
        let peak_open_ret = peak_open.clone();
        let stop = StdArc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let mut socks = vec![probe];
        for _ in 1..socket_count {
            socks.push(bind_mock_radius_socket(addr));
        }
        let mut per_worker: Vec<Vec<std::net::UdpSocket>> =
            (0..WORKERS).map(|_| Vec::new()).collect();
        for (idx, sock) in socks.into_iter().enumerate() {
            per_worker[idx % WORKERS].push(sock);
        }
        let mut iter = per_worker.into_iter();
        let sock0 = iter.next().expect("mock sockets 0");
        let mut others = Vec::new();
        for (idx, sock_set) in iter.enumerate() {
            let idx = idx + 1;
            let state = state.clone();
            let done_count = done_count.clone();
            let peak_open = peak_open.clone();
            let stop = stop.clone();
            others.push(
                std::thread::Builder::new()
                    .name(format!("mock-radius-{idx}"))
                    .spawn(move || {
                        mock_radius_worker(
                            sock_set, state, done_count, peak_open, stop,
                            rounds_per_session, delay_us, Vec::new(),
                        );
                    })
                    .expect("spawn mock-radius worker"),
            );
        }
        let h = std::thread::Builder::new()
            .name("mock-radius-0".into())
            .spawn(move || {
                mock_radius_worker(
                    sock0, state, done_count, peak_open, stop,
                    rounds_per_session, delay_us, others,
                );
            })
            .expect("spawn mock-radius worker");
        (h, addr, peak_open_ret, stop_flag)
    }

    /// Storm driver: `clients` concurrent async tasks, each running a full
    /// `rounds`-round TTLS/PAP-style conversation for a distinct client MAC.
    /// Every conversation must complete with the correct frames and a
    /// captured PMK; returns (wall time, per-client errors).
    async fn drive_reauth_storm(
        store: std::sync::Arc<crate::StateStore>,
        clients: usize,
        rounds: usize,
        mac_tag: u8,
    ) -> (std::time::Duration, Vec<String>) {
        // Registry: the BSS must be a known keyed BSS for the M1 path
        // (same setup as full_eap_conversation_captures_pmk_and_opens_m1_path).
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "keyed_bss".into(),
            },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&BSSID)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "w2v5",
                               "ssid": "wavetail-eap", "encryption": "wpa2", "key": ""}),
            None,
        );
        // Fresh session/relay state: the client-MAC space is shared between
        // the storm tests (statics), and a timed-out conversation from a
        // previous test would corrupt this one's round counting.
        test_sessions().clear();
        session_socks().clear();
        let mut handles = Vec::with_capacity(clients);
        let start = std::time::Instant::now();
        // Distinct MAC prefix per test (passed via the caller's client base)
        // so concurrent-looking state never collides even if a test fails.
        for i in 0..clients {
            let store = store.clone();
            let client: [u8; 6] = [0x02, mac_tag, 0xbb, 0x00, (i >> 8) as u8, (i & 0xff) as u8];
            handles.push(tokio::spawn(async move {
                let out = submit(&store, "ap2", "w2v5", client, BSSID, eap_identity_resp(1, "walter")).await;
                if out.len() != 1 {
                    return Err(format!("client {} round 1: got {} frames", i, out.len()));
                }
                for r in 2..rounds {
                    let mut eap = eap_md5_resp();
                    eap[1] = r as u8;
                    let out = submit(&store, "ap2", "w2v5", client, BSSID, eap).await;
                    if out.len() != 1 {
                        return Err(format!("client {} round {}: got {} frames", i, r, out.len()));
                    }
                }
                let mut eap = eap_md5_resp();
                eap[1] = rounds as u8;
                let out = submit(&store, "ap2", "w2v5", client, BSSID, eap).await;
                if out.len() != 2 {
                    return Err(format!("client {} final: got {} frames", i, out.len()));
                }
                let key = crate::StateKey::Pmk {
                    client: crate::splitmac::mac_str(&client),
                    pmkid: "wavetail-eap".into(),
                };
                if store.get(&key, crate::now_ms()).is_none() {
                    return Err(format!("client {i}: pmk not captured"));
                }
                Ok(())
            }));
        }
        let mut failures = Vec::new();
        for h in handles {
            if let Err(e) = h.await.unwrap() {
                failures.push(e);
            }
        }
        (start.elapsed(), failures)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reactor_worker_budget_sizes_slot_pool() {
        let _g = TEST_LOCK.lock().await;
        test_reset();
        const WORKERS: usize = 5;
        REACTOR_WORKER_COUNT.store(WORKERS, std::sync::atomic::Ordering::Relaxed);
        reset_slot_pool();
        {
            let pools = slot_pool().lock().unwrap();
            assert_eq!(pools.len(), WORKERS * REACTOR_SOCKETS_PER_WORKER);
        }
        let client = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let (sock, id) = alloc_reactor_slot(client).expect("slot");
        assert!(sock < WORKERS * REACTOR_SOCKETS_PER_WORKER);
        release_reactor_slot(sock, id);
        test_reset();
    }

    /// Reauthentication storm, sustained: 256 concurrent clients, each a
    /// 6-round TTLS/PAP conversation (identity + 4 inner rounds + final
    /// auth). Validates per-session correctness, PMK capture, and M1
    /// emission under full concurrency — every conversation gets its own
    /// upstream socket and the mock demuxes by State.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn reauth_storm_256_clients_6_rounds() {
        const CLIENTS: usize = 256;
        const ROUNDS: usize = 6;

        let _g = TEST_LOCK.lock().await;
        let store = store();
        let (mock, mock_addr, _peak, stop) = spawn_concurrent_radius(CLIENTS, ROUNDS, 0);
        // Exchange timeout is a hang guard, not a latency assertion: under a
        // full parallel test run (other suites compete for the blocking
        // pool) 5 s proved too tight on the shared dev box.
        install_cfg_timeout(mock_addr, Duration::from_secs(30));

        let (elapsed, failures) = drive_reauth_storm(store.clone(), CLIENTS, ROUNDS, 0x01).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        mock.join().unwrap();

        assert!(failures.is_empty(), "conversation errors: {failures:#?}");
        // Sanity bound, not the throughput contract: per-session sockets make
        // these conversations independent; a hang or cross-session State
        // corruption shows up here. Load-dependent wall clock: reported by
        // the 1024-client variant below, bounded loosely here only to catch
        // actual hangs.
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "256-client storm took {elapsed:?}; expected linear behavior, possible hang"
        );
    }

    /// The full reauthentication storm: 1024 concurrent clients, 6 round
    /// trips each, against an upstream with 500 µs simulated latency — all
    /// inside one second, every PMK captured.
    ///
    /// Passes with per-session upstream sockets (conversations are
    /// independent; no shared socket mutex, no global id ceiling). The old
    /// single-global-socket design failed this structurally: every exchange
    /// serialized behind one mutex, putting the wall-clock floor at
    /// 1024 × 6 × 500 µs ≈ 3.07 s — asserted against here, plus the
    /// structural proof: the mock observes conversations *open at the same
    /// time*, which strict serialization makes impossible.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn reauth_storm_1024_clients_6_rounds() {
        const CLIENTS: usize = 1024;
        const ROUNDS: usize = 6;
        const DELAY_US: u64 = 500;

        let _g = TEST_LOCK.lock().await;
        let store = store();
        let (mock, mock_addr, peak_open, stop) = spawn_concurrent_radius(CLIENTS, ROUNDS, DELAY_US);
        // Exchange timeout is a hang guard, not a latency assertion: on the
        // shared dev box (parallel builds at load 20+) 10 s proved too tight.
        install_cfg_timeout(mock_addr, Duration::from_secs(30));

        let (elapsed, failures) = drive_reauth_storm(store.clone(), CLIENTS, ROUNDS, 0x02).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        mock.join().unwrap();

        assert!(failures.is_empty(), "conversation errors: {failures:#?}");
        // Structural: with 1024 conversations × 500 µs of upstream work each,
        // the old single-socket design (strict hand-off serialization) would
        // have had at most ONE conversation open at the mock at any instant.
        // Overlap proves exchanges now run concurrently.
        assert!(
            peak_open.load(std::sync::atomic::Ordering::Relaxed) > 1,
            "conversations never overlapped at the mock — exchanges are serializing"
        );
        // Production (release) target: 1024 x 6 round trips inside 1 s.
        // Debug builds pay ~20x unoptimized crypto cost in the relay/mock;
        // keep a tight-but-non-flaky bound there.
        let limit = if cfg!(debug_assertions) {
            std::time::Duration::from_secs(2)
        } else {
            std::time::Duration::from_secs(1)
        };
        assert!(
            elapsed < limit,
            "1024-client storm took {elapsed:?}; target is < 1 s for 1024 x 6 round trips"
        );
    }


    #[tokio::test]
    async fn accounting_start_retry_reuses_session_id_and_updates_delay() {
        let _g = TEST_LOCK.lock().await;
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let acct_addr = srv.local_addr().unwrap();
        let packets = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let packets_srv = packets.clone();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            for i in 0..2 {
                let (n, peer) = srv.recv_from(&mut buf).unwrap();
                let req = Packet::parse(&buf[..n]).unwrap();
                assert_eq!(req.code, ACCOUNTING_REQUEST);
                assert!(crate::radius::verify_request_authenticator(&req, SECRET));
                packets_srv.lock().unwrap().push(buf[..n].to_vec());
                if i == 1 {
                    let mut resp = Packet {
                        code: ACCOUNTING_RESPONSE,
                        id: req.id,
                        authenticator: [0; 16],
                        attrs: Vec::new(),
                    };
                    sign_response_authenticator(&mut resp, &req.authenticator, SECRET);
                    let _ = srv.send_to(&resp.encode(), peer);
                }
            }
        });
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let cfg = install_cfg_targets(dead, acct_addr, Duration::from_millis(100));
        let _ = cfg;
        let store = store();
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap2".into(), field: "keyed_bss".into() },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&BSSID)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap2".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "w2v5",
                               "ssid": "wavetail-eap", "encryption": "wpa2", "key": ""}),
            None,
        );
        let now = crate::now_ms();
        let mac = crate::splitmac::mac_str(&CLIENT);
        store.set_local(
            crate::StateKey::UserField { client: mac.clone(), field: "tk".into() },
            serde_json::json!({"kck_verified": true, "aa": crate::splitmac::mac_str(&BSSID), "at_ms": now}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: mac.clone(), field: "last_seen".into() },
            serde_json::json!(now),
            Some(now + 3_600_000),
        );
        assert_eq!(accounting_tick(&store, now).await, 0, "first Start times out");
        let pending = store.get(
            &crate::StateKey::UserField { client: mac.clone(), field: "acct".into() },
            now + 1,
        ).expect("pending acct record");
        assert_eq!(pending["open"], false);
        assert!(pending.get("terminate_cause").is_none());
        let sid = pending["session_id"].as_str().unwrap().to_string();
        assert_eq!(accounting_tick(&store, now + 1_000).await, 1, "retry Start succeeds");
        h.join().unwrap();
        let pkts = packets.lock().unwrap();
        assert_eq!(pkts.len(), 2);
        let first = Packet::parse(&pkts[0]).unwrap();
        let second = Packet::parse(&pkts[1]).unwrap();
        assert_eq!(
            first.get_string(ATTR_ACCT_SESSION_ID).as_deref(),
            Some(sid.as_str()),
            "retry must keep the Acct-Session-Id"
        );
        assert_eq!(
            second.get_string(ATTR_ACCT_SESSION_ID).as_deref(),
            Some(sid.as_str())
        );
        assert_eq!(
            first.get(ATTR_ACCT_DELAY_TIME).map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]])),
            Some(0)
        );
        assert!(
            second
                .get(ATTR_ACCT_DELAY_TIME)
                .map_or(0, |v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
                >= 1,
            "retry must update Acct-Delay-Time"
        );
        assert_ne!(first.id, second.id);
        let opened = store.get(
            &crate::StateKey::UserField { client: mac, field: "acct".into() },
            now + 1_001,
        ).unwrap();
        assert_eq!(opened["open"], true);
    }

    #[tokio::test]
    async fn eap_request_retransmits_with_backoff_and_fails_after_retries() {
        let _g = TEST_LOCK.lock().await;
        let store = store();
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            let req = Packet::parse(&buf[..n]).unwrap();
            assert_eq!(req.get(ATTR_FRAMED_MTU), Some(crate::radius::EAP_FRAMED_MTU.to_be_bytes().as_slice()));
            let mut ch = Packet {
                code: ACCESS_CHALLENGE,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            ch.add(ATTR_EAP_MESSAGE, vec![1, 2, 0, 6, 4, 16]);
            ch.add(ATTR_STATE, vec![1, 2, 3, 4]);
            set_message_authenticator(&mut ch, Some(&req.authenticator), SECRET);
            sign_response_authenticator(&mut ch, &req.authenticator, SECRET);
            srv.send_to(&ch.encode(), peer).unwrap();
        });
        install_cfg(addr);
        let out = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter")).await;
        h.join().unwrap();
        assert_eq!(out.len(), 1);
        let original = out[0].clone();
        let sess = test_sessions().get(&CLIENT).unwrap().clone();
        assert_eq!(sess.retransmit_period_ms, EAP_RETRANSMIT_INITIAL_MS);
        let _ = crate::dataplane::take_test_raw_frames();
        for expected in 1..=EAP_RETRANSMIT_MAX_RETRIES {
            let at = test_sessions().get(&CLIENT).unwrap().retransmit_at_ms;
            eap_retransmit_tick(at.saturating_sub(1));
            assert!(crate::dataplane::take_test_raw_frames().is_empty(), "not due yet");
            eap_retransmit_tick(at);
            let frames = crate::dataplane::take_test_raw_frames();
            assert_eq!(frames.len(), 1, "one retransmit");
            assert_eq!(frames[0], original, "retransmit identical EAP-Request");
            assert_eq!(
                test_sessions().get(&CLIENT).unwrap().retransmit_count,
                expected
            );
        }
        let at = test_sessions().get(&CLIENT).unwrap().retransmit_at_ms;
        eap_retransmit_tick(at);
        let frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(frames.len(), 1, "EAP-Failure after retry limit");
        assert_eq!(frames[0][36], 4, "EAP code Failure");
        assert_eq!(frames[0][37], 2, "Failure identifier matches last Request");
        assert!(test_sessions().get(&CLIENT).is_none(), "session expired");
    }

    #[tokio::test]
    async fn eap_retransmit_timer_honors_session_timeout_hint() {
        let _g = TEST_LOCK.lock().await;
        let store = store();
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            let req = Packet::parse(&buf[..n]).unwrap();
            let mut ch = Packet {
                code: ACCESS_CHALLENGE,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            ch.add(ATTR_EAP_MESSAGE, vec![1, 2, 0, 6, 4, 16]);
            ch.add(ATTR_STATE, vec![1, 2, 3, 4]);
            ch.add(ATTR_SESSION_TIMEOUT, 3u32.to_be_bytes().to_vec());
            set_message_authenticator(&mut ch, Some(&req.authenticator), SECRET);
            sign_response_authenticator(&mut ch, &req.authenticator, SECRET);
            srv.send_to(&ch.encode(), peer).unwrap();
        });
        install_cfg(addr);
        let out = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter")).await;
        h.join().unwrap();
        assert_eq!(out.len(), 1);
        let sess = test_sessions().get(&CLIENT).unwrap().clone();
        assert_eq!(sess.retransmit_period_ms, 3_000, "Session-Timeout hint sets timer");
        let at = sess.retransmit_at_ms;
        let _ = crate::dataplane::take_test_raw_frames();
        eap_retransmit_tick(at.saturating_sub(1));
        assert!(crate::dataplane::take_test_raw_frames().is_empty());
        eap_retransmit_tick(at);
        let frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0], out[0]);
        assert_eq!(
            test_sessions().get(&CLIENT).unwrap().retransmit_period_ms,
            6_000,
            "backoff doubles after Session-Timeout period"
        );
    }

    #[tokio::test]
    async fn respond_start_schedules_identity_request_retransmission() {
        let _g = TEST_LOCK.lock().await;
        test_reset();
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        install_cfg(srv.local_addr().unwrap());
        let _ = crate::dataplane::take_test_raw_frames();
        let raw = respond_start(&CLIENT, &BSSID).expect("identity request");
        let sess = test_sessions().get(&CLIENT).unwrap().clone();
        assert_eq!(sess.expected_eap_id, Some(raw[37]));
        assert_eq!(sess.retransmit_period_ms, EAP_RETRANSMIT_INITIAL_MS);
        let at = sess.retransmit_at_ms;
        eap_retransmit_tick(at);
        let frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(frames, vec![raw]);
        test_reset();
    }

    #[tokio::test]
    async fn relayed_eap_challenge_and_retransmit_push_to_agent() {
        use prost::Message as _;
        let _g = TEST_LOCK.lock().await;
        test_reset();
        let store = store();
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "keyed_bss".into(),
            },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&BSSID)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField {
                client: "ap:ap2".into(),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({
                "ifaces": "default_radio0",
                "ifname": "w2v5",
                "ssid": "wavetail-eap",
                "encryption": "wpa2",
                "key": "",
                "tunnel_mode": "local-breakout",
                "controller_handshake": true,
            }),
            None,
        );
        let (srv, addr) = spawn_mock_radius_rounds(1);
        install_cfg(addr);
        crate::agent_bus::clear_pending_pushes(store.controller_id(), "ap2");
        let out = submit(
            &store, "ap2", "w2v5", CLIENT, BSSID,
            eap_identity_resp(1, "walter"),
        ).await;
        srv.join().unwrap();
        assert_eq!(out.len(), 1, "challenge relayed as one EAP frame");
        let sess = test_sessions().get(&CLIENT).unwrap().clone();
        assert_eq!(sess.relay_controller, store.controller_id());
        assert_eq!(sess.relay_ap, "ap2");
        assert_eq!(sess.relay_iface, "w2v5");
        let _ = crate::dataplane::take_test_raw_frames();
        let at = sess.retransmit_at_ms;
        eap_retransmit_tick(at);
        assert!(crate::dataplane::take_test_raw_frames().is_empty(),
                "relayed EAP retransmit must not raw-inject");
        let pushes = crate::agent_bus::pending_push_messages(store.controller_id(), "ap2");
        assert_eq!(pushes.len(), 1, "EAP retransmit pushes to the agent: {pushes:?}");
        assert_eq!(pushes[0].0, "/v1/agent/eapol_tx");
        let msg = crate::agent_bus_pb::AuthReport::decode(pushes[0].1.as_slice()).unwrap();
        assert_eq!(msg.mac, crate::splitmac::mac_str(&CLIENT));
        assert_eq!(msg.iface, "w2v5");
        assert_eq!(msg.frame, out[0]);
        crate::agent_bus::clear_pending_pushes(store.controller_id(), "ap2");
        test_reset();
    }

    #[tokio::test]
    async fn idle_eap_session_expires_without_armed_retransmit_timer() {
        let _g = TEST_LOCK.lock().await;
        test_reset();
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        install_cfg(dead);
        let raw = respond_start(&CLIENT, &BSSID).expect("identity request");
        assert!(!raw.is_empty());
        let now = crate::now_ms();
        if let Some(mut entry) = test_sessions().get_mut(&CLIENT) {
            let sess = Arc::make_mut(&mut *entry);
            sess.retransmit_at_ms = 0;
            sess.last_ms = now;
        }
        let _ = crate::dataplane::take_test_raw_frames();
        eap_retransmit_tick(now + EAP_SESSION_IDLE_MS - 1);
        assert!(test_sessions().get(&CLIENT).is_some(), "not expired yet");
        assert!(crate::dataplane::take_test_raw_frames().is_empty());
        eap_retransmit_tick(now + EAP_SESSION_IDLE_MS);
        assert!(test_sessions().get(&CLIENT).is_none(), "idle session expired");
        assert!(crate::dataplane::take_test_raw_frames().is_empty(), "no Failure for idle session");
        test_reset();
    }

    #[test]
    fn radius_ids_are_per_server_and_wrap() {
        let a: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        {
            let mut ids = radius_ids().lock().unwrap();
            ids.remove(&a);
            ids.remove(&b);
        }
        assert_eq!(next_radius_id(a), 0);
        assert_eq!(next_radius_id(a), 1);
        assert_eq!(next_radius_id(b), 0, "second server has its own identifier space");
        for _ in 0..254 {
            let _ = next_radius_id(a);
        }
        assert_eq!(next_radius_id(a), 0, "8-bit identifier wraps");
        assert_eq!(next_radius_id(b), 1, "other server unaffected");
        {
            let mut ids = radius_ids().lock().unwrap();
            ids.remove(&a);
            ids.remove(&b);
        }
    }

    #[tokio::test]
    async fn identity_request_reuses_pending_session_identifier() {
        let _g = TEST_LOCK.lock().await;
        test_reset();
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        install_cfg(dead);
        let first = respond_start(&CLIENT, &BSSID).expect("identity request");
        let second = identity_request_frame(CLIENT, BSSID);
        assert_eq!(first, second, "association reuses the pending identity request");
        assert_eq!(first[37], second[37]);
        test_reset();
    }

    #[tokio::test]
    async fn malformed_eap_and_missing_upstream_ma_are_rejected() {
        let _g = TEST_LOCK.lock().await;
        let store = store();
        // Malformed client EAP-Response (Length field mismatch): no upstream request.
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        install_cfg(dead);
        let mut bad = eap_identity_resp(1, "walter");
        bad[3] = 99;
        assert!(submit(&store, "ap2", "w2v5", CLIENT, BSSID, bad).await.is_empty());
        assert!(submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "")).await.is_empty());

        // Upstream Access-Challenge with EAP-Message but no MA is rejected.
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            let req = Packet::parse(&buf[..n]).unwrap();
            let mut ch = Packet {
                code: ACCESS_CHALLENGE,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            ch.add(ATTR_EAP_MESSAGE, vec![1, 2, 0, 5, 1]);
            ch.add(ATTR_STATE, vec![1, 2, 3, 4]);
            sign_response_authenticator(&mut ch, &req.authenticator, SECRET);
            srv.send_to(&ch.encode(), peer).unwrap();
        });
        install_cfg(addr);
        let out = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter")).await;
        h.join().unwrap();
        assert!(out.is_empty(), "missing upstream MA must be rejected");

        // Upstream Access-Challenge with malformed EAP Length is rejected.
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            let req = Packet::parse(&buf[..n]).unwrap();
            let mut ch = Packet {
                code: ACCESS_CHALLENGE,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            ch.add(ATTR_EAP_MESSAGE, vec![1, 2, 0, 99, 1]);
            set_message_authenticator(&mut ch, Some(&req.authenticator), SECRET);
            sign_response_authenticator(&mut ch, &req.authenticator, SECRET);
            srv.send_to(&ch.encode(), peer).unwrap();
        });
        install_cfg(addr);
        let out = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter")).await;
        h.join().unwrap();
        assert!(out.is_empty(), "malformed upstream EAP must be rejected");
    }

    #[tokio::test]
    async fn mismatched_eap_response_identifier_is_dropped() {
        let _g = TEST_LOCK.lock().await;
        let store = store();
        let (srv, addr) = spawn_mock_radius_rounds(1);
        install_cfg(addr);
        let out = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter")).await;
        assert_eq!(out.len(), 1);
        srv.join().unwrap();
        // Challenge used id 2; a new response with id 3 must be dropped
        // before touching the (now closed) upstream.
        let mut resp = eap_md5_resp();
        resp[1] = 3;
        assert!(submit(&store, "ap2", "w2v5", CLIENT, BSSID, resp).await.is_empty());
    }

    #[tokio::test]
    async fn accounting_storm_start_interim_stop_signed_and_complete() {
        let _g = TEST_LOCK.lock().await;
        const N: usize = 128;
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let acct_addr = srv.local_addr().unwrap();
        srv.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_srv = stop.clone();
        let counts = Arc::new(std::sync::Mutex::new([0usize; 3])); // start, interim, stop
        let counts_srv = counts.clone();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok((n, peer)) = srv.recv_from(&mut buf) else { continue };
                let Ok(req) = Packet::parse(&buf[..n]) else { continue };
                if req.code != ACCOUNTING_REQUEST {
                    continue;
                }
                assert_eq!(req.get_string(ATTR_USER_NAME).as_deref().map(str::len), Some(17));
                let status = req
                    .get(ATTR_ACCT_STATUS_TYPE)
                    .and_then(|v| v.try_into().ok())
                    .map_or(0, u32::from_be_bytes);
                {
                    let mut c = counts_srv.lock().unwrap();
                    match status {
                        1 => c[0] += 1,
                        3 => c[1] += 1,
                        2 => c[2] += 1,
                        _ => {}
                    }
                }
                let mut resp = Packet {
                    code: ACCOUNTING_RESPONSE,
                    id: req.id,
                    authenticator: [0; 16],
                    attrs: Vec::new(),
                };
                sign_response_authenticator(&mut resp, &req.authenticator, SECRET);
                let _ = srv.send_to(&resp.encode(), peer);
            }
        });
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let cfg = install_cfg_targets(dead, acct_addr, Duration::from_secs(2));
        let _ = cfg;
        let store = store();
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap2".into(), field: "keyed_bss".into() },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&BSSID)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap2".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "w2v5",
                               "ssid": "wavetail-eap", "encryption": "wpa2", "key": ""}),
            None,
        );
        let now = crate::now_ms();
        for i in 0..N {
            let mac = format!("02:aa:bb:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
            store.set_local(
                crate::StateKey::UserField { client: mac.clone(), field: "tk".into() },
                serde_json::json!({
                    "kck_verified": true,
                    "aa": crate::splitmac::mac_str(&BSSID),
                    "at_ms": now,
                }),
                None,
            );
            store.set_local(
                crate::StateKey::UserField { client: mac.clone(), field: "last_seen".into() },
                serde_json::json!(now),
                Some(now + 3_600_000),
            );
            store.set_local(
                crate::StateKey::UserField { client: mac, field: "ap".into() },
                serde_json::json!("ap2"),
                Some(now + 3_600_000),
            );
        }
        assert_eq!(accounting_tick(&store, now).await, N, "Start for every live keyed client");
        assert_eq!(accounting_tick(&store, now + 300_001).await, N, "Interim after interval");
        // Remove live TKs: all open sessions must get Stop. Mark client 0
        // as a user-requested logoff (RFC 2866 §5.10 cause 1).
        let logoff_mac = "02:aa:bb:00:00:00".to_string();
        store.set_local(
            crate::StateKey::UserField { client: logoff_mac.clone(), field: "acct_terminate_cause".into() },
            serde_json::json!(1u32),
            None,
        );
        for i in 0..N {
            let mac = format!("02:aa:bb:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
            store.set_local(
                crate::StateKey::UserField { client: mac, field: "tk".into() },
                serde_json::json!({"kck_verified": false, "at_ms": now + 300_002}),
                None,
            );
        }
        assert_eq!(accounting_tick(&store, now + 300_002).await, N, "Stop for every dead session");
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        h.join().unwrap();
        assert_eq!(*counts.lock().unwrap(), [N, N, N]);
        for i in 0..N {
            let mac = format!("02:aa:bb:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
            let acct = store.get(
                &crate::StateKey::UserField { client: mac.clone(), field: "acct".into() },
                now + 300_002,
            ).expect("acct record");
            assert_eq!(acct["open"], false, "session closed after Stop");
            let want_cause = if mac == logoff_mac { "User Request" } else { "Idle Timeout" };
            assert_eq!(acct["terminate_cause"], want_cause, "{mac}");
        }
        assert!(store.get(
            &crate::StateKey::UserField { client: logoff_mac, field: "acct_terminate_cause".into() },
            now + 300_002,
        ).is_some_and(|v| v.is_null()), "one-shot cause cleared after Stop");
    }


    /// Controller throughput contract: 40k RADIUS EAP exchanges/s per
    /// controller (1024 clients x 6 rounds = 6144 exchanges in <154 ms).
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn reauth_storm_40k_radius_exchanges_per_second() {
        const CLIENTS: usize = 1024;
        const ROUNDS: usize = 6;
        const DELAY_US: u64 = 500;
        let _g = TEST_LOCK.lock().await;
        let store = store();
        let iterations = if cfg!(debug_assertions) { 1 } else { 3 };
        let mut times = Vec::new();
        for _ in 0..iterations {
            let (mock, mock_addr, _peak, stop) =
                spawn_concurrent_radius(CLIENTS, ROUNDS, DELAY_US);
            install_cfg_timeout(mock_addr, Duration::from_secs(2));
            let (elapsed, failures) =
                drive_reauth_storm(store.clone(), CLIENTS, ROUNDS, 0x03).await;
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            mock.join().unwrap();
            assert!(failures.is_empty(), "conversation errors: {failures:#?}");
            times.push(elapsed);
        }
        times.sort();
        let median = times[times.len() / 2];
        let rate = (CLIENTS * ROUNDS) as f64 / median.as_secs_f64();
        if cfg!(debug_assertions) {
            assert!(median < Duration::from_secs(2),
                    "40k storm debug median {median:?} ({rate:.0}/s)");
        } else {
            assert!(median < Duration::from_millis(154),
                    "40k RADIUS exchanges/s contract failed: median {median:?} = {rate:.0}/s");
        }
    }
}

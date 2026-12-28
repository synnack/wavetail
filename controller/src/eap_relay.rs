//! Controller-as-NAS EAP relay for controller-keyed enterprise BSSes.
//!
//! For keyed BSSes the controller is the authenticator: the AP ships EAPoL
//! (EAP frames, EAPOL type 0) up the raw split-MAC path, the controller
//! terminates EAP toward FreeRADIUS as the NAS, and on Access-Accept the
//! MSK/PMK is captured (capture_pmk_from_accept), the 4-way handshake is
//! triggered with our own M1, and the accounting session opens.
//!
//! The PMK never reaches the AP. The agent and hostapd see nothing but
//! ciphertext and relayed EAP frames.

use crate::radius::{
    self, set_message_authenticator, sign_request_authenticator, verify_message_authenticator,
    verify_response_authenticator, Packet, ATTR_CALLED_STATION_ID, ATTR_CALLING_STATION_ID,
    ATTR_EAP_MESSAGE, ATTR_NAS_IDENTIFIER, ATTR_STATE, ATTR_USER_NAME, ACCESS_ACCEPT,
    ACCESS_CHALLENGE, ACCESS_REJECT, ACCOUNTING_REQUEST, ACCOUNTING_RESPONSE,
    ATTR_ACCT_DELAY_TIME, ATTR_ACCT_INPUT_OCTETS, ATTR_ACCT_OUTPUT_OCTETS, ATTR_ACCT_SESSION_ID,
    ATTR_ACCT_SESSION_TIME, ATTR_ACCT_STATUS_TYPE, ATTR_ACCT_TERMINATE_CAUSE,
};
use crate::{StateKey, StateStore};
use dashmap::DashMap;
use serde_json::json;
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// RADIUS NAS configuration for the relay (upstream = local FreeRADIUS).
#[derive(Clone)]
pub struct EapRelayConfig {
    pub upstream: SocketAddr,
    pub acct_upstream: SocketAddr,
    /// Shared secret with the upstream RADIUS (we are the NAS).
    pub secret: Arc<Vec<u8>>,
    pub nas_identifier: String,
    pub timeout: Duration,
}

static CONFIG: std::sync::RwLock<Option<EapRelayConfig>> = std::sync::RwLock::new(None);

/// Test serialization lock: CONFIG / the upstream socket / the session map
/// are process-global, so tests touching them must not run in parallel.
#[cfg(test)]
pub static TEST_LOCK: Mutex<()> = Mutex::new(());

/// Accessor for cross-module tests (agent bus drives /v1/agent/eap) that
/// must serialize against the eap_relay tests.
#[cfg(test)]
pub fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Test-only config install with an explicit exchange timeout (the agent
/// bus tests point the relay at a silent socket to model a slow upstream).
#[cfg(test)]
pub fn test_init_timeout(upstream: std::net::SocketAddr, timeout: std::time::Duration) {
    init(EapRelayConfig {
        upstream,
        acct_upstream: upstream,
        secret: Arc::new(b"test-secret-please-ignore" .to_vec()),
        nas_identifier: "test-nas".into(),
        timeout,
    });
}

/// Test-only reset: drop the config, session map and session sockets so a
/// cross-module test (agent bus) cannot leak state into eap_relay tests.
#[cfg(test)]
pub fn test_reset() {
    *CONFIG.write().unwrap_or_else(|e| e.into_inner()) = None;
    test_sessions().lock().unwrap().clear();
    generations().clear();
    session_socks().lock().unwrap().clear();
    *UPSTREAM_TARGET.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Install the relay config (called once from the controller main; a later
/// call replaces the config, e.g. on reload).
pub fn init(cfg: EapRelayConfig) {
    *CONFIG
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some(cfg);
}

pub fn configured() -> Option<EapRelayConfig> {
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
    /// EAP identity (User-Name) from the first Response/Identity. FreeRADIUS
    /// matches its EAP session on User-Name as well as State, and only the
    /// identity message carries a name — later EAP messages must reuse it.
    pub user_name: String,
}

/// client MAC -> session. In-memory by design: a controller restart drops
/// mid-auth sessions, which clients heal by retransmitting EAP-Response/ID.
static SESSIONS: OnceLock<Mutex<HashMap<[u8; 6], EapSession>>> = OnceLock::new();
/// Per-client reset generation: an in-flight RADIUS exchange captures the
/// generation at entry and drops its result if a new association, EAPOL-
/// Start, kick/blacklist or forced reauth reset the session meanwhile.
/// DashMap keeps this off the global mutex on the concurrent EAP hot path.
static GENERATIONS: OnceLock<DashMap<[u8; 6], u64>> = OnceLock::new();

fn sessions() -> &'static Mutex<HashMap<[u8; 6], EapSession>> {
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn generations() -> &'static DashMap<[u8; 6], u64> {
    GENERATIONS.get_or_init(DashMap::new)
}

fn generation_of(client: &[u8; 6]) -> u64 {
    generations().get(client).map(|v| *v).unwrap_or(0)
}

/// Current reset generation for a client. Used by the RADIUS proxy to
/// cancel an in-flight Access-Request after kick/reauth/blacklist.
pub fn session_generation(client: &[u8; 6]) -> u64 {
    generation_of(client)
}

/// Drop any in-flight EAP relay session for this client (new association /
/// EAPOL-Start): stale RADIUS State/identity must not leak into a new EAP run.
pub fn reset_session(client: &[u8; 6]) {
    if let Ok(mut map) = sessions().lock() {
        map.remove(client);
    }
    drop_session_socket(client);
    let mut g = generations().entry(*client).or_insert(0);
    *g = g.wrapping_add(1);
}

/// True while an EAP exchange is in flight for this client (a RADIUS
/// challenge/state is stored awaiting the next client response).
pub fn session_active(client: &[u8; 6]) -> bool {
    sessions()
        .lock()
        .map(|m| m.contains_key(client))
        .unwrap_or(false)
}

/// Test hook: direct access to the session map.
pub fn test_sessions() -> &'static Mutex<HashMap<[u8; 6], EapSession>> {
    sessions()
}

static RADIUS_ID: AtomicU8 = AtomicU8::new(0);

fn next_radius_id() -> u8 {
    RADIUS_ID.fetch_add(1, Ordering::Relaxed)
}

fn random16() -> [u8; 16] {
    use ring::rand::SecureRandom;
    let mut a = [0u8; 16];
    ring::rand::SystemRandom::new().fill(&mut a).ok();
    a
}

/// Map a keyed BSS MAC back to (ap_cn, ifname) by scanning the registries.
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

/// Parse an 802.11 data MPDU into (client TA, BSSID RA, EAPoL packet type,
/// EAPoL body) if it is an EAPoL frame. ToDS=1 frames from a client:
/// addr1 = BSSID, addr2 = client. Type 0 = EAP packet, 1 = EAPOL-Start,
/// 3 = EAPOL-Key.
/// Parse a ToDS 802.11 data MPDU carrying EAPoL and return the full
/// EAPoL frame (802.1X header + body) together with (TA, RA, packet type).
/// EAPoL-Key needs the header for `ptk::handle_eapol`; EAP relay callers
/// use `parse_eapol_from_80211_any` to get the body only.
pub fn parse_eapol_frame_from_80211(raw: &[u8]) -> Option<([u8; 6], [u8; 6], u8, Vec<u8>)> {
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
    if fc & 0x0080 != 0 {
        off += 2; // QoS
    }
    if fc & 0x8000 != 0 {
        off += 2; // HT Control (Order), 11n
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

pub fn parse_eapol_from_80211_any(raw: &[u8]) -> Option<([u8; 6], [u8; 6], u8, Vec<u8>)> {
    let (ta, ra, typ, eapol) = parse_eapol_frame_from_80211(raw)?;
    Some((ta, ra, typ, eapol[4..].to_vec()))
}

/// Parse an 802.11 data MPDU into (client TA, BSSID RA, EAP body) if it is
/// an EAPoL frame carrying an EAP packet (type 0).
pub fn parse_eapol_from_80211(raw: &[u8]) -> Option<([u8; 6], [u8; 6], Vec<u8>)> {
    let (ta, ra, typ, body) = parse_eapol_from_80211_any(raw)?;
    if typ != 0 || body.len() < 4 {
        return None;
    }
    Some((ta, ra, body))
}

/// Build an EAPoL Ethernet frame (dst, src, 0x888e, EAP packet). Also used
/// by ptk::handle_assoc_keyed for the initial EAP-Request/Identity.
pub(crate) fn eapol_frame(client: &[u8; 6], bssid: &[u8; 6], eap: &[u8]) -> Vec<u8> {    let mut eth = Vec::with_capacity(18 + eap.len());
    eth.extend_from_slice(client);
    eth.extend_from_slice(bssid);
    eth.extend_from_slice(&0x888eu16.to_be_bytes());
    eth.push(2); // EAPoL version 2001
    eth.push(0); // EAP packet
    eth.extend_from_slice(&(eap.len() as u16).to_be_bytes());
    eth.extend_from_slice(eap);
    crate::ptk::eapol_eth_to_80211(&eth)
}

/// Send/recv one RADIUS exchange on a throwaway UDP socket (sync: the relay
/// Per-session upstream sockets. FreeRADIUS keys an EAP conversation by the
/// source (IP, port) of the UDP packets — a fresh ephemeral port per request
/// would orphan the conversation mid-handshake — so the socket lives for the
/// whole conversation and is keyed by client MAC. Different clients use
/// different sockets, so concurrent conversations never share a lock or an
/// id space: the old single global socket serialized every exchange behind
/// one mutex (and capped in-flight exchanges at the 256-entry RADIUS id
/// space); per-session sockets remove both ceilings.
static SESSION_SOCKS: OnceLock<Mutex<HashMap<[u8; 6], Arc<Mutex<UdpSocket>>>>> = OnceLock::new();
/// The target the session sockets are connected to; when it changes, every
/// cached socket is stale (connected to the old upstream) and is dropped.
static UPSTREAM_TARGET: Mutex<Option<SocketAddr>> = Mutex::new(None);

fn session_socks() -> &'static Mutex<HashMap<[u8; 6], Arc<Mutex<UdpSocket>>>> {
    SESSION_SOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Drop a client's session socket (terminal exchange or error): the next
/// round binds a fresh port and FreeRADIUS resumes via the State attribute.
fn drop_session_socket(client: &[u8; 6]) {
    if let Ok(mut map) = session_socks().lock() {
        map.remove(client);
    }
}

/// Get (or create) the session socket for a client and lock it. Returns the
/// guard; the underlying socket is kept alive by the session table's Arc.
/// Fetch-or-create the per-session upstream socket for a client. The socket
/// lives for the whole EAP conversation (FreeRADIUS keys it by source port)
/// and is dropped on terminal outcomes / errors / target change.
fn session_socket_arc(cfg: &EapRelayConfig, client: &[u8; 6]) -> Result<Arc<Mutex<UdpSocket>>, String> {
    // Target changed (or first use): drop every cached socket — they are
    // connected to the old upstream. Existing in-flight exchanges keep their
    // Arc alive and finish against the old target; new rounds bind fresh.
    {
        let mut t = UPSTREAM_TARGET.lock().map_err(|_| "target lock poisoned".to_string())?;
        if t.map(|addr| addr != cfg.upstream).unwrap_or(true) {
            if let Ok(mut map) = session_socks().lock() {
                map.clear();
            }
            *t = Some(cfg.upstream);
        }
    }
    let existing = session_socks()
        .lock()
        .map_err(|_| "session socks poisoned".to_string())?
        .get(client)
        .cloned();
    match existing {
        Some(a) => Ok(a),
        None => {
            let bind: SocketAddr = if cfg.upstream.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let sock = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
            sock.connect(cfg.upstream).map_err(|e| e.to_string())?;
            let a = Arc::new(Mutex::new(sock));
            Ok(session_socks()
                .lock()
                .map_err(|_| "session socks poisoned".to_string())?
                .entry(*client)
                .or_insert(a)
                .clone())
        }
    }
}

fn radius_exchange(
    cfg: &EapRelayConfig,
    client: &[u8; 6],
    request: &[u8],
) -> Result<Vec<u8>, String> {
    // Match the response to THIS request: RADIUS responses echo the request
    // id. The session socket can carry stale datagrams from earlier rounds
    // (or retransmit duplicates) — skip until the id matches.
    let want_id = *request.get(1).ok_or("empty request")?;
    // RFC 2865 §2.4: a RADIUS client MUST retransmit; a storm of 1024
    // simultaneous bursts WILL lose datagrams somewhere (kernel socket
    // buffers, busy upstream). The retransmit reuses the identical request
    // bytes — same id, same authenticator — so FreeRADIUS dedupes cleanly
    // and the EAP conversation state is untouched.
    const RETRIES: usize = 3;
    let sock_arc = session_socket_arc(cfg, client)?;
    let sock = sock_arc.lock().map_err(|_| "upstream socket poisoned".to_string())?;
    let mut last_err = String::new();
    for attempt in 0..=RETRIES {
        match exchange_one(&sock, cfg, request, want_id) {
            Ok(r) => return Ok(r),
            Err(e) if e.starts_with("upstream timeout") && attempt < RETRIES => {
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

fn exchange_one(
    sock: &UdpSocket,
    cfg: &EapRelayConfig,
    request: &[u8],
    want_id: u8,
) -> Result<Vec<u8>, String> {
    sock.send(request).map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + cfg.timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(format!("upstream timeout (want_id {want_id}, peer {})", cfg.upstream));
        }
        sock.set_read_timeout(Some(remaining)).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 4096];
        match sock.recv(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                // id at offset 1; code at 0. Skip non-matching stale datagrams.
                if buf.len() > 1 && buf[0] >= ACCESS_ACCEPT && buf[1] == want_id {
                    return Ok(buf);
                }
                #[cfg(feature = "eap_relay_debug")]
                eprintln!("eap-relay-dbg: skipping stale datagram id={:?}", buf.get(1));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                return Err(format!("upstream timeout (want_id {want_id}, peer {})", cfg.upstream));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Drop any queued datagrams on all session sockets (stale responses from a
/// previous controller run or timed-out exchange).
fn drain_upstream(cfg: &EapRelayConfig) {
    let sockets: Vec<Arc<Mutex<UdpSocket>>> = match session_socks().lock() {
        Ok(map) => map.values().cloned().collect(),
        Err(_) => return,
    };
    for sock in sockets {
        let Ok(sock) = sock.lock() else { continue };
        sock.set_read_timeout(Some(Duration::from_millis(10))).ok();
        let mut buf = vec![0u8; 4096];
        while let Ok(n) = sock.recv(&mut buf) {
            if n == 0 {
                break;
            }
        }
        let _ = sock.set_read_timeout(Some(cfg.timeout));
    }
}

fn called_station(bssid: &[u8; 6], ssid: &str) -> String {
    format!("{}:{ssid}", crate::splitmac::mac_str(bssid))
}

/// Build an Access-Request carrying one EAP message, as the NAS
/// (RFC 3579: random Request Authenticator + mandatory Message-Authenticator;
/// EAP-Message longer than 253 bytes is fragmented across attributes).
/// Public for tests: `test_access_request` wraps it with a secret.
#[allow(clippy::too_many_arguments)]
fn build_access_request(
    client: &[u8; 6],
    bssid: &[u8; 6],
    ssid: &str,
    user_name: &str,
    eap: &[u8],
    state: Option<&[u8]>,
    nas_identifier: &str,
    secret: &[u8],
    id: u8,
) -> Packet {
    let mut p = Packet {
        code: crate::radius::ACCESS_REQUEST,
        id,
        authenticator: random16(),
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
        typ: ATTR_CALLING_STATION_ID,
        value: crate::splitmac::mac_str(client).as_bytes().to_vec(),
    });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_CALLED_STATION_ID,
        value: called_station(bssid, ssid).as_bytes().to_vec(),
    });
    for chunk in eap.chunks(253) {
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
    let _ = set_message_authenticator(&mut p, None, secret);
    p
}

/// The user name carried in an EAP-Response/Identity, if any.
fn eap_identity(eap: &[u8]) -> Option<String> {
    // EAP: code(1) id(1) len(2) type(1) ...
    if eap.len() < 5 || eap[0] != 2 || eap[4] != 1 {
        return None;
    }
    Some(String::from_utf8_lossy(&eap[5..]).to_string())
}

/// Handle one EAPoL frame from the air for a keyed BSS. Returns the EAPoL
/// frames to inject toward the client (and triggers M1 on Access-Accept).
pub fn handle_eap_response(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    client: [u8; 6],
    bssid: [u8; 6],
    eap: &[u8],
) -> Vec<Vec<u8>> {
    let Some(cfg) = configured() else {
        return Vec::new();
    };
    let now = crate::now_ms();
    let client_s = crate::splitmac::mac_str(&client);
    let blacklist_key = crate::users::blacklist_key_for_canonical(&client_s);
    let blacklisted_now = |at: u64| {
        store.get(&blacklist_key, at).map(|v| !v.is_null()).unwrap_or(false)
    };
    if blacklisted_now(now) {
        return Vec::new();
    }
    let gen_before = generation_of(&client);

    let session = sessions()
        .lock()
        .ok()
        .and_then(|m| m.get(&client).cloned());
    let state = session.as_ref().and_then(|s| s.state.clone());
    let last_request = session.as_ref().map(|s| s.last_request.clone());

    let ssid = crate::ptk::find_ap_profile(store, ap_cn, Some(iface), now)
        .map(|(s, _, _)| s)
        .unwrap_or_default();
    let user_name = session
        .as_ref()
        .map(|s| s.user_name.clone())
        .filter(|u| !u.is_empty())
        .or_else(|| eap_identity(eap))
        .unwrap_or_else(|| client_s.clone());

    let id = next_radius_id();
    let mut req = build_access_request(
        &client,
        &bssid,
        &ssid,
        &user_name,
        eap,
        state.as_deref(),
        &cfg.nas_identifier,
        &cfg.secret,
        id,
    );
    // Client retransmitting the same EAP-Response? Replay the identical
    // RADIUS request (same authenticator/id) so the server dedupes cleanly.
    if let Some(prev) = last_request {
        if !prev.is_empty() {
            if let Ok(prev_pkt) = Packet::parse(&prev) {
                if prev_pkt.get_all(ATTR_EAP_MESSAGE) == req.get_all(ATTR_EAP_MESSAGE) {
                    req = prev_pkt;
                }
            }
        }
    }
    let req_auth = req.authenticator;
    #[cfg(feature = "eap_relay_debug")]
    for a in &req.attrs {
        eprintln!("eap-relay-dbg: req attr type {} len {}", a.typ, a.value.len());
    }
    let encoded = req.encode();

    let resp = match radius_exchange(&cfg, &client, &encoded) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("eap-relay: upstream exchange failed: {e}");
            return Vec::new();
        }
    };
    let Ok(resp) = Packet::parse(&resp) else {
        return Vec::new();
    };
    if resp.id != req.id || !verify_response_authenticator(&resp, &req_auth, &cfg.secret) {
        eprintln!("eap-relay: bad upstream response authenticator");
        return Vec::new();
    }
    if resp.message_authenticator_attr().is_some()
        && !verify_message_authenticator(&resp, Some(&req_auth), &cfg.secret)
    {
        eprintln!("eap-relay: bad upstream Message-Authenticator");
        return Vec::new();
    }
    match resp.code {
        ACCESS_CHALLENGE => {
            // A blacklist/reauth/new-association reset may have happened while
            // the RADIUS exchange was in flight: do not continue the session.
            if blacklisted_now(crate::now_ms()) || generation_of(&client) != gen_before {
                drop_session_socket(&client);
                if let Ok(mut map) = sessions().lock() {
                    map.remove(&client);
                }
                return Vec::new();
            }
            // Keep the session socket: the conversation continues on the
            // same (ip, port) so FreeRADIUS keeps matching its EAP session.
            let mut eap_out = Vec::new();
            for a in resp.get_all(ATTR_EAP_MESSAGE) {
                eap_out.extend_from_slice(a);
            }
            if eap_out.is_empty() {
                return Vec::new();
            }
            let new_state = resp.get(ATTR_STATE).map(|v| v.to_vec());
            #[cfg(feature = "eap_relay_debug")]
            eprintln!(
                "eap-relay-dbg: challenge for {} state={:?} eap_out_len={} req_attrs={}",
                crate::splitmac::mac_str(&client),
                new_state.as_ref().map(|s| s.len()),
                eap_out.len(),
                req.attrs.iter().map(|a| a.typ).collect::<Vec<_>>().len(),
            );
            if let Ok(mut map) = sessions().lock() {
                map.insert(
                    client,
                    EapSession {
                        state: new_state,
                        last_request: encoded,
                        user_name: user_name.clone(),
                    },
                );
            }
            vec![eapol_frame(&client, &bssid, &eap_out)]
        }
        ACCESS_ACCEPT => {
            // Conversation complete: the session socket goes with it.
            drop_session_socket(&client);
            let policy = crate::fleet::dynamic_vlan_policy_for_profile(store, ap_cn, iface, now);
            let tunnel = radius::parse_tunnel_vlan(&resp);
            let role_name_res = resp.filter_id();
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
                if let Ok(mut map) = sessions().lock() {
                    map.remove(&client);
                }
                crate::users::invalidate_client_sessions(store, &client_s, crate::now_ms());
                crate::users::bump_counter(store, &client_s, "auth_failures");
                let mut eap_bytes = Vec::new();
                for a in resp.get_all(ATTR_EAP_MESSAGE) {
                    eap_bytes.extend_from_slice(a);
                }
                let id = if eap_bytes.len() >= 2 {
                    eap_bytes[1]
                } else if eap.len() >= 2 {
                    eap[1]
                } else {
                    1
                };
                return vec![eapol_frame(&client, &bssid, &[4, id, 0, 4])];
            }
            crate::users::apply_client_role(store, &client_s, role_name.as_deref(), now);
            // Capture the MSK/PMK exactly as the AP-side proxy does.
            if let Err(e) =
                radius::capture_pmk_from_accept(&resp, &req, &cfg.secret, &req_auth, &Arc::new(store.clone()))
            {
                eprintln!("eap-relay: key capture error: {e}");
            }
            if blacklisted_now(crate::now_ms()) || generation_of(&client) != gen_before {
                crate::users::invalidate_client_sessions(store, &client_s, crate::now_ms());
                return Vec::new();
            }
            if let Ok(v) = tunnel {
                let policy_dynamic = policy.as_ref().map(|p| p.dynamic_vlan).unwrap_or(false);
                let role_vlan = role_check.as_ref().ok().copied().flatten();
                if role_vlan.is_some() || v.is_some() || policy_dynamic {
                    crate::users::apply_radius_vlan(store, &client_s, policy.as_ref(), role_vlan.or(v), now);
                }
            }
            if blacklisted_now(crate::now_ms()) || generation_of(&client) != gen_before {
                crate::users::invalidate_client_sessions(store, &client_s, crate::now_ms());
                return Vec::new();
            }
            crate::okc::on_pmk_available(store, &client_s, now);
            if let Ok(mut map) = sessions().lock() {
                map.remove(&client);
            }
            let mut out = Vec::new();
            // RFC 3579: an Access-Accept for EAP carries the EAP-Success
            // EAP-Message. Relay it before M1 so the supplicant completes
            // EAP cleanly (required by PEAP/TTLS and more robust than
            // relying on the EAPOL-Key lower-layer-success shortcut).
            let mut eap_out = Vec::new();
            for a in resp.get_all(ATTR_EAP_MESSAGE) {
                eap_out.extend_from_slice(a);
            }
            if !eap_out.is_empty() {
                out.push(eapol_frame(&client, &bssid, &eap_out));
            }
            if let Some(m1) = crate::ptk::handle_assoc_keyed(store, ap_cn, &client, iface, now) {
                out.push(m1);
            }
            open_acct_session(store, ap_cn, &client, &bssid, now);
            out
        }
        ACCESS_REJECT => {
            drop_session_socket(&client);
            if let Ok(mut map) = sessions().lock() {
                map.remove(&client);
            }
            let policy = crate::fleet::dynamic_vlan_policy_for_profile(store, ap_cn, iface, now);
            crate::users::clear_client_role(store, &client_s);
            crate::users::apply_radius_vlan(store, &client_s, policy.as_ref(), None, now);
            // Record identities even on reject: the user table should show
            // failed attempts (outer identity + whatever User-Name came back).
            let outer = crate::splitmac::mac_str(&client);
            store.set_local(
                StateKey::UserField {
                    client: client_s.clone(),
                    field: "identity".into(),
                },
                json!({
                    "radius_user": resp.get_string(ATTR_USER_NAME)
                        .or_else(|| req.get_string(ATTR_USER_NAME))
                        .unwrap_or_else(|| outer.clone()),
                    "outer_identity": req
                        .get_string(ATTR_USER_NAME)
                        .unwrap_or(outer),
                    "rejected": true,
                    "at_ms": now,
                }),
                Some(now + 7 * 24 * 3600 * 1000),
            );
            crate::users::bump_counter(store, &client_s, "auth_failures");
            eprintln!("eap-relay: {client_s} rejected by upstream");
            let mut eap_out = Vec::new();
            for a in resp.get_all(ATTR_EAP_MESSAGE) {
                eap_out.extend_from_slice(a);
            }
            if eap_out.is_empty() {
                let id = if eap.len() >= 2 { eap[1] } else { 1 };
                eap_out = vec![4, id, 0, 4]; // EAP-Failure
            }
            vec![eapol_frame(&client, &bssid, &eap_out)]
        }
        _ => Vec::new(),
    }
}

/// Answer an EAPOL-Start from a keyed client with EAP-Request/Identity
/// (RFC 3748 §5.1): the supplicant sends EAPOL-Start right after
/// association and times out within seconds if no request follows.
pub fn respond_start(client: &[u8; 6], bssid: &[u8; 6]) -> Option<Vec<u8>> {
    configured()?;
    let eap: [u8; 5] = [1, 1, 0, 5, 1];
    Some(eapol_frame(client, bssid, &eap))
}

/// Feed an EAP frame from the air into the relay. Returns frames to inject.
pub fn submit(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    client: [u8; 6],
    bssid: [u8; 6],
    eap: Vec<u8>,
) -> Vec<Vec<u8>> {
    handle_eap_response(store, ap_cn, iface, client, bssid, &eap)
}

/// Clients with an async exchange in flight: a retransmitted EAP-Response
/// arriving mid-exchange must not start a second concurrent exchange for the
/// same conversation (EAP is strict request/response; the supplicant
/// retransmits and the in-flight exchange answers it).
static ASYNC_INFLIGHT: OnceLock<Mutex<std::collections::HashSet<[u8; 6]>>> = OnceLock::new();

/// How many exchanges may run on worker threads at once. Above this, callers
/// fall back to inline (blocking) processing — degradation, not failure.
const ASYNC_MAX_INFLIGHT: usize = 4096;

/// Fire-and-forget EAP exchange for the packet hot path: runs the blocking
/// RADIUS round trip on a worker thread and injects the resulting frames via
/// the raw EAPoL TX path on completion. The calling thread (dataplane or
/// supervisor loop) returns immediately — a slow upstream can no longer
/// stall other clients' frames.
///
/// Returns false (and does nothing) when an exchange for this client is
/// already in flight — the caller should drop the duplicate frame; the
/// supplicant retransmit covers it.
pub fn submit_async(
    store: Arc<StateStore>,
    ap_cn: String,
    iface: String,
    client: [u8; 6],
    bssid: [u8; 6],
    eap: Vec<u8>,
) -> bool {
    let inflight = ASYNC_INFLIGHT.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
    {
        let mut set = match inflight.lock() {
            Ok(s) => s,
            Err(_) => return false,
        };
        if set.contains(&client) || set.len() >= ASYNC_MAX_INFLIGHT {
            return false;
        }
        set.insert(client);
    }
    let injected = std::thread::Builder::new()
        .name("eap-exchange".into())
        .spawn(move || {
            let out = submit(&store, &ap_cn, &iface, client, bssid, eap);
            for frame in out {
                crate::dataplane::send_raw_client_frame(frame);
            }
            if let Ok(mut set) = inflight.lock() {
                set.remove(&client);
            }
        });
    if injected.is_err() {
        // Thread spawn failed (executor overloaded): process nothing, allow
        // retry by clearing the in-flight marker.
        if let Ok(mut set) = inflight.lock() {
            set.remove(&client);
        }
        return false;
    }
    true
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
#[allow(clippy::too_many_arguments)]
pub fn test_access_request(
    client: &[u8; 6],
    bssid: &[u8; 6],
    ssid: &str,
    user_name: &str,
    eap: &[u8],
    state: Option<&[u8]>,
    secret: &[u8],
    id: u8,
) -> Packet {
    build_access_request(client, bssid, ssid, user_name, eap, state, "wifictl-test", secret, id)
}

// --- Accounting (controller is the session owner for keyed BSSes) ----------

/// Timing telemetry: per-session octets/duration live in state under the
/// `acct` field, and are mirrored into `radius_session` so `wifictl show
/// users` and ClickHouse see keyed sessions exactly like proxied ones.
#[derive(Clone)]
struct AcctSession {
    session_id: String,
    bssid: [u8; 6],
    ssid: String,
    started_ms: u64,
    base_in: u64,
    base_out: u64,
}

fn acct_key(client: &str) -> StateKey {
    StateKey::UserField { client: client.to_string(), field: "acct".into() }
}

fn build_accounting_packet(
    cfg: &EapRelayConfig,
    client: &[u8; 6],
    bssid: &[u8; 6],
    ssid: &str,
    session: &AcctSession,
    status_type: u32,
    terminate: Option<u32>,
    in_octets: u64,
    out_octets: u64,
    id: u8,
) -> Packet {
    let elapsed_s = ((crate::now_ms().saturating_sub(session.started_ms)) / 1000) as u32;
    let mut p = Packet {
        code: ACCOUNTING_REQUEST,
        id,
        authenticator: random16(),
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
        value: crate::splitmac::mac_str(client).as_bytes().to_vec(),
    });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_CALLED_STATION_ID,
        value: called_station(bssid, ssid).as_bytes().to_vec(),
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
        value: be32(in_octets.min(u32::MAX as u64) as u32),
    });
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_ACCT_OUTPUT_OCTETS,
        value: be32(out_octets.min(u32::MAX as u64) as u32),
    });
    if let Some(t) = terminate {
        p.attrs.push(crate::radius::Attribute {
            typ: ATTR_ACCT_TERMINATE_CAUSE,
            value: be32(t),
        });
    }
    p.attrs.push(crate::radius::Attribute {
        typ: ATTR_ACCT_DELAY_TIME,
        value: be32(0),
    });
    sign_request_authenticator(&mut p, &cfg.secret);
    p
}

fn radius_exchange_acct(
    cfg: &EapRelayConfig,
    target: SocketAddr,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    let bind: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    sock.connect(target).map_err(|e| e.to_string())?;
    sock.send(request).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(cfg.timeout)).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    loop {
        match sock.recv(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                return Ok(buf);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn send_acct(cfg: &EapRelayConfig, pkt: &Packet) -> bool {
    let id = pkt.id;
    let encoded = pkt.encode();
    // Accounting to a different port: use a throwaway socket (no EAP state).
    match radius_exchange_acct(cfg, cfg.acct_upstream, &encoded) {
        Ok(resp) => match Packet::parse(&resp) {
            Ok(r) => {
                // A stray datagram must not count as delivered: verify the
                // Response Authenticator (HMAC over the response with the
                // request's authenticator) before treating it as ACK.
                let req_auth = {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&pkt.authenticator);
                    a
                };
                if r.code == ACCOUNTING_RESPONSE
                    && r.id == id
                    && crate::radius::verify_response_authenticator(&r, &req_auth, &cfg.secret)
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
    bssid: &[u8; 6],
    ssid: &str,
    s: &AcctSession,
    in_o: u64,
    out_o: u64,
    open: bool,
    terminate: Option<&'static str>,
    now: u64,
) {
    let mut v = serde_json::json!({
        "session_id": s.session_id,
        "ap": ap_cn,
        "bssid": crate::splitmac::mac_str(bssid),
        "ssid": ssid,
        "started_ms": s.started_ms,
        "base_in": s.base_in,
        "base_out": s.base_out,
        "last_ms": now,
        "in_octets": in_o,
        "out_octets": out_o,
        "open": open,
    });
    if let (Some(t), Some(o)) = (terminate, v.as_object_mut()) {
        o.insert("terminate_cause".into(), serde_json::json!(t));
        o.insert("session_time_s".into(),
            serde_json::json!((now.saturating_sub(s.started_ms)) / 1000));
    }
    // Generous TTL (48h) so a long RADIUS outage cannot accumulate unbounded
    // open-session rows; interim updates refresh it via this same path.
    store.set_local(acct_key(client), v.clone(), Some(now + 48 * 3600 * 1000));
    // Mirror into radius_session for the central user table.
    let mut f = serde_json::Map::new();
    f.insert("status".into(), serde_json::json!(if open { "Start" } else { "Stop" }));
    f.insert("acct_session_id".into(), serde_json::json!(s.session_id));
    f.insert("input_octets".into(), serde_json::json!(in_o));
    f.insert("output_octets".into(), serde_json::json!(out_o));
    f.insert("session_time_s".into(),
        serde_json::json!((now.saturating_sub(s.started_ms)) / 1000));
    if let Some(t) = terminate {
        f.insert("terminate_cause".into(), serde_json::json!(t));
    }
    store.set_local(
        StateKey::UserField { client: client.to_string(), field: "radius_session".into() },
        serde_json::Value::Object(f),
        Some(now + 24 * 3600 * 1000),
    );
}

/// Open an accounting session (Start) for a freshly authenticated client.
pub fn open_acct_session(
    store: &StateStore,
    ap_cn: &str,
    client: &[u8; 6],
    bssid: &[u8; 6],
    now: u64,
) {
    let Some(cfg) = configured() else { return };
    let client_s = crate::splitmac::mac_str(client);
    let now_v = store.get(&acct_key(&client_s), now);
    if now_v
        .as_ref()
        .and_then(|v| v.get("open").and_then(|b| b.as_bool()))
        .unwrap_or(false)
    {
        return; // already open
    }
    let iface = crate::ptk::keyed_bss_registry(store, ap_cn, now)
        .into_iter()
        .find(|(_, m)| m.eq_ignore_ascii_case(&crate::splitmac::mac_str(bssid)))
        .map(|(i, _)| i)
        .unwrap_or_default();
    let ssid = crate::ptk::find_ap_profile(store, ap_cn, Some(&iface), now)
        .map(|(s, _, _)| s)
        .unwrap_or_default();
    let (cur_in, cur_out) = crate::dataplane::octets_for(client);
    let session = AcctSession {
        session_id: format!("{:016x}", now),
        bssid: *bssid,
        ssid,
        started_ms: now,
        base_in: cur_in,
        base_out: cur_out,
    };
    let pkt = build_accounting_packet(
        &cfg, client, bssid, &session.ssid, &session, 1, None, 0, 0, next_radius_id(),
    );
    if send_acct(&cfg, &pkt) {
        store_session(store, &client_s, ap_cn, bssid, &session.ssid, &session, 0, 0, true, None, now);
    }
}

/// One accounting sweep over live keyed clients: Start for new sessions,
/// Interim (timing + octet deltas) for live ones, Stop for dead ones.
/// Returns the number of RADIUS packets sent.
pub fn accounting_tick(store: &StateStore, now: u64) -> usize {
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
                    .record(field, &u.value, u.version.timestamp_ms);
            }
        }
    }
    // Live keyed TKs: client -> (bssid, baseline from acct record).
    struct Live {
        mac: [u8; 6],
        bssid: [u8; 6],
        ap_cn: String,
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
        if !u.value.get("kck_verified").and_then(|b| b.as_bool()).unwrap_or(false) {
            continue;
        }
        let activity = activities
            .get(&client.to_ascii_lowercase())
            .map(|a| a.activity_ms())
            .unwrap_or(0);
        if now.saturating_sub(activity) > crate::CLIENT_STALE_MS {
            continue;
        }
        let Some(aa) = u.value.get("aa").and_then(|a| a.as_str()) else {
            continue;
        };
        let Some((ap_cn, _)) = keyed.get(&aa.to_lowercase()) else {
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
            Live { mac, bssid, ap_cn: ap_cn.clone(), open },
        );
    }
    let now_v = now;
    for (client_s, l) in &live {
        let open_v = l.open.clone();
        let open = open_v
            .as_ref()
            .and_then(|v| v.get("open").and_then(|b| b.as_bool()))
            .unwrap_or(false);
        if !open {
            open_acct_session(store, &l.ap_cn, &l.mac, &l.bssid, now_v);
            sent += 1;
            continue;
        }
        // Interim at most every 5 min (hostapd's default interim interval).
        let last = open_v
            .as_ref()
            .and_then(|v| v.get("last_ms").and_then(|m| m.as_u64()))
            .unwrap_or(now_v);
        if now_v.saturating_sub(last) < 300_000 {
            continue;
        }
        let session = AcctSession {
            session_id: open_v.as_ref().and_then(|v| v.get("session_id").and_then(|s| s.as_str())).unwrap_or("").to_string(),
            bssid: l.bssid,
            ssid: open_v.as_ref().and_then(|v| v.get("ssid").and_then(|s| s.as_str())).unwrap_or("").to_string(),
            started_ms: open_v.as_ref().and_then(|v| v.get("started_ms").and_then(|m| m.as_u64())).unwrap_or(now_v),
            base_in: open_v.as_ref().and_then(|v| v.get("base_in").and_then(|m| m.as_u64())).unwrap_or(0),
            base_out: open_v.as_ref().and_then(|v| v.get("base_out").and_then(|m| m.as_u64())).unwrap_or(0),
        };
        let (cur_in, cur_out) = crate::dataplane::octets_for(&l.mac);
        let (in_o, out_o) =
            (cur_in.saturating_sub(session.base_in), cur_out.saturating_sub(session.base_out));
        let pkt = build_accounting_packet(
            &cfg, &l.mac, &l.bssid, &session.ssid, &session, 3, None, in_o, out_o,
            next_radius_id(),
        );
        if send_acct(&cfg, &pkt) {
            store_session(
                store, client_s, &l.ap_cn, &l.bssid, &session.ssid, &session, in_o, out_o,
                true, None, now_v,
            );
            sent += 1;
        }
    }
    // Dead sessions: Stop with Idle Timeout (16), preserving final octets.
    for u in &snap {
        let StateKey::UserField { client, field } = &u.key else {
            continue;
        };
        if field != "acct" || live.contains_key(client) {
            continue;
        }
        if !u.value.get("open").and_then(|b| b.as_bool()).unwrap_or(false) {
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
            started_ms: u.value.get("started_ms").and_then(|m| m.as_u64()).unwrap_or(now),
            base_in: u.value.get("base_in").and_then(|m| m.as_u64()).unwrap_or(0),
            base_out: u.value.get("base_out").and_then(|m| m.as_u64()).unwrap_or(0),
        };
        let (cur_in, cur_out) = match crate::ha::parse_mac(client) {
            Ok(m) => crate::dataplane::octets_for(&m),
            Err(_) => (0, 0),
        };
        let in_o = cur_in.saturating_sub(session.base_in);
        let out_o = cur_out.saturating_sub(session.base_out);
        let client_mac = match crate::ha::parse_mac(client) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let pkt = build_accounting_packet(
            &cfg, &client_mac, &bssid, ssid, &session, 2, Some(16), in_o, out_o,
            next_radius_id(),
        );
        if send_acct(&cfg, &pkt) {
            let ap_cn = u.value.get("ap").and_then(|s| s.as_str()).unwrap_or("").to_string();
            store_session(
                store, client, &ap_cn, &bssid, ssid, &session, in_o, out_o, false,
                Some("Idle Timeout"), now,
            );
            sent += 1;
        }
    }
    sent
}

/// Background accounting sweep for keyed BSSes (5-minute interim cadence;
/// the sweep itself runs every `interval` and rate-limits internally).
pub fn spawn_accounting(store: Arc<StateStore>) {
    if configured().is_none() {
        return;
    }
    std::thread::Builder::new()
        .name("eap-acct".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(60));
                accounting_tick(&store, crate::now_ms());
            }
        })
        .expect("spawn eap-acct");
}

#[cfg(test)]
pub(crate) mod eap_relay_tests {
    use super::*;
    use crate::radius::{sign_response_authenticator, ATTR_MESSAGE_AUTHENTICATOR};
    use hmac::Mac as _;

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
            &CLIENT, &BSSID, "wifictl-eap", "walter", &eap, Some(&[9, 9]), SECRET, 5,
        );
        let bytes = p.encode();
        let parsed = Packet::parse(&bytes).unwrap();
        assert_eq!(parsed.code, crate::radius::ACCESS_REQUEST);
        assert_eq!(parsed.id, 5);
        assert_eq!(parsed.get_string(ATTR_USER_NAME).unwrap(), "walter");
        assert_eq!(parsed.get_string(ATTR_NAS_IDENTIFIER).unwrap(), "wifictl-test");
        assert_eq!(
            parsed.get_string(ATTR_CALLING_STATION_ID).unwrap(),
            crate::splitmac::mac_str(&CLIENT)
        );
        let called = parsed.get_string(ATTR_CALLED_STATION_ID).unwrap();
        assert!(called.starts_with(&crate::splitmac::mac_str(&BSSID)));
        assert!(called.ends_with(":wifictl-eap"));
        assert_eq!(parsed.get_all(ATTR_EAP_MESSAGE), vec![eap.as_slice()]);
        assert_eq!(parsed.get(ATTR_STATE).unwrap(), &[9, 9]);
        // RFC 3579: Message-Authenticator mandatory in Access-Requests w/ EAP
        assert!(parsed.message_authenticator_attr().is_some());
        assert!(verify_message_authenticator(&parsed, None, SECRET));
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
        // Too short
        assert!(eap_identity(&[2, 1, 0]).is_none());
    }

    // --- session map lifecycle -------------------------------------------------

    #[test]
    fn reset_session_advances_generation_to_cancel_inflight_exchange() {
        let c = [0x02, 0xaa, 0xbb, 0x00, 0x00, 0x7f];
        let g0 = generation_of(&c);
        reset_session(&c);
        assert_eq!(generation_of(&c), g0.wrapping_add(1));
        reset_session(&c);
        assert_eq!(generation_of(&c), g0.wrapping_add(2));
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
        let mut raw = eapol_data_frame(CLIENT, BSSID, &eap, false);
        raw[1] |= 0x80; // Order bit -> +2 bytes HT Control before LLC/SNAP
        raw.splice(16..16, [0u8; 2]); // HT Control field sits after seq ctrl
        let (ta, _, body) = parse_eapol_from_80211(&raw).expect("parses with HT Control");
        assert_eq!(ta, CLIENT);
        assert_eq!(body, eap);
    }

    #[test]
    fn session_store_roundtrip() {
        let map = test_sessions();
        let st = vec![1, 2, 3];
        map.lock().unwrap().insert(
            CLIENT,
            EapSession {
                state: Some(st.clone()),
                last_request: vec![0xaa],
                user_name: "alice".into(),
            },
        );
        let got = map.lock().unwrap().get(&CLIENT).unwrap().state.clone();
        assert_eq!(got, Some(st));
        map.lock().unwrap().remove(&CLIENT);
        assert!(map.lock().unwrap().get(&CLIENT).is_none());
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
        crate::radius::replace_mppe_keys(&mut resp, SECRET, req_auth, &recv, &send);
        resp
    }

    /// Finish a server-side response exactly like FreeRADIUS would: Response
    /// Authenticator = HMAC-MD5(secret, response-with-request-auth), then the
    /// Message-Authenticator over the same.
    fn finalize_server_response(resp: &mut Packet, req_auth: &[u8; 16]) {
        set_message_authenticator(resp, Some(req_auth), SECRET);
        sign_response_authenticator(resp, req_auth, SECRET);
        // verify our own construction the way the relay will
        assert!(verify_response_authenticator(resp, req_auth, SECRET));
        assert!(verify_message_authenticator(resp, Some(req_auth), SECRET));
    }

    #[test]
    fn upstream_timeout_keeps_session_and_client_can_retry() {
        // RADIUS upstream black-holed mid-conversation: the relay must NOT
        // tear down the EAP session (the client would loop forever
        // re-authenticating) and must not inject garbage. A client
        // retransmit later retries against a recovered upstream.
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
                               "ssid": "wifictl-eap", "encryption": "wpa2", "key": ""}),
            None,
        );
        // Round 1 succeeds against a mock: session created with State.
        let (mock, mock_addr) = spawn_mock_radius_rounds(1);
        let cfg = install_cfg(mock_addr);
        let out1 = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter"));
        assert_eq!(out1.len(), 1, "challenge relayed");
        {
            let map = test_sessions().lock().unwrap();
            let s = map.get(&CLIENT).expect("session after challenge");
            assert_eq!(s.user_name, "walter");
        }
        mock.join().unwrap();

        // Upstream goes dark: the client's answer times out, no frames
        // injected, and — critically — the session SURVIVES with its State.
        let (dead, dead_addr) = spawn_silent_radius();
        init(EapRelayConfig {
            upstream: dead_addr,
            acct_upstream: dead_addr,
            secret: Arc::new(SECRET.to_vec()),
            nas_identifier: "test-nas".into(),
            timeout: Duration::from_millis(150),
        });
        let out2 = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_md5_resp());
        assert!(out2.is_empty(), "no frames on upstream timeout: {out2:?}");
        {
            let map = test_sessions().lock().unwrap();
            let s = map.get(&CLIENT).expect("session must survive upstream timeout");
            assert_eq!(s.user_name, "walter", "identity retained");
            assert_eq!(s.state.as_deref(), Some(&[0xde, 0xad, 0xbe, 0xef][..]), "server State retained");
        }
        // Upstream comes back (fresh mock): the client's retransmitted
        // answer drives a full new conversation — the relay replays round 1
        // (fresh challenge), the client answers again, Accept follows.
        let (srv2, addr2) = spawn_mock_radius();
        init(EapRelayConfig {
            upstream: addr2,
            acct_upstream: addr2,
            secret: Arc::new(SECRET.to_vec()),
            nas_identifier: "test-nas".into(),
            timeout: Duration::from_millis(2000),
        });
        let replay = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap_md5_resp());
        assert_eq!(replay.len(), 1, "fresh challenge on retry");
        // A fresh (non-identical) answer avoids the relay's identical-EAP
        // replay path, so the mock sees a distinct round-2 request.
        let mut answer2 = eap_md5_resp();
        answer2[5] = 0x99;
        let out3 = submit(&store, "ap2", "w2v5", CLIENT, BSSID, answer2);
        eprintln!("DEBUG out3 frames: {} frames, first EAPoL type byte: {}",
                  out3.len(), out3.first().map(|f| f[33]).unwrap_or(255));
        srv2.join().unwrap();
        assert_eq!(out3.len(), 2, "EAP-Success then M1 after recovery");
        assert!(store
            .get(
                &crate::StateKey::Pmk {
                    client: crate::splitmac::mac_str(&CLIENT),
                    pmkid: "wifictl-eap".into(),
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

    #[test]
    fn respond_start_yields_identity_request() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
        assert_eq!(&raw[36..41], &[1, 1, 0, 5, 1]);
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

    #[test]
    fn config_socket_reuse_and_rebuild() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let mkcfg = || EapRelayConfig {
            upstream: addr,
            acct_upstream: addr,
            secret: Arc::new(SECRET.to_vec()),
            nas_identifier: "test-nas".into(),
            timeout: Duration::from_millis(300),
        };
        let cfg = mkcfg();
        // Same target: one session socket per client, reused across calls.
        let a = {
            let g = session_socket_arc(&cfg, &CLIENT).unwrap();
            let sock = g.lock().unwrap();
            let addr = sock.try_clone().unwrap().local_addr().unwrap();
            addr
        };
        let b = {
            let g = session_socket_arc(&cfg, &CLIENT).unwrap();
            let sock = g.lock().unwrap();
            let addr = sock.try_clone().unwrap().local_addr().unwrap();
            addr
        };
        assert_eq!(a, b);
        // A second client gets its own socket (independent conversations).
        let b2 = {
            let g = session_socket_arc(&cfg, &[0x02, 0, 0, 0, 0, 9]).unwrap();
            let sock = g.lock().unwrap();
            let addr = sock.try_clone().unwrap().local_addr().unwrap();
            addr
        };
        assert_ne!(a, b2);
        // Different target: every cached socket is dropped and rebound.
        let srv2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let cfg2 = EapRelayConfig { upstream: srv2.local_addr().unwrap(), ..mkcfg() };
        let c = {
            let g = session_socket_arc(&cfg2, &CLIENT).unwrap();
            let sock = g.lock().unwrap();
            let addr = sock.try_clone().unwrap().local_addr().unwrap();
            addr
        };
        assert_ne!(a, c);
        // ...and back again.
        let d = {
            let g = session_socket_arc(&cfg, &CLIENT).unwrap();
            let sock = g.lock().unwrap();
            let addr = sock.try_clone().unwrap().local_addr().unwrap();
            addr
        };
        assert_ne!(c, d);
    }

    // --- end-to-end relay conversation against a mock RADIUS server ------------

    /// Mock FreeRADIUS: EAP-Request/Identity Challenge, then an Access-Accept
    /// carrying an MSK. Asserts the relay's requests authenticate and carry
    /// the accumulated EAP conversation + State.
    pub(crate) fn spawn_mock_radius() -> (std::thread::JoinHandle<()>, SocketAddr) {
        spawn_mock_radius_rounds(2)
    }

    /// Mock FreeRADIUS answering `rounds` rounds of the scripted identity
    /// conversation. The socket is closed when the script ends so a caller
    /// that stops mid-conversation cannot hang on join().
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
            ch.add(ATTR_EAP_MESSAGE, vec![1, 1, 0, 5, 1]); // EAP-Request/Identity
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
        let cfg = EapRelayConfig {
            upstream,
            acct_upstream: upstream,
            secret: Arc::new(SECRET.to_vec()),
            nas_identifier: "test-nas".into(),
            timeout,
        };
        init(cfg.clone());
        cfg
    }

    #[test]
    fn full_eap_conversation_captures_pmk_and_opens_m1_path() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
                               "ssid": "wifictl-eap", "encryption": "wpa2", "key": ""}),
            None,
        );

        // 1) Client identity response enters the relay
        let eap = eap_identity_resp(1, "walter");
        let out = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap.clone());
        // Relay must forward the server's EAP-Request/Identity to the client
        assert_eq!(out.len(), 1, "challenge EAPoL injected");
        // Session recorded with the server State for round 2
        {
            let map = test_sessions().lock().unwrap();
            let s = map.get(&CLIENT).expect("session tracked");
            assert_eq!(s.state.as_deref(), Some(&[0xde, 0xad, 0xbe, 0xef][..]));
        }

        // 2) Client answers the challenge (EAP-Response/MD5) -> Access-Accept
        //    path: PMK captured, session closed, M1 queued for the keyed BSS.
        let md5_resp: Vec<u8> = vec![2, 2, 0, 10, 4, 16, 1, 2, 3, 4]; // EAP-Response/MD5
        let out2 = submit(&store, "ap2", "w2v5", CLIENT, BSSID, md5_resp);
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
                pmkid: "wifictl-eap".into(),
            },
            crate::now_ms(),
        );
        let pmk = pmk.expect("pmk captured from Access-Accept");
        let pmk_hex = pmk.get("pmk").and_then(|v| v.as_str()).expect("pmk hex");
        assert_eq!(pmk_hex.len(), 64); // 32-byte MSK-derived PMK
        // Session closed on Accept
        assert!(test_sessions().lock().unwrap().get(&CLIENT).is_none());
        let _ = cfg;
    }

    #[test]
    fn access_reject_relays_eap_failure() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
        let out = submit(&store, "ap2", "w2v5", CLIENT, BSSID, eap);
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
            ch.add(ATTR_EAP_MESSAGE, vec![1, 1, 0, 5, 1]);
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
                "ssid": "wifictl-eap", "encryption": "wpa2-enterprise", "key": "",
                "vlan": 102, "dynamic_vlan": dynamic, "dynamic_vlans": allowed,
            }),
            None,
        );
    }

    #[test]
    fn dynamic_vlan_accept_assigns_vlan_and_invalid_rejects_with_eap_failure() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let md5_resp: Vec<u8> = vec![2, 2, 0, 10, 4, 16, 1, 2, 3, 4];

        // Valid allowlisted VLAN is recorded before M1/accounting.
        let (srv, addr) = spawn_mock_radius_vlan(Some(b"100"));
        install_cfg(addr);
        let store1 = store();
        seed_keyed_profile(&store1, true, &[100, 102]);
        let out = submit(&store1, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter"));
        assert_eq!(out.len(), 1);
        let out2 = submit(&store1, "ap2", "w2v5", CLIENT, BSSID, md5_resp.clone());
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

        // Undeclared VLAN fails closed: EAP-Failure, no M1, no PMK/VLAN state.
        let (srv, addr) = spawn_mock_radius_vlan(Some(b"101"));
        install_cfg(addr);
        let store2 = store();
        seed_keyed_profile(&store2, true, &[100, 102]);
        let _ = submit(&store2, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter"));
        let out2 = submit(&store2, "ap2", "w2v5", CLIENT, BSSID, md5_resp);
        srv.join().unwrap();
        assert_eq!(out2.len(), 1, "only EAP-Failure, no M1");
        assert_eq!(out2[0][33], 0, "EAPoL type EAP");
        assert_eq!(out2[0][36], 4, "EAP-Failure code");
        assert!(test_sessions().lock().unwrap().get(&CLIENT).is_none());
        assert!(store2
            .get(
                &crate::StateKey::Pmk {
                    client: crate::splitmac::mac_str(&CLIENT),
                    pmkid: "wifictl-eap".into(),
                },
                crate::now_ms(),
            )
            .is_none());
        assert_eq!(
            crate::users::radius_vlan_for(&store2, &crate::splitmac::mac_str(&CLIENT), crate::now_ms()),
            None
        );
    }

    #[test]
    fn role_filter_id_sets_role_and_vlan_override() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
        let out = submit(&store1, "ap2", "w2v5", CLIENT, BSSID, eap_identity_resp(1, "walter"));
        assert_eq!(out.len(), 1);
        let out2 = submit(&store1, "ap2", "w2v5", CLIENT, BSSID, md5_resp);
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
    pub(crate) fn spawn_concurrent_radius(
        sessions: usize,
        rounds_per_session: usize,
        delay_us: u64,
    ) -> (std::thread::JoinHandle<()>, SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        use std::collections::HashMap;
        use std::net::UdpSocket;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc as StdArc, Mutex as StdMutex};
        use std::time::Duration;

        const READERS: usize = 128;
        let _ = sessions;

        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        // A 1024-client burst can exceed the default ~212 KiB UDP receive
        // buffer; a dropped Access-Request would stall that conversation on
        // the exchange timeout (seconds) and distort the storm measurement.
        let rcvbuf: libc::c_int = 4 * 1024 * 1024;
        unsafe {
            use std::os::fd::AsRawFd;
            libc::setsockopt(
                srv.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &rcvbuf as *const _ as *const libc::c_void,
                std::mem::size_of_val(&rcvbuf) as libc::socklen_t,
            );
        }
        srv.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let addr = srv.local_addr().unwrap();
        struct MockState {
            rounds: HashMap<[u8; 4], usize>,
            next_tag: u32,
            done: usize,
            open: usize,
            peak_open: usize,
        }
        let state = StdArc::new(StdMutex::new(MockState {
            rounds: HashMap::new(),
            next_tag: 0,
            done: 0,
            open: 0,
            peak_open: 0,
        }));
        let done_count = StdArc::new(AtomicUsize::new(0));
        let peak_open = StdArc::new(AtomicUsize::new(0));
        let stop = StdArc::new(AtomicBool::new(false));
        let mut joins = Vec::new();
        for _ in 0..READERS {
            let sock = srv.try_clone().unwrap();
            let state = state.clone();
            let done_count = done_count.clone();
            let peak_open = peak_open.clone();
            let stop = stop.clone();
            joins.push(std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                // A reader must never panic: a dead peer port (ECONNREFUSED),
                // a poisoned mutex (another reader panicked), or any parse
                // hiccup just means "skip this datagram". Panic cascades kill
                // the whole pool and the storm starves.
                while !stop.load(Ordering::Relaxed) {
                    let (n, peer) = match sock.recv_from(&mut buf) {
                        Ok(r) => r,
                        Err(_) => continue, // timeout / ICMP noise: re-check stop flag
                    };
                    let req = match Packet::parse(&buf[..n]) {
                        Ok(p) => p,
                        Err(_) => continue,
                    };
                    // install_cfg aims the accounting socket at this address
                    // too: answer Accounting-Request (code 4) like real
                    // FreeRADIUS so send_acct doesn't block on its timeout.
                    if req.code != crate::radius::ACCESS_REQUEST {
                        if req.code == 4 {
                            let mut acc = Packet {
                                code: 5, // Accounting-Response
                                id: req.id,
                                authenticator: [0; 16],
                                attrs: Vec::new(),
                            };
                            sign_response_authenticator(&mut acc, &req.authenticator, SECRET);
                            let _ = sock.send_to(&acc.encode(), peer);
                        }
                        continue;
                    }
                    let is_first_round = req.get(ATTR_STATE).is_none();
                    let tag: [u8; 4];
                    let round;
                    let finished;
                    {
                        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                        tag = match req.get(ATTR_STATE) {
                            Some(s) => s.try_into().unwrap(),
                            None => {
                                let t = st.next_tag.to_be_bytes();
                                st.next_tag += 1;
                                st.open += 1;
                                if st.open > st.peak_open {
                                    st.peak_open = st.open;
                                    peak_open.store(st.peak_open, Ordering::Relaxed);
                                }
                                t
                            }
                        };
                        if is_first_round {
                            if !verify_message_authenticator(&req, None, SECRET)
                                || req.get_string(ATTR_USER_NAME).as_deref() != Some("walter")
                            {
                                continue;
                            }
                        }
                        let r = st.rounds.entry(tag).or_insert(0);
                        *r += 1;
                        round = *r;
                        finished = round >= rounds_per_session;
                    }
                    if !finished {
                        let mut ch = Packet {
                            code: ACCESS_CHALLENGE,
                            id: req.id,
                            authenticator: [0; 16],
                            attrs: Vec::new(),
                        };
                        ch.add(ATTR_EAP_MESSAGE, vec![1, 1, 0, 5, 1]);
                        ch.add(ATTR_STATE, tag.to_vec());
                        set_message_authenticator(&mut ch, Some(&req.authenticator), SECRET);
                        sign_response_authenticator(&mut ch, &req.authenticator, SECRET);
                        if delay_us > 0 {
                            std::thread::sleep(Duration::from_micros(delay_us));
                        }
                        let _ = sock.send_to(&ch.encode(), peer);
                    } else {
                        let mut acc = access_accept_with_msk(req.id, &req.authenticator);
                        set_message_authenticator(&mut acc, Some(&req.authenticator), SECRET);
                        sign_response_authenticator(&mut acc, &req.authenticator, SECRET);
                        if delay_us > 0 {
                            std::thread::sleep(Duration::from_micros(delay_us));
                        }
                        let _ = sock.send_to(&acc.encode(), peer);
                        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                        st.rounds.remove(&tag);
                        st.done += 1;
                        st.open = st.open.saturating_sub(1);
                        done_count.store(st.done, Ordering::Relaxed);
                    }
                }
            }));
        }
        // Coordinator: serve until the test stops the mock after every
        // conversation (including accounting) completed.
        let stop_flag = stop.clone();
        let h = std::thread::spawn(move || {
            // Keep serving accounting requests until the test explicitly stops
            // the mock after all conversations (including accounting) finish.
            let deadline = std::time::Instant::now() + Duration::from_secs(120);
            while !stop.load(Ordering::Relaxed) {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            for j in joins {
                let _ = j.join();
            }
        });
        (h, addr, peak_open, stop_flag)
    }

    /// Storm driver: `clients` concurrent threads, each running a full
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
                               "ssid": "wifictl-eap", "encryption": "wpa2", "key": ""}),
            None,
        );
        // Fresh session/relay state: the client-MAC space is shared between
        // the storm tests (statics), and a timed-out conversation from a
        // previous test would corrupt this one's round counting.
        test_sessions().lock().unwrap().clear();
        session_socks().lock().unwrap().clear();
        let mut handles = Vec::with_capacity(clients);
        let start = std::time::Instant::now();
        // Distinct MAC prefix per test (passed via the caller's client base)
        // so concurrent-looking state never collides even if a test fails.
        for i in 0..clients {
            let store = store.clone();
            let client: [u8; 6] = [0x02, mac_tag, 0xbb, 0x00, (i >> 8) as u8, (i & 0xff) as u8];
            handles.push(tokio::task::spawn_blocking(move || {
                let out = submit(&store, "ap2", "w2v5", client, BSSID, eap_identity_resp(1, "walter"));
                if out.len() != 1 {
                    return Err(format!("client {} round 1: got {} frames", i, out.len()));
                }
                for r in 2..rounds {
                    let mut eap = eap_md5_resp();
                    eap[1] = r as u8;
                    let out = submit(&store, "ap2", "w2v5", client, BSSID, eap);
                    if out.len() != 1 {
                        return Err(format!("client {} round {}: got {} frames", i, r, out.len()));
                    }
                }
                let mut eap = eap_md5_resp();
                eap[1] = rounds as u8;
                let out = submit(&store, "ap2", "w2v5", client, BSSID, eap);
                if out.len() != 2 {
                    return Err(format!("client {} final: got {} frames", i, out.len()));
                }
                let key = crate::StateKey::Pmk {
                    client: crate::splitmac::mac_str(&client),
                    pmkid: "wifictl-eap".into(),
                };
                if store.get(&key, crate::now_ms()).is_none() {
                    return Err(format!("client {}: pmk not captured", i));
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

    /// Reauthentication storm, sustained: 256 concurrent clients, each a
    /// 6-round TTLS/PAP conversation (identity + 4 inner rounds + final
    /// auth). Validates per-session correctness, PMK capture, and M1
    /// emission under full concurrency — every conversation gets its own
    /// upstream socket and the mock demuxes by State.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn reauth_storm_256_clients_6_rounds() {
        const CLIENTS: usize = 256;
        const ROUNDS: usize = 6;

        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let store = store();
        let (mock, mock_addr, _peak, stop) = spawn_concurrent_radius(CLIENTS, ROUNDS, 0);
        // Exchange timeout is a hang guard, not a latency assertion: under a
        // full parallel test run (other suites compete for the blocking
        // pool) 5 s proved too tight on the shared dev box.
        install_cfg_timeout(mock_addr, Duration::from_secs(30));

        let (elapsed, failures) = drive_reauth_storm(store.clone(), CLIENTS, ROUNDS, 0x01).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        mock.join().unwrap();

        assert!(failures.is_empty(), "conversation errors: {:#?}", failures);
        // Sanity bound, not the throughput contract: per-session sockets make
        // these conversations independent; a hang or cross-session State
        // corruption shows up here. Load-dependent wall clock: reported by
        // the 1024-client variant below, bounded loosely here only to catch
        // actual hangs.
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "256-client storm took {:?}; expected linear behavior, possible hang",
            elapsed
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

        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let store = store();
        let (mock, mock_addr, peak_open, stop) = spawn_concurrent_radius(CLIENTS, ROUNDS, DELAY_US);
        // Exchange timeout is a hang guard, not a latency assertion: on the
        // shared dev box (parallel builds at load 20+) 10 s proved too tight.
        install_cfg_timeout(mock_addr, Duration::from_secs(30));

        let (elapsed, failures) = drive_reauth_storm(store.clone(), CLIENTS, ROUNDS, 0x02).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        mock.join().unwrap();

        assert!(failures.is_empty(), "conversation errors: {:#?}", failures);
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
            "1024-client storm took {:?}; target is < 1 s for 1024 x 6 round trips",
            elapsed
        );
    }


    #[test]
    fn accounting_storm_start_interim_stop_signed_and_complete() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
                assert_eq!(req.get_string(ATTR_USER_NAME).as_deref().map(|s| s.len()), Some(17));
                let status = req
                    .get(ATTR_ACCT_STATUS_TYPE)
                    .and_then(|v| v.try_into().ok())
                    .map(u32::from_be_bytes)
                    .unwrap_or(0);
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
        let cfg = EapRelayConfig {
            upstream: dead,
            acct_upstream: acct_addr,
            secret: Arc::new(SECRET.to_vec()),
            nas_identifier: "test-nas".into(),
            timeout: Duration::from_secs(2),
        };
        init(cfg);
        let store = store();
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap2".into(), field: "keyed_bss".into() },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&BSSID)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap2".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "w2v5",
                               "ssid": "wifictl-eap", "encryption": "wpa2", "key": ""}),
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
        assert_eq!(accounting_tick(&store, now), N, "Start for every live keyed client");
        assert_eq!(accounting_tick(&store, now + 300_001), N, "Interim after interval");
        // Remove live TKs: all open sessions must get Stop.
        for i in 0..N {
            let mac = format!("02:aa:bb:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
            store.set_local(
                crate::StateKey::UserField { client: mac, field: "tk".into() },
                serde_json::json!({"kck_verified": false, "at_ms": now + 300_002}),
                None,
            );
        }
        assert_eq!(accounting_tick(&store, now + 300_002), N, "Stop for every dead session");
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        h.join().unwrap();
        assert_eq!(*counts.lock().unwrap(), [N, N, N]);
        for i in 0..N {
            let mac = format!("02:aa:bb:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
            let acct = store.get(
                &crate::StateKey::UserField { client: mac, field: "acct".into() },
                now + 300_002,
            ).expect("acct record");
            assert_eq!(acct["open"], false, "session closed after Stop");
        }
    }


    /// Controller throughput contract: 40k RADIUS EAP exchanges/s per
    /// controller (1024 clients x 6 rounds = 6144 exchanges in <154 ms).
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn reauth_storm_40k_radius_exchanges_per_second() {
        const CLIENTS: usize = 1024;
        const ROUNDS: usize = 6;
        const DELAY_US: u64 = 500;
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
            assert!(failures.is_empty(), "conversation errors: {:#?}", failures);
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

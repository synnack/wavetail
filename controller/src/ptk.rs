//! PTK derivation, `EAPoL` parsing, and CCMP for the gre (split-MAC) data plane.
//!
//! The controller terminates key handling for tunneled SSIDs: it holds the PMK
//! (from the RADIUS MSK, or computed from the PSK), derives the PTK from the
//! 4-way handshake nonces, and owns the TK for uplink decryption. The AP stays
//! keyless on the RX side (mt7915 `wavetail_nokey` experiment).

use crate::{StateKey, StateStore};
use crate::splitmac::mac_str;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Block;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

type HmacSha1 = Hmac<Sha1>;

const PRF_LABEL: &[u8] = b"Pairwise key expansion";
const EAPOL_KEY_DESC_RSN: u8 = 2;
const EAPOL_KEY_MIN_LEN: usize = 97;
const EAPOL_KEY_DATA_LEN_OFFSET: usize = 97;
const EAPOL_KEY_DATA_OFFSET: usize = 99;
const EAPOL_KEY_INFO_PAIRWISE: u16 = 0x0008;
const EAPOL_KEY_INFO_INSTALL: u16 = 0x0040;
const EAPOL_KEY_INFO_ACK: u16 = 0x0080;
const EAPOL_KEY_INFO_MIC: u16 = 0x0100;
const EAPOL_KEY_INFO_SECURE: u16 = 0x0200;
const EAPOL_KEY_INFO_ERROR: u16 = 0x0400;
const EAPOL_KEY_INFO_REQUEST: u16 = 0x0800;
const EAPOL_KEY_INFO_ENCR_KEY_DATA: u16 = 0x1000;
const RSN_EID: u8 = 48;
const RSN_OUI: [u8; 3] = [0x00, 0x0f, 0xac];
const CIPHER_SUITE_CCMP: u8 = 4;
const CIPHER_SUITE_GCMP: u8 = 8;
const RSN_IE_MIN_LEN: usize = 8;
const FOUR_WAY_TIMEOUT_MS: u64 = 1_000;
const FOUR_WAY_MAX_ATTEMPTS: u8 = 4;
// hostapd's group-key retry defaults (wpa_group_update_count=4,
// eapol_key_timeout_first_group=500 ms, eapol_key_timeout_subseq=1000 ms).
// 802.11-2020 §12.7.7.4 allows the timeout to follow the STA listen interval.
const GROUP_KEY_TIMEOUT_FIRST_MS: u64 = 500;
const GROUP_KEY_TIMEOUT_SUBSEQUENT_MS: u64 = 1_000;
const GROUP_KEY_MAX_ATTEMPTS: u8 = 4;
/// Periodic BSS GTK/IGTK rekey interval (hostapd `wpa_group_rekey` defaults
/// to 86400 s for CCMP/GCMP; this deployment uses 600 s).
const GROUP_KEY_REKEY_INTERVAL_MS: u64 = 600_000;

#[derive(Clone)]
struct GroupKeyRetx {
    client: [u8; 6],
    bssid: [u8; 6],
    kck: [u8; 16],
    kek: [u8; 16],
    gtk: [u8; 16],
    igtk: Option<[u8; 16]>,
    ipn: [u8; 6],
    key_index: u8,
    descriptor_ver: u8,
    mic_kind: String,
    replay_counter: u64,
}

#[derive(Clone)]
enum RetxPayload {
    Frame(Vec<u8>),
    Group(GroupKeyRetx),
}

struct FourWayRetx {
    payload: RetxPayload,
    deadline_ms: u64,
    attempts: u8,
}

type FourWayKey = (String, [u8; 6]);
static FOUR_WAY_RETX: OnceLock<Mutex<HashMap<FourWayKey, FourWayRetx>>> = OnceLock::new();

#[derive(Clone, Copy)]
enum GroupRekeyPhase {
    Queued([u8; 6]),
    AwaitingM4([u8; 6]),
}
type GroupRekeyKey = (String, [u8; 6]);
static GROUP_REKEY_PHASE: OnceLock<Mutex<HashMap<GroupRekeyKey, GroupRekeyPhase>>> = OnceLock::new();

fn group_rekey_phase_map() -> &'static Mutex<HashMap<GroupRekeyKey, GroupRekeyPhase>> {
    GROUP_REKEY_PHASE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn group_rekey_key(store: &StateStore, bssid: [u8; 6]) -> GroupRekeyKey {
    (store.controller_id().to_string(), bssid)
}

fn group_rekey_phase(store: &StateStore, bssid: [u8; 6]) -> Option<GroupRekeyPhase> {
    group_rekey_phase_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&group_rekey_key(store, bssid))
        .copied()
}

fn set_group_rekey_phase(store: &StateStore, bssid: [u8; 6], phase: GroupRekeyPhase) {
    group_rekey_phase_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(group_rekey_key(store, bssid), phase);
}

fn clear_group_rekey_phase(store: &StateStore, bssid: [u8; 6]) -> Option<GroupRekeyPhase> {
    group_rekey_phase_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&group_rekey_key(store, bssid))
}

fn clear_group_rekey_for_client(store: &StateStore, client: [u8; 6]) -> Vec<[u8; 6]> {
    let mut notify = Vec::new();
    let store_id = store.controller_id().to_string();
    let mut map = group_rekey_phase_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.retain(|(sid, bssid), phase| {
        let requester = match phase {
            GroupRekeyPhase::Queued(r) | GroupRekeyPhase::AwaitingM4(r) => *r,
        };
        if *sid == store_id && requester == client {
            if matches!(phase, GroupRekeyPhase::AwaitingM4(_)) {
                notify.push(*bssid);
            }
            false
        } else {
            true
        }
    });
    notify
}
static FOUR_WAY_NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();
static FOUR_WAY_SWEEPER_STARTED: AtomicBool = AtomicBool::new(false);

fn four_way_retx_map() -> &'static Mutex<HashMap<FourWayKey, FourWayRetx>> {
    FOUR_WAY_RETX.get_or_init(|| Mutex::new(HashMap::new()))
}

fn four_way_key(store: &StateStore, client: [u8; 6]) -> FourWayKey {
    (store.controller_id().to_string(), client)
}

fn four_way_notify() -> &'static tokio::sync::Notify {
    FOUR_WAY_NOTIFY.get_or_init(tokio::sync::Notify::new)
}

fn schedule_four_way_retx(
    store: &StateStore,
    client: [u8; 6],
    frame: Vec<u8>,
    now: u64,
    preserve_attempts: bool,
) {
    let key = four_way_key(store, client);
    let mut map = four_way_retx_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let attempts = if preserve_attempts {
        map.get(&key).map_or(1, |p| match &p.payload {
            RetxPayload::Frame(_) => p.attempts.max(1),
            RetxPayload::Group(_) => 1,
        })
    } else {
        1
    };
    map.insert(
        key,
        FourWayRetx {
            payload: RetxPayload::Frame(frame),
            deadline_ms: now.saturating_add(FOUR_WAY_TIMEOUT_MS),
            attempts,
        },
    );
    drop(map);
    four_way_notify().notify_one();
}

fn schedule_group_key_retx(
    store: &StateStore,
    client: [u8; 6],
    payload: GroupKeyRetx,
    now: u64,
) {
    let key = four_way_key(store, client);
    let mut map = four_way_retx_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.insert(
        key,
        FourWayRetx {
            payload: RetxPayload::Group(payload),
            deadline_ms: now.saturating_add(GROUP_KEY_TIMEOUT_FIRST_MS),
            attempts: 1,
        },
    );
    drop(map);
    four_way_notify().notify_one();
}

fn group_key_retx_clone(store: &StateStore, client: [u8; 6]) -> Option<GroupKeyRetx> {
    FOUR_WAY_RETX.get().and_then(|m| {
        m.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&four_way_key(store, client))
            .and_then(|p| match &p.payload {
                RetxPayload::Group(g) => Some(g.clone()),
                RetxPayload::Frame(_) => None,
            })
    })
}

fn clear_four_way_retx(store: &StateStore, client: [u8; 6]) {
    if let Some(map) = FOUR_WAY_RETX.get() {
        map.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&four_way_key(store, client));
    }
}

fn four_way_retx_pending(store: &StateStore, client: [u8; 6]) -> bool {
    FOUR_WAY_RETX.get().is_some_and(|m| {
        m.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&four_way_key(store, client))
    })
}

/// Retransmit the same M1/M3 frame until M4 arrives or the attempt limit is
/// reached (802.11-2020 §12.7.6.6 / hostapd `wpa_pairwise_update_count`).
fn four_way_retransmit_sweep(
    store: &StateStore,
    now: u64,
    only: Option<[u8; 6]>,
) -> Option<u64> {
    let mut to_send: Vec<Vec<u8>> = Vec::new();
    let mut group_resends: Vec<(GroupKeyRetx, u64)> = Vec::new();
    let mut expired: Vec<(FourWayKey, &'static str)> = Vec::new();
    let mut next_deadline: Option<u64> = None;
    {
        let mut map = four_way_retx_map()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for ((store_id, client), pending) in map.iter_mut() {
            if *store_id != store.controller_id() || only.is_some_and(|want| want != *client) {
                continue;
            }
            if now < pending.deadline_ms {
                if next_deadline.is_none_or(|cur| pending.deadline_ms < cur) {
                    next_deadline = Some(pending.deadline_ms);
                }
                continue;
            }
            let (max_attempts, reason) = match &pending.payload {
                RetxPayload::Frame(_) => (FOUR_WAY_MAX_ATTEMPTS, "4wh-timeout"),
                RetxPayload::Group(_) => (GROUP_KEY_MAX_ATTEMPTS, "group-key-timeout"),
            };
            if pending.attempts >= max_attempts {
                expired.push(((store_id.clone(), *client), reason));
                continue;
            }
            pending.attempts = pending.attempts.saturating_add(1);
            match &mut pending.payload {
                RetxPayload::Frame(frame) => {
                    to_send.push(frame.clone());
                    pending.deadline_ms = now.saturating_add(FOUR_WAY_TIMEOUT_MS);
                }
                RetxPayload::Group(group) => {
                    let rc = group.replay_counter.saturating_add(1);
                    group.replay_counter = rc;
                    pending.deadline_ms = now.saturating_add(GROUP_KEY_TIMEOUT_SUBSEQUENT_MS);
                    group_resends.push((group.clone(), rc));
                }
            }
            if next_deadline.is_none_or(|cur| pending.deadline_ms < cur) {
                next_deadline = Some(pending.deadline_ms);
            }
        }
        for (key, _) in &expired {
            map.remove(key);
        }
    }
    for ((_, client), reason) in expired {
        let mac = mac_str(&client);
        let _ = crate::users::kick_client(store, &mac, reason, now);
        for bssid in clear_group_rekey_for_client(store, client) {
            let bssid_s = mac_str(&bssid);
            let _ = notify_group_m1_to_all(store, bssid, &bssid_s, now);
        }
    }
    for frame in to_send {
        crate::dataplane::send_raw_client_frame(frame);
    }
    for (group, rc) in group_resends {
        let mac = mac_str(&group.client);
        store.set_tx_replay(&mac, rc, Some(now.saturating_add(300_000)));
        if let Ok(eth) = build_eapol_group_m1(&group, rc) {
            crate::dataplane::send_raw_client_frame(eapol_eth_to_80211(&eth));
        }
    }
    next_deadline
}

#[cfg(test)]
fn four_way_retransmit_tick_client(store: &StateStore, now: u64, client: [u8; 6]) {
    let _ = four_way_retransmit_sweep(store, now, Some(client));
}

#[cfg(test)]
fn four_way_retx_snapshot(store: &StateStore, client: [u8; 6]) -> Option<(Vec<u8>, u64, u8)> {
    FOUR_WAY_RETX.get().and_then(|m| {
        m.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&four_way_key(store, client))
            .and_then(|p| match &p.payload {
                RetxPayload::Frame(frame) => {
                    Some((frame.clone(), p.deadline_ms, p.attempts))
                }
                RetxPayload::Group(_) => None,
            })
    })
}

#[cfg(test)]
fn group_key_retx_snapshot(store: &StateStore, client: [u8; 6]) -> Option<(u64, u64, u8)> {
    FOUR_WAY_RETX.get().and_then(|m| {
        m.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&four_way_key(store, client))
            .and_then(|p| match &p.payload {
                RetxPayload::Group(g) => Some((g.replay_counter, p.deadline_ms, p.attempts)),
                RetxPayload::Frame(_) => None,
            })
    })
}

/// Start the controller-wide 4-way handshake retransmission sweeper.
pub fn spawn_four_way_sweeper(store: Arc<StateStore>) {
    if FOUR_WAY_SWEEPER_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        FOUR_WAY_SWEEPER_STARTED.store(false, Ordering::Release);
        return;
    };
    let notify = four_way_notify();
    handle.spawn(async move {
        loop {
            let now = crate::now_ms();
            let next_retx = four_way_retransmit_sweep(&store, now, None);
            let next_gtk = group_key_rotation_sweep(&store, now);
            let next = match (next_retx, next_gtk) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let sleep_ms = next.map_or(60_000, |at| at.saturating_sub(now).max(1));
            tokio::select! {
                () = tokio::time::sleep(std::time::Duration::from_millis(sleep_ms)) => {}
                () = notify.notified() => {}
            }
        }
    });
}

/// 802.11i PRF-512: iterated HMAC-SHA1 over A || 0x00 || B || counter.
/// # Panics
///
/// Panics if an internal invariant is violated.
#[must_use] pub fn prf512(pmk: &[u8], b: &[u8]) -> Vec<u8> {
    // 802.11i PRF-512: T0||T1||T2||T3 with HMAC-SHA1 counter i = 0..=3
    // appended after the data (hostapd sha1_prf starts counter at 0).
    let mut out = Vec::with_capacity(64);
    let mut msg = Vec::with_capacity(PRF_LABEL.len() + 1 + b.len() + 1);
    msg.extend_from_slice(PRF_LABEL);
    msg.push(0);
    msg.extend_from_slice(b);
    let base = msg.len();
    for i in 0u8..=3u8 {
        msg.push(i);
        let mut mac = <HmacSha1 as Mac>::new_from_slice(pmk).expect("pmk len");
        mac.update(&msg);
        out.extend_from_slice(&mac.finalize().into_bytes());
        msg.truncate(base);
    }
    out.truncate(64);
    out
}

/// PTK = PRF-512(PMK, "Pairwise key expansion",
///                Min(AA,SPA) || Max(AA,SPA) || Min(ANonce,SNonce) || Max(ANonce,SNonce))
/// Layout: KCK(0..16) KEK(16..32) TK(32..48).
#[must_use] pub fn derive_ptk(
    pmk: &[u8],
    aa: &[u8; 6],
    spa: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> [u8; 64] {
    let (a1, a2) = if aa.as_slice() <= spa.as_slice() {
        (aa.as_slice(), spa.as_slice())
    } else {
        (spa.as_slice(), aa.as_slice())
    };
    let (n1, n2) = if anonce.as_slice() <= snonce.as_slice() {
        (anonce.as_slice(), snonce.as_slice())
    } else {
        (snonce.as_slice(), anonce.as_slice())
    };
    let mut b = Vec::with_capacity(12 + 64);
    b.extend_from_slice(a1);
    b.extend_from_slice(a2);
    b.extend_from_slice(n1);
    b.extend_from_slice(n2);
    let out = prf512(pmk, &b);
    let mut ptk = [0u8; 64];
    ptk.copy_from_slice(&out);
    ptk
}

/// WPA2 PMK = PBKDF2-HMAC-SHA1(passphrase, ssid, 4096 iterations, 32 bytes).
/// # Panics
///
/// Panics if an internal invariant is violated.
#[must_use] pub fn pmk_from_psk(passphrase: &str, ssid: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA1,
        std::num::NonZeroU32::new(4096).unwrap(),
        ssid.as_bytes(),
        passphrase.as_bytes(),
        &mut out,
    );
    out
}

/// Parsed EAPoL-Key frame (starts at the 802.1X header: version, type, body length).
#[derive(Debug, Clone)]
pub struct EapolKey {
    /// True for message 1/3 (AP → client): nonce field is the `ANonce`.
    pub from_ap: bool,
    pub key_info: u16,
    pub replay: [u8; 8],
    pub nonce: [u8; 32],
    pub mic: [u8; 16],
    /// Full `EAPoL` frame (802.1X header onwards) with the MIC field zeroed —
    /// the input to the KCK MIC computation.
    pub frame_mic_zeroed: Vec<u8>,
}

impl EapolKey {
    #[must_use] pub fn parse(eapol: &[u8]) -> Option<EapolKey> {
        // 802.1X header: version(1) type(1)=EAPOL-Key(3) body_len(2)
        // Fixed part through the MIC field ends at 97; require it all.
        if eapol.len() < EAPOL_KEY_MIN_LEN || eapol[1] != 3 {
            return None;
        }
        let desc = eapol[4];
        if desc != EAPOL_KEY_DESC_RSN {
            return None; // RSN EAPoL-Key only (v2)
        }
        let key_info = u16::from_be_bytes([eapol[5], eapol[6]]);
        let replay: [u8; 8] = eapol[9..17].try_into().ok()?;
        let nonce: [u8; 32] = eapol[17..49].try_into().ok()?;
        let mic: [u8; 16] = eapol[81..97].try_into().ok()?;
        let mut frame = eapol.to_vec();
        frame[81..97].fill(0);
        Some(EapolKey {
            from_ap: false,
            key_info,
            replay,
            nonce,
            mic,
            frame_mic_zeroed: frame,
        })
    }

    #[must_use] pub fn with_direction(mut self, from_ap: bool) -> EapolKey {
        self.from_ap = from_ap;
        self
    }
}

/// Return the pairwise cipher indicated by the RSN IE in an EAPoL-Key frame.
/// Hostapd includes the client's RSN IE in M2 key data; a client offering a
/// single suite (e.g. GCMP-only) lets the controller pick the right split-MAC
/// cipher, while a dual-suite client defaults to CCMP to match hostapd's order.
#[must_use] pub fn eapol_pairwise_suite(eapol: &[u8]) -> Option<&'static str> {
    let kd = eapol_key_data(eapol)?;
    let mut i = 0usize;
    while i + 2 <= kd.len() {
        let tag = kd[i];
        let len = kd[i + 1] as usize;
        if i + 2 + len > kd.len() {
            break;
        }
        if tag == RSN_EID && len >= RSN_IE_MIN_LEN {
            let ie = &kd[i + 2..i + 2 + len];
            let count = u16::from_le_bytes([ie[6], ie[7]]) as usize;
            let mut ccmp = false;
            let mut gcmp = false;
            for j in 0..count {
                let off = 8 + j * 4;
                if off + 4 > ie.len() {
                    break;
                }
                if ie[off..off + 3] == RSN_OUI {
                    match ie[off + 3] {
                        CIPHER_SUITE_CCMP => ccmp = true,
                        CIPHER_SUITE_GCMP => gcmp = true,
                        _ => {}
                    }
                }
            }
            if gcmp && !ccmp {
                return Some("gcmp");
            }
            if ccmp {
                return Some("ccmp");
            }
        }
        i += 2 + len;
    }
    None
}

/// Extract the EAPOL-Key Key Data field (big-endian length at offset 97).
#[must_use] pub fn eapol_key_data(eapol: &[u8]) -> Option<&[u8]> {
    if eapol.len() < EAPOL_KEY_DATA_OFFSET || eapol[1] != 3 || eapol[4] != EAPOL_KEY_DESC_RSN {
        return None;
    }
    let len = u16::from_be_bytes([
        eapol[EAPOL_KEY_DATA_LEN_OFFSET],
        eapol[EAPOL_KEY_DATA_LEN_OFFSET + 1],
    ]) as usize;
    let end = EAPOL_KEY_DATA_OFFSET.checked_add(len)?;
    (end <= eapol.len()).then(|| &eapol[EAPOL_KEY_DATA_OFFSET..end])
}

/// 802.11 KDF-SHA256 (hostapd `sha256_prf_bits)`: HMAC-SHA256 over
/// `counter_le16` || label || data || `length_bits_le16`.
pub fn kdf_sha256(pmk: &[u8], label: &str, data: &[u8], out: &mut [u8]) {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, pmk);
    let length_le = ((out.len() as u16) * 8).to_le_bytes();
    let mut pos = 0usize;
    let mut counter = 1u16;
    while pos < out.len() {
        let mut msg = Vec::with_capacity(2 + label.len() + data.len() + 2);
        msg.extend_from_slice(&counter.to_le_bytes());
        msg.extend_from_slice(label.as_bytes());
        msg.extend_from_slice(data);
        msg.extend_from_slice(&length_le);
        let tag = ring::hmac::sign(&key, &msg);
        let take = (out.len() - pos).min(tag.as_ref().len());
        out[pos..pos + take].copy_from_slice(&tag.as_ref()[..take]);
        pos += take;
        counter = counter.wrapping_add(1);
    }
}

/// PTK derivation using HMAC-SHA-256 for WPA3/WPA2-SHA256 AKMs.
#[must_use] pub fn derive_ptk_sha256(
    pmk: &[u8],
    aa: &[u8; 6],
    spa: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> [u8; 64] {
    let (a1, a2) = if aa.as_slice() <= spa.as_slice() {
        (aa.as_slice(), spa.as_slice())
    } else {
        (spa.as_slice(), aa.as_slice())
    };
    let (n1, n2) = if anonce.as_slice() <= snonce.as_slice() {
        (anonce.as_slice(), snonce.as_slice())
    } else {
        (snonce.as_slice(), anonce.as_slice())
    };
    let mut b = Vec::with_capacity(12 + 64);
    b.extend_from_slice(a1);
    b.extend_from_slice(a2);
    b.extend_from_slice(n1);
    b.extend_from_slice(n2);
    let mut ptk = [0u8; 64];
    kdf_sha256(pmk, "Pairwise key expansion", &b, &mut ptk[..48]);
    ptk
}

fn aes_cmac_dbl(b: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let msb = b[0] >> 7;
    for i in 0..16 {
        out[i] = (b[i] << 1) | if i + 1 < 16 { b[i + 1] >> 7 } else { 0 };
    }
    if msb != 0 {
        out[15] ^= 0x87;
    }
    out
}

fn aes_cmac_xor(a: [u8; 16], b: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// AES-128-CMAC (RFC 4493), used by WPA2/WPA3-SHA256 EAPOL-Key MICs.
/// # Panics
///
/// Panics if an internal invariant is violated.
#[must_use] pub fn aes_cmac(kck: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes::{Aes128, Block};
    let cipher = Aes128::new_from_slice(kck).expect("kck len");
    let enc = |b: [u8; 16]| -> [u8; 16] {
        let mut blk = Block::from(b);
        cipher.encrypt_block(&mut blk);
        let mut out = [0u8; 16];
        out.copy_from_slice(&blk);
        out
    };
    let l = enc([0u8; 16]);
    let k1 = aes_cmac_dbl(l);
    let k2 = aes_cmac_dbl(k1);
    let n = if msg.is_empty() { 1 } else { (msg.len() + 15) / 16 };
    let complete = !msg.is_empty() && msg.len() % 16 == 0;
    let last: [u8; 16] = if complete {
        let off = (n - 1) * 16;
        aes_cmac_xor(k1, &msg[off..off + 16])
    } else {
        let off = (n - 1) * 16;
        let mut blk = [0u8; 16];
        let rem = msg.len() - off;
        blk[..rem].copy_from_slice(&msg[off..]);
        blk[rem] = 0x80;
        aes_cmac_xor(k2, &blk)
    };
    let mut x = [0u8; 16];
    for i in 0..n.saturating_sub(1) {
        let blk = &msg[i * 16..i * 16 + 16];
        x = enc(aes_cmac_xor(x, blk));
    }
    enc(aes_cmac_xor(x, &last))
}

#[must_use] pub fn verify_mic_cmac(kck: &[u8; 16], frame_mic_zeroed: &[u8], expected: &[u8; 16]) -> bool {
    let tag = aes_cmac(kck, frame_mic_zeroed);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= tag[i] ^ expected[i];
    }
    diff == 0
}

/// Verify an EAPoL-Key MIC using HMAC-SHA-256-128.
#[must_use] pub fn verify_mic_sha256(kck: &[u8; 16], frame_mic_zeroed: &[u8], expected: &[u8; 16]) -> bool {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, kck);
    let tag = ring::hmac::sign(&key, frame_mic_zeroed);
    let mut diff = 0u8;
    for (i, &e) in expected.iter().enumerate() {
        diff |= tag.as_ref()[i] ^ e;
    }
    diff == 0
}

/// Verify the KCK MIC of an EAPoL-Key frame (MIC field must be zeroed).
/// # Panics
///
/// Panics if an internal invariant is violated.
#[must_use] pub fn verify_mic(kck: &[u8; 16], frame_mic_zeroed: &[u8], expected: &[u8; 16]) -> bool {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(kck).expect("hmac key");
    mac.update(frame_mic_zeroed);
    let out = mac.finalize().into_bytes();
    // constant-time compare
    let mut diff = 0u8;
    for (a, b) in out.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn sign_mic_kind(kck: &[u8; 16], frame_mic_zeroed: &[u8], mic_kind: &str) -> [u8; 16] {
    match mic_kind {
        "cmac" => aes_cmac(kck, frame_mic_zeroed),
        "hmac-sha256" => {
            let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, kck);
            let tag = ring::hmac::sign(&key, frame_mic_zeroed);
            let mut out = [0u8; 16];
            out.copy_from_slice(&tag.as_ref()[..16]);
            out
        }
        _ => eapol_mic(kck, frame_mic_zeroed),
    }
}

fn verify_mic_kind(
    kck: &[u8; 16],
    frame_mic_zeroed: &[u8],
    expected: &[u8; 16],
    mic_kind: &str,
) -> bool {
    match mic_kind {
        "cmac" => verify_mic_cmac(kck, frame_mic_zeroed, expected),
        "hmac-sha256" => verify_mic_sha256(kck, frame_mic_zeroed, expected),
        _ => verify_mic(kck, frame_mic_zeroed, expected),
    }
}

/// CCMP header: PN (6) + key id byte; MIC 8 bytes appended after the payload.
/// AAD per 802.11-2016 Table 12-6 for `QoS` data without A4 (len 24 + 2-byte prefix).
#[allow(clippy::cast_ptr_alignment)] // _mm_loadu_si128/_mm_storeu_si128 accept unaligned pointers
#[cfg(target_arch = "x86_64")]
mod aesni {
    use core::arch::asm;
    use core::arch::x86_64::{__m128i, __m256i, _mm256_castsi256_si128, _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_set_m128i, _mm256_setzero_si256, _mm256_shuffle_epi32, _mm256_shuffle_epi8, _mm256_storeu_si256, _mm256_xor_si256, _mm_add_epi16, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_aeskeygenassist_si128, _mm_clmulepi64_si128, _mm_loadu_si128, _mm_set_epi32, _mm_setr_epi16, _mm_setr_epi8, _mm_setzero_si128, _mm_shuffle_epi32, _mm_shuffle_epi8, _mm_slli_epi64, _mm_slli_si128, _mm_srli_epi64, _mm_storeu_si128, _mm_unpacklo_epi64, _mm_xor_si128};

    #[derive(Clone, Copy)]
    pub(super) struct Key([__m128i; 11]);

    macro_rules! expand_round {
        ($keys:expr, $pos:expr, $round:expr) => {{
            let t = $keys[$pos - 1];
            let mut t2 = _mm_aeskeygenassist_si128(t, $round);
            t2 = _mm_shuffle_epi32(t2, 0xff);
            let mut t3 = _mm_slli_si128(t, 4);
            let mut t1 = _mm_xor_si128(t, t3);
            t3 = _mm_slli_si128(t3, 4);
            t1 = _mm_xor_si128(t1, t3);
            t3 = _mm_slli_si128(t3, 4);
            t1 = _mm_xor_si128(t1, t3);
            t1 = _mm_xor_si128(t1, t2);
            $keys[$pos] = t1;
        }};
    }

    #[target_feature(enable = "aes")]
    pub(super) unsafe fn expand_key(key: &[u8; 16]) -> Key {
        let mut keys = [_mm_setzero_si128(); 11];
        keys[0] = _mm_loadu_si128(key.as_ptr().cast::<__m128i>());
        expand_round!(keys, 1, 0x01);
        expand_round!(keys, 2, 0x02);
        expand_round!(keys, 3, 0x04);
        expand_round!(keys, 4, 0x08);
        expand_round!(keys, 5, 0x10);
        expand_round!(keys, 6, 0x20);
        expand_round!(keys, 7, 0x40);
        expand_round!(keys, 8, 0x80);
        expand_round!(keys, 9, 0x1B);
        expand_round!(keys, 10, 0x36);
        Key(keys)
    }

    macro_rules! enc_block {
        ($keys:expr, $b:expr) => {{
            let mut b = _mm_xor_si128($b, $keys[0]);
            b = _mm_aesenc_si128(b, $keys[1]);
            b = _mm_aesenc_si128(b, $keys[2]);
            b = _mm_aesenc_si128(b, $keys[3]);
            b = _mm_aesenc_si128(b, $keys[4]);
            b = _mm_aesenc_si128(b, $keys[5]);
            b = _mm_aesenc_si128(b, $keys[6]);
            b = _mm_aesenc_si128(b, $keys[7]);
            b = _mm_aesenc_si128(b, $keys[8]);
            b = _mm_aesenc_si128(b, $keys[9]);
            _mm_aesenclast_si128(b, $keys[10])
        }};
    }

    /// Encrypt one 16-byte AES block.
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn aes_encrypt_block(key: &Key, block: [u8; 16]) -> [u8; 16] {
        let keys = &key.0;
        let x = _mm_loadu_si128(block.as_ptr().cast::<__m128i>());
        let y = enc_block!(keys, x);
        let mut out = [0u8; 16];
        _mm_storeu_si128(out.as_mut_ptr().cast::<__m128i>(), y);
        out
    }

    /// Fused AES-CCM CBC-MAC + CTR. `src` and `dst` may alias (in-place).
    /// CBC-MAC is serial, so interleaving the independent CTR chain lets the
    /// out-of-order core hide the CTR AES work in the CBC-MAC latency slots.
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn ccmp_crypt_raw(
        key: &Key,
        nonce: &[u8; 13],
        aad: &[u8],
        len: usize,
        src: *const u8,
        dst: *mut u8,
        decrypt: bool,
    ) -> [u8; 8] {
        let keys = &key.0;
        let mut b0 = [0u8; 16];
        b0[0] = 0x59;
        b0[1..14].copy_from_slice(nonce);
        b0[14..16].copy_from_slice(&(len as u16).to_be_bytes());
        let mut a0 = [0u8; 16];
        a0[0] = 0x01;
        a0[1..14].copy_from_slice(nonce);
        let s0 = enc_block!(keys, _mm_loadu_si128(a0.as_ptr().cast::<__m128i>()));
        let mut cbc = enc_block!(keys, _mm_loadu_si128(b0.as_ptr().cast::<__m128i>()));
        // AAD is 26 bytes (QoS) or 24 bytes (non-QoS); avoid a memcpy call
        // for these fixed shapes.
        if aad.len() == 26 {
            let b = _mm_loadu_si128(aad.as_ptr().cast::<__m128i>());
            cbc = enc_block!(keys, _mm_xor_si128(cbc, b));
            let mut blk = [0u8; 16];
            blk[..10].copy_from_slice(&aad[16..26]);
            let b = _mm_loadu_si128(blk.as_ptr().cast::<__m128i>());
            cbc = enc_block!(keys, _mm_xor_si128(cbc, b));
        } else if aad.len() == 24 {
            let b = _mm_loadu_si128(aad.as_ptr().cast::<__m128i>());
            cbc = enc_block!(keys, _mm_xor_si128(cbc, b));
            let mut blk = [0u8; 16];
            blk[..8].copy_from_slice(&aad[16..24]);
            let b = _mm_loadu_si128(blk.as_ptr().cast::<__m128i>());
            cbc = enc_block!(keys, _mm_xor_si128(cbc, b));
        } else {
            let mut aoff = 0usize;
            while aoff < aad.len() {
                let mut blk = [0u8; 16];
                let n = (aad.len() - aoff).min(16);
                blk[..n].copy_from_slice(&aad[aoff..aoff + n]);
                let b = _mm_loadu_si128(blk.as_ptr().cast::<__m128i>());
                cbc = enc_block!(keys, _mm_xor_si128(cbc, b));
                aoff += n;
            }
        }
        let mut ctr_block = [0u8; 16];
        ctr_block[0] = 0x01;
        ctr_block[1..14].copy_from_slice(nonce);
        ctr_block[15] = 1;
        let mut ctr_vec = _mm_loadu_si128(ctr_block.as_ptr().cast::<__m128i>());
        // Big-endian 16-bit counter at bytes 14..16: adding 0x0100 in the
        // little-endian 16-bit lane increments byte 15 and carries into 14.
        let inc = _mm_setr_epi16(0, 0, 0, 0, 0, 0, 0, 0x0100u16 as i16);
        let mut off = 0usize;
        if decrypt {
            while off + 16 <= len {
                let ks = enc_block!(keys, ctr_vec);
                let c = _mm_loadu_si128(src.add(off).cast::<__m128i>());
                let p = _mm_xor_si128(c, ks);
                _mm_storeu_si128(dst.add(off).cast::<__m128i>(), p);
                cbc = enc_block!(keys, _mm_xor_si128(cbc, p));
                ctr_vec = _mm_add_epi16(ctr_vec, inc);
                off += 16;
            }
        } else {
            while off + 16 <= len {
                let ks = enc_block!(keys, ctr_vec);
                let p = _mm_loadu_si128(src.add(off).cast::<__m128i>());
                _mm_storeu_si128(dst.add(off).cast::<__m128i>(), _mm_xor_si128(p, ks));
                cbc = enc_block!(keys, _mm_xor_si128(cbc, p));
                ctr_vec = _mm_add_epi16(ctr_vec, inc);
                off += 16;
            }
        }
        if off < len {
            let rem = len - off;
            let mut inblock = [0u8; 16];
            for (i, slot) in inblock.iter_mut().enumerate().take(rem) {
                *slot = *src.add(off + i);
            }
            let ks = enc_block!(keys, ctr_vec);
            let mut kb = [0u8; 16];
            _mm_storeu_si128(kb.as_mut_ptr().cast::<__m128i>(), ks);
            if decrypt {
                let mut pt = [0u8; 16];
                for (i, slot) in pt.iter_mut().enumerate().take(rem) {
                    *slot = inblock[i] ^ kb[i];
                }
                for (i, &b) in pt.iter().enumerate().take(rem) {
                    *dst.add(off + i) = b;
                }
                let pb = _mm_loadu_si128(pt.as_ptr().cast::<__m128i>());
                cbc = enc_block!(keys, _mm_xor_si128(cbc, pb));
            } else {
                let mut ct = [0u8; 16];
                for (i, slot) in ct.iter_mut().enumerate().take(rem) {
                    *slot = inblock[i] ^ kb[i];
                }
                for (i, &b) in ct.iter().enumerate().take(rem) {
                    *dst.add(off + i) = b;
                }
                let pb = _mm_loadu_si128(inblock.as_ptr().cast::<__m128i>());
                cbc = enc_block!(keys, _mm_xor_si128(cbc, pb));
            }
        }
        let mut tag = [0u8; 16];
        _mm_storeu_si128(tag.as_mut_ptr().cast::<__m128i>(), cbc);
        let mut s0b = [0u8; 16];
        _mm_storeu_si128(s0b.as_mut_ptr().cast::<__m128i>(), s0);
        let mut mic = [0u8; 8];
        for i in 0..8 {
            mic[i] = tag[i] ^ s0b[i];
        }
        mic
    }

    /// Encrypt 4 equal-length CCMP payloads in place, interleaving their
    /// independent CBC-MAC/CTR chains to hide AES-NI latency. `len` must be
    /// a multiple of 16; returns the four 8-byte MICs.
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn ccmp_encrypt_batch4_in_place(
        keys: &[Key; 4],
        nonces: &[[u8; 13]; 4],
        aads: &[&[u8]; 4],
        bufs: &mut [&mut [u8]; 4],
    ) -> [[u8; 8]; 4] {
        let len = bufs[0].len();
        assert!(bufs.iter().all(|b| b.len() == len));
        assert!(len % 16 == 0);
        let mut cbc = [_mm_setzero_si128(); 4];
        let mut ctr = [_mm_setzero_si128(); 4];
        let mut s0 = [_mm_setzero_si128(); 4];
        let inc = _mm_setr_epi16(0, 0, 0, 0, 0, 0, 0, 0x0100u16 as i16);
        for j in 0..4 {
            let keys_j = &keys[j].0;
            let nonce = &nonces[j];
            let mut b0 = [0u8; 16];
            b0[0] = 0x59;
            b0[1..14].copy_from_slice(nonce);
            b0[14..16].copy_from_slice(&(len as u16).to_be_bytes());
            let mut a0 = [0u8; 16];
            a0[0] = 0x01;
            a0[1..14].copy_from_slice(nonce);
            s0[j] = enc_block!(keys_j, _mm_loadu_si128(a0.as_ptr().cast::<__m128i>()));
            let mut c = enc_block!(keys_j, _mm_loadu_si128(b0.as_ptr().cast::<__m128i>()));
            let aad = aads[j];
            if aad.len() == 26 {
                let b = _mm_loadu_si128(aad.as_ptr().cast::<__m128i>());
                c = enc_block!(keys_j, _mm_xor_si128(c, b));
                let mut blk = [0u8; 16];
                blk[..10].copy_from_slice(&aad[16..26]);
                let b = _mm_loadu_si128(blk.as_ptr().cast::<__m128i>());
                c = enc_block!(keys_j, _mm_xor_si128(c, b));
            } else {
                let mut aoff = 0usize;
                while aoff < aad.len() {
                    let mut blk = [0u8; 16];
                    let n = (aad.len() - aoff).min(16);
                    blk[..n].copy_from_slice(&aad[aoff..aoff + n]);
                    let b = _mm_loadu_si128(blk.as_ptr().cast::<__m128i>());
                    c = enc_block!(keys_j, _mm_xor_si128(c, b));
                    aoff += n;
                }
            }
            cbc[j] = c;
            let mut ctr_block = [0u8; 16];
            ctr_block[0] = 0x01;
            ctr_block[1..14].copy_from_slice(nonce);
            ctr_block[15] = 1;
            ctr[j] = _mm_loadu_si128(ctr_block.as_ptr().cast::<__m128i>());
        }
        let mut off = 0usize;
        while off + 16 <= len {
            let (p0, p1, p2, p3);
            {
                let k = &keys[0].0;
                let ks = enc_block!(k, ctr[0]);
                let p = _mm_loadu_si128(bufs[0].as_ptr().add(off).cast::<__m128i>());
                p0 = p;
                _mm_storeu_si128(
                    bufs[0].as_mut_ptr().add(off).cast::<__m128i>(),
                    _mm_xor_si128(p, ks),
                );
                cbc[0] = enc_block!(k, _mm_xor_si128(cbc[0], p));
                ctr[0] = _mm_add_epi16(ctr[0], inc);
            }
            {
                let k = &keys[1].0;
                let ks = enc_block!(k, ctr[1]);
                let p = _mm_loadu_si128(bufs[1].as_ptr().add(off).cast::<__m128i>());
                p1 = p;
                _mm_storeu_si128(
                    bufs[1].as_mut_ptr().add(off).cast::<__m128i>(),
                    _mm_xor_si128(p, ks),
                );
                cbc[1] = enc_block!(k, _mm_xor_si128(cbc[1], p));
                ctr[1] = _mm_add_epi16(ctr[1], inc);
            }
            {
                let k = &keys[2].0;
                let ks = enc_block!(k, ctr[2]);
                let p = _mm_loadu_si128(bufs[2].as_ptr().add(off).cast::<__m128i>());
                p2 = p;
                _mm_storeu_si128(
                    bufs[2].as_mut_ptr().add(off).cast::<__m128i>(),
                    _mm_xor_si128(p, ks),
                );
                cbc[2] = enc_block!(k, _mm_xor_si128(cbc[2], p));
                ctr[2] = _mm_add_epi16(ctr[2], inc);
            }
            {
                let k = &keys[3].0;
                let ks = enc_block!(k, ctr[3]);
                let p = _mm_loadu_si128(bufs[3].as_ptr().add(off).cast::<__m128i>());
                p3 = p;
                _mm_storeu_si128(
                    bufs[3].as_mut_ptr().add(off).cast::<__m128i>(),
                    _mm_xor_si128(p, ks),
                );
                cbc[3] = enc_block!(k, _mm_xor_si128(cbc[3], p));
                ctr[3] = _mm_add_epi16(ctr[3], inc);
            }
            let _ = (p0, p1, p2, p3);
            off += 16;
        }
        let mut out = [[0u8; 8]; 4];
        for j in 0..4 {
            let mut tag = [0u8; 16];
            _mm_storeu_si128(tag.as_mut_ptr().cast::<__m128i>(), cbc[j]);
            let mut s0b = [0u8; 16];
            _mm_storeu_si128(s0b.as_mut_ptr().cast::<__m128i>(), s0[j]);
            for i in 0..8 {
                out[j][i] = tag[i] ^ s0b[i];
            }
        }
        out
    }

    /// Encrypt four CCMP payloads of arbitrary length in place, interleaving
    /// their independent CBC-MAC and CTR chains to hide AES-NI latency.
    /// All four AADs must be 26-byte `QoS` AADs (the downlink hot path).
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn ccmp_encrypt_batch4_var_in_place(
        keys: &[Key; 4],
        nonces: &[[u8; 13]; 4],
        aads: &[[u8; 26]; 4],
        bufs: &mut [&mut [u8]; 4],
    ) -> [[u8; 8]; 4] {
        let lens = [bufs[0].len(), bufs[1].len(), bufs[2].len(), bufs[3].len()];
        let mut cbc = [_mm_setzero_si128(); 4];
        let mut ctr = [_mm_setzero_si128(); 4];
        let mut s0 = [_mm_setzero_si128(); 4];
        let inc = _mm_setr_epi16(0, 0, 0, 0, 0, 0, 0, 0x0100u16 as i16);
        for j in 0..4 {
            let keys_j = &keys[j].0;
            let nonce = &nonces[j];
            let mut b0 = [0u8; 16];
            b0[0] = 0x59;
            b0[1..14].copy_from_slice(nonce);
            b0[14..16].copy_from_slice(&(lens[j] as u16).to_be_bytes());
            let mut a0 = [0u8; 16];
            a0[0] = 0x01;
            a0[1..14].copy_from_slice(nonce);
            s0[j] = enc_block!(keys_j, _mm_loadu_si128(a0.as_ptr().cast::<__m128i>()));
            let mut c = enc_block!(keys_j, _mm_loadu_si128(b0.as_ptr().cast::<__m128i>()));
            let b = _mm_loadu_si128(aads[j].as_ptr().cast::<__m128i>());
            c = enc_block!(keys_j, _mm_xor_si128(c, b));
            let mut blk = [0u8; 16];
            blk[..10].copy_from_slice(&aads[j][16..26]);
            let b = _mm_loadu_si128(blk.as_ptr().cast::<__m128i>());
            c = enc_block!(keys_j, _mm_xor_si128(c, b));
            cbc[j] = c;
            let mut ctr_block = [0u8; 16];
            ctr_block[0] = 0x01;
            ctr_block[1..14].copy_from_slice(nonce);
            ctr_block[15] = 1;
            ctr[j] = _mm_loadu_si128(ctr_block.as_ptr().cast::<__m128i>());
        }
        let max_len = lens.iter().copied().max().unwrap_or(0);
        let mut off = 0usize;
        while off < max_len {
            for j in 0..4 {
                let len = lens[j];
                if off >= len {
                    continue;
                }
                let keys_j = &keys[j].0;
                let rem = len - off;
                let ks = enc_block!(keys_j, ctr[j]);
                let ptr = bufs[j].as_mut_ptr();
                if rem >= 16 {
                    let p = _mm_loadu_si128(ptr.add(off).cast::<__m128i>());
                    _mm_storeu_si128(ptr.add(off).cast::<__m128i>(), _mm_xor_si128(p, ks));
                    cbc[j] = enc_block!(keys_j, _mm_xor_si128(cbc[j], p));
                } else {
                    let mut inblock = [0u8; 16];
                    std::ptr::copy_nonoverlapping(ptr.add(off), inblock.as_mut_ptr(), rem);
                    let mut kb = [0u8; 16];
                    _mm_storeu_si128(kb.as_mut_ptr().cast::<__m128i>(), ks);
                    let mut ct = [0u8; 16];
                    for i in 0..rem {
                        ct[i] = inblock[i] ^ kb[i];
                    }
                    std::ptr::copy_nonoverlapping(ct.as_ptr(), ptr.add(off), rem);
                    let pb = _mm_loadu_si128(inblock.as_ptr().cast::<__m128i>());
                    cbc[j] = enc_block!(keys_j, _mm_xor_si128(cbc[j], pb));
                }
                ctr[j] = _mm_add_epi16(ctr[j], inc);
            }
            off += 16;
        }
        let mut out = [[0u8; 8]; 4];
        for j in 0..4 {
            let mut tag = [0u8; 16];
            _mm_storeu_si128(tag.as_mut_ptr().cast::<__m128i>(), cbc[j]);
            let mut s0b = [0u8; 16];
            _mm_storeu_si128(s0b.as_mut_ptr().cast::<__m128i>(), s0[j]);
            for i in 0..8 {
                out[j][i] = tag[i] ^ s0b[i];
            }
        }
        out
    }

    /// Decrypt four CCMP payloads of arbitrary length in place (ciphertext at
    /// `srcs[j]`, plaintext at `dsts[j]`), interleaving their independent
    /// CBC-MAC and CTR chains to hide AES-NI latency. All four AADs must be
    /// 26-byte `QoS` AADs (the uplink hot path).
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn ccmp_decrypt_batch4_var_into(
        keys: &[Key; 4],
        nonces: &[[u8; 13]; 4],
        aads: &[[u8; 26]; 4],
        srcs: &[*const u8; 4],
        lens: &[usize; 4],
        dsts: &mut [*mut u8; 4],
    ) -> [[u8; 8]; 4] {
        let mut cbc = [_mm_setzero_si128(); 4];
        let mut ctr = [_mm_setzero_si128(); 4];
        let mut s0 = [_mm_setzero_si128(); 4];
        let inc = _mm_setr_epi16(0, 0, 0, 0, 0, 0, 0, 0x0100u16 as i16);
        for j in 0..4 {
            let keys_j = &keys[j].0;
            let nonce = &nonces[j];
            let mut b0 = [0u8; 16];
            b0[0] = 0x59;
            b0[1..14].copy_from_slice(nonce);
            b0[14..16].copy_from_slice(&(lens[j] as u16).to_be_bytes());
            let mut a0 = [0u8; 16];
            a0[0] = 0x01;
            a0[1..14].copy_from_slice(nonce);
            s0[j] = enc_block!(keys_j, _mm_loadu_si128(a0.as_ptr().cast::<__m128i>()));
            let mut c = enc_block!(keys_j, _mm_loadu_si128(b0.as_ptr().cast::<__m128i>()));
            let b = _mm_loadu_si128(aads[j].as_ptr().cast::<__m128i>());
            c = enc_block!(keys_j, _mm_xor_si128(c, b));
            let mut blk = [0u8; 16];
            blk[..10].copy_from_slice(&aads[j][16..26]);
            let b = _mm_loadu_si128(blk.as_ptr().cast::<__m128i>());
            c = enc_block!(keys_j, _mm_xor_si128(c, b));
            cbc[j] = c;
            let mut ctr_block = [0u8; 16];
            ctr_block[0] = 0x01;
            ctr_block[1..14].copy_from_slice(nonce);
            ctr_block[15] = 1;
            ctr[j] = _mm_loadu_si128(ctr_block.as_ptr().cast::<__m128i>());
        }
        let max_len = lens.iter().copied().max().unwrap_or(0);
        let mut off = 0usize;
        while off < max_len {
            for j in 0..4 {
                let len = lens[j];
                if off >= len {
                    continue;
                }
                let keys_j = &keys[j].0;
                let rem = len - off;
                let ks = enc_block!(keys_j, ctr[j]);
                let src = srcs[j].add(off);
                let dst = dsts[j].add(off);
                if rem >= 16 {
                    let c = _mm_loadu_si128(src.cast::<__m128i>());
                    let p = _mm_xor_si128(c, ks);
                    _mm_storeu_si128(dst.cast::<__m128i>(), p);
                    cbc[j] = enc_block!(keys_j, _mm_xor_si128(cbc[j], p));
                } else {
                    let mut inblock = [0u8; 16];
                    std::ptr::copy_nonoverlapping(src, inblock.as_mut_ptr(), rem);
                    let mut kb = [0u8; 16];
                    _mm_storeu_si128(kb.as_mut_ptr().cast::<__m128i>(), ks);
                    let mut pt = [0u8; 16];
                    for i in 0..rem {
                        pt[i] = inblock[i] ^ kb[i];
                    }
                    std::ptr::copy_nonoverlapping(pt.as_ptr(), dst, rem);
                    let pb = _mm_loadu_si128(pt.as_ptr().cast::<__m128i>());
                    cbc[j] = enc_block!(keys_j, _mm_xor_si128(cbc[j], pb));
                }
                ctr[j] = _mm_add_epi16(ctr[j], inc);
            }
            off += 16;
        }
        let mut out = [[0u8; 8]; 4];
        for j in 0..4 {
            let mut tag = [0u8; 16];
            _mm_storeu_si128(tag.as_mut_ptr().cast::<__m128i>(), cbc[j]);
            let mut s0b = [0u8; 16];
            _mm_storeu_si128(s0b.as_mut_ptr().cast::<__m128i>(), s0[j]);
            for i in 0..8 {
                out[j][i] = tag[i] ^ s0b[i];
            }
        }
        out
    }

    #[inline]
    unsafe fn poly_reduce(v0: __m128i, v1: __m128i, v2: __m128i, v3: __m128i) -> __m128i {
        let v2 = _mm_xor_si128(
            _mm_xor_si128(v2, v0),
            _mm_xor_si128(
                _mm_xor_si128(_mm_srli_epi64(v0, 1), _mm_srli_epi64(v0, 2)),
                _mm_srli_epi64(v0, 7),
            ),
        );
        let v1 = _mm_xor_si128(
            _mm_xor_si128(v1, _mm_slli_epi64(v0, 63)),
            _mm_xor_si128(_mm_slli_epi64(v0, 62), _mm_slli_epi64(v0, 57)),
        );
        let v3 = _mm_xor_si128(
            _mm_xor_si128(v3, v1),
            _mm_xor_si128(
                _mm_xor_si128(_mm_srli_epi64(v1, 1), _mm_srli_epi64(v1, 2)),
                _mm_srli_epi64(v1, 7),
            ),
        );
        let v2 = _mm_xor_si128(
            _mm_xor_si128(v2, _mm_slli_epi64(v1, 63)),
            _mm_xor_si128(_mm_slli_epi64(v1, 62), _mm_slli_epi64(v1, 57)),
        );
        _mm_unpacklo_epi64(v2, v3)
    }

    #[inline]
    unsafe fn poly_mul(x: __m128i, h: __m128i) -> __m128i {
        let h0 = h;
        let h1 = _mm_shuffle_epi32(h, 0x0E);
        let h2 = _mm_xor_si128(h0, h1);
        let x0 = x;
        let x1 = _mm_shuffle_epi32(x, 0x0E);
        let x2 = _mm_xor_si128(x0, x1);
        let t0 = _mm_clmulepi64_si128(x0, h0, 0x00);
        let t1 = _mm_clmulepi64_si128(x0, h0, 0x11);
        let t2 = _mm_xor_si128(
            _mm_clmulepi64_si128(x2, h2, 0x00),
            _mm_xor_si128(t0, t1),
        );
        let v0 = t0;
        let v1 = _mm_xor_si128(_mm_shuffle_epi32(t0, 0x0E), t2);
        let v2 = _mm_xor_si128(t1, _mm_shuffle_epi32(t2, 0x0E));
        let v3 = _mm_shuffle_epi32(t1, 0x0E);
        poly_reduce(v0, v1, v2, v3)
    }

    #[derive(Clone, Copy)]
    pub(super) struct GcmPowers {
        pub(super) h0: [[u8; 16]; 16],
        pub(super) h2: [[u8; 16]; 16],
        pub(super) h0p: [[u8; 32]; 4],
        pub(super) h2p: [[u8; 32]; 4],
    }

    /// Precompute POLYVAL powers H^1..H^16 from the AES-GCM H = `E_K(0)`.
    #[target_feature(enable = "aes,pclmulqdq,ssse3")]
    pub(super) unsafe fn gcm_powers(key: &Key) -> GcmPowers {
        let h_ghash = aes_encrypt_block(key, [0u8; 16]);
        let mut h_rev = [0u8; 16];
        for i in 0..16 {
            h_rev[i] = h_ghash[15 - i];
        }
        // GHASH -> POLYVAL key conversion is mulX_POLYVAL(reverse(H)).
        let v = u128::from_le_bytes(h_rev);
        let v_hi = v >> 127;
        let v = (v << 1) ^ v_hi ^ (v_hi << 127) ^ (v_hi << 126) ^ (v_hi << 121);
        let h_poly = v.to_le_bytes();
        let h = _mm_loadu_si128(h_poly.as_ptr().cast::<__m128i>());
        let mut out = GcmPowers {
            h0: [[0u8; 16]; 16],
            h2: [[0u8; 16]; 16],
            h0p: [[0u8; 32]; 4],
            h2p: [[0u8; 32]; 4],
        };
        let mut cur = h;
        for i in 0..16 {
            _mm_storeu_si128(out.h0[i].as_mut_ptr().cast::<__m128i>(), cur);
            let cur1 = _mm_shuffle_epi32(cur, 0x0E);
            let cur2 = _mm_xor_si128(cur, cur1);
            _mm_storeu_si128(out.h2[i].as_mut_ptr().cast::<__m128i>(), cur2);
            cur = poly_mul(cur, h);
        }
        for p in 0..4 {
            let lo = 7 - 2 * p;
            let hi = 6 - 2 * p;
            out.h0p[p][..16].copy_from_slice(&out.h0[lo]);
            out.h0p[p][16..].copy_from_slice(&out.h0[hi]);
            out.h2p[p][..16].copy_from_slice(&out.h2[lo]);
            out.h2p[p][16..].copy_from_slice(&out.h2[hi]);
        }
        out
    }

    macro_rules! ghash_acc_block {
        ($acc0:expr, $acc1:expr, $acc2:expr, $x:expr, $h0:expr, $h2:expr) => {{
            let x = $x;
            let h0 = _mm_loadu_si128($h0.as_ptr().cast::<__m128i>());
            let h2 = _mm_loadu_si128($h2.as_ptr().cast::<__m128i>());
            let x0 = x;
            let x1 = _mm_shuffle_epi32(x, 0x0E);
            let x2 = _mm_xor_si128(x0, x1);
            $acc0 = _mm_xor_si128($acc0, _mm_clmulepi64_si128(x0, h0, 0x00));
            $acc1 = _mm_xor_si128($acc1, _mm_clmulepi64_si128(x0, h0, 0x11));
            $acc2 = _mm_xor_si128($acc2, _mm_clmulepi64_si128(x2, h2, 0x00));
        }};
    }

    #[target_feature(enable = "pclmulqdq,ssse3")]
    unsafe fn ghash_update_blocks(
        mut state: __m128i,
        blocks: *const u8,
        nblocks: usize,
        powers: &GcmPowers,
        rev: __m128i,
    ) -> __m128i {
        let h_power = _mm_loadu_si128(powers.h0[0].as_ptr().cast::<__m128i>());
        let mut block_idx = 0usize;
        while block_idx + 8 <= nblocks {
            let mut acc0 = _mm_setzero_si128();
            let mut acc1 = _mm_setzero_si128();
            let mut acc2 = _mm_setzero_si128();
            let block_ptr = blocks.add(block_idx * 16);
            let x0 = _mm_shuffle_epi8(
                _mm_loadu_si128(block_ptr.cast::<__m128i>()),
                rev,
            );
            ghash_acc_block!(
                acc0, acc1, acc2,
                _mm_xor_si128(x0, state),
                powers.h0[7], powers.h2[7]
            );
            ghash_acc_block!(
                acc0, acc1, acc2,
                _mm_shuffle_epi8(_mm_loadu_si128(block_ptr.add(16).cast::<__m128i>()), rev),
                powers.h0[6], powers.h2[6]
            );
            ghash_acc_block!(
                acc0, acc1, acc2,
                _mm_shuffle_epi8(_mm_loadu_si128(block_ptr.add(32).cast::<__m128i>()), rev),
                powers.h0[5], powers.h2[5]
            );
            ghash_acc_block!(
                acc0, acc1, acc2,
                _mm_shuffle_epi8(_mm_loadu_si128(block_ptr.add(48).cast::<__m128i>()), rev),
                powers.h0[4], powers.h2[4]
            );
            ghash_acc_block!(
                acc0, acc1, acc2,
                _mm_shuffle_epi8(_mm_loadu_si128(block_ptr.add(64).cast::<__m128i>()), rev),
                powers.h0[3], powers.h2[3]
            );
            ghash_acc_block!(
                acc0, acc1, acc2,
                _mm_shuffle_epi8(_mm_loadu_si128(block_ptr.add(80).cast::<__m128i>()), rev),
                powers.h0[2], powers.h2[2]
            );
            ghash_acc_block!(
                acc0, acc1, acc2,
                _mm_shuffle_epi8(_mm_loadu_si128(block_ptr.add(96).cast::<__m128i>()), rev),
                powers.h0[1], powers.h2[1]
            );
            ghash_acc_block!(
                acc0, acc1, acc2,
                _mm_shuffle_epi8(_mm_loadu_si128(block_ptr.add(112).cast::<__m128i>()), rev),
                powers.h0[0], powers.h2[0]
            );
            let t2 = _mm_xor_si128(acc2, _mm_xor_si128(acc0, acc1));
            let v0 = acc0;
            let v1 = _mm_xor_si128(_mm_shuffle_epi32(acc0, 0x0E), t2);
            let v2 = _mm_xor_si128(acc1, _mm_shuffle_epi32(t2, 0x0E));
            let v3 = _mm_shuffle_epi32(acc1, 0x0E);
            state = poly_reduce(v0, v1, v2, v3);
            block_idx += 8;
        }
        while block_idx < nblocks {
            let batch_count = (nblocks - block_idx).min(8);
            if batch_count == 1 {
                let lane = _mm_loadu_si128(blocks.add(block_idx * 16).cast::<__m128i>());
                let lane = _mm_xor_si128(_mm_shuffle_epi8(lane, rev), state);
                state = poly_mul(lane, h_power);
                block_idx += 1;
                continue;
            }
            let mut acc0 = _mm_setzero_si128();
            let mut acc1 = _mm_setzero_si128();
            let mut acc2 = _mm_setzero_si128();
            for sub_idx in 0..batch_count {
                let lane = _mm_shuffle_epi8(
                    _mm_loadu_si128(blocks.add((block_idx + sub_idx) * 16).cast::<__m128i>()),
                    rev,
                );
                let lane = if sub_idx == 0 { _mm_xor_si128(lane, state) } else { lane };
                let power_idx = batch_count - 1 - sub_idx;
                let h0 = _mm_loadu_si128(powers.h0[power_idx].as_ptr().cast::<__m128i>());
                let h2 = _mm_loadu_si128(powers.h2[power_idx].as_ptr().cast::<__m128i>());
                let x0 = lane;
                let x1 = _mm_shuffle_epi32(lane, 0x0E);
                let x2 = _mm_xor_si128(x0, x1);
                acc0 = _mm_xor_si128(acc0, _mm_clmulepi64_si128(x0, h0, 0x00));
                acc1 = _mm_xor_si128(acc1, _mm_clmulepi64_si128(x0, h0, 0x11));
                acc2 = _mm_xor_si128(acc2, _mm_clmulepi64_si128(x2, h2, 0x00));
            }
            let t2 = _mm_xor_si128(acc2, _mm_xor_si128(acc0, acc1));
            let v0 = acc0;
            let v1 = _mm_xor_si128(_mm_shuffle_epi32(acc0, 0x0E), t2);
            let v2 = _mm_xor_si128(acc1, _mm_shuffle_epi32(t2, 0x0E));
            let v3 = _mm_shuffle_epi32(acc1, 0x0E);
            state = poly_reduce(v0, v1, v2, v3);
            block_idx += batch_count;
        }
        state
    }

    #[target_feature(enable = "pclmulqdq,ssse3")]
    pub(super) unsafe fn ghash_pclmul(
        powers: &GcmPowers,
        aad: &[u8],
        ct: &[u8],
    ) -> [u8; 16] {
        let rev = _mm_setr_epi8(
            15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
        );
        let mut state = _mm_setzero_si128();
        if aad.len() <= 32 {
            if !aad.is_empty() {
                let mut padded = [0u8; 32];
                padded[..aad.len()].copy_from_slice(aad);
                let blocks = if aad.len() > 16 { 2 } else { 1 };
                state = ghash_update_blocks(state, padded.as_ptr(), blocks, powers, rev);
            }
        } else {
            let full = aad.len() / 16;
            state = ghash_update_blocks(state, aad.as_ptr(), full, powers, rev);
            let rem = aad.len() % 16;
            if rem > 0 {
                let mut tail = [0u8; 16];
                tail[..rem].copy_from_slice(&aad[full * 16..]);
                state = ghash_update_blocks(state, tail.as_ptr(), 1, powers, rev);
            }
        }
        let full = ct.len() / 16;
        let mut i = 0usize;
        while i + 16 <= full {
            let b = ct.as_ptr().add(i * 16);
            let mut acc0 = _mm_setzero_si128();
            let mut acc1 = _mm_setzero_si128();
            let mut acc2 = _mm_setzero_si128();
            macro_rules! block {
                ($p:expr, $state_xor:expr) => {{
                    let x = _mm_shuffle_epi8(
                        _mm_loadu_si128(b.add($p * 16).cast::<__m128i>()),
                        rev,
                    );
                    let x = if $state_xor { _mm_xor_si128(x, state) } else { x };
                    ghash_acc_block!(
                        acc0, acc1, acc2, x,
                        powers.h0[15 - $p], powers.h2[15 - $p]
                    );
                }};
            }
            block!(0, true);
            block!(1, false);
            block!(2, false);
            block!(3, false);
            block!(4, false);
            block!(5, false);
            block!(6, false);
            block!(7, false);
            block!(8, false);
            block!(9, false);
            block!(10, false);
            block!(11, false);
            block!(12, false);
            block!(13, false);
            block!(14, false);
            block!(15, false);
            let t2 = _mm_xor_si128(acc2, _mm_xor_si128(acc0, acc1));
            let v0 = acc0;
            let v1 = _mm_xor_si128(_mm_shuffle_epi32(acc0, 0x0E), t2);
            let v2 = _mm_xor_si128(acc1, _mm_shuffle_epi32(t2, 0x0E));
            let v3 = _mm_shuffle_epi32(acc1, 0x0E);
            state = poly_reduce(v0, v1, v2, v3);
            i += 16;
        }
        if i < full {
            state = ghash_update_blocks(state, ct.as_ptr().add(i * 16), full - i, powers, rev);
        }
        let rem = ct.len() % 16;
        if rem > 0 {
            let mut tail = [0u8; 16];
            tail[..rem].copy_from_slice(&ct[full * 16..]);
            state = ghash_update_blocks(state, tail.as_ptr(), 1, powers, rev);
        }
        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        lens[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
        state = ghash_update_blocks(state, lens.as_ptr(), 1, powers, rev);
        let mut out = [0u8; 16];
        _mm_storeu_si128(out.as_mut_ptr().cast::<__m128i>(), state);
        out.reverse();
        out
    }

    #[inline]
    #[target_feature(enable = "avx,avx2")]
    unsafe fn vaesenc256(a: __m256i, k: __m256i) -> __m256i {
        let out: __m256i;
        asm!(
            "vaesenc {0}, {0}, {1}",
            inout(ymm_reg) a => out,
            in(ymm_reg) k,
            options(pure, nomem, nostack)
        );
        out
    }

    #[inline]
    #[target_feature(enable = "avx,avx2")]
    unsafe fn vaesenclast256(a: __m256i, k: __m256i) -> __m256i {
        let out: __m256i;
        asm!(
            "vaesenclast {0}, {0}, {1}",
            inout(ymm_reg) a => out,
            in(ymm_reg) k,
            options(pure, nomem, nostack)
        );
        out
    }

    #[inline]
    #[target_feature(enable = "avx,avx2")]
    unsafe fn vpclmul256_00(a: __m256i, b: __m256i) -> __m256i {
        let out: __m256i;
        asm!(
            "vpclmulqdq {0}, {1}, {2}, 0",
            out(ymm_reg) out,
            in(ymm_reg) a,
            in(ymm_reg) b,
            options(pure, nomem, nostack)
        );
        out
    }

    #[inline]
    #[target_feature(enable = "avx,avx2")]
    unsafe fn vpclmul256_11(a: __m256i, b: __m256i) -> __m256i {
        let out: __m256i;
        asm!(
            "vpclmulqdq {0}, {1}, {2}, 17",
            out(ymm_reg) out,
            in(ymm_reg) a,
            in(ymm_reg) b,
            options(pure, nomem, nostack)
        );
        out
    }

    #[inline]
    unsafe fn xor_lanes(v: __m256i) -> __m128i {
        _mm_xor_si128(_mm256_castsi256_si128(v), _mm256_extracti128_si256(v, 1))
    }

    /// AES-GCM CTR using 256-bit VAES (two blocks per instruction).
    #[target_feature(enable = "aes,avx,avx2")]
    pub(super) unsafe fn gcm_ctr_xor_vaes_from(
        key: &Key,
        nonce: &[u8; 12],
        ctr_start: u32,
        len: usize,
        src: *const u8,
        dst: *mut u8,
    ) {
        let keys = &key.0;
        let n0 = i32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
        let n1 = i32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
        let n2 = i32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);
        macro_rules! k256 {
            ($i:expr) => {
                _mm256_set_m128i(keys[$i], keys[$i])
            };
        }
        macro_rules! ctr256 {
            ($c:expr) => {
                _mm256_set_m128i(
                    _mm_set_epi32(
                        ($c + 1).swap_bytes() as i32,
                        n2,
                        n1,
                        n0,
                    ),
                    _mm_set_epi32(($c).swap_bytes() as i32, n2, n1, n0),
                )
            };
        }
        macro_rules! round8 {
            ($r:expr, $b0:expr, $b1:expr, $b2:expr, $b3:expr, $b4:expr, $b5:expr, $b6:expr, $b7:expr) => {{
                let k = k256!($r);
                $b0 = vaesenc256($b0, k);
                $b1 = vaesenc256($b1, k);
                $b2 = vaesenc256($b2, k);
                $b3 = vaesenc256($b3, k);
                $b4 = vaesenc256($b4, k);
                $b5 = vaesenc256($b5, k);
                $b6 = vaesenc256($b6, k);
                $b7 = vaesenc256($b7, k);
            }};
        }
        let mut off = 0usize;
        let mut ctr: u32 = ctr_start;
        while off + 256 <= len {
            let k0 = k256!(0);
            let mut b0 = _mm256_xor_si256(ctr256!(ctr), k0);
            let mut b1 = _mm256_xor_si256(ctr256!(ctr + 2), k0);
            let mut b2 = _mm256_xor_si256(ctr256!(ctr + 4), k0);
            let mut b3 = _mm256_xor_si256(ctr256!(ctr + 6), k0);
            let mut b4 = _mm256_xor_si256(ctr256!(ctr + 8), k0);
            let mut b5 = _mm256_xor_si256(ctr256!(ctr + 10), k0);
            let mut b6 = _mm256_xor_si256(ctr256!(ctr + 12), k0);
            let mut b7 = _mm256_xor_si256(ctr256!(ctr + 14), k0);
            round8!(1, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(2, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(3, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(4, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(5, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(6, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(7, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(8, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(9, b0, b1, b2, b3, b4, b5, b6, b7);
            let k10 = k256!(10);
            b0 = vaesenclast256(b0, k10);
            b1 = vaesenclast256(b1, k10);
            b2 = vaesenclast256(b2, k10);
            b3 = vaesenclast256(b3, k10);
            b4 = vaesenclast256(b4, k10);
            b5 = vaesenclast256(b5, k10);
            b6 = vaesenclast256(b6, k10);
            b7 = vaesenclast256(b7, k10);
            for j in 0..8 {
                let p = _mm256_loadu_si256(src.add(off + j * 32).cast::<__m256i>());
                let b = match j {
                    0 => b0, 1 => b1, 2 => b2, 3 => b3,
                    4 => b4, 5 => b5, 6 => b6, _ => b7,
                };
                _mm256_storeu_si256(
                    dst.add(off + j * 32).cast::<__m256i>(),
                    _mm256_xor_si256(p, b),
                );
            }
            ctr = ctr.wrapping_add(16);
            off += 256;
        }
        macro_rules! round4 {
            ($r:expr, $b0:expr, $b1:expr, $b2:expr, $b3:expr) => {{
                let k = k256!($r);
                $b0 = vaesenc256($b0, k);
                $b1 = vaesenc256($b1, k);
                $b2 = vaesenc256($b2, k);
                $b3 = vaesenc256($b3, k);
            }};
        }
        while off + 128 <= len {
            let k0 = k256!(0);
            let mut b0 = _mm256_xor_si256(ctr256!(ctr), k0);
            let mut b1 = _mm256_xor_si256(ctr256!(ctr + 2), k0);
            let mut b2 = _mm256_xor_si256(ctr256!(ctr + 4), k0);
            let mut b3 = _mm256_xor_si256(ctr256!(ctr + 6), k0);
            round4!(1, b0, b1, b2, b3);
            round4!(2, b0, b1, b2, b3);
            round4!(3, b0, b1, b2, b3);
            round4!(4, b0, b1, b2, b3);
            round4!(5, b0, b1, b2, b3);
            round4!(6, b0, b1, b2, b3);
            round4!(7, b0, b1, b2, b3);
            round4!(8, b0, b1, b2, b3);
            round4!(9, b0, b1, b2, b3);
            let k10 = k256!(10);
            b0 = vaesenclast256(b0, k10);
            b1 = vaesenclast256(b1, k10);
            b2 = vaesenclast256(b2, k10);
            b3 = vaesenclast256(b3, k10);
            let p0 = _mm256_loadu_si256(src.add(off).cast::<__m256i>());
            let p1 = _mm256_loadu_si256(src.add(off + 32).cast::<__m256i>());
            let p2 = _mm256_loadu_si256(src.add(off + 64).cast::<__m256i>());
            let p3 = _mm256_loadu_si256(src.add(off + 96).cast::<__m256i>());
            _mm256_storeu_si256(dst.add(off).cast::<__m256i>(), _mm256_xor_si256(p0, b0));
            _mm256_storeu_si256(dst.add(off + 32).cast::<__m256i>(), _mm256_xor_si256(p1, b1));
            _mm256_storeu_si256(dst.add(off + 64).cast::<__m256i>(), _mm256_xor_si256(p2, b2));
            _mm256_storeu_si256(dst.add(off + 96).cast::<__m256i>(), _mm256_xor_si256(p3, b3));
            ctr = ctr.wrapping_add(8);
            off += 128;
        }
        while off + 64 <= len {
            let k0 = keys[0];
            let mut b0 = _mm_xor_si128(_mm_set_epi32(ctr.swap_bytes() as i32, n2, n1, n0), k0);
            let mut b1 = _mm_xor_si128(_mm_set_epi32(ctr.wrapping_add(1).swap_bytes() as i32, n2, n1, n0), k0);
            let mut b2 = _mm_xor_si128(_mm_set_epi32(ctr.wrapping_add(2).swap_bytes() as i32, n2, n1, n0), k0);
            let mut b3 = _mm_xor_si128(_mm_set_epi32(ctr.wrapping_add(3).swap_bytes() as i32, n2, n1, n0), k0);
            for &k in keys.iter().take(10).skip(1) {
                b0 = _mm_aesenc_si128(b0, k);
                b1 = _mm_aesenc_si128(b1, k);
                b2 = _mm_aesenc_si128(b2, k);
                b3 = _mm_aesenc_si128(b3, k);
            }
            let k10 = keys[10];
            b0 = _mm_aesenclast_si128(b0, k10);
            b1 = _mm_aesenclast_si128(b1, k10);
            b2 = _mm_aesenclast_si128(b2, k10);
            b3 = _mm_aesenclast_si128(b3, k10);
            let p0 = _mm_loadu_si128(src.add(off).cast::<__m128i>());
            let p1 = _mm_loadu_si128(src.add(off + 16).cast::<__m128i>());
            let p2 = _mm_loadu_si128(src.add(off + 32).cast::<__m128i>());
            let p3 = _mm_loadu_si128(src.add(off + 48).cast::<__m128i>());
            _mm_storeu_si128(dst.add(off).cast::<__m128i>(), _mm_xor_si128(p0, b0));
            _mm_storeu_si128(dst.add(off + 16).cast::<__m128i>(), _mm_xor_si128(p1, b1));
            _mm_storeu_si128(dst.add(off + 32).cast::<__m128i>(), _mm_xor_si128(p2, b2));
            _mm_storeu_si128(dst.add(off + 48).cast::<__m128i>(), _mm_xor_si128(p3, b3));
            ctr = ctr.wrapping_add(4);
            off += 64;
        }
        while off + 16 <= len {
            let b = _mm_set_epi32(ctr.swap_bytes() as i32, n2, n1, n0);
            let x = enc_block!(keys, b);
            let p = _mm_loadu_si128(src.add(off).cast::<__m128i>());
            _mm_storeu_si128(dst.add(off).cast::<__m128i>(), _mm_xor_si128(p, x));
            ctr = ctr.wrapping_add(1);
            off += 16;
        }
        if off < len {
            let n = len - off;
            let b = _mm_set_epi32(ctr.swap_bytes() as i32, n2, n1, n0);
            let x = enc_block!(keys, b);
            let mut kb = [0u8; 16];
            _mm_storeu_si128(kb.as_mut_ptr().cast::<__m128i>(), x);
            for (i, &k) in kb.iter().enumerate().take(n) {
                *dst.add(off + i) = *src.add(off + i) ^ k;
            }
        }
    }

    /// AES-GCM CTR using 256-bit VAES (two blocks per instruction).
    #[target_feature(enable = "aes,avx,avx2")]
    pub(super) unsafe fn gcm_ctr_xor_vaes(
        key: &Key,
        nonce: &[u8; 12],
        len: usize,
        src: *const u8,
        dst: *mut u8,
    ) {
        gcm_ctr_xor_vaes_from(key, nonce, 2, len, src, dst);
    }



    #[target_feature(enable = "avx,avx2")]
    unsafe fn ghash_tail_vpclmul(
        mut state: __m128i,
        blocks: *const u8,
        nblocks: usize,
        powers: &GcmPowers,
        rev: __m256i,
    ) -> __m128i {
        let mut acc0 = _mm256_setzero_si256();
        let mut acc1 = _mm256_setzero_si256();
        let mut acc2 = _mm256_setzero_si256();
        let pairs = nblocks / 2;
        for p in 0..pairs {
            let lo_idx = nblocks - 2 * p - 1; // exponent H^(n-2p) -> index -1
            let hi_idx = nblocks - 2 * p - 2; // exponent H^(n-2p-1)
            let mut x = _mm256_shuffle_epi8(
                _mm256_loadu_si256(blocks.add(p * 32).cast::<__m256i>()),
                rev,
            );
            if p == 0 {
                x = _mm256_xor_si256(
                    x,
                    _mm256_set_m128i(_mm_setzero_si128(), state),
                );
            }
            let h0 = _mm256_set_m128i(
                _mm_loadu_si128(powers.h0[hi_idx].as_ptr().cast::<__m128i>()),
                _mm_loadu_si128(powers.h0[lo_idx].as_ptr().cast::<__m128i>()),
            );
            let h2 = _mm256_set_m128i(
                _mm_loadu_si128(powers.h2[hi_idx].as_ptr().cast::<__m128i>()),
                _mm_loadu_si128(powers.h2[lo_idx].as_ptr().cast::<__m128i>()),
            );
            let x1 = _mm256_shuffle_epi32(x, 0x0E);
            let x2 = _mm256_xor_si256(x, x1);
            acc0 = _mm256_xor_si256(acc0, vpclmul256_00(x, h0));
            acc1 = _mm256_xor_si256(acc1, vpclmul256_11(x, h0));
            acc2 = _mm256_xor_si256(acc2, vpclmul256_00(x2, h2));
        }
        if pairs > 0 {
            let a0 = xor_lanes(acc0);
            let a1 = xor_lanes(acc1);
            let a2 = xor_lanes(acc2);
            let t2 = _mm_xor_si128(a2, _mm_xor_si128(a0, a1));
            let v0 = a0;
            let v1 = _mm_xor_si128(_mm_shuffle_epi32(a0, 0x0E), t2);
            let v2 = _mm_xor_si128(a1, _mm_shuffle_epi32(t2, 0x0E));
            let v3 = _mm_shuffle_epi32(a1, 0x0E);
            state = poly_reduce(v0, v1, v2, v3);
        }
        if nblocks % 2 == 1 {
            let x = _mm_shuffle_epi8(
                _mm_loadu_si128(blocks.add((nblocks - 1) * 16).cast::<__m128i>()),
                _mm256_castsi256_si128(rev),
            );
            let h = _mm_loadu_si128(powers.h0[0].as_ptr().cast::<__m128i>());
            if pairs == 0 {
                state = poly_mul(_mm_xor_si128(x, state), h);
            } else {
                // Pairs already include the final H factor for prior terms;
                // the remaining odd block contributes X_last * H.
                state = _mm_xor_si128(state, poly_mul(x, h));
            }
        }
        state
    }

    /// GHASH using 256-bit VPCLMULQDQ (two block products per instruction).
    #[target_feature(enable = "avx,avx2")]
    pub(super) unsafe fn ghash_vpclmul(
        powers: &GcmPowers,
        aad: &[u8],
        ct: &[u8],
    ) -> [u8; 16] {
        let rev128 = _mm_setr_epi8(
            15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
        );
        let rev = _mm256_set_m128i(rev128, rev128);
        let mut state = _mm_setzero_si128();
        for (di, data) in [aad, ct].into_iter().enumerate() {
            // AAD is 24/26 bytes: zero-pad it to 32 and process as one pair.
            if di == 0 && data.len() <= 32 {
                let mut padded = [0u8; 32];
                padded[..data.len()].copy_from_slice(data);
                let blocks = if data.len() > 16 { 2 } else { usize::from(!data.is_empty()) };
                if blocks > 0 {
                    state = ghash_tail_vpclmul(state, padded.as_ptr(), blocks, powers, rev);
                }
                continue;
            }
            let full = data.len() / 16;
            let mut i = 0usize;
            while i + 8 <= full {
                let b = data.as_ptr().add(i * 16);
                let mut acc0 = _mm256_setzero_si256();
                let mut acc1 = _mm256_setzero_si256();
                let mut acc2 = _mm256_setzero_si256();
                macro_rules! pair {
                    ($p:expr, $state_xor:expr) => {{
                        let mut x = _mm256_shuffle_epi8(
                            _mm256_loadu_si256(b.add($p * 32).cast::<__m256i>()),
                            rev,
                        );
                        if $state_xor {
                            x = _mm256_xor_si256(
                                x,
                                _mm256_set_m128i(_mm_setzero_si128(), state),
                            );
                        }
                        let h0 = _mm256_loadu_si256(
                            powers.h0p[$p].as_ptr().cast::<__m256i>()
                        );
                        let h2 = _mm256_loadu_si256(
                            powers.h2p[$p].as_ptr().cast::<__m256i>()
                        );
                        let x1 = _mm256_shuffle_epi32(x, 0x0E);
                        let x2 = _mm256_xor_si256(x, x1);
                        acc0 = _mm256_xor_si256(acc0, vpclmul256_00(x, h0));
                        acc1 = _mm256_xor_si256(acc1, vpclmul256_11(x, h0));
                        acc2 = _mm256_xor_si256(acc2, vpclmul256_00(x2, h2));
                    }};
                }
                pair!(0, true);
                pair!(1, false);
                pair!(2, false);
                pair!(3, false);
                let a0 = xor_lanes(acc0);
                let a1 = xor_lanes(acc1);
                let a2 = xor_lanes(acc2);
                let t2 = _mm_xor_si128(a2, _mm_xor_si128(a0, a1));
                let v0 = a0;
                let v1 = _mm_xor_si128(_mm_shuffle_epi32(a0, 0x0E), t2);
                let v2 = _mm_xor_si128(a1, _mm_shuffle_epi32(t2, 0x0E));
                let v3 = _mm_shuffle_epi32(a1, 0x0E);
                state = poly_reduce(v0, v1, v2, v3);
                i += 8;
            }
            if i < full {
                let rem = full - i;
                if rem >= 2 {
                    state = ghash_tail_vpclmul(
                        state,
                        data.as_ptr().add(i * 16),
                        rem,
                        powers,
                        rev,
                    );
                } else {
                    state = ghash_update_blocks(
                        state,
                        data.as_ptr().add(i * 16),
                        rem,
                        powers,
                        rev128,
                    );
                }
            }
            let rem = data.len() % 16;
            if rem > 0 {
                let mut tail = [0u8; 16];
                for k in 0..rem {
                    tail[k] = data[full * 16 + k];
                }
                state = ghash_update_blocks(state, tail.as_ptr(), 1, powers, rev128);
            }
        }
        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        lens[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
        state = ghash_update_blocks(state, lens.as_ptr(), 1, powers, rev128);
        let mut out = [0u8; 16];
        _mm_storeu_si128(out.as_mut_ptr().cast::<__m128i>(), state);
        out.reverse();
        out
    }

    /// AES-GCM CTR keystream (counter starts at 2), `src`/`dst` may alias.
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn gcm_ctr_xor_raw_from(
        key: &Key,
        nonce: &[u8; 12],
        ctr_start: u32,
        len: usize,
        src: *const u8,
        dst: *mut u8,
    ) {
        let keys = &key.0;
        let n0 = i32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
        let n1 = i32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
        let n2 = i32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);
        let mut off = 0usize;
        let mut ctr: u32 = ctr_start;
        macro_rules! round8 {
            ($r:expr, $b0:expr, $b1:expr, $b2:expr, $b3:expr, $b4:expr, $b5:expr, $b6:expr, $b7:expr) => {{
                let k = keys[$r];
                $b0 = _mm_aesenc_si128($b0, k);
                $b1 = _mm_aesenc_si128($b1, k);
                $b2 = _mm_aesenc_si128($b2, k);
                $b3 = _mm_aesenc_si128($b3, k);
                $b4 = _mm_aesenc_si128($b4, k);
                $b5 = _mm_aesenc_si128($b5, k);
                $b6 = _mm_aesenc_si128($b6, k);
                $b7 = _mm_aesenc_si128($b7, k);
            }};
        }
        while off + 128 <= len {
            let k0 = keys[0];
            let mut b0 = _mm_xor_si128(
                _mm_set_epi32(ctr.swap_bytes() as i32, n2, n1, n0),
                k0,
            );
            let mut b1 = _mm_xor_si128(
                _mm_set_epi32(ctr.wrapping_add(1).swap_bytes() as i32, n2, n1, n0),
                k0,
            );
            let mut b2 = _mm_xor_si128(
                _mm_set_epi32(ctr.wrapping_add(2).swap_bytes() as i32, n2, n1, n0),
                k0,
            );
            let mut b3 = _mm_xor_si128(
                _mm_set_epi32(ctr.wrapping_add(3).swap_bytes() as i32, n2, n1, n0),
                k0,
            );
            let mut b4 = _mm_xor_si128(
                _mm_set_epi32(ctr.wrapping_add(4).swap_bytes() as i32, n2, n1, n0),
                k0,
            );
            let mut b5 = _mm_xor_si128(
                _mm_set_epi32(ctr.wrapping_add(5).swap_bytes() as i32, n2, n1, n0),
                k0,
            );
            let mut b6 = _mm_xor_si128(
                _mm_set_epi32(ctr.wrapping_add(6).swap_bytes() as i32, n2, n1, n0),
                k0,
            );
            let mut b7 = _mm_xor_si128(
                _mm_set_epi32(ctr.wrapping_add(7).swap_bytes() as i32, n2, n1, n0),
                k0,
            );
            round8!(1, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(2, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(3, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(4, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(5, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(6, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(7, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(8, b0, b1, b2, b3, b4, b5, b6, b7);
            round8!(9, b0, b1, b2, b3, b4, b5, b6, b7);
            let k10 = keys[10];
            b0 = _mm_aesenclast_si128(b0, k10);
            b1 = _mm_aesenclast_si128(b1, k10);
            b2 = _mm_aesenclast_si128(b2, k10);
            b3 = _mm_aesenclast_si128(b3, k10);
            b4 = _mm_aesenclast_si128(b4, k10);
            b5 = _mm_aesenclast_si128(b5, k10);
            b6 = _mm_aesenclast_si128(b6, k10);
            b7 = _mm_aesenclast_si128(b7, k10);
            let p0 = _mm_loadu_si128(src.add(off).cast::<__m128i>());
            let p1 = _mm_loadu_si128(src.add(off + 16).cast::<__m128i>());
            let p2 = _mm_loadu_si128(src.add(off + 32).cast::<__m128i>());
            let p3 = _mm_loadu_si128(src.add(off + 48).cast::<__m128i>());
            let p4 = _mm_loadu_si128(src.add(off + 64).cast::<__m128i>());
            let p5 = _mm_loadu_si128(src.add(off + 80).cast::<__m128i>());
            let p6 = _mm_loadu_si128(src.add(off + 96).cast::<__m128i>());
            let p7 = _mm_loadu_si128(src.add(112 + off).cast::<__m128i>());
            _mm_storeu_si128(dst.add(off).cast::<__m128i>(), _mm_xor_si128(p0, b0));
            _mm_storeu_si128(dst.add(off + 16).cast::<__m128i>(), _mm_xor_si128(p1, b1));
            _mm_storeu_si128(dst.add(off + 32).cast::<__m128i>(), _mm_xor_si128(p2, b2));
            _mm_storeu_si128(dst.add(off + 48).cast::<__m128i>(), _mm_xor_si128(p3, b3));
            _mm_storeu_si128(dst.add(off + 64).cast::<__m128i>(), _mm_xor_si128(p4, b4));
            _mm_storeu_si128(dst.add(off + 80).cast::<__m128i>(), _mm_xor_si128(p5, b5));
            _mm_storeu_si128(dst.add(off + 96).cast::<__m128i>(), _mm_xor_si128(p6, b6));
            _mm_storeu_si128(dst.add(off + 112).cast::<__m128i>(), _mm_xor_si128(p7, b7));
            ctr = ctr.wrapping_add(8);
            off += 128;
        }
        while off + 64 <= len {
            let k0 = keys[0];
            let mut b0 = _mm_xor_si128(_mm_set_epi32(ctr.swap_bytes() as i32, n2, n1, n0), k0);
            let mut b1 = _mm_xor_si128(_mm_set_epi32(ctr.wrapping_add(1).swap_bytes() as i32, n2, n1, n0), k0);
            let mut b2 = _mm_xor_si128(_mm_set_epi32(ctr.wrapping_add(2).swap_bytes() as i32, n2, n1, n0), k0);
            let mut b3 = _mm_xor_si128(_mm_set_epi32(ctr.wrapping_add(3).swap_bytes() as i32, n2, n1, n0), k0);
            for &k in keys.iter().take(10).skip(1) {
                b0 = _mm_aesenc_si128(b0, k);
                b1 = _mm_aesenc_si128(b1, k);
                b2 = _mm_aesenc_si128(b2, k);
                b3 = _mm_aesenc_si128(b3, k);
            }
            let k10 = keys[10];
            b0 = _mm_aesenclast_si128(b0, k10);
            b1 = _mm_aesenclast_si128(b1, k10);
            b2 = _mm_aesenclast_si128(b2, k10);
            b3 = _mm_aesenclast_si128(b3, k10);
            let p0 = _mm_loadu_si128(src.add(off).cast::<__m128i>());
            let p1 = _mm_loadu_si128(src.add(off + 16).cast::<__m128i>());
            let p2 = _mm_loadu_si128(src.add(off + 32).cast::<__m128i>());
            let p3 = _mm_loadu_si128(src.add(off + 48).cast::<__m128i>());
            _mm_storeu_si128(dst.add(off).cast::<__m128i>(), _mm_xor_si128(p0, b0));
            _mm_storeu_si128(dst.add(off + 16).cast::<__m128i>(), _mm_xor_si128(p1, b1));
            _mm_storeu_si128(dst.add(off + 32).cast::<__m128i>(), _mm_xor_si128(p2, b2));
            _mm_storeu_si128(dst.add(off + 48).cast::<__m128i>(), _mm_xor_si128(p3, b3));
            ctr = ctr.wrapping_add(4);
            off += 64;
        }
        while off + 16 <= len {
            let b = _mm_set_epi32(ctr.swap_bytes() as i32, n2, n1, n0);
            let x = enc_block!(keys, b);
            let p = _mm_loadu_si128(src.add(off).cast::<__m128i>());
            _mm_storeu_si128(dst.add(off).cast::<__m128i>(), _mm_xor_si128(p, x));
            ctr = ctr.wrapping_add(1);
            off += 16;
        }
        if off < len {
            let n = len - off;
            let b = _mm_set_epi32(ctr.swap_bytes() as i32, n2, n1, n0);
            let x = enc_block!(keys, b);
            let mut kb = [0u8; 16];
            _mm_storeu_si128(kb.as_mut_ptr().cast::<__m128i>(), x);
            for (i, &k) in kb.iter().enumerate().take(n) {
                *dst.add(off + i) = *src.add(off + i) ^ k;
            }
        }
    }

    /// AES-GCM CTR keystream (counter starts at 2), `src`/`dst` may alias.
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn gcm_ctr_xor_raw(
        key: &Key,
        nonce: &[u8; 12],
        len: usize,
        src: *const u8,
        dst: *mut u8,
    ) {
        gcm_ctr_xor_raw_from(key, nonce, 2, len, src, dst);
    }



    #[inline]
    #[target_feature(enable = "avx,avx2")]
    unsafe fn ghash_8blocks_vpclmul(
        state: __m128i,
        b: *const u8,
        powers: &GcmPowers,
        rev: __m256i,
    ) -> __m128i {
        let mut acc0 = _mm256_setzero_si256();
        let mut acc1 = _mm256_setzero_si256();
        let mut acc2 = _mm256_setzero_si256();
        macro_rules! pair {
            ($p:expr, $state_xor:expr) => {{
                let mut x = _mm256_shuffle_epi8(
                    _mm256_loadu_si256(b.add($p * 32).cast::<__m256i>()),
                    rev,
                );
                if $state_xor {
                    x = _mm256_xor_si256(
                        x,
                        _mm256_set_m128i(_mm_setzero_si128(), state),
                    );
                }
                let h0 = _mm256_loadu_si256(powers.h0p[$p].as_ptr().cast::<__m256i>());
                let h2 = _mm256_loadu_si256(powers.h2p[$p].as_ptr().cast::<__m256i>());
                let x1 = _mm256_shuffle_epi32(x, 0x0E);
                let x2 = _mm256_xor_si256(x, x1);
                acc0 = _mm256_xor_si256(acc0, vpclmul256_00(x, h0));
                acc1 = _mm256_xor_si256(acc1, vpclmul256_11(x, h0));
                acc2 = _mm256_xor_si256(acc2, vpclmul256_00(x2, h2));
            }};
        }
        pair!(0, true);
        pair!(1, false);
        pair!(2, false);
        pair!(3, false);
        let a0 = xor_lanes(acc0);
        let a1 = xor_lanes(acc1);
        let a2 = xor_lanes(acc2);
        let t2 = _mm_xor_si128(a2, _mm_xor_si128(a0, a1));
        let v0 = a0;
        let v1 = _mm_xor_si128(_mm_shuffle_epi32(a0, 0x0E), t2);
        let v2 = _mm_xor_si128(a1, _mm_shuffle_epi32(t2, 0x0E));
        let v3 = _mm_shuffle_epi32(a1, 0x0E);
        poly_reduce(v0, v1, v2, v3)
    }

    /// Fused AES-GCM CTR + GHASH using 256-bit VAES/VPCLMUL over 128-byte
    /// chunks so AES and CLMUL work overlap in the out-of-order window.
    #[target_feature(enable = "aes,avx,avx2")]
    pub(super) unsafe fn gcm_crypt_vaes(
        key: &Key,
        powers: &GcmPowers,
        nonce: &[u8; 12],
        aad: &[u8],
        src: *const u8,
        dst: *mut u8,
        len: usize,
        decrypt: bool,
    ) -> [u8; 16] {
        let keys = &key.0;
        let n0 = i32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
        let n1 = i32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
        let n2 = i32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);
        macro_rules! k256 {
            ($i:expr) => {
                _mm256_set_m128i(keys[$i], keys[$i])
            };
        }
        macro_rules! ctr256 {
            ($c:expr) => {
                _mm256_set_m128i(
                    _mm_set_epi32(($c + 1).swap_bytes() as i32, n2, n1, n0),
                    _mm_set_epi32(($c).swap_bytes() as i32, n2, n1, n0),
                )
            };
        }
        macro_rules! round4 {
            ($r:expr, $b0:expr, $b1:expr, $b2:expr, $b3:expr) => {{
                let k = k256!($r);
                $b0 = vaesenc256($b0, k);
                $b1 = vaesenc256($b1, k);
                $b2 = vaesenc256($b2, k);
                $b3 = vaesenc256($b3, k);
            }};
        }
        let rev128 = _mm_setr_epi8(
            15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
        );
        let rev = _mm256_set_m128i(rev128, rev128);
        let mut state = _mm_setzero_si128();
        if !aad.is_empty() {
            let mut padded = [0u8; 32];
            let n = aad.len().min(32);
            padded[..n].copy_from_slice(&aad[..n]);
            let blocks = if aad.len() > 16 { 2 } else { 1 };
            state = ghash_tail_vpclmul(state, padded.as_ptr(), blocks, powers, rev);
        }
        let mut off = 0usize;
        let mut ctr: u32 = 2;
        while off + 128 <= len {
            if decrypt {
                // Ciphertext must be hashed before in-place decryption
                // overwrites it; the next iteration's CTR can still overlap
                // this GHASH on the AES/CLMUL pipes.
                state = ghash_8blocks_vpclmul(state, src.add(off), powers, rev);
            } else if off > 0 {
                // Software pipeline: hash the previous ciphertext chunk while
                // this chunk's CTR keystream is being generated.
                state = ghash_8blocks_vpclmul(state, dst.add(off - 128), powers, rev);
            }
            let k0 = k256!(0);
            let mut b0 = _mm256_xor_si256(ctr256!(ctr), k0);
            let mut b1 = _mm256_xor_si256(ctr256!(ctr + 2), k0);
            let mut b2 = _mm256_xor_si256(ctr256!(ctr + 4), k0);
            let mut b3 = _mm256_xor_si256(ctr256!(ctr + 6), k0);
            round4!(1, b0, b1, b2, b3);
            round4!(2, b0, b1, b2, b3);
            round4!(3, b0, b1, b2, b3);
            round4!(4, b0, b1, b2, b3);
            round4!(5, b0, b1, b2, b3);
            round4!(6, b0, b1, b2, b3);
            round4!(7, b0, b1, b2, b3);
            round4!(8, b0, b1, b2, b3);
            round4!(9, b0, b1, b2, b3);
            let k10 = k256!(10);
            b0 = vaesenclast256(b0, k10);
            b1 = vaesenclast256(b1, k10);
            b2 = vaesenclast256(b2, k10);
            b3 = vaesenclast256(b3, k10);
            let p0 = _mm256_loadu_si256(src.add(off).cast::<__m256i>());
            let p1 = _mm256_loadu_si256(src.add(off + 32).cast::<__m256i>());
            let p2 = _mm256_loadu_si256(src.add(off + 64).cast::<__m256i>());
            let p3 = _mm256_loadu_si256(src.add(off + 96).cast::<__m256i>());
            _mm256_storeu_si256(dst.add(off).cast::<__m256i>(), _mm256_xor_si256(p0, b0));
            _mm256_storeu_si256(dst.add(off + 32).cast::<__m256i>(), _mm256_xor_si256(p1, b1));
            _mm256_storeu_si256(dst.add(off + 64).cast::<__m256i>(), _mm256_xor_si256(p2, b2));
            _mm256_storeu_si256(dst.add(off + 96).cast::<__m256i>(), _mm256_xor_si256(p3, b3));
            ctr = ctr.wrapping_add(8);
            off += 128;
        }
        if !decrypt && off > 0 {
            state = ghash_8blocks_vpclmul(state, dst.add(off - 128), powers, rev);
        }
        let rem = len - off;
        if rem > 0 {
            let full = rem / 16;
            let rb = rem % 16;
            if decrypt {
                if full >= 2 {
                    state = ghash_tail_vpclmul(state, src.add(off), full, powers, rev);
                } else if full == 1 {
                    state = ghash_update_blocks(state, src.add(off), 1, powers, rev128);
                }
                if rb > 0 {
                    let mut tail = [0u8; 16];
                    for (i, slot) in tail.iter_mut().enumerate().take(rb) {
                        *slot = *src.add(off + full * 16 + i);
                    }
                    state = ghash_update_blocks(state, tail.as_ptr(), 1, powers, rev128);
                }
                gcm_ctr_xor_vaes_from(key, nonce, ctr, rem, src.add(off), dst.add(off));
            } else {
                gcm_ctr_xor_vaes_from(key, nonce, ctr, rem, src.add(off), dst.add(off));
                if full >= 2 {
                    state = ghash_tail_vpclmul(state, dst.add(off), full, powers, rev);
                } else if full == 1 {
                    state = ghash_update_blocks(state, dst.add(off), 1, powers, rev128);
                }
                if rb > 0 {
                    let mut tail = [0u8; 16];
                    for (i, slot) in tail.iter_mut().enumerate().take(rb) {
                        *slot = *dst.add(off + full * 16 + i);
                    }
                    state = ghash_update_blocks(state, tail.as_ptr(), 1, powers, rev128);
                }
            }
        }
        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        lens[8..].copy_from_slice(&((len as u64) * 8).to_be_bytes());
        state = ghash_update_blocks(state, lens.as_ptr(), 1, powers, rev128);
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[12..16].copy_from_slice(&1u32.to_be_bytes());
        let s_tag = aes_encrypt_block(key, j0);
        let mut gh = [0u8; 16];
        _mm_storeu_si128(gh.as_mut_ptr().cast::<__m128i>(), state);
        gh.reverse();
        let mut tag = [0u8; 16];
        for (slot, (&g, &s)) in tag.iter_mut().zip(gh.iter().zip(s_tag.iter())) {
            *slot = g ^ s;
        }
        tag
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn aesni_available() -> bool {
    is_x86_feature_detected!("aes")
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn key_slot(tk: &[u8; 16]) -> usize {
    let a = u64::from_ne_bytes(tk[0..8].try_into().unwrap());
    let b = u64::from_ne_bytes(tk[8..16].try_into().unwrap());
    ((a ^ b.rotate_left(17)) as usize) & 15
}

#[cfg(target_arch = "x86_64")]
type AesKeyCacheEntry = Option<([u8; 16], aesni::Key)>;

thread_local! {
    static AES_KEY_CACHE: RefCell<[AesKeyCacheEntry; 16]> =
        const { RefCell::new([None; 16]) };
}

/// Return a cached AES-NI key schedule for TK. Frames from the same client
/// hit a direct-mapped TLS slot; key expansion is never repeated per frame.
#[cfg(target_arch = "x86_64")]
#[inline]
fn with_aesni_key<R>(tk: &[u8; 16], f: impl FnOnce(&aesni::Key) -> R) -> R {
    AES_KEY_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let slot = &mut cache[key_slot(tk)];
        if !matches!(slot, Some((bytes, _)) if bytes == tk) {
            let key = unsafe { aesni::expand_key(tk) };
            *slot = Some((*tk, key));
        }
        let (_, key) = slot.as_ref().unwrap();
        f(key)
    })
}

#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
struct GcmCtx {
    key: aesni::Key,
    powers: aesni::GcmPowers,
}

#[cfg(target_arch = "x86_64")]
type GcmCtxCacheEntry = Option<([u8; 16], GcmCtx)>;

thread_local! {
    static GCM_CTX_CACHE: RefCell<[GcmCtxCacheEntry; 16]> =
        const { RefCell::new([None; 16]) };
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn with_gcm_ctx<R>(
    tk: &[u8; 16],
    f: impl FnOnce(&aesni::Key, &aesni::GcmPowers) -> R,
) -> R {
    GCM_CTX_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let slot = &mut cache[key_slot(tk)];
        if !matches!(slot, Some((bytes, _)) if bytes == tk) {
            let key = unsafe { aesni::expand_key(tk) };
            let powers = unsafe { aesni::gcm_powers(&key) };
            *slot = Some((*tk, GcmCtx { key, powers }));
        }
        let (_, ctx) = slot.as_ref().unwrap();
        f(&ctx.key, &ctx.powers)
    })
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn have_pclmul() -> bool {
    static FLAG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FLAG.get_or_init(|| {
        is_x86_feature_detected!("pclmulqdq") && is_x86_feature_detected!("ssse3")
    })
}
#[cfg(target_arch = "x86_64")]
#[inline]
fn have_vaes_vpclmul() -> bool {
    static FLAG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FLAG.get_or_init(|| {
        is_x86_feature_detected!("avx2")
            && is_x86_feature_detected!("vaes")
            && is_x86_feature_detected!("vpclmulqdq")
    })
}

fn ccmp_aad_encrypt(
    fc: u16,
    a2: impl std::borrow::Borrow<[u8; 6]>,
    qos_tid: u8,
    a1: impl std::borrow::Borrow<[u8; 6]>,
    a3: impl std::borrow::Borrow<[u8; 6]>,
    sc: u16,
) -> [u8; 26] {
        let a2 = std::borrow::Borrow::<[u8; 6]>::borrow(&a2);
        let a1 = std::borrow::Borrow::<[u8; 6]>::borrow(&a1);
        let a3 = std::borrow::Borrow::<[u8; 6]>::borrow(&a3);
    // 802.11-2016 CCMP AAD: 2-byte length || masked FC || A1 || A2 || A3 ||
    // masked SC || QoS control.
    let len_a: u16 = 24;
    let mut mask_fc = fc & !0x3800;
    if (fc & 0x000c) != 0 {
        mask_fc &= !0x0070;
    }
    mask_fc &= !0x8000;
    mask_fc |= 0x4000;
    let mut aad = [0u8; 26];
    aad[0..2].copy_from_slice(&len_a.to_be_bytes());
    aad[2..4].copy_from_slice(&mask_fc.to_le_bytes());
    aad[4..10].copy_from_slice(a1);
    aad[10..16].copy_from_slice(a2);
    aad[16..22].copy_from_slice(a3);
    aad[22..24].copy_from_slice(&(sc & 0x000f).to_le_bytes());
    aad[24] = qos_tid & 0x0f;
    aad[25] = 0;
    aad
}

fn gcmp_aad_encrypt(
    fc: u16,
    a2: impl std::borrow::Borrow<[u8; 6]>,
    qos_tid: u8,
    a1: impl std::borrow::Borrow<[u8; 6]>,
    a3: impl std::borrow::Borrow<[u8; 6]>,
    sc: u16,
) -> [u8; 24] {
        let a2 = std::borrow::Borrow::<[u8; 6]>::borrow(&a2);
        let a1 = std::borrow::Borrow::<[u8; 6]>::borrow(&a1);
        let a3 = std::borrow::Borrow::<[u8; 6]>::borrow(&a3);
    // GCMP AAD is the masked 802.11 header without CCMP's 2-byte length
    // prefix: FC || A1 || A2 || A3 || masked SC || QoS control (if QoS).
    let mut mask_fc = fc & !0x3800;
    if (fc & 0x000c) != 0 {
        mask_fc &= !0x0070;
    }
    mask_fc &= !0x8000;
    mask_fc |= 0x4000;
    let mut aad = [0u8; 24];
    aad[0..2].copy_from_slice(&mask_fc.to_le_bytes());
    aad[2..8].copy_from_slice(a1);
    aad[8..14].copy_from_slice(a2);
    aad[14..20].copy_from_slice(a3);
    aad[20..22].copy_from_slice(&(sc & 0x000f).to_le_bytes());
    aad[22] = qos_tid & 0x0f;
    aad[23] = 0;
    aad
}

fn ccmp_nonce(qos_tid: u8, a2: impl std::borrow::Borrow<[u8; 6]>, pn: u64) -> [u8; 13] {
        let a2 = std::borrow::Borrow::<[u8; 6]>::borrow(&a2);
    let mut nonce = [0u8; 13];
    nonce[0] = qos_tid;
    nonce[1..7].copy_from_slice(a2);
    nonce[7..13].copy_from_slice(&pn.to_be_bytes()[2..8]);
    nonce
}

#[cfg(test)]
fn ccmp_encrypt_crypto(
    tk: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) -> [u8; 8] {
    #[cfg(target_arch = "x86_64")]
    if aesni_available() {
        return with_aesni_key(tk, |key| unsafe {
            aesni::ccmp_crypt_raw(
                key,
                nonce,
                aad,
                plaintext.len(),
                plaintext.as_ptr(),
                out.as_mut_ptr(),
                false,
            )
        });
    }
    ccmp_encrypt_crypto_generic(tk, nonce, aad, plaintext, out)
}

/// Encrypt `buf` in place (plaintext -> ciphertext), returning the 8-byte MIC.
fn ccmp_encrypt_in_place(
    tk: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 8] {
    #[cfg(target_arch = "x86_64")]
    if aesni_available() {
        return with_aesni_key(tk, |key| unsafe {
            aesni::ccmp_crypt_raw(
                key,
                nonce,
                aad,
                buf.len(),
                buf.as_ptr(),
                buf.as_mut_ptr(),
                false,
            )
        });
    }
    let plain = buf.to_vec();
    ccmp_encrypt_crypto_generic(tk, nonce, aad, &plain, buf)
}

fn ccmp_encrypt_crypto_generic(
    tk: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut [u8],
) -> [u8; 8] {
    let cipher = aes::Aes128::new_from_slice(tk).expect("tk len");
    let mut b0 = [0u8; 16];
    b0[0] = 0x59;
    b0[1..14].copy_from_slice(nonce);
    b0[14..16].copy_from_slice(&(plaintext.len() as u16).to_be_bytes());
    let mut x = [0u8; 16];
    cipher.encrypt_block(Block::from_mut_slice(&mut b0));
    x.copy_from_slice(&b0);
    let mut aoff = 0usize;
    while aoff < aad.len() {
        let mut blk = [0u8; 16];
        let n = (aad.len() - aoff).min(16);
        blk[..n].copy_from_slice(&aad[aoff..aoff + n]);
        for i in 0..16 {
            x[i] ^= blk[i];
        }
        let mut b = Block::from(x);
        cipher.encrypt_block(&mut b);
        x.copy_from_slice(&b);
        aoff += n;
    }
    let mut poff = 0usize;
    while poff < plaintext.len() {
        let mut blk = [0u8; 16];
        let n = (plaintext.len() - poff).min(16);
        blk[..n].copy_from_slice(&plaintext[poff..poff + n]);
        for i in 0..16 {
            x[i] ^= blk[i];
        }
        let mut b = Block::from(x);
        cipher.encrypt_block(&mut b);
        x.copy_from_slice(&b);
        poff += n;
    }
    let tag: [u8; 8] = x[..8].try_into().unwrap();
    let mut ctr_block = [0u8; 16];
    ctr_block[0] = 0x01;
    ctr_block[1..14].copy_from_slice(nonce);
    let mut s0 = Block::from(ctr_block);
    cipher.encrypt_block(&mut s0);
    let mut mic = [0u8; 8];
    for i in 0..8 {
        mic[i] = tag[i] ^ s0[i];
    }
    for (i, chunk) in plaintext.chunks(16).enumerate() {
        let mut ctr = ctr_block;
        let c = (i as u16 + 1).to_be_bytes();
        ctr[14] = c[0];
        ctr[15] = c[1];
        let mut b = Block::from(ctr);
        cipher.encrypt_block(&mut b);
        for (j, byte) in chunk.iter().enumerate() {
            out[i * 16 + j] = byte ^ b[j];
        }
    }
    mic
}

#[must_use] pub fn ccmp_encrypt_fc(
    tk: &[u8; 16],
    fc: u16,
    pn: u64,
    a2: &[u8; 6],
    qos_tid: u8,
    a1: &[u8; 6],
    a3: &[u8; 6],
    sc: u16,
    plaintext: &[u8],
) -> Vec<u8> {
    let aad = ccmp_aad_encrypt(fc, a2, qos_tid, a1, a3, sc);
    let nonce = ccmp_nonce(qos_tid, a2, pn);
    let mut out = Vec::with_capacity(8 + plaintext.len() + 8);
    let be = pn.to_be_bytes();
    out.extend_from_slice(&[be[7], be[6], 0, 0x20, be[5], be[4], be[3], be[2]]);
    let start = out.len();
    out.extend_from_slice(plaintext);
    let mic = ccmp_encrypt_in_place(tk, &nonce, &aad, &mut out[start..]);
    out.extend_from_slice(&mic);
    out
}

/// Downlink CCMP encrypt (AP → client: From DS=1, Protected).
#[must_use] pub fn ccmp_encrypt(
    tk: &[u8; 16],
    pn: u64,
    a2: &[u8; 6],
    qos_tid: u8,
    a1: &[u8; 6],
    a3: &[u8; 6],
    sc: u16,
    plaintext: &[u8],
) -> Vec<u8> {
    ccmp_encrypt_fc(tk, 0x4288, pn, a2, qos_tid, a1, a3, sc, plaintext)
}

/// Decrypt a protected 802.11 `QoS` data frame (3-address, CCMP-128).
/// Returns the decrypted LLC/SNAP payload if the MIC verifies.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn ccmp_decrypt(tk: &[u8; 16], frame: &[u8]) -> Result<Vec<u8>, &'static str> {
    ccmp_decrypt_pn(tk, frame).map(|(pt, _pn)| pt)
}

/// Like [`ccmp_decrypt`], also returning the 48-bit PN for replay checks.
struct CcmpFrame<'a> {
    pn: u64,
    nonce: [u8; 13],
    aad: [u8; 26],
    aad_len: usize,
    ct: &'a [u8],
    mic: &'a [u8],
}

fn parse_ccmp_frame(frame: &[u8]) -> Result<CcmpFrame<'_>, &'static str> {
    if frame.len() < 24 + 8 + 8 {
        return Err("short frame");
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    if fc & 0x4000 == 0 {
        return Err("not protected");
    }
    let to_ds = fc & 0x0100 != 0;
    let from_ds = fc & 0x0200 != 0;
    if to_ds && from_ds {
        return Err("4-address not supported");
    }
    let qos = (fc & 0x000c) == 0x0008 && (fc & 0x0080) != 0;
    let mut hdr_len = if qos { 26 } else { 24 };
    // 802.11-2020 §9.2.4.1.10/§9.2.4.6: +HTC (Order bit) adds a 4-octet HT
    // Control field to QoS Data frames, before the CCMP header.
    if qos && fc & 0x8000 != 0 {
        hdr_len += 4;
    }
    if frame.len() < hdr_len + 8 + 8 {
        return Err("short frame");
    }
    let a1: [u8; 6] = frame[4..10].try_into().unwrap();
    let a2: [u8; 6] = frame[10..16].try_into().unwrap();
    let a3: [u8; 6] = frame[16..22].try_into().unwrap();
    let sc = u16::from_le_bytes([frame[22], frame[23]]);
    let qos_ctl = if qos {
        u16::from_le_bytes([frame[24], frame[25]])
    } else {
        0
    };
    let ccmp = &frame[hdr_len..hdr_len + 8];
    if ccmp[3] & 0x20 == 0 {
        return Err("no ext IV");
    }
    let pn0 = ccmp[0];
    let pn1 = ccmp[1];
    let pn2 = ccmp[4];
    let pn3 = ccmp[5];
    let pn4 = ccmp[6];
    let pn5 = ccmp[7];
    let pn: u64 = (u64::from(pn5) << 40)
        | (u64::from(pn4) << 32)
        | (u64::from(pn3) << 24)
        | (u64::from(pn2) << 16)
        | (u64::from(pn1) << 8)
        | u64::from(pn0);

    let tid = if qos { (qos_ctl & 0x0f) as u8 } else { 0 };
    let mut nonce = [0u8; 13];
    nonce[0] = tid;
    nonce[1..7].copy_from_slice(&a2);
    nonce[7..13].copy_from_slice(&[pn5, pn4, pn3, pn2, pn1, pn0]);

    let mut fc_masked = fc & !0x3800;
    if (fc & 0x000c) != 0 {
        fc_masked &= !0x0070;
    }
    fc_masked &= !0x8000;
    fc_masked |= 0x4000;
    let aad_len_field: u16 = if qos { 24 } else { 22 };
    let mut aad = [0u8; 26];
    aad[0..2].copy_from_slice(&aad_len_field.to_be_bytes());
    aad[2..4].copy_from_slice(&fc_masked.to_le_bytes());
    aad[4..10].copy_from_slice(&a1);
    aad[10..16].copy_from_slice(&a2);
    aad[16..22].copy_from_slice(&a3);
    aad[22..24].copy_from_slice(&(sc & 0x000f).to_le_bytes());
    if qos {
        aad[24] = (qos_ctl & 0x000f) as u8;
        aad[25] = 0;
    }
    let aad_len = if qos { 26 } else { 24 };
    let ct = &frame[hdr_len + 8..frame.len() - 8];
    let mic = &frame[frame.len() - 8..];
    Ok(CcmpFrame { pn, nonce, aad, aad_len, ct, mic })
}

fn ccmp_decrypt_crypto(tk: &[u8; 16], p: &CcmpFrame<'_>) -> Result<Vec<u8>, &'static str> {
    #[cfg(target_arch = "x86_64")]
    if aesni_available() {
        let mut plaintext = vec![0u8; p.ct.len()];
        let mic = with_aesni_key(tk, |key| unsafe {
            aesni::ccmp_crypt_raw(
                key,
                &p.nonce,
                &p.aad[..p.aad_len],
                p.ct.len(),
                p.ct.as_ptr(),
                plaintext.as_mut_ptr(),
                true,
            )
        });
        if mic != p.mic[..8] {
            return Err("mic mismatch");
        }
        return Ok(plaintext);
    }
    ccmp_decrypt_crypto_generic(tk, p)
}

fn ccmp_decrypt_crypto_generic(tk: &[u8; 16], p: &CcmpFrame<'_>) -> Result<Vec<u8>, &'static str> {
    let cipher = aes::Aes128::new_from_slice(tk).map_err(|_| "bad tk")?;
    let mut ctr_block = [0u8; 16];
    ctr_block[0] = 0x01;
    ctr_block[1..14].copy_from_slice(&p.nonce);
    let mut plaintext = Vec::with_capacity(p.ct.len());
    for (i, chunk) in p.ct.chunks(16).enumerate() {
        let mut ctr = ctr_block;
        let c = (i as u16 + 1).to_be_bytes();
        ctr[14] = c[0];
        ctr[15] = c[1];
        let mut b = Block::from(ctr);
        cipher.encrypt_block(&mut b);
        for (j, byte) in chunk.iter().enumerate() {
            plaintext.push(byte ^ b[j]);
        }
    }
    let mut b0 = [0u8; 16];
    b0[0] = 0x59;
    b0[1..14].copy_from_slice(&p.nonce);
    b0[14..16].copy_from_slice(&(plaintext.len() as u16).to_be_bytes());
    let mut x = [0u8; 16];
    cipher.encrypt_block(Block::from_mut_slice(&mut b0));
    x.copy_from_slice(&b0);
    let mut aoff = 0usize;
    let aad = &p.aad[..p.aad_len];
    while aoff < aad.len() {
        let mut blk = [0u8; 16];
        let n = (aad.len() - aoff).min(16);
        blk[..n].copy_from_slice(&aad[aoff..aoff + n]);
        for i in 0..16 {
            x[i] ^= blk[i];
        }
        let mut b = Block::from(x);
        cipher.encrypt_block(&mut b);
        x.copy_from_slice(&b);
        aoff += n;
    }
    let mut poff = 0usize;
    while poff < plaintext.len() {
        let mut blk = [0u8; 16];
        let n = (plaintext.len() - poff).min(16);
        blk[..n].copy_from_slice(&plaintext[poff..poff + n]);
        for i in 0..16 {
            x[i] ^= blk[i];
        }
        let mut b = Block::from(x);
        cipher.encrypt_block(&mut b);
        x.copy_from_slice(&b);
        poff += n;
    }
    let tag: [u8; 8] = x[..8].try_into().unwrap();
    let mut s0_block = ctr_block;
    s0_block[14] = 0;
    s0_block[15] = 0;
    let mut s0 = Block::from(s0_block);
    cipher.encrypt_block(&mut s0);
    let mut expected = [0u8; 8];
    for i in 0..8 {
        expected[i] = tag[i] ^ s0[i];
    }
    if expected != p.mic {
        return Err("mic mismatch");
    }
    Ok(plaintext)
}

/// Like [`ccmp_decrypt`], also returning the 48-bit PN for replay checks.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn ccmp_decrypt_pn(tk: &[u8; 16], frame: &[u8]) -> Result<(Vec<u8>, u64), &'static str> {
    let p = parse_ccmp_frame(frame)?;
    let pt = ccmp_decrypt_crypto(tk, &p)?;
    Ok((pt, p.pn))
}

/// Decrypt a protected CCMP frame directly into `out` (must hold at least the
/// ciphertext length). Returns the 48-bit PN after MIC verification.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn ccmp_decrypt_pn_into(
    tk: &[u8; 16],
    frame: &[u8],
    out: &mut [u8],
) -> Result<u64, &'static str> {
    let p = parse_ccmp_frame(frame)?;
    if out.len() < p.ct.len() {
        return Err("short output buffer");
    }
    #[cfg(target_arch = "x86_64")]
    if aesni_available() {
        let mic = with_aesni_key(tk, |key| unsafe {
            aesni::ccmp_crypt_raw(
                key,
                &p.nonce,
                &p.aad[..p.aad_len],
                p.ct.len(),
                p.ct.as_ptr(),
                out.as_mut_ptr(),
                true,
            )
        });
        if mic != p.mic[..8] {
            return Err("mic mismatch");
        }
        return Ok(p.pn);
    }
    let pt = ccmp_decrypt_crypto_generic(tk, &p)?;
    out[..pt.len()].copy_from_slice(&pt);
    Ok(p.pn)
}

/// Decrypt four protected CCMP frames with the same TK directly into their
/// output buffers, returning the 48-bit PNs. All frames must be `QoS` frames.
/// # Errors
///
/// Returns an error when any frame is malformed or any MIC fails.
pub fn ccmp_decrypt_batch4_into(
    tk: &[u8; 16],
    frames: &[&[u8]; 4],
    outs: &mut [&mut [u8]; 4],
) -> Result<[u64; 4], &'static str> {
    let parsed = [
        parse_ccmp_frame(frames[0])?,
        parse_ccmp_frame(frames[1])?,
        parse_ccmp_frame(frames[2])?,
        parse_ccmp_frame(frames[3])?,
    ];
    let mut pns = [0u64; 4];
    for j in 0..4 {
        if outs[j].len() < parsed[j].ct.len() {
            return Err("short output buffer");
        }
        pns[j] = parsed[j].pn;
    }
    let all_qos = parsed.iter().all(|p| p.aad_len == 26);
    #[cfg(target_arch = "x86_64")]
    if all_qos && aesni_available() {
        let key = with_aesni_key(tk, |k| *k);
        let keys = [key; 4];
        let mut nonces = [[0u8; 13]; 4];
        let mut aads = [[0u8; 26]; 4];
        let mut srcs = [std::ptr::null(); 4];
        let mut lens = [0usize; 4];
        let mut dsts = [std::ptr::null_mut(); 4];
        for j in 0..4 {
            nonces[j] = parsed[j].nonce;
            aads[j].copy_from_slice(&parsed[j].aad[..26]);
            srcs[j] = parsed[j].ct.as_ptr();
            lens[j] = parsed[j].ct.len();
            dsts[j] = outs[j].as_mut_ptr();
        }
        let tags = unsafe {
            aesni::ccmp_decrypt_batch4_var_into(&keys, &nonces, &aads, &srcs, &lens, &mut dsts)
        };
        for j in 0..4 {
            if tags[j] != parsed[j].mic[..8] {
                return Err("mic mismatch");
            }
        }
        return Ok(pns);
    }
    for j in 0..4 {
        pns[j] = ccmp_decrypt_pn_into(tk, frames[j], outs[j])?;
    }
    Ok(pns)
}

/// Build a complete encrypted `QoS` data frame (downlink AP → client).
#[must_use] pub fn build_downlink_frame(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    dst: &[u8; 6],
    payload: &[u8],
) -> Vec<u8> {
    build_downlink_frame_qos(tk, pn, bssid, sta, src, dst, 0, 0, payload)
}

/// Build an unprotected downlink `QoS` data frame for an open BSS. Same
/// header layout as the protected builder, without a CCMP/GCMP header/MIC.
#[must_use] pub fn build_downlink_frame_open_qos(
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    sc: u16,
    tid: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(32 + payload.len());
    write_downlink_frame_open_qos_into(bssid, sta, src, sc, tid, payload, &mut frame);
    frame
}

/// Reuse-buffer variant of [`build_downlink_frame_open_qos`] for the
/// dataplane hot path.
pub fn write_downlink_frame_open_qos_into(
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    sc: u16,
    tid: u8,
    payload: &[u8],
    out: &mut Vec<u8>,
) {
    let fc: u16 = 0x0288; // FromDS, QoS data, unprotected
    let total = 32 + payload.len();
    let start = out.len();
    out.reserve(total);
    unsafe {
        let base = out.as_mut_ptr().add(start);
        std::ptr::copy_nonoverlapping(fc.to_le_bytes().as_ptr(), base, 2);
        std::ptr::write_bytes(base.add(2), 0, 2);
        std::ptr::copy_nonoverlapping(sta.as_ptr(), base.add(4), 6);
        std::ptr::copy_nonoverlapping(bssid.as_ptr(), base.add(10), 6);
        std::ptr::copy_nonoverlapping(src.as_ptr(), base.add(16), 6);
        std::ptr::copy_nonoverlapping(sc.to_le_bytes().as_ptr(), base.add(22), 2);
        *base.add(24) = tid & 0x0f;
        *base.add(25) = 0;
        std::ptr::copy_nonoverlapping(
            [0xAAu8, 0xAA, 0x03, 0x00, 0x00, 0x00].as_ptr(),
            base.add(26),
            6,
        );
        std::ptr::copy_nonoverlapping(payload.as_ptr(), base.add(32), payload.len());
        out.set_len(start + total);
    }
}

/// Like [`build_downlink_frame`], with an explicit sequence-control field
/// and `QoS` TID. The controller owns both the PN and the sequence number for
/// split-MAC downlink frames so the CCMP AAD matches what the client sees.
#[must_use] pub fn build_downlink_frame_qos(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    dst: &[u8; 6],
    sc: u16,
    tid: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(34 + 6 + payload.len() + 8);
    write_downlink_frame_qos_into(tk, pn, bssid, sta, src, dst, sc, tid, payload, &mut frame);
    frame
}

/// Reuse-buffer variant of [`build_downlink_frame_qos`].
pub fn write_downlink_frame_qos_into(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    _dst: &[u8; 6],
    sc: u16,
    tid: u8,
    payload: &[u8],
    out: &mut Vec<u8>,
) {
    let fc: u16 = 0x4288;
    let body_len = 6 + payload.len();
    let total = 34 + body_len + 8;
    let aad = ccmp_aad_encrypt(fc, bssid, tid, sta, src, sc);
    let nonce = ccmp_nonce(tid, bssid, pn);
    let start = out.len();
    out.reserve(total);
    unsafe {
        let base = out.as_mut_ptr().add(start);
        std::ptr::copy_nonoverlapping(fc.to_le_bytes().as_ptr(), base, 2);
        std::ptr::write_bytes(base.add(2), 0, 2);
        std::ptr::copy_nonoverlapping(sta.as_ptr(), base.add(4), 6);
        std::ptr::copy_nonoverlapping(bssid.as_ptr(), base.add(10), 6);
        std::ptr::copy_nonoverlapping(src.as_ptr(), base.add(16), 6);
        std::ptr::copy_nonoverlapping(sc.to_le_bytes().as_ptr(), base.add(22), 2);
        *base.add(24) = tid & 0x0f;
        *base.add(25) = 0;
        let be = pn.to_be_bytes();
        std::ptr::copy_nonoverlapping(
            [be[7], be[6], 0, 0x20, be[5], be[4], be[3], be[2]].as_ptr(),
            base.add(26),
            8,
        );
        std::ptr::copy_nonoverlapping(
            [0xAAu8, 0xAA, 0x03, 0x00, 0x00, 0x00].as_ptr(),
            base.add(34),
            6,
        );
        std::ptr::copy_nonoverlapping(payload.as_ptr(), base.add(40), payload.len());
        let body = std::slice::from_raw_parts_mut(base.add(34), body_len);
        let mic = ccmp_encrypt_in_place(tk, &nonce, &aad, body);
        std::ptr::copy_nonoverlapping(mic.as_ptr(), base.add(34 + body_len), 8);
        out.set_len(start + total);
    }
}
/// One downlink CCMP frame for the four-way batch encryptor.
pub struct CcmpDownlinkBatchFrame<'a> {
    pub tk: &'a [u8; 16],
    pub pn: u64,
    pub bssid: &'a [u8; 6],
    pub sta: &'a [u8; 6],
    pub src: [u8; 6],
    pub sc: u16,
    pub tid: u8,
    pub payload: &'a [u8],
}

/// Build and encrypt four downlink CCMP `QoS` frames in parallel, appending each
/// complete 802.11 MPDU to its corresponding output buffer. Interleaving the
/// four independent CBC-MAC chains hides AES-NI round latency on small frames.
pub fn write_downlink_ccmp_batch_qos_into(
    frames: &[CcmpDownlinkBatchFrame<'_>; 4],
    out: &mut [Vec<u8>; 4],
) {
    let fc: u16 = 0x4288;
    let mut starts = [0usize; 4];
    let mut body_lens = [0usize; 4];
    let mut aads = [[0u8; 26]; 4];
    let mut nonces = [[0u8; 13]; 4];
    for j in 0..4 {
        let f = &frames[j];
        let body_len = 6 + f.payload.len();
        let total = 34 + body_len + 8;
        aads[j] = ccmp_aad_encrypt(fc, f.bssid, f.tid, f.sta, f.src, f.sc);
        nonces[j] = ccmp_nonce(f.tid, f.bssid, f.pn);
        let start = out[j].len();
        out[j].reserve(total);
        unsafe {
            let base = out[j].as_mut_ptr().add(start);
            std::ptr::copy_nonoverlapping(fc.to_le_bytes().as_ptr(), base, 2);
            std::ptr::write_bytes(base.add(2), 0, 2);
            std::ptr::copy_nonoverlapping(f.sta.as_ptr(), base.add(4), 6);
            std::ptr::copy_nonoverlapping(f.bssid.as_ptr(), base.add(10), 6);
            std::ptr::copy_nonoverlapping(f.src.as_ptr(), base.add(16), 6);
            std::ptr::copy_nonoverlapping(f.sc.to_le_bytes().as_ptr(), base.add(22), 2);
            *base.add(24) = f.tid & 0x0f;
            *base.add(25) = 0;
            let be = f.pn.to_be_bytes();
            std::ptr::copy_nonoverlapping(
                [be[7], be[6], 0, 0x20, be[5], be[4], be[3], be[2]].as_ptr(),
                base.add(26),
                8,
            );
            std::ptr::copy_nonoverlapping(
                [0xAAu8, 0xAA, 0x03, 0x00, 0x00, 0x00].as_ptr(),
                base.add(34),
                6,
            );
            std::ptr::copy_nonoverlapping(f.payload.as_ptr(), base.add(40), f.payload.len());
            out[j].set_len(start + 34 + body_len);
        }
        starts[j] = start;
        body_lens[j] = body_len;
    }
    let mut mics = [[0u8; 8]; 4];
    let mut used_aesni = false;
    #[cfg(target_arch = "x86_64")]
    if aesni_available() {
        let keys = [
            with_aesni_key(frames[0].tk, |k| *k),
            with_aesni_key(frames[1].tk, |k| *k),
            with_aesni_key(frames[2].tk, |k| *k),
            with_aesni_key(frames[3].tk, |k| *k),
        ];
        let (o0, rest) = out.split_at_mut(1);
        let (o1, rest) = rest.split_at_mut(1);
        let (o2, o3) = rest.split_at_mut(1);
        let mut bufs: [&mut [u8]; 4] = [
            &mut o0[0][starts[0] + 34..starts[0] + 34 + body_lens[0]],
            &mut o1[0][starts[1] + 34..starts[1] + 34 + body_lens[1]],
            &mut o2[0][starts[2] + 34..starts[2] + 34 + body_lens[2]],
            &mut o3[0][starts[3] + 34..starts[3] + 34 + body_lens[3]],
        ];
        mics = unsafe {
            aesni::ccmp_encrypt_batch4_var_in_place(&keys, &nonces, &aads, &mut bufs)
        };
        used_aesni = true;
    }
    if !used_aesni {
        for j in 0..4 {
            let start = starts[j];
            let body = &mut out[j][start + 34..start + 34 + body_lens[j]];
            mics[j] = ccmp_encrypt_in_place(frames[j].tk, &nonces[j], &aads[j], body);
        }
    }
    for j in 0..4 {
        out[j].extend_from_slice(&mics[j]);
    }
}

/// Build a downlink `QoS` frame carrying an A-MSDU (`QoS` Control A-MSDU Present
/// bit set). `amsdu_plaintext` is the concatenated A-MSDU subframe stream.
#[must_use] pub fn build_downlink_frame_amsdu_qos(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    sc: u16,
    tid: u8,
    amsdu_plaintext: &[u8],
) -> Vec<u8> {
    let fc: u16 = 0x4288;
    let mut hdr = [0u8; 34];
    hdr[0..2].copy_from_slice(&fc.to_le_bytes());
    hdr[4..10].copy_from_slice(sta);
    hdr[10..16].copy_from_slice(bssid);
    hdr[16..22].copy_from_slice(src);
    hdr[22..24].copy_from_slice(&sc.to_le_bytes());
    let qos_ctl: u16 = u16::from(tid & 0x0f) | 0x0080;
    hdr[24..26].copy_from_slice(&qos_ctl.to_le_bytes());
    let be = pn.to_be_bytes();
    hdr[26..34].copy_from_slice(&[be[7], be[6], 0, 0x20, be[5], be[4], be[3], be[2]]);
    let mut frame = Vec::with_capacity(34 + amsdu_plaintext.len() + 8);
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(amsdu_plaintext);
    let aad = ccmp_aad_encrypt(fc, bssid, tid, sta, src, sc);
    let nonce = ccmp_nonce(tid, bssid, pn);
    let mic = ccmp_encrypt_in_place(tk, &nonce, &aad, &mut frame[34..]);
    frame.extend_from_slice(&mic);
    frame
}
/// Build an A-MSDU downlink frame directly from Ethernet frames, writing the
/// subframes straight into the final frame buffer (no intermediate plaintext
/// Vec/copy).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn build_downlink_frame_amsdu_eths_qos(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    sc: u16,
    tid: u8,
    eths: &[&[u8]],
    suite: &str,
) -> Result<Vec<u8>, String> {
    if eths.len() < 2 {
        return Err("A-MSDU needs at least two subframes".into());
    }
    let mut plain_len = 0usize;
    for (idx, eth) in eths.iter().enumerate() {
        if eth.len() < 14 {
            return Err("short ethernet frame".into());
        }
        let sub_len = 6 + (eth.len() - 12);
        if sub_len > u16::MAX as usize {
            return Err("subframe too long".into());
        }
        let raw = 14 + sub_len;
        plain_len += if idx + 1 == eths.len() {
            raw
        } else {
            (raw + 3) & !3
        };
    }
    let tag_len = if suite == "gcmp" { 16 } else { 8 };
    let fc: u16 = 0x4288;
    let mut hdr = [0u8; 34];
    hdr[0..2].copy_from_slice(&fc.to_le_bytes());
    hdr[4..10].copy_from_slice(sta);
    hdr[10..16].copy_from_slice(bssid);
    hdr[16..22].copy_from_slice(src);
    hdr[22..24].copy_from_slice(&sc.to_le_bytes());
    let qos_ctl: u16 = u16::from(tid & 0x0f) | 0x0080;
    hdr[24..26].copy_from_slice(&qos_ctl.to_le_bytes());
    let be = pn.to_be_bytes();
    hdr[26..34].copy_from_slice(&[be[7], be[6], 0, 0x20, be[5], be[4], be[3], be[2]]);
    let total = 34 + plain_len + tag_len;
    let mut frame = Vec::with_capacity(total);
    let aad = ccmp_aad_encrypt(fc, bssid, tid, sta, src, sc);
    let llc = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];
    unsafe {
        let base = frame.as_mut_ptr();
        std::ptr::copy_nonoverlapping(hdr.as_ptr(), base, 34);
        let mut off = 34usize;
        let body_start = 34usize;
        for (idx, eth) in eths.iter().enumerate() {
            let sub_len = 6 + (eth.len() - 12);
            std::ptr::copy_nonoverlapping(eth.as_ptr(), base.add(off), 12);
            let sl = (sub_len as u16).to_be_bytes();
            let mut len_llc = [0u8; 8];
            len_llc[0] = sl[0];
            len_llc[1] = sl[1];
            len_llc[2..8].copy_from_slice(&llc);
            std::ptr::copy_nonoverlapping(len_llc.as_ptr(), base.add(off + 12), 8);
            std::ptr::copy_nonoverlapping(
                eth.as_ptr().add(12),
                base.add(off + 20),
                eth.len() - 12,
            );
            off += 14 + sub_len;
            if idx + 1 != eths.len() {
                let target = body_start + ((off - body_start + 3) & !3);
                if target > off {
                    std::ptr::write_bytes(base.add(off), 0, target - off);
                }
                off = target;
            }
        }
        let body_end = 34 + plain_len;
        let body = std::slice::from_raw_parts_mut(base.add(34), plain_len);
        match suite {
            "ccmp" => {
                let nonce = ccmp_nonce(tid, bssid, pn);
                let mic = ccmp_encrypt_in_place(tk, &nonce, &aad, body);
                std::ptr::copy_nonoverlapping(mic.as_ptr(), base.add(body_end), 8);
            }
            "gcmp" => {
                let nonce = gcmp_nonce(bssid, pn);
                let aad_g = gcmp_aad_encrypt(fc, bssid, tid, sta, src, sc);
                let tag = gcmp_encrypt_in_place(tk, &nonce, &aad_g, body);
                std::ptr::copy_nonoverlapping(tag.as_ptr(), base.add(body_end), 16);
            }
            other => return Err(format!("unsupported suite {other}")),
        }
        frame.set_len(total);
    }
    Ok(frame)
}
/// GCMP nonce: A2 (6) || PN (6), 96 bits, as used by AES-GCM.
fn gcmp_nonce(a2: impl std::borrow::Borrow<[u8; 6]>, pn: u64) -> [u8; 12] {
        let a2 = std::borrow::Borrow::<[u8; 6]>::borrow(&a2);
    let mut nonce = [0u8; 12];
    nonce[..6].copy_from_slice(a2);
    nonce[6..12].copy_from_slice(&pn.to_be_bytes()[2..8]);
    nonce
}

#[cfg(target_arch = "x86_64")]
fn gcmp_encrypt_in_place_aesni(
    tk: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    unsafe {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[12..16].copy_from_slice(&1u32.to_be_bytes());
        if have_vaes_vpclmul() {
            with_gcm_ctx(tk, |key, powers| {
                aesni::gcm_crypt_vaes(
                    key,
                    powers,
                    nonce,
                    aad,
                    buf.as_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    false,
                )
            })
        } else if have_pclmul() {
            with_gcm_ctx(tk, |key, powers| {
                let s_tag = aesni::aes_encrypt_block(key, j0);
                aesni::gcm_ctr_xor_raw(key, nonce, buf.len(), buf.as_ptr(), buf.as_mut_ptr());
                let tag = aesni::ghash_pclmul(powers, aad, buf);
                let mut out = [0u8; 16];
                for i in 0..16 {
                    out[i] = tag[i] ^ s_tag[i];
                }
                out
            })
        } else {
            with_aesni_key(tk, |key| {
                let s_tag = aesni::aes_encrypt_block(key, j0);
                aesni::gcm_ctr_xor_raw(key, nonce, buf.len(), buf.as_ptr(), buf.as_mut_ptr());
                use ghash::universal_hash::UniversalHash;
                let h = aesni::aes_encrypt_block(key, [0u8; 16]);
                let h_key = ghash::Key::clone_from_slice(&h);
                let mut g = ghash::GHash::new(&h_key);
                g.update_padded(aad);
                g.update_padded(buf);
                let mut lens = [0u8; 16];
                lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
                lens[8..].copy_from_slice(&((buf.len() as u64) * 8).to_be_bytes());
                g.update_padded(&lens);
                let t = g.finalize();
                let mut out = [0u8; 16];
                for i in 0..16 {
                    out[i] = t[i] ^ s_tag[i];
                }
                out
            })
        }
    }
}
fn gcmp_encrypt_in_place_generic(
    tk: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes::{Aes128, Block};
    use ghash::universal_hash::UniversalHash;

    let cipher = Aes128::new_from_slice(tk).expect("tk len");
    let enc_block = |mut b: [u8; 16]| -> [u8; 16] {
        let mut blk = Block::from(b);
        cipher.encrypt_block(&mut blk);
        b.copy_from_slice(&blk);
        b
    };
    let h = enc_block([0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[12..16].copy_from_slice(&1u32.to_be_bytes());
    let s_tag = enc_block(j0);
    let mut ctr: u32 = 2;
    for chunk in buf.chunks_mut(16) {
        let mut ctr_block = [0u8; 16];
        ctr_block[..12].copy_from_slice(nonce);
        ctr_block[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let ks = enc_block(ctr_block);
        for (i, b) in chunk.iter_mut().enumerate() {
            *b ^= ks[i];
        }
    }
    let h_key = ghash::Key::clone_from_slice(&h);
    let mut g = ghash::GHash::new(&h_key);
    g.update_padded(aad);
    g.update_padded(buf);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lens[8..].copy_from_slice(&((buf.len() as u64) * 8).to_be_bytes());
    g.update_padded(&lens);
    let tag = g.finalize();
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = tag[i] ^ s_tag[i];
    }
    out
}

#[cfg(target_arch = "x86_64")]
fn gcmp_decrypt_raw_aesni(
    tk: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
    out: &mut [u8],
) -> [u8; 16] {
    unsafe {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[12..16].copy_from_slice(&1u32.to_be_bytes());
        let mut tag = [0u8; 16];
        if have_vaes_vpclmul() {
            with_gcm_ctx(tk, |key, powers| {
                tag = {
                    aesni::gcm_crypt_vaes(
                        key,
                        powers,
                        nonce,
                        aad,
                        ct.as_ptr(),
                        out.as_mut_ptr(),
                        ct.len(),
                        true,
                    )
                };
            });
        } else if have_pclmul() {
            with_gcm_ctx(tk, |key, powers| {
                let s_tag = aesni::aes_encrypt_block(key, j0);
                let gh = aesni::ghash_pclmul(powers, aad, ct);
                for i in 0..16 {
                    tag[i] = gh[i] ^ s_tag[i];
                }
                aesni::gcm_ctr_xor_raw(key, nonce, ct.len(), ct.as_ptr(), out.as_mut_ptr());
            });
        } else {
            with_aesni_key(tk, |key| {
                let s_tag = aesni::aes_encrypt_block(key, j0);
                use ghash::universal_hash::UniversalHash;
                let h = aesni::aes_encrypt_block(key, [0u8; 16]);
                let h_key = ghash::Key::clone_from_slice(&h);
                let mut g = ghash::GHash::new(&h_key);
                g.update_padded(aad);
                g.update_padded(ct);
                let mut lens = [0u8; 16];
                lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
                lens[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
                g.update_padded(&lens);
                let t = g.finalize();
                for i in 0..16 {
                    tag[i] = t[i] ^ s_tag[i];
                }
                aesni::gcm_ctr_xor_raw(key, nonce, ct.len(), ct.as_ptr(), out.as_mut_ptr());
            });
        }
        tag
    }
}

fn gcmp_decrypt_raw_generic(
    tk: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
    out: &mut [u8],
) -> [u8; 16] {
    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes::{Aes128, Block};
    use ghash::universal_hash::UniversalHash;
    let cipher = Aes128::new_from_slice(tk).expect("tk len");
    let enc_block = |mut b: [u8; 16]| -> [u8; 16] {
        let mut blk = Block::from(b);
        cipher.encrypt_block(&mut blk);
        b.copy_from_slice(&blk);
        b
    };
    let h = enc_block([0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[12..16].copy_from_slice(&1u32.to_be_bytes());
    let s_tag = enc_block(j0);
    let h_key = ghash::Key::clone_from_slice(&h);
    let mut g = ghash::GHash::new(&h_key);
    g.update_padded(aad);
    g.update_padded(ct);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lens[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    g.update_padded(&lens);
    let t = g.finalize();
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = t[i] ^ s_tag[i];
    }
    let mut ctr: u32 = 2;
    for (chunk_i, chunk) in out.chunks_mut(16).enumerate() {
        let mut ctr_block = [0u8; 16];
        ctr_block[..12].copy_from_slice(nonce);
        ctr_block[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let ks = enc_block(ctr_block);
        let base = chunk_i * 16;
        for (i, b) in chunk.iter_mut().enumerate() {
            *b = ct[base + i] ^ ks[i];
        }
    }
    tag
}

fn gcmp_decrypt_raw(
    tk: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
    out: &mut [u8],
) -> [u8; 16] {
    #[cfg(target_arch = "x86_64")]
    if aesni_available() {
        return gcmp_decrypt_raw_aesni(tk, nonce, aad, ct, out);
    }
    gcmp_decrypt_raw_generic(tk, nonce, aad, ct, out)
}

struct GcmpFrame<'a> {
    pn: u64,
    nonce: [u8; 12],
    aad: [u8; 24],
    aad_len: usize,
    ct: &'a [u8],
    mic: &'a [u8],
}

fn parse_gcmp_frame(frame: &[u8]) -> Result<GcmpFrame<'_>, &'static str> {
    if frame.len() < 24 + 8 + 16 {
        return Err("short frame");
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    if fc & 0x4000 == 0 {
        return Err("not protected");
    }
    let to_ds = fc & 0x0100 != 0;
    let from_ds = fc & 0x0200 != 0;
    if to_ds && from_ds {
        return Err("4-address not supported");
    }
    let qos = (fc & 0x000c) == 0x0008 && (fc & 0x0080) != 0;
    let mut hdr_len = if qos { 26 } else { 24 };
    if qos && fc & 0x8000 != 0 {
        hdr_len += 4;
    }
    if frame.len() < hdr_len + 8 + 16 {
        return Err("short frame");
    }
    let a1: [u8; 6] = frame[4..10].try_into().unwrap();
    let a2: [u8; 6] = frame[10..16].try_into().unwrap();
    let a3: [u8; 6] = frame[16..22].try_into().unwrap();
    let sc = u16::from_le_bytes([frame[22], frame[23]]);
    let qos_ctl = if qos { u16::from_le_bytes([frame[24], frame[25]]) } else { 0 };
    let gcmp = &frame[hdr_len..hdr_len + 8];
    if gcmp[3] & 0x20 == 0 {
        return Err("no ext IV");
    }
    let pn0 = gcmp[0];
    let pn1 = gcmp[1];
    let pn2 = gcmp[4];
    let pn3 = gcmp[5];
    let pn4 = gcmp[6];
    let pn5 = gcmp[7];
    let pn: u64 = (u64::from(pn5) << 40)
        | (u64::from(pn4) << 32)
        | (u64::from(pn3) << 24)
        | (u64::from(pn2) << 16)
        | (u64::from(pn1) << 8)
        | u64::from(pn0);
    let tid = if qos { (qos_ctl & 0x0f) as u8 } else { 0 };
    let nonce = gcmp_nonce(a2, pn);
    let aad_full = gcmp_aad_encrypt(fc, a2, tid, a1, a3, sc);
    let aad_len = if qos { 24 } else { 22 };
    let ct = &frame[hdr_len + 8..frame.len() - 16];
    let mic = &frame[frame.len() - 16..];
    Ok(GcmpFrame { pn, nonce, aad: aad_full, aad_len, ct, mic })
}

/// Decrypt a GCMP frame directly into `out` (>= ciphertext length). Returns PN.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn gcmp_decrypt_pn_into(
    tk: &[u8; 16],
    frame: &[u8],
    out: &mut [u8],
) -> Result<u64, &'static str> {
    let p = parse_gcmp_frame(frame)?;
    if out.len() < p.ct.len() {
        return Err("short output buffer");
    }
    let tag = gcmp_decrypt_raw(tk, &p.nonce, &p.aad[..p.aad_len], p.ct, &mut out[..p.ct.len()]);
    if tag != p.mic {
        return Err("mic mismatch");
    }
    Ok(p.pn)
}

fn gcmp_encrypt_in_place(
    tk: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    #[cfg(target_arch = "x86_64")]
    if aesni_available() {
        return gcmp_encrypt_in_place_aesni(tk, nonce, aad, buf);
    }
    gcmp_encrypt_in_place_generic(tk, nonce, aad, buf)
}

/// GCMP header: PN (6) + key id byte; MIC 16 bytes appended after the payload.
#[must_use] pub fn gcmp_encrypt(
    tk: &[u8; 16],
    pn: u64,
    a2: &[u8; 6],
    qos_tid: u8,
    a1: &[u8; 6],
    a3: &[u8; 6],
    sc: u16,
    plaintext: &[u8],
) -> Vec<u8> {
    let nonce = gcmp_nonce(a2, pn);
    let aad = gcmp_aad_encrypt(0x4288, a2, qos_tid, a1, a3, sc);
    let mut out = Vec::with_capacity(8 + plaintext.len() + 16);
    let be = pn.to_be_bytes();
    out.extend_from_slice(&[be[7], be[6], 0, 0x20, be[5], be[4], be[3], be[2]]);
    let start = out.len();
    out.extend_from_slice(plaintext);
    let tag = gcmp_encrypt_in_place(tk, &nonce, &aad, &mut out[start..]);
    out.extend_from_slice(&tag);
    out
}

/// Build a GCMP-encrypted `QoS` data frame (downlink AP → client).
#[must_use] pub fn build_downlink_frame_gcmp(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    dst: &[u8; 6],
    payload: &[u8],
) -> Vec<u8> {
    build_downlink_frame_gcmp_qos(tk, pn, bssid, sta, src, dst, 0, 0, payload)
}

/// GCMP downlink frame with explicit sequence-control field and `QoS` TID.
#[must_use] pub fn build_downlink_frame_gcmp_qos(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    dst: &[u8; 6],
    sc: u16,
    tid: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(34 + 6 + payload.len() + 16);
    write_downlink_frame_gcmp_qos_into(tk, pn, bssid, sta, src, dst, sc, tid, payload, &mut frame);
    frame
}

/// Reuse-buffer variant of [`build_downlink_frame_gcmp_qos`].
pub fn write_downlink_frame_gcmp_qos_into(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    _dst: &[u8; 6],
    sc: u16,
    tid: u8,
    payload: &[u8],
    out: &mut Vec<u8>,
) {
    let fc: u16 = 0x4288;
    let body_len = 6 + payload.len();
    let total = 34 + body_len + 16;
    let aad = gcmp_aad_encrypt(fc, bssid, tid, sta, src, sc);
    let nonce = gcmp_nonce(bssid, pn);
    let start = out.len();
    out.reserve(total);
    unsafe {
        let base = out.as_mut_ptr().add(start);
        std::ptr::copy_nonoverlapping(fc.to_le_bytes().as_ptr(), base, 2);
        std::ptr::write_bytes(base.add(2), 0, 2);
        std::ptr::copy_nonoverlapping(sta.as_ptr(), base.add(4), 6);
        std::ptr::copy_nonoverlapping(bssid.as_ptr(), base.add(10), 6);
        std::ptr::copy_nonoverlapping(src.as_ptr(), base.add(16), 6);
        std::ptr::copy_nonoverlapping(sc.to_le_bytes().as_ptr(), base.add(22), 2);
        *base.add(24) = tid & 0x0f;
        *base.add(25) = 0;
        let be = pn.to_be_bytes();
        std::ptr::copy_nonoverlapping(
            [be[7], be[6], 0, 0x20, be[5], be[4], be[3], be[2]].as_ptr(),
            base.add(26),
            8,
        );
        std::ptr::copy_nonoverlapping(
            [0xAAu8, 0xAA, 0x03, 0x00, 0x00, 0x00].as_ptr(),
            base.add(34),
            6,
        );
        std::ptr::copy_nonoverlapping(payload.as_ptr(), base.add(40), payload.len());
        let body = std::slice::from_raw_parts_mut(base.add(34), body_len);
        let tag = gcmp_encrypt_in_place(tk, &nonce, &aad, body);
        std::ptr::copy_nonoverlapping(tag.as_ptr(), base.add(34 + body_len), 16);
        out.set_len(start + total);
    }
}
/// Build a downlink `QoS` GCMP frame carrying an A-MSDU.
#[must_use] pub fn build_downlink_frame_gcmp_amsdu_qos(
    tk: &[u8; 16],
    pn: u64,
    bssid: &[u8; 6],
    sta: &[u8; 6],
    src: &[u8; 6],
    sc: u16,
    tid: u8,
    amsdu_plaintext: &[u8],
) -> Vec<u8> {
    let fc: u16 = 0x4288;
    let mut hdr = [0u8; 34];
    hdr[0..2].copy_from_slice(&fc.to_le_bytes());
    hdr[4..10].copy_from_slice(sta);
    hdr[10..16].copy_from_slice(bssid);
    hdr[16..22].copy_from_slice(src);
    hdr[22..24].copy_from_slice(&sc.to_le_bytes());
    let qos_ctl: u16 = u16::from(tid & 0x0f) | 0x0080;
    hdr[24..26].copy_from_slice(&qos_ctl.to_le_bytes());
    let be = pn.to_be_bytes();
    hdr[26..34].copy_from_slice(&[be[7], be[6], 0, 0x20, be[5], be[4], be[3], be[2]]);
    let mut frame = Vec::with_capacity(34 + amsdu_plaintext.len() + 16);
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(amsdu_plaintext);
    let aad = gcmp_aad_encrypt(fc, bssid, tid, sta, src, sc);
    let nonce = gcmp_nonce(bssid, pn);
    let tag = gcmp_encrypt_in_place(tk, &nonce, &aad, &mut frame[34..]);
    frame.extend_from_slice(&tag);
    frame
}
#[doc(hidden)]
pub(crate) fn bench_ccmp_batch4(
    tk: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    bufs: &mut [&mut [u8]; 4],
) -> [[u8; 8]; 4] {
    #[cfg(target_arch = "x86_64")]
    if aesni_available() {
        return with_aesni_key(tk, |key| unsafe {
            let keys = [*key; 4];
            let nonces = [*nonce; 4];
            let aads = [aad, aad, aad, aad];
            aesni::ccmp_encrypt_batch4_in_place(&keys, &nonces, &aads, bufs)
        });
    }
    let mut mics = [[0u8; 8]; 4];
    for (i, buf) in bufs.iter_mut().enumerate() {
        mics[i] = ccmp_encrypt_in_place(tk, nonce, aad, buf);
    }
    mics
}

#[doc(hidden)]
pub(crate) fn bench_gcm_ctr(tk: &[u8; 16], nonce: &[u8; 12], buf: &mut [u8]) {
    #[cfg(target_arch = "x86_64")]
    if aesni_available() {
        with_aesni_key(tk, |key| unsafe {
            if have_vaes_vpclmul() {
                aesni::gcm_ctr_xor_vaes(key, nonce, buf.len(), buf.as_ptr(), buf.as_mut_ptr());
            } else {
                aesni::gcm_ctr_xor_raw(key, nonce, buf.len(), buf.as_ptr(), buf.as_mut_ptr());
            }
        });
    }
}

#[doc(hidden)]
pub(crate) fn bench_gcm_ghash(tk: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    #[cfg(target_arch = "x86_64")]
    if aesni_available() && have_pclmul() {
        return with_gcm_ctx(tk, |_, powers| unsafe {
            if have_vaes_vpclmul() {
                aesni::ghash_vpclmul(powers, aad, ct)
            } else {
                aesni::ghash_pclmul(powers, aad, ct)
            }
        });
    }
    [0u8; 16]
}

/// Store the derived TK in live state so the peer controller and future
/// consumers (XDP key manager, test injection CLI) can find it.
/// AES Key Wrap (RFC 3394) with a 128-bit KEK. This is exactly what
/// `wpa_supplicant`'s `wpa_supplicant_decrypt_key_data` expects on the wire for
/// descriptor version >= 2: the *entire* Key Data blob (all KDEs) is wrapped,
/// not just the GTK inside the KDE.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn aes_key_wrap(kek: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    use cipher::{BlockEncrypt, KeyInit};
    if plaintext.is_empty() || plaintext.len() % 8 != 0 {
        return Err("key wrap input must be a non-empty multiple of 8 bytes".into());
    }
    let n = plaintext.len() / 8;
    let cipher = aes::Aes128::new_from_slice(kek).map_err(|e| e.to_string())?;
    // A || R[1..=n]; R blocks big-endian.
    let mut a: u64 = 0xa6a6_a6a6_a6a6_a6a6;
    let mut r: Vec<u64> = plaintext
        .chunks_exact(8)
        .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
        .collect();
    let mut block = [0u8; 16];
    let mut t: u64 = 1;
    for _ in 0..6 {
        for slot in r.iter_mut().take(n) {
            block[..8].copy_from_slice(&a.to_be_bytes());
            block[8..].copy_from_slice(&slot.to_be_bytes());
            cipher
                .encrypt_block(cipher::generic_array::GenericArray::from_mut_slice(&mut block));
            a = u64::from_be_bytes(block[..8].try_into().unwrap()) ^ t;
            *slot = u64::from_be_bytes(block[8..].try_into().unwrap());
            t += 1;
        }
    }
    let mut out = a.to_be_bytes().to_vec();
    for v in r {
        out.extend_from_slice(&v.to_be_bytes());
    }
    Ok(out)
}

/// Inverse of [`aes_key_wrap`] (RFC 3394 unwrap, integrity-checked by the
/// final A == `0xa6a6_a6a6_a6a6_a6a6` test).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn aes_key_unwrap(kek: &[u8; 16], wrapped: &[u8]) -> Result<Vec<u8>, String> {
    use cipher::{BlockDecrypt, KeyInit};
    if wrapped.len() < 16 || (wrapped.len() - 8) % 8 != 0 {
        return Err("key unwrap input must be >= 16 bytes and (len-8) % 8 == 0".into());
    }
    let n = (wrapped.len() - 8) / 8;
    let cipher = aes::Aes128::new_from_slice(kek).map_err(|e| e.to_string())?;
    let mut a = u64::from_be_bytes(wrapped[..8].try_into().unwrap());
    let mut r: Vec<u64> = wrapped[8..]
        .chunks_exact(8)
        .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
        .collect();
    let mut block = [0u8; 16];
    for j in (0..6u64).rev() {
        for i in (1..=n).rev() {
            let t = j * n as u64 + i as u64;
            a ^= t;
            block[..8].copy_from_slice(&a.to_be_bytes());
            block[8..].copy_from_slice(&r[i - 1].to_be_bytes());
            cipher
                .decrypt_block(cipher::generic_array::GenericArray::from_mut_slice(&mut block));
            a = u64::from_be_bytes(block[..8].try_into().unwrap());
            r[i - 1] = u64::from_be_bytes(block[8..].try_into().unwrap());
        }
    }
    if a != 0xa6a6_a6a6_a6a6_a6a6 {
        return Err("key unwrap integrity check failed".into());
    }
    Ok(r.iter().flat_map(|v| v.to_be_bytes()).collect())
}

/// Generate a fresh 128-bit GTK (CCMP-128). In controller-handshake mode the
/// controller is the group key holder: it generates keys for M3 and rotates
/// them on a client Group Key Handshake request, delivering the new GTK
/// KEK-wrapped in Group Message 1 exactly like `wpa_auth` would.
/// # Panics
///
/// Panics if an internal invariant is violated.
#[must_use] pub fn generate_gtk() -> [u8; 16] {
    use ring::rand::SecureRandom;
    let mut g = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut g)
        .expect("system rng");
    g
}

/// GTK KDE per 802.11-2020 / hostapd `wpa_add_kde(pos, RSN_KEY_DATA_GROUPKEY,
/// hdr, 2, gtk, gtk_len)` with `hdr = {GN & 0x03, 0}`. The 8-octet RSC lives
/// in the EAPOL-Key Key RSC field, not in the KDE.
#[must_use] pub fn gtk_kde(gtk: &[u8], key_index: u8, tx: bool) -> Vec<u8> {
    let mut out = vec![0xddu8, (4 + 2 + gtk.len()) as u8];
    out.extend_from_slice(&[0x00, 0x0f, 0xac, 0x01]);
    // 802.11 GTK KDE header: KeyID bits 0-1, Tx bit 2, reserved bits 3-7.
    out.push((key_index & 0x03) | if tx { 0x04 } else { 0 });
    out.push(0);
    out.extend_from_slice(gtk);
    out
}

/// Parse a GTK KDE from a Key Data plaintext blob (one or more TLVs, e.g.
/// RSN IE first, then KDEs): selector `00:0f:ac:01`, then the `GN|tx` octet,
/// a reserved octet, and the GTK.
#[must_use] pub fn parse_gtk_kde(kde: &[u8]) -> Option<(Vec<u8>, u8)> {
    let mut pos = 0usize;
    while pos + 2 <= kde.len() {
        let id = kde[pos];
        let l = kde[pos + 1] as usize;
        if pos + 2 + l > kde.len() {
            return None;
        }
        let body = &kde[pos + 2..pos + 2 + l];
        if id == 0xdd && l >= 8 && body[..4] == [0x00, 0x0f, 0xac, 0x01] {
            let kid = body[4] & 0x03;
            return Some((body[6..].to_vec(), kid));
        }
        if l == 0 {
            break;
        }
        pos += 2 + l;
    }
    None
}

/// RSN IE hostapd advertises for a controller-handshake BSS profile. M3 Key
/// Data must carry this exact IE (`wpa_supplicant` compares it byte-for-byte
/// with the beacon's RSN IE, except for the FT `PMKR1Name` insertion). When
/// `ft` is set the AP advertises both the profile's base AKM and the paired
/// FT AKM, in the same order `OpenWrt`'s hostapd config generator emits them.
#[must_use] pub fn keyed_rsn_ie_for(enc: &str, ft: bool, pmkid: Option<&[u8; 16]>) -> Vec<u8> {
    use crate::ft_keys::{AKM_8021X, AKM_8021X_SHA256, AKM_FT_8021X, AKM_FT_PSK, AKM_FT_SAE, AKM_PSK, AKM_PSK_SHA256, AKM_SAE, base_akm_selector, ft_akm_selector};
    if crate::encryption::is_open(enc) {
        return Vec::new();
    }
    let dual_pairwise = crate::encryption::ccmp_gcmp_pairwise(enc);
    let ft_ok = ft && crate::encryption::supports_ft(enc);
    let mut akms = Vec::new();
    if crate::encryption::is_sae(enc) && crate::encryption::contains_ci(enc, "mixed") {
        akms.push(AKM_SAE);
        if ft_ok {
            akms.push(AKM_FT_SAE);
        }
        akms.push(AKM_PSK);
        akms.push(AKM_PSK_SHA256);
        if ft_ok {
            akms.push(AKM_FT_PSK);
        }
    } else if crate::encryption::is_mixed_enterprise(enc) {
        akms.push(AKM_8021X_SHA256);
        if ft_ok {
            akms.push(AKM_FT_8021X);
        }
        akms.push(AKM_8021X);
    } else {
        akms.push(base_akm_selector(enc));
        if ft_ok {
            akms.push(ft_akm_selector(enc));
        }
    }
    let mut payload = Vec::new();
    payload.extend_from_slice(&[0x01, 0x00]); // RSN version
    payload.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04]); // group CCMP
    if dual_pairwise {
        payload.extend_from_slice(&[0x02, 0x00]); // pairwise count 2
        payload.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04]); // CCMP
        payload.extend_from_slice(&[0x00, 0x0f, 0xac, 0x08]); // GCMP
    } else {
        payload.extend_from_slice(&[0x01, 0x00]); // pairwise count 1
        payload.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04]); // CCMP
    }
    payload.extend_from_slice(&(akms.len() as u16).to_le_bytes());
    for a in akms {
        payload.extend_from_slice(&[0x00, 0x0f, 0xac, a]);
    }
    if dual_pairwise {
        payload.extend_from_slice(&[0xcc, 0x00]); // WMM/PTKSA + MFPC|MFPR
    } else {
        payload.extend_from_slice(&[0x0c, 0x00]); // WMM/PTKSA
    }
    if let Some(pmkid) = pmkid {
        payload.extend_from_slice(&[0x01, 0x00]);
        payload.extend_from_slice(pmkid);
    }
    let mut ie = Vec::with_capacity(2 + payload.len());
    ie.push(0x30);
    ie.push(payload.len() as u8);
    ie.extend_from_slice(&payload);
    ie
}

#[must_use] pub fn keyed_rsn_ie(enc: &str) -> Vec<u8> {
    keyed_rsn_ie_for(enc, false, None)
}

/// RSN IE for controller-handshake M3. The FT AKM is present in the beacon
/// whenever the profile enables FT, even if this association did not use FT;
/// `wpa_supplicant` compares M3's RSN IE byte-for-byte against the beacon's
/// (only adding `PMKR1Name` when the association is FT).
fn keyed_m3_rsn_ie(enc: &str, profile_ft: bool, pmkr1_name: Option<&[u8; 16]>) -> Vec<u8> {
    keyed_rsn_ie_for(enc, profile_ft || pmkr1_name.is_some(), pmkr1_name)
}

/// IGTK KDE per 802.11-2020 / hostapd `ieee80211w_kde_add`: selector
/// `00:0f:ac:09`, body = keyID (2, little-endian) + IPN (6) + IGTK.
/// Required in M3 whenever PMF is negotiated, or clients with
/// `ieee80211w=2` fail the handshake.
#[must_use] pub fn igtk_kde(igtk: &[u8], key_id: u16, ipn: &[u8; 6]) -> Vec<u8> {
    let mut out = vec![0xddu8, (4 + 8 + igtk.len()) as u8];
    out.extend_from_slice(&[0x00, 0x0f, 0xac, 0x09]);
    out.extend_from_slice(&key_id.to_le_bytes());
    out.extend_from_slice(ipn);
    out.extend_from_slice(igtk);
    out
}

/// Generate a fresh 128-bit IGTK (BIP-CMAC-128) and its IPN.
#[must_use] pub fn generate_igtk() -> ([u8; 16], [u8; 6]) {
    let igtk = generate_gtk();
    (igtk, [0u8; 6])
}

fn eapol_mic(kck: &[u8], frame_mic_zeroed: &[u8]) -> [u8; 16] {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(kck).expect("hmac key");
    mac.update(frame_mic_zeroed);
    let out = mac.finalize().into_bytes();
    out[..16].try_into().unwrap()
}

/// Build an EAPOL-Key frame (descriptor type 2/RSN) with the given fields.
/// Layout matches `EapolKey::parse`: 802.1X hdr(4), desc type(1), key info(2),
/// key len(2), replay(8), nonce(32), IV(16), RSC(8), key id(8), MIC(16),
/// key data len(2), key data.
pub(crate) fn build_eapol_key(
    key_info: u16,
    key_len: u16,
    replay_counter: u64,
    nonce: &[u8; 32],
    key_data: &[u8],
    kck: Option<&[u8]>,
    dst: impl std::borrow::Borrow<[u8; 6]>,
    src: impl std::borrow::Borrow<[u8; 6]>,
) -> Vec<u8> {
        let dst = std::borrow::Borrow::<[u8; 6]>::borrow(&dst);
        let src = std::borrow::Borrow::<[u8; 6]>::borrow(&src);
    let body_len = 1 + 2 + 2 + 8 + 32 + 16 + 8 + 8 + 16 + 2 + key_data.len();
    let mut e = Vec::with_capacity(4 + body_len);
    e.push(2); // EAPOL version 2001
    e.push(3); // EAPOL-Key
    e.extend_from_slice(&(body_len as u16).to_be_bytes());
    e.push(2); // RSN key descriptor type
    e.extend_from_slice(&key_info.to_be_bytes());
    e.extend_from_slice(&key_len.to_be_bytes());
    e.extend_from_slice(&replay_counter.to_be_bytes());
    e.extend_from_slice(nonce);
    e.extend_from_slice(&[0u8; 16]); // IV
    e.extend_from_slice(&[0u8; 8]); // RSC
    e.extend_from_slice(&[0u8; 8]); // Key ID
    e.extend_from_slice(&[0u8; 16]); // MIC (zeroed for computation)
    e.extend_from_slice(&(key_data.len() as u16).to_be_bytes());
    e.extend_from_slice(key_data);
    if let Some(kck) = kck {
        let mic = eapol_mic(kck, &e);
        let off = e.len() - key_data.len() - 2 - 16;
        e[off..off + 16].copy_from_slice(&mic);
    }
    // Ethernet header: EAPoL to the client.
    let mut out = Vec::with_capacity(14 + e.len());
    out.extend_from_slice(dst);
    out.extend_from_slice(src);
    out.extend_from_slice(&0x888eu16.to_be_bytes());
    out.extend_from_slice(&e);
    out
}

/// Test helper: build M4 with zero nonce and valid KCK MIC. `owe` selects
/// HMAC-SHA256 for descriptor v0 (OWE); otherwise v0/v3 use AES-CMAC.
#[cfg(test)]
fn test_build_m4(
    ver: u8,
    rc: u64,
    kck: &[u8; 16],
    dst: impl std::borrow::Borrow<[u8; 6]>,
    src: impl std::borrow::Borrow<[u8; 6]>,
    owe: bool,
) -> Vec<u8> {
    let dst = std::borrow::Borrow::<[u8; 6]>::borrow(&dst);
    let src = std::borrow::Borrow::<[u8; 6]>::borrow(&src);
    let mut eth = build_eapol_key(
        0x0008 | 0x0100 | 0x0200 | u16::from(ver),
        16,
        rc,
        &[0u8; 32],
        &[],
        None,
        dst,
        src,
    );
    let eapol = &mut eth[14..];
    let mic = if owe {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, kck);
        let tag = ring::hmac::sign(&key, eapol);
        let mut out = [0u8; 16];
        out.copy_from_slice(&tag.as_ref()[..16]);
        out
    } else if ver == 3 || ver == 0 {
        aes_cmac(kck, eapol)
    } else {
        eapol_mic(kck, eapol)
    };
    eapol[81..97].copy_from_slice(&mic);
    eth[14..].to_vec()
}

/// Build an M1 for a controller-handshake BSS: dst = client, src = BSSID,
/// `key_info` = ver|PAIRWISE|ACK, zero MIC, `ANonce` only.
#[must_use] pub fn build_eapol_m1(
    client: &[u8; 6],
    bssid: &[u8; 6],
    anonce: &[u8; 32],
    replay_counter: u64,
    descriptor_ver: u8,
) -> Vec<u8> {
    build_eapol_m1_pmkid(client, bssid, anonce, replay_counter, descriptor_ver, None)
}

/// M1 with an optional PMKID KDE (`RSN_KEY_DATA_PMKID` 00:0f:ac:04). Including
/// the target-BSS PMKID lets an OKC-capable client use its cached PMKSA and
/// skip a full EAP exchange; clients without a cached PMKSA fall back to EAP.
#[must_use] pub fn build_eapol_m1_pmkid(
    client: &[u8; 6],
    bssid: &[u8; 6],
    anonce: &[u8; 32],
    replay_counter: u64,
    descriptor_ver: u8,
    pmkid: Option<&[u8; 16]>,
) -> Vec<u8> {
    let mut kde = Vec::new();
    if let Some(pmkid) = pmkid {
        kde.extend_from_slice(&[0xdd, 0x14, 0x00, 0x0f, 0xac, 0x04]);
        kde.extend_from_slice(pmkid);
    }
    build_eapol_key(
        0x0008 | 0x0080 | u16::from(descriptor_ver),
        16,
        replay_counter,
        anonce,
        &kde,
        None,
        client,
        bssid,
    )
}

/// Build the controller-handshake M1 directly as an 802.11 `FromDS` data MPDU
/// (avoids the intermediate KDE, Ethernet and 802.11 frame allocations on the
/// EAP accept hot path).
fn build_eapol_m1_pmkid_80211(
    client: impl std::borrow::Borrow<[u8; 6]>,
    bssid: impl std::borrow::Borrow<[u8; 6]>,
    anonce: &[u8; 32],
    replay_counter: u64,
    descriptor_ver: u8,
    pmkid: Option<&[u8; 16]>,
) -> Vec<u8> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
    let kde_len = if pmkid.is_some() { 22usize } else { 0 };
    let body_len = 1 + 2 + 2 + 8 + 32 + 16 + 8 + 8 + 16 + 2 + kde_len;
    let mut f = Vec::with_capacity(24 + 8 + 4 + body_len);
    // 802.11 data, FromDS, unprotected.
    f.extend_from_slice(&[0x08, 0x02, 0, 0]);
    f.extend_from_slice(client); // addr1 = RA = client
    f.extend_from_slice(bssid);  // addr2 = TA = BSSID
    f.extend_from_slice(bssid);  // addr3 = SA = BSSID
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
    f.push(2); // EAPoL version
    f.push(3); // EAPOL-Key
    f.extend_from_slice(&(body_len as u16).to_be_bytes());
    f.push(2); // RSN key descriptor type
    let key_info = 0x0008 | 0x0080 | u16::from(descriptor_ver);
    f.extend_from_slice(&key_info.to_be_bytes());
    f.extend_from_slice(&16u16.to_be_bytes());
    f.extend_from_slice(&replay_counter.to_be_bytes());
    f.extend_from_slice(anonce);
    f.extend_from_slice(&[0u8; 16]); // IV
    f.extend_from_slice(&[0u8; 8]);  // RSC
    f.extend_from_slice(&[0u8; 8]);  // Key ID
    f.extend_from_slice(&[0u8; 16]); // MIC (M1 has no MIC)
    f.extend_from_slice(&(kde_len as u16).to_be_bytes());
    if let Some(pmkid) = pmkid {
        f.extend_from_slice(&[0xdd, 0x14, 0x00, 0x0f, 0xac, 0x04]);
        f.extend_from_slice(pmkid);
    }
    f
}

/// Build an M3: dst = client, src = BSSID, `key_info` =
/// `ver|PAIRWISE|INSTALL|ACK|MIC|SECURE|ENCR_KEY_DATA`, `ANonce` repeated, and
/// RSN IE + GTK KDE (+ extra KDEs, e.g. IGTK) inside the AES-Key-Wrapped
/// Key Data (KEK = the client's PTK KEK).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn build_eapol_m3(
    client: &[u8; 6],
    bssid: &[u8; 6],
    anonce: &[u8; 32],
    kck: &[u8; 16],
    kek: &[u8; 16],
    rsn_ie: &[u8],
    gtk: &[u8],
    key_index: u8,
    extra_kdes: &[u8],
    replay_counter: u64,
    descriptor_ver: u8,
) -> Result<Vec<u8>, String> {
    build_eapol_m3_mic(
        client, bssid, anonce, kck, kek, rsn_ie, gtk, key_index, extra_kdes,
        replay_counter, descriptor_ver, false,
    )
}

/// Same as [`build_eapol_m3`] with an explicit OWE MIC choice: OWE uses
/// descriptor version 0 with HMAC-SHA256-128 instead of AES-128-CMAC.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn build_eapol_m3_mic(
    client: &[u8; 6],
    bssid: &[u8; 6],
    anonce: &[u8; 32],
    kck: &[u8; 16],
    kek: &[u8; 16],
    rsn_ie: &[u8],
    gtk: &[u8],
    key_index: u8,
    extra_kdes: &[u8],
    replay_counter: u64,
    descriptor_ver: u8,
    owe_mic: bool,
) -> Result<Vec<u8>, String> {
    let mut kdes = rsn_ie.to_vec();
    kdes.extend_from_slice(&gtk_kde(gtk, key_index, false));
    kdes.extend_from_slice(extra_kdes);
    // AES-KW operates on 8-byte blocks; hostapd zero-pads the Key Data and
    // the supplicant's KDE parser treats a zero length as the end mark.
    while kdes.len() % 8 != 0 {
        kdes.push(0);
    }
    let wrapped = aes_key_wrap(kek, &kdes)?;
    let key_info = EAPOL_KEY_INFO_PAIRWISE
        | EAPOL_KEY_INFO_INSTALL
        | EAPOL_KEY_INFO_ACK
        | EAPOL_KEY_INFO_MIC
        | EAPOL_KEY_INFO_SECURE
        | EAPOL_KEY_INFO_ENCR_KEY_DATA
        | u16::from(descriptor_ver);
    let mut out = build_eapol_key(
        key_info,
        16,
        replay_counter,
        anonce,
        &wrapped,
        None,
        client,
        bssid,
    );
    // MIC algorithm follows the key descriptor version: version 2 is
    // HMAC-SHA1; version 3 (WPA3/FT-EAP/FT-PSK) and version 0 for SAE/FT-SAE
    // use AES-128-CMAC; OWE descriptor version 0 uses HMAC-SHA256-128.
    let mic = if owe_mic {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, kck);
        let tag = ring::hmac::sign(&key, &out[14..]);
        let mut mic = [0u8; 16];
        mic.copy_from_slice(&tag.as_ref()[..16]);
        mic
    } else if descriptor_ver == 3 || descriptor_ver == 0 {
        aes_cmac(kck, &out[14..])
    } else {
        eapol_mic(kck, &out[14..])
    };
    out[14 + 81..14 + 97].copy_from_slice(&mic);
    Ok(out)
}

/// Controller-keyed BSS registry for an AP: `UserField`
/// `{client: "ap:<cn>", field: "keyed_bss"}` = object mapping BSS ifname →
/// BSS MAC, posted by the agent after each desired-state apply.
pub fn keyed_bss_registry(store: &StateStore, ap_cn: &str, at: u64) -> Vec<(String, String)> {
    let v = store.get(
        &StateKey::UserField { client: format!("ap:{ap_cn}"), field: "keyed_bss".into() },
        at,
    );
    let Some(v) = v else { return Vec::new() };
    let Some(obj) = v.as_object() else { return Vec::new() };
    obj.iter()
        .filter_map(|(ifname, mac)| {
            let mac = mac.as_str()?;
            Some((ifname.clone(), mac.to_string()))
        })
        .collect()
}

/// Resolve the BSSID of a controller-handshake BSS by its netdev name.
pub fn keyed_bssid_for(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    at: u64,
) -> Option<[u8; 6]> {
    store.ap_field_mac_in_map(ap_cn, "keyed_bss", iface, at)
}

/// True when the BSSID belongs to a controller-handshake BSS of this AP.
pub fn bss_is_keyed(store: &StateStore, ap_cn: &str, bssid: &[u8; 6], at: u64) -> bool {
    let want = mac_str(bssid);
    keyed_bss_registry(store, ap_cn, at)
        .iter()
        .any(|(_, m)| m.eq_ignore_ascii_case(&want))
}

/// Wrap an `EAPoL` Ethernet frame (dst, src, 0x888e, `EAPoL`) into an 802.11
/// data MPDU (`FromDS`, unprotected) for raw-path injection.
#[must_use] pub fn eapol_eth_to_80211(eth: &[u8]) -> Vec<u8> {
    if eth.len() < 14 {
        return Vec::new();
    }
    let mut f = vec![0x08u8, 0x02]; // data, FromDS, not protected
    f.extend_from_slice(&[0u8; 2]); // duration
    f.extend_from_slice(&eth[0..6]); // addr1 = RA = DA = client
    f.extend_from_slice(&eth[6..12]); // addr2 = TA = BSSID
    f.extend_from_slice(&eth[6..12]); // addr3 = SA = BSSID (FromDS)
    f.extend_from_slice(&[0, 0]); // seq ctrl
    f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00]); // LLC/SNAP
    f.extend_from_slice(&0x888eu16.to_be_bytes());
    f.extend_from_slice(&eth[14..]);
    f
}

/// Controller-as-authenticator M1 trigger on association: resolve the
/// PMK (PSK profiles immediately; EAP profiles need the RADIUS-captured
/// PMK), pick a fresh `ANonce`, record the M1 state the M2 path expects,
/// and return the raw 802.11 MPDU to inject. None = not keyed / no PMK.
/// Clear the PTKSA and the current 4-way-handshake M1 state without touching
/// PMK/PMKSA caches. 802.11-2020 11.3.5.2 and 11.3.5.3 l) delete the old
/// PTKSA on association/reassociation, while 11.3.5.3 p) starts a new
/// 4-way handshake; the PMK is not deleted by association.
/// 802.11-2020 12.7.6.4/12.7.6.5: M1/M2/M3/M4 derive/install the new PTK around M4.
/// The tombstone TK has `kck_verified=false`; the M1 tombstone has `at_ms=0`
/// so the next `handle_assoc_keyed` generates a fresh `ANonce`.
fn invalidate_client_tk_and_m1(store: &StateStore, client: &str) {
    let now = crate::now_ms();
    if let Ok(m) = crate::ha::parse_mac(client) {
        clear_four_way_retx(store, m);
    }
    store.set_local(
        StateKey::UserField { client: client.to_string(), field: "tk".into() },
        serde_json::json!({"kck_verified": false, "at_ms": now}),
        None,
    );
    let prev_rc = store
        .get_hot_user_field("eapol:m1", client, now)
        .and_then(|v| v.get("rc").and_then(serde_json::Value::as_u64))
        .unwrap_or(0);
    store.set_local(
        StateKey::UserField { client: format!("eapol:{client}"), field: "m1".into() },
        serde_json::json!({"at_ms": 0, "rc": prev_rc}),
        None,
    );
}

/// Invalidate the PTKSA/M1 state while preserving every PMK/PMKSA cache
/// entry. Used when an association event must start a fresh 4-way handshake
/// (802.11-2020 11.3.5.3 l)/p)) without discarding the PMK hierarchy.
pub fn invalidate_client_tk(store: &StateStore, client: &str) {
    invalidate_client_tk_and_m1(store, client);
}

/// Clear a client's previous handshake state (TK and M1) so a new
/// association/EAP session cannot be authorized or decrypted with the
/// previous session's keys. The tombstone TK has `kck_verified=false` and a
/// short TTL; the m1 tombstone has `at_ms=0` so the next `handle_assoc_keyed`
/// generates a fresh `ANonce`.
///
/// 802.11-2020 11.3.5.3 l) deletes the old PTKSA on association success;
/// 11.3.5.3 p) starts a new 4-way handshake. Cached RADIUS PMKs are dropped
/// here only for the full-EAP fallback path (11.3.5.2); association itself
/// must preserve the PMK (see `invalidate_client_tk`).
pub fn invalidate_client_handshake(store: &StateStore, client: &str) {
    let now = crate::now_ms();
    invalidate_client_tk_and_m1(store, client);
    // A new association starts a new EAP exchange. Drop cached RADIUS PMKs
    // for this client so handle_assoc_keyed doesn't send M1 with the
    // previous session's PMK before the new EAP-Success arrives.
    for key in store.pmk_keys_for_client(client, now) {
        store.set_local(
            key,
            serde_json::json!({"pmk": "", "invalidated_at_ms": now}),
            None,
        );
    }
}

/// Like [`invalidate_client_handshake`], but preserves a cached RADIUS PMK
/// matching `ssid` (or an empty-SSID record) so controller-handshake OKC can send
/// an M1 with PMKID and accept M2 from a client using its cached PMKSA.
/// A full EAP fallback (EAPOL-Start) still uses the clearing variant.
/// 802.11-2020 11.3.5.3 l)/p): association deletes the old PTKSA and starts
/// the 4-way handshake, but does not delete the PMK.
pub fn invalidate_client_handshake_keep_pmk(
    store: &StateStore,
    client: &str,
    ssid: Option<&str>,
) {
    let now = crate::now_ms();
    invalidate_client_tk_and_m1(store, client);
    for key in store.pmk_keys_for_client(client, now) {
        let StateKey::Pmk { pmkid, .. } = &key else { continue };
        let keep = ssid.is_some_and(|s| pmkid == s || pmkid.is_empty());
        if keep {
            continue;
        }
        store.set_local(
            key,
            serde_json::json!({"pmk": "", "invalidated_at_ms": now}),
            None,
        );
    }
}

/// Timestamp of the last M1 sent/recorded for this client (0 if none).
pub fn m1_at_ms(store: &StateStore, client: &str, at: u64) -> u64 {
    store
        .get(
            &StateKey::UserField { client: format!("eapol:{client}"), field: "m1".into() },
            at,
        )
        .and_then(|v| v.get("at_ms").and_then(serde_json::Value::as_u64))
        .unwrap_or(0)
}

pub fn handle_assoc_keyed(
    store: &StateStore,
    ap_cn: &str,
    client: &[u8; 6],
    iface: &str,
    at: u64,
) -> Option<Vec<u8>> {
    handle_assoc_keyed_inner(
        store, ap_cn, client, iface, at, None, None, None, None, None, false, None,
    )
}

pub(crate) fn handle_assoc_keyed_known(
    store: &StateStore,
    ap_cn: &str,
    client: [u8; 6],
    iface: &str,
    at: u64,
    known_bssid: [u8; 6],
    known_client_s: &str,
    known_profile: Option<&std::sync::Arc<crate::ft::ProfileInfo>>,
) -> Option<Vec<u8>> {
    handle_assoc_keyed_inner(
        store,
        ap_cn,
        client,
        iface,
        at,
        None,
        known_profile,
        None,
        Some(known_bssid),
        Some(known_client_s),
        true,
        None,
    )
}

/// Handle a controller-handshake association with a PMK already in hand, staging
/// the M1 state record into the caller's accept batch instead of a separate
/// state write.
pub(crate) fn handle_assoc_keyed_with_pmk_staged(
    store: &StateStore,
    batch: &mut crate::StateBatch<'_>,
    ap_cn: &str,
    client: impl std::borrow::Borrow<[u8; 6]>,
    iface: &str,
    at: u64,
    pmk: &[u8; 32],
    known_bssid: [u8; 6],
    known_client_s: &str,
    known_profile: Option<&std::sync::Arc<crate::ft::ProfileInfo>>,
    known_targets: Option<&std::sync::Arc<crate::ft::ProfileTargets>>,
) -> Option<Vec<u8>> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    handle_assoc_keyed_inner(
        store,
        ap_cn,
        client,
        iface,
        at,
        Some(pmk),
        known_profile,
        known_targets,
        Some(known_bssid),
        Some(known_client_s),
        true,
        Some(batch),
    )
}

fn handle_assoc_keyed_inner(
    store: &StateStore,
    ap_cn: &str,
    client: impl std::borrow::Borrow<[u8; 6]>,
    iface: &str,
    _at: u64,
    known_pmk: Option<&[u8; 32]>,
    known_profile: Option<&std::sync::Arc<crate::ft::ProfileInfo>>,
    known_targets: Option<&std::sync::Arc<crate::ft::ProfileTargets>>,
    known_bssid: Option<[u8; 6]>,
    known_client_s: Option<&str>,
    known_not_blacklisted: bool,
    batch: Option<&mut crate::StateBatch<'_>>,
) -> Option<Vec<u8>> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    let now = crate::now_ms();
    let bssid = match known_bssid {
        Some(b) => b,
        None => known_targets
            .and_then(|targets| {
                targets
                    .iter()
                    .find(|(ta, ti, _, _)| ta == ap_cn && ti == iface)
                    .map(|(_, _, bssid, _)| *bssid)
            })
            .or_else(|| keyed_bssid_for(store, ap_cn, iface, now))?,
    };
    let client_owned;
    let client_s: &str = if let Some(s) = known_client_s { s } else {
        client_owned = mac_str(client);
        &client_owned
    };
    if !known_not_blacklisted && crate::users::is_client_blacklisted(store, client_s, now) {
        return None;
    }
    let profile = match known_profile {
        Some(p) => p.clone(),
        None => crate::ft::profile_for(store, ap_cn, iface, now)?,
    };
    let ssid = profile.ssid.as_str();
    let psk = profile.key.as_str();
    let enc = profile.encryption.as_str();
    if crate::encryption::is_open(enc) {
        return None; // open BSS: no 4-way handshake or M1
    }
    let is_psk = crate::encryption::is_psk(enc);
    let is_sae = crate::encryption::is_sae(enc);
    let is_owe = crate::encryption::is_owe(enc);
    let assoc_ft = store
        .user_field_bool(client_s, "assoc_ft", "", now)
        .unwrap_or(false);
    let pmk: [u8; 32] = if is_psk {
        pmk_from_psk(psk, ssid)
    } else if is_sae || is_owe {
        // SAE/OWE PMK is reported by the agent after hostapd completes the
        // SAE authentication or OWE Diffie-Hellman exchange.
        lookup_radius_pmk(store, client_s, ssid, now)?
    } else if let Some(p) = known_pmk {
        *p
    } else {
        // Enterprise: EAP-Request/Identity goes out first; M1 only after the
        // relay's Access-Accept has captured the PMK. Without a captured PMK
        // there is nothing to derive from yet.
        if let Some(p) = lookup_radius_pmk(store, client_s, ssid, now) { p } else {
            return Some(crate::eap_relay::identity_request_frame(client, bssid));
        }
    };
    let assoc_akm = store
        .user_field_u64(client_s, "assoc_akm", "", now)
        .unwrap_or(0) as u32;
    // OKC: for enterprise profiles advertise the target-BSS PMKID in M1 so a
    // client with a cached PMKSA can respond with M2 directly instead of
    // starting EAP. Clients without a cached PMKSA ignore M1 and fall back to
    // EAPOL-Start/full EAP. FT clients use the FT protocol in M2/M3 and do
    // not expect an OKC PMKID in M1.
    let okc_pmkid = if !is_psk && !is_sae && !is_owe && !assoc_ft {
        let akmp = if assoc_akm != 0 {
            if assoc_akm & crate::ft_keys::WPA_KEY_MGMT_IEEE8021X_SHA256 != 0 {
                crate::ft_keys::WPA_KEY_MGMT_IEEE8021X_SHA256
            } else if assoc_akm & crate::ft_keys::WPA_KEY_MGMT_IEEE8021X != 0 {
                crate::ft_keys::WPA_KEY_MGMT_IEEE8021X
            } else {
                crate::okc::akmp_for_encryption(enc)
            }
        } else {
            crate::okc::akmp_for_encryption(enc)
        };
        Some(crate::okc::derive_pmkid(&pmk, &bssid, client, akmp))
    } else {
        None
    };
    let descriptor_ver =
        crate::ft_keys::key_descriptor_version_for_akm(enc, assoc_ft, assoc_akm);
    // Reuse a very recent M1 (same ANonce/replay counter) so repeated
    // association polls or an Access-Accept/poll race don't rotate the
    // ANonce while the client is answering the previous M1.
    let existing_m1 = store.m1_lookup(client_s, now);
    if let Some((anonce, rc, at_ms)) = existing_m1 {
        if at_ms > 0 && now.saturating_sub(at_ms) < 5_000 {
            let frame = build_eapol_m1_pmkid_80211(
                client, bssid, &anonce, rc, descriptor_ver, okc_pmkid.as_ref(),
            );
            if !four_way_retx_pending(store, *client) {
                schedule_four_way_retx(store, *client, frame.clone(), now, false);
            }
            return Some(frame);
        }
    }
    use ring::rand::SecureRandom as _;
    use std::cell::RefCell;
    static RNG: std::sync::OnceLock<ring::rand::SystemRandom> = std::sync::OnceLock::new();
    thread_local! {
        // Bulk-fill 4 KiB per getrandom call instead of one syscall per M1.
        static ANONCE_BUF: RefCell<([u8; 4096], usize)> = const { RefCell::new(([0u8; 4096], 4096)) };
    }
    let mut anonce = [0u8; 32];
    ANONCE_BUF.with(|cell| -> Option<()> {
        let mut g = cell.borrow_mut();
        if g.1 + 32 > g.0.len() {
            let rng = RNG.get_or_init(ring::rand::SystemRandom::new);
            rng.fill(&mut g.0).ok()?;
            g.1 = 0;
        }
        anonce.copy_from_slice(&g.0[g.1..g.1 + 32]);
        g.1 += 32;
        Some(())
    })?;
    // Replay counter: monotonic per client, +1 per EAPoL-Key message sent.
    // The value is persisted by M3; M1 only needs the next value and records
    // it in the m1 state record (saves a second state write per accept).
    let tx_rc = store.eapol_tx_replay(client_s, now).unwrap_or(0);
    let m1_rc = existing_m1.map_or(0, |(_, rc, _)| rc);
    let rc = tx_rc.max(m1_rc) + 1;
    // Record the M1 exactly as the sniffed-M1 branch does, so the M2 path
    // finds the ANonce it needs.
    let m1_record = crate::M1Record {
        bssid: mac_str(&bssid),
        anonce,
        client: client_s.to_string(),
        rc,
        at_ms: now,
    };
    if let Some(b) = batch {
        b.set_m1_record(client_s, m1_record, Some(now + 300_000));
    } else {
        store.set_m1_record(client_s, m1_record, Some(now + 300_000));
    }
    let frame = build_eapol_m1_pmkid_80211(
        client, bssid, &anonce, rc, descriptor_ver, okc_pmkid.as_ref(),
    );
    schedule_four_way_retx(store, *client, frame.clone(), now, false);
    Some(frame)
}

#[allow(clippy::too_many_arguments)]
fn store_tk_record(
    store: &StateStore,
    client: &str,
    aa: &str,
    ssid: &str,
    kck_verified: bool,
    tk: &[u8; 16],
    kek: &[u8; 16],
    suite: &str,
    kck: Option<&[u8; 16]>,
    mic_kind: Option<&str>,
    descriptor_ver: Option<u8>,
    pmf: bool,
) -> bool {
    if crate::users::is_client_blacklisted(store, client, crate::now_ms()) {
        invalidate_client_handshake(store, client);
        return false;
    }
    let mut value = serde_json::json!({
        "tk": crate::dp_protocol::hex_encode(tk),
        "kek": crate::dp_protocol::hex_encode(kek),
        "aa": aa,
        "ssid": ssid,
        "kck_verified": kck_verified,
        "suite": suite,
        "at_ms": crate::now_ms(),
    });
    if let Some(obj) = value.as_object_mut() {
        if let Some(kck) = kck {
            obj.insert("kck".into(), serde_json::json!(crate::dp_protocol::hex_encode(kck)));
        }
        if let Some(mic_kind) = mic_kind {
            obj.insert("mic".into(), serde_json::json!(mic_kind));
        }
        if let Some(descriptor_ver) = descriptor_ver {
            obj.insert("ver".into(), serde_json::json!(descriptor_ver));
        }
        if pmf {
            obj.insert("pmf".into(), serde_json::json!(true));
        }
    }
    store.set_local(
        StateKey::UserField { client: client.to_string(), field: "tk".into() },
        value,
        Some(crate::now_ms() + crate::DAY_MS),
    );
    store.set_local(
        StateKey::UserField { client: client.to_string(), field: "open_bss".into() },
        serde_json::Value::Null,
        None,
    );
    // Re-check: a blacklist/kick/reauth may race the M2/M3 completion.
    if crate::users::is_client_blacklisted(store, client, crate::now_ms()) {
        invalidate_client_handshake(store, client);
        return false;
    }
    true
}

pub fn store_tk(
    store: &StateStore,
    client: &str,
    aa: &str,
    ssid: &str,
    kck_verified: bool,
    tk: &[u8; 16],
    kek: &[u8; 16],
    suite: &str,
) {
    let _ = store_tk_record(
        store, client, aa, ssid, kck_verified, tk, kek, suite, None, None, None, false,
    );
}

/// Store the PTK derived at M2 without marking it verified/authorized yet.
/// 802.11-2020 §12.7.6.5 installs the PTK and opens the controlled port at
/// PTKINITDONE (after M4); the pending record carries the KCK and expected
/// M3 replay counter needed to verify M4. Returns false if blacklisted.
#[allow(clippy::too_many_arguments)]
fn store_pending_tk(
    store: &StateStore,
    client: &str,
    aa: &str,
    ssid: &str,
    tk: &[u8; 16],
    kek: &[u8; 16],
    kck: &[u8; 16],
    suite: &str,
    auth_method: &str,
    mic_kind: &str,
    descriptor_ver: u8,
    m3_rc: u64,
    pmf_negotiated: bool,
) -> bool {
    let now = crate::now_ms();
    if crate::users::is_client_blacklisted(store, client, now) {
        invalidate_client_handshake(store, client);
        return false;
    }
    let value = serde_json::json!({
        "tk": crate::dp_protocol::hex_encode(tk),
        "kek": crate::dp_protocol::hex_encode(kek),
        "kck": crate::dp_protocol::hex_encode(kck),
        "aa": aa,
        "ssid": ssid,
        "kck_verified": false,
        "pending_m4": true,
        "suite": suite,
        "auth_method": auth_method,
        "mic": mic_kind,
        "ver": descriptor_ver,
        "m3_rc": m3_rc,
        "pmf": pmf_negotiated,
        "at_ms": now,
    });
    store.set_local(
        StateKey::UserField { client: client.to_string(), field: "tk".into() },
        value,
        Some(now + crate::DAY_MS),
    );
    store.set_local(
        StateKey::UserField { client: client.to_string(), field: "open_bss".into() },
        serde_json::Value::Null,
        None,
    );
    if crate::users::is_client_blacklisted(store, client, crate::now_ms()) {
        invalidate_client_handshake(store, client);
        return false;
    }
    true
}

#[cfg(test)]
mod keyed_tests {
    use super::*;

    #[test]
    fn key_wrap_roundtrip_and_rejects_bad_lengths() {
        let kek = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f];
        let pt: Vec<u8> = (0u8..24).collect();
        let wrapped = aes_key_wrap(&kek, &pt).unwrap();
        assert_eq!(wrapped.len(), pt.len() + 8); // RFC 3394 adds one block
        assert_eq!(aes_key_unwrap(&kek, &wrapped).unwrap(), pt);
        // wrong KEK must fail the integrity check
        let kek2 = [0xffu8; 16];
        assert!(aes_key_unwrap(&kek2, &wrapped).is_err());
        // non-multiple-of-8 input rejected
        assert!(aes_key_wrap(&kek, &[0u8; 3]).is_err());
        assert!(aes_key_wrap(&kek, &[]).is_err());
    }

    #[test]
    fn m1_parses_back_and_is_detected_as_m1() {
        let client = [0x02, 0, 0, 0, 0, 1];
        let bssid = [0x02, 0, 0, 0, 0, 2];
        let anonce = [7u8; 32];
        // The wire frame starts with the 14-byte Ethernet header; the parser
        // consumes the EAPOL body.
        let f = build_eapol_m1(&client, &bssid, &anonce, 3, 2);
        let ek = EapolKey::parse(&f[14..]).unwrap();
        assert_eq!(ek.key_info & 0x0008, 0x0008); // pairwise
        assert_eq!(ek.key_info & 0x0080, 0x0080); // ACK
        assert_eq!(ek.key_info & 0x0100, 0); // no MIC bit
        assert!(ek.mic.iter().all(|&b| b == 0));
        assert_eq!(ek.nonce, anonce);
        let pairwise = ek.key_info & 0x0008 != 0;
        let ack_bit = ek.key_info & 0x0080 != 0;
        let mic_bit = ek.key_info & 0x0100 != 0;
        let mic_is_zero = ek.mic.iter().all(|&b| b == 0);
        assert!(pairwise && ack_bit && !mic_bit && mic_is_zero, "must classify as M1");
    }

    #[test]
    fn m3_mic_verifies_and_gtk_survives_wrap_unwrap() {
        let client = [0x02, 0, 0, 0, 0, 1];
        let bssid = [0x02, 0, 0, 0, 0, 2];
        let anonce = [7u8; 32];
        let gtk = generate_gtk();
        let kck = [0x11u8; 16];
        let kek = [0x22u8; 16];
        let rsn_ie = keyed_rsn_ie("wpa2");
        let f = build_eapol_m3(&client, &bssid, &anonce, &kck, &kek, &rsn_ie, &gtk, 0, &[], 5, 2)
            .unwrap();
        let ek = EapolKey::parse(&f[14..]).unwrap();
        let pairwise = ek.key_info & 0x0008 != 0;
        let ack_bit = ek.key_info & 0x0080 != 0;
        let mic_bit = ek.key_info & 0x0100 != 0;
        assert!(pairwise && ack_bit && mic_bit, "must classify as M3");
        assert_eq!(ek.key_info & 0x1000, 0x1000, "Key Data is AES-KW wrapped");
        // MIC verifies against our KCK
        assert!(verify_mic(&kck, &ek.frame_mic_zeroed, &ek.mic));
        // Key data unwraps back to the GTK KDE
        let kd_len = u16::from_be_bytes([f[14 + 97], f[14 + 98]]) as usize;
        let wrapped = &f[14 + 99..14 + 99 + kd_len];
        let plain = aes_key_unwrap(&kek, wrapped).unwrap();
        let (got_gtk, kid) = parse_gtk_kde(&plain).unwrap();
        assert_eq!(got_gtk, gtk);
        assert_eq!(kid, 0);
        // RSN IE first (wpa_auth order), then the GTK KDE; padded to a
        // multiple of 8 for AES-KW.
        assert_eq!(&plain[..rsn_ie.len()], &rsn_ie[..]);
        assert_eq!(&plain[rsn_ie.len()..rsn_ie.len() + gtk_kde(&gtk, 0, false).len()],
                   &gtk_kde(&gtk, 0, false)[..]);
        assert!(plain[rsn_ie.len() + gtk_kde(&gtk, 0, false).len()..]
            .iter().all(|&b| b == 0));
    }

    #[test]
    fn handle_eapol_m3_captures_gtk_from_stored_kek() {
        let store = StateStore::new("gtk-test");
        let client = "02:00:00:00:00:01";
        let bssid = "02:00:00:00:00:02";
        // Simulate a verified M2: store TK + KEK the way handle_eapol does.
        store_tk(
            &store,
            client,
            bssid,
            "wavetail-eap",
            true,
            &[0x33u8; 16],
            &[0x22u8; 16],
            "ccmp",
        );
        // Build the M3 with those exact keys.
        let client_mac = [0x02u8, 0, 0, 0, 0, 1];
        let bssid_mac = [0x02u8, 0, 0, 0, 0, 2];
        let gtk = [0x44u8; 16];
        let rsn_ie = keyed_rsn_ie("wpa2");
        let f = build_eapol_m3(&client_mac, &bssid_mac, &[7u8; 32], &[0x11u8; 16], &[0x22u8; 16], &rsn_ie, &gtk, 0, &[], 1, 2).unwrap();
        let r = handle_eapol(&store, "ap1", &bssid_mac, &client_mac, &f[14..], None).unwrap();
        assert_eq!(r["detail"], "gtk captured");
        // GTK lands per-BSSID in state.
        let v = store
            .get(
                &StateKey::UserField { client: format!("gtk:{bssid}"), field: "gtk".into() },
                crate::now_ms(),
            )
            .unwrap();
        let got = v.get("gtk").and_then(|g| g.as_str()).unwrap();
        let want: String = crate::dp_protocol::hex_encode(&gtk);
        assert_eq!(got, want);
        assert_eq!(v.get("key_index").and_then(serde_json::Value::as_u64), Some(0));
    }
}

#[cfg(test)]
mod eap_relay_tests {
    use super::*;
    use crate::radius::{Packet, Attribute};
    use crate::StateKey;
    use std::sync::Arc;

    fn eap_identity_resp(id: u8, identity: &str) -> Vec<u8> {
        // EAP-Response/Identity: code(2) id len type(1) identity
        let mut e = vec![2u8, id, 0, 0, 1];
        e.extend_from_slice(identity.as_bytes());
        let len = (e.len()) as u16;
        e[2..4].copy_from_slice(&len.to_be_bytes());
        e
    }

    /// Minimal RSN IE for M2 key data (pairwise/akm selectors).
    fn min_rsn_ie(pairwise: u8, akm: u8) -> Vec<u8> {
        vec![
            0x30, 20,
            0x01, 0x00,
            0x00, 0x0f, 0xac, 0x04, // group cipher CCMP
            0x01, 0x00,
            0x00, 0x0f, 0xac, pairwise, // pairwise cipher
            0x01, 0x00,
            0x00, 0x0f, 0xac, akm, // AKM
            0x00, 0x00,
        ]
    }

    fn eapol_80211(client: impl std::borrow::Borrow<[u8; 6]>, bssid: impl std::borrow::Borrow<[u8; 6]>, eap: &[u8]) -> Vec<u8> {
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
        let mut f = vec![0x08u8, 0x01]; // ToDS data (fc bit 0x0100)
        f.extend_from_slice(&[0u8; 2]); // duration
        f.extend_from_slice(bssid); // addr1
        f.extend_from_slice(client); // addr2
        f.extend_from_slice(bssid); // addr3
        f.extend_from_slice(&[0, 0]); // seq ctrl
        f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00]);
        f.extend_from_slice(&0x888eu16.to_be_bytes());
        f.extend_from_slice(&[2, 0]); // EAPoL: version, type=EAP
        f.extend_from_slice(&(eap.len() as u16).to_be_bytes());
        f.extend_from_slice(eap);
        f
    }

    #[test]
    fn parse_eapol_from_80211_roundtrip() {
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let eap = eap_identity_resp(3, "wilco@example.org");
        let raw = eapol_80211(client, bssid, &eap);
        let (ta, ra, got) = crate::eap_relay::parse_eapol_from_80211(&raw).unwrap();
        assert_eq!(ta, client);
        assert_eq!(ra, bssid);
        assert_eq!(got, eap);
        // Protected frames are not EAPoL candidates.
        let mut prot = raw.clone();
        prot[1] |= 0x40;
        assert!(crate::eap_relay::parse_eapol_from_80211(&prot).is_none());
        // Truncated body rejected.
        assert!(crate::eap_relay::parse_eapol_from_80211(&raw[..30]).is_none());
    }

    #[test]
    fn access_request_carries_eap_fragmented_and_ma() {
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        // >253-byte identity forces EAP-Message fragmentation across attrs.
        let long_id = "x".repeat(400);
        let mut eap = vec![2u8, 1, 0, 0, 1];
        eap.extend_from_slice(long_id.as_bytes());
        let len = (eap.len()) as u16;
        eap[2..4].copy_from_slice(&len.to_be_bytes());
        let p = crate::eap_relay::test_access_request(
            &client,
            &bssid,
            "ssid",
            "user@example.org",
            &eap,
            None,
            b"secret",
            7,
        );
        assert_eq!(p.code, crate::radius::ACCESS_REQUEST);
        assert_eq!(p.id, 7);
        let eap_attrs: Vec<&Attribute> =
            p.attrs.iter().filter(|a| a.typ == crate::radius::ATTR_EAP_MESSAGE).collect();
        assert!(eap_attrs.len() >= 2, "long EAP must be fragmented");
        let joined: Vec<u8> = eap_attrs.iter().flat_map(|a| a.value.iter().copied()).collect();
        assert_eq!(joined, eap);
        assert!(p.message_authenticator_attr().is_some(), "EAP requires MA");
        // And it verifies with the NAS secret.
        assert!(crate::radius::verify_message_authenticator(
            &p, None, b"secret"
        ));
    }

    #[test]
    fn enterprise_keyed_bss_without_pmk_sends_identity_request() {
        let store = StateStore::new("eap-start");
        let cn = "ap2";
        store.set_local(
            StateKey::UserField { client: format!("ap:{cn}"), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": "02:00:00:00:00:02"}),
            None,
        );
        store.set_local(
            StateKey::UserField {
                client: format!("ap:{cn}"),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-eap-keyed", "encryption": "wpa2",
                               "key": ""}),
            None,
        );
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let now = crate::now_ms();
        let f = handle_assoc_keyed(&store, cn, &client, "phy0-ap0", now)
            .expect("EAP BSS must send Identity request");
        // 802.11 data + LLC/SNAP + EAPoL type 0 + EAP-Request/Identity.
        assert_eq!(&f[24..32], &[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        assert_eq!(f[32], 2); // EAPoL version
        assert_eq!(f[33], 0); // EAP packet
        assert_eq!(f[36], 1); // EAP code = Request
        assert_eq!(f[40], 1); // EAP type = Identity
        // No M1 state recorded yet (no PMK).
        assert!(store
            .get(
                &StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
                now
            )
            .is_none());
    }

    /// A blocking mock `FreeRADIUS`: challenge → accept with MS-MPPE keys,
    /// reject for user "rejectme"; accounting responses. Records requests.
    pub struct MockRadius {
        pub auth_addr: std::net::SocketAddr,
        pub acct_addr: std::net::SocketAddr,
        pub auth_log: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        pub acct_log: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl Drop for MockRadius {
        fn drop(&mut self) {
            // Threads exit via read timeout; nothing to join in tests.
        }
    }

    pub fn spawn_mock_radius(secret: &[u8]) -> MockRadius {
        use std::net::UdpSocket;
        let secret = secret.to_vec();
        let auth_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let acct_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let auth_addr = auth_sock.local_addr().unwrap();
        let acct_addr = acct_sock.local_addr().unwrap();
        let auth_log: Arc<std::sync::Mutex<Vec<Vec<u8>>>> = Arc::default();
        let acct_log: Arc<std::sync::Mutex<Vec<Vec<u8>>>> = Arc::default();
        auth_sock.set_read_timeout(Some(std::time::Duration::from_millis(50))).unwrap();
        acct_sock.set_read_timeout(Some(std::time::Duration::from_millis(50))).unwrap();

        // Auth responder thread.
        {
            let sock = auth_sock.try_clone().unwrap();
            let secret = secret.clone();
            let log = auth_log.clone();
            std::thread::spawn(move || loop {
                let mut buf = vec![0u8; 4096];
                let Ok((n, src)) = sock.recv_from(&mut buf) else { continue };
                buf.truncate(n);
                log.lock().unwrap().push(buf.clone());
                let Ok(pkt) = Packet::parse(&buf) else { continue };
                let user = pkt.get_string(crate::radius::ATTR_USER_NAME).unwrap_or_default();
                let req_auth = pkt.authenticator;
                let mut resp = if user == "rejectme" {
                    Packet {
                        code: crate::radius::ACCESS_REJECT,
                        id: pkt.id,
                        authenticator: req_auth,
                        attrs: Vec::new(),
                    }
                } else if pkt.get(crate::radius::ATTR_STATE).is_some() {
                    // Accept with MS-MPPE keys (the MSK the relay captures).
                    let mut resp = Packet {
                        code: crate::radius::ACCESS_ACCEPT,
                        id: pkt.id,
                        authenticator: req_auth,
                        attrs: Vec::new(),
                    };
                    for (typ, key) in [
                        (crate::radius::MS_MPPE_RECV_KEY, [0x5au8; 16]),
                        (crate::radius::MS_MPPE_SEND_KEY, [0x5bu8; 16]),
                    ] {
                        let mut salt = [0x11u8, 0x22];
                        salt[0] |= 0x80;
                        let val = crate::radius::encrypt_mppe_key(&key, salt, &secret, &req_auth).unwrap();
                        let mut vsa = crate::radius::VENDOR_MICROSOFT.to_be_bytes().to_vec();
                        vsa.push(typ);
                        vsa.push((val.len() + 2) as u8);
                        vsa.extend_from_slice(&val);
                        resp.attrs.push(Attribute {
                            typ: crate::radius::ATTR_VENDOR_SPECIFIC,
                            value: vsa,
                        });
                    }
                    resp
                } else {
                    // Challenge: EAP-Request/MD5 + State.
                    let mut resp = Packet {
                        code: crate::radius::ACCESS_CHALLENGE,
                        id: pkt.id,
                        authenticator: req_auth,
                        attrs: Vec::new(),
                    };
                    let eap: [u8; 8] = [1, 2, 0, 8, 4, 16, 0, 0]; // EAP-Request/MD5
                    resp.attrs.push(Attribute {
                        typ: crate::radius::ATTR_EAP_MESSAGE,
                        value: eap.to_vec(),
                    });
                    resp.attrs.push(Attribute {
                        typ: crate::radius::ATTR_STATE,
                        value: vec![0xde; 16],
                    });
                    resp
                };
                let () = crate::radius::set_message_authenticator(&mut resp, Some(&req_auth), &secret);
                crate::radius::sign_response_authenticator(&mut resp, &req_auth, &secret);
                let _ = sock.send_to(&resp.encode(), src);
            });
        }

        // Accounting responder thread.
        {
            let sock = acct_sock.try_clone().unwrap();
            let secret = secret.clone();
            let log = acct_log.clone();
            std::thread::spawn(move || loop {
                let mut buf = vec![0u8; 4096];
                let Ok((n, src)) = sock.recv_from(&mut buf) else { continue };
                buf.truncate(n);
                log.lock().unwrap().push(buf.clone());
                let Ok(pkt) = Packet::parse(&buf) else { continue };
                let req_auth = pkt.authenticator;
                let mut resp = Packet {
                    code: crate::radius::ACCOUNTING_RESPONSE,
                    id: pkt.id,
                    authenticator: req_auth,
                    attrs: Vec::new(),
                };
                crate::radius::sign_response_authenticator(&mut resp, &req_auth, &secret);
                let _ = sock.send_to(&resp.encode(), src);
            });
        }

        MockRadius { auth_addr, acct_addr, auth_log, acct_log }
    }

    #[test]
    fn mock_radius_responds_directly() {
        let secret = b"testing123".to_vec();
        let mock = spawn_mock_radius(&secret);
        let client = [0x02u8, 0, 0, 0, 0, 9];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let eap = vec![2u8, 1, 0, 17, 1];
        let p = crate::eap_relay::test_access_request(&client, &bssid, "s", "probe", &eap, None, &secret, 11);
        use std::net::UdpSocket;
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(mock.auth_addr).unwrap();
        sock.send(&p.encode()).unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let mut buf = vec![0u8; 4096];
        match sock.recv(&mut buf) {
            Ok(n) => println!("MOCK RESPONDED: {} bytes, code {}", n, buf[0]),
            Err(e) => println!("MOCK SILENT: {e}"),
        }
    }

    #[tokio::test]
    async fn full_enterprise_keyed_flow() {
        let _g = crate::eap_relay::TEST_LOCK.lock().await;
        let secret = b"testing123".to_vec();
        let mock = spawn_mock_radius(&secret);
        let cfg = crate::eap_relay::EapRelayConfig {
            upstream: mock.auth_addr,
            acct_upstream: mock.acct_addr,
            secret: Arc::new(secret.clone()),
            nas_identifier: "wavetail-test".into(),
            timeout: std::time::Duration::from_millis(1500),
        };
        // Process-global config: this is the only test that installs it.
        crate::eap_relay::init(cfg);

        let store = Arc::new(StateStore::new("e2e-keyed"));
        let cn = "ap2";
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let client_s = "02:00:00:00:00:01";
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let bssid_s = "02:00:00:00:00:02";
        let now = crate::now_ms();
        store.set_local(
            StateKey::UserField { client: format!("ap:{cn}"), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": bssid_s}),
            None,
        );
        store.set_local(
            StateKey::UserField {
                client: format!("ap:{cn}"),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-eap-keyed", "encryption": "wpa2",
                               "key": ""}),
            None,
        );

        // 1. Association: enterprise keyed BSS -> EAP-Request/Identity.
        let f = handle_assoc_keyed(&store, cn, &client, "phy0-ap0", now).unwrap();
        assert_eq!(f[33], 0, "EAPoL type 0 (EAP), not EAPOL-Key");

        // 2. Client EAP-Response/Identity -> Access-Challenge comes back.
        let eap_resp = eap_identity_resp(1, "user@example.org");
        let raw = eapol_80211(client, bssid, &eap_resp);
        let (ta, ra, eap) = crate::eap_relay::parse_eapol_from_80211(&raw).unwrap();
        let out = crate::eap_relay::submit(&store, cn, "phy0-ap0", ta, ra, eap).await;
        assert_eq!(out.len(), 1, "one EAP-Request relayed back");
        assert_eq!(out[0][33], 0);
        assert_eq!(out[0][36], 1, "EAP code Request");
        // The relayed RADIUS request carried Calling/Called-Station-Id.
        {
            let log = mock.auth_log.lock().unwrap();
            let pkt = Packet::parse(&log[0]).unwrap();
            assert_eq!(
                pkt.get_string(crate::radius::ATTR_CALLING_STATION_ID).as_deref(),
                Some(client_s)
            );
            assert!(pkt
                .get_string(crate::radius::ATTR_CALLED_STATION_ID)
                .unwrap()
                .starts_with(&format!("{bssid_s}:wavetail-eap-keyed")));
            assert!(pkt.get(crate::radius::ATTR_MESSAGE_AUTHENTICATOR).is_some());
        }

        // 3. Client EAP-Response/MD5 (with State) -> Access-Accept: PMK
        //    captured, M1 triggered, accounting Start sent.
        let eap_md5: Vec<u8> = vec![2, 2, 0, 12, 4, 1, 2, 3, 4, 5, 6, 7];
        let raw = eapol_80211(client, bssid, &eap_md5);
        let (ta, ra, eap) = crate::eap_relay::parse_eapol_from_80211(&raw).unwrap();
        let out = crate::eap_relay::submit(&store, cn, "phy0-ap0", ta, ra, eap).await;
        assert_eq!(out.len(), 1, "M1 emitted on accept");
        let ek = EapolKey::parse(&out[0][32..]).unwrap();
        assert_eq!(ek.key_info & 0x0080, 0x0080, "M1 has ACK");
        // PMK captured from the MS-MPPE keys (recv||send, first 32 bytes).
        let pmk_rec = store
            .get(
                &StateKey::Pmk { client: client_s.into(), pmkid: "wavetail-eap-keyed".into() },
                crate::now_ms(),
            )
            .expect("PMK captured on accept");
        let want_pmk = [[0x5au8; 16], [0x5bu8; 16]].concat();
        assert_eq!(pmk_rec["pmk"], crate::radius::test_hex(&want_pmk));
        // The recorded M1's ANonce matches the emitted M1.
        let m1 = store
            .get(
                &StateKey::UserField { client: format!("eapol:{client_s}"), field: "m1".into() },
                crate::now_ms(),
            )
            .unwrap();
        let want_anonce: String = crate::dp_protocol::hex_encode(&ek.nonce);
        assert_eq!(m1["anonce"], want_anonce);
        // Accounting Start recorded.
        let acct = store
            .get(&StateKey::UserField { client: client_s.into(), field: "acct".into() }, crate::now_ms())
            .expect("acct session opened");
        assert_eq!(acct["open"], true);
        // Accounting Start is sent fire-and-forget on the accept hot path;
        // give the mock server thread a bounded moment to receive it.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while mock.acct_log.lock().unwrap().is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        assert!(!mock.acct_log.lock().unwrap().is_empty(), "Start sent to RADIUS");

        // 4. M2 from the client (computed from the captured PMK) -> M3 +
        //    GTK state + authorize.
        let anonce_hex = m1["anonce"].as_str().unwrap();
        let mut anonce = [0u8; 32];
        for (i, ch) in anonce_hex.chars().collect::<Vec<_>>().chunks(2).enumerate() {
            let s: String = ch.iter().collect();
            anonce[i] = u8::from_str_radix(&s, 16).unwrap();
        }
        let snonce = [9u8; 32];
        let pmk_arr: [u8; 32] = want_pmk.clone().try_into().unwrap();
        let ptk = derive_ptk(&pmk_arr, &bssid, &client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let m2 = build_eapol_key(
            0x0008 | 0x0100 | 2,
            16,
            1,
            &snonce,
            &min_rsn_ie(4, 1),
            Some(&kck),
            bssid,
            client,
        );
        let r = handle_eapol(&store, cn, &client, &bssid, &m2[14..], Some("phy0-ap0")).unwrap();
        assert_eq!(r["detail"], "ptk derived and tk stored");
        assert!(r.get("gtk").is_some(), "keyed M2 returns GTK for the agent");
        assert!(r.get("authorize").is_none(), "port authorization waits for M4: {r}");
        let m3_rc = store
            .get(
                &StateKey::UserField { client: format!("eapol:{client_s}"), field: "tx_replay".into() },
                crate::now_ms(),
            )
            .and_then(|v| v.as_u64())
            .expect("M3 replay counter");
        let m4 = test_build_m4(2, m3_rc, &kck, bssid, client, false);
        let r4 = handle_eapol(&store, cn, &client, &bssid, &m4, Some("phy0-ap0")).unwrap();
        assert_eq!(r4["detail"], "m4 verified and port authorized", "{r4}");
        assert_eq!(r4["authorize"][0]["method"], "eap", "{r4}");
        assert_eq!(
            store
                .get(
                    &StateKey::UserField { client: client_s.into(), field: "auth_method".into() },
                    crate::now_ms(),
                )
                .and_then(|v| v.as_str().map(String::from)),
            Some("eap".to_string())
        );
        let tkv = store
            .get(&StateKey::UserField { client: client_s.into(), field: "tk".into() }, crate::now_ms())
            .unwrap();
        assert_eq!(tkv["kck_verified"], true);

        // 5. Accounting: immediate tick = no interim (within 5 min).
        assert_eq!(crate::eap_relay::accounting_tick(&store, crate::now_ms()).await, 0);
        // Kill the TK (client left): tick sends Stop with Idle Timeout.
        store.set_local(
            StateKey::UserField { client: client_s.into(), field: "tk".into() },
            serde_json::Value::Null,
            Some(crate::now_ms()),
        );
        let before = mock.acct_log.lock().unwrap().len();
        let sent = crate::eap_relay::accounting_tick(&store, crate::now_ms()).await;
        assert!(sent >= 1, "Stop must be sent");
        let acct = store
            .get(&StateKey::UserField { client: client_s.into(), field: "acct".into() }, crate::now_ms())
            .unwrap();
        assert_eq!(acct["open"], false);
        assert_eq!(acct["terminate_cause"], "Idle Timeout");
        assert!(acct.get("session_time_s").is_some());
        {
            let acct_log = mock.acct_log.lock().unwrap();
            assert!(acct_log.len() > before, "Stop reached the server");
            // The Stop packet carries the session id + octet counters.
            let stop = Packet::parse(acct_log.last().unwrap()).unwrap();
            assert_eq!(stop.code, crate::radius::ACCOUNTING_REQUEST);
            assert_eq!(
                stop.get(crate::radius::ATTR_ACCT_STATUS_TYPE).map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]])),
                Some(2)
            );
            assert_eq!(
                stop.get(crate::radius::ATTR_ACCT_TERMINATE_CAUSE)
                    .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]])),
                Some(4),
                "RFC 2866 Idle Timeout is cause 4"
            );
            assert!(stop.get(crate::radius::ATTR_ACCT_SESSION_TIME).is_some());
            assert!(stop.get(crate::radius::ATTR_ACCT_INPUT_OCTETS).is_some());
        }

        // 6. Retransmit: client resends the identical EAP-Response →
        //    byte-identical RADIUS replay (server dedupes).
        let rclient = [0x02u8, 0, 0, 0, 0, 4];
        let retrans_eap = eap_identity_resp(1, "retransmit@example.org");
        let raw = eapol_80211(rclient, bssid, &retrans_eap);
        let (ta, ra, eap) = crate::eap_relay::parse_eapol_from_80211(&raw).unwrap();
        crate::eap_relay::submit(&store, cn, "phy0-ap0", ta, ra, eap.clone()).await;
        let first_len;
        {
            let log = mock.auth_log.lock().unwrap();
            first_len = log.len();
        }
        crate::eap_relay::submit(&store, cn, "phy0-ap0", ta, ra, eap).await;
        {
            let log = mock.auth_log.lock().unwrap();
            assert_eq!(log.len(), first_len + 1, "replay sends exactly one more request");
            assert_eq!(
                log[first_len - 1], log[first_len],
                "replay is byte-identical (same authenticator)"
            );
            let pkt = Packet::parse(&log[first_len]).unwrap();
            assert_eq!(
                pkt.get_string(crate::radius::ATTR_USER_NAME).as_deref(),
                Some("retransmit@example.org")
            );
        }

        // 7. Reject: upstream refuses with a bare Access-Reject → no
        //    manufactured EAP-Failure, no TK, no M1 state (RFC 3579 §2.6.3).
        let xs = "02:00:00:00:00:05";
        let raw = eapol_80211([0x02u8, 0, 0, 0, 0, 5], bssid, &eap_identity_resp(1, "rejectme"));
        let (ta, ra, eap) = crate::eap_relay::parse_eapol_from_80211(&raw).unwrap();
        let out = crate::eap_relay::submit(&store, cn, "phy0-ap0", ta, ra, eap).await;
        assert!(out.is_empty(), "bare Reject must not manufacture EAP-Failure");
        assert!(store
            .get(&StateKey::UserField { client: xs.into(), field: "tk".into() }, crate::now_ms())
            .is_none(), "no TK without accept");
        assert!(store
            .get(
                &StateKey::UserField { client: format!("eapol:{xs}"), field: "m1".into() },
                crate::now_ms()
            )
            .is_none(), "no M1 state without accept");

        // 8. Stale association with a still-valid TK: the controller's own
        //    accounting refresh must not keep the client live; tick sends Stop.
        let stale_s = "02:00:00:00:00:77";
        let old_ts = now - crate::CLIENT_STALE_MS - 60_000;
        store.apply_remote(crate::StateUpdate {
            key: StateKey::UserField { client: stale_s.into(), field: "tk".into() },
            value: serde_json::json!({
                "tk": "11".repeat(16), "kek": "22".repeat(16),
                "aa": bssid_s, "ssid": "wavetail-eap-keyed",
                "kck_verified": true, "suite": "ccmp", "at_ms": old_ts,
            }),
            version: crate::Version { timestamp_ms: old_ts, controller_id: "c".into(), seq: 1 },
            expires_at_ms: Some(now + crate::DAY_MS),
        });
        store.apply_remote(crate::StateUpdate {
            key: StateKey::UserField { client: stale_s.into(), field: "acct".into() },
            value: serde_json::json!({
                "session_id": "stale-session", "ap": cn, "bssid": bssid_s,
                "ssid": "wavetail-eap-keyed", "started_ms": old_ts,
                "base_in": 0, "base_out": 0, "last_ms": old_ts,
                "in_octets": 0, "out_octets": 0, "open": true,
            }),
            version: crate::Version { timestamp_ms: now, controller_id: "c".into(), seq: 2 },
            expires_at_ms: Some(now + crate::TWO_DAY_MS),
        });
        let before = mock.acct_log.lock().unwrap().len();
        let sent = crate::eap_relay::accounting_tick(&store, now).await;
        assert!(sent >= 1, "stale client with open session must get Stop");
        let log = mock.acct_log.lock().unwrap();
        let stop = log[before..].iter().find_map(|raw| {
            let pkt = Packet::parse(raw).ok()?;
            if pkt.get_string(crate::radius::ATTR_CALLING_STATION_ID).as_deref() == Some(stale_s) {
                Some(pkt)
            } else {
                None
            }
        }).expect("Stop packet for stale client");
        assert_eq!(
            stop.get(crate::radius::ATTR_ACCT_STATUS_TYPE)
                .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]])),
            Some(2), "must be Accounting-Request Stop, not Interim"
        );
    }

    #[test]
    fn octets_default_to_zero_before_dataplane() {
        let mac = [0x02u8, 0, 0, 0, 0, 0x77];
        assert_eq!(crate::dataplane::octets_for(&mac), (0, 0));
    }
}

#[cfg(test)]
mod identity_lifecycle_tests {
    use super::*;

    /// Minimal RSN IE for M2 key data (pairwise/akm selectors).
    fn rsn_ie(pairwise: u8, akm: u8) -> Vec<u8> {
        vec![
            0x30, 20,
            0x01, 0x00,
            0x00, 0x0f, 0xac, 0x04, // group cipher CCMP
            0x01, 0x00,
            0x00, 0x0f, 0xac, pairwise, // pairwise cipher
            0x01, 0x00,
            0x00, 0x0f, 0xac, akm, // AKM
            0x00, 0x00,
        ]
    }

    /// PSK association must set USER/OUTER-ID to the STA MAC, and must NOT
    /// inherit an identity recorded while the client was on another BSS.
    #[test]
    fn psk_handshake_resets_identity_to_sta_mac() {
        let store = StateStore::new("psk-ident");
        let client = "02:00:00:00:00:42";
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        // Stale identity from an earlier enterprise association on another BSS.
        store.set_local(
            StateKey::UserField { client: client.into(), field: "identity".into() },
            serde_json::json!({"radius_user": "alice@corp.example", "outer_identity": "anon@corp.example"}),
            None,
        );
        // Stale open session from the same.
        store.set_local(
            StateKey::UserField { client: client.into(), field: "radius_session".into() },
            serde_json::json!({"status": "Start", "user": "alice@corp.example", "acct_session_id": "old"}),
            None,
        );
        // PSK profile for the new BSS.
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-psk", "encryption": "psk2", "key": "hunter2"}),
            None,
        );
        // M1 + genuine M2 from the PSK PMK.
        let client_mac = [0x02u8, 0, 0, 0, 0, 0x42];
        let now = crate::now_ms();
        // M1 record (as the sniffed-M1 branch would have stored).
        let anonce = [7u8; 32];
        let anonce_hex: String = crate::dp_protocol::hex_encode(&anonce);
        store.set_local(
            StateKey::UserField { client: "eapol:02:00:00:00:00:42".into(), field: "m1".into() },
            serde_json::json!({
                "bssid": "02:00:00:00:00:02",
                "anonce": anonce_hex,
                "client": "02:00:00:00:00:42",
                "rc": 1u64,
            }),
            Some(now + 300_000),
        );
        let pmk = pmk_from_psk("hunter2", "wavetail-psk");
        let snonce = [9u8; 32];
        let ptk = derive_ptk(&pmk, &bssid, &client_mac, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let m2 = build_eapol_key(0x0008 | 0x0100 | 2, 16, 1, &snonce, &rsn_ie(4, 1), Some(&kck), bssid, client_mac);
        let r = handle_eapol(&store, "ap1", &client_mac, &bssid, &m2[14..], Some("phy0-ap0")).unwrap();
        assert_eq!(r["detail"], "ptk derived and tk stored");
        // Identity is now the STA MAC, both flavors.
        let id = store
            .get(&StateKey::UserField { client: client.into(), field: "identity".into() }, now)
            .expect("identity written");
        assert_eq!(id["radius_user"], client, "PSK user = STA MAC");
        assert_eq!(id["outer_identity"], client, "PSK outer = STA MAC");
        // The old session is closed (Roamed), not left dangling as Start.
        let sess = store
            .get(&StateKey::UserField { client: client.into(), field: "radius_session".into() }, now)
            .unwrap();
        assert_eq!(sess["status"], "Stop", "stale session from other BSS closed");
        assert_eq!(sess["terminate_cause"], "Roamed");
        // And it shows in the user table.
        let rows = crate::users::build_users(&store, now);
        let row = rows.iter().find(|u| u.mac == client).expect("row exists");
        assert_eq!(row.user.as_deref(), Some(client));
        assert_eq!(row.outer_identity.as_deref(), Some(client));
    }

    /// EAP association must keep the RADIUS identity (not overwrite with MAC).
    #[test]
    fn eap_handshake_keeps_captured_identity() {
        let store = StateStore::new("eap-ident");
        let client = "02:00:00:00:00:43";
        let client_mac = [0x02u8, 0, 0, 0, 0, 0x43];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        store.set_local(
            StateKey::UserField { client: client.into(), field: "identity".into() },
            serde_json::json!({"radius_user": "alice@corp.example", "outer_identity": "anon@corp.example"}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-eap", "encryption": "wpa2", "key": ""}),
            None,
        );
        let now = crate::now_ms();
        // PMK from the captured MSK path (simulate a prior accept).
        store.set_local(
            StateKey::Pmk { client: client.into(), pmkid: "wavetail-eap".into() },
            serde_json::json!({"pmk": crate::radius::test_hex(&[0x5au8; 32]), "msk": "", "pmkid": ""}),
            None,
        );
        let anonce = [7u8; 32];
        let snonce = [9u8; 32];
        // M1 record (as the sniffed-M1 branch would have stored).
        let anonce_hex: String = crate::dp_protocol::hex_encode(&anonce);
        store.set_local(
            StateKey::UserField { client: "eapol:02:00:00:00:00:43".into(), field: "m1".into() },
            serde_json::json!({
                "bssid": "02:00:00:00:00:02",
                "anonce": anonce_hex,
                "client": "02:00:00:00:00:43",
                "rc": 1u64,
            }),
            Some(now + 300_000),
        );
        let ptk = derive_ptk(&[0x5au8; 32], &bssid, &client_mac, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let m2 = build_eapol_key(0x0008 | 0x0100 | 2, 16, 1, &snonce, &rsn_ie(4, 1), Some(&kck), bssid, client_mac);
        let r = handle_eapol(&store, "ap1", &client_mac, &bssid, &m2[14..], Some("phy0-ap0")).unwrap();
        assert_eq!(r["detail"], "ptk derived and tk stored");
        let id = store
            .get(&StateKey::UserField { client: client.into(), field: "identity".into() }, now)
            .expect("identity intact");
        assert_eq!(id["radius_user"], "alice@corp.example", "EAP identity preserved");
        assert_eq!(id["outer_identity"], "anon@corp.example");
    }

    /// Accept without MS-MPPE keys: no capture, no identity write.
    #[test]
    fn accept_without_msk_writes_nothing() {
        let store = StateStore::new("nomsk");
        let client = [0x02u8, 0, 0, 0, 0, 0x55];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let req = crate::eap_relay::test_access_request(
            &client, &bssid, "s", "someone@x", &[2u8, 1, 0, 6, 1, b'u'], None, b"sec", 1,
        );
        let resp = crate::radius::Packet {
            code: crate::radius::ACCESS_ACCEPT,
            id: 1,
            authenticator: [0u8; 16],
            attrs: vec![],
        };
        let r = crate::radius::capture_pmk_from_accept(
            &resp, &req, b"sec", &req.authenticator, &store,
        ).unwrap();
        assert!(r.is_none(), "no MSK → no capture");
        assert!(store
            .get(&StateKey::UserField { client: "02:00:00:00:00:55".into(), field: "identity".into() }, crate::now_ms())
            .is_none(), "identity untouched without MSK");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Debug: dump the server-side KCK + M2 for the live-hardware inputs so
    /// the python client frame can be diffed byte by byte.
    #[test]
    fn dump_m2_bytes_for_live_diff() {
        let pmk = pmk_from_psk("wavetail-lab-test-key", "wavetail-keyed-2g");
        let client = [0x02u8, 0, 0, 0, 0, 0x42];
        let bssid = [0x9eu8, 0xaf, 0xca, 0xe4, 0x19, 0xd8];
        let mut anonce = [0u8; 32];
        let ah = "148e1b58ffdf8be21f25e6a0fcf051d0aab6aac57da0b04dafb3dd7af4b215a8";
        for (i, c) in ah.as_bytes().chunks(2).enumerate() {
            anonce[i] = u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap();
        }
        let snonce = [0x11u8; 32];
        let ptk = derive_ptk(&pmk, &bssid, &client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[..16].try_into().unwrap();
        let hex: String = crate::dp_protocol::hex_encode(&ptk[..16]);
        println!("SERVER_KCK {hex}");
        let m2 = build_eapol_key(0x0008 | 0x0100 | 2, 16, 1, &snonce, &rsn_ie(4, 1), Some(&kck), bssid, client);
        let hex2: String = crate::dp_protocol::hex_encode(&m2[14..]);
        println!("SERVER_M2 {hex2}");
    }

    /// Interop: PTK must match the standard 802.11i PRF-512 (HMAC-SHA1,
    /// counter 0..=3), computed independently here like every real client.
    #[test]
    fn ptk_matches_standard_prf512() {
        let pmk = [[0x5au8; 16], [0x5bu8; 16]].concat();
        let pmk: [u8; 32] = pmk.try_into().unwrap();
        let aa = [0x9eu8, 0xaf, 0xca, 0xe4, 0x19, 0xd8];
        let spa = [0x02u8, 0, 0, 0, 0, 0x42];
        let anonce: [u8; 32] = core::array::from_fn(|i| (i * 7 + 1) as u8);
        let snonce: [u8; 32] = core::array::from_fn(|i| (i * 13 + 3) as u8);
        let ptk = derive_ptk(&pmk, &aa, &spa, &anonce, &snonce);
        // Independent implementation (HMAC-SHA1, i = 0..=3, per hostapd
        // sha1_prf).
        let mut data = Vec::new();
        data.extend_from_slice(&aa.min(spa));
        data.extend_from_slice(&aa.max(spa));
        data.extend_from_slice(&anonce.min(snonce));
        data.extend_from_slice(&anonce.max(snonce));
        let mut expect = Vec::new();
        for i in 0u8..=3u8 {
            use hmac::Mac;
            type HmacSha1 = hmac::Hmac<sha1::Sha1>;
            let mut msg = b"Pairwise key expansion\x00".to_vec();
            msg.extend_from_slice(&data);
            msg.push(i);
            let mut mac = <HmacSha1 as Mac>::new_from_slice(&pmk).unwrap();
            mac.update(&msg);
            expect.extend_from_slice(&mac.finalize().into_bytes());
        }
        expect.truncate(64);
        assert_eq!(ptk.to_vec(), expect, "KDF must match 802.11i PRF-512");
    }

    /// Regression: real `wpa_supplicant` M2 captured from the lab STA
    /// (EAP-TLS PMK + `ANonce` from the controller's M1). The KCK MIC must
    /// verify with the derived PTK; this catches PRF counter/ordering bugs.
    #[test]
    fn real_wpa2_m2_mic_verifies() {
        let pmk: [u8; 32] = [
            0x49, 0x21, 0x9a, 0xec, 0x17, 0xf7, 0xbf, 0x96,
            0x0f, 0x74, 0x01, 0x4a, 0x46, 0x7a, 0x1a, 0x02,
            0xb5, 0x69, 0xf6, 0xa6, 0x5f, 0xc6, 0x57, 0x51,
            0x31, 0x98, 0x4e, 0xbe, 0x35, 0x7b, 0xd3, 0x89,
        ];
        let anonce: [u8; 32] = [
            0x9e, 0x99, 0xa0, 0x7d, 0x90, 0x8f, 0xc1, 0x26,
            0x7e, 0x97, 0x5c, 0xa3, 0xd9, 0x94, 0x9a, 0x5e,
            0x5b, 0xcf, 0x07, 0x09, 0xa0, 0x6d, 0x2d, 0x65,
            0x49, 0x21, 0x75, 0xeb, 0x00, 0xba, 0x6e, 0xd1,
        ];
        let bssid = [0x76u8, 0x63, 0xf8, 0x51, 0xd9, 0x51];
        let client = [0x02u8, 0, 0, 0, 0, 0x30];
        let m2: Vec<u8> = (0..121)
            .map(|i| {
                let hex = concat!(
                    "0103007502010a0000000000000000000364a15bbd9cf66557855d43d639",
                    "b3a9d4b7252e341a33cabd296b8e7c8a4423d40000000000000000000000",
                    "00000000000000000000000000000000000000000072b9e235aa657f7d9d",
                    "bec88a3b91a9de001630140100000fac040100000fac040100000fac010c",
                    "00"
                );
                u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap()
            })
            .collect();
        let ek = EapolKey::parse(&m2).expect("parse M2");
        let snonce: [u8; 32] = ek.nonce;
        let ptk = derive_ptk(&pmk, &bssid, &client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        assert!(verify_mic(&kck, &ek.frame_mic_zeroed, &ek.mic));
    }

    #[test]
    fn aes_key_wrap_matches_rfc3394_vector() {
        let kek: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let plain: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        let wrapped = aes_key_wrap(&kek, &plain).unwrap();
        assert_eq!(
            wrapped,
            vec![
                0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
                0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
                0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
            ]
        );
        assert_eq!(aes_key_unwrap(&kek, &wrapped).unwrap(), plain);
    }

    #[test]
    fn keyed_rsn_ie_matches_hostapd_beacon_ie() {
        // wpa2 (WPA2-EAP, CCMP, WMM, no PMF) as generated by hostapd.
        assert_eq!(
            keyed_rsn_ie("wpa2"),
            vec![
                0x30, 0x14, 0x01, 0x00,
                0x00, 0x0f, 0xac, 0x04,
                0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
                0x01, 0x00, 0x00, 0x0f, 0xac, 0x01,
                0x0c, 0x00,
            ]
        );
        // psk2: same but AKM PSK (00-0f-ac-02).
        let psk = keyed_rsn_ie("psk2");
        assert_eq!(&psk[..2], &[0x30, 0x14]);
        assert_eq!(&psk[16..20], &[0x00, 0x0f, 0xac, 0x02]);
        assert_eq!(&psk[20..22], &[0x0c, 0x00]);
    }

    fn rsn_ie(pairwise: u8, akm: u8) -> Vec<u8> {
        vec![
            0x30, 20,
            0x01, 0x00,
            0x00, 0x0f, 0xac, 0x04,
            0x01, 0x00,
            0x00, 0x0f, 0xac, pairwise,
            0x01, 0x00,
            0x00, 0x0f, 0xac, akm,
            0x00, 0x00,
        ]
    }

    // 802.11-2020 11.3.5.2: the STA deletes its PTKSA before association;
    // 11.3.5.3 l)/p): the AP deletes the old PTKSA on association success and
    // starts a new 4-way handshake. The full-EAP fallback additionally drops
    // cached PMKs (11.3.5.2), while association itself must preserve them.
    #[test]
    fn invalidate_client_handshake_clears_pmk_tk_and_m1() {
        let store = StateStore::new("invalidate-test");
        let client = "02:00:00:00:00:30";
        let now = crate::now_ms();
        store.set_local(
            StateKey::Pmk { client: client.into(), pmkid: "wavetail-keyed-eap-2g".into() },
            serde_json::json!({"pmk": "11".repeat(32)}),
            None,
        );
        store_tk(&store, client, "76:63:f8:51:d9:51", "wavetail-keyed-eap-2g",
                 true, &[0x22; 16], &[0x33; 16], "ccmp");
        store.set_local(
            StateKey::UserField { client: format!("eapol:{client}"), field: "m1".into() },
            serde_json::json!({"anonce": "44".repeat(32), "rc": 1, "at_ms": now}),
            None,
        );
        assert!(lookup_radius_pmk(&store, client, "wavetail-keyed-eap-2g", now).is_some());
        invalidate_client_handshake(&store, client);
        assert!(lookup_radius_pmk(&store, client, "wavetail-keyed-eap-2g", now).is_none(),
                "full-EAP fallback must invalidate cached PMK");
        assert!(store.get(&StateKey::UserField { client: client.into(), field: "tk".into() }, now)
                .is_some_and(|v| v["kck_verified"] == false));
        assert_eq!(m1_at_ms(&store, client, now), 0);
    }

    // 802.11-2020 11.3.5.3 l)/p): association success deletes the old PTKSA
    // and starts a new 4-way handshake, but the PMK is not deleted. 12.7.6.5
    // installs the new PTK after M4 (Authenticator) / after sending M4
    // (Supplicant).
    #[test]
    fn invalidate_client_tk_preserves_pmk_and_clears_tk_m1() {
        let store = StateStore::new("invalidate-tk-test");
        let client = "02:00:00:00:00:31";
        let now = crate::now_ms();
        store.set_local(
            StateKey::Pmk { client: client.into(), pmkid: "wavetail-keyed-eap-2g".into() },
            serde_json::json!({"pmk": "11".repeat(32)}),
            None,
        );
        store_tk(&store, client, "76:63:f8:51:d9:51", "wavetail-keyed-eap-2g",
                 true, &[0x22; 16], &[0x33; 16], "ccmp");
        store.set_local(
            StateKey::UserField { client: format!("eapol:{client}"), field: "m1".into() },
            serde_json::json!({"anonce": "44".repeat(32), "rc": 1, "at_ms": now}),
            None,
        );
        invalidate_client_tk(&store, client);
        assert!(lookup_radius_pmk(&store, client, "wavetail-keyed-eap-2g", now).is_some(),
                "association must preserve the PMK");
        assert!(store.get(&StateKey::UserField { client: client.into(), field: "tk".into() }, now)
                .is_some_and(|v| v["kck_verified"] == false),
                "old PTKSA must be invalidated");
        assert_eq!(m1_at_ms(&store, client, now), 0,
                "M1 must be invalidated so a fresh ANonce is generated");
    }

    #[test]
    fn handle_assoc_keyed_triggers_m1_for_psk_bss() {
        let store = StateStore::new("m1-test");
        let cn = "ap2";
        // Keyed BSS registry: ifname -> BSS MAC.
        store.set_local(
            StateKey::UserField { client: format!("ap:{cn}"), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": "02:00:00:00:00:02"}),
            None,
        );
        // PSK profile bound to that ifname.
        store.set_local(
            StateKey::UserField {
                client: format!("ap:{cn}"),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-keyed", "encryption": "psk2",
                               "key": "hunter2"}),
            None,
        );
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let now = crate::now_ms();
        let f = handle_assoc_keyed(&store, cn, &client, "phy0-ap0", now).expect("m1 built");
        // Shape: 802.11 data FromDS + LLC/SNAP + EAPOL-Key.
        assert_eq!(f[0], 0x08);
        assert_eq!(f[1], 0x02);
        // FromDS addresses: addr1=DA(client), addr2=TA(BSSID), addr3=SA(BSSID).
        // Supplicant drops EAPOL-Key frames whose source is not its BSSID.
        assert_eq!(&f[4..10], &client);
        assert_eq!(&f[10..16], &[0x02, 0, 0, 0, 0, 2]);
        assert_eq!(&f[16..22], &[0x02, 0, 0, 0, 0, 2]);
        assert_eq!(&f[24..32], &[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        let ek = EapolKey::parse(&f[32..]).unwrap();
        assert_eq!(ek.nonce.len(), 32);
        // The M1 state must be exactly what the M2 path consumes.
        let m1 = store
            .get(
                &StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
                now,
            )
            .unwrap();
        assert_eq!(m1["bssid"], "02:00:00:00:00:02");
        // ANonce recorded matches the frame's ANonce.
        let anonce_hex = m1["anonce"].as_str().unwrap();
        let want: String = crate::dp_protocol::hex_encode(&ek.nonce);
        assert_eq!(anonce_hex, want);
        // A repeated M1 within the reuse window is idempotent (same ANonce
        // and replay counter), so an assoc poll race cannot rotate the nonce
        // while the client is answering it.
        let f2 = handle_assoc_keyed(&store, cn, &client, "phy0-ap0", now).unwrap();
        let ek2 = EapolKey::parse(&f2[32..]).unwrap();
        assert_eq!(ek.nonce, ek2.nonce, "recent M1 must be reused");
        assert_eq!(ek.replay, ek2.replay);
        // A new association invalidates the handshake state: fresh ANonce and
        // bumped replay counter.
        invalidate_client_handshake(&store, "02:00:00:00:00:01");
        let f3 = handle_assoc_keyed(&store, cn, &client, "phy0-ap0", now).unwrap();
        let ek3 = EapolKey::parse(&f3[32..]).unwrap();
        assert_ne!(ek.nonce, ek3.nonce, "new handshake must use a fresh ANonce");
        assert_ne!(ek.replay, ek3.replay, "new handshake bumps replay counter");
    }

    #[test]
    fn keyed_m2_yields_m3_and_gtk_state() {
        let store = StateStore::new("m3-test");
        let cn = "ap2";
        store.set_local(
            StateKey::UserField { client: format!("ap:{cn}"), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": "02:00:00:00:00:02"}),
            None,
        );
        store.set_local(
            StateKey::UserField {
                client: format!("ap:{cn}"),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-keyed", "encryption": "psk2",
                               "key": "hunter2"}),
            None,
        );
        // Full handshake: M1 trigger, then a genuine M2 (computed like the
        // client would, from the same PMK).
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let now = crate::now_ms();
        let _m1 = handle_assoc_keyed(&store, cn, &client, "phy0-ap0", now).unwrap();
        let m1_rec = store
            .get(
                &StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
                now,
            )
            .unwrap();
        let anonce_hex = m1_rec["anonce"].as_str().unwrap();
        let mut anonce = [0u8; 32];
        for (i, ch) in anonce_hex.chars().collect::<Vec<_>>().chunks(2).enumerate() {
            let s: String = ch.iter().collect();
            anonce[i] = u8::from_str_radix(&s, 16).unwrap();
        }
        let pmk = pmk_from_psk("hunter2", "wavetail-keyed");
        let snonce = [9u8; 32];
        let ptk = derive_ptk(&pmk, &bssid, &client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let m1_rc = m1_rec["rc"].as_u64().unwrap();
        let m2 = build_eapol_key(
            0x0008 | 0x0100 | 2,
            16,
            m1_rc,
            &snonce,
            &rsn_ie(4, 1),
            Some(&kck),
            bssid,
            client,
        );
        let r = handle_eapol(&store, cn, &client, &bssid, &m2[14..], Some("phy0-ap0")).unwrap();
        assert_eq!(r["detail"], "ptk derived and tk stored");
        assert!(r.get("authorize").is_none(), "M2 must not authorize: {r}");
        // Keyed BSS: GTK materialized per BSSID and exposed for the agent.
        assert!(r.get("gtk").is_some(), "keyed M2 must return gtk: {r}");
        let gtkv = store
            .get(
                &StateKey::UserField { client: "gtk:02:00:00:00:00:02".into(), field: "gtk".into() },
                now,
            )
            .unwrap();
        assert!(gtkv.get("gtk").and_then(|g| g.as_str()).is_some());
        // Pending TK is not verified/authorized until M4.
        let tkv = store
            .get(
                &StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() },
                now,
            )
            .unwrap();
        assert_eq!(tkv["kck_verified"], false);
        assert_eq!(tkv["pending_m4"], true);
        let m3_rc = store
            .get(
                &StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "tx_replay".into() },
                now,
            )
            .and_then(|v| v.as_u64())
            .unwrap();
        let m4 = test_build_m4(2, m3_rc, &kck, bssid, client, false);
        let r4 = handle_eapol(&store, cn, &client, &bssid, &m4, Some("phy0-ap0")).unwrap();
        assert_eq!(r4["detail"], "m4 verified and port authorized", "{r4}");
        assert_eq!(r4["authorize"][0]["method"], "4wh", "{r4}");
        assert_eq!(
            store
                .get(
                    &StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "auth_method".into() },
                    now,
                )
                .and_then(|v| v.as_str().map(String::from)),
            Some("4wh".to_string())
        );
        let tkv = store
            .get(
                &StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() },
                now,
            )
            .unwrap();
        assert_eq!(tkv["kck_verified"], true);
    }

    #[test]
    fn keyed_m3_replay_counter_advances_past_m1_after_stale_tx_replay() {
        let store = StateStore::new("m3-replay-test");
        let cn = "ap2";
        store.set_local(
            StateKey::UserField { client: format!("ap:{cn}"), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": "02:00:00:00:00:02"}),
            None,
        );
        store.set_local(
            StateKey::UserField {
                client: format!("ap:{cn}"),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-keyed", "encryption": "psk2",
                               "key": "hunter2"}),
            None,
        );
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let now = crate::now_ms();
        // Older M3 persisted tx_replay=2; a later invalidated M1 had rc=10.
        // A new association must build M1 with rc=11 and M3 with rc=12,
        // never regressing to tx_replay+1=3 (which supplicants drop).
        store.set_local(
            StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "tx_replay".into() },
            serde_json::json!(2),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
            serde_json::json!({"anonce": "00".repeat(32), "rc": 10, "at_ms": now}),
            None,
        );
        invalidate_client_handshake(&store, "02:00:00:00:00:01");
        let _ = crate::dataplane::take_test_raw_frames();
        let m1_raw = handle_assoc_keyed(&store, cn, &client, "phy0-ap0", now).unwrap();
        let m1 = EapolKey::parse(&m1_raw[32..]).unwrap();
        let m1_rc = u64::from_be_bytes(m1.replay);
        assert_eq!(m1_rc, 11, "M1 consumes the next replay counter");
        let anonce_hex = store
            .get(
                &StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
                now,
            )
            .unwrap()["anonce"]
            .as_str()
            .unwrap()
            .to_string();
        let mut anonce = [0u8; 32];
        for (i, ch) in anonce_hex.as_bytes().chunks(2).enumerate() {
            anonce[i] = u8::from_str_radix(std::str::from_utf8(ch).unwrap(), 16).unwrap();
        }
        let pmk = pmk_from_psk("hunter2", "wavetail-keyed");
        let snonce = [9u8; 32];
        let ptk = derive_ptk(&pmk, &bssid, &client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let m2 = build_eapol_key(
            0x0008 | 0x0100 | 2,
            16,
            m1_rc,
            &snonce,
            &rsn_ie(4, 1),
            Some(&kck),
            bssid,
            client,
        );
        let r = handle_eapol(&store, cn, &client, &bssid, &m2[14..], Some("phy0-ap0")).unwrap();
        assert_eq!(r["detail"], "ptk derived and tk stored", "{r}");
        let frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(frames.len(), 1, "one M3 injected");
        let m3 = EapolKey::parse(&frames[0][32..]).unwrap();
        let m3_rc = u64::from_be_bytes(m3.replay);
        assert_eq!(m3_rc, 12, "M3 must advance past M1, not reuse stale tx_replay");
        assert!(m3_rc > m1_rc);
        assert_eq!(m3.nonce, m1.nonce);
        let m4 = test_build_m4(2, m3_rc, &kck, bssid, client, false);
        let r4 = handle_eapol(&store, cn, &client, &bssid, &m4, Some("phy0-ap0")).unwrap();
        assert_eq!(r4["detail"], "m4 verified and port authorized", "{r4}");
    }

    #[test]
    fn m3_wraps_gtk_and_igtk_together() {
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let gtk = generate_gtk();
        let (igtk, ipn) = generate_igtk();
        let kck = [0x11u8; 16];
        let kek = [0x22u8; 16];
        let extra = igtk_kde(&igtk, 0, &ipn);
        let rsn_ie = keyed_rsn_ie("sae");
        let f = build_eapol_m3(&client, &bssid, &[7u8; 32], &kck, &kek, &rsn_ie, &gtk, 0, &extra, 5, 2)
            .unwrap();
        let ek = EapolKey::parse(&f[14..]).unwrap();
        assert!(verify_mic(&kck, &ek.frame_mic_zeroed, &ek.mic));
        let kd_len = u16::from_be_bytes([f[14 + 97], f[14 + 98]]) as usize;
        let wrapped = &f[14 + 99..14 + 99 + kd_len];
        let plain = aes_key_unwrap(&kek, wrapped).unwrap();
        // RSN IE, then GTK KDE, then IGTK KDE inside the single wrapped blob
        // (wpa_auth order); the IGTK KDE carries the IPN. Trailing zero
        // padding (AES-KW block alignment) is stripped from the comparison.
        let gtk_len = gtk_kde(&gtk, 0, false).len();
        let off = rsn_ie.len();
        assert_eq!(&plain[..off], &rsn_ie[..]);
        assert_eq!(&plain[off + gtk_len..off + gtk_len + extra.len()], &extra[..]);
        let tail = &plain[off + gtk_len + extra.len()..];
        assert!(tail.iter().all(|&b| b == 0), "padding only: {tail:?}");
        assert_eq!(&extra[2..6], &[0x00, 0x0f, 0xac, 0x09], "IGTK KDE selector");
        assert_eq!(&extra[6..8], &[0x00, 0x00], "IGTK KDE: key_id 0 LE");
        assert_eq!(&extra[8..14], &ipn[..]);
    }

    #[test]
    fn unkeyed_m2_does_not_materialize_gtk() {        let store = StateStore::new("shadow-test");
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        // No keyed_bss registry: shadow mode.
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-lab", "encryption": "psk2",
                               "key": "hunter2"}),
            None,
        );
        let now = crate::now_ms();
        let pmk = pmk_from_psk("hunter2", "wavetail-lab");
        // Shadow-mode M2 needs the M1 record (hostapd sent M1; agent sniffed).
        let anonce = [7u8; 32];
        let anonce_hex: String = crate::dp_protocol::hex_encode(&anonce);
        store.set_local(
            StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
            serde_json::json!({
                "bssid": "02:00:00:00:00:02",
                "anonce": anonce_hex,
                "client": "02:00:00:00:00:01",
                "rc": 1u64,
            }),
            Some(now + 300_000),
        );
        let snonce = [9u8; 32];
        let ptk = derive_ptk(&pmk, &bssid, &client, &[7u8; 32], &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let m2 = build_eapol_key(
            0x0008 | 0x0100 | 2, 16, 1, &snonce, &rsn_ie(4, 1), Some(&kck), bssid, client,
        );
        let r = handle_eapol(&store, "ap1", &client, &bssid, &m2[14..], Some("phy0-ap0")).unwrap();
        assert_eq!(r["ok"], true, "{r}");
        assert!(r.get("gtk").is_none(), "shadow mode must not emit gtk: {r}");
        assert!(
            store
                .get(
                    &StateKey::UserField { client: "gtk:02:00:00:00:00:02".into(), field: "gtk".into() },
                    now
                )
                .is_none()
        );
    }

    #[test]
    fn psk_pmk_is_deterministic() {
        let a = pmk_from_psk("wavetail-lab-test-key", "wavetail-lab-5g");
        let b = pmk_from_psk("wavetail-lab-test-key", "wavetail-lab-5g");
        assert_eq!(a, b);
        let c = pmk_from_psk("other", "wavetail-lab-5g");
        assert_ne!(a, c);
    }

    #[test]
    fn ptk_is_symmetric_in_addresses_and_nonces() {
        let pmk = [0x11u8; 32];
        let aa = [0x02u8, 0, 0, 0, 0, 1];
        let spa = [0x02u8, 0, 0, 0, 0, 2];
        let an = [1u8; 32];
        let sn = [2u8; 32];
        let p1 = derive_ptk(&pmk, &aa, &spa, &an, &sn);
        // reversed argument order must give the same PTK
        let p2 = derive_ptk(&pmk, &spa, &aa, &sn, &an);
        assert_eq!(p1, p2);
        // different PMK → different PTK
        let p3 = derive_ptk(&[0x22u8; 32], &aa, &spa, &an, &sn);
        assert_ne!(p1, p3);
    }

    #[test]
    fn mic_roundtrip() {
        let pmk = [0x33u8; 32];
        let aa = [0x02u8, 0, 0, 0, 0, 1];
        let spa = [0x02u8, 0, 0, 0, 0, 2];
        let an = [5u8; 32];
        let sn = [6u8; 32];
        let ptk = derive_ptk(&pmk, &aa, &spa, &an, &sn);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let mut frame = vec![0x01u8, 0x03, 0x00];
        frame.extend_from_slice(&[0u8; 109]); // placeholder EAPoL-Key body (>= 97)
        frame[81..97].copy_from_slice(&[0x42u8; 16]); // pretend MIC
        // compute the expected MIC ourselves: zero it first
        let mut zeroed = frame.clone();
        zeroed[81..97].fill(0);
        let mut mac = <HmacSha1 as Mac>::new_from_slice(&kck).unwrap();
        mac.update(&zeroed);
        let expected: [u8; 16] = mac.finalize().into_bytes()[..16].try_into().unwrap();
        assert!(verify_mic(&kck, &zeroed, &expected));
        // wrong key fails
        let bad: [u8; 16] = [0u8; 16];
        assert!(!verify_mic(&bad, &zeroed, &expected));
    }

    #[test]
    fn ccmp_roundtrip_selfcheck() {
        // Verify CTR keystream determinism and that encryption is deterministic
        // for the same inputs, and differs per PN.
        let tk = [0x44u8; 16];
        let a2 = [0x02u8, 0, 0, 0, 0, 1];
        let a1 = [0x02u8, 0, 0, 0, 0, 2];
        let a3 = [0x02u8, 0, 0, 0, 0, 3];
        let pt = vec![0x41u8; 40];
        let e1 = ccmp_encrypt(&tk, 1, &a2, 0, &a1, &a3, 0, &pt);
        let e2 = ccmp_encrypt(&tk, 1, &a2, 0, &a1, &a3, 0, &pt);
        assert_eq!(e1, e2);
        let e3 = ccmp_encrypt(&tk, 2, &a2, 0, &a1, &a3, 0, &pt);
        assert_ne!(e1[8..], e3[8..]);
        // header present; ciphertext is stream-length (CTR), MIC 8
        assert_eq!(e1.len(), 8 + pt.len() + 8);
        assert_eq!(e1[3], 0x20); // ext IV byte
    }

    #[test]
    fn downlink_frame_shape() {
        let tk = [0x55u8; 16];
        let f = build_downlink_frame(
            &tk, 1,
            &[0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52],
            &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9],
            &[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02],
            &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9],
            b"\x08\x00hello",
        );
        // 802.11 header 26 + CCMP hdr 8 + body 13 + MIC 8
        assert_eq!(f.len(), 26 + 8 + 13 + 8);
        // FC must carry the protected bit (0x4000 in LE → high byte 0x42)
        assert_eq!(f[0], 0x88);
        assert_eq!(f[1], 0x42);
        // addr1 = STA
        assert_eq!(&f[4..10], &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9]);
    }

    #[test]
    fn ccmp_decrypt_roundtrip_downlink() {
        let tk = [0x66u8; 16];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let sta = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let src = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let payload = b"\x08\x00hello-ccmp-downlink";
        let f = build_downlink_frame(&tk, 7, &bssid, &sta, &src, &sta, payload);
        let pt = ccmp_decrypt(&tk, &f).expect("decrypt");
        let mut expected = vec![0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];
        expected.extend_from_slice(payload);
        assert_eq!(pt, expected);
        // tampered ciphertext must fail MIC
        let mut bad = f.clone();
        let idx = 26 + 8 + 2;
        bad[idx] ^= 0x01;
        assert!(ccmp_decrypt(&tk, &bad).is_err());
        // wrong TK must fail
        assert!(ccmp_decrypt(&[0x67u8; 16], &f).is_err());
    }

    #[test]
    fn ccmp_decrypt_roundtrip_uplink() {
        let tk = [0x77u8; 16];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let sta = [0x02, 0x00, 0x00, 0x00, 0x00, 0x12];
        let da = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
        let body = b"\xaa\xaa\x03\x00\x00\x00\x08\x00uplink";
        let fc: u16 = 0x4188; // QoS data, To DS=1, Protected
        let enc = ccmp_encrypt_fc(&tk, fc, 9, &sta, 0, &bssid, &da, 0, body);
        let mut frame = Vec::new();
        frame.extend_from_slice(&fc.to_le_bytes());
        frame.extend_from_slice(&[0, 0]); // duration
        frame.extend_from_slice(&bssid); // A1
        frame.extend_from_slice(&sta); // A2
        frame.extend_from_slice(&da); // A3
        frame.extend_from_slice(&[0, 0]); // SC
        frame.extend_from_slice(&[0, 0]); // QoS
        frame.extend_from_slice(&enc);
        let pt = ccmp_decrypt(&tk, &frame).expect("decrypt uplink");
        assert_eq!(pt, body.to_vec());
        // MIC-only tamper
        let mut bad = frame.clone();
        let n = bad.len();
        bad[n - 1] ^= 0x80;
        assert!(ccmp_decrypt(&tk, &bad).is_err());
    }

    #[test]
    fn ccmp_and_gcmp_decrypt_handle_ht_control_field() {
        // 802.11-2020 §9.2.4.1.10/§9.2.4.6: QoS Data with +HTC carries a
        // 4-octet HT Control field after QoS Control and before CCMP/GCMP.
        let tk = [0x79u8; 16];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let sta = [0x02, 0, 0, 0, 0, 0x14];
        let da = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x05];
        let body = b"\xaa\xaa\x03\x00\x00\x00\x08\x00htc-payload";
        let fc: u16 = 0x4188 | 0x8000; // QoS ToDS Protected +HTC
        let enc = ccmp_encrypt_fc(&tk, fc, 13, &sta, 2, &bssid, &da, 0, body);
        let mut frame = Vec::new();
        frame.extend_from_slice(&fc.to_le_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&bssid);
        frame.extend_from_slice(&sta);
        frame.extend_from_slice(&da);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&2u16.to_le_bytes()); // QoS Control TID 2
        frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // HT Control
        frame.extend_from_slice(&enc);
        assert_eq!(ccmp_decrypt(&tk, &frame).unwrap(), body.to_vec());

        // Same for GCMP (FromDS, A1 is the client).
        let fc_g: u16 = 0x4288 | 0x8000;
        let nonce = gcmp_nonce(bssid, 17);
        let aad = gcmp_aad_encrypt(fc_g, bssid, 1, sta, da, 0);
        let mut gframe = Vec::new();
        gframe.extend_from_slice(&fc_g.to_le_bytes());
        gframe.extend_from_slice(&[0, 0]);
        gframe.extend_from_slice(&sta); // A1 = client
        gframe.extend_from_slice(&bssid); // A2 = AP
        gframe.extend_from_slice(&da); // A3 = SA
        gframe.extend_from_slice(&[0, 0]);
        gframe.extend_from_slice(&1u16.to_le_bytes());
        gframe.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        let be = 17u64.to_be_bytes();
        gframe.extend_from_slice(&[be[7], be[6], 0, 0x20, be[5], be[4], be[3], be[2]]);
        let start = gframe.len();
        gframe.extend_from_slice(body);
        let tag = gcmp_encrypt_in_place(&tk, &nonce, &aad, &mut gframe[start..]);
        gframe.extend_from_slice(&tag);
        let mut out = vec![0u8; body.len()];
        assert_eq!(gcmp_decrypt_pn_into(&tk, &gframe, &mut out).unwrap(), 17);
        assert_eq!(out, body.to_vec());
    }

    #[test]
    fn ccmp_aad_masks_seq_and_qos_control() {
        let tk = [0x78u8; 16];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let sta = [0x02, 0x00, 0x00, 0x00, 0x00, 0x13];
        let da = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x04];
        let body = b"\xaa\xaa\x03\x00\x00\x00\x08\x00masked-aad";
        let fc: u16 = 0x4188; // QoS data, ToDS, Protected
        let sc: u16 = 0x1234; // nonzero sequence number
        let enc = ccmp_encrypt_fc(&tk, fc, 11, &sta, 3, &bssid, &da, sc, body);
        let mut frame = Vec::new();
        frame.extend_from_slice(&fc.to_le_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&bssid); // A1
        frame.extend_from_slice(&sta); // A2
        frame.extend_from_slice(&da); // A3
        frame.extend_from_slice(&sc.to_le_bytes());
        // QoS control: TID 3 plus A-MSDU-present bit; AAD masks to TID only.
        frame.extend_from_slice(&(3u16 | 0x0080).to_le_bytes());
        frame.extend_from_slice(&enc);
        let pt = ccmp_decrypt(&tk, &frame).expect("decrypt with nonzero seq/qos");
        assert_eq!(pt, body.to_vec());
    }

    #[test]
    fn eapol_profile_selected_by_reporting_radio() {
        let store = StateStore::new("test");
        let now = crate::now_ms();
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0",
                "ssid": "wavetail-lab",
                "key": "wavetail-lab-test-key",
                "encryption": "psk2"
            }),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio1".into() },
            serde_json::json!({
                "ifaces": "default_radio1",
                "ssid": "wavetail-lab-5g",
                "key": "wavetail-lab-test-key",
                "encryption": "psk2"
            }),
            None,
        );
        let p0 = find_ap_profile(&store, "ap1", Some("phy0-ap0"), now).unwrap();
        assert_eq!(p0.0, "wavetail-lab");
        let p1 = find_ap_profile(&store, "ap1", Some("phy1-ap0"), now).unwrap();
        assert_eq!(p1.0, "wavetail-lab-5g");
    }

    #[test]
    fn eapol_profile_selected_by_multi_bss_ifname() {
        let store = StateStore::new("test");
        let now = crate::now_ms();
        for (ifname, ssid, key) in [
            ("w5v5", "wavetail-local-5g", "local-key"),
            ("w5v102", "wavetail-gre-5g", "gre-key"),
        ] {
            store.set_local(
                StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: format!("profile:wavetail_5g_{ifname}"),
                },
                serde_json::json!({
                    "ifaces": format!("wavetail_5g_{ifname}"),
                    "ifname": ifname,
                    "ssid": ssid,
                    "key": key,
                    "encryption": "psk2"
                }),
                None,
            );
        }
        let p = find_ap_profile(&store, "ap1", Some("w5v102"), now).unwrap();
        assert_eq!(p.0, "wavetail-gre-5g");
        assert_eq!(p.1, "gre-key");
    }
}

fn hex_fixed<const N: usize>(hex: &str) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(bytes) = crate::dp_protocol::hex_decode(hex) {
        let n = bytes.len().min(N);
        out[..n].copy_from_slice(&bytes[..n]);
    }
    out
}

fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    let bytes = crate::dp_protocol::hex_decode(s)?;
    bytes.try_into().ok()
}

/// Build Group Key Handshake message 1 (802.11-2020 §12.7.7.2): GTK KDE
/// (and IGTK KDE when PMF was negotiated) AES-Key-Wrapped with the STA KEK.
fn build_eapol_group_m1(group: &GroupKeyRetx, replay_counter: u64) -> Result<Vec<u8>, String> {
    let mut kdes = gtk_kde(&group.gtk, group.key_index, false);
    if let Some(igtk) = &group.igtk {
        kdes.extend_from_slice(&igtk_kde(igtk, 0, &group.ipn));
    }
    while kdes.len() % 8 != 0 {
        kdes.push(0);
    }
    let wrapped = aes_key_wrap(&group.kek, &kdes)?;
    let key_info = EAPOL_KEY_INFO_ACK
        | EAPOL_KEY_INFO_MIC
        | EAPOL_KEY_INFO_SECURE
        | EAPOL_KEY_INFO_ENCR_KEY_DATA
        | u16::from(group.descriptor_ver);
    let mut out = build_eapol_key(
        key_info,
        0,
        replay_counter,
        &[0u8; 32],
        &wrapped,
        None,
        group.client,
        group.bssid,
    );
    let mic = sign_mic_kind(&group.kck, &out[14..], &group.mic_kind);
    out[14 + 81..14 + 97].copy_from_slice(&mic);
    Ok(out)
}

/// Verify a client EAPOL-Key Request (group or pairwise) against the
/// installed PTK's KCK, enforce a strictly increasing request replay counter
/// (802.11-2020 §12.7.10.3), and record the counter in the TK state.
fn validate_eapol_request(
    store: &StateStore,
    client: &str,
    bssid: &str,
    ek: &EapolKey,
    now: u64,
) -> Result<(), &'static str> {
    let tk_v = store
        .get(
            &StateKey::UserField { client: client.to_string(), field: "tk".into() },
            now,
        )
        .ok_or("without verified ptk")?;
    if tk_v.get("kck_verified").and_then(serde_json::Value::as_bool) != Some(true)
        || tk_v.get("pending_m4").and_then(serde_json::Value::as_bool) == Some(true)
    {
        return Err("without verified ptk");
    }
    if !tk_v
        .get("aa")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|aa| aa.eq_ignore_ascii_case(bssid))
    {
        return Err("bssid mismatch");
    }
    let kck = tk_v
        .get("kck")
        .and_then(serde_json::Value::as_str)
        .and_then(parse_hex16)
        .ok_or("missing kck")?;
    let mic_kind = tk_v
        .get("mic")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("hmac-sha1");
    if !verify_mic_kind(&kck, &ek.frame_mic_zeroed, &ek.mic, mic_kind) {
        return Err("mic mismatch");
    }
    let request_rc = u64::from_be_bytes(ek.replay);
    if tk_v
        .get("req_replay")
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|last| request_rc <= last)
    {
        return Err("replayed counter");
    }
    let mut tk_v = tk_v;
    if let Some(obj) = tk_v.as_object_mut() {
        obj.insert("req_replay".into(), serde_json::json!(request_rc));
    }
    store.set_local(
        StateKey::UserField { client: client.to_string(), field: "tk".into() },
        tk_v,
        Some(now.saturating_add(crate::DAY_MS)),
    );
    Ok(())
}

fn next_eapol_tx_replay(store: &StateStore, client: &str, now: u64) -> u64 {
    let tx_rc = store.eapol_tx_replay(client, now).unwrap_or(0);
    let m1_rc = store
        .get(
            &StateKey::UserField {
                client: format!("eapol:{client}"),
                field: "m1".into(),
            },
            now,
        )
        .and_then(|v| v.get("rc").and_then(serde_json::Value::as_u64))
        .unwrap_or(0);
    let rc = tx_rc.max(m1_rc) + 1;
    store.set_tx_replay(client, rc, Some(now.saturating_add(300_000)));
    rc
}

fn group_key_rekey_in_process(store: &StateStore, bssid: [u8; 6]) -> bool {
    FOUR_WAY_RETX.get().is_some_and(|m| {
        m.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|((store_id, _), pending)| {
                *store_id == store.controller_id()
                    && matches!(&pending.payload, RetxPayload::Group(g) if g.bssid == bssid)
            })
    })
}

#[allow(clippy::too_many_arguments)]
fn send_group_m1_to_sta(
    store: &StateStore,
    client_s: &str,
    bssid: [u8; 6],
    bssid_s: &str,
    tk_v: &serde_json::Value,
    gtk: [u8; 16],
    igtk: [u8; 16],
    ipn: [u8; 6],
    key_index: u8,
    now: u64,
) -> bool {
    if tk_v.get("kck_verified").and_then(serde_json::Value::as_bool) != Some(true)
        || tk_v.get("pending_m4").and_then(serde_json::Value::as_bool) == Some(true)
    {
        return false;
    }
    if !tk_v
        .get("aa")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|aa| aa.eq_ignore_ascii_case(bssid_s))
    {
        return false;
    }
    let Some(client_mac) = crate::splitmac::parse_mac(client_s) else {
        return false;
    };
    let Some(kck) = tk_v.get("kck").and_then(serde_json::Value::as_str).and_then(parse_hex16)
    else {
        return false;
    };
    let Some(kek) = tk_v.get("kek").and_then(serde_json::Value::as_str).and_then(parse_hex16)
    else {
        return false;
    };
    let descriptor_ver = tk_v
        .get("ver")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(2) as u8;
    let mic_kind = tk_v
        .get("mic")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("hmac-sha1")
        .to_string();
    let pmf = tk_v.get("pmf").and_then(serde_json::Value::as_bool).unwrap_or(false);
    let rc = next_eapol_tx_replay(store, client_s, now);
    let retx = GroupKeyRetx {
        client: client_mac,
        bssid,
        kck,
        kek,
        gtk,
        igtk: pmf.then_some(igtk),
        ipn,
        key_index,
        descriptor_ver,
        mic_kind,
        replay_counter: rc,
    };
    let Ok(eth) = build_eapol_group_m1(&retx, rc) else {
        return false;
    };
    crate::dataplane::send_raw_client_frame(eapol_eth_to_80211(&eth));
    schedule_group_key_retx(store, client_mac, retx, now);
    true
}

type GroupKeyTuple = ([u8; 16], [u8; 16], [u8; 6], u8, u64);
type GroupKeyParts = ([u8; 16], [u8; 16], [u8; 6], u8);

fn parse_group_key_value(v: &serde_json::Value) -> Option<GroupKeyTuple> {
    let gtk = v
        .get("gtk")
        .and_then(serde_json::Value::as_str)
        .and_then(parse_hex16)?;
    let igtk = v
        .get("igtk")
        .and_then(serde_json::Value::as_str)
        .and_then(parse_hex16)?;
    let ipn_bytes = crate::dp_protocol::hex_decode(
        v.get("ipn").and_then(serde_json::Value::as_str).unwrap_or(""),
    )?;
    let ipn: [u8; 6] = ipn_bytes.try_into().ok()?;
    let key_index = v
        .get("key_index")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as u8;
    let rotated_at = v
        .get("rotated_at_ms")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    Some((gtk, igtk, ipn, key_index, rotated_at))
}

fn current_group_key(store: &StateStore, bssid_s: &str, now: u64) -> Option<GroupKeyTuple> {
    let gtk_key = StateKey::UserField {
        client: format!("gtk:{bssid_s}"),
        field: "gtk".into(),
    };
    store.get(&gtk_key, now).and_then(|v| parse_group_key_value(&v))
}

fn rotate_bss_group_keys(store: &StateStore, bssid_s: &str, now: u64) -> GroupKeyParts {
    let gtk_key = StateKey::UserField {
        client: format!("gtk:{bssid_s}"),
        field: "gtk".into(),
    };
    let old_kid = store
        .get(&gtk_key, now)
        .and_then(|v| v.get("key_index").and_then(serde_json::Value::as_u64))
        .unwrap_or(0) as u8;
    let key_index = u8::from(old_kid == 0);
    let gtk = generate_gtk();
    let (igtk, ipn) = generate_igtk();
    store.set_local(
        gtk_key,
        serde_json::json!({
            "gtk": crate::dp_protocol::hex_encode(&gtk),
            "igtk": crate::dp_protocol::hex_encode(&igtk),
            "ipn": crate::dp_protocol::hex_encode(&ipn),
            "key_index": key_index,
            "rotated_at_ms": now,
        }),
        None,
    );
    (gtk, igtk, ipn, key_index)
}

fn notify_group_m1_to_all(
    store: &StateStore,
    bssid: [u8; 6],
    bssid_s: &str,
    now: u64,
) -> usize {
    let Some((gtk, igtk, ipn, key_index, _)) = current_group_key(store, bssid_s, now) else {
        return 0;
    };
    let mut count = 0usize;
    for update in store.client_field_snapshot("tk", now) {
        let StateKey::UserField { client, field } = &update.key else {
            continue;
        };
        if field != "tk" {
            continue;
        }
        if send_group_m1_to_sta(
            store,
            client,
            bssid,
            bssid_s,
            &update.value,
            gtk,
            igtk,
            ipn,
            key_index,
            now,
        ) {
            count += 1;
        }
    }
    count
}

/// 802.11-2020 §12.7.2 Request bit: change GTK, initiate a 4-way handshake
/// with the requesting Supplicant, then run the group key handshake to all
/// Supplicants after M4 completes.
fn start_group_rekey_cycle(
    store: &StateStore,
    bssid: [u8; 6],
    bssid_s: &str,
    requester: [u8; 6],
    now: u64,
) -> Result<(), &'static str> {
    if group_key_rekey_in_process(store, bssid) {
        return Err("in progress");
    }
    if matches!(
        group_rekey_phase(store, bssid),
        Some(GroupRekeyPhase::AwaitingM4(_))
    ) {
        return Err("in progress");
    }
    let _ = rotate_bss_group_keys(store, bssid_s, now);
    let Some((ap_cn, iface)) = crate::eap_relay::find_keyed_ap_by_bssid(store, &bssid) else {
        notify_group_m1_to_all(store, bssid, bssid_s, now);
        return Err("no keyed bss");
    };
    let requester_s = mac_str(&requester);
    invalidate_client_tk(store, &requester_s);
    if let Some(frame) = handle_assoc_keyed(store, &ap_cn, &requester, &iface, now) {
        crate::dataplane::send_raw_client_frame(frame);
        set_group_rekey_phase(store, bssid, GroupRekeyPhase::AwaitingM4(requester));
        Ok(())
    } else {
        notify_group_m1_to_all(store, bssid, bssid_s, now);
        Err("no pmk")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupRequestOutcome {
    Started,
    Queued,
    InProgress,
    Error(&'static str),
}

fn queue_group_rekey(
    store: &StateStore,
    bssid: [u8; 6],
    bssid_s: &str,
    requester: [u8; 6],
    now: u64,
) -> GroupRequestOutcome {
    if matches!(
        group_rekey_phase(store, bssid),
        Some(GroupRekeyPhase::Queued(_) | GroupRekeyPhase::AwaitingM4(_))
    ) || group_key_rekey_in_process(store, bssid)
    {
        return GroupRequestOutcome::InProgress;
    }
    let due = current_group_key(store, bssid_s, now).is_none_or(|(_, _, _, _, rotated_at)| {
        rotated_at == 0 || now >= rotated_at.saturating_add(GROUP_KEY_REKEY_INTERVAL_MS)
    });
    if due {
        match start_group_rekey_cycle(store, bssid, bssid_s, requester, now) {
            Ok(()) => GroupRequestOutcome::Started,
            Err("in progress") => GroupRequestOutcome::InProgress,
            Err(e) => GroupRequestOutcome::Error(e),
        }
    } else {
        set_group_rekey_phase(store, bssid, GroupRekeyPhase::Queued(requester));
        GroupRequestOutcome::Queued
    }
}

/// Periodic GTK/IGTK rotation (802.11-2020 §12.7.7,
/// dot11RSNAConfigGroupRekeyTime). Rotates BSS GTK records whose 600 s
/// interval elapsed and returns the next scheduled deadline.
fn group_key_rotation_sweep(store: &StateStore, now: u64) -> Option<u64> {
    let mut due: Vec<([u8; 6], String, Option<GroupRekeyPhase>)> = Vec::new();
    let mut next_deadline: Option<u64> = None;
    let consider = |at: u64, next: &mut Option<u64>| {
        if next.is_none_or(|cur| at < cur) {
            *next = Some(at);
        }
    };
    for update in store.client_field_snapshot("gtk", now) {
        let StateKey::UserField { client, .. } = &update.key else {
            continue;
        };
        let Some(bssid_s) = client.strip_prefix("gtk:") else {
            continue;
        };
        let Some(bssid) = crate::splitmac::parse_mac(bssid_s) else {
            continue;
        };
        let Some((_, _, _, _, rotated_at)) = parse_group_key_value(&update.value) else {
            continue;
        };
        let due_at = if rotated_at == 0 {
            now
        } else {
            rotated_at.saturating_add(GROUP_KEY_REKEY_INTERVAL_MS)
        };
        if now >= due_at {
            due.push((bssid, bssid_s.to_string(), group_rekey_phase(store, bssid)));
        } else {
            consider(due_at, &mut next_deadline);
        }
    }
    for (bssid, bssid_s, phase) in due {
        match phase {
            Some(GroupRekeyPhase::AwaitingM4(_)) => {
                consider(now.saturating_add(GROUP_KEY_REKEY_INTERVAL_MS), &mut next_deadline);
            }
            Some(GroupRekeyPhase::Queued(requester)) => {
                match start_group_rekey_cycle(store, bssid, &bssid_s, requester, now) {
                    Ok(()) => {
                        consider(now.saturating_add(GROUP_KEY_REKEY_INTERVAL_MS), &mut next_deadline);
                    }
                    Err("in progress") => {
                        consider(now.saturating_add(FOUR_WAY_TIMEOUT_MS), &mut next_deadline);
                    }
                    Err(_) => {
                        clear_group_rekey_phase(store, bssid);
                        let _ = notify_group_m1_to_all(store, bssid, &bssid_s, now);
                        consider(now.saturating_add(GROUP_KEY_REKEY_INTERVAL_MS), &mut next_deadline);
                    }
                }
            }
            None => {
                let _ = rotate_bss_group_keys(store, &bssid_s, now);
                let _ = notify_group_m1_to_all(store, bssid, &bssid_s, now);
                consider(now.saturating_add(GROUP_KEY_REKEY_INTERVAL_MS), &mut next_deadline);
            }
        }
    }
    next_deadline
}

#[cfg(test)]
fn group_key_rotation_tick(store: &StateStore, now: u64) -> Option<u64> {
    group_key_rotation_sweep(store, now)
}

fn parse_pmk_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() < 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Resolve a RADIUS-captured PMK for an EAP client. Hostapd's
/// Called-Station-ID may omit the SSID (stored under pmkid=""), so try the
/// exact SSID, then the empty-SSID record, then any live PMK for the client.
fn lookup_radius_pmk(
    store: &StateStore,
    client: &str,
    ssid: &str,
    at_ms: u64,
) -> Option<[u8; 32]> {
    for pmkid in [ssid, ""] {
        if let Some(v) = store.pmk_get_hot(client, pmkid, at_ms) {
            if let Some(pmk) = v.get("pmk").and_then(|p| p.as_str()).and_then(parse_pmk_hex) {
                return Some(pmk);
            }
        }
    }
    let mut best: Option<(crate::Version, [u8; 32])> = None;
    for update in store.pmk_updates_for_client(client, at_ms) {
        if let Some(pmk) = update
            .value
            .get("pmk")
            .and_then(|p| p.as_str())
            .and_then(parse_pmk_hex)
        {
            let newer = best
                .as_ref().is_none_or(|(v, _)| update.version > *v);
            if newer {
                best = Some((update.version.clone(), pmk));
            }
        }
    }
    best.map(|(_, pmk)| pmk)
}

/// Result payload for the eapol endpoint.
fn report(ok: bool, detail: &str) -> serde_json::Value {
    serde_json::json!({ "ok": ok, "detail": detail })
}

/// Handle an EAPoL-Key frame reported by an AP agent:
/// - M1 (from AP): remember (bssid=src, anonce, spa=dst)
/// - M2 (from client): look up the PMK, verify the KCK MIC, derive the PTK,
///   store the TK.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
/// # Panics
///
/// Panics if an internal invariant is violated.
pub fn handle_eapol(
    store: &StateStore,
    ap_cn: &str,
    src: &[u8; 6],
    dst: &[u8; 6],
    frame: &[u8],
    iface: Option<&str>,
) -> Result<serde_json::Value, String> {
    let Some(ek) = EapolKey::parse(frame) else {
        return Err("not an RSN EAPoL-Key frame".into());
    };
    let now = crate::now_ms();

    // Only the pairwise 4-way handshake M1/M2 carry the PTK nonces we need.
    // Group-key rekey M1/M2 also have zero/nonzero MICs but clear key-type
    // bit 3; ignore them so a group rekey cannot overwrite the PTK M1 state.
    // M1: ACK set, MIC clear, MIC field zero. M2: ACK clear, MIC set,
    // nonzero SNonce. M3 has ACK+MIC set; M4 has an all-zero nonce.
    let pairwise = ek.key_info & EAPOL_KEY_INFO_PAIRWISE != 0;
    let ack_bit = ek.key_info & EAPOL_KEY_INFO_ACK != 0;
    let mic_bit = ek.key_info & EAPOL_KEY_INFO_MIC != 0;
    let mic_is_zero = ek.mic.iter().all(|&b| b == 0);
    let is_m1 = pairwise && ack_bit && !mic_bit && mic_is_zero;
    let is_m2 = pairwise
        && !ack_bit
        && mic_bit
        && !mic_is_zero
        && ek.nonce.iter().any(|&b| b != 0);

    let is_m4 = pairwise
        && !ack_bit
        && mic_bit
        && !mic_is_zero
        && ek.nonce.iter().all(|&b| b == 0);

    let is_m3 = pairwise && ack_bit && mic_bit;
    let request_bit = ek.key_info & EAPOL_KEY_INFO_REQUEST != 0;
    let secure_bit = ek.key_info & EAPOL_KEY_INFO_SECURE != 0;
    let error_bit = ek.key_info & EAPOL_KEY_INFO_ERROR != 0;
    let is_group_request = !pairwise && request_bit && secure_bit && mic_bit && !ack_bit;
    let is_pairwise_request = pairwise && request_bit && secure_bit && mic_bit && !ack_bit;
    let is_group_m2 = !pairwise
        && !ack_bit
        && mic_bit
        && !request_bit
        && !mic_is_zero
        && ek.nonce.iter().all(|&b| b == 0);

    if is_group_request {
        let client = mac_str(src);
        let bssid = mac_str(dst);
        if let Err(e) = validate_eapol_request(store, &client, &bssid, &ek, now) {
            return Ok(report(false, &format!("group request {e}")));
        }
        if error_bit {
            return Ok(report(true, "group request error noted"));
        }
        return Ok(match queue_group_rekey(store, *dst, &bssid, *src, now) {
            GroupRequestOutcome::Started => report(true, "group key rekey initiated"),
            GroupRequestOutcome::Queued => report(true, "group key rekey queued for next interval"),
            GroupRequestOutcome::InProgress => report(true, "group key rekey in progress"),
            GroupRequestOutcome::Error(e) => {
                let detail = format!("group request {e}");
                report(false, &detail)
            }
        });
    }
    if is_pairwise_request {
        let client = mac_str(src);
        let bssid = mac_str(dst);
        if let Err(e) = validate_eapol_request(store, &client, &bssid, &ek, now) {
            return Ok(report(false, &format!("ptk request {e}")));
        }
        if error_bit {
            return Ok(report(true, "ptk request error noted"));
        }
        // Pairwise Request (802.11-2020 §12.7.7.1/§12.7.10.2): replace the
        // PTKSA with a fresh 4-way handshake while preserving the PMK.
        invalidate_client_tk(store, &client);
        if let Some(frame) = handle_assoc_keyed(store, ap_cn, src, iface.unwrap_or(""), now) {
            let is_m1 = frame.get(33) == Some(&3);
            crate::dataplane::send_raw_client_frame(frame);
            return Ok(report(
                true,
                if is_m1 { "ptk rekey initiated" } else { "ptk rekey identity requested" },
            ));
        }
        return Ok(report(false, "ptk request no pmk"));
    }

    if is_group_m2 {
        if let Some(pending) = group_key_retx_clone(store, *src) {
            if pending.bssid != *dst {
                return Ok(report(false, "group m2 bssid mismatch"));
            }
            if u64::from_be_bytes(ek.replay) != pending.replay_counter {
                return Ok(report(false, "group m2 replay counter mismatch"));
            }
            if !verify_mic_kind(
                &pending.kck,
                &ek.frame_mic_zeroed,
                &ek.mic,
                &pending.mic_kind,
            ) {
                return Ok(report(false, "group m2 mic mismatch"));
            }
            clear_four_way_retx(store, *src);
            return Ok(report(true, "group key handshake completed"));
        }
    }

    if is_m1 {
        // src = BSSID (AP), dst = client
        let bssid = mac_str(src);
        let client = mac_str(dst);
        let anonce = ek.nonce;
        store.set_m1_record(
            &client,
            crate::M1Record {
                bssid,
                anonce,
                client: client.clone(),
                rc: u64::from_be_bytes(ek.replay),
                at_ms: now,
            },
            Some(now + 300_000),
        );
        return Ok(report(true, "m1 recorded"));
    }

    if is_m2 {
        // src = client, dst = BSSID
        let client = mac_str(src);
        let bssid = mac_str(dst);
        // SSID + PMK lookup: select the profile bound to the radio whose
        // monitor reported this frame (phy1-ap0 → default_radio1), else the
        // RADIUS-captured PMK keyed by (client, ssid).
        let profile_details = find_ap_profile_details(store, ap_cn, iface, now);
        let profile_psks = profile_details
            .as_ref()
            .map(|(_, _, _, p)| p.clone())
            .unwrap_or_default();
        let ssid_and_psk = profile_details
            .as_ref()
            .map(|(s, k, e, _)| (s.clone(), k.clone(), e.clone()));
        let Some((ssid_p, psk_p, enc_p, _)) = profile_details.as_ref() else {
            return Err("no profile for this AP; cannot resolve PMK".into());
        };
        let enc = enc_p.clone();
        // Candidate PMKs: for WPA2-PSK every eligible private PSK plus the
        // shared fallback key; the M2 MIC picks the one the client used.
        let mut candidates: Vec<([u8; 32], Option<crate::fleet::PrivatePskConfig>)> = Vec::new();
        if crate::encryption::is_psk(&enc) {
            for p in crate::fleet::eligible_private_psks(&profile_psks, &client) {
                let pmk = pmk_from_psk(&p.key, ssid_p);
                if !candidates.iter().any(|(x, _)| x == &pmk) {
                    candidates.push((pmk, Some(p.clone())));
                }
            }
            if !psk_p.is_empty() {
                let pmk = pmk_from_psk(psk_p, ssid_p);
                if !candidates.iter().any(|(x, _)| x == &pmk) {
                    candidates.push((pmk, None));
                }
            }
            if candidates.is_empty() {
                candidates.push((pmk_from_psk(psk_p, ssid_p), None));
            }
        } else {
            match lookup_radius_pmk(store, &client, ssid_p, now) {
                Some(pmk) => candidates.push((pmk, None)),
                None => return Err("no PMK reported for client".into()),
            }
        }

        // SNonce from M2; ANonce and replay counter from the recorded M1.
        let m1_value = store
            .get(&StateKey::UserField { client: format!("eapol:{client}"), field: "m1".into() }, now)
            .ok_or("no M1 recorded for this client")?;
        if m1_value
            .get("bssid")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|b| !b.eq_ignore_ascii_case(&bssid))
        {
            return Err("m2 bssid mismatch".into());
        }
        // 802.11-2020 §12.7.6.3: M2 Replay Counter equals the M1 counter.
        let m1_rc = m1_value.get("rc").and_then(serde_json::Value::as_u64).unwrap_or(0);
        if u64::from_be_bytes(ek.replay) != m1_rc {
            return Ok(report(false, "m2 replay counter mismatch"));
        }
        let anonce_hex = m1_value
            .get("anonce")
            .and_then(|a| a.as_str())
            .map(std::string::ToString::to_string)
            .ok_or("no M1 recorded for this client")?;
        let anonce_bytes = crate::dp_protocol::hex_decode(&anonce_hex)
            .ok_or("bad anonce hex")?;
        if anonce_bytes.len() != 32 {
            return Err("bad anonce hex".into());
        }
        let mut anonce = [0u8; 32];
        anonce.copy_from_slice(&anonce_bytes);
        let snonce = ek.nonce;

        // Verify the KCK MIC against M2 — this proves the derived PTK matches
        // the client's, since the client computed the MIC with its own KCK.
        let ver = ek.key_info & 7;
        // 802.11r: if the client selected an FT AKM, derive PMK-R0/R1 and the
        // FT PTK instead of the normal PMK-to-PTK expansion. This applies to
        // both controller-handshake BSSes (we build M3) and AP-authenticated BSSes
        // (hostapd builds M3; we still record the verified TK).
        struct FtCtx {
            r0kh_id: Vec<u8>,
            md: [u8; 2],
            pmk_r1_name: [u8; 16],
        }
        let profile = iface.and_then(|i| crate::ft::profile_for(store, ap_cn, i, now));
        let ft_profile = profile.as_ref().map_or_else(
            || {
                crate::ft::profile_for(store, ap_cn, iface.unwrap_or(""), now)
                    .is_some_and(|p| p.ft)
            },
            |p| p.ft,
        );
        type MatchedPmk = ([u8; 32], Option<crate::fleet::PrivatePskConfig>, [u8; 64], Option<FtCtx>, &'static str);
        let mut matched: Option<MatchedPmk> = None;
        let mut ft_mismatch = false;
        for (cand_pmk, cand_psk) in candidates {
            let mut ft_ctx: Option<FtCtx> = None;
            let mut ft_ptk: Option<[u8; 64]> = None;
            if ft_profile {
                if let Some(kd) = eapol_key_data(frame) {
                    if let Some(rsn_elem) = crate::ft_keys::find_ie(kd, 48) {
                        if let Some(rsn) = crate::ft_keys::parse_rsn_ie(rsn_elem) {
                            if let Some(ft_sel) = rsn
                                .akms
                                .iter()
                                .copied()
                                .find(|&a| crate::ft_keys::is_ft_akm_selector(a))
                            {
                                let (ssid, psk, _) = ssid_and_psk.as_ref().unwrap();
                                let xxkey: Vec<u8> = if ft_sel == crate::ft_keys::AKM_FT_PSK {
                                    cand_pmk.to_vec()
                                } else {
                                    crate::okc::lookup_xxkey(store, &client, ssid, &enc, psk, now)
                                        .unwrap_or_else(|| cand_pmk.to_vec())
                                };
                                let keyed = profile.as_ref().is_some_and(|p| p.controller_handshake)
                                    || bss_is_keyed(store, ap_cn, &bssid_mac(&bssid), now);
                                let r0kh_id: Vec<u8> = if keyed {
                                    crate::ft::controller_handshake_r0kh_id(ssid).into_bytes()
                                } else {
                                    let iface_s = iface.unwrap_or("");
                                    let cfg = crate::ft::ft_peer_config(store, ap_cn, iface_s, now);
                                    cfg.and_then(|c| c.get("r0kh_id").and_then(|v| v.as_str()).map(String::from))
                                        .unwrap_or_else(|| crate::ft::r0kh_id(ap_cn, iface_s))
                                        .into_bytes()
                                };
                                let md = crate::ft::mobility_domain(ssid);
                                let bssid_mac = bssid_mac(&bssid);
                                if let Some((pmk_r0, pmk_r0_name)) =
                                    crate::ft_keys::derive_pmk_r0(&xxkey, ssid, &md, &r0kh_id, src)
                                {
                                    let (pmk_r1, pmk_r1_name) =
                                        crate::ft_keys::derive_pmk_r1(&pmk_r0, &pmk_r0_name, &bssid_mac, src);
                                    if !rsn.pmkids.iter().any(|p| p == &pmk_r1_name) {
                                        ft_mismatch = true;
                                        continue;
                                    }
                                    let ptk = crate::ft_keys::derive_ft_ptk(
                                        &pmk_r1, &snonce, &anonce, &bssid_mac, src,
                                    );
                                    ft_ptk = Some(ptk);
                                    ft_ctx = Some(FtCtx { r0kh_id, md, pmk_r1_name });
                                }
                            }
                        }
                    }
                }
            }
            // Key descriptor version 3 (AES-128-CMAC / KDF-SHA256) is used by
            // WPA3 and WPA2-SHA256 AKMs; WPA2 enterprise uses version 2
            // (HMAC-SHA1). Version 0 (AKM-defined) is used by SAE/FT-SAE
            // (AES-CMAC MIC) and OWE (HMAC-SHA256 MIC). Prefer the per-frame
            // descriptor version over the profile string so mixed WPA2/WPA3
            // BSSes work for both clients.
            let is_sae_profile = crate::encryption::is_sae(&enc);
            let is_owe_profile = crate::encryption::is_owe(&enc);
            let sae_akm = is_sae_profile || ft_ctx.is_some();
            let sha256_akm = ver == 3
                || is_sae_profile
                || is_owe_profile
                || (ver == 0 && sae_akm)
                || (ver != 2 && (crate::encryption::is_wpa3(&enc) || crate::encryption::contains_ci(&enc, "sha256")));
            let ptk = if let Some(ptk) = ft_ptk {
                ptk
            } else if sha256_akm {
                derive_ptk_sha256(&cand_pmk, &bssid_mac(&bssid), src, &anonce, &snonce)
            } else {
                derive_ptk(&cand_pmk, &bssid_mac(&bssid), src, &anonce, &snonce)
            };
            let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
            let mic_kind = if is_owe_profile && ver == 0 {
                "hmac-sha256"
            } else if ver == 3 || (ver == 0 && (is_sae_profile || ft_ctx.is_some())) {
                "cmac"
            } else if sha256_akm {
                "hmac-sha256"
            } else {
                "hmac-sha1"
            };
            let mic_verified = match mic_kind {
                "cmac" => verify_mic_cmac(&kck, &ek.frame_mic_zeroed, &ek.mic),
                "hmac-sha256" => verify_mic_sha256(&kck, &ek.frame_mic_zeroed, &ek.mic),
                _ => verify_mic(&kck, &ek.frame_mic_zeroed, &ek.mic),
            };
            if mic_verified {
                matched = Some((cand_pmk, cand_psk, ptk, ft_ctx, mic_kind));
                break;
            }
        }
        let Some((pmk, matched_psk, ptk, ft_ctx, mic_kind)) = matched else {
            crate::users::bump_counter(store, &client, "auth_failures");
            return Ok(report(
                false,
                if ft_mismatch {
                    "ft pmkr1name mismatch"
                } else {
                    "kck mic mismatch (wrong pmk or nonces)"
                },
            ));
        };
        let keyed = bss_is_keyed(store, ap_cn, &bssid_mac(&bssid), now);
        // A retransmitted M2 after PTKINITDONE (M4 already verified) must not
        // overwrite the installed PTK with pending state or regress the port.
        if keyed {
            if let Some(existing) = store.get(
                &StateKey::UserField { client: client.clone(), field: "tk".into() },
                now,
            ) {
                let completed = existing.get("kck_verified").and_then(serde_json::Value::as_bool) == Some(true)
                    && existing.get("pending_m4").and_then(serde_json::Value::as_bool) != Some(true)
                    && existing
                        .get("aa")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|a| a.eq_ignore_ascii_case(&bssid));
                if completed {
                    return Ok(report(true, "m2 after completion ignored"));
                }
            }
        }
        // Apply the matched private PSK's role/VLAN policy (WPA2-PSK: chosen
        // by M2 MIC; SAE: named by hostapd in the association report).
        let is_psk_prof = crate::encryption::is_psk(&enc);
        let is_sae_prof = crate::encryption::is_sae(&enc);
        let is_owe_prof = crate::encryption::is_owe(&enc);
        let is_enterprise_prof = crate::encryption::is_enterprise(&enc);
        if let Some(psk) = &matched_psk {
            crate::users::apply_private_psk(store, ap_cn, iface, &client, psk, now);
        } else if is_psk_prof {
            if !profile_psks.is_empty() {
                let policy = iface.and_then(|i| {
                    crate::fleet::dynamic_vlan_policy_for_profile(store, ap_cn, i, now)
                });
                crate::users::clear_client_role(store, &client);
                crate::users::clear_private_psk(store, &client);
                crate::users::apply_radius_vlan(store, &client, policy.as_ref(), None, now);
            }
        } else if is_sae_prof || is_owe_prof {
            let stored_name = store
                .get(
                    &StateKey::UserField { client: client.clone(), field: "psk_name".into() },
                    now,
                )
                .and_then(|v| v.as_str().map(String::from));
            if let Some(name) = stored_name {
                if let Some(psk) = crate::fleet::private_psk_by_name(&profile_psks, &name) {
                    let mac_ok = psk
                        .mac
                        .as_ref().is_none_or(|m| m.eq_ignore_ascii_case(&client));
                    if mac_ok {
                        crate::users::apply_private_psk(store, ap_cn, iface, &client, psk, now);
                    }
                }
            }
        }
        // Classify how this handshake was authorized, for the authorize log
        // and user state: FT/11r, cached-PMKSA OKC, a full RADIUS/EAP run,
        // or a plain 4-way handshake (PSK/SAE/OWE).
        let assoc_akm = store
            .get(
                &StateKey::UserField { client: client.clone(), field: "assoc_akm".into() },
                now,
            )
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let okc_akmp = if assoc_akm != 0 {
            if assoc_akm & crate::ft_keys::WPA_KEY_MGMT_IEEE8021X_SHA256 != 0 {
                crate::ft_keys::WPA_KEY_MGMT_IEEE8021X_SHA256
            } else if assoc_akm & crate::ft_keys::WPA_KEY_MGMT_IEEE8021X != 0 {
                crate::ft_keys::WPA_KEY_MGMT_IEEE8021X
            } else {
                crate::okc::akmp_for_encryption(&enc)
            }
        } else {
            crate::okc::akmp_for_encryption(&enc)
        };
        let rsn_pmkid_match = eapol_key_data(frame)
            .and_then(|kd| crate::ft_keys::find_ie(kd, 48))
            .and_then(crate::ft_keys::parse_rsn_ie)
            .is_some_and(|rsn| {
                let want = crate::okc::derive_pmkid(&pmk, &bssid_mac(&bssid), src, okc_akmp);
                rsn.pmkids.iter().any(|p| p == &want)
            });
        let eap_at = store
            .get(
                &StateKey::UserField { client: client.clone(), field: "eap_auth_at".into() },
                now,
            )
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let m1_at = m1_at_ms(store, &client, now);
        let fresh_eap = eap_at > 0
            && now.saturating_sub(eap_at) <= 60_000
            && (m1_at == 0 || eap_at.saturating_add(5_000) >= m1_at);
        let auth_method = if ft_ctx.is_some() {
            "11r"
        } else if is_psk_prof || is_sae_prof || is_owe_prof {
            "4wh"
        } else if is_enterprise_prof {
            if rsn_pmkid_match {
                "okc"
            } else if fresh_eap {
                "eap"
            } else {
                "okc"
            }
        } else {
            "4wh"
        };
        let kek: [u8; 16] = ptk[16..32].try_into().unwrap();
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let tk: [u8; 16] = ptk[32..48].try_into().unwrap();
        let ssid = ssid_and_psk.as_ref().map(|(s, _, _)| s.clone()).unwrap_or_default();
        let suite = eapol_pairwise_suite(frame).unwrap_or_else(|| {
            if ssid_and_psk
                .as_ref()
                .is_some_and(|(_, _, enc)| crate::encryption::is_sae(enc))
            {
                "gcmp"
            } else {
                "ccmp"
            }
        });
        // 802.11-2020 §12.7.6.1/§12.7.6.2: include the IGTK when PMF is
        // negotiated with this client (M2 RSNE MFPC), not only when the
        // profile mandates PMF.
        let client_pmf = eapol_key_data(frame)
            .and_then(|kd| crate::ft_keys::find_ie(kd, 48))
            .and_then(crate::ft_keys::parse_rsn_ie)
            .is_some_and(|rsn| rsn.caps & 0x0080 != 0);
        let pmf_negotiated = crate::encryption::pmf_required(&enc) || client_pmf;
        if !keyed {
            store_tk(store, &client, &bssid, &ssid, true, &tk, &kek, suite);
            crate::users::record_auth(store, &client, ap_cn, auth_method, now);
            eprintln!(
                "authorize {} on {}/{}: method={}",
                client,
                ap_cn,
                iface.unwrap_or("-"),
                auth_method
            );
        }
        // Identity bookkeeping on every new handshake. A PSK BSS has no
        // RADIUS identity: the user IS the STA MAC, and any stale identity
        // (from a previous association to a different BSS/SSID — different
        // TK, different session) must not leak into the user table.
        // EAP BSSes keep whatever identity capture recorded; the handshake
        // itself doesn't change it.
        let is_psk = ssid_and_psk
            .as_ref()
            .is_some_and(|(_, _, enc)| crate::encryption::is_psk(enc));
        if is_psk {
            store.set_local(
                StateKey::UserField { client: client.clone(), field: "identity".into() },
                serde_json::json!({
                    "radius_user": client,
                    "outer_identity": client,
                    "at_ms": now,
                }),
                Some(now + 7 * crate::DAY_MS),
            );
            // Stale session record from the previous BSS: close it out so
            // `show users` reflects the new association only.
            if let Some(prev) = store.get(
                &StateKey::UserField { client: client.clone(), field: "radius_session".into() },
                now,
            ) {
                if prev.get("status").and_then(|s| s.as_str()) == Some("Start") {
                    let mut v = prev.clone();
                    if let Some(o) = v.as_object_mut() {
                        o.insert("status".into(), serde_json::json!("Stop"));
                        o.insert("terminate_cause".into(), serde_json::json!("Roamed"));
                    }
                    store.set_local(
                        StateKey::UserField {
                            client: client.clone(),
                            field: "radius_session".into(),
                        },
                        v,
                        Some(now + crate::DAY_MS),
                    );
                }
            }
        }
        // Attach AP identity and band so central user/AP tables can attribute
        // this client even before an IP binding is reported.
        store.set_local(
            StateKey::UserField { client: client.clone(), field: "ap".into() },
            serde_json::json!(ap_cn),
            Some(now + crate::DAY_MS),
        );
        let radius_vlan = crate::users::radius_vlan_for(store, &client, now);
        let profile_meta = iface.and_then(|ifn| {
            let value = store.ap_profile_by_iface(ap_cn, ifn, now)?;
            if value.get("ssid").and_then(|v| v.as_str()) != Some(ssid.as_str()) {
                return None;
            }
            Some((
                value.get("band").and_then(|v| v.as_str()).map(String::from),
                radius_vlan.or_else(|| {
                    value.get("vlan").and_then(serde_json::Value::as_u64).map(|v| v as u16)
                }),
            ))
        });
        if let Some((band, vlan)) = profile_meta {
            if let Some(band) = band {
                store.set_local(
                    StateKey::UserField { client: client.clone(), field: "band".into() },
                    serde_json::json!(band),
                    Some(now + crate::DAY_MS),
                );
            }
            if let Some(vlan) = vlan {
                store.set_local(
                    StateKey::UserField { client: client.clone(), field: "vlan".into() },
                    serde_json::json!(vlan),
                    Some(now + crate::DAY_MS),
                );
            }
        }
        // Shadow-mode BSS (hostapd is the authenticator): record the TK and
        // expose the authorize hint as before. For controller-keyed BSSes
        // authorization is deferred until M4 verification (PTKINITDONE).
        let mut r = report(true, "ptk derived and tk stored");
        if !keyed {
            if let Some(o) = r.as_object_mut() {
                o.insert(
                    "authorize".into(),
                    serde_json::json!([{ "mac": client, "method": auth_method }]),
                );
            }
        }
        // Controller-keyed BSS: we are the authenticator — deliver the GTK
        // in our own M3 (raw inject) and hand it to the agent for the
        // driver (group uplink decrypt; install pending the firmware test).
        if keyed {
            let gtk_key = StateKey::UserField {
                client: format!("gtk:{bssid}"),
                field: "gtk".into(),
            };
            let (gtk_hex, kid, igtk_hex, ipn_hex) = if let Some(v) = store
                .get(&gtk_key, now)
                .and_then(|v| {
                    let g = v.get("gtk").and_then(|g| g.as_str()).map(String::from);
                    let i = v.get("igtk").and_then(|g| g.as_str()).map(String::from);
                    let ipn = v.get("ipn").and_then(|g| g.as_str()).map(String::from);
                    match (g, i) {
                        (Some(g), Some(i)) => Some((
                            g,
                            v.get("key_index").and_then(serde_json::Value::as_u64).unwrap_or(0) as u8,
                            i,
                            ipn.unwrap_or_else(|| "000000000000".into()),
                        )),
                        _ => None,
                    }
                }) { v } else {
                let g = generate_gtk();
                let (ig, ipn) = generate_igtk();
                let gh: String = crate::dp_protocol::hex_encode(&g);
                let ih: String = crate::dp_protocol::hex_encode(&ig);
                let ph: String = crate::dp_protocol::hex_encode(&ipn);
                store.set_local(
                    gtk_key,
                    serde_json::json!({
                        "gtk": gh,
                        "igtk": ih,
                        "ipn": ph,
                        "key_index": 0,
                        "rotated_at_ms": now,
                    }),
                    None,
                );
                (gh, 0, ih, ph)
            };
            let gtk = hex_fixed::<16>(&gtk_hex);
            let igtk = hex_fixed::<16>(&igtk_hex);
            let ipn = hex_fixed::<6>(&ipn_hex);
            // M1 already consumed the next replay counter (and persisted it
            // in the M1 record); M3 must advance past both that and any
            // earlier tx_replay so the supplicant never sees a counter go
            // backwards after an invalidation tombstone.
            let tx_rc = store
                .get(
                    &StateKey::UserField { client: format!("eapol:{client}"), field: "tx_replay".into() },
                    now,
                )
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let m1_rc = store
                .get(
                    &StateKey::UserField { client: format!("eapol:{client}"), field: "m1".into() },
                    now,
                )
                .and_then(|v| v.get("rc").and_then(serde_json::Value::as_u64))
                .unwrap_or(0);
            let rc = tx_rc.max(m1_rc) + 1;
            store.set_tx_replay(&client, rc, Some(now + 300_000));
            let mut rsn_ie = keyed_m3_rsn_ie(
                &enc,
                ft_profile,
                ft_ctx.as_ref().map(|c| &c.pmk_r1_name),
            );
            if crate::encryption::is_sae(&enc) {
                // OpenWrt enables SAE H2E (sae_pwe=2) on SAE BSSes, so hostapd
                // advertises RSNXE with the SAE-H2E capability in beacons and
                // M3. Supplicants reject M3 if RSNXE differs from the beacon.
                rsn_ie.extend_from_slice(&[0xf4, 0x01, 0x20]);
            }
            if let Some(ctx) = &ft_ctx {
                rsn_ie.extend_from_slice(&crate::ft_keys::mdie(&ctx.md));
            }
            // Include the IGTK KDE whenever PMF is negotiated for this
            // association (profile-required or client RSNE MFPC).
            let mut extra = if pmf_negotiated {
                igtk_kde(&igtk, 0, &ipn)
            } else {
                Vec::new()
            };
            if let Some(ctx) = &ft_ctx {
                extra.extend_from_slice(&crate::ft_keys::ftie(
                    &ctx.r0kh_id,
                    &bssid_mac(&bssid),
                    None,
                    None,
                ));
                extra.extend_from_slice(&crate::ft_keys::tie(1, 20_000));
                extra.extend_from_slice(&crate::ft_keys::tie(2, crate::FT_KEY_LIFETIME_S));
            }
            let m3 = build_eapol_m3_mic(
                src, &bssid_mac(&bssid), &anonce, &kck, &kek, &rsn_ie, &gtk, kid, &extra, rc,
                ver as u8, crate::encryption::is_owe(&enc),
            );
            if let Ok(m3) = m3 {
                if !store_pending_tk(
                    store, &client, &bssid, &ssid, &tk, &kek, &kck, suite, auth_method,
                    mic_kind, ver as u8, rc, pmf_negotiated,
                ) {
                    return Ok(report(false, "client blacklisted"));
                }
                let raw = eapol_eth_to_80211(&m3);
                crate::dataplane::send_raw_client_frame(raw.clone());
                schedule_four_way_retx(store, *src, raw, now, true);
            } else {
                return Ok(report(false, "m3 build failed"));
            }
            if let Some(o) = r.as_object_mut() {
                o.insert(
                    "gtk".into(),
                    serde_json::json!({
                        "bssid": bssid,
                        "gtk": gtk_hex,
                        "key_index": kid,
                        "igtk": igtk_hex,
                        "ipn": ipn_hex,
                    }),
                );
            }
        }
        return Ok(r);
    }

    if is_m4 {
        // M4 from the client: verify replay counter and KCK MIC, then install
        // the PTK and authorize the port (802.11-2020 §12.7.6.5/§12.7.10).
        let client = mac_str(src);
        let bssid = mac_str(dst);
        let tk_key = StateKey::UserField { client: client.clone(), field: "tk".into() };
        let Some(tk_v) = store.get(&tk_key, now) else {
            return Ok(report(false, "m4 without pending ptk"));
        };
        if tk_v.get("pending_m4").and_then(serde_json::Value::as_bool) != Some(true) {
            if tk_v.get("kck_verified").and_then(serde_json::Value::as_bool) == Some(true) {
                clear_four_way_retx(store, *src);
                return Ok(report(true, "m4 noted"));
            }
            return Ok(report(false, "m4 without pending ptk"));
        }
        let m3_rc = tk_v.get("m3_rc").and_then(serde_json::Value::as_u64).unwrap_or(0);
        if u64::from_be_bytes(ek.replay) != m3_rc {
            return Ok(report(false, "m4 replay counter mismatch"));
        }
        if !tk_v
            .get("aa")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|a| a.eq_ignore_ascii_case(&bssid))
        {
            return Ok(report(false, "m4 bssid mismatch"));
        }
        let Some(kck_hex) = tk_v.get("kck").and_then(serde_json::Value::as_str) else {
            return Ok(report(false, "m4 pending ptk missing kck"));
        };
        let kck = hex_fixed::<16>(kck_hex);
        let mic_kind = tk_v
            .get("mic")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("hmac-sha1");
        let mic_ok = match mic_kind {
            "cmac" => verify_mic_cmac(&kck, &ek.frame_mic_zeroed, &ek.mic),
            "hmac-sha256" => verify_mic_sha256(&kck, &ek.frame_mic_zeroed, &ek.mic),
            _ => verify_mic(&kck, &ek.frame_mic_zeroed, &ek.mic),
        };
        if !mic_ok {
            return Ok(report(false, "m4 mic mismatch"));
        }
        if crate::users::is_client_blacklisted(store, &client, now) {
            invalidate_client_tk(store, &client);
            return Ok(report(false, "client blacklisted"));
        }
        let tk = hex_fixed::<16>(
            tk_v.get("tk").and_then(serde_json::Value::as_str).unwrap_or(""),
        );
        let kek = hex_fixed::<16>(
            tk_v.get("kek").and_then(serde_json::Value::as_str).unwrap_or(""),
        );
        let suite = tk_v
            .get("suite")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("ccmp");
        let ssid = tk_v
            .get("ssid")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let auth_method = tk_v
            .get("auth_method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("4wh");
        let descriptor_ver = tk_v
            .get("ver")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(2) as u8;
        let pmf = tk_v
            .get("pmf")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        clear_four_way_retx(store, *src);
        let _ = store_tk_record(
            store,
            &client,
            &bssid,
            ssid,
            true,
            &tk,
            &kek,
            suite,
            Some(&kck),
            Some(mic_kind),
            Some(descriptor_ver),
            pmf,
        );
        let bssid_mac = bssid_mac(&bssid);
        if matches!(
            group_rekey_phase(store, bssid_mac),
            Some(GroupRekeyPhase::AwaitingM4(req)) if req == *src
        ) {
            clear_group_rekey_phase(store, bssid_mac);
            let _ = notify_group_m1_to_all(store, bssid_mac, &bssid, now);
        }
        crate::users::record_auth(store, &client, ap_cn, auth_method, now);
        eprintln!(
            "authorize {} on {}/{}: method={}",
            client,
            ap_cn,
            iface.unwrap_or("-"),
            auth_method
        );
        let mut r = report(true, "m4 verified and port authorized");
        if let Some(o) = r.as_object_mut() {
            o.insert(
                "authorize".into(),
                serde_json::json!([{ "mac": client, "method": auth_method }]),
            );
        }
        return Ok(r);
    }

    if is_m3 {
        // Group-key delivery from the authenticator (controller-handshake mode:
        // our own M3; shadow mode: hostapd's M3 observed via the monitor).
        // src = BSSID (AP), dst = client — same direction as M1. Unwrap the
        // Key Data with the KEK stored at M2 and cache the GTK per BSSID.
        let client = mac_str(dst);
        let bssid = mac_str(src);
        let kd_off = 97usize;
        if frame.len() < kd_off + 2 {
            return Ok(report(false, "m3 key data truncated"));
        }
        let kd_len = u16::from_be_bytes([frame[kd_off], frame[kd_off + 1]]) as usize;
        if frame.len() < kd_off + 2 + kd_len {
            return Ok(report(false, "m3 key data truncated"));
        }
        let kek_hex = {
            let v = store.get(
                &StateKey::UserField { client: client.clone(), field: "tk".into() },
                now,
            );
            v.and_then(|v| v.get("kek").and_then(|k| k.as_str()).map(String::from))
        };
        let Some(kek_hex) = kek_hex else {
            return Ok(report(false, "m3 without stored ptk/kek"));
        };
        let mut kek = [0u8; 16];
        for (i, ch) in kek_hex.chars().collect::<Vec<_>>().chunks(2).enumerate() {
            if i >= 16 || ch.len() != 2 {
                return Err("bad kek".into());
            }
            let s: String = ch.iter().collect();
            kek[i] = u8::from_str_radix(&s, 16).map_err(|_| "bad kek")?;
        }
        let wrapped = &frame[kd_off + 2..kd_off + 2 + kd_len];
        let plain = aes_key_unwrap(&kek, wrapped)?;
        let Some((gtk, kid)) = parse_gtk_kde(&plain) else {
            return Ok(report(false, "m3 without gtk kde"));
        };
        store.set_local(
            StateKey::UserField {
                client: format!("gtk:{bssid}"),
                field: "gtk".into(),
            },
            serde_json::json!({
                "gtk": crate::dp_protocol::hex_encode(&gtk),
                "key_index": kid,
                "at_ms": now,
            }),
            None,
        );
        return Ok(report(true, "gtk captured"));
    }

    Ok(report(true, "eapol noted (not M1/M2)"))
}

/// Select the AP profile matching the reporting radio interface. The agent
/// reports the Linux AP iface (e.g. `phy1-ap0`), which maps to `OpenWrt` uci
/// section `default_radio1` (stored as `ifaces` on the profile state entry).
pub fn find_ap_profile(
    store: &StateStore,
    ap_cn: &str,
    iface: Option<&str>,
    at_ms: u64,
) -> Option<(String, String, String)> {
    find_ap_profile_details(store, ap_cn, iface, at_ms)
        .map(|(ssid, key, enc, _)| (ssid, key, enc))
}

/// SSID of the live AP profile for an iface, without cloning the rest of
/// the profile (the EAP relay needs only the SSID for Called-Station-ID on
/// every round).
pub fn find_ap_profile_ssid(
    store: &StateStore,
    ap_cn: &str,
    iface: Option<&str>,
    at_ms: u64,
) -> Option<String> {
    if let Some(iface) = iface {
        if let Some(ssid) = store.ap_profile_str(ap_cn, iface, "ssid", at_ms) {
            return Some(ssid);
        }
        let want = iface
            .strip_prefix("phy")
            .and_then(|rest| rest.split('-').next())
            .map(|n| format!("default_radio{n}"));
        if let Some(want) = want {
            if let Some(ssid) = store.ap_profile_str(ap_cn, &want, "ssid", at_ms) {
                return Some(ssid);
            }
        }
    }
    for (_field, value) in store.ap_user_fields(ap_cn, "profile:", at_ms) {
        if let Some(ssid) = value.get("ssid").and_then(|v| v.as_str()) {
            return Some(ssid.to_string());
        }
    }
    None
}

/// Like `find_ap_profile`, but also returns the profile's private PSKs.
pub fn find_ap_profile_details(
    store: &StateStore,
    ap_cn: &str,
    iface: Option<&str>,
    at_ms: u64,
) -> Option<(String, String, String, Vec<crate::fleet::PrivatePskConfig>)> {
    let parse = |value: serde_json::Value| -> Option<(String, String, String, Vec<crate::fleet::PrivatePskConfig>)> {
        let ssid = value.get("ssid").and_then(|v| v.as_str()).map(String::from)?;
        let key = value.get("key").and_then(|v| v.as_str()).map(String::from)?;
        let enc = value
            .get("encryption")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let psks = crate::fleet::profile_private_psks(&value);
        Some((ssid, key, enc, psks))
    };
    if let Some(iface) = iface {
        if let Some(value) = store.ap_profile_by_iface(ap_cn, iface, at_ms) {
            if let Some(entry) = parse(value) {
                return Some(entry);
            }
        }
        let want = iface
            .strip_prefix("phy")
            .and_then(|rest| rest.split('-').next())
            .map(|n| format!("default_radio{n}"));
        if let Some(want) = want {
            if let Some(value) = store.ap_profile_by_iface(ap_cn, &want, at_ms) {
                if let Some(entry) = parse(value) {
                    return Some(entry);
                }
            }
        }
    }
    for (_field, value) in store.ap_user_fields(ap_cn, "profile:", at_ms) {
        if let Some(entry) = parse(value) {
            return Some(entry);
        }
    }
    None
}

fn bssid_mac(s: &str) -> [u8; 6] {
    crate::splitmac::parse_mac(s).unwrap_or([0u8; 6])
}

#[cfg(test)]
mod gcmp_tests {
    use super::*;

    #[test]
    fn gcmp_deterministic_and_pn_dependent() {
        let tk = [0x66u8; 16];
        let a2 = [0x02u8, 0, 0, 0, 0, 1];
        let a1 = [0x02u8, 0, 0, 0, 0, 2];
        let a3 = [0x02u8, 0, 0, 0, 0, 3];
        let pt = vec![0x41u8; 40];
        let e1 = gcmp_encrypt(&tk, 1, &a2, 0, &a1, &a3, 0, &pt);
        let e2 = gcmp_encrypt(&tk, 1, &a2, 0, &a1, &a3, 0, &pt);
        assert_eq!(e1, e2);
        let e3 = gcmp_encrypt(&tk, 2, &a2, 0, &a1, &a3, 0, &pt);
        assert_ne!(e1[8..], e3[8..]);
        // header: 8 bytes PN header, then ciphertext (stream), then 16-byte MIC
        assert_eq!(e1.len(), 8 + pt.len() + 16);
        assert_eq!(e1[2], 0x00); // ext IV byte 0
        assert_eq!(e1[3], 0x20); // ext IV byte with key id 0
    }

    #[test]
    fn gcmp_fast_path_matches_generic() {
        let tk = [0x5au8; 16];
        let a2 = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let a1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x21];
        let a3 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        for len in [0usize, 1, 15, 16, 17, 63, 64, 127, 128, 302, 1488] {
            let pt: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let pn = 0x0123_4567_89ab_u64;
            let sc = 0x120u16;
            let tid = 3u8;
            let nonce = gcmp_nonce(a2, pn);
            let aad = gcmp_aad_encrypt(0x4288, a2, tid, a1, a3, sc);
            let fast = gcmp_encrypt(&tk, pn, &a2, tid, &a1, &a3, sc, &pt);
            let mut slow = vec![0u8; 8 + pt.len() + 16];
            let be = pn.to_be_bytes();
            slow[..8].copy_from_slice(&[be[7], be[6], 0, 0x20, be[5], be[4], be[3], be[2]]);
            slow[8..8 + pt.len()].copy_from_slice(&pt);
            let tag = gcmp_encrypt_in_place_generic(&tk, &nonce, &aad, &mut slow[8..8 + pt.len()]);
            slow[8 + pt.len()..].copy_from_slice(&tag);
            assert_eq!(fast, slow, "gcmp mismatch at len {len}");
        }
    }

    #[test]
    fn ccmp_batch4_matches_sequential() {
        let tk = [0x11u8; 16];
        let nonce = [0x22u8; 13];
        let aad = [0x33u8; 26];
        let input: Vec<u8> = (0..160).map(|i| (i * 13) as u8).collect();
        let mut seq = [input.clone(), input.clone(), input.clone(), input.clone()];
        let mut batch = [input.clone(), input.clone(), input.clone(), input.clone()];
        let [b0, b1, b2, b3] = &mut batch;
        let mut refs: [&mut [u8]; 4] = [
            b0.as_mut_slice(),
            b1.as_mut_slice(),
            b2.as_mut_slice(),
            b3.as_mut_slice(),
        ];
        let mics = bench_ccmp_batch4(&tk, &nonce, &aad, &mut refs);
        for j in 0..4 {
            let mic = ccmp_encrypt_in_place(&tk, &nonce, &aad, &mut seq[j]);
            assert_eq!(batch[j], seq[j]);
            assert_eq!(mics[j], mic);
        }
    }

    #[test]
    fn ccmp_downlink_batch_matches_sequential() {
        let tk = [0x11u8; 16];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let sta = [0x02, 0x00, 0x00, 0x00, 0x00, 0x21];
        let src = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let payload_lens = [0usize, 1, 15, 1510];
        let payloads: Vec<Vec<u8>> = payload_lens
            .iter()
            .map(|&len| (0..len).map(|i| (i * 7 + 3) as u8).collect())
            .collect();
        let pns = [1u64, 2, 0x1234_5678, 0x00ff_ffff_ffff];
        let scs = [0x10u16, 0x20, 0x30, 0x40];
        let prefixes = [[0xAAu8; 14], [0xBBu8; 14], [0xCCu8; 14], [0xDDu8; 14]];
        let mut batch = [0usize, 1, 2, 3].map(|i| prefixes[i].to_vec());
        let frames = [
            CcmpDownlinkBatchFrame {
                tk: &tk,
                pn: pns[0],
                bssid: &bssid,
                sta: &sta,
                src,
                sc: scs[0],
                tid: 0,
                payload: &payloads[0],
            },
            CcmpDownlinkBatchFrame {
                tk: &tk,
                pn: pns[1],
                bssid: &bssid,
                sta: &sta,
                src,
                sc: scs[1],
                tid: 0,
                payload: &payloads[1],
            },
            CcmpDownlinkBatchFrame {
                tk: &tk,
                pn: pns[2],
                bssid: &bssid,
                sta: &sta,
                src,
                sc: scs[2],
                tid: 0,
                payload: &payloads[2],
            },
            CcmpDownlinkBatchFrame {
                tk: &tk,
                pn: pns[3],
                bssid: &bssid,
                sta: &sta,
                src,
                sc: scs[3],
                tid: 0,
                payload: &payloads[3],
            },
        ];
        write_downlink_ccmp_batch_qos_into(&frames, &mut batch);
        for j in 0..4 {
            let mut seq = Vec::new();
            write_downlink_frame_qos_into(
                &tk, pns[j], &bssid, &sta, &src, &sta, scs[j], 0, &payloads[j], &mut seq,
            );
            assert_eq!(&batch[j][..14], &prefixes[j]);
            assert_eq!(&batch[j][14..], seq.as_slice());
        }
    }

    #[test]
    fn gcmp_decrypt_roundtrip_and_mic_check() {
        let tk = [0x5au8; 16];
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let sta = [0x02, 0x00, 0x00, 0x00, 0x00, 0x21];
        let src = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let payload = b"\x08\x00hello-gcmp-decrypt";
        let frame = build_downlink_frame_gcmp_qos(
            &tk, 42, &bssid, &sta, &src, &sta, 0x120, 0, payload,
        );
        let mut out = vec![0u8; frame.len()];
        let pn = gcmp_decrypt_pn_into(&tk, &frame, &mut out).unwrap();
        assert_eq!(pn, 42);
        let pt_len = frame.len() - 26 - 8 - 16;
        assert_eq!(&out[..6], &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        assert_eq!(&out[6..pt_len], payload);
        let mut bad = frame.clone();
        bad[26 + 8] ^= 1;
        assert!(gcmp_decrypt_pn_into(&tk, &bad, &mut out).is_err());
    }

    #[test]
    fn eapol_pairwise_suite_reads_rsn_ie() {
        let make = |suite_type: u8| {
            let mut f = vec![0u8; 99];
            f[1] = 3;
            f[4] = 2;
            let rsn = [
                0x30, 20, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
                0xac, suite_type, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x08, 0x00, 0x00,
            ];
            f[97..99].copy_from_slice(&(rsn.len() as u16).to_be_bytes());
            f.extend_from_slice(&rsn);
            f
        };
        assert_eq!(eapol_pairwise_suite(&make(4)), Some("ccmp"));
        assert_eq!(eapol_pairwise_suite(&make(8)), Some("gcmp"));
        // A little-endian key-data length is not valid EAPOL-Key framing.
        let mut wrong = make(8);
        wrong[97..99].copy_from_slice(&(22u16).to_le_bytes());
        assert_eq!(eapol_pairwise_suite(&wrong), None);
    }

    #[test]
    fn gcmp_downlink_frame_shape() {
        let tk = [0x77u8; 16];
        let f = build_downlink_frame_gcmp(
            &tk, 1,
            &[0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52],
            &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9],
            &[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02],
            &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9],
            b"\x08\x00hello",
        );
        // 802.11 header 26 + GCMP hdr 8 + body 13 + MIC 16
        assert_eq!(f.len(), 26 + 8 + 13 + 16);
        assert_eq!(f[0], 0x88);
        assert_eq!(f[1], 0x42);
        assert_eq!(&f[4..10], &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9]);
    }

    #[test]
    fn ccmp_aesni_matches_generic() {
        let tk = [0x11u8; 16];
        let nonce = [0x22u8; 13];
        let mut aad = [0u8; 26];
        aad[0] = 0;
        aad[1] = 24;
        aad[2..].copy_from_slice(&[0x33; 24]);
        let pt = vec![0x5au8; 333];
        let mut a = vec![0u8; pt.len()];
        let mut b = vec![0u8; pt.len()];
        let m1 = ccmp_encrypt_crypto(&tk, &nonce, &aad, &pt, &mut a);
        let m2 = ccmp_encrypt_crypto_generic(&tk, &nonce, &aad, &pt, &mut b);
        assert_eq!(a, b);
        assert_eq!(m1, m2);

        let fc: u16 = 0x4188;
        let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
        let sta = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let da = [0x22, 0x61, 0x3d, 0xee, 0x68, 0xb0];
        let enc = ccmp_encrypt_fc(&tk, fc, 7, &sta, 0, &bssid, &da, 0, &pt);
        let mut frame = Vec::new();
        frame.extend_from_slice(&fc.to_le_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&bssid);
        frame.extend_from_slice(&sta);
        frame.extend_from_slice(&da);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&enc);
        let (dec, pn) = ccmp_decrypt_pn(&tk, &frame).unwrap();
        assert_eq!(pn, 7);
        assert_eq!(dec, pt);
        let p = parse_ccmp_frame(&frame).unwrap();
        assert_eq!(ccmp_decrypt_crypto_generic(&tk, &p).unwrap(), pt);
    }
}









#[cfg(test)]
mod eap_pmk_tests {
    use super::*;

    #[test]
    fn radius_pmk_falls_back_to_empty_ssid_and_client_lookup() {
        let store = StateStore::new("t");
        let now = crate::now_ms();
        let pmk_hex = "11".repeat(32);
        store.set_local(
            StateKey::Pmk { client: "02:00:00:00:00:11".into(), pmkid: String::new() },
            serde_json::json!({"pmk": pmk_hex}),
            Some(now + 60_000),
        );
        let got = lookup_radius_pmk(&store, "02:00:00:00:00:11", "wavetail-eap-gre-5g", now)
            .expect("empty-ssid fallback");
        assert_eq!(got, [0x11u8; 32]);
        // Also works when only an arbitrary per-SSID record exists for client.
        let store2 = StateStore::new("t");
        store2.set_local(
            StateKey::Pmk { client: "02:00:00:00:00:11".into(), pmkid: "some-ssid".into() },
            serde_json::json!({"pmk": "22".repeat(32)}),
            Some(now + 60_000),
        );
        let got2 = lookup_radius_pmk(&store2, "02:00:00:00:00:11", "wavetail-eap-gre-5g", now)
            .expect("client fallback");
        assert_eq!(got2, [0x22u8; 32]);
    }

    #[test]
    fn aes_cmac_rfc4493_vectors() {
        let key = [0x2bu8, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                   0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c];
        let empty = aes_cmac(&key, &[]);
        let exp_empty = [0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
                         0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46];
        assert_eq!(empty, exp_empty);
        let msg = [0x6bu8, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
                   0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a];
        let tag = aes_cmac(&key, &msg);
        let exp = [0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
                   0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c];
        assert_eq!(tag, exp);
    }

    #[test]
    fn sha256_ptk_matches_reference_and_mic_roundtrip() {
        let pmk = [0x33u8; 32];
        let aa = [0x02u8, 0, 0, 0, 0, 1];
        let spa = [0x02u8, 0, 0, 0, 0, 2];
        let an = [5u8; 32];
        let sn = [6u8; 32];
        let ptk = derive_ptk_sha256(&pmk, &aa, &spa, &an, &sn);
        let expected = "8069ee0e717f1fc539b9200cb34fc6a3f3fcd40571adb5e47f8a003006149bb41930af690a983bfa188c30aef159d423";
        let got: String = crate::dp_protocol::hex_encode(&ptk[..48]);
        assert_eq!(got, expected);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let frame = vec![0x44u8; 117];
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &kck);
        let tag = ring::hmac::sign(&key, &frame);
        let mut mic = [0u8; 16];
        mic.copy_from_slice(&tag.as_ref()[..16]);
        assert!(verify_mic_sha256(&kck, &frame, &mic));
    }
}


#[cfg(test)]
mod enterprise_eap_tests {
    use super::*;
    use crate::{StateKey, StateStore};
    use hmac::{Hmac, Mac};
    use sha1::Sha1;

    const BSSID: [u8; 6] = [0x66, 0x63, 0xf8, 0x51, 0xd9, 0x52];
    const CLIENT: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];

    fn mac_str(m: impl std::borrow::Borrow<[u8; 6]>) -> String {
        let m = std::borrow::Borrow::<[u8; 6]>::borrow(&m);
        format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5])
    }

    fn hex(b: &[u8]) -> String {
        crate::dp_protocol::hex_encode(b)
    }

    fn rsn_ie(pairwise: u8, akm: u8) -> Vec<u8> {
        vec![
            0x30, 20,
            0x01, 0x00,
            0x00, 0x0f, 0xac, 0x04,             // group cipher CCMP
            0x01, 0x00,
            0x00, 0x0f, 0xac, pairwise,         // pairwise cipher
            0x01, 0x00,
            0x00, 0x0f, 0xac, akm,              // AKM
            0x00, 0x00,
        ]
    }

    fn eapol_key(key_info: u16, nonce: &[u8; 32], key_data: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 99];
        f[0] = 2; // 802.1X version
        f[1] = 3; // EAPOL-Key
        let body_len = (f.len() - 4 + key_data.len()) as u16;
        f[2..4].copy_from_slice(&body_len.to_be_bytes());
        f[4] = 2; // RSN key descriptor
        f[5..7].copy_from_slice(&key_info.to_be_bytes());
        f[17..49].copy_from_slice(nonce);
        f[97..99].copy_from_slice(&(key_data.len() as u16).to_be_bytes());
        f.extend_from_slice(key_data);
        f
    }

    fn hmac_sha1_16(kck: &[u8; 16], frame: &[u8]) -> [u8; 16] {
        let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(kck).unwrap();
        mac.update(frame);
        let tag = mac.finalize().into_bytes();
        tag[..16].try_into().unwrap()
    }

    fn setup_store(encryption: &str, ssid: &str, pmk: &[u8; 32]) -> StateStore {
        let store = StateStore::new("test");
        let now = crate::now_ms();
        store.set_local(
            StateKey::UserField {
                client: "ap:ap1".into(),
                field: "profile:wavetail_5g_102_1".into(),
            },
            serde_json::json!({
                "ifaces": "wavetail_5g_102_1",
                "ifname": "w5v102_1",
                "ssid": ssid,
                "key": "",
                "encryption": encryption,
            }),
            None,
        );
        store.set_local(
            StateKey::Pmk { client: mac_str(CLIENT), pmkid: ssid.into() },
            serde_json::json!({"pmk": hex(pmk)}),
            Some(now + 60_000),
        );
        store
    }

    fn run_handshake(profile_enc: &str, descriptor_ver: u16, pairwise: u8,
                     akm: u8, expect_suite: &str) {
        let pmk = [0x33u8; 32];
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];
        let ssid = "wavetail-eap-gre-5g";
        let store = setup_store(profile_enc, ssid, &pmk);
        let m1 = eapol_key(0x0088 | descriptor_ver, &anonce, &[]);
        let r1 = handle_eapol(&store, "ap1", &BSSID, &CLIENT, &m1,
                              Some("w5v102_1")).unwrap();
        assert_eq!(r1["ok"], true, "{r1}");
        assert_eq!(r1["detail"], "m1 recorded");

        let ptk = if descriptor_ver == 3 {
            derive_ptk_sha256(&pmk, &BSSID, &CLIENT, &anonce, &snonce)
        } else {
            derive_ptk(&pmk, &BSSID, &CLIENT, &anonce, &snonce)
        };
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let mut m2 = eapol_key(0x0108 | descriptor_ver, &snonce, &rsn_ie(pairwise, akm));
        let mic = if descriptor_ver == 3 {
            aes_cmac(&kck, &m2)
        } else {
            hmac_sha1_16(&kck, &m2)
        };
        m2[81..97].copy_from_slice(&mic);
        let r2 = handle_eapol(&store, "ap1", &CLIENT, &BSSID, &m2,
                              Some("w5v102_1")).unwrap();
        assert_eq!(r2["ok"], true, "{r2}");
        assert_eq!(r2["detail"], "ptk derived and tk stored");
        let tk = crate::splitmac::lookup_tk(&store, &mac_str(CLIENT), crate::now_ms())
            .expect("TK stored");
        assert_eq!(tk.tk, ptk[32..48]);
        assert_eq!(tk.suite, expect_suite);
    }

    #[test]
    fn wpa2_enterprise_hmac_sha1_ptk_and_tk_store() {
        // WPA2 enterprise: AKM 00-0F-AC:1, descriptor v2, HMAC-SHA1 MIC.
        run_handshake("wpa2", 2, 4, 1, "ccmp");
    }

    #[test]
    fn wpa3_enterprise_cmac_sha256_ptk_and_gcmp_tk_store() {
        // WPA3 enterprise: AKM 00-0F-AC:5, descriptor v3, AES-128-CMAC.
        run_handshake("wpa3", 3, 8, 5, "gcmp");
        run_handshake("wpa3", 3, 4, 5, "ccmp");
    }

    #[test]
    fn mixed_wpa2_wpa3_bss_selects_kdf_from_descriptor_version() {
        // Mixed eap-eap2 profile: a WPA2 client uses descriptor v2/SHA1.
        run_handshake("wpa3-mixed", 2, 4, 1, "ccmp");
    }

    #[test]
    fn duplicate_and_stale_eapol_m2_handling() {
        let pmk = [0x33u8; 32];
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];
        let store = setup_store("wpa2", "wavetail-eap-gre-5g", &pmk);
        // Truncated/non-EAPOL-Key input is rejected.
        assert!(handle_eapol(&store, "ap1", &BSSID, &CLIENT, &[0u8; 10], Some("w5v102_1")).is_err());
        assert!(parse_gtk_kde(&[0xdd, 5, 0, 0]).is_none());
        let m1 = eapol_key(0x0088 | 2, &anonce, &[]);
        assert_eq!(handle_eapol(&store, "ap1", &BSSID, &CLIENT, &m1, Some("w5v102_1")).unwrap()["ok"], true);
        let ptk = derive_ptk(&pmk, &BSSID, &CLIENT, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let mut m2 = eapol_key(0x0108 | 2, &snonce, &rsn_ie(4, 1));
        let mic = hmac_sha1_16(&kck, &m2);
        m2[81..97].copy_from_slice(&mic);
        let r2 = handle_eapol(&store, "ap1", &CLIENT, &BSSID, &m2, Some("w5v102_1")).unwrap();
        assert_eq!(r2["ok"], true, "{r2}");
        let tk1 = crate::splitmac::lookup_tk(&store, &mac_str(CLIENT), crate::now_ms()).unwrap().tk;
        // Duplicate M2 is harmless and keeps the same TK.
        let r2b = handle_eapol(&store, "ap1", &CLIENT, &BSSID, &m2, Some("w5v102_1")).unwrap();
        assert_eq!(r2b["ok"], true, "{r2b}");
        let tk2 = crate::splitmac::lookup_tk(&store, &mac_str(CLIENT), crate::now_ms()).unwrap().tk;
        assert_eq!(tk1, tk2);
        // New M1 rotates ANonce; replaying the old M2 must fail MIC verification.
        let m1b = eapol_key(0x0088 | 2, &[0x44u8; 32], &[]);
        assert_eq!(handle_eapol(&store, "ap1", &BSSID, &CLIENT, &m1b, Some("w5v102_1")).unwrap()["ok"], true);
        let stale = handle_eapol(&store, "ap1", &CLIENT, &BSSID, &m2, Some("w5v102_1")).unwrap();
        assert_eq!(stale["ok"], false, "{stale}");
        assert_eq!(stale["detail"], "kck mic mismatch (wrong pmk or nonces)");
    }

    #[test]
    fn keyed_m2_replay_counter_mismatch_is_rejected() {
        let store = StateStore::new("m2-replay-test");
        let cn = "ap2";
        store.set_local(
            StateKey::UserField { client: format!("ap:{cn}"), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": "02:00:00:00:00:02"}),
            None,
        );
        store.set_local(
            StateKey::UserField {
                client: format!("ap:{cn}"),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-keyed", "encryption": "psk2",
                               "key": "hunter2"}),
            None,
        );
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let now = crate::now_ms();
        let _ = handle_assoc_keyed(&store, cn, &client, "phy0-ap0", now).unwrap();
        let m1 = store
            .get(
                &StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
                now,
            )
            .unwrap();
        let m1_rc = m1["rc"].as_u64().unwrap();
        let mut anonce = [0u8; 32];
        let anonce_hex = m1["anonce"].as_str().unwrap();
        for (i, ch) in anonce_hex.as_bytes().chunks(2).enumerate() {
            anonce[i] = u8::from_str_radix(std::str::from_utf8(ch).unwrap(), 16).unwrap();
        }
        let pmk = pmk_from_psk("hunter2", "wavetail-keyed");
        let snonce = [9u8; 32];
        let ptk = derive_ptk(&pmk, &bssid, &client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let bad_rc = m1_rc + 7;
        let m2 = build_eapol_key(
            0x0008 | 0x0100 | 2,
            16,
            bad_rc,
            &snonce,
            &rsn_ie(4, 1),
            Some(&kck),
            bssid,
            client,
        );
        let _ = crate::dataplane::take_test_raw_frames();
        let r = handle_eapol(&store, cn, &client, &bssid, &m2[14..], Some("phy0-ap0")).unwrap();
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["detail"], "m2 replay counter mismatch", "{r}");
        assert!(crate::dataplane::take_test_raw_frames().is_empty(), "no M3 on replay mismatch");
        assert!(store
            .get(&StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() }, now)
            .is_none());
    }

    #[test]
    fn keyed_m4_verifies_mic_replay_and_ignores_late_m2() {
        let store = StateStore::new("m4-test");
        let cn = "ap2";
        store.set_local(
            StateKey::UserField { client: format!("ap:{cn}"), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": "02:00:00:00:00:02"}),
            None,
        );
        store.set_local(
            StateKey::UserField {
                client: format!("ap:{cn}"),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-keyed", "encryption": "psk2",
                               "key": "hunter2"}),
            None,
        );
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let now = crate::now_ms();
        let _ = handle_assoc_keyed(&store, cn, &client, "phy0-ap0", now).unwrap();
        let m1 = store
            .get(
                &StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
                now,
            )
            .unwrap();
        let m1_rc = m1["rc"].as_u64().unwrap();
        let mut anonce = [0u8; 32];
        let anonce_hex = m1["anonce"].as_str().unwrap();
        for (i, ch) in anonce_hex.as_bytes().chunks(2).enumerate() {
            anonce[i] = u8::from_str_radix(std::str::from_utf8(ch).unwrap(), 16).unwrap();
        }
        let pmk = pmk_from_psk("hunter2", "wavetail-keyed");
        let snonce = [9u8; 32];
        let ptk = derive_ptk(&pmk, &bssid, &client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let m2 = build_eapol_key(
            0x0008 | 0x0100 | 2,
            16,
            m1_rc,
            &snonce,
            &rsn_ie(4, 1),
            Some(&kck),
            bssid,
            client,
        );
        let r2 = handle_eapol(&store, cn, &client, &bssid, &m2[14..], Some("phy0-ap0")).unwrap();
        assert_eq!(r2["ok"], true, "{r2}");
        let m3_rc = store
            .get(
                &StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "tx_replay".into() },
                now,
            )
            .and_then(|v| v.as_u64())
            .unwrap();
        // Wrong replay counter.
        let m4_bad_rc = test_build_m4(2, m3_rc + 1, &kck, bssid, client, false);
        let r = handle_eapol(&store, cn, &client, &bssid, &m4_bad_rc, Some("phy0-ap0")).unwrap();
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["detail"], "m4 replay counter mismatch", "{r}");
        // Correct replay counter but corrupted MIC.
        let mut m4_bad_mic = test_build_m4(2, m3_rc, &kck, bssid, client, false);
        let mic_off = 81;
        m4_bad_mic[mic_off] ^= 0x01;
        let r = handle_eapol(&store, cn, &client, &bssid, &m4_bad_mic, Some("phy0-ap0")).unwrap();
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["detail"], "m4 mic mismatch", "{r}");
        let pending = store
            .get(&StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() }, now)
            .unwrap();
        assert_eq!(pending["kck_verified"], false);
        // Valid M4 authorizes and installs the PTK.
        let m4 = test_build_m4(2, m3_rc, &kck, bssid, client, false);
        let r4 = handle_eapol(&store, cn, &client, &bssid, &m4, Some("phy0-ap0")).unwrap();
        assert_eq!(r4["detail"], "m4 verified and port authorized", "{r4}");
        assert_eq!(r4["authorize"][0]["method"], "4wh", "{r4}");
        let tkv = store
            .get(&StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() }, now)
            .unwrap();
        assert_eq!(tkv["kck_verified"], true);
        // A late duplicate M2 must not regress the installed PTK.
        let r2b = handle_eapol(&store, cn, &client, &bssid, &m2[14..], Some("phy0-ap0")).unwrap();
        assert_eq!(r2b["ok"], true, "{r2b}");
        assert_eq!(r2b["detail"], "m2 after completion ignored", "{r2b}");
        let tkv = store
            .get(&StateKey::UserField { client: "02:00:00:00:00:01".into(), field: "tk".into() }, now)
            .unwrap();
        assert_eq!(tkv["kck_verified"], true);
        assert!(four_way_retx_snapshot(&store, client).is_none(), "M4 clears retransmit timer");
    }

    #[test]
    fn keyed_four_way_retransmits_same_m1_m3_and_times_out() {
        let store = StateStore::new("4wh-retx-test");
        let cn = "ap2";
        store.set_local(
            StateKey::UserField { client: format!("ap:{cn}"), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": "02:00:00:00:00:02"}),
            None,
        );
        store.set_local(
            StateKey::UserField {
                client: format!("ap:{cn}"),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-keyed", "encryption": "psk2",
                               "key": "hunter2"}),
            None,
        );
        let client = [0x02u8, 0, 0, 0, 0, 0x41];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let now = crate::now_ms();
        let m1_raw = handle_assoc_keyed(&store, cn, &client, "phy0-ap0", now).unwrap();
        let (frame, deadline, attempts) = four_way_retx_snapshot(&store, client).expect("M1 scheduled");
        assert_eq!(frame, m1_raw);
        assert_eq!(attempts, 1);
        assert!(deadline >= now.saturating_add(FOUR_WAY_TIMEOUT_MS));
        assert!(deadline <= crate::now_ms().saturating_add(FOUR_WAY_TIMEOUT_MS));
        let _ = crate::dataplane::take_test_raw_frames();
        four_way_retransmit_tick_client(&store, deadline.saturating_sub(1), client);
        assert!(crate::dataplane::take_test_raw_frames().is_empty());
        four_way_retransmit_tick_client(&store, deadline, client);
        let frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0], m1_raw, "retransmit byte-identical M1");
        let (_, _, attempts) = four_way_retx_snapshot(&store, client).unwrap();
        assert_eq!(attempts, 2);
        // Complete M2; M3 replaces pending frame but keeps the attempt count.
        let m1 = store
            .get(
                &StateKey::UserField { client: "eapol:02:00:00:00:00:41".into(), field: "m1".into() },
                now,
            )
            .unwrap();
        let m1_rc = m1["rc"].as_u64().unwrap();
        let mut anonce = [0u8; 32];
        let anonce_hex = m1["anonce"].as_str().unwrap();
        for (i, ch) in anonce_hex.as_bytes().chunks(2).enumerate() {
            anonce[i] = u8::from_str_radix(std::str::from_utf8(ch).unwrap(), 16).unwrap();
        }
        let pmk = pmk_from_psk("hunter2", "wavetail-keyed");
        let snonce = [9u8; 32];
        let ptk = derive_ptk(&pmk, &bssid, &client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let m2 = build_eapol_key(
            0x0008 | 0x0100 | 2, 16, m1_rc, &snonce, &rsn_ie(4, 1), Some(&kck), bssid, client,
        );
        let _ = crate::dataplane::take_test_raw_frames();
        let r = handle_eapol(&store, cn, &client, &bssid, &m2[14..], Some("phy0-ap0")).unwrap();
        assert_eq!(r["ok"], true, "{r}");
        let m3_frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(m3_frames.len(), 1);
        let (m3_pending, m3_deadline, attempts) = four_way_retx_snapshot(&store, client).unwrap();
        assert_eq!(m3_pending, m3_frames[0], "pending frame is the exact M3");
        assert_eq!(attempts, 2, "M2/M3 preserves attempt counter");
        // Exhaust remaining retries on the same M3, then timeout kicks the client.
        let mut deadline = m3_deadline;
        while let Some((_, d, a)) = four_way_retx_snapshot(&store, client) {
            if a >= FOUR_WAY_MAX_ATTEMPTS {
                deadline = d;
                break;
            }
            four_way_retransmit_tick_client(&store, d, client);
            let retransmitted = crate::dataplane::take_test_raw_frames();
            assert_eq!(retransmitted, vec![m3_frames[0].clone()]);
            let (_, next_d, _) = four_way_retx_snapshot(&store, client).unwrap();
            assert!(next_d > d);
        }
        four_way_retransmit_tick_client(&store, deadline, client);
        assert!(four_way_retx_snapshot(&store, client).is_none(), "timeout clears pending");
        let tk = store
            .get(
                &StateKey::UserField { client: "02:00:00:00:00:41".into(), field: "tk".into() },
                now,
            )
            .unwrap();
        assert_eq!(tk["kck_verified"], false, "timeout invalidates handshake");
    }

    #[test]
    fn keyed_wpa2_negotiated_pmf_includes_igtk_kde() {
        let store = StateStore::new("pmf-negotiated-test");
        let cn = "ap2";
        store.set_local(
            StateKey::UserField { client: format!("ap:{cn}"), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": "02:00:00:00:00:02"}),
            None,
        );
        store.set_local(
            StateKey::UserField {
                client: format!("ap:{cn}"),
                field: "profile:default_radio0".into(),
            },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "phy0-ap0",
                               "ssid": "wavetail-keyed", "encryption": "psk2",
                               "key": "hunter2"}),
            None,
        );
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let now = crate::now_ms();
        let _ = handle_assoc_keyed(&store, cn, &client, "phy0-ap0", now).unwrap();
        let m1 = store
            .get(
                &StateKey::UserField { client: "eapol:02:00:00:00:00:01".into(), field: "m1".into() },
                now,
            )
            .unwrap();
        let m1_rc = m1["rc"].as_u64().unwrap();
        let mut anonce = [0u8; 32];
        let anonce_hex = m1["anonce"].as_str().unwrap();
        for (i, ch) in anonce_hex.as_bytes().chunks(2).enumerate() {
            anonce[i] = u8::from_str_radix(std::str::from_utf8(ch).unwrap(), 16).unwrap();
        }
        let pmk = pmk_from_psk("hunter2", "wavetail-keyed");
        let snonce = [9u8; 32];
        let ptk = derive_ptk(&pmk, &bssid, &client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let kek: [u8; 16] = ptk[16..32].try_into().unwrap();
        // WPA2 profile (PMF optional), but the client's M2 RSNE advertises
        // MFPC: PMF is negotiated and M3 must carry the IGTK KDE.
        let mut rsn = rsn_ie(4, 1);
        let caps_off = rsn.len() - 2;
        rsn[caps_off..].copy_from_slice(&0x0080u16.to_le_bytes());
        let m2 = build_eapol_key(
            0x0008 | 0x0100 | 2,
            16,
            m1_rc,
            &snonce,
            &rsn,
            Some(&kck),
            bssid,
            client,
        );
        let _ = crate::dataplane::take_test_raw_frames();
        let r = handle_eapol(&store, cn, &client, &bssid, &m2[14..], Some("phy0-ap0")).unwrap();
        assert_eq!(r["ok"], true, "{r}");
        let frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(frames.len(), 1, "M3 injected");
        let m3 = &frames[0][32..];
        let plain = aes_key_unwrap(&kek, eapol_key_data(m3).unwrap()).unwrap();
        assert!(
            plain.windows(4).any(|w| w == [0x00, 0x0f, 0xac, 0x09]),
            "negotiated PMF requires IGTK KDE in M3"
        );
    }

    #[test]
    fn malformed_ccmp_and_gcmp_frames_are_rejected() {
        let tk = [0x11u8; 16];
        assert!(ccmp_decrypt(&tk, &[]).is_err());
        assert!(ccmp_decrypt(&tk, &[0u8; 20]).is_err());
        let mut out = vec![0u8; 8];
        assert!(gcmp_decrypt_pn_into(&tk, &[0u8; 10], &mut out).is_err());
        let frame = build_downlink_frame_gcmp(
            &tk, 1, &[0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52],
            &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9],
            &[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02],
            &[0x82, 0xaf, 0xca, 0xe4, 0x19, 0xd9],
            b"\x08\x00hello",
        );
        let mut out = vec![0u8; frame.len()];
        assert!(gcmp_decrypt_pn_into(&tk, &frame, &mut out).is_ok());
        let mut bad = frame.clone();
        bad[26 + 8] ^= 1;
        assert!(gcmp_decrypt_pn_into(&tk, &bad, &mut out).is_err());
    }

    #[test]
    fn psk_profile_ignores_stale_radius_pmk_for_same_client() {
        let store = StateStore::new("test");
        let now = crate::now_ms();
        let ssid = "wavetail-gre-2g";
        let psk = "wavetail-lab-test-key";
        store.set_local(
            StateKey::UserField {
                client: "ap:ap1".into(),
                field: "profile:wavetail_2g_102".into(),
            },
            serde_json::json!({
                "ifaces": "wavetail_2g_102",
                "ifname": "w2v102",
                "ssid": ssid,
                "key": psk,
                "encryption": "psk2",
            }),
            None,
        );
        // Stale PMK from an earlier EAP SSID on the same client MAC.
        store.set_local(
            StateKey::Pmk { client: mac_str(CLIENT), pmkid: ssid.into() },
            serde_json::json!({"pmk": hex(&[0x44u8; 32])}),
            Some(now + 60_000),
        );
        let pmk = pmk_from_psk(psk, ssid);
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];
        let m1 = eapol_key(0x0088 | 2, &anonce, &[]);
        let r1 = handle_eapol(&store, "ap1", &BSSID, &CLIENT, &m1,
                              Some("w2v102")).unwrap();
        assert_eq!(r1["ok"], true, "{r1}");
        let ptk = derive_ptk(&pmk, &BSSID, &CLIENT, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let mut m2 = eapol_key(0x0108 | 2, &snonce, &rsn_ie(4, 2));
        let mic = hmac_sha1_16(&kck, &m2);
        m2[81..97].copy_from_slice(&mic);
        let r2 = handle_eapol(&store, "ap1", &CLIENT, &BSSID, &m2,
                              Some("w2v102")).unwrap();
        assert_eq!(r2["ok"], true, "{r2}");
        assert_eq!(r2["detail"], "ptk derived and tk stored");
    }

    #[test]
    fn group_key_handshake_does_not_overwrite_ptk_m1_or_store_tk() {
        let pmk = [0x33u8; 32];
        let store = setup_store("wpa3", "wavetail-eap-gre-5g", &pmk);
        let now = crate::now_ms();
        // Group M1: key type bit 3 clear, ACK set, MIC clear.
        let gm1 = eapol_key(0x0080 | 3, &[0u8; 32], &[]);
        let r = handle_eapol(&store, "ap1", &BSSID, &CLIENT, &gm1,
                             Some("w5v102_1")).unwrap();
        assert_eq!(r["detail"], "eapol noted (not M1/M2)");
        let m1_key = StateKey::UserField {
            client: format!("eapol:{}", mac_str(CLIENT)),
            field: "m1".into(),
        };
        assert!(store.get(&m1_key, now).is_none(),
                "group M1 must not be recorded as PTK M1");

        // Group M2: key type bit 3 clear, ACK clear, MIC set.
        let mut gm2 = eapol_key(0x0100 | 3, &[0x22u8; 32], &rsn_ie(4, 5));
        gm2[81..97].fill(0x55);
        let r = handle_eapol(&store, "ap1", &CLIENT, &BSSID, &gm2,
                             Some("w5v102_1")).unwrap();
        assert_eq!(r["detail"], "eapol noted (not M1/M2)");
        assert!(crate::splitmac::lookup_tk(&store, &mac_str(CLIENT), now).is_none());
    }

    #[test]
    fn wpa2_enterprise_wrong_mic_is_rejected() {
        let pmk = [0x33u8; 32];
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];
        let store = setup_store("wpa2", "wavetail-eap-gre-5g", &pmk);
        let m1 = eapol_key(0x0088 | 2, &anonce, &[]);
        let _ = handle_eapol(&store, "ap1", &BSSID, &CLIENT, &m1,
                             Some("w5v102_1")).unwrap();
        let mut m2 = eapol_key(0x0108 | 2, &snonce, &rsn_ie(4, 1));
        m2[81..97].fill(0x5a);
        let r = handle_eapol(&store, "ap1", &CLIENT, &BSSID, &m2,
                             Some("w5v102_1")).unwrap();
        assert_eq!(r["ok"], false);
        assert_eq!(r["detail"], "kck mic mismatch (wrong pmk or nonces)");
        assert!(crate::splitmac::lookup_tk(&store, &mac_str(CLIENT), crate::now_ms()).is_none());
    }

    fn keyed_group_store(id: &str) -> StateStore {
        let store = StateStore::new(id);
        store.set_local(
            StateKey::UserField { client: "ap:ap2".into(), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": mac_str(BSSID)}),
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
            }),
            None,
        );
        store
    }

    type HandshakeResult = ([u8; 16], [u8; 16], u64, Vec<Vec<u8>>, Vec<Vec<u8>>);

    fn finish_keyed_handshake_from_m1(
        store: &StateStore,
        client: [u8; 6],
        m1_raw: &[u8],
        pmf: bool,
    ) -> HandshakeResult {
        let now = crate::now_ms();
        let client_s = mac_str(client);
        let ek = EapolKey::parse(&m1_raw[32..]).expect("M1 EAPOL-Key");
        let m1_rc = u64::from_be_bytes(ek.replay);
        let anonce = ek.nonce;
        let pmk = pmk_from_psk("hunter2", "wavetail-keyed");
        let snonce = [0x22u8; 32];
        let ptk = derive_ptk(&pmk, &BSSID, &client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let kek: [u8; 16] = ptk[16..32].try_into().unwrap();
        let mut rsn = rsn_ie(4, 1);
        if pmf {
            let caps_off = rsn.len() - 2;
            rsn[caps_off..].copy_from_slice(&0x0080u16.to_le_bytes());
        }
        let mut m2 = build_eapol_key(
            EAPOL_KEY_INFO_PAIRWISE | EAPOL_KEY_INFO_MIC | 2,
            16,
            m1_rc,
            &snonce,
            &rsn,
            None,
            BSSID,
            client,
        );
        let mic = sign_mic_kind(&kck, &m2[14..], "hmac-sha1");
        m2[14 + 81..14 + 97].copy_from_slice(&mic);
        let _ = crate::dataplane::take_test_raw_frames();
        let r2 = handle_eapol(store, "ap2", &client, &BSSID, &m2[14..], Some("phy0-ap0")).unwrap();
        assert_eq!(r2["ok"], true, "{r2}");
        let m3_frames = crate::dataplane::take_test_raw_frames();
        let m3_rc = store.eapol_tx_replay(&client_s, now).unwrap();
        let m4 = test_build_m4(2, m3_rc, &kck, BSSID, client, false);
        let r4 = handle_eapol(store, "ap2", &client, &BSSID, &m4, Some("phy0-ap0")).unwrap();
        assert_eq!(r4["ok"], true, "{r4}");
        let after_m4 = crate::dataplane::take_test_raw_frames();
        (kck, kek, m3_rc, m3_frames, after_m4)
    }

    fn complete_keyed_handshake(
        store: &StateStore,
        client: [u8; 6],
        pmf: bool,
    ) -> ([u8; 16], [u8; 16], u64) {
        let now = crate::now_ms();
        let m1_raw = handle_assoc_keyed(store, "ap2", &client, "phy0-ap0", now).unwrap();
        let (kck, kek, m3_rc, _, _) =
            finish_keyed_handshake_from_m1(store, client, &m1_raw, pmf);
        (kck, kek, m3_rc)
    }

    fn group_request_frame(
        kck: &[u8; 16],
        client: [u8; 6],
        bssid: [u8; 6],
        replay: u64,
    ) -> Vec<u8> {
        let mut eth = build_eapol_key(
            2 | EAPOL_KEY_INFO_SECURE | EAPOL_KEY_INFO_MIC | EAPOL_KEY_INFO_REQUEST,
            0,
            replay,
            &[0u8; 32],
            &[],
            None,
            bssid,
            client,
        );
        let mic = sign_mic_kind(kck, &eth[14..], "hmac-sha1");
        eth[14 + 81..14 + 97].copy_from_slice(&mic);
        eth[14..].to_vec()
    }

    fn group_m2_frame(
        kck: &[u8; 16],
        client: [u8; 6],
        bssid: [u8; 6],
        replay: u64,
    ) -> Vec<u8> {
        let mut eth = build_eapol_key(
            2 | EAPOL_KEY_INFO_SECURE | EAPOL_KEY_INFO_MIC,
            0,
            replay,
            &[0u8; 32],
            &[],
            None,
            bssid,
            client,
        );
        let mic = sign_mic_kind(kck, &eth[14..], "hmac-sha1");
        eth[14 + 81..14 + 97].copy_from_slice(&mic);
        eth[14..].to_vec()
    }

    #[test]
    fn group_key_request_queues_cycle_and_rotates_after_m4() {
        let store = keyed_group_store("group-key-test-a");
        let client2 = [0x02u8, 0, 0, 0, 0, 0x12];
        let (kck1, _kek1, _) = complete_keyed_handshake(&store, CLIENT, true);
        let (kck2, kek2, _) = complete_keyed_handshake(&store, client2, true);
        let now = crate::now_ms();
        let gtk_key = StateKey::UserField {
            client: format!("gtk:{}", mac_str(BSSID)),
            field: "gtk".into(),
        };
        let old = store.get(&gtk_key, now).unwrap();
        assert_eq!(old["key_index"], 0);
        let old_gtk = old["gtk"].as_str().unwrap().to_string();
        let rotated_at = old["rotated_at_ms"].as_u64().expect("M3 records GTK creation time");
        let due = rotated_at.saturating_add(GROUP_KEY_REKEY_INTERVAL_MS);
        let _ = crate::dataplane::take_test_raw_frames();

        // A valid client request within the interval is queued, not dropped
        // and not allowed to fan out immediately.
        let req = group_request_frame(&kck1, CLIENT, BSSID, 1);
        let r = handle_eapol(&store, "ap2", &CLIENT, &BSSID, &req, Some("phy0-ap0")).unwrap();
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["detail"], "group key rekey queued for next interval", "{r}");
        assert!(crate::dataplane::take_test_raw_frames().is_empty());
        let unchanged = store.get(&gtk_key, now).unwrap();
        assert_eq!(unchanged["gtk"], old_gtk);
        assert_eq!(unchanged["key_index"], 0);

        // Not due before the 600 s interval.
        group_key_rotation_tick(&store, due.saturating_sub(1));
        assert!(crate::dataplane::take_test_raw_frames().is_empty());
        assert_eq!(store.get(&gtk_key, now).unwrap()["key_index"], 0);

        // At the interval: rotate GTK and initiate a 4-way handshake with the
        // requesting STA; the group handshake waits for its M4.
        group_key_rotation_tick(&store, due);
        let cycle_frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(cycle_frames.len(), 1, "only requester M1 before M4");
        let m1 = EapolKey::parse(&cycle_frames[0][32..]).unwrap();
        assert_ne!(m1.key_info & EAPOL_KEY_INFO_PAIRWISE, 0);
        assert_ne!(m1.key_info & EAPOL_KEY_INFO_ACK, 0);
        assert_eq!(m1.key_info & EAPOL_KEY_INFO_MIC, 0);
        let new = store.get(&gtk_key, due).unwrap();
        assert_eq!(new["key_index"], 1);
        assert_ne!(new["gtk"], old_gtk, "GTK rotated");
        let new_gtk: [u8; 16] = crate::dp_protocol::hex_decode(new["gtk"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let new_igtk: [u8; 16] = crate::dp_protocol::hex_decode(new["igtk"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let new_ipn: [u8; 6] = crate::dp_protocol::hex_decode(new["ipn"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();

        // A second timer tick while the cycle is awaiting M4 does not rotate
        // again or emit another fanout.
        group_key_rotation_tick(&store, due.saturating_add(GROUP_KEY_REKEY_INTERVAL_MS));
        assert!(crate::dataplane::take_test_raw_frames().is_empty());
        assert_eq!(store.get(&gtk_key, due).unwrap()["key_index"], 1);

        // Completing M4 with the requester triggers Group M1 to all STAs.
        let t0 = crate::now_ms();
        let (kck1_new, kek1_new, _, m3_frames, group_frames) =
            finish_keyed_handshake_from_m1(&store, CLIENT, &cycle_frames[0], true);
        assert_eq!(m3_frames.len(), 1, "M3 for requester");
        assert_eq!(group_frames.len(), 2, "group M1 delivered to both authorized STAs");
        let mut seen = [false; 2];
        for frame in &group_frames {
            let client = if frame[4..10] == CLIENT {
                seen[0] = true;
                CLIENT
            } else if frame[4..10] == client2 {
                seen[1] = true;
                client2
            } else {
                panic!("unexpected group M1 destination");
            };
            let (kck, kek) = if client == CLIENT {
                (&kck1_new, &kek1_new)
            } else {
                (&kck2, &kek2)
            };
            let ek = EapolKey::parse(&frame[32..]).unwrap();
            assert_eq!(ek.key_info & EAPOL_KEY_INFO_PAIRWISE, 0, "group key type");
            assert_ne!(ek.key_info & EAPOL_KEY_INFO_ACK, 0);
            assert_ne!(ek.key_info & EAPOL_KEY_INFO_MIC, 0);
            assert_ne!(ek.key_info & EAPOL_KEY_INFO_SECURE, 0);
            assert_ne!(ek.key_info & EAPOL_KEY_INFO_ENCR_KEY_DATA, 0);
            assert_eq!(ek.key_info & 7, 2);
            assert!(ek.nonce.iter().all(|&b| b == 0), "group M1 nonce is zero");
            assert!(verify_mic_kind(kck, &ek.frame_mic_zeroed, &ek.mic, "hmac-sha1"));
            let plain = aes_key_unwrap(kek, eapol_key_data(&frame[32..]).unwrap()).unwrap();
            let (gtk, kid) = parse_gtk_kde(&plain).unwrap();
            assert_eq!(gtk, new_gtk);
            assert_eq!(kid, 1);
            let igtk_kde = igtk_kde(&new_igtk, 0, &new_ipn);
            assert!(
                plain.windows(igtk_kde.len()).any(|w| w == igtk_kde),
                "PMF-negotiated STA gets the new IGTK KDE"
            );
        }
        assert!(seen[0] && seen[1], "both STAs received group M1");

        let (rc1, deadline, attempts) = group_key_retx_snapshot(&store, CLIENT).unwrap();
        assert_eq!(attempts, 1);
        assert!(deadline >= t0.saturating_add(GROUP_KEY_TIMEOUT_FIRST_MS));
        assert!(deadline <= crate::now_ms().saturating_add(GROUP_KEY_TIMEOUT_FIRST_MS));

        // Wrong replay counter and wrong MIC leave the pending rekey intact.
        let bad_rc = group_m2_frame(&kck1_new, CLIENT, BSSID, rc1 + 1);
        let r = handle_eapol(&store, "ap2", &CLIENT, &BSSID, &bad_rc, Some("phy0-ap0")).unwrap();
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["detail"], "group m2 replay counter mismatch", "{r}");
        assert!(group_key_retx_snapshot(&store, CLIENT).is_some());
        let mut bad_mic = group_m2_frame(&kck1_new, CLIENT, BSSID, rc1);
        bad_mic[81] ^= 1;
        let r = handle_eapol(&store, "ap2", &CLIENT, &BSSID, &bad_mic, Some("phy0-ap0")).unwrap();
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["detail"], "group m2 mic mismatch", "{r}");
        assert!(group_key_retx_snapshot(&store, CLIENT).is_some());

        let m2 = group_m2_frame(&kck1_new, CLIENT, BSSID, rc1);
        let r = handle_eapol(&store, "ap2", &CLIENT, &BSSID, &m2, Some("phy0-ap0")).unwrap();
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["detail"], "group key handshake completed", "{r}");
        assert!(group_key_retx_snapshot(&store, CLIENT).is_none());
        assert!(group_key_retx_snapshot(&store, client2).is_some());
    }

    #[test]
    fn group_key_retransmits_with_fresh_replay_counter_and_times_out() {
        let store = keyed_group_store("group-key-test-b");
        let client = [0x02u8, 0, 0, 0, 0, 0x22];
        let (kck, kek, _) = complete_keyed_handshake(&store, client, false);
        let now = crate::now_ms();
        let gtk_key = StateKey::UserField {
            client: format!("gtk:{}", mac_str(BSSID)),
            field: "gtk".into(),
        };
        let initial = store.get(&gtk_key, now).unwrap();
        assert_eq!(initial["key_index"], 0);
        let due = initial["rotated_at_ms"].as_u64().unwrap()
            .saturating_add(GROUP_KEY_REKEY_INTERVAL_MS);

        // Periodic rotation with no pending requester rotates and fans out
        // Group M1 directly to all authorized STAs.
        group_key_rotation_tick(&store, due);
        let frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(frames.len(), 1);
        let first = EapolKey::parse(&frames[0][32..]).unwrap();
        let first_rc = u64::from_be_bytes(first.replay);
        let plain = aes_key_unwrap(&kek, eapol_key_data(&frames[0][32..]).unwrap()).unwrap();
        assert_eq!(
            plain.len(),
            gtk_kde(&[0u8; 16], 0, false).len(),
            "no IGTK KDE when PMF was not negotiated"
        );
        assert!(parse_gtk_kde(&plain).is_some());
        let (snap_rc, deadline, attempts) = group_key_retx_snapshot(&store, client).unwrap();
        assert_eq!(snap_rc, first_rc);
        assert_eq!(attempts, 1);

        four_way_retransmit_tick_client(&store, deadline.saturating_sub(1), client);
        assert!(crate::dataplane::take_test_raw_frames().is_empty());
        four_way_retransmit_tick_client(&store, deadline, client);
        let resend = crate::dataplane::take_test_raw_frames();
        assert_eq!(resend.len(), 1);
        let second = EapolKey::parse(&resend[0][32..]).unwrap();
        let second_rc = u64::from_be_bytes(second.replay);
        assert_eq!(second_rc, first_rc + 1, "group M1 retry advances replay counter");
        assert_ne!(resend[0], frames[0], "retry is not a byte-identical M1");
        assert!(verify_mic_kind(&kck, &second.frame_mic_zeroed, &second.mic, "hmac-sha1"));
        let (snap_rc2, deadline2, attempts2) = group_key_retx_snapshot(&store, client).unwrap();
        assert_eq!(snap_rc2, second_rc);
        assert_eq!(attempts2, 2);
        assert!(deadline2 >= deadline.saturating_add(GROUP_KEY_TIMEOUT_SUBSEQUENT_MS));

        let mut last_rc = second_rc;
        let mut deadline = deadline2;
        while let Some((_, d, a)) = group_key_retx_snapshot(&store, client) {
            if a >= GROUP_KEY_MAX_ATTEMPTS {
                deadline = d;
                break;
            }
            four_way_retransmit_tick_client(&store, d, client);
            let retransmitted = crate::dataplane::take_test_raw_frames();
            assert_eq!(retransmitted.len(), 1);
            let ek = EapolKey::parse(&retransmitted[0][32..]).unwrap();
            let rc = u64::from_be_bytes(ek.replay);
            assert_eq!(rc, last_rc + 1);
            assert!(verify_mic_kind(&kck, &ek.frame_mic_zeroed, &ek.mic, "hmac-sha1"));
            last_rc = rc;
        }
        four_way_retransmit_tick_client(&store, deadline, client);
        assert!(group_key_retx_snapshot(&store, client).is_none());
        let tk = store
            .get(
                &StateKey::UserField { client: mac_str(client), field: "tk".into() },
                now,
            )
            .unwrap();
        assert_eq!(tk["kck_verified"], false, "group key timeout kicks the STA");
    }

    fn pairwise_request_frame(
        kck: &[u8; 16],
        client: [u8; 6],
        bssid: [u8; 6],
        replay: u64,
    ) -> Vec<u8> {
        let mut eth = build_eapol_key(
            2 | EAPOL_KEY_INFO_PAIRWISE
                | EAPOL_KEY_INFO_SECURE
                | EAPOL_KEY_INFO_MIC
                | EAPOL_KEY_INFO_REQUEST,
            0,
            replay,
            &[0u8; 32],
            &[],
            None,
            bssid,
            client,
        );
        let mic = sign_mic_kind(kck, &eth[14..], "hmac-sha1");
        eth[14 + 81..14 + 97].copy_from_slice(&mic);
        eth[14..].to_vec()
    }

    #[test]
    fn pairwise_rekey_request_verifies_mic_and_starts_new_m1() {
        let store = keyed_group_store("ptk-rekey-test");
        let client = [0x02u8, 0, 0, 0, 0, 0x33];
        let (kck, _, m3_rc) = complete_keyed_handshake(&store, client, false);
        let now = crate::now_ms();
        let tk_key = StateKey::UserField { client: mac_str(client), field: "tk".into() };
        let old_tk = store.get(&tk_key, now).unwrap()["tk"].as_str().unwrap().to_string();

        let mut bad = pairwise_request_frame(&kck, client, BSSID, 1);
        bad[81] ^= 1;
        let r = handle_eapol(&store, "ap2", &client, &BSSID, &bad, Some("phy0-ap0")).unwrap();
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["detail"], "ptk request mic mismatch", "{r}");
        assert!(crate::dataplane::take_test_raw_frames().is_empty());
        assert_eq!(store.get(&tk_key, now).unwrap()["tk"], old_tk);

        let req = pairwise_request_frame(&kck, client, BSSID, 2);
        let r = handle_eapol(&store, "ap2", &client, &BSSID, &req, Some("phy0-ap0")).unwrap();
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["detail"], "ptk rekey initiated", "{r}");
        let frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(frames.len(), 1, "new M1 injected");
        let m1 = EapolKey::parse(&frames[0][32..]).unwrap();
        assert_ne!(m1.key_info & EAPOL_KEY_INFO_PAIRWISE, 0);
        assert_ne!(m1.key_info & EAPOL_KEY_INFO_ACK, 0);
        assert_eq!(m1.key_info & EAPOL_KEY_INFO_MIC, 0);
        assert!(m1.nonce.iter().any(|&b| b != 0));
        assert!(u64::from_be_bytes(m1.replay) > m3_rc);
        let (pending, _, attempts) = four_way_retx_snapshot(&store, client).expect("M1 scheduled");
        assert_eq!(pending, frames[0]);
        assert_eq!(attempts, 1);
        let tk = store.get(&tk_key, now).unwrap();
        assert_eq!(tk["kck_verified"], false, "old PTKSA invalidated for rekey");
    }
}

#[cfg(test)]
mod socket_lifecycle_tests {
    // Verify the mock answers a CONNECTED-socket sender (as the relay now is).
    #[test]
    fn mock_answers_connected_sender() {
        let secret = b"testing123".to_vec();
        let mock = crate::ptk::eap_relay_tests::spawn_mock_radius(&secret);
        use std::net::UdpSocket;
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(mock.auth_addr).unwrap();
        // minimal valid-ish request: id 0, code 1
        let mut pkt = vec![1u8, 0, 0, 20];
        pkt.extend_from_slice(&[0u8; 16]); // authenticator
        pkt.extend_from_slice(&[1, 6, b'p', b'r', b'o', b'b']); // User-Name
        sock.send(&pkt).unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let mut buf = vec![0u8; 4096];
        match sock.recv(&mut buf) {
            Ok(n) => println!("CONNECTED MOCK RESPONDED: {} bytes code {}", n, buf[0]),
            Err(e) => println!("CONNECTED MOCK SILENT: {e}"),
        }
        let log = mock.auth_log.lock().unwrap();
        println!("MOCK LOG entries: {}", log.len());
    }
}

#[cfg(test)]
mod socket_lifecycle_tests2 {
    // Relay-path integration: submit through handle_eap_response and watch both sides.
    #[tokio::test]
    async fn relay_exchange_with_mock() {
        let _g = crate::eap_relay::TEST_LOCK.lock().await;
        let secret = b"testing123".to_vec();
        let mock = crate::ptk::eap_relay_tests::spawn_mock_radius(&secret);
        let cfg = crate::eap_relay::EapRelayConfig {
            upstream: mock.auth_addr,
            acct_upstream: mock.acct_addr,
            secret: std::sync::Arc::new(secret.clone()),
            nas_identifier: "wavetail-test".into(),
            timeout: std::time::Duration::from_millis(1500),
        };
        crate::eap_relay::init(cfg);
        let store = crate::StateStore::new("relay-mock");
        let client = [0x02u8, 0, 0, 0, 0, 7];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let eap = vec![2u8, 1, 0, 17, 1];
        let out = crate::eap_relay::submit(&store, "ap1", "phy0", client, bssid, eap.clone()).await;
        println!("RELAY OUT: {} frames", out.len());
        {
            let log = mock.auth_log.lock().unwrap();
            println!("MOCK LOG: {} requests", log.len());
            for p in log.iter() {
                println!("  req code {} id {}", p[0], p[1]);
            }
        } // guard dropped here: re-locking below from the same thread deadlocks
        // What would the relay's build_access_request produce, and does the mock parse it?
        let p = crate::eap_relay::test_access_request(
            &client, &bssid, "s", "wavetail-test", &eap, None, &secret, 5,
        );
        let encoded = p.encode();
        println!("relay req: len {} id {} code {}", encoded.len(), encoded[1], encoded[0]);
        match crate::radius::Packet::parse(&encoded) {
            Ok(pkt) => println!("parses OK: code {} id {} attrs {}", pkt.code, pkt.id, pkt.attrs.len()),
            Err(e) => println!("PARSE FAIL: {e}"),
        }
        // Raw-send the same bytes from a throwaway socket: does the mock answer?
        use std::net::UdpSocket;
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.connect(mock.auth_addr).unwrap();
        s.send(&encoded).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let mut buf = vec![0u8; 4096];
        match s.recv(&mut buf) {
            Ok(n) => println!("MOCK ANSWERED: {} bytes code {}", n, buf[0]),
            Err(e) => println!("MOCK STILL SILENT: {e}"),
        }
        println!("MOCK LOG now: {}", mock.auth_log.lock().unwrap().len());
    }
}

#[cfg(test)]
mod ft_controller_tests {
    use super::*;
    use crate::{StateKey, StateStore};

    const AP: &str = "ap1";
    const IFACE: &str = "w2v5";
    const SSID: &str = "ft-ssid";
    const CLIENT: [u8; 6] = [0x02, 0, 0, 0, 0, 0x51];
    const BSSID: [u8; 6] = [0x02, 0, 0, 0, 0, 0x52];

    fn hex(b: &[u8]) -> String {
        crate::dp_protocol::hex_encode(b)
    }

    fn setup(enc: &str, keyed: bool, ft: bool, key: &str) -> StateStore {
        let s = StateStore::new("ft-ctrl-test");
        s.set_local(
            StateKey::UserField { client: format!("ap:{AP}"), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0",
                "ifname": IFACE,
                "ssid": SSID,
                "encryption": enc,
                "key": key,
                "ft": ft,
                "okc": ft,
                "controller_handshake": keyed,
            }),
            None,
        );
        if keyed {
            s.set_local(
                StateKey::UserField { client: format!("ap:{AP}"), field: "keyed_bss".into() },
                serde_json::json!({ IFACE: mac_str(&BSSID) }),
                None,
            );
        }
        s
    }

    fn rsn_ft_ie(akm: u8, pmkid: &[u8; 16]) -> Vec<u8> {
        let mut p = vec![0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00];
        p.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, akm]);
        p.extend_from_slice(&[0x0c, 0x00, 0x01, 0x00]);
        p.extend_from_slice(pmkid);
        let mut ie = vec![0x30, p.len() as u8];
        ie.extend_from_slice(&p);
        ie
    }

    fn build_m2(ver: u8, rc: u64, snonce: &[u8; 32], kd: &[u8], kck: &[u8; 16]) -> Vec<u8> {
        let mut eth = build_eapol_key(
            0x0008 | 0x0100 | u16::from(ver),
            16,
            rc,
            snonce,
            kd,
            None,
            BSSID,
            CLIENT,
        );
        let eapol = &mut eth[14..];
        let mic = if ver == 3 || ver == 0 {
            aes_cmac(kck, eapol)
        } else {
            eapol_mic(kck, eapol)
        };
        eapol[81..97].copy_from_slice(&mic);
        eth[14..].to_vec()
    }

    fn expected_ptk(
        xxkey: &[u8],
        keyed: bool,
        r0kh_override: Option<&str>,
        anonce: &[u8; 32],
        snonce: &[u8; 32],
    ) -> ([u8; 16], [u8; 16], [u8; 16], [u8; 16]) {
        let md = crate::ft::mobility_domain(SSID);
        let r0kh = r0kh_override.map_or_else(
            || {
                if keyed {
                    crate::ft::controller_handshake_r0kh_id(SSID)
                } else {
                    crate::ft::r0kh_id(AP, IFACE)
                }
            },
            std::string::ToString::to_string,
        );
        let (r0, r0n) =
            crate::ft_keys::derive_pmk_r0(xxkey, SSID, &md, r0kh.as_bytes(), &CLIENT).unwrap();
        let (r1, r1n) = crate::ft_keys::derive_pmk_r1(&r0, &r0n, &BSSID, &CLIENT);
        let ptk = crate::ft_keys::derive_ft_ptk(&r1, snonce, anonce, &BSSID, &CLIENT);
        (
            ptk[0..16].try_into().unwrap(),
            ptk[16..32].try_into().unwrap(),
            ptk[32..48].try_into().unwrap(),
            r1n,
        )
    }

    fn verify_ft_m2(
        enc: &str,
        keyed: bool,
        ft_akm: u8,
        xxkey: &[u8],
        ver: u8,
        r0kh_override: Option<&str>,
    ) {
        let key = "ft-passphrase-123";
        let s = setup(enc, keyed, true, key);
        let now = crate::now_ms();
        let pmk = if ft_akm == crate::ft_keys::AKM_FT_PSK {
            pmk_from_psk(key, SSID)
        } else {
            [0x44u8; 32]
        };
        if ft_akm == crate::ft_keys::AKM_FT_8021X {
            let mut msk = Vec::new();
            msk.extend_from_slice(&pmk);
            msk.extend_from_slice(xxkey);
            s.set_local(
                StateKey::Pmk { client: mac_str(&CLIENT), pmkid: SSID.into() },
                serde_json::json!({"pmk": hex(&pmk), "msk": hex(&msk)}),
                None,
            );
        } else if ft_akm == crate::ft_keys::AKM_FT_SAE {
            s.set_local(
                StateKey::Pmk { client: mac_str(&CLIENT), pmkid: SSID.into() },
                serde_json::json!({"pmk": hex(xxkey), "msk": ""}),
                None,
            );
        }
        s.set_local(
            StateKey::UserField { client: mac_str(&CLIENT), field: "assoc_ft".into() },
            serde_json::json!(true),
            None,
        );
        let m1_raw = if keyed {
            handle_assoc_keyed(&s, AP, &CLIENT, IFACE, now).expect("M1")
        } else {
            // Non-keyed hostapd owns M1; seed the recorded M1 state.
            let anonce = [0x11u8; 32];
            s.set_local(
                StateKey::UserField { client: format!("eapol:{}", mac_str(&CLIENT)), field: "m1".into() },
                serde_json::json!({
                    "bssid": mac_str(&BSSID),
                    "anonce": hex(&anonce),
                    "client": mac_str(&CLIENT),
                    "rc": 1u64,
                    "at_ms": now,
                }),
                None,
            );
            eapol_eth_to_80211(&build_eapol_m1(&CLIENT, &BSSID, &anonce, 1, ver))
        };
        let m1 = &m1_raw[32..];
        let ek = EapolKey::parse(m1).unwrap();
        assert_eq!((ek.key_info & 7) as u8, ver, "descriptor version");
        assert_eq!(eapol_key_data(m1).unwrap().len(), 0, "FT M1 has no OKC PMKID");
        let anonce = ek.nonce;
        let rc = u64::from_be_bytes(ek.replay);
        let snonce = [0x22u8; 32];
        let (kck, _kek, tk, r1n) =
            expected_ptk(xxkey, keyed, r0kh_override, &anonce, &snonce);
        let kd = rsn_ft_ie(ft_akm, &r1n);
        let m2 = build_m2(ver, rc, &snonce, &kd, &kck);
        let r = handle_eapol(&s, AP, &CLIENT, &BSSID, &m2, Some(IFACE)).unwrap();
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["detail"], "ptk derived and tk stored", "{r}");
        if keyed {
            assert!(r.get("authorize").is_none(), "authorize deferred to M4: {r}");
            let m3_rc = s
                .get(
                    &StateKey::UserField {
                        client: format!("eapol:{}", mac_str(&CLIENT)),
                        field: "tx_replay".into(),
                    },
                    now,
                )
                .and_then(|v| v.as_u64())
                .unwrap();
            let m4 = test_build_m4(ver, m3_rc, &kck, BSSID, CLIENT, false);
            let r4 = handle_eapol(&s, AP, &CLIENT, &BSSID, &m4, Some(IFACE)).unwrap();
            assert_eq!(r4["detail"], "m4 verified and port authorized", "{r4}");
            assert_eq!(r4["authorize"][0]["method"], "11r", "{r4}");
        } else {
            assert_eq!(r["authorize"][0]["method"], "11r", "{r}");
        }
        assert_eq!(
            s.get(
                &StateKey::UserField { client: mac_str(&CLIENT), field: "auth_method".into() },
                now,
            )
            .and_then(|v| v.as_str().map(String::from)),
            Some("11r".to_string())
        );
        let got = crate::splitmac::lookup_tk(&s, &mac_str(&CLIENT), now).expect("TK");
        assert_eq!(got.tk, tk);
        assert_eq!(got.aa, BSSID);
        if keyed {
            assert_eq!(got.suite, "ccmp");
        }
    }

    #[test]
    fn keyed_ft_psk_initial_m1_m2_m3_derives_target_tk() {
        let key = "ft-passphrase-123";
        let xxkey = pmk_from_psk(key, SSID);
        verify_ft_m2("psk2", true, crate::ft_keys::AKM_FT_PSK, &xxkey, 3, None);
    }

    #[test]
    fn keyed_ft_eap_uses_msk_xxkey_and_cmac() {
        let xxkey = [0x77u8; 32];
        verify_ft_m2("wpa2", true, crate::ft_keys::AKM_FT_8021X, &xxkey, 3, None);
    }

    #[test]
    fn keyed_ft_sae_uses_akm_defined_cmac_and_gcmp() {
        let pmk = [0x55u8; 32];
        verify_ft_m2("sae", true, crate::ft_keys::AKM_FT_SAE, &pmk, 0, None);
    }

    #[test]
    fn non_keyed_ft_uses_unique_r0kh_id_not_keyed_shared_id() {
        let xxkey = [0x77u8; 32];
        verify_ft_m2("wpa2", false, crate::ft_keys::AKM_FT_8021X, &xxkey, 3, None);
        // Prove the unique per-BSS R0KH-ID changes the derived TK.
        let shared = expected_ptk(&xxkey, true, None, &[0x11; 32], &[0x22; 32]);
        let unique = expected_ptk(&xxkey, false, None, &[0x11; 32], &[0x22; 32]);
        assert_ne!(shared.2, unique.2);
    }

    #[test]
    fn ft_m2_with_wrong_pmkr1name_is_rejected() {
        let key = "ft-passphrase-123";
        let xxkey = pmk_from_psk(key, SSID);
        let s = setup("psk2", true, true, key);
        let now = crate::now_ms();
        s.set_local(
            StateKey::UserField { client: mac_str(&CLIENT), field: "assoc_ft".into() },
            serde_json::json!(true),
            None,
        );
        let m1_raw = handle_assoc_keyed(&s, AP, &CLIENT, IFACE, now).unwrap();
        let ek = EapolKey::parse(&m1_raw[32..]).unwrap();
        let anonce = ek.nonce;
        let rc = u64::from_be_bytes(ek.replay);
        let snonce = [0x22u8; 32];
        let (kck, _kek, _tk, _r1n) =
            expected_ptk(&xxkey, true, None, &anonce, &snonce);
        let bad = [0xabu8; 16];
        let kd = rsn_ft_ie(crate::ft_keys::AKM_FT_PSK, &bad);
        let m2 = build_m2(3, rc, &snonce, &kd, &kck);
        let r = handle_eapol(&s, AP, &CLIENT, &BSSID, &m2, Some(IFACE)).unwrap();
        assert_eq!(r["ok"], false);
        assert_eq!(r["detail"], "ft pmkr1name mismatch");
    }

    #[test]
    fn keyed_ft_m3_contains_ft_ies_and_pmkid() {
        let pmkid = [0x99u8; 16];
        let rsn = keyed_rsn_ie_for("wpa2", true, Some(&pmkid));
        let info = crate::ft_keys::parse_rsn_ie(&rsn).unwrap();
        assert_eq!(info.akms, vec![1, 3]);
        assert_eq!(info.pmkids, vec![pmkid]);
        let rsn_sae = keyed_rsn_ie_for("sae", true, Some(&pmkid));
        let info = crate::ft_keys::parse_rsn_ie(&rsn_sae).unwrap();
        assert_eq!(info.akms, vec![8, 9]);
        assert_eq!(info.pmkids, vec![pmkid]);
        // FTIE/MDIE/TIE layout matches hostapd.
        let md = [0x12, 0x34];
        assert_eq!(crate::ft_keys::mdie(&md), vec![54, 3, 0x12, 0x34, 0]);
        let r1 = [2u8, 0, 0, 0, 0, 2];
        let ftie = crate::ft_keys::ftie(b"wavetail-123", &r1, None, None);
        assert_eq!(ftie[0], 55);
        assert_eq!(ftie[2..4], [0, 0]); // MIC control
        assert_eq!(&ftie[84..90], &[1, 6, 2, 0, 0, 0]);
        assert_eq!(&ftie[92..95], &[3, 12, b'w']);
        let tie = crate::ft_keys::tie(1, 20_000);
        assert_eq!(tie, vec![56, 5, 1, 0x20, 0x4e, 0, 0]);
        let key_lifetime = crate::ft_keys::tie(2, crate::FT_KEY_LIFETIME_S);
        assert_eq!(key_lifetime[..3], [56, 5, 2]);
        assert_eq!(&key_lifetime[3..7], &crate::FT_KEY_LIFETIME_S.to_le_bytes());
    }

    #[test]
    fn keyed_non_ft_m3_on_ft_profile_matches_beacon_rsn_ie() {
        // Beacon advertises PSK + FT-PSK when profile.ft is enabled; a
        // non-FT association's M3 must carry the same RSN IE (no PMKR1Name).
        let rsn = keyed_m3_rsn_ie("psk2", true, None);
        let info = crate::ft_keys::parse_rsn_ie(&rsn).unwrap();
        assert_eq!(info.akms, vec![2, 4]);
        assert!(info.pmkids.is_empty());
        // Without FT in the profile, M3 keeps the base AKM only.
        let no_ft = keyed_m3_rsn_ie("psk2", false, None);
        assert_eq!(crate::ft_keys::parse_rsn_ie(&no_ft).unwrap().akms, vec![2]);
        // FT association inserts PMKR1Name as PMKID in the same RSN IE.
        let pmkr1 = [0x55u8; 16];
        let ft = keyed_m3_rsn_ie("psk2", true, Some(&pmkr1));
        let info = crate::ft_keys::parse_rsn_ie(&ft).unwrap();
        assert_eq!(info.akms, vec![2, 4]);
        assert_eq!(info.pmkids, vec![pmkr1]);
    }

    #[test]
    fn keyed_enhanced_open_uses_owe_akm_and_hmac_sha256() {
        let rsn = keyed_rsn_ie_for("enhanced-open", false, None);
        let info = crate::ft_keys::parse_rsn_ie(&rsn).unwrap();
        assert_eq!(info.akms, vec![18], "OWE AKM selector");
        assert_eq!(rsn[2..8], [0x01, 0x00, 0x00, 0x0f, 0xac, 0x04]);
        // pairwise count 2: CCMP + GCMP; RSN caps MFPC|MFPR.
        assert_eq!(&rsn[8..10], &[0x02, 0x00]);
        assert_eq!(&rsn[rsn.len() - 2..], &[0xcc, 0x00]);
        // Open BSS has no RSN IE and no keyed 4-way handshake.
        assert!(keyed_rsn_ie_for("open", false, None).is_empty());

        let s = setup("enhanced-open", true, false, "");
        let now = crate::now_ms();
        assert!(handle_assoc_keyed(&s, AP, &CLIENT, IFACE, now).is_none(),
                "OWE waits for hostapd's PMK report");
        let pmk = [0x66u8; 32];
        s.set_local(
            StateKey::Pmk { client: mac_str(&CLIENT), pmkid: SSID.into() },
            serde_json::json!({"pmk": hex(&pmk), "msk": ""}),
            None,
        );
        let m1_raw = handle_assoc_keyed(&s, AP, &CLIENT, IFACE, now).expect("M1");
        let m1 = &m1_raw[32..];
        let ek = EapolKey::parse(m1).unwrap();
        assert_eq!((ek.key_info & 7) as u8, 0, "OWE descriptor version 0");
        assert!(eapol_key_data(m1).unwrap().is_empty(), "no OKC PMKID in OWE M1");

        let snonce = [0x22u8; 32];
        let ptk = derive_ptk_sha256(&pmk, &BSSID, &CLIENT, &ek.nonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let kek: [u8; 16] = ptk[16..32].try_into().unwrap();
        // Client OWE RSN IE: CCMP+GCMP, OWE AKM, MFPC|MFPR.
        let mut p = vec![
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, // version + group CCMP
            0x02, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x00, 0x0f, 0xac, 0x08,
            0x01, 0x00, 0x00, 0x0f, 0xac, 18, // OWE
            0xcc, 0x00,
        ];
        let mut rsn = vec![0x30, p.len() as u8];
        rsn.append(&mut p);
        let mut eth = build_eapol_key(
            0x0008 | 0x0100,
            16,
            u64::from_be_bytes(ek.replay),
            &snonce,
            &rsn,
            None,
            BSSID,
            CLIENT,
        );
        let eapol = &mut eth[14..];
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &kck);
        let tag = ring::hmac::sign(&key, eapol);
        eapol[81..97].copy_from_slice(&tag.as_ref()[..16]);
        let m2 = eth[14..].to_vec();
        let _ = crate::dataplane::take_test_raw_frames();
        let r = handle_eapol(&s, AP, &CLIENT, &BSSID, &m2, Some(IFACE)).unwrap();
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["detail"], "ptk derived and tk stored", "{r}");
        assert!(r.get("authorize").is_none(), "authorize deferred to M4: {r}");

        let frames = crate::dataplane::take_test_raw_frames();
        assert_eq!(frames.len(), 1, "one OWE M3 injected");
        let m3 = &frames[0][32..];
        let ek3 = EapolKey::parse(m3).unwrap();
        assert_eq!((ek3.key_info & 7) as u8, 0, "OWE M3 descriptor version 0");
        let tag3 = ring::hmac::sign(&key, &ek3.frame_mic_zeroed);
        assert_eq!(&ek3.mic, &tag3.as_ref()[..16], "OWE M3 uses HMAC-SHA256 MIC");
        let plain = aes_key_unwrap(&kek, eapol_key_data(m3).unwrap()).unwrap();
        let rsn_m3 = crate::ft_keys::find_ie(&plain, 48).unwrap();
        let info = crate::ft_keys::parse_rsn_ie(rsn_m3).unwrap();
        assert_eq!(info.akms, vec![18]);
        assert!(plain.windows(4).any(|w| w == [0x00, 0x0f, 0xac, 0x09]),
                "PMF requires an IGTK KDE in M3");
        let m3_rc = u64::from_be_bytes(ek3.replay);
        let m4 = test_build_m4(0, m3_rc, &kck, BSSID, CLIENT, true);
        let r4 = handle_eapol(&s, AP, &CLIENT, &BSSID, &m4, Some(IFACE)).unwrap();
        assert_eq!(r4["detail"], "m4 verified and port authorized", "{r4}");
        assert_eq!(r4["authorize"][0]["method"], "4wh", "{r4}");
        let got = crate::splitmac::lookup_tk(&s, &mac_str(&CLIENT), now).expect("TK");
        assert_eq!(got.tk, ptk[32..48]);

        // Wrong OWE MIC must be rejected.
        let s2 = setup("enhanced-open", true, false, "");
        s2.set_local(
            StateKey::Pmk { client: mac_str(&CLIENT), pmkid: SSID.into() },
            serde_json::json!({"pmk": hex(&pmk)}),
            None,
        );
        let _ = handle_assoc_keyed(&s2, AP, &CLIENT, IFACE, now).unwrap();
        let mut bad = m2.clone();
        bad[81..97].fill(0x5a);
        let r = handle_eapol(&s2, AP, &CLIENT, &BSSID, &bad, Some(IFACE)).unwrap();
        assert_eq!(r["ok"], false, "{r}");
        assert!(crate::splitmac::lookup_tk(&s2, &mac_str(&CLIENT), now).is_none());
    }

    #[test]
    fn open_profile_has_no_keyed_m1() {
        let s = setup("open", true, false, "");
        let now = crate::now_ms();
        assert!(handle_assoc_keyed(&s, AP, &CLIENT, IFACE, now).is_none());
    }

    #[test]
    fn keyed_okc_m1_advertises_target_pmkid_and_m2_verifies() {
        let s = setup("wpa2", true, false, "");
        let now = crate::now_ms();
        let pmk = [0x33u8; 32];
        s.set_local(
            StateKey::Pmk { client: mac_str(&CLIENT), pmkid: SSID.into() },
            serde_json::json!({"pmk": hex(&pmk), "msk": hex(&[pmk, [0x44u8; 32]].concat())}),
            None,
        );
        let m1_raw = handle_assoc_keyed(&s, AP, &CLIENT, IFACE, now).expect("M1");
        let m1 = &m1_raw[32..];
        let ek = EapolKey::parse(m1).unwrap();
        let kd = eapol_key_data(m1).unwrap();
        let want = crate::okc::derive_pmkid(
            &pmk,
            &BSSID,
            &CLIENT,
            crate::okc::akmp_for_encryption("wpa2"),
        );
        assert_eq!(&kd[..6], &[0xdd, 0x14, 0x00, 0x0f, 0xac, 0x04]);
        assert_eq!(&kd[6..22], &want);
        let snonce = [0x22u8; 32];
        let ptk = derive_ptk(&pmk, &BSSID, &CLIENT, &ek.nonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let rsn = vec![
            0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac,
            0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x01, 0x0c, 0x00,
        ];
        let m2 = build_m2(2, u64::from_be_bytes(ek.replay), &snonce, &rsn, &kck);
        let r = handle_eapol(&s, AP, &CLIENT, &BSSID, &m2, Some(IFACE)).unwrap();
        assert_eq!(r["detail"], "ptk derived and tk stored", "{r}");
        assert!(r.get("authorize").is_none(), "authorize deferred to M4: {r}");
        let m3_rc = s
            .get(
                &StateKey::UserField {
                    client: format!("eapol:{}", mac_str(&CLIENT)),
                    field: "tx_replay".into(),
                },
                now,
            )
            .and_then(|v| v.as_u64())
            .unwrap();
        let m4 = test_build_m4(2, m3_rc, &kck, BSSID, CLIENT, false);
        let r4 = handle_eapol(&s, AP, &CLIENT, &BSSID, &m4, Some(IFACE)).unwrap();
        assert_eq!(r4["detail"], "m4 verified and port authorized", "{r4}");
        assert_eq!(r4["authorize"][0]["method"], "okc", "{r4}");
        assert_eq!(
            s.get(
                &StateKey::UserField { client: mac_str(&CLIENT), field: "auth_method".into() },
                now,
            )
            .and_then(|v| v.as_str().map(String::from)),
            Some("okc".to_string())
        );
        let got = crate::splitmac::lookup_tk(&s, &mac_str(&CLIENT), now).unwrap();
        assert_eq!(got.tk, ptk[32..48]);
    }

    #[test]
    fn keyed_okc_keep_pmk_preserves_only_same_ssid_and_clears_tk() {
        let s = StateStore::new("okc-keep");
        let now = crate::now_ms();
        let c = mac_str(&CLIENT);
        store_tk(&s, &c, &mac_str(&BSSID), SSID, true, &[1u8; 16], &[2u8; 16], "ccmp");
        s.set_local(
            StateKey::Pmk { client: c.clone(), pmkid: SSID.into() },
            serde_json::json!({"pmk": hex(&[0x55u8; 32])}),
            None,
        );
        s.set_local(
            StateKey::Pmk { client: c.clone(), pmkid: "other-ssid".into() },
            serde_json::json!({"pmk": hex(&[0x66u8; 32])}),
            None,
        );
        invalidate_client_handshake_keep_pmk(&s, &c, Some(SSID));
        assert!(lookup_radius_pmk(&s, &c, SSID, now).is_some());
        assert!(s
            .get(&StateKey::Pmk { client: c.clone(), pmkid: "other-ssid".into() }, now)
            .and_then(|v| v.get("pmk").and_then(|p| p.as_str()).map(String::from))
            .unwrap_or_default()
            .is_empty());
        let tk = s.get(&StateKey::UserField { client: c.clone(), field: "tk".into() }, now).unwrap();
        assert_eq!(tk["kck_verified"], false);
    }
    #[test]
    fn mixed_keyed_m1_descriptor_version_follows_client_akm() {
        let s = setup("wpa3-mixed", true, false, "");
        let now = crate::now_ms();
        let pmk = [0x33u8; 32];
        s.set_local(
            StateKey::Pmk { client: mac_str(&CLIENT), pmkid: SSID.into() },
            serde_json::json!({"pmk": hex(&pmk), "msk": ""}),
            None,
        );
        s.set_local(
            StateKey::UserField { client: mac_str(&CLIENT), field: "assoc_akm".into() },
            serde_json::json!(crate::ft_keys::WPA_KEY_MGMT_IEEE8021X),
            None,
        );
        let m1 = handle_assoc_keyed(&s, AP, &CLIENT, IFACE, now).expect("M1");
        let ek = EapolKey::parse(&m1[32..]).unwrap();
        assert_eq!(ek.key_info & 7, 2, "WPA2-EAP client on mixed profile uses ver 2");
        // Force a fresh M1 by clearing the m1 tombstone timestamp.
        s.set_local(
            StateKey::UserField { client: format!("eapol:{}", mac_str(&CLIENT)), field: "m1".into() },
            serde_json::json!({"at_ms": 0}),
            None,
        );
        s.set_local(
            StateKey::UserField { client: mac_str(&CLIENT), field: "assoc_akm".into() },
            serde_json::json!(crate::ft_keys::WPA_KEY_MGMT_IEEE8021X_SHA256),
            None,
        );
        let m1 = handle_assoc_keyed(&s, AP, &CLIENT, IFACE, now + 1).expect("M1");
        let ek = EapolKey::parse(&m1[32..]).unwrap();
        assert_eq!(ek.key_info & 7, 3, "WPA3-EAP-SHA256 client uses ver 3");
        let rsn = keyed_rsn_ie_for("wpa3-mixed", false, None);
        let info = crate::ft_keys::parse_rsn_ie(&rsn).unwrap();
        assert_eq!(info.akms, vec![5, 1]);
        let rsn_ft = keyed_rsn_ie_for("wpa3-mixed", true, None);
        let info = crate::ft_keys::parse_rsn_ie(&rsn_ft).unwrap();
        assert_eq!(info.akms, vec![5, 3, 1]);
    }

}

#[cfg(test)]
mod private_psk_keyed_tests {
    use super::*;
    use crate::{StateKey, StateStore};

    const AP: &str = "ap1";
    const IFACE: &str = "phy0-ap0";
    const SSID: &str = "ppsk-ssid";
    const BSSID: [u8; 6] = [0x02, 0, 0, 0, 0, 0x22];

    fn rsn_ie() -> Vec<u8> {
        vec![
            0x30, 20, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
            0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02,
        ]
    }

    fn setup() -> StateStore {
        let s = StateStore::new("ppsk-keyed-test");
        s.set_local(
            StateKey::UserField { client: format!("ap:{AP}"), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0",
                "ifname": IFACE,
                "ssid": SSID,
                "encryption": "wpa2-psk",
                "key": "fallback-pass",
                "vlan": 105,
                "dynamic_vlan": true,
                "dynamic_vlans": [105, 106],
                "controller_handshake": true,
                "private_psks": [
                    {"name": "alice", "mac": "02:00:00:00:00:01", "key": "alice-pass",
                     "vlan": 105, "client_role": "iot"},
                    {"name": "named", "key": "named-pass", "vlan": 106}
                ],
            }),
            None,
        );
        s.set_local(
            StateKey::UserField { client: format!("ap:{AP}"), field: "keyed_bss".into() },
            serde_json::json!({ IFACE: mac_str(&BSSID) }),
            None,
        );
        s
    }

    fn trigger_m1(store: &StateStore, client: impl std::borrow::Borrow<[u8; 6]>) {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
        let _ = handle_assoc_keyed(store, AP, client, IFACE, crate::now_ms()).expect("M1");
    }

    fn m2_with_key(store: &StateStore, client: impl std::borrow::Borrow<[u8; 6]>, key: &str) -> Vec<u8> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
        let client_s = mac_str(client);
        let now = crate::now_ms();
        let anonce_hex = store
            .get(
                &StateKey::UserField { client: format!("eapol:{client_s}"), field: "m1".into() },
                now,
            )
            .and_then(|v| v.get("anonce").and_then(|a| a.as_str()).map(String::from))
            .expect("anonce");
        let mut anonce = [0u8; 32];
        for (i, ch) in anonce_hex.chars().collect::<Vec<_>>().chunks(2).enumerate() {
            let s: String = ch.iter().collect();
            anonce[i] = u8::from_str_radix(&s, 16).unwrap();
        }
        let pmk = pmk_from_psk(key, SSID);
        let snonce = [7u8; 32];
        let ptk = derive_ptk(&pmk, &BSSID, client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let m2 = build_eapol_key(
            0x0008 | 0x0100 | 2,
            16,
            1,
            &snonce,
            &rsn_ie(),
            Some(&kck),
            BSSID,
            client,
        );
        m2[14..].to_vec()
    }

    #[test]
    fn keyed_wpa2_psk_selects_mac_bound_unbound_and_fallback_keys() {
        let store = setup();
        let alice = [0x02, 0, 0, 0, 0, 1];
        trigger_m1(&store, alice);
        let m2 = m2_with_key(&store, alice, "alice-pass");
        let r = handle_eapol(&store, AP, &alice, &BSSID, &m2, Some(IFACE)).unwrap();
        assert_eq!(r["detail"], "ptk derived and tk stored", "{r}");
        let at = crate::now_ms();
        assert_eq!(
            store
                .get(&StateKey::UserField { client: mac_str(&alice), field: "psk_name".into() }, at)
                .and_then(|v| v.as_str().map(String::from)),
            Some("alice".into())
        );
        assert_eq!(crate::users::client_role_for(&store, &mac_str(&alice), at).as_deref(), Some("iot"));
        assert_eq!(crate::users::radius_vlan_for(&store, &mac_str(&alice), at), Some(105));

        // Unbound named PPSK works for any MAC and carries its own VLAN.
        let other = [0x02, 0, 0, 0, 0, 2];
        trigger_m1(&store, other);
        let m2 = m2_with_key(&store, other, "named-pass");
        let r = handle_eapol(&store, AP, &other, &BSSID, &m2, Some(IFACE)).unwrap();
        assert_eq!(r["detail"], "ptk derived and tk stored", "{r}");
        assert_eq!(
            store
                .get(&StateKey::UserField { client: mac_str(&other), field: "psk_name".into() }, at)
                .and_then(|v| v.as_str().map(String::from)),
            Some("named".into())
        );
        assert_eq!(crate::users::radius_vlan_for(&store, &mac_str(&other), at), Some(106));

        // Shared fallback key still works and leaves no PPSK name/role.
        let fallback = [0x02, 0, 0, 0, 0, 3];
        trigger_m1(&store, fallback);
        let m2 = m2_with_key(&store, fallback, "fallback-pass");
        let r = handle_eapol(&store, AP, &fallback, &BSSID, &m2, Some(IFACE)).unwrap();
        assert_eq!(r["detail"], "ptk derived and tk stored", "{r}");
        assert!(store
            .get(&StateKey::UserField { client: mac_str(&fallback), field: "psk_name".into() }, at).is_none_or(|v| v.is_null()));
        assert_eq!(crate::users::radius_vlan_for(&store, &mac_str(&fallback), at), None);
        assert_eq!(
            store.get(&StateKey::UserField { client: mac_str(&fallback), field: "vlan".into() }, at),
            Some(serde_json::json!(105))
        );
    }

    #[test]
    fn keyed_wpa2_psk_rejects_wrong_key() {
        let store = setup();
        let client = [0x02, 0, 0, 0, 0, 9];
        trigger_m1(&store, client);
        let m2 = m2_with_key(&store, client, "wrong-pass");
        let r = handle_eapol(&store, AP, &client, &BSSID, &m2, Some(IFACE)).unwrap();
        assert_eq!(r["detail"], "kck mic mismatch (wrong pmk or nonces)", "{r}");
        let failures = store
            .get(
                &StateKey::UserField { client: mac_str(&client), field: "auth_failures".into() },
                crate::now_ms(),
            )
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        assert!(failures >= 1);
    }
}

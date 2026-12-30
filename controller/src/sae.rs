//! Controller-side WPA3-SAE authentication (group 19 / P-256).
//!
//! In controller-handshake split-MAC mode the AP is untrusted: hostapd only relays
//! 802.11 Authentication frames, while the controller holds the SAE passwords,
//! derives the PWE/PMK and verifies Confirm. No SAE password or PMK is placed
//! on the AP.
//!
//! Protocol references: 802.11-2020 §12.4.5 (SAE protocol), §12.4.5.2
//! (PWE/secret generation), §12.4.4.2.3 (hash-to-curve/SSWU for P-256),
//! §12.4.5.3-§12.4.5.6 (Commit/Confirm construction and processing),
//! §9.3.3.11 (Authentication frame format), and §9.4.1.1/§9.4.1.2/§9.4.1.9
//! (Authentication Algorithm, Transaction Sequence, Status Code fields).

use crate::StateStore;
use num_bigint::BigUint;
use num_traits::{One, Zero};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

const SAE_GROUP_P256: u16 = 19;
const WLAN_STATUS_SUCCESS: u16 = 0;
const WLAN_STATUS_UNSPECIFIED_FAILURE: u16 = 1;
const WLAN_STATUS_CHALLENGE_FAILURE: u16 = 15;
const WLAN_STATUS_ANTI_CLOGGING_TOKEN_REQUIRED: u16 = 76;
const WLAN_STATUS_UNSUPPORTED_FINITE_CYCLIC_GROUP: u16 = 77;
const WLAN_STATUS_SAE_HASH_TO_ELEMENT: u16 = 126;
const WLAN_AUTH_SAE: u16 = 3;
const IEEE80211_EID_EXTENSION: u8 = 255;
const IEEE80211_EID_EXT_REJECTED_GROUPS: u8 = 92;
const IEEE80211_EID_EXT_ANTI_CLOGGING_TOKEN: u8 = 93;
const SAE_H2E_SALT_LEN: usize = 32;
const SAE_ANTI_CLOGGING_THRESHOLD: usize = 64;
const SAE_ANTI_CLOGGING_TOKEN_LEN: usize = 32;
const IEEE80211_AUTH_FRAME_LEN: usize = 30;
const IEEE80211_FC_TYPE_MASK: u16 = 0x000c;
const IEEE80211_FC_TYPE_AUTH: u16 = 11;
const IEEE80211_FC_SUBTYPE_SHIFT: u16 = 4;
const IEEE80211_FC_SUBTYPE_MASK: u16 = 0x000f;
const SAE_HUNT_MAX_ITER: u8 = 200;
const SAE_H2E_VAL_LEN: usize = 48;
const SAE_MAX_RAND_RETRIES: usize = 10;
const SAE_COMMIT_LEN: usize = 2 + 32 + 64;
const SAE_CONFIRM_LEN: usize = 2 + 32;
const P256_COORD_LEN: usize = 32;

fn p() -> &'static BigUint {
    static P: OnceLock<BigUint> = OnceLock::new();
    P.get_or_init(|| BigUint::parse_bytes(b"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16).unwrap())
}
fn n() -> &'static BigUint {
    static N: OnceLock<BigUint> = OnceLock::new();
    N.get_or_init(|| BigUint::parse_bytes(b"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16).unwrap())
}
fn a_coeff() -> &'static BigUint {
    static A: OnceLock<BigUint> = OnceLock::new();
    A.get_or_init(|| mod_sub(&BigUint::zero(), &BigUint::from(3u32), p()))
}
fn b_coeff() -> &'static BigUint {
    static B: OnceLock<BigUint> = OnceLock::new();
    B.get_or_init(|| BigUint::parse_bytes(b"5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16).unwrap())
}

fn mod_add(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    (a + b) % m
}
fn mod_sub(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    let bb = b % m;
    if a >= &bb {
        (a - &bb) % m
    } else {
        ((a + m) - &bb) % m
    }
}
fn mod_mul(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    (a * b) % m
}
fn mod_sq(a: &BigUint, m: &BigUint) -> BigUint {
    mod_mul(a, a, m)
}
fn mod_pow(base: &BigUint, exp: &BigUint, m: &BigUint) -> BigUint {
    base.modpow(exp, m)
}
fn mod_inv(a: &BigUint, m: &BigUint) -> BigUint {
    let exp = mod_sub(m, &BigUint::from(2u32), m);
    mod_pow(a, &exp, m)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Point {
    x: BigUint,
    y: BigUint,
}

fn point_neg(pt: &Point) -> Point {
    let p = p();
    let y = if pt.y.is_zero() {
        BigUint::zero()
    } else {
        mod_sub(p, &pt.y, p)
    };
    Point { x: pt.x.clone(), y }
}

fn point_add(p1: Option<&Point>, p2: Option<&Point>) -> Option<Point> {
    match (p1, p2) {
        (None, _) => p2.cloned(),
        (_, None) => p1.cloned(),
        (Some(a), Some(b)) => {
            let p = p();
            if a.x == b.x {
                if mod_add(&a.y, &b.y, p).is_zero() {
                    return None;
                }
                return point_double(a);
            }
            let lambda = mod_mul(
                &mod_sub(&b.y, &a.y, p),
                &mod_inv(&mod_sub(&b.x, &a.x, p), p),
                p,
            );
            let x3 = mod_sub(&mod_sub(&mod_sq(&lambda, p), &a.x, p), &b.x, p);
            let y3 = mod_sub(&mod_mul(&lambda, &mod_sub(&a.x, &x3, p), p), &a.y, p);
            Some(Point { x: x3, y: y3 })
        }
    }
}

fn point_double(pt: &Point) -> Option<Point> {
    if pt.y.is_zero() {
        return None;
    }
    let p = p();
    let a = a_coeff();
    let lambda = mod_mul(
        &mod_add(&mod_mul(&BigUint::from(3u32), &mod_sq(&pt.x, p), p), a, p),
        &mod_inv(&mod_mul(&BigUint::from(2u32), &pt.y, p), p),
        p,
    );
    let x3 = mod_sub(&mod_sq(&lambda, p), &mod_mul(&BigUint::from(2u32), &pt.x, p), p);
    let y3 = mod_sub(&mod_mul(&lambda, &mod_sub(&pt.x, &x3, p), p), &pt.y, p);
    Some(Point { x: x3, y: y3 })
}

struct Jac {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}
fn jac_inf() -> Jac {
    Jac { x: BigUint::one(), y: BigUint::one(), z: BigUint::zero() }
}
fn jac_double(r: &Jac) -> Jac {
    if r.z.is_zero() || r.y.is_zero() {
        return jac_inf();
    }
    let p = p();
    let z2 = mod_sq(&r.z, p);
    let s = mod_mul(&BigUint::from(4u32), &mod_mul(&r.x, &mod_sq(&r.y, p), p), p);
    let m = mod_mul(
        &BigUint::from(3u32),
        &mod_mul(&mod_sub(&r.x, &z2, p), &mod_add(&r.x, &z2, p), p),
        p,
    );
    let x3 = mod_sub(&mod_sq(&m, p), &mod_mul(&BigUint::from(2u32), &s, p), p);
    let y4 = mod_sq(&mod_sq(&r.y, p), p);
    let y3 = mod_sub(
        &mod_mul(&m, &mod_sub(&s, &x3, p), p),
        &mod_mul(&BigUint::from(8u32), &y4, p),
        p,
    );
    let z3 = mod_mul(&BigUint::from(2u32), &mod_mul(&r.y, &r.z, p), p);
    Jac { x: x3, y: y3, z: z3 }
}
fn jac_add_mixed(jac: &Jac, point: &Point) -> Jac {
    if jac.z.is_zero() {
        return Jac { x: point.x.clone(), y: point.y.clone(), z: BigUint::one() };
    }
    let modulus = p();
    let z1_2 = mod_sq(&jac.z, modulus);
    let u2 = mod_mul(&point.x, &z1_2, modulus);
    let z1_3 = mod_mul(&z1_2, &jac.z, modulus);
    let s2 = mod_mul(&point.y, &z1_3, modulus);
    let h_val = mod_sub(&u2, &jac.x, modulus);
    let rr = mod_sub(&s2, &jac.y, modulus);
    if h_val.is_zero() {
        if rr.is_zero() {
            return jac_double(jac);
        }
        return jac_inf();
    }
    let hh = mod_sq(&h_val, modulus);
    let hhh = mod_mul(&h_val, &hh, modulus);
    let v_val = mod_mul(&jac.x, &hh, modulus);
    let x3 = mod_sub(&mod_sub(&mod_sq(&rr, modulus), &hhh, modulus), &mod_mul(&BigUint::from(2u32), &v_val, modulus), modulus);
    let y3 = mod_sub(
        &mod_mul(&rr, &mod_sub(&v_val, &x3, modulus), modulus),
        &mod_mul(&jac.y, &hhh, modulus),
        modulus,
    );
    let z3 = mod_mul(&jac.z, &h_val, modulus);
    Jac { x: x3, y: y3, z: z3 }
}
fn jac_to_affine(r: &Jac) -> Option<Point> {
    if r.z.is_zero() {
        return None;
    }
    let p = p();
    let zi = mod_inv(&r.z, p);
    let zi2 = mod_sq(&zi, p);
    let zi3 = mod_mul(&zi2, &zi, p);
    Some(Point {
        x: mod_mul(&r.x, &zi2, p),
        y: mod_mul(&r.y, &zi3, p),
    })
}
fn point_mul(k: &BigUint, pt: &Point) -> Option<Point> {
    if k.is_zero() {
        return None;
    }
    let mut r = jac_inf();
    let bits = k.bits();
    for i in (0..bits).rev() {
        r = jac_double(&r);
        if k.bit(i) {
            r = jac_add_mixed(&r, pt);
        }
    }
    jac_to_affine(&r)
}

fn is_on_curve(pt: &Point) -> bool {
    let p = p();
    if &pt.x >= p || &pt.y >= p {
        return false;
    }
    let lhs = mod_sq(&pt.y, p);
    let x2 = mod_sq(&pt.x, p);
    let x3 = mod_mul(&x2, &pt.x, p);
    let rhs = mod_add(&mod_add(&x3, &mod_mul(a_coeff(), &pt.x, p), p), b_coeff(), p);
    lhs == rhs
}

fn legendre(v: &BigUint) -> i8 {
    let p = p();
    let e = (p - BigUint::one()) >> 1;
    let r = mod_pow(v, &e, p);
    if r.is_zero() {
        0
    } else if r.is_one() {
        1
    } else {
        -1
    }
}

fn sqrt_mod(v: &BigUint) -> Option<BigUint> {
    let p = p();
    if legendre(v) == 0 {
        return Some(BigUint::zero());
    }
    if legendre(v) != 1 {
        return None;
    }
    let e = (p + BigUint::one()) >> 2;
    let y = mod_pow(v, &e, p);
    if mod_sq(&y, p) == *v { Some(y) } else { None }
}

fn big_to_32(v: &BigUint) -> [u8; 32] {
    let b = v.to_bytes_be();
    let mut out = [0u8; 32];
    let start = 32usize.saturating_sub(b.len());
    let src_start = b.len().saturating_sub(32);
    let len = b.len().min(32);
    out[start..start + len].copy_from_slice(&b[src_start..src_start + len]);
    out
}
fn big_from_32(b: &[u8]) -> BigUint {
    BigUint::from_bytes_be(b)
}
fn point_to_bytes(pt: &Point) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&big_to_32(&pt.x));
    out[32..].copy_from_slice(&big_to_32(&pt.y));
    out
}
fn point_from_bytes(b: &[u8]) -> Option<Point> {
    if b.len() < 64 {
        return None;
    }
    let x = big_from_32(&b[..32]);
    let y = big_from_32(&b[32..64]);
    let pt = Point { x, y };
    is_on_curve(&pt).then_some(pt)
}

fn hmac_sha256(key: &[u8], elems: &[&[u8]]) -> [u8; 32] {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let mut ctx = ring::hmac::Context::with_key(&k);
    for e in elems {
        ctx.update(e);
    }
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn hkdf_extract(salt: &[u8], elems: &[&[u8]]) -> [u8; 32] {
    hmac_sha256(salt, elems)
}
fn hkdf_expand(prk: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < out_len {
        let tag = hmac_sha256(prk, &[&t, info, &[counter]]);
        t = tag.to_vec();
        out.extend_from_slice(&tag);
        counter = counter.wrapping_add(1);
    }
    out.truncate(out_len);
    out
}

fn sha256_prf_bits(key: &[u8], label: &[u8], data: &[u8], out_bits: usize) -> Vec<u8> {
    let out_len = (out_bits + 7) / 8;
    let mut out = Vec::with_capacity(out_len);
    let len_le = (out_bits as u16).to_le_bytes();
    let mut counter: u16 = 1;
    while out.len() < out_len {
        let c_le = counter.to_le_bytes();
        let tag = hmac_sha256(key, &[&c_le, label, data, &len_le]);
        let take = (out_len - out.len()).min(32);
        out.extend_from_slice(&tag[..take]);
        counter = counter.wrapping_add(1);
    }
    if out_bits % 8 != 0 {
        let last = out.len() - 1;
        let mask = (0xffu8) << (8 - (out_bits % 8));
        out[last] &= mask;
    }
    out
}

fn max_min_addrs(addr1: impl std::borrow::Borrow<[u8; 6]>, addr2: impl std::borrow::Borrow<[u8; 6]>) -> [u8; 12] {
        let addr2 = std::borrow::Borrow::<[u8; 6]>::borrow(&addr2);
        let addr1 = std::borrow::Borrow::<[u8; 6]>::borrow(&addr1);
    let mut out = [0u8; 12];
    if addr1 > addr2 {
        out[..6].copy_from_slice(addr1);
        out[6..].copy_from_slice(addr2);
    } else {
        out[..6].copy_from_slice(addr2);
        out[6..].copy_from_slice(addr1);
    }
    out
}

/// Simplified Shallue-Woestijne-Ulas map for P-256 (802.11-2020 §12.4.4.2.3).
fn sswu(input: &BigUint) -> Option<Point> {
    let modulus = p();
    let coeff_a = a_coeff();
    let coeff_b = b_coeff();
    let z_param = mod_sub(modulus, &BigUint::from(10u32), modulus);
    let one = BigUint::one();
    let three = BigUint::from(3u32);
    let u2 = mod_sq(input, modulus);
    let t1 = mod_mul(&z_param, &u2, modulus);
    let t2 = mod_sq(&t1, modulus);
    let m_val = mod_add(&t1, &t2, modulus);
    let m_zero = m_val.is_zero();
    let t_val = if m_zero { BigUint::zero() } else { mod_inv(&m_val, modulus) };
    let x1a = mod_mul(coeff_b, &mod_inv(&mod_mul(&z_param, coeff_a, modulus), modulus), modulus);
    let neg_b_over_a = mod_mul(&mod_sub(modulus, coeff_b, modulus), &mod_inv(coeff_a, modulus), modulus);
    let x1b = mod_mul(&neg_b_over_a, &mod_add(&one, &t_val, modulus), modulus);
    let x1 = if m_zero { x1a } else { x1b };
    let gx1 = mod_add(&mod_add(&mod_pow(&x1, &three, modulus), &mod_mul(coeff_a, &x1, modulus), modulus), coeff_b, modulus);
    let x2 = mod_mul(&mod_mul(&z_param, &u2, modulus), &x1, modulus);
    let gx2 = mod_add(&mod_add(&mod_pow(&x2, &three, modulus), &mod_mul(coeff_a, &x2, modulus), modulus), coeff_b, modulus);
    let exponent = (modulus - &one) >> 1;
    let qr = mod_pow(&gx1, &exponent, modulus);
    let is_qr = qr.is_zero() || qr.is_one();
    let v_val = if is_qr { gx1 } else { gx2 };
    let x_coord = if is_qr { x1 } else { x2 };
    let y_coord = sqrt_mod(&v_val)?;
    let y_coord = if (input.bit(0)) == (y_coord.bit(0)) || y_coord.is_zero() {
        y_coord
    } else {
        mod_sub(modulus, &y_coord, modulus)
    };
    let pt = Point { x: x_coord, y: y_coord };
    is_on_curve(&pt).then_some(pt)
}

/// Hunting-and-pecking PWE derivation for P-256 (802.11-2020 §12.4.5.2,
/// ECC group §12.4.4.2.2): HMAC-SHA256(Min/Max AP||STA, password||counter),
/// SHA-256 PRF label "SAE Hunting and Pecking".
fn derive_pwe_hunt(ap: impl std::borrow::Borrow<[u8; 6]>, sta: impl std::borrow::Borrow<[u8; 6]>, password: &[u8]) -> Result<Point, String> {
        let sta = std::borrow::Borrow::<[u8; 6]>::borrow(&sta);
        let ap = std::borrow::Borrow::<[u8; 6]>::borrow(&ap);
    let p = p();
    let key = max_min_addrs(ap, sta);
    let p_bytes = big_to_32(p);
    for counter in 1u8..=SAE_HUNT_MAX_ITER {
        let seed = hmac_sha256(&key, &[password, &[counter]]);
        let pwd_value = sha256_prf_bits(&seed, b"SAE Hunting and Pecking", &p_bytes, 256);
        let x = big_from_32(&pwd_value);
        if &x >= p {
            continue;
        }
        let y2 = mod_add(
            &mod_add(&mod_pow(&x, &BigUint::from(3u32), p), &mod_mul(a_coeff(), &x, p), p),
            b_coeff(),
            p,
        );
        if legendre(&y2) != 1 {
            continue;
        }
        let Some(y) = sqrt_mod(&y2) else { continue };
        if mod_sq(&y, p) != y2 {
            continue;
        }
        let y = if (seed[31] & 1) == u8::from(y.bit(0)) || y.is_zero() {
            y
        } else {
            mod_sub(p, &y, p)
        };
        let pt = Point { x, y };
        if is_on_curve(&pt) {
            return Ok(pt);
        }
    }
    Err("SAE: failed to derive PWE".into())
}

/// Hash-to-element PT derivation: HKDF-SHA256 over SSID/password, two SSWU
/// points P1/P2 summed (802.11-2020 §12.4.4.2.3, §12.4.5.2).
fn derive_pt_h2e(ssid: &str, password: &[u8]) -> Result<Point, String> {
    let p = p();
    let seed = hkdf_extract(ssid.as_bytes(), &[password]);
    let val_len = SAE_H2E_VAL_LEN;
    let v1 = hkdf_expand(&seed, b"SAE Hash to Element u1 P1", val_len);
    let u1 = big_from_32(&v1) % p;
    let p1 = sswu(&u1).ok_or("SAE: SSWU P1 failed")?;
    let v2 = hkdf_expand(&seed, b"SAE Hash to Element u2 P2", val_len);
    let u2 = big_from_32(&v2) % p;
    let p2 = sswu(&u2).ok_or("SAE: SSWU P2 failed")?;
    point_add(Some(&p1), Some(&p2)).ok_or_else(|| "SAE: PT is infinity".into())
}

/// Hash-to-element PWE: PWE = scalar-op(val, PT) with val derived from
/// HKDF(zeros, Min/Max AP||STA) (802.11-2020 §12.4.5.2, §12.4.4.2.3).
fn derive_pwe_h2e(ap: impl std::borrow::Borrow<[u8; 6]>, sta: impl std::borrow::Borrow<[u8; 6]>, ssid: &str, password: &[u8]) -> Result<Point, String> {
        let sta = std::borrow::Borrow::<[u8; 6]>::borrow(&sta);
        let ap = std::borrow::Borrow::<[u8; 6]>::borrow(&ap);
    let pt = derive_pt_h2e(ssid, password)?;
    let key = max_min_addrs(ap, sta);
    let zeros = [0u8; 32];
    let hash = hkdf_extract(&zeros, &[&key[..6], &key[6..]]);
    let n = n();
    let val = (big_from_32(&hash) % (n - BigUint::one())) + BigUint::one();
    point_mul(&val, &pt).ok_or_else(|| "SAE: PWE is infinity".into())
}

fn rand_below(limit: &BigUint) -> Result<BigUint, String> {
    use ring::rand::SecureRandom;
    let rng = ring::rand::SystemRandom::new();
    loop {
        let mut b = [0u8; P256_COORD_LEN];
        rng.fill(&mut b).map_err(|_| "SAE: RNG failure".to_string())?;
        let v = BigUint::from_bytes_be(&b);
        if &v < limit {
            return Ok(v);
        }
    }
}

fn rand_scalar() -> Result<BigUint, String> {
    let n = n();
    // 2..=n-1
    Ok(rand_below(&(n - BigUint::from(2u32)))? + BigUint::from(2u32))
}

#[derive(Clone)]
struct Candidate {
    key: String,
    psk: Option<crate::fleet::PrivatePskConfig>,
}
impl Candidate {
    fn id(&self) -> &str {
        match &self.psk {
            Some(p) => p.name.as_str(),
            None => "\0fallback",
        }
    }
}

struct SaeSession {
    controller_id: String,
    ap_cn: String,
    iface: String,
    failed: HashSet<String>,
    candidate: Option<Candidate>,
    peer_scalar: BigUint,
    peer_elem: Point,
    own_scalar: BigUint,
    own_elem: Point,
    kck: [u8; 32],
    pmk: [u8; 32],
    send_confirm: u16,
    last_peer_commit: Vec<u8>,
    last_commit_resp: Vec<u8>,
    accepted: bool,
    last_confirm_resp: Option<Vec<u8>>,
    /// 802.11-2020 §12.4.8.5.2 protocol-instance Sync counter.
    sync: u32,
    /// t0 retransmission deadline in `now_ms` terms; 0 = disarmed.
    retransmit_at_ms: u64,
    last_ms: u64,
}

type SessionKey = ([u8; 6], [u8; 6]);

const SAE_SESSION_PENDING_TTL_MS: u64 = 120_000;
const SAE_MAX_SESSIONS: usize = 4096;
/// dot11RSNASAERetransPeriod default (802.11-2020 Annex C / hostapd
/// dot11RSNASAERetransPeriod): 2 s retransmission timer for t0.
const SAE_RETRANS_PERIOD_MS: u64 = 2_000;
/// dot11RSNASAESync capability value used by hostapd (`sae_sync` = 3):
/// maximum synchronization errors before deleting the protocol instance.
const SAE_SYNC_MAX: u32 = 3;

fn sessions() -> &'static Mutex<HashMap<SessionKey, SaeSession>> {
    static SESSIONS: OnceLock<Mutex<HashMap<SessionKey, SaeSession>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

static SAE_RETRANS_NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();
static SAE_SWEEPER_STARTED: AtomicBool = AtomicBool::new(false);

fn sae_retrans_notify() -> &'static tokio::sync::Notify {
    SAE_RETRANS_NOTIFY.get_or_init(tokio::sync::Notify::new)
}

fn notify_sae_retrans_schedule() {
    sae_retrans_notify().notify_one();
}

/// Start the controller-wide SAE t0 retransmission sweeper (802.11-2020
/// §12.4.8.4/§12.4.8.6.4: dot11RSNASAERetransPeriod and dot11RSNASAESync).
pub fn spawn_sae_sweeper() {
    if SAE_SWEEPER_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        SAE_SWEEPER_STARTED.store(false, Ordering::Release);
        return;
    };
    let notify = sae_retrans_notify();
    handle.spawn(async move {
        loop {
            let now = crate::now_ms();
            let (next, _) = sae_retransmit_sweep(now);
            let sleep_ms = next.map_or(60_000, |at| at.saturating_sub(now).max(1));
            tokio::select! {
                () = tokio::time::sleep(std::time::Duration::from_millis(sleep_ms)) => {}
                () = notify.notified() => {}
            }
        }
    });
}

static ANTI_CLOGGING_SECRET: Mutex<[u8; 32]> = Mutex::new([0u8; 32]);

/// Maintain the stateless anti-clogging secret: generate a fresh random
/// secret when Open reaches the threshold, and clear it when Open drops below
/// so the next threshold crossing rotates the key (802.11-2020 §12.4.6).
fn anti_clogging_secret(open: usize) -> Option<[u8; 32]> {
    let mut secret = ANTI_CLOGGING_SECRET.lock().ok()?;
    if open >= SAE_ANTI_CLOGGING_THRESHOLD {
        if secret.iter().all(|&b| b == 0) {
            use ring::rand::SecureRandom;
            ring::rand::SystemRandom::new().fill(&mut secret[..]).ok()?;
        }
        Some(*secret)
    } else {
        secret.fill(0);
        None
    }
}

fn anti_clogging_token(secret: &[u8; 32], client: [u8; 6]) -> [u8; SAE_ANTI_CLOGGING_TOKEN_LEN] {
    hmac_sha256(secret, &[&client])
}

fn anti_clogging_token_response(
    client: [u8; 6],
    bssid: [u8; 6],
    h2e: bool,
    token: &[u8; SAE_ANTI_CLOGGING_TOKEN_LEN],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(2 + 3 + SAE_ANTI_CLOGGING_TOKEN_LEN);
    body.extend_from_slice(&SAE_GROUP_P256.to_le_bytes());
    if h2e {
        body.push(IEEE80211_EID_EXTENSION);
        body.push((1 + SAE_ANTI_CLOGGING_TOKEN_LEN) as u8);
        body.push(IEEE80211_EID_EXT_ANTI_CLOGGING_TOKEN);
    }
    body.extend_from_slice(token);
    build_auth_frame(
        client,
        bssid,
        1,
        WLAN_STATUS_ANTI_CLOGGING_TOKEN_REQUIRED,
        &body,
    )
}

fn prune_sessions(map: &mut HashMap<SessionKey, SaeSession>, now: u64) {
    // 802.11-2020 §12.4.8.6.6: an Accepted SAE protocol instance keeps its t1
    // key-expiration timer for dot11RSNAConfigPMKLifetime so a retransmitted
    // final Confirm still gets the cached response. Incomplete instances use
    // the shorter pending bound.
    map.retain(|_, s| {
        let ttl = if s.accepted {
            crate::FT_KEY_LIFETIME_MS
        } else {
            SAE_SESSION_PENDING_TTL_MS
        };
        now.saturating_sub(s.last_ms) < ttl
    });
    if map.len() >= SAE_MAX_SESSIONS {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, s)| s.last_ms)
            .map(|(k, _)| *k)
        {
            map.remove(&oldest);
        }
    }
}

/// Retransmit the last SAE Commit for pending protocol instances when t0
/// fires, incrementing Sync and deleting the instance after
/// dot11RSNASAESync (802.11-2020 §12.4.8.6.4). Accepted instances have t0
/// canceled and only keep t1 for dot11RSNAConfigPMKLifetime (§12.4.8.6.5).
/// Returns the next timer deadline and the number of retransmitted frames.
struct SaeRetransmit {
    controller_id: String,
    ap_cn: String,
    iface: String,
    client: [u8; 6],
    frame: Vec<u8>,
}

fn sae_retransmit_sweep(now: u64) -> (Option<u64>, usize) {
    let mut to_send: Vec<SaeRetransmit> = Vec::new();
    let mut expired: Vec<SessionKey> = Vec::new();
    let mut next_deadline: Option<u64> = None;
    let consider = |at: u64, next: &mut Option<u64>| {
        if next.is_none_or(|cur| at < cur) {
            *next = Some(at);
        }
    };
    {
        let Ok(mut map) = sessions().lock() else {
            return (None, 0);
        };
        prune_sessions(&mut map, now);
        for (key, sess) in map.iter_mut() {
            if sess.accepted {
                consider(
                    sess.last_ms.saturating_add(crate::FT_KEY_LIFETIME_MS),
                    &mut next_deadline,
                );
                continue;
            }
            if sess.retransmit_at_ms == 0 {
                consider(
                    sess.last_ms.saturating_add(SAE_SESSION_PENDING_TTL_MS),
                    &mut next_deadline,
                );
                continue;
            }
            if now < sess.retransmit_at_ms {
                consider(sess.retransmit_at_ms, &mut next_deadline);
                continue;
            }
            if sess.sync > SAE_SYNC_MAX || sess.last_commit_resp.is_empty() {
                expired.push(*key);
                continue;
            }
            sess.sync = sess.sync.saturating_add(1);
            sess.last_ms = now;
            sess.retransmit_at_ms = now.saturating_add(SAE_RETRANS_PERIOD_MS);
            to_send.push(SaeRetransmit {
                controller_id: sess.controller_id.clone(),
                ap_cn: sess.ap_cn.clone(),
                iface: sess.iface.clone(),
                client: key.0,
                frame: sess.last_commit_resp.clone(),
            });
            consider(sess.retransmit_at_ms, &mut next_deadline);
        }
        for key in &expired {
            map.remove(key);
        }
    }
    let count = to_send.len();
    for send in to_send {
        use prost::Message as _;
        let msg = crate::agent_bus_pb::AuthReport {
            mac: crate::splitmac::mac_str(&send.client),
            iface: send.iface,
            frame: send.frame,
        };
        crate::agent_bus::queue_push_pb(
            &send.controller_id,
            &send.ap_cn,
            "/v1/agent/auth_tx",
            msg.encode_to_vec(),
        );
    }
    (next_deadline, count)
}

#[cfg(test)]
pub(crate) fn sae_retransmit_tick(now: u64) -> usize {
    sae_retransmit_sweep(now).1
}

pub struct SaeAuthReply {
    pub client: [u8; 6],
    pub bssid: [u8; 6],
    pub response_frame: Vec<u8>,
    pub matched: Option<SaeMatched>,
}

pub struct SaeMatched {
    pub psk: Option<crate::fleet::PrivatePskConfig>,
    pub key: String,
    pub pmk: [u8; 32],
}

/// Build an 802.11 Authentication frame (802.11-2020 §9.3.3.11): management
/// subtype 11, auth algorithm 3 (SAE), transaction 1/2, status code, variable.
fn build_auth_frame(da: impl std::borrow::Borrow<[u8; 6]>, sa: impl std::borrow::Borrow<[u8; 6]>, transaction: u16, status: u16, variable: &[u8]) -> Vec<u8> {
        let sa = std::borrow::Borrow::<[u8; 6]>::borrow(&sa);
        let da = std::borrow::Borrow::<[u8; 6]>::borrow(&da);
    let mut f = Vec::with_capacity(30 + variable.len());
    f.push(0xb0); // management / authentication
    f.push(0x00);
    f.extend_from_slice(&[0, 0]); // duration
    f.extend_from_slice(da);
    f.extend_from_slice(sa);
    f.extend_from_slice(sa);
    f.extend_from_slice(&[0, 0]); // seq ctrl
    f.extend_from_slice(&WLAN_AUTH_SAE.to_le_bytes());
    f.extend_from_slice(&transaction.to_le_bytes());
    f.extend_from_slice(&status.to_le_bytes());
    f.extend_from_slice(variable);
    f
}

fn failure_frame(client: impl std::borrow::Borrow<[u8; 6]>, bssid: impl std::borrow::Borrow<[u8; 6]>, tx: u16) -> Vec<u8> {
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    build_auth_frame(client, bssid, tx, WLAN_STATUS_UNSPECIFIED_FAILURE, &[])
}

/// Parse the optional elements trailing an H2E SAE Commit body (802.11-2020
/// §12.4.7.4, Table 9-41). Returns the Rejected Groups element payload in the
/// exact wire order, which is retained for the KDF salt (§12.4.5.4).
fn parse_h2e_commit_elements(mut elems: &[u8]) -> Result<(Vec<u8>, Option<Vec<u8>>), String> {
    let mut rejected = Vec::new();
    let mut token = None;
    let mut seen_rejected = false;
    while !elems.is_empty() {
        if elems.len() < 2 {
            return Err("SAE: truncated commit element".into());
        }
        let id = elems[0];
        let len = usize::from(elems[1]);
        if elems.len() < 2 + len {
            return Err("SAE: truncated commit element body".into());
        }
        let body = &elems[2..2 + len];
        if id == IEEE80211_EID_EXTENSION {
            if body.is_empty() {
                return Err("SAE: empty extension element".into());
            }
            if body[0] == IEEE80211_EID_EXT_REJECTED_GROUPS {
                if seen_rejected || body.len() < 3 || (body.len() - 1) % 2 != 0 {
                    return Err("SAE: malformed Rejected Groups element".into());
                }
                seen_rejected = true;
                rejected.extend_from_slice(&body[1..]);
            } else if body[0] == IEEE80211_EID_EXT_ANTI_CLOGGING_TOKEN {
                if token.is_some() || body.len() < 2 {
                    return Err("SAE: malformed Anti-Clogging Token element".into());
                }
                token = Some(body[1..].to_vec());
            }
        }
        elems = &elems[2 + len..];
    }
    Ok((rejected, token))
}

/// Derive SAE KCK/PMK from the shared secret K = scalar-op(rand, elem-op(
/// scalar-op(peer-scalar, PWE), peer-elem)): keyseed = HKDF(salt, K),
/// KCK||PMK = KDF-Hash("SAE KCK and PMK", scalar-sum) (802.11-2020 §12.4.5.4).
/// `salt` is either 32 zero octets or the concatenated Rejected Groups lists.
fn derive_shared(
    own_scalar: &BigUint,
    peer_scalar: &BigUint,
    peer_elem: &Point,
    pwe: &Point,
    rand: &BigUint,
    salt: &[u8],
) -> Result<([u8; 32], [u8; 32]), String> {
    let n = n();
    let sp = point_mul(peer_scalar, pwe).ok_or("SAE: peer scalar * PWE infinity")?;
    let sum = point_add(Some(&sp), Some(peer_elem)).ok_or("SAE: element sum infinity")?;
    let k_point = point_mul(rand, &sum).ok_or("SAE: K infinity")?;
    let k = big_to_32(&k_point.x);
    let keyseed = hkdf_extract(salt, &[&k]);
    let sum_scalar = mod_add(own_scalar, peer_scalar, n);
    let val = big_to_32(&sum_scalar);
    let keys = sha256_prf(&keyseed, b"SAE KCK and PMK", &val, 64);
    let mut kck = [0u8; 32];
    let mut pmk = [0u8; 32];
    kck.copy_from_slice(&keys[..32]);
    pmk.copy_from_slice(&keys[32..64]);
    Ok((kck, pmk))
}

fn sha256_prf(key: &[u8], label: &[u8], data: &[u8], out_len: usize) -> Vec<u8> {
    sha256_prf_bits(key, label, data, out_len * 8)
}

/// SAE Confirm HMAC-SHA256(KCK, Sc || scalar1 || elem1 || scalar2 || elem2)
/// (802.11-2020 §12.4.5.5/§12.4.5.6).
fn confirm_hmac(kck: &[u8; 32], sc: impl std::borrow::Borrow<[u8; 2]>, scalar1: &BigUint, elem1: &Point, scalar2: &BigUint, elem2: &Point) -> [u8; 32] {
        let sc = std::borrow::Borrow::<[u8; 2]>::borrow(&sc);
    let s1 = big_to_32(scalar1);
    let e1 = point_to_bytes(elem1);
    let s2 = big_to_32(scalar2);
    let e2 = point_to_bytes(elem2);
    hmac_sha256(kck, &[sc, &s1, &e1, &s2, &e2])
}

fn candidates_for(store: &StateStore, ap_cn: &str, iface: &str, client: impl std::borrow::Borrow<[u8; 6]>, at: u64) -> Result<(String, String, bool, bool, Vec<Candidate>), String> {
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    let Some((ssid, key, enc, psks)) = crate::ptk::find_ap_profile_details(store, ap_cn, Some(iface), at) else {
        return Err("SAE: no profile".into());
    };
    if !crate::encryption::is_sae(&enc) {
        return Err("SAE: profile is not SAE".into());
    }
    let mac_s = crate::splitmac::mac_str(client);
    let mut out = Vec::new();
    for p in crate::fleet::eligible_private_psks(&psks, &mac_s) {
        out.push(Candidate { key: p.key.clone(), psk: Some(p.clone()) });
    }
    if !key.is_empty() {
        out.push(Candidate { key, psk: None });
    }
    let profile = crate::ft::profile_for(store, ap_cn, iface, at);
    let keyed = profile.as_ref().is_some_and(|p| p.controller_handshake);
    let ft = profile.as_ref().is_some_and(|p| p.ft);
    Ok((ssid, String::new(), keyed, ft, out))
}

/// Handle an 802.11 SAE Authentication frame (802.11-2020 §9.3.3.11,
/// §12.4.5): Commit (transaction 1) validates group 19/P-256, peer scalar and
/// element, derives PWE/PMK and replies with Commit; Confirm (transaction 2)
/// verifies the peer HMAC and replies with Confirm.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn handle_auth_frame(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    frame: &[u8],
) -> Result<SaeAuthReply, String> {
    if frame.len() < IEEE80211_AUTH_FRAME_LEN {
        return Err("SAE: short auth frame".into());
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    if (fc & IEEE80211_FC_TYPE_MASK) != 0
        || ((fc >> IEEE80211_FC_SUBTYPE_SHIFT) & IEEE80211_FC_SUBTYPE_MASK) != IEEE80211_FC_TYPE_AUTH
    {
        return Err("SAE: not an authentication frame".into());
    }
    let mut client = [0u8; 6];
    client.copy_from_slice(&frame[10..16]);
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&frame[4..10]);
    let auth_alg = u16::from_le_bytes([frame[24], frame[25]]);
    let tx = u16::from_le_bytes([frame[26], frame[27]]);
    let status = u16::from_le_bytes([frame[28], frame[29]]);
    if auth_alg != WLAN_AUTH_SAE {
        return Err("SAE: not SAE auth algorithm".into());
    }
    if tx != 1 && tx != 2 {
        return Err("SAE: unexpected transaction".into());
    }
    let variable = &frame[IEEE80211_AUTH_FRAME_LEN..];
    let now = crate::now_ms();
    let (ssid, _unused, keyed, _ft, candidates) = candidates_for(store, ap_cn, iface, client, now)?;
    if !keyed {
        return Err("SAE: not controller-handshake".into());
    }
    if candidates.is_empty() {
        return Ok(SaeAuthReply { client, bssid, response_frame: failure_frame(client, bssid, tx), matched: None });
    }
    let sk = (client, bssid);
    if tx == 1 {
        if variable.len() < 2 {
            return Ok(SaeAuthReply { client, bssid, response_frame: failure_frame(client, bssid, tx), matched: None });
        }
        let group = u16::from_le_bytes([variable[0], variable[1]]);
        // 802.11-2020 §12.4.7.6: unsupported group is rejected with status
        // UNSUPPORTED_FINITE_CYCLIC_GROUP and the rejected group echoed.
        if group != SAE_GROUP_P256 {
            return Ok(SaeAuthReply {
                client,
                bssid,
                response_frame: build_auth_frame(
                    client,
                    bssid,
                    1,
                    WLAN_STATUS_UNSUPPORTED_FINITE_CYCLIC_GROUP,
                    &variable[..2],
                ),
                matched: None,
            });
        }
        if variable.len() < SAE_COMMIT_LEN {
            return Ok(SaeAuthReply { client, bssid, response_frame: failure_frame(client, bssid, tx), matched: None });
        }
        let h2e = match status {
            WLAN_STATUS_SUCCESS => false,
            WLAN_STATUS_SAE_HASH_TO_ELEMENT => true,
            _ => return Ok(SaeAuthReply { client, bssid, response_frame: failure_frame(client, bssid, tx), matched: None }),
        };
        let (peer_rejected_groups, peer_token, scalar_offset) = if h2e {
            match parse_h2e_commit_elements(&variable[SAE_COMMIT_LEN..]) {
                Ok((groups, token)) => (groups, token, 2usize),
                Err(_) => {
                    return Ok(SaeAuthReply {
                        client,
                        bssid,
                        response_frame: failure_frame(client, bssid, tx),
                        matched: None,
                    });
                }
            }
        } else {
            let extra = variable.len() - SAE_COMMIT_LEN;
            if extra == 0 {
                (Vec::new(), None, 2usize)
            } else {
                // Hunt-and-peck places the Anti-Clogging Token field after
                // the group and before scalar/element (802.11-2020 §12.4.7.4).
                (Vec::new(), Some(variable[2..2 + extra].to_vec()), 2 + extra)
            }
        };
        let peer_scalar = big_from_32(&variable[scalar_offset..scalar_offset + 32]);
        let Some(peer_elem) = point_from_bytes(&variable[scalar_offset + 32..scalar_offset + 96]) else {
            return Ok(SaeAuthReply { client, bssid, response_frame: failure_frame(client, bssid, tx), matched: None });
        };
        let n = n();
        if peer_scalar <= BigUint::one() || &peer_scalar >= n {
            return Ok(SaeAuthReply { client, bssid, response_frame: failure_frame(client, bssid, tx), matched: None });
        }
        // 802.11-2020 §12.4.5.4: every group listed as rejected must be one
        // this STA would reject. Group 19 is the only supported group here.
        if peer_rejected_groups.chunks_exact(2).any(|g| {
            u16::from_le_bytes([g[0], g[1]]) == SAE_GROUP_P256
        }) {
            return Ok(SaeAuthReply {
                client,
                bssid,
                response_frame: failure_frame(client, bssid, tx),
                matched: None,
            });
        }
        let (mut failed, mut selected) = {
            let mut map = sessions().lock().map_err(|_| "SAE: session lock".to_string())?;
            prune_sessions(&mut map, now);
            if let Some(existing) = map.get_mut(&sk) {
                existing.last_ms = now;
                if existing.ap_cn == ap_cn && existing.iface == iface &&
                    existing.last_peer_commit == variable && !existing.last_commit_resp.is_empty() {
                    if !existing.accepted {
                        // Peer retransmit resynchronizes the instance and
                        // restarts t0 without consuming Sync.
                        existing.sync = 0;
                        existing.retransmit_at_ms = now.saturating_add(SAE_RETRANS_PERIOD_MS);
                        notify_sae_retrans_schedule();
                    }
                    return Ok(SaeAuthReply {
                        client,
                        bssid,
                        response_frame: existing.last_commit_resp.clone(),
                        matched: None,
                    });
                }
            }
            // Anti-clogging (802.11-2020 §12.4.6): once Open reaches the
            // threshold, new protocol instances must prove a stateless token
            // bound to their MAC before doing PWE/SSU work.
            let existing_active = map
                .get(&sk)
                .is_some_and(|s| !s.accepted && s.ap_cn == ap_cn && s.iface == iface);
            let open = map.values().filter(|s| !s.accepted).count();
            if let Some(secret) = anti_clogging_secret(open) {
                if !existing_active {
                    let expected = anti_clogging_token(&secret, client);
                    match peer_token.as_deref() {
                        None => {
                            return Ok(SaeAuthReply {
                                client,
                                bssid,
                                response_frame: anti_clogging_token_response(
                                    client, bssid, h2e, &expected,
                                ),
                                matched: None,
                            });
                        }
                        Some(tok) => {
                            if tok.len() != SAE_ANTI_CLOGGING_TOKEN_LEN
                                || !crate::wire::constant_time_eq(&expected, tok)
                            {
                                return Ok(SaeAuthReply {
                                    client,
                                    bssid,
                                    response_frame: Vec::new(),
                                    matched: None,
                                });
                            }
                        }
                    }
                }
            }
            let failed = map.get(&sk).map(|s| s.failed.clone()).unwrap_or_default();
            let mut selected = map.get(&sk).and_then(|s| s.candidate.clone());
            if let Some(c) = &selected {
                if failed.contains(c.id()) || map.get(&sk).is_some_and(|s| s.accepted) {
                    selected = None;
                }
            }
            if selected.is_none() {
                selected = candidates.iter().find(|c| !failed.contains(c.id())).cloned();
            }
            (failed, selected)
        };
        if selected.is_none() {
            failed.clear();
            selected = candidates.first().cloned();
        }
        let Some(cand) = selected else {
            return Ok(SaeAuthReply { client, bssid, response_frame: failure_frame(client, bssid, tx), matched: None });
        };
        let pwe = if h2e {
            derive_pwe_h2e(bssid, client, &ssid, cand.key.as_bytes())?
        } else {
            derive_pwe_hunt(bssid, client, cand.key.as_bytes())?
        };
        let mut rand = rand_scalar()?;
        let mut mask = rand_scalar()?;
        let mut own_scalar = mod_add(&rand, &mask, n);
        let mut tries = 0;
        while own_scalar <= BigUint::one() && tries < SAE_MAX_RAND_RETRIES {
            rand = rand_scalar()?;
            mask = rand_scalar()?;
            own_scalar = mod_add(&rand, &mask, n);
            tries += 1;
        }
        let mask_pwe = point_mul(&mask, &pwe).ok_or("SAE: mask*PWE infinity")?;
        let own_elem = point_neg(&mask_pwe);
        let zero_salt = [0u8; SAE_H2E_SALT_LEN];
        let salt: &[u8] = if h2e && !peer_rejected_groups.is_empty() {
            &peer_rejected_groups
        } else {
            &zero_salt
        };
        let (kck, pmk) = derive_shared(&own_scalar, &peer_scalar, &peer_elem, &pwe, &rand, salt)?;
        let mut var = Vec::with_capacity(98);
        var.extend_from_slice(&SAE_GROUP_P256.to_le_bytes());
        var.extend_from_slice(&big_to_32(&own_scalar));
        var.extend_from_slice(&point_to_bytes(&own_elem));
        let resp = build_auth_frame(
            client,
            bssid,
            1,
            if h2e { WLAN_STATUS_SAE_HASH_TO_ELEMENT } else { WLAN_STATUS_SUCCESS },
            &var,
        );
        let mut map = sessions().lock().map_err(|_| "SAE: session lock".to_string())?;
        prune_sessions(&mut map, now);
        if let Some(existing) = map.get_mut(&sk) {
            existing.last_ms = now;
            if existing.ap_cn == ap_cn && existing.iface == iface &&
                existing.last_peer_commit == variable && !existing.last_commit_resp.is_empty() {
                if !existing.accepted {
                    existing.sync = 0;
                    existing.retransmit_at_ms = now.saturating_add(SAE_RETRANS_PERIOD_MS);
                    notify_sae_retrans_schedule();
                }
                return Ok(SaeAuthReply {
                    client,
                    bssid,
                    response_frame: existing.last_commit_resp.clone(),
                    matched: None,
                });
            }
        }
        map.insert(sk, SaeSession {
            controller_id: store.controller_id().to_string(),
            ap_cn: ap_cn.to_string(),
            iface: iface.to_string(),
            failed,
            candidate: Some(cand),
            peer_scalar,
            peer_elem,
            own_scalar,
            own_elem,
            kck,
            pmk,
            send_confirm: 0,
            last_peer_commit: variable.to_vec(),
            last_commit_resp: resp.clone(),
            accepted: false,
            last_confirm_resp: None,
            sync: 0,
            retransmit_at_ms: now.saturating_add(SAE_RETRANS_PERIOD_MS),
            last_ms: now,
        });
        notify_sae_retrans_schedule();
        return Ok(SaeAuthReply { client, bssid, response_frame: resp, matched: None });
    }
    // tx == 2: confirm
    if status != WLAN_STATUS_SUCCESS || variable.len() < SAE_CONFIRM_LEN {
        return Ok(SaeAuthReply { client, bssid, response_frame: failure_frame(client, bssid, tx), matched: None });
    }
    let sc: [u8; 2] = [variable[0], variable[1]];
    let recv = &variable[2..34];
    let mut map = sessions().lock().map_err(|_| "SAE: session lock".to_string())?;
    prune_sessions(&mut map, now);
    let Some(sess) = map.get_mut(&sk) else {
        return Ok(SaeAuthReply { client, bssid, response_frame: failure_frame(client, bssid, tx), matched: None });
    };
    if sess.ap_cn != ap_cn || sess.iface != iface {
        return Ok(SaeAuthReply { client, bssid, response_frame: failure_frame(client, bssid, tx), matched: None });
    }
    if sess.accepted {
        if let Some(resp) = &sess.last_confirm_resp {
            let matched = sess.candidate.as_ref().map(|c| SaeMatched {
                psk: c.psk.clone(),
                key: c.key.clone(),
                pmk: sess.pmk,
            });
            return Ok(SaeAuthReply { client, bssid, response_frame: resp.clone(), matched });
        }
    }
    sess.last_ms = now;
    let Some(cand) = sess.candidate.clone() else {
        return Ok(SaeAuthReply { client, bssid, response_frame: failure_frame(client, bssid, tx), matched: None });
    };
    let expect = confirm_hmac(&sess.kck, sc, &sess.peer_scalar, &sess.peer_elem, &sess.own_scalar, &sess.own_elem);
    if !crate::wire::constant_time_eq(&expect, recv) {
        sess.failed.insert(cand.id().to_string());
        sess.candidate = None;
        sess.last_peer_commit.clear();
        sess.last_commit_resp.clear();
        sess.retransmit_at_ms = 0;
        sess.sync = 0;
        notify_sae_retrans_schedule();
        // 802.11-2020 §12.4.7.6: a Confirm that fails verification is
        // rejected with an SAE Confirm carrying CHALLENGE_FAILURE.
        return Ok(SaeAuthReply {
            client,
            bssid,
            response_frame: build_auth_frame(client, bssid, 2, WLAN_STATUS_CHALLENGE_FAILURE, &[]),
            matched: None,
        });
    }
    sess.send_confirm = sess.send_confirm.wrapping_add(1);
    let sc_ap = sess.send_confirm.to_le_bytes();
    let ap_confirm = confirm_hmac(&sess.kck, sc_ap, &sess.own_scalar, &sess.own_elem, &sess.peer_scalar, &sess.peer_elem);
    let mut var = Vec::with_capacity(34);
    var.extend_from_slice(&sc_ap);
    var.extend_from_slice(&ap_confirm);
    let resp = build_auth_frame(client, bssid, 2, WLAN_STATUS_SUCCESS, &var);
    sess.accepted = true;
    sess.last_confirm_resp = Some(resp.clone());
    sess.retransmit_at_ms = 0;
    sess.sync = 0;
    notify_sae_retrans_schedule();
    let pmk = sess.pmk;
    let matched = SaeMatched { psk: cand.psk.clone(), key: cand.key.clone(), pmk };
    Ok(SaeAuthReply { client, bssid, response_frame: resp, matched: Some(matched) })
}

/// Test helper: clear in-memory SAE sessions.
#[cfg(test)]
pub(crate) fn clear_sessions() {
    if let Ok(mut m) = sessions().lock() {
        m.clear();
    }
    if let Ok(mut secret) = ANTI_CLOGGING_SECRET.lock() {
        secret.fill(0);
    }
}

#[cfg(test)]
pub(crate) struct TestSaeClient {
    ap: [u8; 6],
    sta: [u8; 6],
    h2e: bool,
    pwe: Point,
    rand: BigUint,
    scalar: BigUint,
    elem: Point,
    server_scalar: Option<BigUint>,
    server_elem: Option<Point>,
    kck: Option<[u8; 32]>,
    pub pmk: Option<[u8; 32]>,
    rejected_groups: Vec<u8>,
}

#[cfg(test)]
fn build_auth_request(sta: impl std::borrow::Borrow<[u8; 6]>, ap: impl std::borrow::Borrow<[u8; 6]>, transaction: u16, status: u16, variable: &[u8]) -> Vec<u8> {
        let ap = std::borrow::Borrow::<[u8; 6]>::borrow(&ap);
        let sta = std::borrow::Borrow::<[u8; 6]>::borrow(&sta);
    let mut f = Vec::with_capacity(30 + variable.len());
    f.push(0xb0);
    f.push(0x00);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(ap);
    f.extend_from_slice(sta);
    f.extend_from_slice(ap);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&WLAN_AUTH_SAE.to_le_bytes());
    f.extend_from_slice(&transaction.to_le_bytes());
    f.extend_from_slice(&status.to_le_bytes());
    f.extend_from_slice(variable);
    f
}

#[cfg(test)]
impl TestSaeClient {
    pub(crate) fn new(
        ap: [u8; 6],
        sta: [u8; 6],
        ssid: &str,
        password: &[u8],
        h2e: bool,
    ) -> Self {
        let pwe = if h2e {
            derive_pwe_h2e(ap, sta, ssid, password).unwrap()
        } else {
            derive_pwe_hunt(ap, sta, password).unwrap()
        };
        let n = n();
        let rand = BigUint::parse_bytes(b"1111111111111111111111111111111111111111111111111111111111111111", 16).unwrap();
        let mask = BigUint::parse_bytes(b"2222222222222222222222222222222222222222222222222222222222222222", 16).unwrap();
        let scalar = mod_add(&rand, &mask, n);
        let elem = point_neg(&point_mul(&mask, &pwe).unwrap());
        Self {
            ap,
            sta,
            h2e,
            pwe,
            rand,
            scalar,
            elem,
            server_scalar: None,
            server_elem: None,
            kck: None,
            pmk: None,
            rejected_groups: Vec::new(),
        }
    }
    pub(crate) fn set_rejected_groups(&mut self, groups: &[u16]) {
        self.rejected_groups.clear();
        for g in groups {
            self.rejected_groups.extend_from_slice(&g.to_le_bytes());
        }
    }
    pub(crate) fn commit_frame(&self) -> Vec<u8> {
        let mut var = Vec::new();
        var.extend_from_slice(&SAE_GROUP_P256.to_le_bytes());
        var.extend_from_slice(&big_to_32(&self.scalar));
        var.extend_from_slice(&point_to_bytes(&self.elem));
        if self.h2e && !self.rejected_groups.is_empty() {
            var.push(IEEE80211_EID_EXTENSION);
            var.push((1 + self.rejected_groups.len()) as u8);
            var.push(IEEE80211_EID_EXT_REJECTED_GROUPS);
            var.extend_from_slice(&self.rejected_groups);
        }
        build_auth_request(
            self.sta,
            self.ap,
            1,
            if self.h2e { WLAN_STATUS_SAE_HASH_TO_ELEMENT } else { WLAN_STATUS_SUCCESS },
            &var,
        )
    }
    pub(crate) fn commit_frame_with_token(&self, token: &[u8]) -> Vec<u8> {
        let mut var = Vec::new();
        var.extend_from_slice(&SAE_GROUP_P256.to_le_bytes());
        if self.h2e {
            var.extend_from_slice(&big_to_32(&self.scalar));
            var.extend_from_slice(&point_to_bytes(&self.elem));
            if !self.rejected_groups.is_empty() {
                var.push(IEEE80211_EID_EXTENSION);
                var.push((1 + self.rejected_groups.len()) as u8);
                var.push(IEEE80211_EID_EXT_REJECTED_GROUPS);
                var.extend_from_slice(&self.rejected_groups);
            }
            var.push(IEEE80211_EID_EXTENSION);
            var.push((1 + token.len()) as u8);
            var.push(IEEE80211_EID_EXT_ANTI_CLOGGING_TOKEN);
            var.extend_from_slice(token);
        } else {
            var.extend_from_slice(token);
            var.extend_from_slice(&big_to_32(&self.scalar));
            var.extend_from_slice(&point_to_bytes(&self.elem));
        }
        build_auth_request(
            self.sta,
            self.ap,
            1,
            if self.h2e { WLAN_STATUS_SAE_HASH_TO_ELEMENT } else { WLAN_STATUS_SUCCESS },
            &var,
        )
    }
    pub(crate) fn absorb_server_commit(&mut self, resp: &[u8]) -> Result<(), String> {
        if resp.len() < 30 + 98 {
            return Err("short server commit".into());
        }
        let tx = u16::from_le_bytes([resp[26], resp[27]]);
        let status = u16::from_le_bytes([resp[28], resp[29]]);
        if tx != 1 || (status != WLAN_STATUS_SUCCESS && status != WLAN_STATUS_SAE_HASH_TO_ELEMENT) {
            return Err(format!("server commit status {status}"));
        }
        let var = &resp[30..];
        let group = u16::from_le_bytes([var[0], var[1]]);
        if group != SAE_GROUP_P256 {
            return Err("bad group".into());
        }
        let ss = big_from_32(&var[2..34]);
        let se = point_from_bytes(&var[34..98]).ok_or("bad server element")?;
        let zero_salt = [0u8; SAE_H2E_SALT_LEN];
        let salt: &[u8] = if self.h2e && !self.rejected_groups.is_empty() {
            &self.rejected_groups
        } else {
            &zero_salt
        };
        let (kck, pmk) = derive_shared(&self.scalar, &ss, &se, &self.pwe, &self.rand, salt)?;
        self.server_scalar = Some(ss);
        self.server_elem = Some(se);
        self.kck = Some(kck);
        self.pmk = Some(pmk);
        Ok(())
    }
    pub(crate) fn confirm_frame(&self, sc: u16) -> Vec<u8> {
        let scb = sc.to_le_bytes();
        let confirm = confirm_hmac(
            &self.kck.expect("kck"),
            scb,
            &self.scalar,
            &self.elem,
            self.server_scalar.as_ref().unwrap(),
            self.server_elem.as_ref().unwrap(),
        );
        let mut var = Vec::new();
        var.extend_from_slice(&scb);
        var.extend_from_slice(&confirm);
        build_auth_request(self.sta, self.ap, 2, WLAN_STATUS_SUCCESS, &var)
    }
    pub(crate) fn verify_server_confirm(&self, resp: &[u8], sc: u16) -> bool {
        if resp.len() < 30 + 34 {
            return false;
        }
        let tx = u16::from_le_bytes([resp[26], resp[27]]);
        let status = u16::from_le_bytes([resp[28], resp[29]]);
        if tx != 2 || status != WLAN_STATUS_SUCCESS {
            return false;
        }
        let scb = sc.to_le_bytes();
        if resp[30..32] != scb {
            return false;
        }
        let expect = confirm_hmac(
            &self.kck.expect("kck"),
            scb,
            self.server_scalar.as_ref().unwrap(),
            self.server_elem.as_ref().unwrap(),
            &self.scalar,
            &self.elem,
        );
        resp[32..64] == expect
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pwe_matches_hostapd_vectors() {
        let ap = [0x02u8, 0, 0, 0, 0, 0xa1];
        let sta = [0x02u8, 0, 0, 0, 0, 0x77];
        let pw = b"test-password-123";
        let ssid = "test-ssid";
        let hunt = derive_pwe_hunt(ap, sta, pw).unwrap();
        let hb = point_to_bytes(&hunt);
        let want_hunt = "4ab707bc1c00289797be9c13bcc758c1ce291b4e33dc384ec81f95738986b74a0b45657549da937055cee0fe704ea0afe7baa055c55665a4370d60c608e0e451";
        assert_eq!(crate::dp_protocol::hex_encode(&hb), want_hunt);
        let pt = derive_pt_h2e(ssid, pw).unwrap();
        let pb = point_to_bytes(&pt);
        let want_pt = "934e37f3baef2568713ae406f7c530c5b1f53239c51e85303fdf75db3f5437d27ffe79e683b91435ee6cf2d899f570d6e0db124076fe5e9c85a12dcd00f1c2ab";
        assert_eq!(crate::dp_protocol::hex_encode(&pb), want_pt);
        let h2e = derive_pwe_h2e(ap, sta, ssid, pw).unwrap();
        let eb = point_to_bytes(&h2e);
        let want_h2e = "b2456691e0bd6c37f9018094b8a7712fadf7a789fa5da9cbbde58cdcc233516ce760f3202babb793a7c0363746909e66caef5e4185f9b697ecf061bec96f0727";
        assert_eq!(crate::dp_protocol::hex_encode(&eb), want_h2e);
    }

    #[test]
    fn point_mul_matches_generator() {
        let g = Point {
            x: BigUint::parse_bytes(b"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16).unwrap(),
            y: BigUint::parse_bytes(b"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16).unwrap(),
        };
        assert!(is_on_curve(&g));
        let n_g = point_mul(n(), &g);
        assert!(n_g.is_none(), "n*G must be infinity");
        let two_g = point_mul(&BigUint::from(2u32), &g).unwrap();
        assert!(is_on_curve(&two_g));
        assert_eq!(point_add(Some(&g), Some(&g)), Some(two_g));
    }

    #[test]
    fn full_h2e_handshake_derives_same_pmk() {
        let ap = [0x02u8, 0, 0, 0, 0, 0xa1];
        let sta = [0x02u8, 0, 0, 0, 0, 0x77];
        let ssid = "test-ssid";
        let pw = b"test-password-123";
        let pwe = derive_pwe_h2e(ap, sta, ssid, pw).unwrap();
        let n = n();
        let rand_c = BigUint::parse_bytes(b"1111111111111111111111111111111111111111111111111111111111111111", 16).unwrap();
        let mask_c = BigUint::parse_bytes(b"2222222222222222222222222222222222222222222222222222222222222222", 16).unwrap();
        let scalar_c = mod_add(&rand_c, &mask_c, n);
        let elem_c = point_neg(&point_mul(&mask_c, &pwe).unwrap());
        let rand_s = BigUint::parse_bytes(b"3333333333333333333333333333333333333333333333333333333333333333", 16).unwrap();
        let mask_s = BigUint::parse_bytes(b"4444444444444444444444444444444444444444444444444444444444444444", 16).unwrap();
        let scalar_s = mod_add(&rand_s, &mask_s, n);
        let elem_s = point_neg(&point_mul(&mask_s, &pwe).unwrap());
        let zero_salt = [0u8; SAE_H2E_SALT_LEN];
        let (kck_c, pmk_c) = derive_shared(&scalar_c, &scalar_s, &elem_s, &pwe, &rand_c, &zero_salt).unwrap();
        let (kck_s, pmk_s) = derive_shared(&scalar_s, &scalar_c, &elem_c, &pwe, &rand_s, &zero_salt).unwrap();
        assert_eq!(kck_c, kck_s);
        assert_eq!(pmk_c, pmk_s);
        let sc = 1u16.to_le_bytes();
        let c = confirm_hmac(&kck_c, sc, &scalar_c, &elem_c, &scalar_s, &elem_s);
        let s = confirm_hmac(&kck_s, sc, &scalar_s, &elem_s, &scalar_c, &elem_c);
        assert_ne!(c, s, "confirm differs by role");
    }

    static SAE_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn ppsk_store() -> StateStore {
        let store = StateStore::new("sae-ppsk-test");
        let ap = "ap1";
        let iface = "phy0-ap0";
        let bssid = "02:00:00:00:00:22";
        store.set_local(
            crate::StateKey::UserField { client: format!("ap:{ap}"), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0",
                "ifname": iface,
                "ssid": "ppsk-ssid",
                "encryption": "wpa3-sae",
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
        store.set_local(
            crate::StateKey::UserField { client: format!("ap:{ap}"), field: "keyed_bss".into() },
            serde_json::json!({ iface: bssid }),
            None,
        );
        store
    }

    #[test]
    fn controller_sae_auth_selects_mac_bound_unbound_and_fallback() {
        let _guard = SAE_TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_sessions();
        let store = ppsk_store();
        let ap = [0x02u8, 0, 0, 0, 0, 0x22];
        let alice = [0x02u8, 0, 0, 0, 0, 1];
        let mut c = TestSaeClient::new(ap, alice, "ppsk-ssid", b"alice-pass", true);
        let commit = c.commit_frame();
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &commit).unwrap();
        assert_eq!(r.response_frame[28..30], [126, 0]);
        c.absorb_server_commit(&r.response_frame).unwrap();
        let confirm = c.confirm_frame(1);
        let r2 = handle_auth_frame(&store, "ap1", "phy0-ap0", &confirm).unwrap();
        assert!(c.verify_server_confirm(&r2.response_frame, 1));
        let m = r2.matched.expect("matched ppsk");
        assert_eq!(m.psk.as_ref().unwrap().name, "alice");
        assert_eq!(m.pmk, c.pmk.unwrap());

        // Unbound named PPSK for a different MAC.
        let other = [0x02u8, 0, 0, 0, 0, 2];
        let mut c = TestSaeClient::new(ap, other, "ppsk-ssid", b"named-pass", true);
        let commit = c.commit_frame();
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &commit).unwrap();
        c.absorb_server_commit(&r.response_frame).unwrap();
        let confirm = c.confirm_frame(1);
        let r2 = handle_auth_frame(&store, "ap1", "phy0-ap0", &confirm).unwrap();
        assert!(c.verify_server_confirm(&r2.response_frame, 1));
        let m = r2.matched.expect("matched named");
        assert_eq!(m.psk.as_ref().unwrap().name, "named");

        // Fallback key: the unbound named candidate is tried first, then a
        // retry commit selects the fallback key.
        let fb = [0x02u8, 0, 0, 0, 0, 3];
        let mut matched_fallback = None;
        for _ in 0..3 {
            let mut c = TestSaeClient::new(ap, fb, "ppsk-ssid", b"fallback-pass", true);
            let commit = c.commit_frame();
            let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &commit).unwrap();
            c.absorb_server_commit(&r.response_frame).unwrap();
            let confirm = c.confirm_frame(1);
            let r2 = handle_auth_frame(&store, "ap1", "phy0-ap0", &confirm).unwrap();
            if let Some(m) = r2.matched {
                assert!(c.verify_server_confirm(&r2.response_frame, 1));
                matched_fallback = Some(m);
                break;
            }
        }
        let m = matched_fallback.expect("matched fallback");
        assert!(m.psk.is_none());
        assert_eq!(m.key, "fallback-pass");
    }

    #[test]
    fn controller_sae_auth_retries_next_candidate_after_confirm_failure() {
        let _guard = SAE_TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_sessions();
        let store = ppsk_store();
        let ap = [0x02u8, 0, 0, 0, 0, 0x22];
        let other = [0x02u8, 0, 0, 0, 0, 2];
        // Client uses the unbound password; first candidate is MAC-bound alice
        // only if MAC matches, so use alice MAC with named-pass to exercise
        // candidate fallback after a wrong-password confirm.
        let alice = [0x02u8, 0, 0, 0, 0, 1];
        let mut c = TestSaeClient::new(ap, alice, "ppsk-ssid", b"named-pass", true);
        let commit = c.commit_frame();
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &commit).unwrap();
        c.absorb_server_commit(&r.response_frame).unwrap();
        let confirm = c.confirm_frame(1);
        let r2 = handle_auth_frame(&store, "ap1", "phy0-ap0", &confirm).unwrap();
        assert_eq!(r2.response_frame[28..30], [15, 0], "CHALLENGE_FAILURE confirm status");
        // New commit: controller should select the next candidate (named).
        let mut c = TestSaeClient::new(ap, alice, "ppsk-ssid", b"named-pass", true);
        let commit = c.commit_frame();
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &commit).unwrap();
        c.absorb_server_commit(&r.response_frame).unwrap();
        let confirm = c.confirm_frame(1);
        let r2 = handle_auth_frame(&store, "ap1", "phy0-ap0", &confirm).unwrap();
        assert!(c.verify_server_confirm(&r2.response_frame, 1));
        let m = r2.matched.expect("matched named");
        assert_eq!(m.psk.as_ref().unwrap().name, "named");
        let _ = other;
    }

    #[test]
    fn controller_sae_anti_clogging_token_roundtrip_and_invalid_discard() {
        let _guard = SAE_TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_sessions();
        let store = ppsk_store();
        let ap = [0x02u8, 0, 0, 0, 0, 0x22];
        let now = crate::now_ms();
        {
            let mut map = sessions().lock().unwrap();
            for i in 0..SAE_ANTI_CLOGGING_THRESHOLD {
                let mut c = [0x02u8, 0x11, 0, 0, (i >> 8) as u8, i as u8];
                c[4] = 0x22;
                let sk = (c, ap);
                map.insert(sk, SaeSession {
                    controller_id: "sae-ppsk-test".into(),
                    ap_cn: "ap1".into(),
                    iface: "phy0-ap0".into(),
                    failed: HashSet::new(),
                    candidate: None,
                    peer_scalar: BigUint::one(),
                    peer_elem: Point { x: BigUint::one(), y: BigUint::one() },
                    own_scalar: BigUint::one(),
                    own_elem: Point { x: BigUint::one(), y: BigUint::one() },
                    kck: [0u8; 32],
                    pmk: [0u8; 32],
                    send_confirm: 0,
                    last_peer_commit: Vec::new(),
                    last_commit_resp: Vec::new(),
                    accepted: false,
                    last_confirm_resp: None,
                    sync: 0,
                    retransmit_at_ms: 0,
                    last_ms: now,
                });
            }
        }
        // H2E: token requested in Anti-Clogging Token Container element.
        let sta = [0x02u8, 0, 0, 0, 0, 0x77];
        let mut c = TestSaeClient::new(ap, sta, "ppsk-ssid", b"named-pass", true);
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &c.commit_frame()).unwrap();
        assert_eq!(r.response_frame[26..28], [1, 0]);
        assert_eq!(r.response_frame[28..30], [76, 0], "ANTI_CLOGGING_TOKEN_REQUIRED");
        let body = &r.response_frame[30..];
        assert_eq!(&body[..2], &SAE_GROUP_P256.to_le_bytes());
        assert_eq!(&body[2..5], &[255, 33, 93]);
        let token = &body[5..37];
        // Invalid token is silently discarded (no response frame).
        let r_bad = handle_auth_frame(
            &store,
            "ap1",
            "phy0-ap0",
            &c.commit_frame_with_token(&[0u8; 32]),
        )
        .unwrap();
        assert!(r_bad.response_frame.is_empty());
        // Correct token is accepted and handshake completes.
        let r2 = handle_auth_frame(&store, "ap1", "phy0-ap0", &c.commit_frame_with_token(token)).unwrap();
        assert_eq!(r2.response_frame[28..30], [126, 0]);
        c.absorb_server_commit(&r2.response_frame).unwrap();
        let r3 = handle_auth_frame(&store, "ap1", "phy0-ap0", &c.confirm_frame(1)).unwrap();
        assert!(c.verify_server_confirm(&r3.response_frame, 1));
        assert!(r3.matched.is_some());
    }

    #[test]
    fn controller_sae_anti_clogging_hunt_token_outside_element() {
        let _guard = SAE_TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_sessions();
        let store = ppsk_store();
        let ap = [0x02u8, 0, 0, 0, 0, 0x22];
        let now = crate::now_ms();
        {
            let mut map = sessions().lock().unwrap();
            for i in 0..SAE_ANTI_CLOGGING_THRESHOLD {
                let mut c = [0x02u8, 0x11, 0, 0, 0x33, i as u8];
                c[4] = 0x33;
                let sk = (c, ap);
                map.insert(sk, SaeSession {
                    controller_id: "sae-ppsk-test".into(),
                    ap_cn: "ap1".into(),
                    iface: "phy0-ap0".into(),
                    failed: HashSet::new(),
                    candidate: None,
                    peer_scalar: BigUint::one(),
                    peer_elem: Point { x: BigUint::one(), y: BigUint::one() },
                    own_scalar: BigUint::one(),
                    own_elem: Point { x: BigUint::one(), y: BigUint::one() },
                    kck: [0u8; 32],
                    pmk: [0u8; 32],
                    send_confirm: 0,
                    last_peer_commit: Vec::new(),
                    last_commit_resp: Vec::new(),
                    accepted: false,
                    last_confirm_resp: None,
                    sync: 0,
                    retransmit_at_ms: 0,
                    last_ms: now,
                });
            }
        }
        let sta = [0x02u8, 0, 0, 0, 0, 0x78];
        let mut c = TestSaeClient::new(ap, sta, "ppsk-ssid", b"named-pass", false);
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &c.commit_frame()).unwrap();
        assert_eq!(r.response_frame[28..30], [76, 0]);
        let body = &r.response_frame[30..];
        assert_eq!(&body[..2], &SAE_GROUP_P256.to_le_bytes());
        assert_eq!(body.len(), 2 + 32, "hunt token is outside an element");
        let token = &body[2..34];
        let r2 = handle_auth_frame(&store, "ap1", "phy0-ap0", &c.commit_frame_with_token(token)).unwrap();
        assert_eq!(r2.response_frame[28..30], [0, 0], "hunt commit status SUCCESS");
        c.absorb_server_commit(&r2.response_frame).unwrap();
        let r3 = handle_auth_frame(&store, "ap1", "phy0-ap0", &c.confirm_frame(1)).unwrap();
        assert!(c.verify_server_confirm(&r3.response_frame, 1));
    }

    #[test]
    fn controller_sae_unsupported_group_returns_status_77_with_group() {
        let _guard = SAE_TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_sessions();
        let store = ppsk_store();
        let ap = [0x02u8, 0, 0, 0, 0, 0x22];
        let sta = [0x02u8, 0, 0, 0, 0, 0x77];
        let mut var = Vec::new();
        var.extend_from_slice(&20u16.to_le_bytes());
        var.extend_from_slice(&[0u8; 32]);
        var.extend_from_slice(&[0u8; 64]);
        let frame = build_auth_request(sta, ap, 1, 0, &var);
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &frame).unwrap();
        assert_eq!(r.response_frame[26..28], [1, 0], "tx 1");
        assert_eq!(r.response_frame[28..30], [77, 0], "UNSUPPORTED_FINITE_CYCLIC_GROUP");
        assert_eq!(&r.response_frame[30..32], &20u16.to_le_bytes(), "echo rejected group");
        assert!(r.matched.is_none());
    }

    #[test]
    fn controller_sae_h2e_rejected_groups_salt_matches_peer() {
        let _guard = SAE_TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_sessions();
        let store = ppsk_store();
        let ap = [0x02u8, 0, 0, 0, 0, 0x22];
        let sta = [0x02u8, 0, 0, 0, 0, 0x77];
        // 802.11-2020 §12.4.5.4: a peer that rejected group 20 includes it in
        // Rejected Groups; both sides use that list as the KDF salt.
        let mut c = TestSaeClient::new(ap, sta, "ppsk-ssid", b"named-pass", true);
        c.set_rejected_groups(&[20]);
        let commit = c.commit_frame();
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &commit).unwrap();
        assert_eq!(r.response_frame[28..30], [126, 0]);
        c.absorb_server_commit(&r.response_frame).unwrap();
        let confirm = c.confirm_frame(1);
        let r2 = handle_auth_frame(&store, "ap1", "phy0-ap0", &confirm).unwrap();
        assert!(c.verify_server_confirm(&r2.response_frame, 1));
        let m = r2.matched.expect("matched with rejected-groups salt");
        assert_eq!(m.pmk, c.pmk.unwrap());
    }

    #[test]
    fn accepted_sae_session_survives_pending_ttl_for_final_confirm_retry() {
        let _guard = SAE_TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_sessions();
        let store = ppsk_store();
        let ap = [0x02u8, 0, 0, 0, 0, 0x22];
        let sta = [0x02u8, 0, 0, 0, 0, 0x77];
        let mut c = TestSaeClient::new(ap, sta, "ppsk-ssid", b"named-pass", true);
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &c.commit_frame()).unwrap();
        c.absorb_server_commit(&r.response_frame).unwrap();
        let confirm = c.confirm_frame(1);
        let r2 = handle_auth_frame(&store, "ap1", "phy0-ap0", &confirm).unwrap();
        assert!(c.verify_server_confirm(&r2.response_frame, 1));
        assert!(r2.matched.is_some());
        let key = (sta, ap);
        {
            let mut map = sessions().lock().unwrap();
            let sess = map.get_mut(&key).expect("accepted session");
            assert!(sess.accepted);
            sess.last_ms = crate::now_ms()
                .saturating_sub(SAE_SESSION_PENDING_TTL_MS + 1_000);
        }
        // Retransmitted final Confirm after the pending TTL must still receive
        // the cached Confirm response and matched PMK.
        let retry = handle_auth_frame(&store, "ap1", "phy0-ap0", &confirm).unwrap();
        assert_eq!(retry.response_frame, r2.response_frame);
        assert!(retry.matched.is_some());
        // Once the PMK lifetime expires, the Accepted instance is deleted.
        {
            let mut map = sessions().lock().unwrap();
            let sess = map.get_mut(&key).expect("accepted session still present");
            sess.last_ms = crate::now_ms()
                .saturating_sub(crate::FT_KEY_LIFETIME_MS + 1_000);
        }
        let expired = handle_auth_frame(&store, "ap1", "phy0-ap0", &confirm).unwrap();
        assert_eq!(expired.response_frame[28..30], [1, 0], "no session: failure");
        assert!(sessions().lock().unwrap().get(&key).is_none());
        clear_sessions();
    }

    #[test]
    fn controller_sae_h2e_rejects_invalid_or_enabled_rejected_groups() {
        let _guard = SAE_TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_sessions();
        let store = ppsk_store();
        let ap = [0x02u8, 0, 0, 0, 0, 0x22];
        let sta = [0x02u8, 0, 0, 0, 0, 0x78];
        // Group 19 is enabled, so listing it as rejected is invalid.
        let mut c = TestSaeClient::new(ap, sta, "ppsk-ssid", b"named-pass", true);
        c.set_rejected_groups(&[SAE_GROUP_P256]);
        let commit = c.commit_frame();
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &commit).unwrap();
        assert_eq!(r.response_frame[28..30], [1, 0]);
        assert!(r.matched.is_none());

        // Odd-length Rejected Groups payload is malformed.
        let c = TestSaeClient::new(ap, sta, "ppsk-ssid", b"named-pass", true);
        let mut commit = c.commit_frame();
        commit.extend_from_slice(&[IEEE80211_EID_EXTENSION, 2, IEEE80211_EID_EXT_REJECTED_GROUPS, 0]);
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &commit).unwrap();
        assert_eq!(r.response_frame[28..30], [1, 0]);
        assert!(r.matched.is_none());
    }

    #[test]
    fn controller_sae_t0_retransmits_commit_and_expires_after_sync_limit() {
        let _guard = SAE_TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_sessions();
        let store = ppsk_store();
        crate::agent_bus::clear_pending_pushes(store.controller_id(), "ap1");
        let ap = [0x02u8, 0, 0, 0, 0, 0x22];
        let sta = [0x02u8, 0, 0, 0, 0, 0x77];
        let mut c = TestSaeClient::new(ap, sta, "ppsk-ssid", b"named-pass", true);
        let commit = c.commit_frame();
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &commit).unwrap();
        assert_eq!(r.response_frame[26..28], [1, 0]);
        c.absorb_server_commit(&r.response_frame).unwrap();
        assert_eq!(sae_retransmit_tick(crate::now_ms()), 0,
            "t0 is not due yet");

        // 802.11-2020 §12.4.8.6.4: t0 retransmits the last Commit and
        // increments Sync. The frame is pushed to the AP agent for
        // transmission through hostapd's SAE auth tx path.
        let base = crate::now_ms();
        assert_eq!(sae_retransmit_tick(base + SAE_RETRANS_PERIOD_MS), 1);
        let pushes = crate::agent_bus::pending_push_messages(store.controller_id(), "ap1");
        assert_eq!(pushes.len(), 1);
        assert_eq!(pushes[0].0, "/v1/agent/auth_tx");
        use prost::Message as _;
        let msg = crate::agent_bus_pb::AuthReport::decode(pushes[0].1.as_slice()).unwrap();
        assert_eq!(msg.mac, "02:00:00:00:00:77");
        assert_eq!(msg.iface, "phy0-ap0");
        assert_eq!(msg.frame, r.response_frame);

        // A peer retransmit returns the cached Commit, resets Sync and
        // restarts t0 without consuming the retry budget.
        let before = crate::now_ms();
        let dup = handle_auth_frame(&store, "ap1", "phy0-ap0", &commit).unwrap();
        let after = crate::now_ms();
        assert_eq!(dup.response_frame, r.response_frame);
        assert_eq!(sae_retransmit_tick(before + SAE_RETRANS_PERIOD_MS - 1), 0);
        assert_eq!(sae_retransmit_tick(after + SAE_RETRANS_PERIOD_MS), 1);

        // Sync now 1; three more retransmits reach Sync = 4
        // (dot11RSNASAESync = 3 still permits the send, next expiry deletes).
        let mut tick = after + SAE_RETRANS_PERIOD_MS;
        for _ in 0..SAE_SYNC_MAX {
            tick = tick.saturating_add(SAE_RETRANS_PERIOD_MS);
            assert_eq!(sae_retransmit_tick(tick), 1);
        }
        assert_eq!(sae_retransmit_tick(tick.saturating_add(SAE_RETRANS_PERIOD_MS)), 0,
            "Sync > dot11RSNASAESync deletes the protocol instance");
        let expired = handle_auth_frame(&store, "ap1", "phy0-ap0", &c.confirm_frame(1)).unwrap();
        assert_eq!(expired.response_frame[28..30], [1, 0], "no session: failure");
        crate::agent_bus::clear_pending_pushes(store.controller_id(), "ap1");
        clear_sessions();
    }

    #[test]
    fn controller_sae_accepted_session_cancels_t0() {
        let _guard = SAE_TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_sessions();
        let store = ppsk_store();
        crate::agent_bus::clear_pending_pushes(store.controller_id(), "ap1");
        let ap = [0x02u8, 0, 0, 0, 0, 0x22];
        let sta = [0x02u8, 0, 0, 0, 0, 0x79];
        let mut c = TestSaeClient::new(ap, sta, "ppsk-ssid", b"named-pass", true);
        let r = handle_auth_frame(&store, "ap1", "phy0-ap0", &c.commit_frame()).unwrap();
        c.absorb_server_commit(&r.response_frame).unwrap();
        let r2 = handle_auth_frame(&store, "ap1", "phy0-ap0", &c.confirm_frame(1)).unwrap();
        assert!(c.verify_server_confirm(&r2.response_frame, 1));
        assert!(r2.matched.is_some());
        let base = crate::now_ms();
        assert_eq!(sae_retransmit_tick(base + SAE_RETRANS_PERIOD_MS), 0,
            "Accepted state cancels t0 (802.11-2020 §12.4.8.6.5)");
        assert!(crate::agent_bus::pending_push_messages(store.controller_id(), "ap1").is_empty());
        clear_sessions();
    }
}

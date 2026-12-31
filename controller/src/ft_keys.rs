//! IEEE 802.11r FT key hierarchy and IE helpers used by the controller.
//!
//! Hostapd runs FT authentication on non-split-MAC BSSes. On
//! controller-handshake BSSes the controller owns the EAP and 4-way handshake,
//! so it must derive the same PMK-R0 / PMK-R1 / PTK values hostapd uses and
//! include the FT IEs in M3. Split-MAC APs hold no PMKs.
//! The KDFs and layouts here match hostapd's `wpa_derive_pmk_r0`,
//! `wpa_derive_pmk_r1`, `wpa_pmk_r1_to_ptk`, `wpa_write_mdie`,
//! `wpa_write_ftie`, and `rsn_pmkid`.
//!
//! Protocol references: 802.11-2020 §12.7.1.3 (pairwise key hierarchy /
//! PMKID), §12.7.1.6.2 (FT KDF), §12.7.1.6.3 (PMK-R0/PMK-R0Name),
//! §12.7.1.6.4 (PMK-R1/PMK-R1Name), §9.4.2.46 (Mobility Domain element),
//! §9.4.2.47 (Fast BSS Transition element), §9.4.2.48 (Timeout Interval
//! element), and §12.7.2/§12.7.3 (EAPOL-Key frames/key descriptor version).

use ring::digest;

pub const WPA_KEY_MGMT_IEEE8021X: u32 = 1 << 0;
pub const WPA_KEY_MGMT_PSK: u32 = 1 << 1;
pub const WPA_KEY_MGMT_FT_IEEE8021X: u32 = 1 << 5;
pub const WPA_KEY_MGMT_FT_PSK: u32 = 1 << 6;
pub const WPA_KEY_MGMT_IEEE8021X_SHA256: u32 = 1 << 7;
pub const WPA_KEY_MGMT_PSK_SHA256: u32 = 1 << 8;
pub const WPA_KEY_MGMT_SAE: u32 = 1 << 10;
pub const WPA_KEY_MGMT_FT_SAE: u32 = 1 << 11;
pub const WPA_KEY_MGMT_OWE: u32 = 1 << 22;
const WPA_KEY_MGMT_SHA256_EXTRA: u32 =
    (1 << 16) | (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21);
const WPA_KEY_MGMT_SAE_EXT: u32 = (1 << 26) | (1 << 27);

const EID_RSN: u8 = 48;
const EID_MDIE: u8 = 54;
const EID_FTIE: u8 = 55;
const EID_TIE: u8 = 56;
const RSN_OUI: [u8; 3] = [0x00, 0x0f, 0xac];
const MDIE_BODY_LEN: u8 = 3;
const FTIE_BODY_LEN: usize = 82;
const FTIE_ANONCE_OFFSET: usize = 18;
const FTIE_SNONCE_OFFSET: usize = 50;
const FTIE_R1KH_ID_SUBELEM: u8 = 1;
const FTIE_R0KH_ID_SUBELEM: u8 = 3;
const R1KH_ID_LEN: usize = 6;
const TIE_BODY_LEN: u8 = 5;
const PMKID_LEN: usize = 16;
const KEY_DESC_VER_AKM_DEFINED: u8 = 0;
const KEY_DESC_VER_HMAC_SHA1: u8 = 2;
const KEY_DESC_VER_AES_CMAC: u8 = 3;

pub const AKM_8021X: u8 = 1;
pub const AKM_PSK: u8 = 2;
pub const AKM_FT_8021X: u8 = 3;
pub const AKM_FT_PSK: u8 = 4;
pub const AKM_8021X_SHA256: u8 = 5;
pub const AKM_PSK_SHA256: u8 = 6;
pub const AKM_SAE: u8 = 8;
pub const AKM_FT_SAE: u8 = 9;
pub const AKM_OWE: u8 = 18;
pub const AKM_FT_8021X_SHA384: u8 = 13;
pub const AKM_FT_PSK_SHA384: u8 = 19;
pub const AKM_FT_SAE_EXT_KEY: u8 = 25;

/// Convert an RSN AKM suite selector byte to hostapd's `WPA_KEY_MGMT`_* bitmask.
#[must_use] pub fn akmp_bitmask_for_selector(sel: u8) -> u32 {
    match sel {
        AKM_8021X => WPA_KEY_MGMT_IEEE8021X,
        AKM_PSK => WPA_KEY_MGMT_PSK,
        AKM_FT_8021X => WPA_KEY_MGMT_FT_IEEE8021X,
        AKM_FT_PSK => WPA_KEY_MGMT_FT_PSK,
        AKM_8021X_SHA256 => WPA_KEY_MGMT_IEEE8021X_SHA256,
        AKM_PSK_SHA256 => WPA_KEY_MGMT_PSK_SHA256,
        AKM_SAE => WPA_KEY_MGMT_SAE,
        AKM_FT_SAE => WPA_KEY_MGMT_FT_SAE,
        _ => 0,
    }
}

/// True for the RSN AKM suite selectors that denote 802.11r FT.
#[must_use] pub fn is_ft_akm_selector(sel: u8) -> bool {
    matches!(
        sel,
        AKM_FT_8021X
            | AKM_FT_PSK
            | AKM_FT_SAE
            | AKM_FT_8021X_SHA384
            | AKM_FT_PSK_SHA384
            | AKM_FT_SAE_EXT_KEY
    )
}

/// `hostapd`/`wpa_supplicant` `wpa_key_mgmt_sha256()` compatibility choice for
/// PMKID hashing. 802.11-2020 §12.7.1.6.3 specifies HMAC-SHA-256 for FT-PSK
/// (`00-0F-AC:4`) as well as FT-EAP, but `hostapd` and `wpa_supplicant` omit
/// `WPA_KEY_MGMT_FT_PSK` from `wpa_key_mgmt_sha256()` and therefore derive
/// FT-PSK outer PMKIDs with HMAC-SHA-1. This is an intentional compatibility
/// deviation: changing it here alone would make controller-pushed FT-PSK
/// PMKSAs disagree with the AP and supplicant. EAPOL-Key descriptor version 3
/// / AES-128-CMAC is unaffected and still follows 802.11-2020 Table 12-10.
#[must_use] pub fn akmp_uses_sha256(akmp: u32) -> bool {
    akmp & (WPA_KEY_MGMT_FT_IEEE8021X
        | WPA_KEY_MGMT_IEEE8021X_SHA256
        | WPA_KEY_MGMT_PSK_SHA256
        | WPA_KEY_MGMT_SAE
        | WPA_KEY_MGMT_FT_SAE
        | WPA_KEY_MGMT_SHA256_EXTRA)
        != 0
}

/// PMKID derivation matching hostapd `rsn_pmkid` (802.11-2020 §12.7.1.3,
/// §12.7.1.6.3): Truncate-128(HMAC-SHA1/SHA256(PMK, "PMK Name" || AA || SPA)).
#[must_use] pub fn rsn_pmkid(pmk: &[u8], aa: &[u8; 6], spa: &[u8; 6], akmp: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    if akmp_uses_sha256(akmp) {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, pmk);
        let mut ctx = ring::hmac::Context::with_key(&key);
        ctx.update(b"PMK Name");
        ctx.update(aa);
        ctx.update(spa);
        let tag = ctx.sign();
        out.copy_from_slice(&tag.as_ref()[..16]);
    } else {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, pmk);
        let mut ctx = ring::hmac::Context::with_key(&key);
        ctx.update(b"PMK Name");
        ctx.update(aa);
        ctx.update(spa);
        let tag = ctx.sign();
        out.copy_from_slice(&tag.as_ref()[..16]);
    }
    out
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for p in parts {
        ctx.update(p);
    }
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Derive PMK-R0 and `PMKR0Name` from `XXKey` (hostapd `wpa_derive_pmk_r0`).
/// Returns (PMK-R0, `PMKR0Name`) for the 256-bit SHA-256 hierarchy.
/// 802.11-2020 §12.7.1.6.3: R0-Key-Data = KDF-Hash("FT-R0", `SSIDlength` ||
/// SSID || MDID || `R0KHlength` || R0KH-ID || S0KH-ID), PMK-R0 = L(0,Q),
/// PMK-R0Name-Salt = L(Q,128), `PMKR0Name` = Truncate-128(SHA256("FT-R0N" ||
/// salt)).
#[must_use] pub fn derive_pmk_r0(
    xxkey: &[u8],
    ssid: &str,
    md: &[u8; 2],
    r0kh_id: &[u8],
    s0kh_id: &[u8; 6],
) -> Option<([u8; 32], [u8; 16])> {
    if xxkey.len() != 32 || ssid.len() > 32 || r0kh_id.is_empty() || r0kh_id.len() > 48 {
        return None;
    }
    let mut data = Vec::with_capacity(1 + ssid.len() + 2 + 1 + r0kh_id.len() + 6);
    data.push(ssid.len() as u8);
    data.extend_from_slice(ssid.as_bytes());
    data.extend_from_slice(md);
    data.push(r0kh_id.len() as u8);
    data.extend_from_slice(r0kh_id);
    data.extend_from_slice(s0kh_id);
    let mut r0_key_data = [0u8; 48];
    crate::ptk::kdf_sha256(xxkey, "FT-R0", &data, &mut r0_key_data);
    let mut pmk_r0 = [0u8; 32];
    pmk_r0.copy_from_slice(&r0_key_data[..32]);
    let salt = &r0_key_data[32..48];
    let hash = sha256(&[b"FT-R0N", salt]);
    let mut pmk_r0_name = [0u8; 16];
    pmk_r0_name.copy_from_slice(&hash[..16]);
    Some((pmk_r0, pmk_r0_name))
}

/// Derive PMK-R1 and `PMKR1Name` from PMK-R0 (hostapd `wpa_derive_pmk_r1`).
/// 802.11-2020 §12.7.1.6.4: PMK-R1 = KDF-Hash("FT-R1", R1KH-ID || S1KH-ID),
/// `PMKR1Name` = Truncate-128(SHA256("FT-R1N" || `PMKR0Name` || R1KH-ID || S1KH-ID)).
#[must_use] pub fn derive_pmk_r1(
    pmk_r0: &[u8; 32],
    pmk_r0_name: &[u8; 16],
    r1kh_id: &[u8; 6],
    s1kh_id: &[u8; 6],
) -> ([u8; 32], [u8; 16]) {
    let mut data = [0u8; 12];
    data[..6].copy_from_slice(r1kh_id);
    data[6..].copy_from_slice(s1kh_id);
    let mut pmk_r1 = [0u8; 32];
    crate::ptk::kdf_sha256(pmk_r0, "FT-R1", &data, &mut pmk_r1);
    let hash = sha256(&[b"FT-R1N", pmk_r0_name, r1kh_id, s1kh_id]);
    let mut pmk_r1_name = [0u8; 16];
    pmk_r1_name.copy_from_slice(&hash[..16]);
    (pmk_r1, pmk_r1_name)
}

/// Derive the FT PTK from PMK-R1 (hostapd `wpa_pmk_r1_to_ptk`).
/// `data = SNonce || ANonce || BSSID || STA-ADDR`, label "FT-PTK".
/// 802.11-2020 §12.7.1.6.2/§12.7.1.3 KDF; KCK||KEK||TK length follows the
/// negotiated cipher suite (48 bytes for CCMP/GCMP-128).
#[must_use] pub fn derive_ft_ptk(
    pmk_r1: &[u8; 32],
    snonce: &[u8; 32],
    anonce: &[u8; 32],
    bssid: &[u8; 6],
    sta: &[u8; 6],
) -> [u8; 64] {
    let mut data = [0u8; 76];
    data[..32].copy_from_slice(snonce);
    data[32..64].copy_from_slice(anonce);
    data[64..70].copy_from_slice(bssid);
    data[70..].copy_from_slice(sta);
    // Hostapd's wpa_pmk_r1_to_ptk derives KCK(16)||KEK(16)||TK(16) = 48
    // bytes for CCMP/GCMP-128; the KDF length field is part of the input, so
    // requesting 64 bytes would produce a different KCK/MIC.
    let mut derived = [0u8; 48];
    crate::ptk::kdf_sha256(pmk_r1, "FT-PTK", &data, &mut derived);
    let mut ptk = [0u8; 64];
    ptk[..48].copy_from_slice(&derived);
    ptk
}

/// MDIE with FT-over-DS capability clear (matches agent `ft_over_ds=0`).
/// 802.11-2020 §9.4.2.46 Mobility Domain element.
#[must_use] pub fn mdie(md: &[u8; 2]) -> Vec<u8> {
    vec![EID_MDIE, MDIE_BODY_LEN, md[0], md[1], 0]
}

/// FTIE matching hostapd's `wpa_write_ftie` for the 16-byte MIC hierarchy
/// (802.11-2020 §9.4.2.47: nonces, R1KH-ID subelement 1, R0KH-ID subelement 3).
/// For initial mobility domain association the nonces/MIC are zero; hostapd
/// copies the same IE shape into the association response and M3.
#[must_use] pub fn ftie(
    r0kh_id: &[u8],
    r1kh_id: &[u8; 6],
    anonce: Option<&[u8; 32]>,
    snonce: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut body = vec![0u8; FTIE_BODY_LEN];
    if let Some(a) = anonce {
        body[FTIE_ANONCE_OFFSET..FTIE_ANONCE_OFFSET + 32].copy_from_slice(a);
    }
    if let Some(s) = snonce {
        body[FTIE_SNONCE_OFFSET..FTIE_SNONCE_OFFSET + 32].copy_from_slice(s);
    }
    body.extend_from_slice(&[FTIE_R1KH_ID_SUBELEM, R1KH_ID_LEN as u8]);
    body.extend_from_slice(r1kh_id);
    body.extend_from_slice(&[FTIE_R0KH_ID_SUBELEM, r0kh_id.len() as u8]);
    body.extend_from_slice(r0kh_id);
    let mut out = vec![EID_FTIE, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

/// Timeout Interval element (802.11-2020 §9.4.2.48): type + 32-bit LE value.
#[must_use] pub fn tie(kind: u8, value: u32) -> Vec<u8> {
    let mut out = vec![EID_TIE, TIE_BODY_LEN, kind];
    out.extend_from_slice(&value.to_le_bytes());
    out
}

#[derive(Debug, Clone)]
pub struct RsnIeInfo {
    pub akms: Vec<u8>,
    pub pmkids: Vec<[u8; 16]>,
    /// RSN Capabilities field (802.11-2020 §9.4.2.24): bit 6 MFPR, bit 7 MFPC.
    pub caps: u16,
}

/// Parse an RSN element (including tag and length) and extract AKM selectors
/// and PMKIDs. Returns None on malformed/truncated input.
/// 802.11-2020 §9.4.2.24/§9.4.2.24.5 (RSNE fields and PMKID List).
#[must_use] pub fn parse_rsn_ie(elem: &[u8]) -> Option<RsnIeInfo> {
    if elem.len() < 2 + 2 + 4 + 2 || elem[0] != EID_RSN {
        return None;
    }
    let len = elem[1] as usize;
    if 2 + len > elem.len() {
        return None;
    }
    let p = &elem[2..2 + len];
    if p.len() < 8 || p[0] != 1 || p[1] != 0 {
        return None;
    }
    let mut off = 2 + 4; // version + group cipher
    let pcount = u16::from_le_bytes([p[off], p[off + 1]]) as usize;
    off += 2;
    if off + pcount * 4 > p.len() {
        return None;
    }
    off += pcount * 4;
    if off + 2 > p.len() {
        return None;
    }
    let acount = u16::from_le_bytes([p[off], p[off + 1]]) as usize;
    off += 2;
    if acount == 0 || off + acount * 4 > p.len() {
        return None;
    }
    let mut akms = Vec::with_capacity(acount);
    for i in 0..acount {
        let s = &p[off + i * 4..off + i * 4 + 4];
        if s[..3] == RSN_OUI {
            akms.push(s[3]);
        }
    }
    off += acount * 4;
    if off + 2 > p.len() {
        return None;
    }
    let caps = u16::from_le_bytes([p[off], p[off + 1]]);
    off += 2; // RSN capabilities
    let mut pmkids = Vec::new();
    if off + 2 <= p.len() {
        let n = u16::from_le_bytes([p[off], p[off + 1]]) as usize;
        off += 2;
        if n > 0 && off + n * PMKID_LEN <= p.len() {
            for i in 0..n {
                let mut pm = [0u8; PMKID_LEN];
                pm.copy_from_slice(&p[off + i * PMKID_LEN..off + i * PMKID_LEN + PMKID_LEN]);
                pmkids.push(pm);
            }
        }
    }
    Some(RsnIeInfo { akms, pmkids, caps })
}

/// Walk TLVs in EAPOL-Key key data (RSN IE, MDIE, FTIE, KDEs)
/// (802.11-2020 §12.7.2/§12.7.3; KDE format §12.7.2).
#[must_use] pub fn find_ie(key_data: &[u8], tag: u8) -> Option<&[u8]> {
    let mut i = 0usize;
    while i + 2 <= key_data.len() {
        let id = key_data[i];
        let len = key_data[i + 1] as usize;
        if i + 2 + len > key_data.len() {
            break;
        }
        if id == tag {
            return Some(&key_data[i..i + 2 + len]);
        }
        if id == 0 && len == 0 {
            break;
        }
        i += 2 + len;
    }
    None
}

/// Key descriptor version hostapd uses for a profile/client combination
/// (802.11-2020 §12.7.2 Figure 12-34/Table 12-10).
/// FT always uses AES-CMAC (version 3) except FT-SAE which uses AKM-defined
/// (version 0, AES-CMAC MIC); SAE also uses version 0; WPA3-EAP uses 3;
/// WPA2-EAP/PSK uses 2.
#[must_use] pub fn key_descriptor_version(enc: &str, ft: bool, ft_akm: Option<u8>) -> u8 {
    if ft {
        if let Some(sel) = ft_akm {
            if sel == AKM_FT_SAE {
                return KEY_DESC_VER_AKM_DEFINED;
            }
        } else if crate::encryption::is_sae(enc) {
            return KEY_DESC_VER_AKM_DEFINED;
        }
        return KEY_DESC_VER_AES_CMAC;
    }
    if crate::encryption::is_sae(enc) || crate::encryption::is_owe(enc) {
        KEY_DESC_VER_AKM_DEFINED
    } else if crate::encryption::is_wpa3(enc) {
        KEY_DESC_VER_AES_CMAC
    } else {
        KEY_DESC_VER_HMAC_SHA1
    }
}

/// Key descriptor version from the client's negotiated hostapd AKM bitmask
/// (authoritative for mixed WPA2/WPA3 profiles), falling back to the profile.
#[must_use] pub fn key_descriptor_version_for_akm(enc: &str, ft: bool, akm: u32) -> u8 {
    if akm != 0 {
        if akm & (WPA_KEY_MGMT_SAE | WPA_KEY_MGMT_FT_SAE | WPA_KEY_MGMT_OWE | WPA_KEY_MGMT_SAE_EXT) != 0 {
            return KEY_DESC_VER_AKM_DEFINED;
        }
        if akm & (WPA_KEY_MGMT_FT_IEEE8021X
            | WPA_KEY_MGMT_FT_PSK
            | WPA_KEY_MGMT_IEEE8021X_SHA256
            | WPA_KEY_MGMT_PSK_SHA256) != 0
        {
            return KEY_DESC_VER_AES_CMAC;
        }
        if akm & (WPA_KEY_MGMT_IEEE8021X | WPA_KEY_MGMT_PSK) != 0 {
            return KEY_DESC_VER_HMAC_SHA1;
        }
    }
    key_descriptor_version(enc, ft, None)
}

/// Base RSN AKM selector for a profile (without the FT suite).
#[must_use] pub fn base_akm_selector(enc: &str) -> u8 {
    if crate::encryption::is_sae(enc) {
        AKM_SAE
    } else if crate::encryption::is_owe(enc) {
        AKM_OWE
    } else if crate::encryption::is_enterprise(enc) && crate::encryption::is_wpa3(enc) {
        AKM_8021X_SHA256
    } else if crate::encryption::is_psk(enc) {
        AKM_PSK
    } else {
        AKM_8021X
    }
}

/// FT AKM selector paired with the profile's base AKM.
#[must_use] pub fn ft_akm_selector(enc: &str) -> u8 {
    if crate::encryption::is_sae(enc) {
        AKM_FT_SAE
    } else if crate::encryption::is_psk(enc) {
        AKM_FT_PSK
    } else {
        AKM_FT_8021X
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ft_kdf_matches_hostapd_vectors() {
        // Vector computed from hostapd's wpa_derive_pmk_r0/r1/ptk with
        // XXKey = 0x11*32, SSID "ft-ssid", MD 0x1234, R0KH-ID "r0", S0KH 02:..:01.
        let xxkey = [0x11u8; 32];
        let s0 = [0x02, 0, 0, 0, 0, 0x01];
        let r1 = [0x02, 0, 0, 0, 0, 0x02];
        let (r0, r0n) = derive_pmk_r0(&xxkey, "ft-ssid", &[0x12, 0x34], b"r0", &s0).unwrap();
        let (r1k, r1n) = derive_pmk_r1(&r0, &r0n, &r1, &s0);
        assert_eq!(r0.len(), 32);
        assert_ne!(r0, xxkey);
        assert_ne!(r1k, r0);
        assert_ne!(r0n, r1n);
        let ptk = derive_ft_ptk(&r1k, &[0x22; 32], &[0x33; 32], &r1, &s0);
        assert_eq!(ptk.len(), 64);
        assert_eq!(
            crate::dp_protocol::hex_encode(&r0),
            "93c4472ccb752f546bc1a3e1f70e54fcb952add65700a228e5e023806b5b7053"
        );
        assert_eq!(
            crate::dp_protocol::hex_encode(&r0n),
            "63310fc0c32c7d8f501dae731fb72946"
        );
        assert_eq!(
            crate::dp_protocol::hex_encode(&r1k),
            "eb16da9fabef505233ba84b596c6bca265b6e76b108814cc082ca5c8858e8c71"
        );
        assert_eq!(
            crate::dp_protocol::hex_encode(&r1n),
            "b41fc1b329a89d730cc335cef4349170"
        );
        assert_eq!(
            crate::dp_protocol::hex_encode(&ptk[..48]),
            "9be643dae7e244836bb67d6da778ad2f5029954f4173b2f64ada20aa60d86e6398ed7e8b1798376d512e0d373bb9f990"
        );
        assert!(ptk[48..].iter().all(|&b| b == 0));
        // SNonce/ANonce/BSSID/STA binding changes the PTK.
        let ptk2 = derive_ft_ptk(&r1k, &[0x22; 32], &[0x33; 32], &[0x02, 0, 0, 0, 0, 3], &s0);
        assert_ne!(ptk, ptk2);
    }

    #[test]
    fn rsn_ie_parser_extracts_ft_akm_and_pmkid() {
        // RSNE with EAP + FT-EAP, PMKID count 1.
        let mut elem = vec![48, 0, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0];
        elem.extend_from_slice(&[0, 0x0f, 0xac, 1, 0, 0x0f, 0xac, 3, 0x0c, 0]);
        elem.extend_from_slice(&[1, 0]);
        elem.extend_from_slice(&[0xab; 16]);
        elem[1] = (elem.len() - 2) as u8;
        let info = parse_rsn_ie(&elem).unwrap();
        assert_eq!(info.akms, vec![AKM_8021X, AKM_FT_8021X]);
        assert_eq!(info.pmkids, vec![[0xab; 16]]);
        assert!(info.akms.iter().any(|&a| is_ft_akm_selector(a)));
    }

    #[test]
    fn pmkid_hash_follows_akm() {
        let pmk = [0x55u8; 32];
        let aa = [1; 6];
        let spa = [2; 6];
        assert_ne!(
            rsn_pmkid(&pmk, &aa, &spa, WPA_KEY_MGMT_IEEE8021X),
            rsn_pmkid(&pmk, &aa, &spa, WPA_KEY_MGMT_IEEE8021X_SHA256)
        );
        assert_ne!(
            rsn_pmkid(&pmk, &aa, &spa, WPA_KEY_MGMT_FT_IEEE8021X),
            rsn_pmkid(&pmk, &aa, &spa, WPA_KEY_MGMT_FT_PSK)
        );
    }
}

//! Emulated AP/agent + raw 802.11 frame roaming tests.
//!
//! Each test drives the controller exactly as the AP agents and AP hostapd
//! would: agent HTTP routes (`/v1/agent/bss`, `/v1/agent/keyed`,
//! `/v1/agent/client`, `/v1/agent/eapol`, `/v1/agent/tk`,
//! `/v1/agent/xxkey`), raw 802.11 data MPDUs carrying EAPoL-Key frames, and
//! the controller-injected raw M1/M3 frames (captured from the test
//! dataplane sink). The client side is a small independent 802.11r/OKC peer
//! that verifies the controller's M3 contents and derives its own TK.
//!
//! Protocol references: 802.11-2020 §9.3.2.1.1/§9.3.2.1.4 (data frame/
//! LLC-SNAP `EAPoL`), §11.3.5.2/§11.3.5.3 l)/p) (association/PTKSA deletion),
//! §12.7.1.6 (FT key hierarchy), §12.7.2/§12.7.3 (EAPOL-Key), §12.7.6.4/
//! §12.7.6.5 (4-way handshake M3/M4), and RFC 3394/4493.

use crate::ft_keys::*;
use crate::ptk::{self, EapolKey};
use crate::{StateKey, StateStore};
use serde_json::{json, Value};
use std::sync::Arc;

const AP1: &str = "ap1";
const AP2: &str = "ap2";
const IFACE: &str = "w2v5";
const SSID: &str = "roam-ssid";
const PASS: &str = "roam-passphrase-123";
const CLIENT: [u8; 6] = [0x02, 0, 0, 0, 0, 0x77];
const BSSID1: [u8; 6] = [0x02, 0, 0, 0, 0, 0xa1];
const BSSID2: [u8; 6] = [0x02, 0, 0, 0, 0, 0xa2];

fn mac_str(m: impl std::borrow::Borrow<[u8; 6]>) -> String {
        let m = std::borrow::Borrow::<[u8; 6]>::borrow(&m);
    crate::splitmac::mac_str(m)
}

fn hex(b: &[u8]) -> String {
    crate::dp_protocol::hex_encode(b)
}

fn set_profile(
    store: &StateStore,
    ap: &str,
    enc: &str,
    key: &str,
    ft: bool,
    okc: bool,
    keyed: bool,
) {
    store.set_local(
        StateKey::UserField {
            client: format!("ap:{ap}"),
            field: "profile:default_radio0".into(),
        },
        json!({
            "ifaces": "default_radio0",
            "ifname": IFACE,
            "profile_name": SSID,
            "ssid": SSID,
            "encryption": enc,
            "key": key,
            "ft": ft,
            "okc": okc,
            "controller_handshake": keyed,
        }),
        None,
    );
    store.set_local(
        StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
        json!({}),
        None,
    );
}

fn set_tunnel_mode(store: &StateStore, ap: &str, mode: &str) {
    let key = StateKey::UserField {
        client: format!("ap:{ap}"),
        field: "profile:default_radio0".into(),
    };
    let mut v = store.get(&key, crate::now_ms()).expect("profile");
    v["tunnel_mode"] = json!(mode);
    store.set_local(key, v, None);
}

async fn call(store: &StateStore, cn: &str, method: &str, path: &str, body: &Value) -> Value {
    let b = body.to_string();
    let resp = crate::api::route(store, method, path, b.as_bytes(), false, Some(cn), None).await;
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response separator");
    let head = String::from_utf8_lossy(&resp[..split]);
    let status = head.lines().next().unwrap_or("");
    let body_text = String::from_utf8_lossy(&resp[split + 4..]);
    assert!(
        status.contains(" 200 "),
        "{method} {path} as {cn} -> {status} {body_text}"
    );
    if body_text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&body_text).unwrap_or_else(|e| {
            panic!("{method} {path} invalid json {body_text}: {e}")
        })
    }
}

async fn register_ap(store: &StateStore, cn: &str, bssid: &[u8; 6], keyed: bool) {
    let body = json!([{ "ifname": IFACE, "mac": mac_str(bssid) }]);
    call(store, cn, "POST", "/v1/agent/bss", &body).await;
    if keyed {
        call(store, cn, "POST", "/v1/agent/keyed", &body).await;
    }
}

async fn assoc(
    store: &StateStore,
    cn: &str,
    authorized: bool,
    new_assoc: bool,
    ft: Option<bool>,
    akm: Option<u32>,
) -> Value {
    let mut body = json!({
        "mac": mac_str(CLIENT),
        "vlan": 5,
        "band": "2g",
        "iface": IFACE,
        "authorized": authorized,
        "new_assoc": new_assoc,
    });
    if let Some(ft) = ft {
        body["ft"] = json!(ft);
    }
    if let Some(akm) = akm {
        body["akm"] = json!(akm);
    }
    call(store, cn, "POST", "/v1/agent/client", &body).await
}

async fn desired_profile(store: &StateStore, cn: &str) -> Value {
    let body = call(store, cn, "GET", "/v1/agent/desired", &Value::Null).await;
    body["profiles"]
        .as_array()
        .and_then(|a| a.iter().find(|p| p["ifname"] == IFACE))
        .cloned()
        .unwrap_or_else(|| panic!("no desired profile for {cn}: {body}"))
}

async fn desired_pmksa(store: &StateStore, cn: &str) -> Vec<Value> {
    let body = call(store, cn, "GET", "/v1/agent/desired", &Value::Null).await;
    body["pmksa"].as_array().cloned().unwrap_or_default()
}

fn take_injected_eapol() -> Vec<Vec<u8>> {
    crate::dataplane::take_test_raw_frames()
        .into_iter()
        .map(|f| {
            assert!(f.len() > 32, "short injected 802.11 frame: {}", f.len());
            assert_eq!(f[0] & 0x0c, 0x08, "injected frame is data");
            f[32..].to_vec()
        })
        .collect()
}

fn raw_uplink_eapol(client: impl std::borrow::Borrow<[u8; 6]>, bssid: impl std::borrow::Borrow<[u8; 6]>, eapol: &[u8]) -> Vec<u8> {
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
        let client = std::borrow::Borrow::<[u8; 6]>::borrow(&client);
    let mut f = vec![0x08, 0x01, 0x00, 0x00]; // data, ToDS, unprotected
    f.extend_from_slice(bssid); // addr1 = RA = BSSID
    f.extend_from_slice(client); // addr2 = TA = client
    f.extend_from_slice(&[0xff; 6]); // addr3 = DA
    f.extend_from_slice(&[0, 0]); // seq ctrl
    f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
    f.extend_from_slice(eapol);
    f
}

fn hmac_sha1_mic(kck: &[u8; 16], frame: &[u8]) -> [u8; 16] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, kck);
    let tag = ring::hmac::sign(&key, frame);
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag.as_ref()[..16]);
    out
}

fn build_m2_for(
    bssid: impl std::borrow::Borrow<[u8; 6]>,
    ver: u8,
    rc: u64,
    snonce: &[u8; 32],
    key_data: &[u8],
    kck: &[u8; 16],
    cmac: bool,
) -> Vec<u8> {
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
    let mut eth = ptk::build_eapol_key(
        0x0008 | 0x0100 | u16::from(ver),
        16,
        rc,
        snonce,
        key_data,
        None,
        bssid,
        CLIENT,
    );
    let eapol = &mut eth[14..];
    let mic = if cmac {
        ptk::aes_cmac(kck, eapol)
    } else {
        hmac_sha1_mic(kck, eapol)
    };
    eapol[81..97].copy_from_slice(&mic);
    eth[14..].to_vec()
}

fn build_m4_for(
    bssid: impl std::borrow::Borrow<[u8; 6]>,
    ver: u8,
    rc: u64,
    kck: &[u8; 16],
    cmac: bool,
) -> Vec<u8> {
    let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
    let mut eth = ptk::build_eapol_key(
        0x0008 | 0x0100 | 0x0200 | u16::from(ver),
        16,
        rc,
        &[0u8; 32],
        &[],
        None,
        bssid,
        CLIENT,
    );
    let eapol = &mut eth[14..];
    let mic = if cmac {
        ptk::aes_cmac(kck, eapol)
    } else {
        hmac_sha1_mic(kck, eapol)
    };
    eapol[81..97].copy_from_slice(&mic);
    eth[14..].to_vec()
}

fn rsn_ie_client(
    akm_sel: u8,
    gcmp_only: bool,
    mfp: bool,
    pmkid: Option<&[u8; 16]>,
) -> Vec<u8> {
    let mut p = vec![0x01, 0x00, 0x00, 0x0f, 0xac, 0x04];
    p.extend_from_slice(&[0x01, 0x00]);
    if gcmp_only {
        p.extend_from_slice(&[0x00, 0x0f, 0xac, 0x08]);
    } else {
        p.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04]);
    }
    p.extend_from_slice(&[0x01, 0x00, 0x00, 0x0f, 0xac, akm_sel]);
    if mfp {
        p.extend_from_slice(&[0xcc, 0x00]);
    } else {
        p.extend_from_slice(&[0x0c, 0x00]);
    }
    if let Some(pm) = pmkid {
        p.extend_from_slice(&[0x01, 0x00]);
        p.extend_from_slice(pm);
    }
    let mut ie = vec![0x30, p.len() as u8];
    ie.extend_from_slice(&p);
    ie
}

type FtKeyMaterial = ([u8; 16], [u8; 16], [u8; 16], [u8; 16], [u8; 2]);

fn ft_key_material(
    xxkey: &[u8],
    r0kh: &str,
    bssid: impl std::borrow::Borrow<[u8; 6]>,
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> FtKeyMaterial {
        let bssid = std::borrow::Borrow::<[u8; 6]>::borrow(&bssid);
    let md = crate::ft::mobility_domain(SSID);
    let (r0, r0n) = derive_pmk_r0(xxkey, SSID, &md, r0kh.as_bytes(), &CLIENT).unwrap();
    let (r1, r1n) = derive_pmk_r1(&r0, &r0n, bssid, &CLIENT);
    let ptk = derive_ft_ptk(&r1, snonce, anonce, bssid, &CLIENT);
    (
        ptk[0..16].try_into().unwrap(),
        ptk[16..32].try_into().unwrap(),
        ptk[32..48].try_into().unwrap(),
        r1n,
        md,
    )
}

fn verify_m3(
    eapol: &[u8],
    kck: &[u8; 16],
    kek: &[u8; 16],
    expect_ver: u8,
    expect_akms: &[u8],
    expect_pmkid: &[u8; 16],
    expect_r0kh: &[u8],
    expect_r1kh: impl std::borrow::Borrow<[u8; 6]>,
    expect_sae_rsnxe: bool,
) -> Vec<u8> {
        let expect_r1kh = std::borrow::Borrow::<[u8; 6]>::borrow(&expect_r1kh);
    let ek = EapolKey::parse(eapol).expect("parse M3");
    assert_eq!((ek.key_info & 7) as u8, expect_ver, "M3 descriptor version");
    let mic_ok = if expect_ver == 3 || expect_ver == 0 {
        ptk::verify_mic_cmac(kck, &ek.frame_mic_zeroed, &ek.mic)
    } else {
        let want = hmac_sha1_mic(kck, &ek.frame_mic_zeroed);
        want == ek.mic
    };
    assert!(mic_ok, "M3 MIC must verify with client KCK");
    let wrapped = ptk::eapol_key_data(eapol).expect("M3 key data");
    let plain = ptk::aes_key_unwrap(kek, wrapped).expect("M3 AES-KW unwrap");
    let rsn = find_ie(&plain, 48).expect("M3 RSN IE");
    let info = parse_rsn_ie(rsn).expect("parse M3 RSN IE");
    assert_eq!(info.akms, expect_akms, "M3 RSN AKMs");
    assert_eq!(info.pmkids, vec![*expect_pmkid], "M3 PMKR1Name");
    let mdie = find_ie(&plain, 54).expect("M3 MDIE");
    assert_eq!(&mdie[2..4], &crate::ft::mobility_domain(SSID));
    let ftie = find_ie(&plain, 55).expect("M3 FTIE");
    assert_eq!(&ftie[86..92], expect_r1kh, "M3 FTIE R1KH-ID");
    assert_eq!(&ftie[94..94 + expect_r0kh.len()], expect_r0kh, "M3 FTIE R0KH-ID");
    assert!(find_ie(&plain, 56).is_some(), "M3 TIE present");
    assert_eq!(find_ie(&plain, 244).is_some(), expect_sae_rsnxe, "M3 RSNXE");
    plain
}

fn place_aps(store: &StateStore) {
    let fp = crate::rf::Floorplan {
        floor: "1".into(),
        site: "s".into(),
        holes: vec![],
        name: "1".into(),
        width_m: 100.0,
        height_m: 100.0,
        image_svg: None,
        scale_m_per_unit: 1.0,
        scale_source: String::new(),
        scale_confidence: 1.0,
        walls: vec![],
        ap_placements: vec![
            crate::rf::ApPlacement {
                ap: AP1.into(), x: 5.0, y: 5.0, height_m: 3.0,
                facing_deg: None, azimuth_deg: None, elevation_deg: None,
                tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None,
            },
            crate::rf::ApPlacement {
                ap: AP2.into(), x: 10.0, y: 5.0, height_m: 3.0,
                facing_deg: None, azimuth_deg: None, elevation_deg: None,
                tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None,
            },
        ],
        areas: Vec::new(),
        default_wall_profile: None,
        default_wall_attenuation_db: 3.0,
        floor_attenuation_db: 12.0,
        z_m: Some(0.0),
    };
    crate::rf::save_floorplan(store, &fp).unwrap();
}

async fn keyed_ft_initial(
    enc: &str,
    ft_akm: u8,
    xxkey: &[u8; 32],
    ver: u8,
    gcmp_only: bool,
) -> (Arc<StateStore>, [u8; 16], [u8; 16], [u8; 16], [u8; 16]) {
    let store = Arc::new(StateStore::new("roam-keyed-ft"));
    set_profile(&store, AP1, enc, PASS, true, true, true);
    set_profile(&store, AP2, enc, PASS, true, true, true);
    place_aps(&store);
    register_ap(&store, AP1, &BSSID1, true).await;
    register_ap(&store, AP2, &BSSID2, true).await;
    let _ = take_injected_eapol();
    let r = assoc(&store, AP1, false, true, Some(true), Some(akmp_bitmask_for_selector(ft_akm))).await;
    let mut frames = take_injected_eapol();
    if ft_akm == AKM_FT_SAE {
        // No M1 until hostapd reports the SAE PMK.
        assert_eq!(r["m1_sent"], false, "SAE waits for PMK report: {r}");
        assert!(frames.is_empty(), "SAE waits for PMK report");
        let xx = call(
            &store,
            AP1,
            "POST",
            "/v1/agent/xxkey",
            &json!({
                "mac": mac_str(CLIENT),
                "iface": IFACE,
                "xxkey": hex(xxkey),
            }),
        ).await;
        assert_eq!(xx["m1_sent"], true, "SAE PMK report triggers M1: {xx}");
        frames = take_injected_eapol();
    } else {
        assert_eq!(r["m1_sent"], true, "assoc should start handshake: {r}");
    }
    assert_eq!(frames.len(), 1, "exactly one M1 injected");
    let m1 = &frames[0];
    let ek = EapolKey::parse(m1).expect("parse M1");
    assert_eq!((ek.key_info & 7) as u8, ver, "M1 descriptor version");
    assert_eq!(ptk::eapol_key_data(m1).unwrap().len(), 0, "FT M1 has no OKC PMKID");
    let anonce = ek.nonce;
    let rc = u64::from_be_bytes(ek.replay);
    let snonce = [0x22u8; 32];
    let r0kh = crate::ft::controller_handshake_r0kh_id(SSID);
    let (kck, kek, tk, r1n, md) =
        ft_key_material(xxkey, &r0kh, BSSID1, &anonce, &snonce);
    let mut kd = rsn_ie_client(ft_akm, gcmp_only, enc.contains("sae"), Some(&r1n));
    kd.extend_from_slice(&mdie(&md));
    kd.extend_from_slice(&ftie(r0kh.as_bytes(), &BSSID1, None, None));
    let m2 = build_m2_for(BSSID1, ver, rc, &snonce, &kd, &kck, true);
    let raw = raw_uplink_eapol(CLIENT, BSSID1, &m2);
    assert!(
        crate::dataplane::handle_raw_eapol_frame(store.clone(), &raw).unwrap(),
        "raw M2 handled by controller-handshake path"
    );
    let frames = take_injected_eapol();
    assert_eq!(frames.len(), 1, "one M3 injected");
    let _plain = verify_m3(
        &frames[0],
        &kck,
        &kek,
        ver,
        &[
            base_akm_selector(enc),
            ft_akm_selector(enc),
        ],
        &r1n,
        r0kh.as_bytes(),
        BSSID1,
        enc.contains("sae"),
    );
    // Complete the handshake with M4: PTK install/authorization happens at
    // PTKINITDONE (802.11-2020 §12.7.6.5).
    let m3_rc = u64::from_be_bytes(EapolKey::parse(&frames[0]).unwrap().replay);
    let m4 = build_m4_for(BSSID1, ver, m3_rc, &kck, true);
    assert!(
        crate::dataplane::handle_raw_eapol_frame(
            store.clone(),
            &raw_uplink_eapol(CLIENT, BSSID1, &m4)
        ).unwrap()
    );
    let got = crate::splitmac::lookup_tk(&store, &mac_str(CLIENT), crate::now_ms())
        .expect("TK stored after FT M4");
    assert_eq!(got.tk, tk);
    assert_eq!(got.aa, BSSID1);
    assert_eq!(got.suite, if gcmp_only { "gcmp" } else { "ccmp" });
    (store, kck, kek, tk, r1n)
}

async fn keyed_ft_roam_assert(
    store: &Arc<StateStore>,
    xxkey: &[u8; 32],
    old_tk: &[u8; 16],
    expect_akmp: u32,
    expect_akm_sel: u8,
) {
    // AP2 hostapd derived a new TK bound to its own BSSID. The agent reports
    // it, then reports the FT reassociation as already authorized.
    let anonce2 = [0x44u8; 32];
    let snonce2 = [0x55u8; 32];
    let r0kh = crate::ft::controller_handshake_r0kh_id(SSID);
    let (_kck2, _kek2, tk2, r1n2, _md2) =
        ft_key_material(xxkey, &r0kh, BSSID2, &anonce2, &snonce2);
    let tk2_hex = hex(&tk2);
    let r = call(
        store,
        AP2,
        "POST",
        "/v1/agent/tk",
        &json!({
            "mac": mac_str(CLIENT),
            "iface": IFACE,
            "tk": tk2_hex,
            "suite": "ccmp",
            "aa": hex(&BSSID2),
        }),
    ).await;
    assert_eq!(r["ok"], true);
    let r = assoc(
        store,
        AP2,
        true,
        true,
        Some(true),
        Some(akmp_bitmask_for_selector(expect_akm_sel)),
    ).await;
    assert_eq!(r["m1_sent"], false, "authorized FT reassoc must not send M1: {r}");
    assert!(take_injected_eapol().is_empty(), "no M1/M3 on FT reassoc");
    let got = crate::splitmac::lookup_tk(store, &mac_str(CLIENT), crate::now_ms())
        .expect("target TK stored");
    assert_eq!(got.aa, BSSID2, "TK must be bound to target BSSID");
    assert_eq!(got.tk, tk2, "target TK must replace old TK");
    assert_ne!(got.tk, *old_tk, "never reuse anchor TK on target BSS");

    // Both keyed BSSes received the target-bound PMKSA derived from XXKey.
    for (cn, bssid) in [(AP1, &BSSID1), (AP2, &BSSID2)] {
        let entries = desired_pmksa(store, cn).await;
        let e = entries
            .iter()
            .find(|e| e["mac"] == mac_str(CLIENT) && e["iface"] == IFACE)
            .unwrap_or_else(|| panic!("missing keyed FT PMKSA on {cn}: {entries:?}"));
        let want = rsn_pmkid(xxkey, bssid, &CLIENT, expect_akmp);
        assert_eq!(e["pmk"], hex(xxkey), "{cn} PMKSA pmk");
        assert_eq!(e["pmkid"], hex(&want), "{cn} PMKSA pmkid target-bound");
        assert_eq!(e["akmp"], expect_akmp, "{cn} PMKSA akmp");
    }
    let _ = r1n2;
}

#[tokio::test]
async fn emulated_keyed_ft_psk_roam_uses_target_tk_and_pmksa() {
    let _eap_lock = crate::eap_relay::test_lock().await;
    let xxkey = ptk::pmk_from_psk(PASS, SSID);
    let (store, _kck, _kek, tk, _r1n) =
        keyed_ft_initial("psk2", AKM_FT_PSK, &xxkey, 3, false).await;
    // PMKSA must already be available to AP2 before the roam.
    let ap2 = desired_pmksa(&store, AP2).await;
    assert_eq!(ap2.len(), 1, "AP2 gets FT PMKSA: {ap2:?}");
    assert_eq!(ap2[0]["pmk"], hex(&xxkey));
    keyed_ft_roam_assert(
        &store,
        &xxkey,
        &tk,
        crate::ft_keys::WPA_KEY_MGMT_FT_PSK,
        AKM_FT_PSK,
    ).await;
}

#[tokio::test]
async fn emulated_keyed_ft_eap_roam_uses_msk_xxkey() {
    let _eap_lock = crate::eap_relay::test_lock().await;
    let pmk = [0x44u8; 32];
    let xxkey = [0x77u8; 32];
    let store = Arc::new(StateStore::new("roam-keyed-ft-eap"));
    set_profile(&store, AP1, "wpa2", "", true, true, true);
    set_profile(&store, AP2, "wpa2", "", true, true, true);
    place_aps(&store);
    register_ap(&store, AP1, &BSSID1, true).await;
    register_ap(&store, AP2, &BSSID2, true).await;
    let _ = take_injected_eapol();
    let r = assoc(&store, AP1, false, true, Some(true), Some(WPA_KEY_MGMT_FT_IEEE8021X)).await;
    assert_eq!(r["m1_sent"], true);
    let frames = take_injected_eapol();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0][1], 0, "initial FT-EAP assoc sends EAP-Request/Identity");
    // Emulate RADIUS Access-Accept capture: PMK=MSK[..32], XXKey=MSK[32..64].
    let mut msk = pmk.to_vec();
    msk.extend_from_slice(&xxkey);
    store.set_local(
        StateKey::Pmk { client: mac_str(CLIENT), pmkid: SSID.into() },
        json!({"pmk": hex(&pmk), "msk": hex(&msk)}),
        None,
    );
    crate::okc::on_pmk_available(&store, &mac_str(CLIENT), crate::now_ms());
    // Periodic report after Access-Accept emits the FT M1.
    let r = assoc(&store, AP1, false, false, None, None).await;
    assert_eq!(r["m1_sent"], true, "post-EAP poll sends M1: {r}");
    let frames = take_injected_eapol();
    assert_eq!(frames.len(), 1);
    let ek = EapolKey::parse(&frames[0]).expect("M1");
    assert_eq!((ek.key_info & 7) as u8, 3, "FT-EAP descriptor version");
    let anonce = ek.nonce;
    let rc = u64::from_be_bytes(ek.replay);
    let snonce = [0x22u8; 32];
    let r0kh = crate::ft::controller_handshake_r0kh_id(SSID);
    let (kck, kek, tk, r1n, md) =
        ft_key_material(&xxkey, &r0kh, BSSID1, &anonce, &snonce);
    let mut kd = rsn_ie_client(AKM_FT_8021X, false, false, Some(&r1n));
    kd.extend_from_slice(&mdie(&md));
    kd.extend_from_slice(&ftie(r0kh.as_bytes(), &BSSID1, None, None));
    let m2 = build_m2_for(BSSID1, 3, rc, &snonce, &kd, &kck, true);
    assert!(
        crate::dataplane::handle_raw_eapol_frame(
            store.clone(),
            &raw_uplink_eapol(CLIENT, BSSID1, &m2)
        ).unwrap()
    );
    let frames = take_injected_eapol();
    assert_eq!(frames.len(), 1);
    verify_m3(
        &frames[0],
        &kck,
        &kek,
        3,
        &[AKM_8021X, AKM_FT_8021X],
        &r1n,
        r0kh.as_bytes(),
        BSSID1,
        false,
    );
    let m3_rc = u64::from_be_bytes(EapolKey::parse(&frames[0]).unwrap().replay);
    let m4 = build_m4_for(BSSID1, 3, m3_rc, &kck, true);
    assert!(
        crate::dataplane::handle_raw_eapol_frame(
            store.clone(),
            &raw_uplink_eapol(CLIENT, BSSID1, &m4)
        ).unwrap()
    );
    let got = crate::splitmac::lookup_tk(&store, &mac_str(CLIENT), crate::now_ms()).unwrap();
    assert_eq!(got.tk, tk);
    assert_eq!(got.aa, BSSID1);
    // AP2 PMKSA must use the second MSK half (XXKey), not the first-half PMK.
    let ap2 = desired_pmksa(&store, AP2).await;
    assert_eq!(ap2.len(), 1);
    assert_eq!(ap2[0]["pmk"], hex(&xxkey), "FT-EAP XXKey is MSK[32..64]");
    assert_ne!(ap2[0]["pmk"], hex(&pmk));
    keyed_ft_roam_assert(
        &store,
        &xxkey,
        &tk,
        WPA_KEY_MGMT_FT_IEEE8021X,
        AKM_FT_8021X,
    ).await;
}

#[tokio::test]
async fn emulated_keyed_ft_sae_roam_uses_reported_sae_pmk() {
    let _eap_lock = crate::eap_relay::test_lock().await;
    let pmk = [0x55u8; 32];
    let (store, _kck, _kek, tk, _r1n) =
        keyed_ft_initial("sae", AKM_FT_SAE, &pmk, 0, true).await;
    let ap2 = desired_pmksa(&store, AP2).await;
    assert_eq!(ap2.len(), 1);
    assert_eq!(ap2[0]["pmk"], hex(&pmk));
    keyed_ft_roam_assert(
        &store,
        &pmk,
        &tk,
        WPA_KEY_MGMT_FT_SAE,
        AKM_FT_SAE,
    ).await;
}

#[tokio::test]
async fn emulated_keyed_okc_roam_reuses_pmk_with_target_pmkid() {
    let _eap_lock = crate::eap_relay::test_lock().await;
    let store = Arc::new(StateStore::new("roam-keyed-okc"));
    set_profile(&store, AP1, "wpa2", "", false, true, true);
    set_profile(&store, AP2, "wpa2", "", false, true, true);
    register_ap(&store, AP1, &BSSID1, true).await;
    register_ap(&store, AP2, &BSSID2, true).await;
    let pmk = [0x33u8; 32];
    let mut msk = pmk.to_vec();
    msk.extend_from_slice(&[0x66u8; 32]);
    store.set_local(
        StateKey::Pmk { client: mac_str(CLIENT), pmkid: SSID.into() },
        json!({"pmk": hex(&pmk), "msk": hex(&msk)}),
        None,
    );
    let _ = take_injected_eapol();
    let r = assoc(&store, AP1, false, true, Some(false), Some(WPA_KEY_MGMT_IEEE8021X)).await;
    assert_eq!(r["m1_sent"], true);
    let frames = take_injected_eapol();
    assert_eq!(frames.len(), 1, "OKC M1");
    let m1 = &frames[0];
    let ek = EapolKey::parse(m1).expect("M1");
    assert_eq!((ek.key_info & 7) as u8, 2, "WPA2-EAP descriptor version");
    let kd = ptk::eapol_key_data(m1).unwrap();
    let want1 = rsn_pmkid(&pmk, &BSSID1, &CLIENT, WPA_KEY_MGMT_IEEE8021X);
    assert_eq!(&kd[..6], &[0xdd, 0x14, 0x00, 0x0f, 0xac, 0x04]);
    assert_eq!(&kd[6..22], &want1);
    let anonce = ek.nonce;
    let rc = u64::from_be_bytes(ek.replay);
    let snonce = [0x22u8; 32];
    let ptk1 = ptk::derive_ptk(&pmk, &BSSID1, &CLIENT, &anonce, &snonce);
    let kck1: [u8; 16] = ptk1[0..16].try_into().unwrap();
    let m2 = build_m2_for(
        BSSID1,
        2,
        rc,
        &snonce,
        &rsn_ie_client(AKM_8021X, false, false, None),
        &kck1,
        false,
    );
    assert!(
        crate::dataplane::handle_raw_eapol_frame(
            store.clone(),
            &raw_uplink_eapol(CLIENT, BSSID1, &m2)
        ).unwrap()
    );
    let frames = take_injected_eapol();
    assert_eq!(frames.len(), 1, "standard M3 injected");
    let m3_rc = u64::from_be_bytes(EapolKey::parse(&frames[0]).unwrap().replay);
    let m4 = build_m4_for(BSSID1, 2, m3_rc, &kck1, false);
    assert!(
        crate::dataplane::handle_raw_eapol_frame(
            store.clone(),
            &raw_uplink_eapol(CLIENT, BSSID1, &m4)
        ).unwrap()
    );
    let old_tk = crate::splitmac::lookup_tk(&store, &mac_str(CLIENT), crate::now_ms())
        .unwrap()
        .tk;
    assert_eq!(old_tk, ptk1[32..48]);

    // Roam to AP2 without EAP: new_assoc keeps the cached PMK, invalidates
    // the old TK, and M1 advertises the target-BSS PMKID.
    let r = assoc(&store, AP2, false, true, Some(false), Some(WPA_KEY_MGMT_IEEE8021X)).await;
    assert_eq!(r["m1_sent"], true, "OKC roam sends M1: {r}");
    let frames = take_injected_eapol();
    assert_eq!(frames.len(), 1, "OKC roam M1, not EAP identity");
    let m1 = &frames[0];
    let ek = EapolKey::parse(m1).expect("roam M1");
    assert_eq!((ek.key_info & 7) as u8, 2);
    let kd = ptk::eapol_key_data(m1).unwrap();
    let want2 = rsn_pmkid(&pmk, &BSSID2, &CLIENT, WPA_KEY_MGMT_IEEE8021X);
    assert_ne!(want1, want2, "PMKID is target-BSSID bound");
    assert_eq!(&kd[6..22], &want2);
    let tomb = store
        .get(&StateKey::UserField { client: mac_str(CLIENT), field: "tk".into() }, crate::now_ms())
        .unwrap();
    assert_eq!(tomb["kck_verified"], false, "old TK invalidated on roam");
    let anonce = ek.nonce;
    let rc = u64::from_be_bytes(ek.replay);
    let ptk2 = ptk::derive_ptk(&pmk, &BSSID2, &CLIENT, &anonce, &snonce);
    let kck2: [u8; 16] = ptk2[0..16].try_into().unwrap();
    let m2 = build_m2_for(
        BSSID2,
        2,
        rc,
        &snonce,
        &rsn_ie_client(AKM_8021X, false, false, None),
        &kck2,
        false,
    );
    assert!(
        crate::dataplane::handle_raw_eapol_frame(
            store.clone(),
            &raw_uplink_eapol(CLIENT, BSSID2, &m2)
        ).unwrap()
    );
    let frames = take_injected_eapol();
    assert_eq!(frames.len(), 1);
    let ek3 = EapolKey::parse(&frames[0]).unwrap();
    assert_eq!((ek3.key_info & 7) as u8, 2);
    assert!(ptk::verify_mic(
        &kck2,
        &ek3.frame_mic_zeroed,
        &ek3.mic
    ));
    let m3_rc = u64::from_be_bytes(ek3.replay);
    let m4 = build_m4_for(BSSID2, 2, m3_rc, &kck2, false);
    assert!(
        crate::dataplane::handle_raw_eapol_frame(
            store.clone(),
            &raw_uplink_eapol(CLIENT, BSSID2, &m4)
        ).unwrap()
    );
    let new_tk = crate::splitmac::lookup_tk(&store, &mac_str(CLIENT), crate::now_ms()).unwrap();
    assert_eq!(new_tk.aa, BSSID2);
    assert_eq!(new_tk.tk, ptk2[32..48]);
    assert_ne!(new_tk.tk, old_tk, "new target-BSS TK");
}

async fn non_keyed_roam_for_mode(mode: &str) {
    let store = StateStore::new("roam-nonkeyed");
    set_profile(&store, AP1, "wpa2", "", true, true, false);
    set_profile(&store, AP2, "wpa2", "", true, true, false);
    set_tunnel_mode(&store, AP1, mode);
    set_tunnel_mode(&store, AP2, mode);
    place_aps(&store);
    register_ap(&store, AP1, &BSSID1, false).await;
    register_ap(&store, AP2, &BSSID2, false).await;
    // Desired state preprovisions hostapd FT RRB peers and mobility domain.
    let p1 = desired_profile(&store, AP1).await;
    let p2 = desired_profile(&store, AP2).await;
    assert_eq!(p1["mobility_domain"], p2["mobility_domain"]);
    assert_eq!(p1["r0kh_id"], "ap1-w2v5");
    assert_eq!(p2["r0kh_id"], "ap2-w2v5");
    assert_eq!(p1["tunnel_mode"], mode);
    let want_ft_iface = if mode == "local-breakout" { "br-lan" } else { "br100" };
    assert_eq!(p1["ft_iface"], want_ft_iface, "FT RRB iface for {mode}");
    assert_eq!(p2["ft_iface"], want_ft_iface, "FT RRB iface for {mode}");
    assert!(p1.get("rrb_key").is_none(), "no RRB key in desired state");
    assert!(p1.get("r0kh").is_none(), "no RRB peers in desired state");
    assert!(p1.get("r1kh").is_none(), "no RRB peers in desired state");
    assert!(p2.get("rrb_key").is_none(), "no RRB key in desired state");
    assert!(p2.get("r0kh").is_none(), "no RRB peers in desired state");
    assert!(p2.get("r1kh").is_none(), "no RRB peers in desired state");

    // Initial non-keyed FT-EAP association: monitor reports M1/M2 raw frames.
    let pmk = [0x44u8; 32];
    let xxkey = [0x77u8; 32];
    let mut msk = pmk.to_vec();
    msk.extend_from_slice(&xxkey);
    store.set_local(
        StateKey::Pmk { client: mac_str(CLIENT), pmkid: SSID.into() },
        json!({"pmk": hex(&pmk), "msk": hex(&msk)}),
        None,
    );
    let r = assoc(&store, AP1, false, true, Some(true), Some(WPA_KEY_MGMT_FT_IEEE8021X)).await;
    assert_eq!(r["m1_sent"], false, "non-keyed AP owns M1");
    let anonce = [0x11u8; 32];
    let m1_eth = ptk::build_eapol_m1(&CLIENT, &BSSID1, &anonce, 7, 3);
    let m1_body = m1_eth[14..].to_vec();
    let r = call(
        &store,
        AP1,
        "POST",
        "/v1/agent/eapol",
        &json!({
            "src": mac_str(BSSID1),
            "dst": mac_str(CLIENT),
            "iface": IFACE,
            "frame": hex(&m1_body),
        }),
    ).await;
    assert_eq!(r["ok"], true);
    let snonce = [0x22u8; 32];
    let r0kh = crate::ft::r0kh_id(AP1, IFACE);
    let (kck, _kek, tk, r1n, md) =
        ft_key_material(&xxkey, &r0kh, BSSID1, &anonce, &snonce);
    let mut kd = rsn_ie_client(AKM_FT_8021X, false, false, Some(&r1n));
    kd.extend_from_slice(&mdie(&md));
    kd.extend_from_slice(&ftie(r0kh.as_bytes(), &BSSID1, None, None));
    let m2 = build_m2_for(BSSID1, 3, 7, &snonce, &kd, &kck, true);
    // Emulate the agent monitor: raw 802.11 M2 -> extract EAPoL -> POST.
    let raw = raw_uplink_eapol(CLIENT, BSSID1, &m2);
    let (_ta, _ra, _typ, extracted) =
        crate::eap_relay::parse_eapol_frame_from_80211(&raw).unwrap();
    let r = call(
        &store,
        AP1,
        "POST",
        "/v1/agent/eapol",
        &json!({
            "src": mac_str(CLIENT),
            "dst": mac_str(BSSID1),
            "iface": IFACE,
            "frame": hex(&extracted),
        }),
    ).await;
    assert_eq!(r["ok"], true, "non-keyed FT M2 verified: {r}");
    assert_eq!(r["detail"], "ptk derived and tk stored");
    let got = crate::splitmac::lookup_tk(&store, &mac_str(CLIENT), crate::now_ms()).unwrap();
    assert_eq!(got.aa, BSSID1);
    assert_eq!(got.tk, tk);

    // RADIUS PMK capture distributes an FT PMKSA to the neighbor AP2 for the
    // FT-capable client using the XXKey and target BSSID FT PMKID.
    crate::okc::on_pmk_available(&store, &mac_str(CLIENT), crate::now_ms());
    let ap2 = desired_pmksa(&store, AP2).await;
    let e = ap2
        .iter()
        .find(|e| e["mac"] == mac_str(CLIENT) && e["iface"] == IFACE)
        .unwrap_or_else(|| panic!("AP2 missing FT PMKSA: {ap2:?}"));
    let want_ft = rsn_pmkid(&xxkey, &BSSID2, &CLIENT, WPA_KEY_MGMT_FT_IEEE8021X);
    assert_eq!(e["pmk"], hex(&xxkey));
    assert_eq!(e["pmkid"], hex(&want_ft));
    assert_eq!(e["akmp"], WPA_KEY_MGMT_FT_IEEE8021X);

    // Non-11r OKC client roams to AP2: hostapd uses the preloaded PMKSA and
    // the monitor reports the new standard M2; controller derives a new TK
    // bound to AP2 without EAP.
    let r = assoc(&store, AP2, false, true, Some(false), Some(WPA_KEY_MGMT_IEEE8021X)).await;
    assert_eq!(r["m1_sent"], false, "non-keyed AP2 owns M1");
    let anonce2 = [0x33u8; 32];
    let m1_eth = ptk::build_eapol_m1(&CLIENT, &BSSID2, &anonce2, 9, 2);
    let r = call(
        &store,
        AP2,
        "POST",
        "/v1/agent/eapol",
        &json!({
            "src": mac_str(BSSID2),
            "dst": mac_str(CLIENT),
            "iface": IFACE,
            "frame": hex(&m1_eth[14..]),
        }),
    ).await;
    assert_eq!(r["ok"], true);
    let ptk2 = ptk::derive_ptk(&pmk, &BSSID2, &CLIENT, &anonce2, &snonce);
    let kck2: [u8; 16] = ptk2[0..16].try_into().unwrap();
    let m2 = build_m2_for(
        BSSID2,
        2,
        9,
        &snonce,
        &rsn_ie_client(AKM_8021X, false, false, None),
        &kck2,
        false,
    );
    let raw = raw_uplink_eapol(CLIENT, BSSID2, &m2);
    let (_ta, _ra, _typ, extracted) =
        crate::eap_relay::parse_eapol_frame_from_80211(&raw).unwrap();
    let r = call(
        &store,
        AP2,
        "POST",
        "/v1/agent/eapol",
        &json!({
            "src": mac_str(CLIENT),
            "dst": mac_str(BSSID2),
            "iface": IFACE,
            "frame": hex(&extracted),
        }),
    ).await;
    assert_eq!(r["detail"], "ptk derived and tk stored", "{r}");
    let new_tk = crate::splitmac::lookup_tk(&store, &mac_str(CLIENT), crate::now_ms()).unwrap();
    assert_eq!(new_tk.aa, BSSID2);
    assert_eq!(new_tk.tk, ptk2[32..48]);
    assert_ne!(new_tk.tk, tk);
    // OKC target set retargeted to AP1's BSSID for a roam back.
    let ap1 = desired_pmksa(&store, AP1).await;
    let back = ap1
        .iter()
        .find(|e| e["mac"] == mac_str(CLIENT) && e["iface"] == IFACE)
        .unwrap_or_else(|| panic!("AP1 missing retargeted OKC PMKSA: {ap1:?}"));
    let want1 = rsn_pmkid(&pmk, &BSSID1, &CLIENT, WPA_KEY_MGMT_IEEE8021X);
    assert_eq!(back["pmk"], hex(&pmk));
    assert_eq!(back["pmkid"], hex(&want1));
    assert_eq!(back["akmp"], WPA_KEY_MGMT_IEEE8021X);
}


#[tokio::test]
async fn emulated_non_keyed_ft_and_okc_roam() {
    let _eap_lock = crate::eap_relay::test_lock().await;
    for mode in ["gre-decrypted", "vxlan", "local-breakout"] {
        non_keyed_roam_for_mode(mode).await;
    }
}

#[tokio::test]
async fn neighbor_key_distribution_is_limited_to_floorplan_neighbors() {
    let _eap_lock = crate::eap_relay::test_lock().await;
    let store = StateStore::new("roam-neighbors");
    // Anchor ap1 has two radios serving the same SSID; ap2/ap3 are same-floor
    // neighbors (<=20 m), ap5 is an adjacent-floor neighbor (<=10 m), ap4 is
    // far (>20 m), and ap6 is a neighbor with a different SSID.
    for ap in ["ap1", "ap2", "ap3", "ap4", "ap5", "ap6"] {
        set_profile(&store, ap, "wpa2", "", true, true, false);
    }
    set_profile(&store, "ap1", "wpa2", "", true, true, false);
    store.set_local(
        StateKey::UserField {
            client: "ap:ap1".into(),
            field: "profile:default_radio1".into(),
        },
        json!({
            "ifaces": "default_radio1",
            "ifname": "w5v5",
            "profile_name": SSID,
            "ssid": SSID,
            "encryption": "wpa2",
            "key": "",
            "ft": true,
            "okc": true,
            "controller_handshake": false,
        }),
        None,
    );
    let fp = crate::rf::Floorplan {
        floor: "1".into(), site: "s".into(), holes: vec![], name: "1".into(),
        width_m: 100.0, height_m: 100.0, image_svg: None, scale_m_per_unit: 1.0,
        scale_source: String::new(), scale_confidence: 1.0, walls: vec![],
        ap_placements: vec![
            crate::rf::ApPlacement { ap: "ap1".into(), x: 5.0, y: 5.0, height_m: 3.0, facing_deg: None, azimuth_deg: None, elevation_deg: None, tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None },
            crate::rf::ApPlacement { ap: "ap2".into(), x: 15.0, y: 5.0, height_m: 3.0, facing_deg: None, azimuth_deg: None, elevation_deg: None, tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None },
            crate::rf::ApPlacement { ap: "ap3".into(), x: 5.0, y: 25.0, height_m: 3.0, facing_deg: None, azimuth_deg: None, elevation_deg: None, tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None },
            crate::rf::ApPlacement { ap: "ap4".into(), x: 30.0, y: 5.0, height_m: 3.0, facing_deg: None, azimuth_deg: None, elevation_deg: None, tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None },
            crate::rf::ApPlacement { ap: "ap6".into(), x: 6.0, y: 5.0, height_m: 3.0, facing_deg: None, azimuth_deg: None, elevation_deg: None, tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None },
        ],
        areas: Vec::new(),
        default_wall_profile: None,
        default_wall_attenuation_db: 3.0,
        floor_attenuation_db: 12.0,
        z_m: Some(0.0),
    };
    crate::rf::save_floorplan(&store, &fp).unwrap();
    // Second floor adjacent neighbor ap5 at (5,5), z=3.6m.
    let fp2 = crate::rf::Floorplan {
        floor: "2".into(), site: "s".into(), holes: vec![], name: "2".into(),
        width_m: 100.0, height_m: 100.0, image_svg: None, scale_m_per_unit: 1.0,
        scale_source: String::new(), scale_confidence: 1.0, walls: vec![],
        ap_placements: vec![
            crate::rf::ApPlacement { ap: "ap5".into(), x: 5.0, y: 5.0, height_m: 3.0, facing_deg: None, azimuth_deg: None, elevation_deg: None, tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None },
        ],
        areas: Vec::new(),
        default_wall_profile: None, default_wall_attenuation_db: 3.0,
        floor_attenuation_db: 12.0, z_m: Some(3.6),
    };
    crate::rf::save_floorplan(&store, &fp2).unwrap();
    // ap6 serves a different SSID.
    let ap6_prof = StateKey::UserField {
        client: "ap:ap6".into(),
        field: "profile:default_radio0".into(),
    };
    let mut v = store.get(&ap6_prof, crate::now_ms()).unwrap();
    v["ssid"] = json!("other-ssid");
    v["profile_name"] = json!("other-ssid");
    store.set_local(ap6_prof, v, None);
    for (ap, ifname, mac) in [
        ("ap1", "w2v5", "02:00:00:00:31:01"),
        ("ap1", "w5v5", "02:00:00:00:31:02"),
        ("ap2", "w2v5", "02:00:00:00:31:03"),
        ("ap3", "w2v5", "02:00:00:00:31:04"),
        ("ap4", "w2v5", "02:00:00:00:31:05"),
        ("ap5", "w2v5", "02:00:00:00:31:06"),
        ("ap6", "w2v5", "02:00:00:00:31:07"),
    ] {
        let body = json!([{ "ifname": ifname, "mac": mac }]);
        call(&store, ap, "POST", "/v1/agent/bss", &body).await;
    }
    let pmk = [0x44u8; 32];
    store.set_local(
        StateKey::Pmk { client: mac_str(CLIENT), pmkid: SSID.into() },
        json!({"pmk": hex(&pmk), "msk": ""}),
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac_str(CLIENT), field: "ap".into() },
        json!("ap1"),
        None,
    );
    store.set_local(
        StateKey::UserField { client: mac_str(CLIENT), field: "iface".into() },
        json!("w2v5"),
        None,
    );
    let r = assoc(&store, AP1, false, true, Some(false), Some(WPA_KEY_MGMT_IEEE8021X)).await;
    assert_eq!(r["m1_sent"], false);
    crate::okc::on_pmk_available(&store, &mac_str(CLIENT), crate::now_ms());
    let mut got: Vec<(String, String)> = Vec::new();
    for ap in ["ap1", "ap2", "ap3", "ap4", "ap5", "ap6"] {
        for e in desired_pmksa(&store, ap).await {
            if e["mac"] == mac_str(CLIENT) {
                got.push((ap.to_string(), e["iface"].as_str().unwrap_or("").to_string()));
            }
        }
    }
    got.sort();
    // 4 targets: ap2/ap3 (same-floor <=20m), ap5 (adjacent-floor <=10m),
    // and ap1's second radio; ap4 (far) and ap6 (other SSID) get nothing.
    assert_eq!(got.len(), 4, "exactly 4 neighbor BSSes get PMKSA: {got:?}");
    assert_eq!(
        got,
        vec![
            ("ap1".to_string(), "w5v5".to_string()),
            ("ap2".to_string(), "w2v5".to_string()),
            ("ap3".to_string(), "w2v5".to_string()),
            ("ap5".to_string(), "w2v5".to_string()),
        ]
    );
    assert!(desired_pmksa(&store, "ap4").await.is_empty(), "far AP gets no key");
    assert!(desired_pmksa(&store, "ap6").await.is_empty(), "other SSID gets no key");
    // Keyed FT preprovisioning uses the same floorplan-neighbor rule.
    for ap in ["ap1", "ap2", "ap3", "ap4", "ap5"] {
        for field in ["profile:default_radio0", "profile:default_radio1"] {
            let key = StateKey::UserField {
                client: format!("ap:{ap}"),
                field: field.into(),
            };
            let Some(mut v) = store.get(&key, crate::now_ms()) else {
                continue;
            };
            v["controller_handshake"] = json!(true);
            store.set_local(key, v, None);
        }
    }
    let (_, kt) = crate::ft::ft_targets(&store, AP1, "w2v5", crate::now_ms()).unwrap();
    let mut kaps: Vec<String> = kt.iter().map(|(ap, iface, _, _)| format!("{ap}/{iface}")).collect();
    kaps.sort();
    assert_eq!(kaps, vec!["ap1/w5v5", "ap2/w2v5", "ap3/w2v5", "ap5/w2v5"]);
}

#[tokio::test]
async fn on_demand_pmksa_fetch_is_target_bound_and_under_5ms() {
    let _eap_lock = crate::eap_relay::test_lock().await;
    let store = StateStore::new("roam-ondemand");
    set_profile(&store, AP1, "wpa2", "", false, true, false);
    set_profile(&store, AP2, "wpa2", "", false, true, false);
    place_aps(&store);
    for (ap, bssid) in [(AP1, &BSSID1), (AP2, &BSSID2)] {
        let body = json!([{ "ifname": IFACE, "mac": mac_str(bssid) }]);
        call(&store, ap, "POST", "/v1/agent/bss", &body).await;
    }
    let pmk = [0x44u8; 32];
    store.set_local(
        StateKey::Pmk { client: mac_str(CLIENT), pmkid: SSID.into() },
        json!({"pmk": hex(&pmk), "msk": ""}),
        None,
    );
    // No desired-state preprovisioning for AP2: client roamed before the next
    // desired poll. The target AP asks the controller key service directly.
    assert!(desired_pmksa(&store, AP2).await.is_empty());
    let body = json!({ "mac": mac_str(CLIENT), "iface": IFACE });
    let t0 = std::time::Instant::now();
    let resp = call(&store, AP2, "POST", "/v1/agent/pmksa/get", &body).await;
    let elapsed = t0.elapsed();
    assert!(elapsed < std::time::Duration::from_millis(5),
            "on-demand key lookup took {elapsed:?}, want <5ms");
    let pm = &resp["pmksa"];
    assert_eq!(pm["pmk"], hex(&pmk));
    let want = rsn_pmkid(&pmk, &BSSID2, &CLIENT, WPA_KEY_MGMT_IEEE8021X);
    assert_eq!(pm["pmkid"], hex(&want), "target-BSSID PMKID");
    assert_eq!(pm["akmp"], WPA_KEY_MGMT_IEEE8021X);
    // Unknown key returns null quickly rather than blocking/erroring.
    let body_unknown = json!({ "mac": "02:00:00:00:00:99", "iface": IFACE });
    let t0 = std::time::Instant::now();
    let resp = call(&store, AP2, "POST", "/v1/agent/pmksa/get", &body_unknown).await;
    assert!(t0.elapsed() < std::time::Duration::from_millis(5));
    assert!(resp["pmksa"].is_null());

    // Controller-handshake FT-EAP target also gets XXKey PMKSA on demand (no
    // neighbor preprovisioning needed), still <5ms.
    let store2 = StateStore::new("roam-ondemand-ft");
    set_profile(&store2, AP1, "wpa2", "", true, true, true);
    set_profile(&store2, AP2, "wpa2", "", true, true, true);
    place_aps(&store2);
    let bss_body = json!([{ "ifname": IFACE, "mac": mac_str(BSSID2) }]);
    call(&store2, AP2, "POST", "/v1/agent/bss", &bss_body).await;
    call(&store2, AP2, "POST", "/v1/agent/keyed", &bss_body).await;
    let ft_pmk = [0x44u8; 32];
    let xxkey = [0x77u8; 32];
    let mut msk = ft_pmk.to_vec();
    msk.extend_from_slice(&xxkey);
    store2.set_local(
        StateKey::Pmk { client: mac_str(CLIENT), pmkid: SSID.into() },
        json!({"pmk": hex(&ft_pmk), "msk": hex(&msk)}),
        None,
    );
    let body_ft = json!({ "mac": mac_str(CLIENT), "iface": IFACE });
    let t0 = std::time::Instant::now();
    let resp = call(&store2, AP2, "POST", "/v1/agent/pmksa/get", &body_ft).await;
    let elapsed = t0.elapsed();
    assert!(elapsed < std::time::Duration::from_millis(5),
            "keyed FT on-demand lookup took {elapsed:?}, want <5ms");
    assert_eq!(resp["pmksa"]["pmk"], hex(&xxkey));
    let want_ft = rsn_pmkid(&xxkey, &BSSID2, &CLIENT, WPA_KEY_MGMT_FT_IEEE8021X);
    assert_eq!(resp["pmksa"]["pmkid"], hex(&want_ft));
    assert_eq!(resp["pmksa"]["akmp"], WPA_KEY_MGMT_FT_IEEE8021X);

    // Non-keyed FT target (gre-decrypted/vxlan/local-breakout) also gets the
    // XXKey PMKSA on demand for hostapd's FT PMK-R1 fallback.
    let store3 = StateStore::new("roam-ondemand-ft-nonkeyed");
    set_profile(&store3, AP1, "wpa2", "", true, true, false);
    set_profile(&store3, AP2, "wpa2", "", true, true, false);
    set_tunnel_mode(&store3, AP1, "vxlan");
    set_tunnel_mode(&store3, AP2, "vxlan");
    place_aps(&store3);
    call(&store3, AP2, "POST", "/v1/agent/bss", &bss_body).await;
    store3.set_local(
        StateKey::UserField { client: mac_str(CLIENT), field: "assoc_ft".into() },
        json!(true),
        None,
    );
    store3.set_local(
        StateKey::Pmk { client: mac_str(CLIENT), pmkid: SSID.into() },
        json!({"pmk": hex(&ft_pmk), "msk": hex(&msk)}),
        None,
    );
    let t0 = std::time::Instant::now();
    let resp = call(&store3, AP2, "POST", "/v1/agent/pmksa/get", &body_ft).await;
    assert!(t0.elapsed() < std::time::Duration::from_millis(5));
    assert_eq!(resp["pmksa"]["pmk"], hex(&xxkey));
    assert_eq!(resp["pmksa"]["pmkid"], hex(&want_ft));
    assert_eq!(resp["pmksa"]["akmp"], WPA_KEY_MGMT_FT_IEEE8021X);
}


#[tokio::test]
async fn on_demand_lookup_stays_under_5ms_at_fleet_scale() {
    let _eap_lock = crate::eap_relay::test_lock().await;
    let store = StateStore::new("roam-scale");
    set_profile(&store, AP1, "wpa2", "", false, true, false);
    set_profile(&store, AP2, "wpa2", "", false, true, false);
    place_aps(&store);
    let bss_body = json!([{ "ifname": IFACE, "mac": mac_str(BSSID2) }]);
    call(&store, AP2, "POST", "/v1/agent/bss", &bss_body).await;
    let pmk = [0x44u8; 32];
    store.set_local(
        StateKey::Pmk { client: mac_str(CLIENT), pmkid: SSID.into() },
        json!({"pmk": hex(&pmk), "msk": ""}),
        None,
    );
    // Simulate fleet-scale client state plus many PMK records.
    for i in 0..20_000u32 {
        let mac = format!("02:00:{:02x}:{:02x}:{:02x}:{:02x}",
            (i >> 24) as u8, (i >> 16) as u8, (i >> 8) as u8, i as u8);
        store.set_local(
            StateKey::UserField { client: mac.clone(), field: "last_seen".into() },
            json!(i),
            None,
        );
        store.set_local(
            StateKey::UserField { client: mac, field: "ipv4".into() },
            json!("10.0.0.1"),
            None,
        );
    }
    for i in 0..5_000u32 {
        let mac = format!("02:01:{:02x}:{:02x}:{:02x}:{:02x}",
            (i >> 24) as u8, (i >> 16) as u8, (i >> 8) as u8, i as u8);
        store.set_local(
            StateKey::Pmk { client: mac, pmkid: format!("ssid-{i}") },
            json!({"pmk": hex(&pmk), "msk": ""}),
            None,
        );
    }
    let body = json!({ "mac": mac_str(CLIENT), "iface": IFACE });
    let t0 = std::time::Instant::now();
    let resp = call(&store, AP2, "POST", "/v1/agent/pmksa/get", &body).await;
    let elapsed = t0.elapsed();
    assert!(elapsed < std::time::Duration::from_millis(5),
            "fleet-scale on-demand lookup took {elapsed:?}, want <5ms");
    assert_eq!(resp["pmksa"]["pmk"], hex(&pmk));
    // Unknown client still takes the client-only PMK index path, not a full
    // state snapshot.
    let body_unknown = json!({ "mac": "02:00:00:00:00:99", "iface": IFACE });
    let t0 = std::time::Instant::now();
    let resp = call(&store, AP2, "POST", "/v1/agent/pmksa/get", &body_unknown).await;
    let elapsed = t0.elapsed();
    assert!(elapsed < std::time::Duration::from_millis(5),
            "fleet-scale unknown-client lookup took {elapsed:?}, want <5ms");
    assert!(resp["pmksa"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_okc_and_keyed_ft_pmksa_distribution_storm() {
    let _eap_lock = crate::eap_relay::test_lock().await;
    let now = crate::now_ms();
    let pmk = [0x44u8; 32];
    let xxkey = [0x77u8; 32];
    // OKC: 256 concurrent clients distributing PMKSA to neighbor AP2.
    {
        let store = StateStore::new("okc-storm");
        set_profile(&store, AP1, "wpa2", "", false, true, false);
        set_profile(&store, AP2, "wpa2", "", false, true, false);
        place_aps(&store);
        for (ap, bssid) in [(AP1, &BSSID1), (AP2, &BSSID2)] {
            let body = json!([{ "ifname": IFACE, "mac": mac_str(bssid) }]);
            call(&store, ap, "POST", "/v1/agent/bss", &body).await;
        }
        const N: usize = 256;
        std::thread::scope(|scope| {
            for t in 0..8 {
                let store = &store;
                let pmk = &pmk;
                scope.spawn(move || {
                    for i in (t..N).step_by(8) {
                        let mac = format!("02:00:00:00:{:02x}:{:02x}", (i >> 8) as u8, i as u8);
                        store.set_local(
                            StateKey::Pmk { client: mac.clone(), pmkid: SSID.into() },
                            json!({"pmk": hex(pmk), "msk": ""}),
                            None,
                        );
                        store.set_local(
                            StateKey::UserField { client: mac.clone(), field: "ap".into() },
                            json!(AP1),
                            None,
                        );
                        store.set_local(
                            StateKey::UserField { client: mac.clone(), field: "iface".into() },
                            json!(IFACE),
                            None,
                        );
                        crate::okc::on_pmk_available(store, &mac, now);
                    }
                });
            }
        });
        for i in 0..N {
            let mac = format!("02:00:00:00:{:02x}:{:02x}", (i >> 8) as u8, i as u8);
            let pm = crate::okc::pmksa_for_target(&store, AP2, IFACE, &mac, now)
                .unwrap_or_else(|| panic!("missing OKC PMKSA for {mac}"));
            assert_eq!(pm["pmk"], hex(&pmk), "{pm}");
            assert_eq!(pm["iface"], IFACE, "{pm}");
        }
    }
    // Keyed FT: 128 concurrent clients preload XXKey PMKSA on neighbor AP2.
    {
        let store = StateStore::new("ft-storm");
        set_profile(&store, AP1, "wpa2", "", true, true, true);
        set_profile(&store, AP2, "wpa2", "", true, true, true);
        place_aps(&store);
        for (ap, bssid) in [(AP1, &BSSID1), (AP2, &BSSID2)] {
            let body = json!([{ "ifname": IFACE, "mac": mac_str(bssid) }]);
            call(&store, ap, "POST", "/v1/agent/bss", &body).await;
            call(&store, ap, "POST", "/v1/agent/keyed", &body).await;
        }
        const N: usize = 128;
        std::thread::scope(|scope| {
            for t in 0..8 {
                let store = &store;
                let xxkey = &xxkey;
                scope.spawn(move || {
                    for i in (t..N).step_by(8) {
                        let mac = format!("02:01:00:00:{:02x}:{:02x}", (i >> 8) as u8, i as u8);
                        store.set_local(
                            StateKey::UserField { client: mac.clone(), field: "ap".into() },
                            json!(AP1),
                            None,
                        );
                        store.set_local(
                            StateKey::UserField { client: mac.clone(), field: "iface".into() },
                            json!(IFACE),
                            None,
                        );
                        store.set_local(
                            StateKey::UserField { client: mac.clone(), field: "ft_xxkey".into() },
                            json!({"ssid": SSID, "xxkey": hex(xxkey), "ap": AP1, "iface": IFACE}),
                            None,
                        );
                        crate::okc::update_ft_pmksa(store, &mac, now);
                    }
                });
            }
        });
        for i in 0..N {
            let mac = format!("02:01:00:00:{:02x}:{:02x}", (i >> 8) as u8, i as u8);
            let pm = crate::okc::pmksa_for_target(&store, AP2, IFACE, &mac, now)
                .unwrap_or_else(|| panic!("missing FT PMKSA for {mac}"));
            assert_eq!(pm["pmk"], hex(&xxkey), "{pm}");
        }
    }
}
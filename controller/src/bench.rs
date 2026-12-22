//! Local microbenchmarks for controller hot paths.
//!
//! Run with `cargo bench --offline --bench controller` (from `controller/`).
//! The benchmark target calls [`run`]; it measures pure functions locally,
//! without needing APs, radios, or network traffic.

use crate::{config, dataplane, fleet, ptk, radius, splitmac, StateKey, StateStore};
use std::collections::HashMap;
use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

const FLEET_KDL: &str = include_str!("../../ansible/files/fleet.kdl");

fn measure(name: &str, bytes_per_op: usize, mut f: impl FnMut()) {
    // Warm up caches / branch predictors and calibrate iteration count.
    f();
    let mut iters: u64 = 1;
    let mut elapsed = Duration::ZERO;
    loop {
        let t = Instant::now();
        for _ in 0..iters {
            f();
        }
        elapsed = t.elapsed();
        if elapsed >= Duration::from_millis(30) || iters >= 2_000_000 {
            break;
        }
        iters = (iters * 2).min(2_000_000);
    }
    let ns_per_op = elapsed.as_secs_f64() * 1e9 / iters as f64;
    if bytes_per_op > 0 {
        let mb_s = (bytes_per_op as f64 * iters as f64) / elapsed.as_secs_f64() / 1_000_000.0;
        let mbps = mb_s * 8.0;
        println!(
            "{name:<44} {:>10.1} ns/op {:>9.1} MB/s {:>9.1} Mbps ({iters} iters)",
            ns_per_op, mb_s, mbps
        );
    } else {
        println!("{name:<44} {:>10.1} ns/op ({iters} iters)", ns_per_op);
    }
}

fn fixture_eth(len: usize) -> Vec<u8> {
    let mut eth = vec![0u8; len.max(14)];
    eth[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x21]);
    eth[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    for (i, b) in eth[14..].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31);
    }
    eth
}

fn fixture_tk(suite: &str) -> splitmac::TkEntry {
    splitmac::TkEntry {
        tk: [0x11u8; 16],
        aa: [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52],
        suite: suite.to_string(),
        tk_hex: "11".repeat(16),
    }
}

fn fixture_store() -> Arc<StateStore> {
    let store = Arc::new(StateStore::new("bench"));
    let aa = "6e:63:f8:51:d9:52";
    for i in 0..4u8 {
        let client = [0x02, 0, 0, 0, 0, 0x21 + i];
        ptk::store_tk(
            &store,
            &splitmac::mac_str(&client),
            aa,
            "wifictl-bench",
            true,
            &[0x11 + i; 16],
            if i % 2 == 0 { "ccmp" } else { "gcmp" },
        );
    }
    store
}

/// Run all local controller benchmarks.
pub fn run() {
    println!("wifictl-core local benchmarks (ns/op, lower is better)\n");

    let tk = [0x11u8; 16];
    let bssid = [0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x52];
    let sta = [0x02, 0x00, 0x00, 0x00, 0x00, 0x21];
    let src = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let dst = [0x02, 0x00, 0x00, 0x00, 0x00, 0x21];
    let eth1500 = fixture_eth(1500);
    let eth_ack = fixture_eth(66);
    let body1500 = &eth1500[12..];
    let ccmp_raw = ptk::build_downlink_frame_qos(
        &tk, 1, &bssid, &sta, &src, &dst, 0x10, 0, body1500,
    );
    let ccmp_raw_small = ptk::build_downlink_frame_qos(
        &tk, 1, &bssid, &sta, &src, &dst, 0x10, 0, &eth_ack[12..],
    );
    let entry_ccmp = fixture_tk("ccmp");
    let entry_gcmp = fixture_tk("gcmp");
    let amsdu_raw = splitmac::encrypt_downlink_amsdu_for_entry(
        &entry_ccmp,
        &[&eth_ack, &eth_ack, &eth_ack, &eth_ack],
        1,
        0x10,
        0,
    )
    .unwrap();

    // --- PTK / EAPoL / PMK derivation ---
    measure("ptk::pmk_from_psk", 0, || {
        black_box(ptk::pmk_from_psk("wifictl-lab-test-key", "wifictl-bench"));
    });
    let pmk = [0x33u8; 32];
    let anonce = [1u8; 32];
    let snonce = [2u8; 32];
    measure("ptk::derive_ptk", 0, || {
        black_box(ptk::derive_ptk(&pmk, &bssid, &sta, &anonce, &snonce));
    });
    let kck = [0x44u8; 16];
    let mic_frame = vec![0u8; 117];
    let mic = [0u8; 16];
    measure("ptk::verify_mic", 117, || {
        black_box(ptk::verify_mic(&kck, &mic_frame, &mic));
    });
    measure("ptk::store_tk", 0, || {
        let s = StateStore::new("b");
        ptk::store_tk(
            &s,
            "02:00:00:00:00:21",
            "6e:63:f8:51:d9:52",
            "ssid",
            true,
            &tk,
            "ccmp",
        );
    });

    // --- CCMP crypto / frame building ---
    measure("ptk::ccmp_encrypt_fc 1500B body", body1500.len(), || {
        black_box(ptk::ccmp_encrypt_fc(
            &tk, 0x4288, 1, &bssid, 0, &sta, &src, 0x10, body1500,
        ));
    });
    measure("ptk::ccmp_encrypt 1500B body", body1500.len(), || {
        black_box(ptk::ccmp_encrypt(
            &tk, 1, &bssid, 0, &sta, &src, 0x10, body1500,
        ));
    });
    measure("ptk::ccmp_decrypt 1500B frame", ccmp_raw.len(), || {
        black_box(ptk::ccmp_decrypt(&tk, &ccmp_raw).unwrap());
    });
    measure("ptk::ccmp_decrypt_pn 1500B frame", ccmp_raw.len(), || {
        black_box(ptk::ccmp_decrypt_pn(&tk, &ccmp_raw).unwrap());
    });
    measure("ptk::build_downlink_frame_qos 1500B", 1500, || {
        black_box(ptk::build_downlink_frame_qos(
            &tk, 1, &bssid, &sta, &src, &dst, 0x10, 0, body1500,
        ));
    });
    let amsdu_plain = vec![0xaa; 240];
    measure("ptk::build_downlink_frame_amsdu_qos 240B", 240, || {
        black_box(ptk::build_downlink_frame_amsdu_qos(
            &tk, 1, &bssid, &sta, &src, 0x10, 0, &amsdu_plain,
        ));
    });

    // --- GCMP crypto / frame building ---
    measure("ptk::gcmp_encrypt 1500B body", body1500.len(), || {
        black_box(ptk::gcmp_encrypt(
            &tk, 1, &bssid, 0, &sta, &src, 0x10, body1500,
        ));
    });
    measure("ptk::build_downlink_frame_gcmp_qos 1500B", 1500, || {
        black_box(ptk::build_downlink_frame_gcmp_qos(
            &tk, 1, &bssid, &sta, &src, &dst, 0x10, 0, body1500,
        ));
    });
    measure("ptk::build_downlink_frame_gcmp_amsdu 240B", 240, || {
        black_box(ptk::build_downlink_frame_gcmp_amsdu_qos(
            &tk, 1, &bssid, &sta, &src, 0x10, 0, &amsdu_plain,
        ));
    });

    // --- Split-MAC dataplane helpers ---
    measure("splitmac::wrap_raw_80211 1500B", ccmp_raw.len() + 14, || {
        black_box(splitmac::wrap_raw_80211(&ccmp_raw, &bssid));
    });
    let wrapped = splitmac::wrap_raw_80211(&ccmp_raw, &bssid);
    measure("splitmac::unwrap_raw_80211 1500B", wrapped.len(), || {
        black_box(splitmac::unwrap_raw_80211(&wrapped).unwrap());
    });
    measure("splitmac::uplink_client_mac", 0, || {
        black_box(splitmac::uplink_client_mac(&ccmp_raw).unwrap());
    });
    measure("splitmac::encrypt_downlink_for_entry 1500B", 1500, || {
        black_box(
            splitmac::encrypt_downlink_for_entry(&entry_ccmp, &eth1500, 1, 0x10, 0).unwrap(),
        );
    });
    measure("splitmac::encrypt_downlink_amsdu 4x66B", 4 * 66, || {
        black_box(
            splitmac::encrypt_downlink_amsdu_for_entry(
                &entry_ccmp,
                &[&eth_ack, &eth_ack, &eth_ack, &eth_ack],
                1,
                0x10,
                0,
            )
            .unwrap(),
        );
    });
    measure("splitmac::encrypt_downlink gcmp 1500B", 1500, || {
        black_box(
            splitmac::encrypt_downlink_for_entry(&entry_gcmp, &eth1500, 1, 0x10, 0).unwrap(),
        );
    });
    measure("splitmac::decrypt_uplink single 1500B", ccmp_raw.len(), || {
        black_box(
            splitmac::decrypt_uplink_frames_with_entry(&ccmp_raw, &entry_ccmp).unwrap(),
        );
    });
    measure("splitmac::decrypt_uplink A-MSDU 4x66B", amsdu_raw.len(), || {
        black_box(
            splitmac::decrypt_uplink_frames_with_entry(&amsdu_raw, &entry_ccmp).unwrap(),
        );
    });
    measure("splitmac::decrypt_uplink small 66B", ccmp_raw_small.len(), || {
        black_box(
            splitmac::decrypt_uplink_frames_with_entry(&ccmp_raw_small, &entry_ccmp).unwrap(),
        );
    });

    // --- Chunk reassembly (AP raw hook chunking >1900B) ---
    let mut chunk0 = vec![0u8; 10 + 1000];
    chunk0[0..2].copy_from_slice(&splitmac::FRAG_MAGIC);
    chunk0[2..4].copy_from_slice(&7u16.to_be_bytes());
    chunk0[4] = 0;
    chunk0[6..8].copy_from_slice(&0u16.to_be_bytes());
    chunk0[8..10].copy_from_slice(&2000u16.to_be_bytes());
    let mut chunk1 = chunk0.clone();
    chunk1[6..8].copy_from_slice(&1000u16.to_be_bytes());
    let mut reasm = splitmac::ChunkReassembler::new();
    measure("splitmac::ChunkReassembler 2x1000B", 2000, || {
        black_box(reasm.push(&chunk0, 1).unwrap());
        black_box(reasm.push(&chunk1, 1).unwrap());
    });

    // --- Dataplane pure helpers ---
    let mut tx = dataplane::ClientTx::default();
    measure("dataplane::ClientTx::next", 0, || {
        black_box(tx.next("tk", 1_000));
    });
    measure("dataplane::amsdu_subframe_plain_len 66B", 0, || {
        black_box(dataplane::amsdu_subframe_plain_len(&eth_ack));
    });
    measure("dataplane::is_amsdu_candidate 66B", 0, || {
        black_box(dataplane::is_amsdu_candidate(&eth_ack));
    });
    let mut client_ifaces = HashMap::new();
    client_ifaces.insert(sta, "gre-eth0.102".to_string());
    let mut active_ifaces = HashMap::new();
    active_ifaces.insert("gre-eth0.102".to_string(), 7);
    active_ifaces.insert("gre-eth1.102".to_string(), 8);
    measure("dataplane::target_ifindices learned", 0, || {
        black_box(dataplane::target_ifindices(
            &sta,
            &client_ifaces,
            &active_ifaces,
        ));
    });
    let store = fixture_store();
    let now = crate::now_ms();
    measure("splitmac::lookup_tk", 0, || {
        black_box(splitmac::lookup_tk(&store, "02:00:00:00:00:21", now).unwrap());
    });
    measure("splitmac::list_tks (4 clients)", 0, || {
        black_box(splitmac::list_tks(&store, now));
    });
    measure("dataplane::downlink_recipients unicast", 0, || {
        black_box(dataplane::downlink_recipients(&store, &sta, now));
    });
    measure("dataplane::downlink_recipients multicast", 0, || {
        black_box(dataplane::downlink_recipients(&store, &[0xff; 6], now));
    });

    // --- State store ---
    let key = StateKey::UserField {
        client: "02:00:00:00:00:21".into(),
        field: "tk".into(),
    };
    measure("StateStore::get", 0, || {
        black_box(store.get(&key, now).unwrap());
    });
    measure("StateStore::set_local+drain", 0, || {
        black_box(store.set_local(key.clone(), serde_json::json!("v"), None));
        black_box(store.drain_pending(1));
    });
    measure("StateStore::snapshot (4 clients)", 0, || {
        black_box(store.snapshot(now));
    });

    // --- Fleet/config parsing and rendering ---
    measure("fleet::parse_kdl fleet.kdl", FLEET_KDL.len(), || {
        black_box(fleet::parse_kdl(FLEET_KDL).unwrap());
    });
    let parsed = fleet::parse_kdl(FLEET_KDL).unwrap();
    measure("config::validate_fleet fleet.kdl", 0, || {
        black_box(config::validate_fleet(&parsed).unwrap());
    });
    measure("fleet::render_kdl fleet.kdl", 0, || {
        black_box(fleet::render_kdl(&parsed).unwrap());
    });
    let overlay = "ssid-profiles {\n    ssid-profile \"dev-local-2g\" {\n        key \"k2\"\n    }\n}\n";
    measure("config::merge_config_text overlay", 0, || {
        black_box(config::merge_config_text(FLEET_KDL, overlay).unwrap());
    });
    measure("config::set_config_path site.name", 0, || {
        black_box(config::set_config_path(FLEET_KDL, "site.name", "bench").unwrap());
    });
    let rendered = fleet::render_kdl(&parsed).unwrap();
    measure("config::render_set_commands", rendered.len(), || {
        black_box(config::render_set_commands(&rendered).unwrap());
    });

    // --- RADIUS ---
    let mut packet = radius::Packet {
        code: radius::ACCESS_REQUEST,
        id: 1,
        authenticator: [0u8; 16],
        attrs: vec![
            radius::Attribute {
                typ: radius::ATTR_USER_NAME,
                value: b"user".to_vec(),
            },
            radius::Attribute {
                typ: radius::ATTR_CALLED_STATION_ID,
                value: b"6e-63-f8-51-d9-52:wifictl-bench".to_vec(),
            },
        ],
    };
    radius::sign_request_authenticator(&mut packet, b"secret");
    let encoded = packet.encode();
    measure("radius::Packet::parse", encoded.len(), || {
        black_box(radius::Packet::parse(&encoded).unwrap());
    });
    measure("radius::Packet::encode", encoded.len(), || {
        black_box(packet.encode());
    });
    measure("radius::verify_request_authenticator", 0, || {
        black_box(radius::verify_request_authenticator(&packet, b"secret"));
    });
    measure("radius::derive_pmkid", 0, || {
        black_box(radius::derive_pmkid(&pmk, &bssid, &sta));
    });
    let request_auth = [0x55u8; 16];
    measure("radius::encrypt_user_password", 0, || {
        black_box(radius::encrypt_user_password(b"password", b"secret", &request_auth));
    });
    let encrypted = radius::encrypt_user_password(b"password", b"secret", &request_auth);
    measure("radius::decrypt_user_password", 0, || {
        black_box(radius::decrypt_user_password(&encrypted, b"secret", &request_auth).unwrap());
    });
}

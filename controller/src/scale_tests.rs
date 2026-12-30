//! Controller scale tests: 80k active clients, full association + EAP +
//! DHCP/RS/RA hot paths. These drive the controller routes directly (not an
//! AP process) so they measure controller state/relay cost only.

use crate::StateStore;
use crate::agent_bus_pb::{ClientAssocReport, FingerprintEvent, FingerprintReport};
use crate::proxy_integration_tests::{
    client_ll, dhcpv4_ack_frame, dhcpv4_frame, dhcpv6_frame, DHCPV6_ALL_SERVERS_IP,
    DHCPV6_ALL_SERVERS_MAC, DHCPV6_CONTROLLER_LL, DHCPV6_SERVER_LL, TEST_ROUTER_MAC,
};
use prost::Message as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ACTIVE_CLIENTS: usize = 80_000;
const AUTH_CLIENTS: usize = 2_000;
const EAP_ROUNDS: usize = 6;
const AP_CN: &str = "ap1";
const IFACE: &str = "w2v5";
const BSSID: [u8; 6] = [0x02, 0xaa, 0xbb, 0x00, 0x00, 0x10];
const RELAY_SECRET: &[u8] = b"relay-test-secret";
const VLAN_ID: u16 = 100;
const ASSOC_MONO_BASE_MS: u64 = 1_000;
const DHCP_FIRST_OBSERVATION_OFFSET_MS: u64 = 1;
const BENCH_CONTROL_PLANE_WORKERS: usize = 4;

fn client_mac(index: usize) -> [u8; 6] {
    [0x02, 0xaa, 0xbb, 0x00, (index >> 8) as u8, index as u8]
}

fn mac_str(mac: impl std::borrow::Borrow<[u8; 6]>) -> String {
        let mac = std::borrow::Borrow::<[u8; 6]>::borrow(&mac);
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn eap_identity(id: u8) -> Vec<u8> {
    let mut e = vec![2, id, 0, 0, 1];
    e.extend_from_slice(b"walter");
    let len = e.len() as u16;
    e[2..4].copy_from_slice(&len.to_be_bytes());
    e
}

fn eap_response(id: u8, method: u8, round: usize) -> Vec<u8> {
    let mut payload = vec![id, method];
    payload.extend_from_slice(&(round as u16).to_be_bytes());
    let mut e = vec![2, id, 0, 0, method];
    e.extend_from_slice(&payload[2..]);
    let len = e.len() as u16;
    e[2..4].copy_from_slice(&len.to_be_bytes());
    e
}

fn seed_active_clients(store: &StateStore, now: u64) {
    // 80k live clients, each with the state an active associated client has.
    let tk = serde_json::json!({
        "kck_verified": true,
        "tk": "11".repeat(16),
        "aa": mac_str(BSSID),
        "suite": "ccmp",
        "at_ms": now,
    });
    for i in 0..ACTIVE_CLIENTS {
        let mac = mac_str(client_mac(i));
        let v4 = format!("10.{}.{}.{}", 100 + (i >> 16), (i >> 8) & 0xff, (i & 0xff) % 254 + 1);
        let v6 = format!("2001:db8:100::{:x}", i + 1);
        let session_id = format!("{:016x}", i + 1);
        for (field, value) in [
            ("ap", serde_json::json!(AP_CN)),
            ("iface", serde_json::json!(IFACE)),
            ("vlan", serde_json::json!(100)),
            ("ipv4", serde_json::json!(v4)),
            ("ipv6", serde_json::json!(v6)),
            ("owner", serde_json::json!("controller0")),
            ("band", serde_json::json!("2g")),
            ("last_seen", serde_json::json!(now)),
            ("tk", tk.clone()),
            // Active clients already have a completed identity/accounting
            // session from their original join; reauthentication replaces
            // only the EAP key material/M1, not identity or accounting Start.
            ("identity", serde_json::json!({
                "radius_user": "walter",
                "outer_identity": "walter",
            })),
            ("eap_auth_at", serde_json::json!(now.saturating_sub(60_000))),
            ("acct", serde_json::json!({
                "session_id": session_id,
                "ap": AP_CN,
                "bssid": mac_str(BSSID),
                "ssid": "wavetail-eap",
                "started_ms": now.saturating_sub(60_000),
                "base_in": 0,
                "base_out": 0,
                "last_ms": now,
                "in_octets": 0,
                "out_octets": 0,
                "open": true,
            })),
            ("radius_session", serde_json::json!({
                "status": "Start",
                "acct_session_id": session_id,
                "input_octets": 0,
                "output_octets": 0,
                "session_time_s": 60,
            })),
        ] {
            store.replace_local(
                crate::StateKey::UserField { client: mac.clone(), field: field.into() },
                value,
                Some(now + 3_600_000),
            );
        }
    }
}

fn seed_ap(store: &StateStore) {
    store.set_local(
        crate::StateKey::UserField { client: "ha".into(), field: "controllers".into() },
        serde_json::json!(["controller0"]),
        None,
    );
    store.set_local(
        crate::StateKey::UserField {
            client: "controller:controller0".into(),
            field: "uplink".into(),
        },
        serde_json::json!(true),
        None,
    );
    store.set_local(
        crate::StateKey::UserField { client: format!("ap:{AP_CN}"), field: "pair".into() },
        serde_json::json!(["controller0"]),
        None,
    );
    store.set_local(
        crate::StateKey::UserField { client: format!("ap:{AP_CN}"), field: "fleet".into() },
        serde_json::json!({}),
        None,
    );
    store.set_local(
        crate::StateKey::UserField { client: format!("ap:{AP_CN}"), field: "keyed_bss".into() },
        serde_json::json!({IFACE: mac_str(BSSID)}),
        None,
    );
    store.set_local(
        crate::StateKey::UserField { client: format!("ap:{AP_CN}"), field: "bss_map".into() },
        serde_json::json!({IFACE: mac_str(BSSID)}),
        None,
    );
    store.set_local(
        crate::StateKey::UserField {
            client: format!("ap:{AP_CN}"),
            field: "profile:default_radio0".into(),
        },
        serde_json::json!({
            "ifaces": "default_radio0",
            "ifname": IFACE,
            "profile_name": "wavetail-eap",
            "ssid": "wavetail-eap",
            "encryption": "wpa2",
            "key": "",
            "controller_handshake": true,
            "ft": true,
            "okc": true,
        }),
        None,
    );
}

fn round_eap(index: usize, round: usize) -> Vec<u8> {
    if round == 0 {
        eap_identity(round as u8 + 1)
    } else {
        let method = match (index + round) % 3 {
            0 => 21,
            1 => 6,
            _ => 26,
        };
        eap_response(round as u8 + 1, method, round)
    }
}

async fn route_proto_raw(store: &StateStore, path: &str, body: &[u8]) -> Vec<u8> {
    let resp = crate::api::route_proto(
        store,
        "POST",
        path,
        body,
        false,
        Some(AP_CN),
        None,
        None,
    )
    .await;
    assert!(
        resp.starts_with(b"HTTP/1.1 200"),
        "{path}: {}",
        String::from_utf8_lossy(&resp)
    );
    resp
}

fn client_ipv4(index: usize) -> [u8; 4] {
    [10, 100, ((index >> 8) & 0xff) as u8, ((index & 0xff) % 254 + 1) as u8]
}

fn assoc_body(index: usize) -> Vec<u8> {
    let report = ClientAssocReport {
        mac: mac_str(client_mac(index)),
        vlan: i32::from(VLAN_ID),
        band: "2g".into(),
        ssid: "wavetail-eap".into(),
        iface: IFACE.into(),
        authorized: false,
        new_assoc: true,
        assoc_mono_ms: ASSOC_MONO_BASE_MS,
        sent_mono_ms: ASSOC_MONO_BASE_MS,
        authorized_mono_ms: 0,
        boot_id: String::new(),
        ft: false,
        akm: 0,
        psk_name: String::new(),
    };
    report.encode_to_vec()
}

async fn send_assoc_body(store: &StateStore, body: &[u8]) {
    let _ = route_proto_raw(store, "/v1/agent/client", body).await;
}

fn dhcp_complete_body(index: usize) -> Vec<u8> {
    let mac = client_mac(index);
    let xid = 0x1000_0000u32 + index as u32;
    let discover = dhcpv4_frame(1, 1, mac, xid);
    let offer = dhcpv4_frame(2, 2, mac, xid);
    let request = dhcpv4_frame(1, 3, mac, xid);
    let ack = dhcpv4_ack_frame(mac, xid, client_ipv4(index));
    let mut ll = client_ll(0);
    ll[14] = ((index >> 8) & 0xff) as u8;
    ll[15] = (index & 0xff) as u8;
    let solicit = dhcpv6_frame(
        1,
        mac,
        mac,
        ll,
        DHCPV6_ALL_SERVERS_MAC,
        DHCPV6_ALL_SERVERS_IP,
        546,
        547,
    );
    let advertise = dhcpv6_frame(
        2,
        mac,
        TEST_ROUTER_MAC,
        DHCPV6_SERVER_LL,
        [0x02, 0, 0, 0, 0, 0xc0],
        DHCPV6_CONTROLLER_LL,
        547,
        546,
    );
    let request6 = dhcpv6_frame(
        3,
        mac,
        mac,
        ll,
        DHCPV6_ALL_SERVERS_MAC,
        DHCPV6_ALL_SERVERS_IP,
        546,
        547,
    );
    let reply6 = dhcpv6_frame(
        7,
        mac,
        TEST_ROUTER_MAC,
        DHCPV6_SERVER_LL,
        [0x02, 0, 0, 0, 0, 0xc0],
        DHCPV6_CONTROLLER_LL,
        547,
        546,
    );
    let events = [
        ("dhcpv4", discover),
        ("dhcpv4", offer),
        ("dhcpv4", request),
        ("dhcpv4", ack),
        ("dhcpv6", solicit),
        ("dhcpv6", advertise),
        ("dhcpv6", request6),
        ("dhcpv6", reply6),
    ]
    .into_iter()
    .enumerate()
    .map(|(offset, (kind, frame))| FingerprintEvent {
        r#type: kind.into(),
        vlan: u32::from(VLAN_ID),
        observed_mono_ms: Some(
            ASSOC_MONO_BASE_MS + DHCP_FIRST_OBSERVATION_OFFSET_MS + offset as u64,
        ),
        frame,
    })
    .collect();
    let report = FingerprintReport { events };
    report.encode_to_vec()
}

async fn send_dhcp_complete_body(store: &StateStore, body: &[u8]) {
    let _ = route_proto_raw(store, "/v1/agent/fingerprint", body).await;
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).map(|v| v == "1" || v == "true").unwrap_or(false)
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

async fn full_auth_client(
    store: &Arc<StateStore>,
    index: usize,
    assoc_bodies: &Arc<Vec<Vec<u8>>>,
    dhcp_bodies: &Arc<Vec<Vec<u8>>>,
) -> (Duration, Duration, Duration) {
    let client = client_mac(index);
    let t0 = Instant::now();
    if !env_flag("SCALE_SKIP_ASSOC") {
        send_assoc_body(store, &assoc_bodies[index]).await;
    }
    let t_assoc = t0.elapsed();

    let t1 = Instant::now();
    let rounds = env_usize("SCALE_EAP_ROUNDS", EAP_ROUNDS);
    if !env_flag("SCALE_SKIP_EAP") {
        for round in 0..rounds {
            // Mix the outer EAP method types across TTLS/GTC/PAP-style flows.
            let eap = if round == 0 {
                eap_identity(round as u8 + 1)
            } else {
                let method = match (index + round) % 3 {
                    0 => 21, // EAP-TTLS
                    1 => 6,  // EAP-GTC
                    _ => 26, // EAP-MSCHAPv2/PAP-style inner relay
                };
                eap_response(round as u8 + 1, method, round)
            };
            let out = crate::eap_relay::submit_owned(
                store.clone(), AP_CN, IFACE, client, BSSID, eap,
            )
            .await;
            if round + 1 == rounds {
                assert!(!out.is_empty(), "final EAP round must emit EAP-Success/M1");
            }
        }
    }

    let t_eap = t1.elapsed();
    let t2 = Instant::now();
    if !env_flag("SCALE_SKIP_DHCP") {
        send_dhcp_complete_body(store, &dhcp_bodies[index]).await;
    }
    (t_assoc, t_eap, t2.elapsed())
}

#[test]
fn controller_full_auth_storm_with_80k_active_clients() {
    let workers = env_usize("SCALE_WORKERS", BENCH_CONTROL_PLANE_WORKERS);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(controller_full_auth_storm_body());
}

async fn controller_full_auth_storm_body() {
    let _g = crate::eap_relay::test_lock().await;
    crate::eap_relay::test_reset();
    let store = Arc::new(StateStore::new("controller0"));
    let now = crate::now_ms();
    seed_ap(&store);
    seed_active_clients(&store, now);

    let auth_clients = env_usize("SCALE_AUTH_CLIENTS", AUTH_CLIENTS);
    let eap_rounds = env_usize("SCALE_EAP_ROUNDS", EAP_ROUNDS);
    let (mock, mock_addr, _peak, stop) =
        crate::eap_relay::eap_relay_tests::spawn_concurrent_radius(
            auth_clients,
            eap_rounds,
            0,
        );
    crate::eap_relay::init(crate::eap_relay::EapRelayConfig {
        upstream: mock_addr,
        acct_upstream: mock_addr,
        secret: Arc::new(RELAY_SECRET.to_vec()),
        nas_identifier: "test-nas".into(),
        timeout: Duration::from_secs(10),
    });

    fn process_cpu_ns() -> u64 {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
        if rc == 0 {
            (ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64
        } else {
            0
        }
    }
    crate::eap_relay::eap_relay_tests::prewarm_session_sockets(auth_clients);
    let assoc_bodies = Arc::new((0..auth_clients).map(assoc_body).collect::<Vec<_>>());
    let dhcp_bodies = Arc::new((0..auth_clients).map(dhcp_complete_body).collect::<Vec<_>>());
    let cpu0 = process_cpu_ns();
    let main_cpu0 = crate::eap_relay::thread_cpu_ns();
    let start = Instant::now();
    let mut sum_assoc = Duration::ZERO;
    let mut sum_eap = Duration::ZERO;
    let mut sum_dhcp = Duration::ZERO;
    if env_flag("SCALE_PURE_ASYNC") {
        use std::sync::atomic::{AtomicUsize, Ordering};
        assert!(auth_clients <= 0x1_0000, "client MAC index exceeds 16 bits");
        let skip_assoc = env_flag("SCALE_SKIP_ASSOC");
        let skip_eap = env_flag("SCALE_SKIP_EAP");
        let skip_dhcp = env_flag("SCALE_SKIP_DHCP");
        let notify = crate::eap_relay::async_completion_notify();
        let done_count = Arc::new(AtomicUsize::new(0));
        if !skip_eap {
            let rounds_done: Arc<Vec<AtomicUsize>> =
                Arc::new((0..auth_clients).map(|_| AtomicUsize::new(0)).collect());
            let hook_rounds = rounds_done.clone();
            let hook_store = store.clone();
            let hook_done = done_count.clone();
            let hook_dhcp_bodies = dhcp_bodies.clone();
            let hook_runtime = tokio::runtime::Handle::current();
            let hook: Arc<dyn Fn([u8; 6]) + Send + Sync> = Arc::new(move |client: [u8; 6]| {
                let index = ((client[4] as usize) << 8) | client[5] as usize;
                let Some(rounds) = hook_rounds.get(index) else {
                    return;
                };
                let done = rounds.fetch_add(1, Ordering::Relaxed) + 1;
                if done < eap_rounds {
                    let ok = crate::eap_relay::submit_async(
                        hook_store.clone(),
                        AP_CN.to_string(),
                        IFACE.to_string(),
                        client,
                        BSSID,
                        round_eap(index, done),
                    );
                    if !ok {
                        eprintln!("submit_async rejected client {index} round {done}");
                    }
                } else if skip_dhcp {
                    hook_done.fetch_add(1, Ordering::Relaxed);
                    notify.notify_one();
                } else {
                    let store = hook_store.clone();
                    let done_count = hook_done.clone();
                    let dhcp_bodies = hook_dhcp_bodies.clone();
                    hook_runtime.spawn(async move {
                        send_dhcp_complete_body(&store, &dhcp_bodies[index]).await;
                        done_count.fetch_add(1, Ordering::Relaxed);
                        notify.notify_one();
                    });
                }
            });
            crate::eap_relay::set_async_completion_hook(Some(hook));
        }
        if skip_assoc && !skip_eap {
            for i in 0..auth_clients {
                let ok = crate::eap_relay::submit_async(
                    store.clone(),
                    AP_CN.to_string(),
                    IFACE.to_string(),
                    client_mac(i),
                    BSSID,
                    round_eap(i, 0),
                );
                assert!(ok, "submit_async rejected client {i} round 0");
            }
        } else {
            for i in 0..auth_clients {
                let store = store.clone();
                let done_count = done_count.clone();
                let assoc_bodies = assoc_bodies.clone();
                let dhcp_bodies = dhcp_bodies.clone();
                tokio::spawn(async move {
                    if !skip_assoc {
                        send_assoc_body(&store, &assoc_bodies[i]).await;
                    }
                    if skip_eap {
                        if !skip_dhcp {
                            send_dhcp_complete_body(&store, &dhcp_bodies[i]).await;
                        }
                        done_count.fetch_add(1, Ordering::Relaxed);
                        notify.notify_one();
                    } else {
                        let ok = crate::eap_relay::submit_async(
                            store.clone(),
                            AP_CN.to_string(),
                            IFACE.to_string(),
                            client_mac(i),
                            BSSID,
                            round_eap(i, 0),
                        );
                        assert!(ok, "submit_async rejected client {i} round 0");
                    }
                });
            }
        }
        while done_count.load(Ordering::Relaxed) < auth_clients {
            let notified = notify.notified();
            if done_count.load(Ordering::Relaxed) >= auth_clients {
                break;
            }
            notified.await;
        }
        if !skip_eap {
            crate::eap_relay::set_async_completion_hook(None);
        }
    } else {
        let mut tasks = Vec::with_capacity(auth_clients);
        for i in 0..auth_clients {
            let store = store.clone();
            let assoc_bodies = assoc_bodies.clone();
            let dhcp_bodies = dhcp_bodies.clone();
            tasks.push(tokio::spawn(async move {
                full_auth_client(&store, i, &assoc_bodies, &dhcp_bodies).await
            }));
        }
        for task in tasks {
            let (a, e, d) = task.await.unwrap();
            sum_assoc += a;
            sum_eap += e;
            sum_dhcp += d;
        }
    }
    let elapsed = start.elapsed();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    mock.join().unwrap();
    let cpu_ns = process_cpu_ns().saturating_sub(cpu0);
    let main_cpu_ns = crate::eap_relay::thread_cpu_ns().saturating_sub(main_cpu0);
    let mock_cpu_ns = crate::eap_relay::MOCK_THREAD_CPU_NS.load(std::sync::atomic::Ordering::Relaxed);
    eprintln!(
        "cpu totals: process={}ms main={}ms mock={}ms ctrl={}ms elapsed={}ms",
        cpu_ns / 1_000_000,
        main_cpu_ns / 1_000_000,
        mock_cpu_ns / 1_000_000,
        cpu_ns.saturating_sub(main_cpu_ns).saturating_sub(mock_cpu_ns) / 1_000_000,
        elapsed.as_millis()
    );
    eprintln!(
        "phase totals: assoc={sum_assoc:?} eap={sum_eap:?} dhcp={sum_dhcp:?}"
    );
    let mp = crate::eap_relay::MOCK_PACKETS.load(std::sync::atomic::Ordering::Relaxed).max(1);
    eprintln!(
        "handle totals: build={}us exchange={}us verify={}us accept={}us total={}us",
        crate::eap_relay::HANDLE_BUILD_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::HANDLE_EXCHANGE_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::HANDLE_VERIFY_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::HANDLE_ACCEPT_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::HANDLE_TOTAL_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
    );
    eprintln!(
        "detail totals: setup={}us encode={}us cap_extract={}us cap_derive={}us cap_json={}us okc_derive={}us okc_json={}us okc_misc={}us acct_wire={}us acct_store={}us",
        crate::eap_relay::SETUP_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::ENCODE_REQ_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::CAP_EXTRACT_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::CAP_DERIVE_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::CAP_JSON_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::OKC_DERIVE_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::OKC_JSON_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::OKC_MISC_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::ACCT_WIRE_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::ACCT_STORE_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
    );
    eprintln!(
        "reactor totals: used={} fallback={} io={}us send_calls={} send_msgs={} recv_calls={} recv_msgs={}",
        crate::eap_relay::REACTOR_USED.load(std::sync::atomic::Ordering::Relaxed),
        crate::eap_relay::REACTOR_FALLBACK.load(std::sync::atomic::Ordering::Relaxed),
        crate::eap_relay::REACTOR_IO_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::REACTOR_SEND_CALLS.load(std::sync::atomic::Ordering::Relaxed),
        crate::eap_relay::REACTOR_SEND_MSGS.load(std::sync::atomic::Ordering::Relaxed),
        crate::eap_relay::REACTOR_RECV_CALLS.load(std::sync::atomic::Ordering::Relaxed),
        crate::eap_relay::REACTOR_RECV_MSGS.load(std::sync::atomic::Ordering::Relaxed),
    );
    eprintln!(
        "state totals: writes={} time={}us acct_task={}us",
        crate::eap_relay::STATE_WRITES.load(std::sync::atomic::Ordering::Relaxed),
        crate::eap_relay::STATE_WRITE_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::ACCT_TASK_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
    );
    eprintln!(
        "accept totals: policy={}us pmk={}us okc={}us m1={}us acct={}us sock_create={}us",
        crate::eap_relay::ACC_POLICY_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::ACC_PMK_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::ACC_OKC_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::ACC_M1_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::ACC_ACCT_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::SOCK_CREATE_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
    );
    eprintln!(
        "mock totals: packets={} process={}us drain={}us send={}us",
        mp,
        crate::eap_relay::MOCK_PROCESS_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::MOCK_DRAIN_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
        crate::eap_relay::MOCK_SEND_NS.load(std::sync::atomic::Ordering::Relaxed) / 1000,
    );
    if !env_flag("SCALE_SKIP_ASSOC")
        && !env_flag("SCALE_SKIP_EAP")
        && !env_flag("SCALE_SKIP_DHCP")
    {
        let at = crate::now_ms();
        for i in 0..auth_clients {
            let mac = mac_str(client_mac(i));
            for field in ["dhcpv4_ack", "dhcpv6_reply"] {
                assert!(
                    store
                        .get(
                            &crate::StateKey::UserField {
                                client: mac.clone(),
                                field: field.into(),
                            },
                            at,
                        )
                        .is_some(),
                    "client {i} missing {field}",
                );
            }
        }
    }
    crate::eap_relay::test_reset();

    let rate = auth_clients as f64 / elapsed.as_secs_f64();
    eprintln!(
        "controller full-auth storm: {auth_clients} clients, {eap_rounds} EAP rounds, \
         {ACTIVE_CLIENTS} active: {elapsed:?} ({rate:.0} auth/s)"
    );
    let limit = if cfg!(debug_assertions) {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(5)
    };
    assert!(
        elapsed < limit,
        "controller full-auth storm took {elapsed:?} ({rate:.0} auth/s); target < {limit:?}"
    );
}

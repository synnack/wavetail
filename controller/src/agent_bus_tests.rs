#[cfg(test)]
mod tests {
    use crate::agent_bus::{agent_by_cn, push_to_agents, read_msg, serve_session, write_msg, AgentBusMessage, PROTO};
    use crate::StateStore;
    use std::sync::Arc;
    use tokio::io::{AsyncRead, AsyncWrite};

    /// A minimal in-memory framed duplex pipe: anything written to one end
    /// becomes readable at the other, preserving frame boundaries via the
    /// length prefix (the codec reads exact lengths, so tokio's duplex
    /// stream suffices directly).
    fn connect_pair() -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
        tokio::io::duplex(64 * 1024)
    }

    async fn write_to<S: AsyncWrite + Unpin>(w: &mut S, msg: &AgentBusMessage) {
        write_msg(w, msg).await.unwrap();
    }

    async fn read_from<S: AsyncRead + Unpin>(r: &mut S) -> AgentBusMessage {
        read_msg(r).await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn handshake_requires_matching_cn_and_proto() {
        let (client, server) = connect_pair();
        let store = Arc::new(StateStore::new("controller0"));
        tokio::spawn(serve_session(server, store, "ap-1".into(), false));
        let mut c = client;

        // Wrong CN: server drops the connection without a Hello back.
        write_to(&mut c, &AgentBusMessage::Hello { ap: "other".into(), proto: PROTO }).await;
        let gone = tokio::time::timeout(std::time::Duration::from_millis(500), read_msg(&mut c)).await;
        assert!(matches!(gone, Err(_) | Ok(Err(_) | Ok(None))), "mismatched CN must be dropped");

        // Right CN + proto: Hello comes back.
        let (client, server) = connect_pair();
        let store = Arc::new(StateStore::new("controller0"));
        tokio::spawn(serve_session(server, store, "ap-1".into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: "ap-1".into(), proto: PROTO }).await;
        let reply = read_from(&mut c).await;
        assert_eq!(
            reply,
            AgentBusMessage::Hello { ap: "controller0".into(), proto: PROTO },
            "server confirms handshake"
        );
    }

    #[tokio::test]
    async fn request_is_answered_with_correlated_response() {
        const CN: &str = "ap-1-resp";
        let (client, server) = connect_pair();
        let store = Arc::new(StateStore::new("controller0"));
        store.set_local(
            crate::StateKey::UserField { client: format!("ap:{CN}"), field: "profile:default_radio0".into() },
            serde_json::json!({"ssid": "wavetail-lab", "encryption": "psk2", "key": "secret"}),
            None,
        );
        tokio::spawn(serve_session(server, store, CN.into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await; // server hello

        write_to(
            &mut c,
            &AgentBusMessage::Request {
                id: 42,
                method: "GET".into(),
                path: "/v1/agent/desired".into(),
                body: Vec::new(),
            },
        )
        .await;
        let resp = read_from(&mut c).await;
        match resp {
            AgentBusMessage::Response { id, status, body } => {
                assert_eq!(id, 42, "correlation id preserved");
                assert_eq!(status, "200 OK");
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(v["profiles"][0]["ssid"], "wavetail-lab", "route() body passed through");
            }
            other => panic!("expected Response, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn typed_protobuf_request_routes_hot_agent_api() {
        use crate::agent_bus_pb as pb;
        use prost::Message as _;
        const CN: &str = "ap-1-pb";
        let (client, server) = connect_pair();
        let store = Arc::new(StateStore::new("controller0"));
        tokio::spawn(serve_session(server, store, CN.into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await;

        let bind = pb::BindingReport {
            mac: "02:00:00:00:00:11".into(),
            ipv4: "10.0.0.11".into(),
            ipv6: String::new(),
            ap_ip: String::new(),
            ttl_ms: 0,
        };
        write_to(
            &mut c,
            &AgentBusMessage::RequestPb {
                id: 101,
                method: "POST".into(),
                path: "/v1/agent/binding".into(),
                body: bind.encode_to_vec(),
            },
        )
        .await;
        match read_from(&mut c).await {
            AgentBusMessage::Response { id, status, body } => {
                assert_eq!(id, 101);
                assert_eq!(status, "200 OK");
                let msg = pb::BindingResponse::decode(&body[..]).unwrap();
                assert!(msg.ok);
                assert_eq!(msg.mac, "02:00:00:00:00:11");
                assert_eq!(msg.ip, "10.0.0.11");
            }
            other => panic!("expected Response, got {other:?}"),
        }

        let assoc = pb::ClientAssocReport {
            mac: "02:00:00:00:00:12".into(),
            vlan: 100,
            band: "2g".into(),
            ssid: String::new(),
            iface: "w2v5".into(),
            authorized: false,
            new_assoc: true,
            assoc_mono_ms: 0,
            sent_mono_ms: 0,
            authorized_mono_ms: 0,
            boot_id: String::new(),
            ft: false,
            akm: 0,
            psk_name: String::new(),
        };
        write_to(
            &mut c,
            &AgentBusMessage::RequestPb {
                id: 102,
                method: "POST".into(),
                path: "/v1/agent/client".into(),
                body: assoc.encode_to_vec(),
            },
        )
        .await;
        match read_from(&mut c).await {
            AgentBusMessage::Response { id, status, body } => {
                assert_eq!(id, 102);
                assert_eq!(status, "200 OK");
                let msg = pb::ClientResponse::decode(&body[..]).unwrap();
                assert!(msg.ok);
                assert_eq!(msg.mac, "02:00:00:00:00:12");
            }
            other => panic!("expected Response, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn protobuf_cold_agent_routes_and_push_payloads() {
        use crate::agent_bus_pb as pb;
        use prost::Message as _;
        const CN: &str = "ap-1-cold-pb";
        let (client, server) = connect_pair();
        let store = Arc::new(StateStore::new("controller0"));
        let store_check = store.clone();
        tokio::spawn(serve_session(server, store, CN.into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await;

        async fn send_pb(
            c: &mut tokio::io::DuplexStream,
            id: u64,
            method: &str,
            path: &str,
            body: Vec<u8>,
        ) -> (String, Vec<u8>) {
            write_to(
                c,
                &AgentBusMessage::RequestPb {
                    id,
                    method: method.into(),
                    path: path.into(),
                    body,
                },
            )
            .await;
            match read_from(c).await {
                AgentBusMessage::Response { id: rid, status, body } => {
                    assert_eq!(rid, id);
                    (status, body)
                }
                other => panic!("expected Response, got {other:?}"),
            }
        }

        let (st, _) = send_pb(&mut c, 201, "POST", "/v1/agent/ops",
            pb::OpsReport { lldp_frame: Vec::new(), link: None, mtu_path: Some(1500), mtu_expected: None, probes: Vec::new() }.encode_to_vec()).await;
        assert_eq!(st, "200 OK");
        let (st, _) = send_pb(&mut c, 202, "POST", "/v1/agent/ap-info",
            pb::ApInfoReport { model: "test".into(), board: "b".into(), target: "t".into(), arch: "a".into(), mem_kb: 1, radios: Vec::new(), floorplan_assigned: false }.encode_to_vec()).await;
        assert_eq!(st, "200 OK");
        store_check.set_local(
            crate::StateKey::UserField { client: format!("ap:{CN}"), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0", "ifname": "w2v5",
                "ssid": "wavetail-eap", "encryption": "wpa2", "key": "",
                "controller_handshake": true, "ft": true, "okc": true,
            }),
            None,
        );
        store_check.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({"uci": {"test.opt": "value"}, "ap_ipsec": false, "ap_wireguard": false}),
            None,
        );
        let (st, body) = send_pb(&mut c, 203, "GET", "/v1/agent/desired", Vec::new()).await;
        assert_eq!(st, "200 OK");
        let desired = pb::DesiredState::decode(&body[..]).unwrap();
        assert_eq!(desired.ap_ipsec, Some(false));
        assert_eq!(desired.ap_wireguard, Some(false));
        assert!(desired.profiles.iter().any(|p| p.ssid == "wavetail-eap" && p.controller_handshake == Some(true)));
        let (st, _) = send_pb(&mut c, 204, "POST", "/v1/state/set",
            pb::StateSetRequest { client: format!("ap:{CN}"), field: "pstore".into(), value: "crash".into(), ttl_ms: 1000 }.encode_to_vec()).await;
        assert_eq!(st, "200 OK");
        assert!(store_check.get(&crate::StateKey::UserField {
            client: format!("ap:{CN}"),
            field: "pstore".into(),
        }, crate::now_ms()).is_some());
        let (st, _) = send_pb(&mut c, 205, "POST", "/v1/agent/beacon-report",
            pb::BeaconReport { iface: "w2v5".into(), client: "02:00:00:00:00:01".into(), reports: vec![pb::BeaconObs { bssid: "02:00:00:00:00:02".into(), rcpi: 100, rsni: 0 }] }.encode_to_vec()).await;
        assert_eq!(st, "200 OK");
        let (st, _) = send_pb(&mut c, 226, "POST", "/v1/agent/range-report",
            pb::RangeReport { iface: "w2v5".into(), client: "02:00:00:00:00:01".into(),
                ranges: vec![pb::RangeObs { bssid: "02:00:00:00:00:02".into(), distance_mm: 4500, error_mm: 1000, method: "ftm".into() }],
                report_mode: 0 }.encode_to_vec()).await;
        assert_eq!(st, "200 OK");
        let (st, _) = send_pb(&mut c, 206, "POST", "/v1/agent/fingerprint",
            pb::FingerprintReport { events: vec![pb::FingerprintEvent { r#type: "arp".into(), vlan: 100, observed_mono_ms: None, frame: vec![0u8; 42] }] }.encode_to_vec()).await;
        assert_eq!(st, "200 OK");
        let (st, _) = send_pb(&mut c, 207, "POST", "/v1/agent/keyed",
            pb::KeyedBssList { entries: vec![pb::KeyedBssEntry { ifname: "w2v5".into(), mac: "02:00:00:00:00:02".into() }] }.encode_to_vec()).await;
        assert_eq!(st, "200 OK");
        let (st, _) = send_pb(&mut c, 208, "POST", "/v1/agent/bss",
            pb::BssList { entries: vec![pb::KeyedBssEntry { ifname: "w2v5".into(), mac: "02:00:00:00:00:02".into() }] }.encode_to_vec()).await;
        assert_eq!(st, "200 OK");
        let (st, _) = send_pb(&mut c, 209, "POST", "/v1/agent/bss-inventory",
            pb::BssInventoryList { entries: vec![pb::BssInventoryEntry { ifname: "w2v5".into(), bssid: "02:00:00:00:00:02".into(), ssid: "lab".into(), op_class: 81, channel: 1, ftm_responder: false }] }.encode_to_vec()).await;
        assert_eq!(st, "200 OK");
        let (st, _) = send_pb(&mut c, 210, "POST", "/v1/agent/bfd",
            pb::BfdReport { peer: "2001:db8::1".into(), up: true }.encode_to_vec()).await;
        assert_eq!(st, "200 OK");
        let (st, _) = send_pb(&mut c, 211, "POST", "/v1/agent/disconnect",
            pb::DisconnectReport { mac: "02:00:00:00:00:01".into(), iface: "w2v5".into(), reason: 3 }.encode_to_vec()).await;
        assert_eq!(st, "200 OK");
        let (st, body) = send_pb(&mut c, 212, "POST", "/v1/agent/pmksa/get",
            pb::PmksaGetRequest { mac: "02:00:00:00:00:01".into(), iface: "w2v5".into() }.encode_to_vec()).await;
        assert_eq!(st, "200 OK");
        let pm = pb::PmksaGetResponse::decode(&body[..]).unwrap();
        assert!(pm.ok);
        // Typed pushes carry proto bodies and legacy JSON pushes still work.
        let push = pb::BlacklistPush { mac: "02:00:00:00:00:01".into(), banned: true };
        write_to(&mut c, &AgentBusMessage::PushPb {
            id: 301,
            path: "/v1/agent/blacklist".into(),
            body: push.encode_to_vec(),
        }).await;
        write_to(&mut c, &AgentBusMessage::BusPing).await;
        assert_eq!(read_from(&mut c).await, AgentBusMessage::BusPong);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c_agent_bus_pool_opens_multiple_connections() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        let addr = start_bus_server(store, &certs).await;
        let cert = certs.cli_crt.to_string_lossy().to_string();
        let key = certs.cli_key.to_string_lossy().to_string();
        let ca = certs.ca.to_string_lossy().to_string();
        let port = addr.port().to_string();
        let mut child = std::process::Command::new(&harness)
            .args(["--pool-wait", &port, &cert, &key, &ca, "5000"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
        assert_eq!(line.trim(), "READY");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while crate::agent_bus::agent_conn_count("controller0", "ap1") < 4 {
            assert!(tokio::time::Instant::now() < deadline, "pool did not open 4 connections");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    #[tokio::test]
    async fn multiple_bus_connections_share_ap_registry_without_hol() {
        const CN: &str = "ap-multi-conn";
        let (c1, s1) = connect_pair();
        let (c2, s2) = connect_pair();
        let store = Arc::new(StateStore::new("controller0"));
        tokio::spawn(serve_session(s1, store.clone(), CN.into(), false));
        tokio::spawn(serve_session(s2, store, CN.into(), false));
        let mut c1 = c1;
        let mut c2 = c2;
        write_to(&mut c1, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        write_to(&mut c2, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c1).await;
        let _ = read_from(&mut c2).await;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while crate::agent_bus::agent_conn_count("controller0", CN) < 2 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        write_to(&mut c1, &AgentBusMessage::Request {
            id: 1,
            method: "GET".into(),
            path: "/health".into(),
            body: Vec::new(),
        }).await;
        write_to(&mut c2, &AgentBusMessage::Request {
            id: 2,
            method: "GET".into(),
            path: "/health".into(),
            body: Vec::new(),
        }).await;
        assert!(matches!(read_from(&mut c1).await, AgentBusMessage::Response { id: 1, .. }));
        assert!(matches!(read_from(&mut c2).await, AgentBusMessage::Response { id: 2, .. }));
    }

    /// The storm property at the bus level: many requests in flight on one
    /// connection are all answered — the reader never blocks on a slow
    /// route, and the writer keeps the pipe drained. Slow-poll route
    /// (desired) interleaved with fast ones all complete.
    #[tokio::test]
    async fn pipelined_requests_all_answered() {
        let (client, server) = connect_pair();
        let store = Arc::new(StateStore::new("controller0"));
        tokio::spawn(serve_session(server, store, "ap-1".into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: "ap-1".into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await;

        // 300 pipelined requests (above MAX_IN_FLIGHT is answered busy, but
        // 300 arrive while the server processes — assert every id comes back
        // exactly once, order irrelevant).
        const N: u64 = 300;
        for i in 1..=N {
            write_to(
                &mut c,
                &AgentBusMessage::Request { id: i, method: "GET".into(), path: "/health".into(), body: Vec::new() },
            )
            .await;
        }
        let mut seen = std::collections::HashSet::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while seen.len() < (N as usize) && tokio::time::Instant::now() < deadline {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(2), read_from(&mut c)).await;
            match msg {
                Ok(AgentBusMessage::Response { id, .. }) => {
                    assert!(seen.insert(id), "duplicate response for id {id}");
                }
                Ok(AgentBusMessage::BusPong) => {}
                Ok(other) => panic!("unexpected {other:?}"),
                Err(_) => break, // read timeout with nothing left
            }
        }
        assert_eq!(seen.len(), N as usize, "every request answered exactly once");
    }

    #[tokio::test]
    async fn ping_pong_and_registry() {
        // Unique CN: the registry is process-global and tests run in
        // parallel, so a shared CN would race across tests.
        const CN: &str = "ap-1-pingpong";
        let (client, server) = connect_pair();
        let store = Arc::new(StateStore::new("controller0"));
        tokio::spawn(serve_session(server, store, CN.into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await;

        // Registry is populated once the handshake completes.
        let handle = agent_by_cn(CN).expect("agent registered after hello");

        // Push is acknowledged with a Response carrying the push id.
        write_to(&mut c, &AgentBusMessage::BusPing).await;
        let pong = read_from(&mut c).await;
        assert_eq!(pong, AgentBusMessage::BusPong);

        assert!(handle.push(7, "/v1/agent/authorize".into(), b"{}".to_vec()));
        let push = read_from(&mut c).await;
        assert_eq!(
            push,
            AgentBusMessage::Push { id: 7, path: "/v1/agent/authorize".into(), body: b"{}".to_vec() },
            "push delivered through the registry handle"
        );
    }

    #[tokio::test]
    async fn push_to_agents_delivers_client_policy_events() {
        const CN: &str = "ap-1-policy-push";
        let (client, server) = connect_pair();
        let store = Arc::new(StateStore::new("controller0"));
        store.set_local(
            crate::StateKey::UserField { client: format!("ap:{CN}"), field: "fleet".into() },
            serde_json::json!({}),
            None,
        );
        tokio::spawn(serve_session(server, store.clone(), CN.into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await;
        assert!(agent_by_cn(CN).is_some(), "agent registered after hello");

        let body = br#"{"mac":"02:00:00:00:00:01","action":"reauth","seq":42}"#;
        push_to_agents(&store, "/v1/agent/client_action", body);
        match read_from(&mut c).await {
            AgentBusMessage::Push { path, body: got, .. } => {
                assert_eq!(path, "/v1/agent/client_action");
                assert_eq!(got, body.to_vec());
            }
            other => panic!("expected client_action push, got {other:?}"),
        }
        let body = br#"{"mac":"02:00:00:00:00:01","banned":true}"#;
        push_to_agents(&store, "/v1/agent/blacklist", body);
        match read_from(&mut c).await {
            AgentBusMessage::Push { path, body: got, .. } => {
                assert_eq!(path, "/v1/agent/blacklist");
                assert_eq!(got, body.to_vec());
            }
            other => panic!("expected blacklist push, got {other:?}"),
        }
    }

/// 300 concurrent EAP requests through the bus against a silent upstream:
/// every one must come back 200 OK (never 503 Busy), proving the in-flight
/// budget sustains real concurrency above the old 256 cap — the design
/// storm needs 1024 on one connection. The 500 ms silent-socket timeout is
/// what makes the requests overlap; without it they'd complete instantly
/// and never exercise the budget. The bus routes requests as async worker
/// tasks and the relay exchange is async UDP I/O, so two Tokio workers (the
/// controller's core count) overlap all 300 slow upstream exchanges without
/// growing the thread count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_eap_requests_all_answered_not_busy() {
    const CN: &str = "ap-1-storm";
    let _g = crate::eap_relay::test_lock().await;
    // Silent upstream: bind and never read. The relay's async recv timeout
    // parks a task, not a thread.
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    crate::eap_relay::test_init_timeout(addr, std::time::Duration::from_millis(500));

    let (client, server) = connect_pair();
    let store = Arc::new(StateStore::new("controller0"));
    // Keyed BSS registry so /v1/agent/eap reaches the relay for this AP.
    store.set_local(
        crate::StateKey::UserField { client: format!("ap:{CN}"), field: "keyed_bss".into() },
        serde_json::json!({"w2v5": "02:00:00:00:00:01"}),
        None,
    );
    store.set_local(
        crate::StateKey::UserField { client: format!("ap:{CN}"), field: "profile:default_radio0".into() },
        serde_json::json!({"ifaces": "default_radio0", "ifname": "w2v5",
                           "ssid": "wavetail-eap", "encryption": "wpa2", "key": ""}),
        None,
    );
    tokio::spawn(serve_session(server, store, CN.into(), false));
    let mut c = client;
    write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
    let _ = read_from(&mut c).await;

    const N: u64 = 300;
    for i in 0..N {
        // Distinct client MAC per request: 300 independent conversations.
        // Frame: ToDS data MPDU, LLC/SNAP 88-8e, EAPoL [2,0,0,5] carrying
        // EAP-Response/Identity [2,1,0,5,1].
        let mut raw = [0u8; 24 + 8 + 9];
        raw[0] = 0x08;
        raw[1] = 0x01;
        raw[4..10].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        raw[10..16].copy_from_slice(&[0x02, 0, 0, (i >> 8) as u8, i as u8, 0x02]);
        raw[24..32].copy_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        raw[32..36].copy_from_slice(&[2, 0, 0, 5]);
        raw[36..41].copy_from_slice(&[2, 1, 0, 5, 1]);
        let hex: String = crate::dp_protocol::hex_encode(&raw);
        write_to(
            &mut c,
            &AgentBusMessage::Request {
                id: 1000 + i,
                method: "POST".into(),
                path: "/v1/agent/eap".into(),
                body: serde_json::json!({"src": "02:00:00:00:00:02", "dst": "02:00:00:00:00:01",
                                          "iface": "w2v5", "frame": hex}).to_string().into_bytes(),
            },
        )
        .await;
    }

    let mut ok = 0u64;
    let mut busy = 0u64;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    while ok + busy < N && tokio::time::Instant::now() < deadline {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), read_from(&mut c)).await;
        match msg {
            Ok(AgentBusMessage::Response { id, status, .. }) => {
                assert!((1000..1000 + N).contains(&id), "unexpected id {id}");
                if status == "200 OK" {
                    ok += 1;
                } else if status == "503 Busy" {
                    busy += 1;
                }
            }
            Ok(other) => panic!("unexpected {other:?}"),
            Err(_) => break,
        }
    }
    // With a 500 ms upstream timeout and instant request submission, far
    // more than the old 256-cap's worth of exchanges overlap; none may be
    // rejected busy at MAX_IN_FLIGHT = 4096.
    assert_eq!(busy, 0, "requests must not be answered busy under the storm load (ok={ok})");
    assert_eq!(ok, N, "every request answered");

    // Don't leak relay config into the eap_relay tests.
    crate::eap_relay::test_reset();
}

    /// per-request current-thread runtime. block_in_place panics there —
    /// this pins the spawn_blocking hop (and the EAPoL parse + relay
    /// plumbing end to end; the relay is unconfigured here, so the exchange
    /// is a clean empty-frame reply).
    #[tokio::test]
    async fn eap_route_survives_current_thread_runtime() {
        // Touches the global relay (configured()) — serialize vs the
        // eap_relay tests that install their own config.
        let _g = crate::eap_relay::test_lock().await;
        const CN: &str = "ap-1-eap";
        let (client, server) = connect_pair();
        let store = Arc::new(StateStore::new("controller0"));
        tokio::spawn(serve_session(server, store, CN.into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await;

        // ToDS data frame carrying EAPoL (LLC/SNAP 88 8e), as the agent
        // reports it. ta=client (addr2), ra=BSSID (addr1) per
        // parse_eapol_frame_from_80211. EAPoL: ver 2, type 0, body_len 5.
        let mut raw = [0u8; 24 + 8 + 9];
        raw[0] = 0x08;
        raw[1] = 0x01; // fc: ToDS set (LE bit 8), else the parser rejects
        raw[4..10].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]); // addr1 = RA = BSSID
        raw[10..16].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]); // addr2 = TA = client
        raw[24..32].copy_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        raw[32..37].copy_from_slice(&[2, 0, 0, 5, 1]); // EAPoL hdr + EAP-Response/Id (body_len 5)
        let hex: String = crate::dp_protocol::hex_encode(&raw);
        write_to(
            &mut c,
            &AgentBusMessage::Request {
                id: 9,
                method: "POST".into(),
                path: "/v1/agent/eap".into(),
                body: serde_json::json!({"src": "02:00:00:00:00:02", "dst": "02:00:00:00:00:01",
                                          "iface": "w2v5", "frame": hex}).to_string().into_bytes(),
            },
        )
        .await;
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), read_from(&mut c)).await;
        match msg {
            Ok(AgentBusMessage::Response { id, status, body }) => {
                assert_eq!(id, 9);
                assert_eq!(status, "200 OK", "{status}");
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(v["ok"], true, "{v}");
            }
            other => panic!("expected Response, got {other:?}"),
        }
    }


    // ---- End-to-end tests through the real C agent bus client ----

    fn repo_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
    }

    fn find_sdk_host() -> Option<std::path::PathBuf> {
        if let Ok(p) = std::env::var("WAVETAIL_SDK_HOST") {
            let p = std::path::PathBuf::from(p);
            if p.join("include/libubox/uloop.h").exists() { return Some(p); }
        }
        let base = std::path::Path::new("/tmp/opencode");
        if let Ok(rd) = std::fs::read_dir(base) {
            for e in rd.flatten() {
                let p = e.path().join("staging_dir/host");
                if p.join("include/libubox/uloop.h").exists() {
                    return Some(p);
                }
            }
        }
        None
    }

    fn agent_bus_harness() -> Option<std::path::PathBuf> {
        static HARNESS: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
        HARNESS.get_or_init(|| {
            if let Ok(p) = std::env::var("WAVETAIL_AGENT_BUS_HARNESS") {
                let p = std::path::PathBuf::from(p);
                if p.exists() { return Some(p); }
            }
            let host = find_sdk_host()?;
            let root = repo_root();
            let out = std::path::Path::new("/tmp/opencode")
                .join(format!("wavetail-agent-bus-harness-{}", std::process::id()));
            let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
            let st = std::process::Command::new(cc)
                .args([
                    "-std=gnu17", "-Wall", "-Wextra", "-Werror", "-pedantic",
                    "-pedantic-errors", "-O3",
                    "-I", root.join("ap/agent/src").to_str()?,
                    "-I", host.join("include").to_str()?,
                    "-o", out.to_str()?,
                    root.join("ap/agent/tests/agent_bus_e2e.c").to_str()?,
                    root.join("ap/agent/src/agent_bus.c").to_str()?,
                    root.join("ap/agent/src/agent_bus.pb.c").to_str()?,
                    root.join("ap/agent/src/pb_common.c").to_str()?,
                    root.join("ap/agent/src/pb_decode.c").to_str()?,
                    root.join("ap/agent/src/pb_encode.c").to_str()?,
                    root.join("ap/agent/src/lb_proxy_pkt.c").to_str()?,
                    host.join("lib/libjson-c.a").to_str()?,
                    host.join("lib/libubox.a").to_str()?,
                    host.join("lib/libssl.a").to_str()?,
                    host.join("lib/libcrypto.a").to_str()?,
                    "-ldl", "-lpthread", "-lm",
                ])
                .status()
                .ok()?;
            if !st.success() {
                return None;
            }
            Some(out)
        }).clone()
    }

    fn temp_dir() -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::path::Path::new("/tmp/opencode")
            .join(format!("wavetail-bus-e2e-{}-{}-{}", std::process::id(), n, nanos));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn openssl(args: &[&str]) {
        let st = std::process::Command::new("openssl").args(args).status().unwrap();
        assert!(st.success(), "openssl {args:?} failed");
    }

    #[derive(Clone)]
    struct TestCerts {
        ca: std::path::PathBuf,
        srv_crt: std::path::PathBuf,
        srv_key: std::path::PathBuf,
        cli_crt: std::path::PathBuf,
        cli_key: std::path::PathBuf,
        _dir: std::path::PathBuf,
    }

    fn make_certs() -> TestCerts {
        let dir = temp_dir();
        let ca_key = dir.join("ca.key");
        let ca = dir.join("ca.crt");
        let srv_key = dir.join("srv.key");
        let srv_csr = dir.join("srv.csr");
        let srv_crt = dir.join("srv.crt");
        let cli_key = dir.join("cli.key");
        let cli_csr = dir.join("cli.csr");
        let cli_crt = dir.join("cli.crt");
        let ext = dir.join("ext.cnf");
        std::fs::write(&ext, "subjectAltName=IP:127.0.0.1,DNS:localhost\n").unwrap();
        let s = |p: &std::path::Path| p.to_string_lossy().to_string();
        openssl(&["genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:prime256v1","-out",&s(&ca_key)]);
        openssl(&["req","-x509","-new","-key",&s(&ca_key),"-subj","/CN=test-ca","-days","30","-out",&s(&ca),"-addext","basicConstraints=critical,CA:TRUE"]);
        openssl(&["genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:prime256v1","-out",&s(&srv_key)]);
        openssl(&["req","-new","-key",&s(&srv_key),"-subj","/CN=localhost","-out",&s(&srv_csr)]);
        openssl(&["x509","-req","-in",&s(&srv_csr),"-CA",&s(&ca),"-CAkey",&s(&ca_key),"-set_serial","0x1234","-days","30","-sha256","-extfile",&s(&ext),"-out",&s(&srv_crt)]);
        openssl(&["genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:prime256v1","-out",&s(&cli_key)]);
        openssl(&["req","-new","-key",&s(&cli_key),"-subj","/CN=ap1","-out",&s(&cli_csr)]);
        openssl(&["x509","-req","-in",&s(&cli_csr),"-CA",&s(&ca),"-CAkey",&s(&ca_key),"-set_serial","0x5678","-days","30","-sha256","-out",&s(&cli_crt)]);
        TestCerts { ca, srv_crt, srv_key, cli_crt, cli_key, _dir: dir }
    }

    async fn start_bus_server(store: Arc<StateStore>, certs: &TestCerts) -> std::net::SocketAddr {
        crate::agent_bus::clear_pending_pushes(store.controller_id(), "ap1");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(
            crate::transport::api_server_config(&certs.srv_crt, &certs.srv_key, &certs.ca).unwrap(),
        );
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { break };
                let acceptor = acceptor.clone();
                let store = store.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    let cn = tls.get_ref().1.peer_certificates()
                        .and_then(|c| c.first())
                        .and_then(|c| crate::api::cert_cn(c.as_ref()))
                        .unwrap_or_default();
                    crate::agent_bus::serve_session(tls, store, cn, false).await;
                });
            }
        });
        addr
    }

    async fn start_bus_server_tracked(
        store: Arc<StateStore>,
        certs: &TestCerts,
    ) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>) {
        crate::agent_bus::clear_pending_pushes(store.controller_id(), "ap1");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(
            crate::transport::api_server_config(&certs.srv_crt, &certs.srv_key, &certs.ca).unwrap(),
        );
        let handles: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let handles_srv = handles.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { break };
                let acceptor = acceptor.clone();
                let store = store.clone();
                let h = tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    let cn = tls.get_ref().1.peer_certificates()
                        .and_then(|c| c.first())
                        .and_then(|c| crate::api::cert_cn(c.as_ref()))
                        .unwrap_or_default();
                    crate::agent_bus::serve_session(tls, store, cn, false).await;
                });
                handles_srv.lock().unwrap().push(h);
            }
        });
        (addr, handles)
    }

    async fn run_harness_request(
        harness: &std::path::Path,
        method: &str,
        port: u16,
        certs: &TestCerts,
        path: &str,
        body: &str,
    ) -> (String, String) {
        let harness = harness.to_path_buf();
        let method = method.to_string();
        let cert = certs.cli_crt.to_string_lossy().to_string();
        let key = certs.cli_key.to_string_lossy().to_string();
        let ca = certs.ca.to_string_lossy().to_string();
        let path = path.to_string();
        let body = body.to_string();
        let out = tokio::task::spawn_blocking(move || {
            std::process::Command::new(harness)
                .args(["--request", &method, &port.to_string(), &cert, &key, &ca,
                       &path, &body, "5000"])
                .output()
                .unwrap()
        }).await.unwrap();
        assert!(out.status.success(), "harness failed status={:?} stdout={} stderr={}",
                out.status, String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout);
        let status = text.lines().find_map(|l| l.strip_prefix("STATUS "))
            .unwrap_or("").to_string();
        let body = text.lines().find_map(|l| l.strip_prefix("BODY "))
            .unwrap_or("").to_string();
        (status, body)
    }

    async fn run_harness_single(harness: &std::path::Path, port: u16, certs: &TestCerts,
                                path: &str, body: &str) -> (String, String) {
        run_harness_request(harness, "POST", port, certs, path, body).await
    }

    async fn run_harness_storm_tag(harness: &std::path::Path, port: u16, certs: &TestCerts,
                                   clients: usize, rounds: usize, timeout_ms: u64, tag: u8)
        -> (std::process::ExitStatus, String, String)
    {
        let harness = harness.to_path_buf();
        let cert = certs.cli_crt.to_string_lossy().to_string();
        let key = certs.cli_key.to_string_lossy().to_string();
        let ca = certs.ca.to_string_lossy().to_string();
        let out = tokio::task::spawn_blocking(move || {
            std::process::Command::new(harness)
                .args(["--storm", &port.to_string(), &cert, &key, &ca,
                       &clients.to_string(), &rounds.to_string(), &timeout_ms.to_string(),
                       &tag.to_string()])
                .output()
                .unwrap()
        }).await.unwrap();
        (out.status, String::from_utf8_lossy(&out.stdout).to_string(),
         String::from_utf8_lossy(&out.stderr).to_string())
    }

    async fn run_harness_storm(harness: &std::path::Path, port: u16, certs: &TestCerts,
                               clients: usize, rounds: usize, timeout_ms: u64)
        -> (std::process::ExitStatus, String, String)
    {
        run_harness_storm_tag(harness, port, certs, clients, rounds, timeout_ms, 0).await
    }

    fn setup_eap_store(store: &StateStore) {
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "keyed_bss".into() },
            serde_json::json!({"w2v5": "02:aa:bb:00:00:10"}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "w2v5",
                               "ssid": "wavetail-eap", "encryption": "wpa2", "key": ""}),
            None,
        );
    }

    fn setup_eap_store_radios(store: &StateStore) {
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "keyed_bss".into() },
            serde_json::json!({
                "w2v5": "02:aa:bb:00:00:10",
                "w5v5": "02:aa:bb:00:00:11",
                "w6v5": "02:aa:bb:00:00:12",
            }),
            None,
        );
        for (idx, iface) in ["w2v5", "w5v5", "w6v5"].iter().enumerate() {
            store.set_local(
                crate::StateKey::UserField {
                    client: "ap:ap1".into(),
                    field: format!("profile:default_radio{idx}"),
                },
                serde_json::json!({
                    "ifaces": format!("default_radio{idx}"),
                    "ifname": iface,
                    "ssid": "wavetail-eap",
                    "encryption": "wpa2",
                    "key": "",
                }),
                None,
            );
        }
    }

    fn eap_body(client: [u8; 6], bssid: [u8; 6], eap: &[u8]) -> String {
        let mut raw = vec![0u8; 24 + 8 + 4 + eap.len()];
        raw[0] = 0x08;
        raw[1] = 0x01;
        raw[4..10].copy_from_slice(&bssid);
        raw[10..16].copy_from_slice(&client);
        raw[16..22].copy_from_slice(&bssid);
        raw[24..32].copy_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        raw[32] = 2;
        raw[33] = 0;
        raw[34] = (eap.len() >> 8) as u8;
        raw[35] = (eap.len() & 0xff) as u8;
        raw[36..].copy_from_slice(eap);
        let hex: String = crate::dp_protocol::hex_encode(&raw);
        serde_json::json!({
            "src": format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                           client[0], client[1], client[2], client[3], client[4], client[5]),
            "dst": format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                           bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]),
            "iface": "w2v5",
            "frame": hex,
        }).to_string()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_full_eap_radius_conversation() {
        let _g = crate::eap_relay::test_lock().await;
        crate::eap_relay::test_reset();
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        setup_eap_store(&store);
        let addr = start_bus_server(store.clone(), &certs).await;
        let (mock, mock_addr) = crate::eap_relay::eap_relay_tests::spawn_mock_radius();
        crate::eap_relay::init(crate::eap_relay::EapRelayConfig {
            upstream: mock_addr,
            acct_upstream: mock_addr,
            secret: Arc::new(b"relay-test-secret".to_vec()),
            nas_identifier: "test-nas".into(),
            timeout: std::time::Duration::from_secs(5),
        });
        let client = [0x02u8, 0xaa, 0xbb, 0, 0, 1];
        let bssid = [0x02u8, 0xaa, 0xbb, 0, 0, 0x10];
        let ident = eap_body(client, bssid, &[2, 1, 0, 11, 1, b'w', b'a', b'l', b't', b'e', b'r']);
        let (st1, b1) = run_harness_single(&harness, addr.port(), &certs, "/v1/agent/eap", &ident).await;
        assert_eq!(st1, "200 OK");
        let v1: serde_json::Value = serde_json::from_str(&b1).unwrap();
        assert!(v1["frames"].as_array().is_some_and(|a| !a.is_empty()), "{v1}");
        let md5 = eap_body(client, bssid, &[2, 2, 0, 10, 4, 16, 1, 2, 3, 4]);
        let (st2, b2) = run_harness_single(&harness, addr.port(), &certs, "/v1/agent/eap", &md5).await;
        assert_eq!(st2, "200 OK");
        let v2: serde_json::Value = serde_json::from_str(&b2).unwrap();
        assert_eq!(v2["frames"].as_array().unwrap().len(), 2, "{v2}");
        mock.join().unwrap();
        assert!(store.get(
            &crate::StateKey::Pmk { client: "02:aa:bb:00:00:01".into(), pmkid: "wavetail-eap".into() },
            crate::now_ms(),
        ).is_some(), "PMK captured via C agent -> bus -> controller -> RADIUS");
        crate::eap_relay::test_reset();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_sae_auth_and_ppsk() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": "02:00:00:00:00:82"}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0", "ifname": "phy0-ap0",
                "ssid": "ppsk-sae", "encryption": "wpa3-sae", "key": "fallback-pass",
                "controller_handshake": true,
                "private_psks": [{"name":"alice","mac":"02:00:00:00:00:71","key":"alice-pass"}],
            }),
            None,
        );
        let addr = start_bus_server(store.clone(), &certs).await;
        let ap = [0x02u8, 0, 0, 0, 0, 0x82];
        let client = [0x02u8, 0, 0, 0, 0, 0x71];
        let mut c = crate::sae::TestSaeClient::new(ap, client, "ppsk-sae", b"alice-pass", true);
        let auth_body = |frame: &[u8]| {
            let hex: String = crate::dp_protocol::hex_encode(frame);
            serde_json::json!({"mac":"02:00:00:00:00:71","iface":"phy0-ap0","frame":hex}).to_string()
        };
        let (st1, b1) = run_harness_single(&harness, addr.port(), &certs, "/v1/agent/auth",
                                          &auth_body(&c.commit_frame())).await;
        assert_eq!(st1, "200 OK");
        let v1: serde_json::Value = serde_json::from_str(&b1).unwrap();
        let f1: Vec<u8> = (0..v1["frame"].as_str().unwrap().len()/2)
            .map(|i| u8::from_str_radix(&v1["frame"].as_str().unwrap()[i*2..i*2+2], 16).unwrap())
            .collect();
        c.absorb_server_commit(&f1).unwrap();
        let (st2, b2) = run_harness_single(&harness, addr.port(), &certs, "/v1/agent/auth",
                                          &auth_body(&c.confirm_frame(1))).await;
        assert_eq!(st2, "200 OK");
        let v2: serde_json::Value = serde_json::from_str(&b2).unwrap();
        let f2: Vec<u8> = (0..v2["frame"].as_str().unwrap().len()/2)
            .map(|i| u8::from_str_radix(&v2["frame"].as_str().unwrap()[i*2..i*2+2], 16).unwrap())
            .collect();
        assert!(c.verify_server_confirm(&f2, 1), "SAE confirm verified");
        assert!(store.get(
            &crate::StateKey::Pmk { client: "02:00:00:00:00:71".into(), pmkid: "ppsk-sae".into() },
            crate::now_ms(),
        ).is_some(), "SAE PMK stored");
        assert_eq!(crate::users::client_role_for(&store, "02:00:00:00:00:71", crate::now_ms()).as_deref(), None);
        assert_eq!(crate::users::radius_vlan_for(&store, "02:00:00:00:00:71", crate::now_ms()), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_eap_storm_768_full_reauths() {
        let _g = crate::eap_relay::test_lock().await;
        crate::eap_relay::test_reset();
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        const CLIENTS: usize = 768;
        const ROUNDS: usize = 6;
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        setup_eap_store_radios(&store);
        let addr = start_bus_server(store.clone(), &certs).await;
        let (mock, mock_addr, _peak, stop) =
            crate::eap_relay::eap_relay_tests::spawn_concurrent_radius(CLIENTS, ROUNDS, 500);
        crate::eap_relay::init(crate::eap_relay::EapRelayConfig {
            upstream: mock_addr,
            acct_upstream: mock_addr,
            secret: Arc::new(b"relay-test-secret".to_vec()),
            nas_identifier: "test-nas".into(),
            timeout: std::time::Duration::from_secs(10),
        });
        let (status, stdout, stderr) = run_harness_storm(&harness, addr.port(), &certs,
                                                         CLIENTS, ROUNDS, 10_000).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        mock.join().unwrap();
        assert!(status.success(), "storm harness failed: {status:?} stderr={stderr}");
        let done = stdout.lines().find_map(|l| l.strip_prefix("DONE ")).expect("DONE line");
        assert!(done.contains(&format!("completed={CLIENTS}")), "{done}");
        let elapsed_ms: u64 = done.split("elapsed_ms=").nth(1).unwrap().trim().parse().unwrap();
        let limit = if cfg!(debug_assertions) { 5000 } else { 1000 };
        assert!(elapsed_ms < limit,
            "768 full reauths took {elapsed_ms} ms; target < {limit} ms ({done})");
        let ifaces = ["w2v5", "w5v5", "w6v5"];
        let mut per_radio = [0usize; 3];
        for i in 0..CLIENTS {
            let mac = format!("02:02:bb:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
            assert!(store.get(
                &crate::StateKey::Pmk { client: mac.clone(), pmkid: "wavetail-eap".into() },
                crate::now_ms(),
            ).is_some(), "missing PMK for {mac}");
            let want_iface = ifaces[i % 3];
            let got_iface = store.get(
                &crate::StateKey::UserField { client: mac, field: "iface".into() },
                crate::now_ms(),
            ).and_then(|v| v.as_str().map(String::from));
            assert_eq!(got_iface.as_deref(), Some(want_iface), "client {i} radio");
            per_radio[i % 3] += 1;
        }
        assert_eq!(per_radio, [256, 256, 256], "768 full reauths must be 256 per radio");
        crate::eap_relay::test_reset();
    }


    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_1024_assoc_eap_dhcp_ra_ns_dhcpv6() {
        use crate::proxy_integration_tests::{
            Sim, client_ll, dhcpv4_frame, dhcpv6_frame, ns_frame, ra_frame,
            rs_frame, set_client_ip, set_pair, set_store_base,
        };
        let _g = crate::eap_relay::test_lock().await;
        crate::eap_relay::test_reset();
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        const CLIENTS: usize = 1024;
        const ROUNDS: usize = 6;
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        setup_eap_store_radios(&store);
        set_store_base(&store, &["controller0"]);
        set_pair(&store, "ap1", &["controller0"]);
        let addr = start_bus_server(store.clone(), &certs).await;
        let (mock, mock_addr, _peak, stop) =
            crate::eap_relay::eap_relay_tests::spawn_concurrent_radius(CLIENTS, ROUNDS, 500);
        crate::eap_relay::init(crate::eap_relay::EapRelayConfig {
            upstream: mock_addr,
            acct_upstream: mock_addr,
            secret: Arc::new(b"relay-test-secret".to_vec()),
            nas_identifier: "test-nas".into(),
            timeout: std::time::Duration::from_secs(10),
        });
        let (status, stdout, stderr) = run_harness_storm(&harness, addr.port(), &certs,
                                                         CLIENTS, ROUNDS, 15_000).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        mock.join().unwrap();
        assert!(status.success(), "storm harness failed: {status:?} stderr={stderr}");
        let done = stdout.lines().find_map(|l| l.strip_prefix("DONE ")).expect("DONE line");
        assert!(done.contains(&format!("completed={CLIENTS}")), "{done}");
        let eap_ms: u64 = done.split("elapsed_ms=").nth(1).unwrap().trim().parse().unwrap();

        let router_mac = [0x02u8, 0, 0, 0, 0, 0xfe];
        let router_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let server_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let ctl_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0];
        let ff_all_dhcp = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 2];
        let mut sim = Sim::new("controller0", &["controller0"], &[(100, "router0")], store.clone());
        let t0 = std::time::Instant::now();
        let _ = sim.router(100, &ra_frame(router_mac, true));
        for i in 0..CLIENTS {
            let mac = [0x02, 0x02, 0xbb, 0x00, (i >> 8) as u8, i as u8];
            let mac_s = format!("02:02:bb:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
            let v4 = format!("10.0.{}.{}", i / 250, i % 250 + 1);
            let v6 = format!("2001:db8:100::{:x}", i + 1);
            set_client_ip(&store, &mac_s, "ap1", 100, Some(&v4), Some(&v6));
            let xid = 0x1000_0000u32 + i as u32;
            // DHCPv4 DORA
            assert!(!sim.client("tun100", 100, &dhcpv4_frame(1, 1, mac, xid)).is_empty());
            assert!(!sim.router(100, &dhcpv4_frame(2, 2, mac, xid)).is_empty());
            assert!(!sim.client("tun100", 100, &dhcpv4_frame(1, 3, mac, xid)).is_empty());
            assert!(!sim.router(100, &dhcpv4_frame(2, 5, mac, xid)).is_empty());
            // RS/RA
            let mut ll = client_ll(0);
            ll[14] = (i >> 8) as u8;
            ll[15] = i as u8;
            assert!(!sim.client("tun100", 100, &rs_frame(mac, ll)).is_empty());
            // NS/NA (client resolving upstream router link-local)
            assert!(!sim.client("tun100", 100, &ns_frame(mac, ll, router_ll)).is_empty());
            // DHCPv6 SARR
            assert!(!sim.client("tun100", 100,
                &dhcpv6_frame(1, mac, mac, ll, [0x33,0x33,0,1,0,2], ff_all_dhcp, 546, 547)).is_empty());
            assert!(!sim.router(100,
                &dhcpv6_frame(2, mac, router_mac, server_ll, [0x02,0,0,0,0,0xc0], ctl_ll, 547, 546)).is_empty());
            assert!(!sim.client("tun100", 100,
                &dhcpv6_frame(3, mac, mac, ll, [0x33,0x33,0,1,0,2], ff_all_dhcp, 546, 547)).is_empty());
            assert!(!sim.router(100,
                &dhcpv6_frame(7, mac, router_mac, server_ll, [0x02,0,0,0,0,0xc0], ctl_ll, 547, 546)).is_empty());
        }
        let proxy_ms = t0.elapsed().as_millis() as u64;
        let total_ms = eap_ms + proxy_ms;
        for i in 0..CLIENTS {
            let mac = format!("02:02:bb:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
            assert!(store.get(
                &crate::StateKey::Pmk { client: mac, pmkid: "wavetail-eap".into() },
                crate::now_ms(),
            ).is_some(), "missing PMK");
        }
        let limit = if cfg!(debug_assertions) { 10_000 } else { 1000 };
        assert!(total_ms < limit,
            "1024-client assoc+EAP+DHCPv4+RA/NS+DHCPv6 took {total_ms} ms (eap={eap_ms} proxy={proxy_ms}); target < {limit} ms");
        crate::eap_relay::test_reset();
    }


    // --- Real EAP method coverage through the C agent bus ---
    //
    // The C agent (agent_bus_e2e --stdio) relays raw 802.11 EAPoL frames over
    // the real mTLS agent bus. The test drives a real EAP method peer
    // (EAP-TLS, EAP-TTLS/PAP, EAP-TTLS/GTC, EAP-GTC) and a mock RADIUS server
    // that terminates the method over TLS using rustls.

    use std::io::{BufRead, BufReader as StdBufReader, Read as _, Write as _};
    use std::net::{SocketAddr, UdpSocket};
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::rustls::{ClientConnection, ServerConnection};

    const METHOD_SECRET: &[u8] = b"relay-test-secret";
    const EAP_GTC: u8 = 6;
    const EAP_TLS: u8 = 13;
    const EAP_TTLS: u8 = 21;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum EapMethod {
        Tls,
        TtlsPap,
        TtlsGtc,
        Gtc,
    }

    trait TlsPump {
        fn feed(&mut self, input: &[u8]) -> Result<Vec<u8>, String>;
        fn send_app(&mut self, data: &[u8]) -> Result<Vec<u8>, String>;
        fn read_app(&mut self) -> Vec<u8>;
        fn handshaking(&self) -> bool;
    }

    fn pump_tls<C: TlsPump>(c: &mut C, input: &[u8]) -> Result<Vec<u8>, String> {
        c.feed(input)
    }

    macro_rules! impl_tls_pump {
        ($t:ty) => {
            impl TlsPump for $t {
                fn feed(&mut self, input: &[u8]) -> Result<Vec<u8>, String> {
                    let mut rd = input;
                    while !rd.is_empty() {
                        let n = self.read_tls(&mut rd).map_err(|e| e.to_string())?;
                        if n == 0 {
                            break;
                        }
                    }
                    self.process_new_packets().map_err(|e| e.to_string())?;
                    let mut out = Vec::new();
                    while self.wants_write() {
                        self.write_tls(&mut out).map_err(|e| e.to_string())?;
                    }
                    Ok(out)
                }
                fn send_app(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
                    self.writer().write_all(data).map_err(|e| e.to_string())?;
                    let mut out = Vec::new();
                    while self.wants_write() {
                        self.write_tls(&mut out).map_err(|e| e.to_string())?;
                    }
                    Ok(out)
                }
                fn read_app(&mut self) -> Vec<u8> {
                    let mut out = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        match self.reader().read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => out.extend_from_slice(&buf[..n]),
                        }
                    }
                    out
                }
                fn handshaking(&self) -> bool {
                    self.is_handshaking()
                }
            }
        };
    }
    impl_tls_pump!(ClientConnection);
    impl_tls_pump!(ServerConnection);

    fn eap_packet(code: u8, id: u8, typ: Option<u8>, data: &[u8]) -> Vec<u8> {
        let mut v = vec![code, id, 0, 0];
        if let Some(t) = typ {
            v.push(t);
        }
        v.extend_from_slice(data);
        let len = v.len() as u16;
        v[2..4].copy_from_slice(&len.to_be_bytes());
        v
    }

    fn add_eap_attrs(pkt: &mut crate::radius::Packet, eap: &[u8]) {
        for chunk in eap.chunks(253) {
            pkt.add(crate::radius::ATTR_EAP_MESSAGE, chunk.to_vec());
        }
    }

    fn finalize_method_response(pkt: &mut crate::radius::Packet, req_auth: &[u8; 16]) {
        crate::radius::set_message_authenticator(pkt, Some(req_auth), METHOD_SECRET);
        crate::radius::sign_response_authenticator(pkt, req_auth, METHOD_SECRET);
    }

    fn method_accept(req: &crate::radius::Packet) -> crate::radius::Packet {
        let mut resp = crate::radius::Packet {
            code: crate::radius::ACCESS_ACCEPT,
            id: req.id,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        resp.add(crate::radius::ATTR_USER_NAME, b"walter".to_vec());
        add_eap_attrs(&mut resp, &[3, 1, 0, 4]);
        let recv = vec![0x11u8; 32];
        let send = vec![0x22u8; 32];
        crate::radius::replace_mppe_keys(&mut resp, METHOD_SECRET, &req.authenticator, &recv, &send).unwrap();
        resp
    }

    fn avp(code: u32, data: &[u8]) -> Vec<u8> {
        let len = 8 + data.len();
        let mut v = Vec::with_capacity(len);
        v.extend_from_slice(&code.to_be_bytes());
        v.push(0);
        v.push(((len >> 16) & 0xff) as u8);
        v.push(((len >> 8) & 0xff) as u8);
        v.push((len & 0xff) as u8);
        v.extend_from_slice(data);
        v
    }

    fn parse_avps(data: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut i = 0usize;
        while i + 8 <= data.len() {
            let code = u32::from_be_bytes(data[i..i + 4].try_into().unwrap());
            let flags = data[i + 4];
            let len = ((data[i + 5] as usize) << 16)
                | ((data[i + 6] as usize) << 8)
                | data[i + 7] as usize;
            if len < 8 || i + len > data.len() {
                break;
            }
            let mut off = i + 8;
            if flags & 0x40 != 0 {
                off += 4;
            }
            if off <= i + len {
                out.push((code, data[off..i + len].to_vec()));
            }
            i += len;
        }
        out
    }

    fn send_method_challenge(
        sock: &UdpSocket,
        peer: SocketAddr,
        req: &crate::radius::Packet,
        eap_req: &[u8],
        state: &[u8],
    ) {
        let mut ch = crate::radius::Packet {
            code: crate::radius::ACCESS_CHALLENGE,
            id: req.id,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        add_eap_attrs(&mut ch, eap_req);
        ch.add(crate::radius::ATTR_STATE, state.to_vec());
        finalize_method_response(&mut ch, &req.authenticator);
        let _ = sock.send_to(&ch.encode(), peer);
    }

    fn send_method_reject(sock: &UdpSocket, peer: SocketAddr, req: &crate::radius::Packet) {
        let mut rej = crate::radius::Packet {
            code: crate::radius::ACCESS_REJECT,
            id: req.id,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        add_eap_attrs(&mut rej, &[4, 1, 0, 4]);
        finalize_method_response(&mut rej, &req.authenticator);
        let _ = sock.send_to(&rej.encode(), peer);
    }

    #[derive(Default)]
    struct MethodServerSession {
        tls: Option<ServerConnection>,
    }

    fn spawn_method_radius(
        certs: &TestCerts,
        method: EapMethod,
        stop: Arc<AtomicBool>,
    ) -> (std::thread::JoinHandle<()>, SocketAddr) {
        spawn_method_radius_multi(certs, method, 1, stop)
    }

    fn spawn_method_radius_multi(
        certs: &TestCerts,
        method: EapMethod,
        clients: usize,
        stop: Arc<AtomicBool>,
    ) -> (std::thread::JoinHandle<()>, SocketAddr) {
        use std::collections::HashMap as StdHashMap;
        use std::sync::atomic::AtomicU32;
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        srv.set_read_timeout(Some(std::time::Duration::from_millis(100))).unwrap();
        let addr = srv.local_addr().unwrap();
        let server_cfg = crate::transport::server_config(&certs.srv_crt, &certs.srv_key, &certs.ca)
            .expect("eap method tls server config");
        let state = Arc::new(std::sync::Mutex::new(StdHashMap::<[u8; 4], MethodServerSession>::new()));
        let next_tag = Arc::new(AtomicU32::new(0));
        let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        const READERS: usize = 4;
        let mut readers = Vec::new();
        for _ in 0..READERS {
            let sock = srv.try_clone().unwrap();
            let state = state.clone();
            let next_tag = next_tag.clone();
            let done = done.clone();
            let stop = stop.clone();
            let server_cfg = server_cfg.clone();
            readers.push(std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                while !stop.load(AtomicOrdering::Relaxed) {
                    let Ok((n, peer)) = sock.recv_from(&mut buf) else { continue };
                    let Ok(req) = crate::radius::Packet::parse(&buf[..n]) else { continue };
                    if req.code == 4 {
                        let mut acc = crate::radius::Packet {
                            code: 5,
                            id: req.id,
                            authenticator: [0; 16],
                            attrs: Vec::new(),
                        };
                        crate::radius::sign_response_authenticator(&mut acc, &req.authenticator, METHOD_SECRET);
                        let _ = sock.send_to(&acc.encode(), peer);
                        continue;
                    }
                    if req.code != crate::radius::ACCESS_REQUEST {
                        continue;
                    }
                    let mut eap = Vec::new();
                    for a in req.get_all(crate::radius::ATTR_EAP_MESSAGE) {
                        eap.extend_from_slice(a);
                    }
                    if eap.len() < 5 || eap[0] != 2 {
                        continue;
                    }
                    let eap_id = eap[1];
                    let eap_type = eap[4];
                    let payload = &eap[5..];
                    let existing_tag: Option<[u8; 4]> = req
                        .get(crate::radius::ATTR_STATE)
                        .and_then(|s| s.try_into().ok());
                    let mut map = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    let tag: [u8; 4] = match existing_tag {
                        Some(t) => t,
                        None => next_tag.fetch_add(1, AtomicOrdering::Relaxed).to_be_bytes(),
                    };
                    if eap_type == 1 && existing_tag.is_none() {
                        map.insert(tag, MethodServerSession::default());
                        let start = match method {
                            EapMethod::Tls => eap_packet(1, eap_id.wrapping_add(1), Some(EAP_TLS), &[0x20]),
                            EapMethod::TtlsPap | EapMethod::TtlsGtc => {
                                eap_packet(1, eap_id.wrapping_add(1), Some(EAP_TTLS), &[0x20])
                            }
                            EapMethod::Gtc => {
                                eap_packet(1, eap_id.wrapping_add(1), Some(EAP_GTC), b"Password:")
                            }
                        };
                        drop(map);
                        send_method_challenge(&sock, peer, &req, &start, &tag);
                        continue;
                    }
                    let session = map.entry(tag).or_default();
                    enum Outcome {
                        Challenge(Vec<u8>),
                        Accept,
                        Reject,
                    }
                    let outcome = match method {
                        EapMethod::Gtc => {
                            if eap_type == EAP_GTC && payload == b"secret" {
                                Outcome::Accept
                            } else {
                                Outcome::Reject
                            }
                        }
                        EapMethod::Tls => {
                            if eap_type != EAP_TLS || payload.is_empty() {
                                Outcome::Reject
                            } else {
                                let conn = session.tls.get_or_insert_with(|| {
                                    ServerConnection::new(server_cfg.clone()).unwrap()
                                });
                                match pump_tls(conn, &payload[1..]) {
                                    Err(_) => Outcome::Reject,
                                    Ok(out) => {
                                        if conn.handshaking() {
                                            let mut data = vec![0u8];
                                            data.extend_from_slice(&out);
                                            Outcome::Challenge(eap_packet(
                                                1, eap_id.wrapping_add(1), Some(EAP_TLS), &data,
                                            ))
                                        } else {
                                            Outcome::Accept
                                        }
                                    }
                                }
                            }
                        }
                        EapMethod::TtlsPap => {
                            if eap_type != EAP_TTLS || payload.is_empty() {
                                Outcome::Reject
                            } else {
                                let conn = session.tls.get_or_insert_with(|| {
                                    ServerConnection::new(server_cfg.clone()).unwrap()
                                });
                                match pump_tls(conn, &payload[1..]) {
                                    Err(_) => Outcome::Reject,
                                    Ok(out) => {
                                        if conn.handshaking() {
                                            let mut data = vec![0u8];
                                            data.extend_from_slice(&out);
                                            Outcome::Challenge(eap_packet(
                                                1, eap_id.wrapping_add(1), Some(EAP_TTLS), &data,
                                            ))
                                        } else {
                                            let app = conn.read_app();
                                            let avps = parse_avps(&app);
                                            let user = avps.iter().find(|(c, _)| *c == 1).map(|(_, v)| v.as_slice());
                                            let pass = avps.iter().find(|(c, _)| *c == 2).map(|(_, v)| v.as_slice());
                                            if user == Some(b"walter") && pass == Some(b"secret") {
                                                Outcome::Accept
                                            } else {
                                                Outcome::Reject
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        EapMethod::TtlsGtc => {
                            if eap_type != EAP_TTLS || payload.is_empty() {
                                Outcome::Reject
                            } else {
                                let conn = session.tls.get_or_insert_with(|| {
                                    ServerConnection::new(server_cfg.clone()).unwrap()
                                });
                                match pump_tls(conn, &payload[1..]) {
                                    Err(_) => Outcome::Reject,
                                    Ok(out) => {
                                        if conn.handshaking() {
                                            let mut data = vec![0u8];
                                            data.extend_from_slice(&out);
                                            Outcome::Challenge(eap_packet(
                                                1, eap_id.wrapping_add(1), Some(EAP_TTLS), &data,
                                            ))
                                        } else {
                                            let app = conn.read_app();
                                            let avps = parse_avps(&app);
                                            let inner = avps.iter().find(|(c, _)| *c == 79).map(|(_, v)| v.clone());
                                            match inner {
                                                Some(inner_eap) if inner_eap.len() >= 5 && inner_eap[0] == 2 => {
                                                    if inner_eap[4] == 1 {
                                                        let req_eap = eap_packet(
                                                            1,
                                                            inner_eap[1].wrapping_add(1),
                                                            Some(EAP_GTC),
                                                            b"Password:",
                                                        );
                                                        let sent = conn.send_app(&avp(79, &req_eap)).unwrap_or_default();
                                                        let mut tls_out = out;
                                                        tls_out.extend_from_slice(&sent);
                                                        let mut data = vec![0u8];
                                                        data.extend_from_slice(&tls_out);
                                                        Outcome::Challenge(eap_packet(
                                                            1, eap_id.wrapping_add(1), Some(EAP_TTLS), &data,
                                                        ))
                                                    } else if inner_eap[4] == EAP_GTC && &inner_eap[5..] == b"secret" {
                                                        Outcome::Accept
                                                    } else {
                                                        Outcome::Reject
                                                    }
                                                }
                                                _ => Outcome::Reject,
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    };
                    match outcome {
                        Outcome::Challenge(ch) => {
                            drop(map);
                            send_method_challenge(&sock, peer, &req, &ch, &tag);
                        }
                        Outcome::Accept => {
                            map.remove(&tag);
                            drop(map);
                            let mut acc = method_accept(&req);
                            finalize_method_response(&mut acc, &req.authenticator);
                            let _ = sock.send_to(&acc.encode(), peer);
                            let d = done.fetch_add(1, AtomicOrdering::Relaxed) + 1;
                            if d >= clients {
                                stop.store(true, AtomicOrdering::Relaxed);
                            }
                        }
                        Outcome::Reject => {
                            map.remove(&tag);
                            drop(map);
                            send_method_reject(&sock, peer, &req);
                        }
                    }
                }
            }));
        }
        let h = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            while !stop.load(AtomicOrdering::Relaxed) {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            for j in readers {
                let _ = j.join();
            }
        });
        (h, addr)
    }

    struct StdioHarness {
        child: Child,
        stdin: ChildStdin,
        stdout: StdBufReader<ChildStdout>,
    }

    impl StdioHarness {
        fn spawn(harness: &std::path::Path, port: u16, certs: &TestCerts) -> Self {
            Self::spawn_with_tag(harness, port, certs, 1)
        }

        fn spawn_with_tag(harness: &std::path::Path, port: u16, certs: &TestCerts, tag: u8) -> Self {
            let mut child = Command::new(harness)
                .args([
                    "--stdio",
                    &port.to_string(),
                    &certs.cli_crt.to_string_lossy(),
                    &certs.cli_key.to_string_lossy(),
                    &certs.ca.to_string_lossy(),
                    "15000",
                    &tag.to_string(),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn stdio harness");
            let stdin = child.stdin.take().unwrap();
            let stdout = StdBufReader::new(child.stdout.take().unwrap());
            Self { child, stdin, stdout }
        }

        fn spawn_push_wait(harness: &std::path::Path, port: u16, certs: &TestCerts) -> Self {
            let mut child = Command::new(harness)
                .args([
                    "--push-wait",
                    &port.to_string(),
                    &certs.cli_crt.to_string_lossy(),
                    &certs.cli_key.to_string_lossy(),
                    &certs.ca.to_string_lossy(),
                    "30000",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn push-wait harness");
            let stdin = child.stdin.take().unwrap();
            let stdout = StdBufReader::new(child.stdout.take().unwrap());
            Self { child, stdin, stdout }
        }

        fn spawn_dual(harness: &std::path::Path, port0: u16, port1: u16, certs: &TestCerts) -> Self {
            let mut child = Command::new(harness)
                .args([
                    "--dual-wait",
                    &port0.to_string(),
                    &port1.to_string(),
                    &certs.cli_crt.to_string_lossy(),
                    &certs.cli_key.to_string_lossy(),
                    &certs.ca.to_string_lossy(),
                    "30000",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn dual harness");
            let stdin = child.stdin.take().unwrap();
            let stdout = StdBufReader::new(child.stdout.take().unwrap());
            Self { child, stdin, stdout }
        }

        fn read_line(&mut self) -> String {
            let mut line = String::new();
            let n = self.stdout.read_line(&mut line).unwrap();
            assert!((n != 0), "stdio harness exited");
            line.trim().to_string()
        }

        fn exchange(&mut self, eap: &[u8]) -> Vec<Vec<u8>> {
            let hex: String = crate::dp_protocol::hex_encode(eap);
            writeln!(self.stdin, "{hex}").unwrap();
            self.stdin.flush().unwrap();
            let mut frames = Vec::new();
            loop {
                let mut line = String::new();
                let n = self.stdout.read_line(&mut line).unwrap();
                assert!((n != 0), "stdio harness exited before END");
                let line = line.trim();
                if let Some(h) = line.strip_prefix("FRAME ") {
                    let bytes: Vec<u8> = (0..h.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                        .collect();
                    frames.push(bytes);
                } else if line == "END" {
                    break;
                } else if let Some(e) = line.strip_prefix("ERROR ") {
                    panic!("stdio harness error: {e}");
                }
            }
            frames
        }
    }

    impl Drop for StdioHarness {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn eap_from_frame(raw: &[u8]) -> Option<Vec<u8>> {
        if raw.len() < 36 {
            return None;
        }
        if raw[24..32] != [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e] {
            return None;
        }
        if raw[33] != 0 {
            return None;
        }
        let elen = u16::from_be_bytes([raw[34], raw[35]]) as usize;
        if raw.len() < 36 + elen {
            return None;
        }
        Some(raw[36..36 + elen].to_vec())
    }

    fn frame_is_m1(raw: &[u8]) -> bool {
        raw.len() > 33 && raw[24..32] == [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e] && raw[33] == 3
    }

    fn drive_eap_method(
        h: &mut StdioHarness,
        certs: &TestCerts,
        method: EapMethod,
    ) -> (bool, bool) {
        let client_cfg = crate::transport::client_config(&certs.cli_crt, &certs.cli_key, &certs.ca)
            .expect("eap method tls client config");
        let mut tls: Option<ClientConnection> = None;
        let mut inner_started = false;
        let mut last_m1 = false;
        let mut outgoing = Some(eap_packet(2, 1, Some(1), b"walter"));
        for _ in 0..40 {
            let Some(resp) = outgoing.take() else { break };
            let frames = h.exchange(&resp);
            last_m1 = frames.iter().any(|f| frame_is_m1(f));
            let mut eap_req = None;
            let mut success = false;
            for f in &frames {
                if let Some(eap) = eap_from_frame(f) {
                    if eap.len() >= 4 && eap[0] == 3 {
                        success = true;
                    } else if eap.len() >= 5 && eap[0] == 1 {
                        eap_req = Some(eap);
                    }
                }
            }
            if success {
                return (true, last_m1);
            }
            let Some(eap) = eap_req else { break };
            let req_id = eap[1];
            let typ = eap[4];
            let payload = &eap[5..];
            match typ {
                1 => {
                    outgoing = Some(eap_packet(2, req_id, Some(1), b"walter"));
                }
                EAP_GTC if method == EapMethod::Gtc => {
                    outgoing = Some(eap_packet(2, req_id, Some(EAP_GTC), b"secret"));
                }
                EAP_TLS | EAP_TTLS => {
                    if payload.is_empty() {
                        break;
                    }
                    let flags = payload[0];
                    let tls_in = &payload[1..];
                    let conn = tls.get_or_insert_with(|| {
                        ClientConnection::new(
                            client_cfg.clone(),
                            ServerName::try_from("localhost".to_string()).unwrap(),
                        )
                        .unwrap()
                    });
                    let mut tls_out = if flags & 0x20 != 0 {
                        pump_tls(conn, &[]).unwrap()
                    } else {
                        pump_tls(conn, tls_in).unwrap()
                    };
                    if !conn.handshaking() {
                        match method {
                            EapMethod::TtlsPap if !inner_started => {
                                inner_started = true;
                                let mut inner = avp(1, b"walter");
                                inner.extend_from_slice(&avp(2, b"secret"));
                                let app_out = conn.send_app(&inner).unwrap();
                                tls_out.extend_from_slice(&app_out);
                            }
                            EapMethod::TtlsGtc => {
                                let app = conn.read_app();
                                let avps = parse_avps(&app);
                                let inner_req = avps
                                    .iter()
                                    .find(|(c, _)| *c == 79)
                                    .map(|(_, v)| v.clone());
                                if !inner_started {
                                    inner_started = true;
                                    let inner_id = eap_packet(2, 1, Some(1), b"walter");
                                    let app_out = conn.send_app(&avp(79, &inner_id)).unwrap();
                                    tls_out.extend_from_slice(&app_out);
                                } else if let Some(ir) = inner_req {
                                    if ir.len() >= 5 && ir[0] == 1 && ir[4] == EAP_GTC {
                                        let inner_resp =
                                            eap_packet(2, ir[1], Some(EAP_GTC), b"secret");
                                        let app_out =
                                            conn.send_app(&avp(79, &inner_resp)).unwrap();
                                        tls_out.extend_from_slice(&app_out);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    let mut data = vec![0u8];
                    data.extend_from_slice(&tls_out);
                    outgoing = Some(eap_packet(2, req_id, Some(typ), &data));
                }
                _ => {
                    outgoing = None;
                }
            }
        }
        (false, last_m1)
    }

    async fn run_real_eap_method(method: EapMethod) {
        let _g = crate::eap_relay::test_lock().await;
        crate::eap_relay::test_reset();
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        setup_eap_store(&store);
        let addr = start_bus_server(store.clone(), &certs).await;
        let stop = Arc::new(AtomicBool::new(false));
        let (mock, mock_addr) = spawn_method_radius(&certs, method, stop.clone());
        crate::eap_relay::init(crate::eap_relay::EapRelayConfig {
            upstream: mock_addr,
            acct_upstream: mock_addr,
            secret: Arc::new(METHOD_SECRET.to_vec()),
            nas_identifier: "test-nas".into(),
            timeout: std::time::Duration::from_secs(10),
        });
        let mut h = StdioHarness::spawn(&harness, addr.port(), &certs);
        let (success, m1) = drive_eap_method(&mut h, &certs, method);
        drop(h);
        stop.store(true, AtomicOrdering::Relaxed);
        mock.join().unwrap();
        assert!(success, "{method:?} authentication did not complete");
        assert!(m1, "{method:?}: controller did not emit M1 after Access-Accept");
        let pmk = store.get(
            &crate::StateKey::Pmk {
                client: "02:aa:bb:00:00:01".into(),
                pmkid: "wavetail-eap".into(),
            },
            crate::now_ms(),
        );
        assert!(pmk.is_some(), "{method:?}: PMK not captured");
        crate::eap_relay::test_reset();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_eap_tls() {
        run_real_eap_method(EapMethod::Tls).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_eap_ttls_pap() {
        run_real_eap_method(EapMethod::TtlsPap).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_eap_ttls_gtc() {
        run_real_eap_method(EapMethod::TtlsGtc).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_eap_gtc() {
        run_real_eap_method(EapMethod::Gtc).await;
    }


    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c_agent_bus_e2e_protobuf_binding_request() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        let addr = start_bus_server(store, &certs).await;
        let cert = certs.cli_crt.to_string_lossy().to_string();
        let key = certs.cli_key.to_string_lossy().to_string();
        let ca = certs.ca.to_string_lossy().to_string();
        let port = addr.port().to_string();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(&harness)
                .args(["--pb-binding", &port, &cert, &key, &ca,
                       "02:00:00:00:00:91", "10.9.0.91"])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert_eq!(out.status.code(), Some(0), "pb binding failed: {}",
                   String::from_utf8_lossy(&out.stderr));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("STATUS 200 OK"), "unexpected status: {stdout}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c_agent_bus_e2e_long_path_request_builds_safely() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        let addr = start_bus_server(store, &certs).await;
        let path = format!("/v1/state/aps/{}", "a".repeat(128));
        let body = "x".repeat(200);
        let cert = certs.cli_crt.to_string_lossy().to_string();
        let key = certs.cli_key.to_string_lossy().to_string();
        let ca = certs.ca.to_string_lossy().to_string();
        let port = addr.port().to_string();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(&harness)
                .args([&port, &cert, &key, &ca, &path, &body, "5000"])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert_eq!(out.status.code(), Some(1), "403 should be non-2xx");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("STATUS 403 Forbidden"),
            "long request prefix/body must serialize cleanly: {stdout} {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }


    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_dual_controller_push_authorize() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store0 = Arc::new(StateStore::new("controller0"));
        let store1 = Arc::new(StateStore::new("controller1"));
        for s in [&store0, &store1] {
            s.set_local(
                crate::StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
                serde_json::json!({}),
                None,
            );
        }
        let addr0 = start_bus_server(store0.clone(), &certs).await;
        let addr1 = start_bus_server(store1.clone(), &certs).await;
        let mut h = StdioHarness::spawn_dual(&harness, addr0.port(), addr1.port(), &certs);
        assert_eq!(h.read_line(), "READY");
        for id in ["controller0", "controller1"] {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while crate::agent_bus::agent_by_cn_for(id, "ap1").is_none() {
                assert!(std::time::Instant::now() < deadline, "agent not registered on {id}");
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
        let body0 = br#"{"mac":"02:aa:bb:00:00:01","authorize":true,"controller":0}"#;
        crate::agent_bus::push_to_agents(&store0, "/v1/agent/authorize", body0);
        let line0 = h.read_line();
        assert!(line0.starts_with("PUSH /v1/agent/authorize "), "{line0}");
        assert!(line0.ends_with(&*String::from_utf8_lossy(body0)), "{line0}");
        let body1 = br#"{"mac":"02:aa:bb:00:00:02","authorize":true,"controller":1}"#;
        crate::agent_bus::push_to_agents(&store1, "/v1/agent/authorize", body1);
        let line1 = h.read_line();
        assert!(line1.starts_with("PUSH /v1/agent/authorize "), "{line1}");
        assert!(line1.ends_with(&*String::from_utf8_lossy(body1)), "{line1}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_reconnects_after_controller_drop() {
        let _g = crate::eap_relay::test_lock().await;
        crate::eap_relay::test_reset();
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(
            crate::transport::api_server_config(&certs.srv_crt, &certs.srv_key, &certs.ca).unwrap(),
        );
        let handles: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let handles_srv = handles.clone();
        let store_srv = store.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { break };
                let acceptor = acceptor.clone();
                let store = store_srv.clone();
                let h = tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    let cn = tls.get_ref().1.peer_certificates()
                        .and_then(|c| c.first())
                        .and_then(|c| crate::api::cert_cn(c.as_ref()))
                        .unwrap_or_default();
                    crate::agent_bus::serve_session(tls, store, cn, false).await;
                });
                handles_srv.lock().unwrap().push(h);
            }
        });
        let mut h = StdioHarness::spawn(&harness, port, &certs);
        let wait_conn = |n: usize| {
            let handles = handles.clone();
            async move {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                loop {
                    if handles.lock().unwrap().len() >= n {
                        break;
                    }
                    assert!(std::time::Instant::now() < deadline, "connection {n} not accepted");
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            }
        };
        wait_conn(1).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // First request completes over connection 1.
        let _ = h.exchange(&[2, 1, 0, 5, 1]);
        // Drop the controller-side connection; the C agent must reconnect.
        let first = handles.lock().unwrap()[0].abort_handle();
        first.abort();
        wait_conn(2).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let _ = h.exchange(&[2, 1, 0, 5, 1]);
        assert!(handles.lock().unwrap().len() >= 2, "agent did not reconnect");
        drop(h);
        server.abort();
        crate::eap_relay::test_reset();
    }


    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_m2_authorize_push() {
        let _g = crate::eap_relay::test_lock().await;
        crate::eap_relay::test_reset();
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        let client = [0x02u8, 0, 0, 0, 0, 1];
        let bssid = [0x02u8, 0, 0, 0, 0, 2];
        let ssid = "wavetail-keyed";
        let pass = "hunter2";
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "keyed_bss".into() },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&bssid)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "w2v5",
                               "ssid": ssid, "encryption": "psk2", "key": pass}),
            None,
        );
        let addr = start_bus_server(store.clone(), &certs).await;
        let mut h = StdioHarness::spawn_push_wait(&harness, addr.port(), &certs);
        assert_eq!(h.read_line(), "READY");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while crate::agent_bus::agent_by_cn_for("controller0", "ap1").is_none() {
            assert!(std::time::Instant::now() < deadline, "agent not registered");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let now = crate::now_ms();
        let m1 = crate::ptk::handle_assoc_keyed(&store, "ap1", &client, "w2v5", now)
            .expect("M1 generated for keyed PSK BSS");
        assert!(!m1.is_empty());
        let anonce_hex = store
            .get(
                &crate::StateKey::UserField {
                    client: format!("eapol:{}", crate::splitmac::mac_str(&client)),
                    field: "m1".into(),
                },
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
        let pmk = crate::ptk::pmk_from_psk(pass, ssid);
        let snonce = [9u8; 32];
        let ptk = crate::ptk::derive_ptk(&pmk, &bssid, &client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let rsn_ie = [
            0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x0c, 0x00,
        ];
        let eth = crate::ptk::build_eapol_key(
            0x0008 | 0x0100 | 2, 16, 1, &snonce, &rsn_ie, Some(&kck), bssid, client,
        );
        let eapol = &eth[14..];
        let mut raw = vec![0x08, 0x01, 0x00, 0x00];
        raw.extend_from_slice(&bssid);
        raw.extend_from_slice(&client);
        raw.extend_from_slice(&[0xff; 6]);
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        raw.extend_from_slice(eapol);
        assert!(crate::dataplane::handle_raw_eapol_frame(store.clone(), &raw).unwrap());
        // Port authorization happens on M4 (PTKINITDONE), not M2.
        let m3_rc = store
            .get(
                &crate::StateKey::UserField {
                    client: format!("eapol:{}", crate::splitmac::mac_str(&client)),
                    field: "tx_replay".into(),
                },
                crate::now_ms(),
            )
            .and_then(|v| v.as_u64())
            .unwrap();
        let m4_eth = crate::ptk::build_eapol_key(
            0x0008 | 0x0100 | 0x0200 | 2,
            16,
            m3_rc,
            &[0u8; 32],
            &[],
            Some(&kck),
            bssid,
            client,
        );
        let mut raw4 = vec![0x08, 0x01, 0x00, 0x00];
        raw4.extend_from_slice(&bssid);
        raw4.extend_from_slice(&client);
        raw4.extend_from_slice(&[0xff; 6]);
        raw4.extend_from_slice(&[0, 0]);
        raw4.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        raw4.extend_from_slice(&m4_eth[14..]);
        assert!(crate::dataplane::handle_raw_eapol_frame(store.clone(), &raw4).unwrap());
        let line = h.read_line();
        assert!(line.starts_with("PUSH /v1/agent/authorize "), "{line}");
        assert!(line.contains(r#""authorize":[{"mac":"02:00:00:00:00:01","method":"4wh"}]"#), "{line}");
    }


    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_dual_controller_failover() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store0 = Arc::new(StateStore::new("controller0"));
        let store1 = Arc::new(StateStore::new("controller1"));
        for s in [&store0, &store1] {
            s.set_local(
                crate::StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
                serde_json::json!({}),
                None,
            );
        }
        let (addr0, handles0) = start_bus_server_tracked(store0.clone(), &certs).await;
        let (addr1, _handles1) = start_bus_server_tracked(store1.clone(), &certs).await;
        let mut h = StdioHarness::spawn_dual(&harness, addr0.port(), addr1.port(), &certs);
        assert_eq!(h.read_line(), "READY");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while crate::agent_bus::agent_by_cn_for("controller0", "ap1").is_none()
            || crate::agent_bus::agent_by_cn_for("controller1", "ap1").is_none()
        {
            assert!(std::time::Instant::now() < deadline, "agents not registered");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // Drop controller0's connection. controller1 must keep working while
        // the agent reconnects to controller0.
        let h0 = handles0.lock().unwrap()[0].abort_handle();
        h0.abort();
        crate::agent_bus::push_to_agents(&store1, "/v1/agent/authorize", b"{\"controller\":1}");
        let line1 = h.read_line();
        assert!(line1.contains("\"controller\":1"), "controller1 unaffected: {line1}");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while handles0.lock().unwrap().len() < 2 {
            assert!(std::time::Instant::now() < deadline, "controller0 did not accept reconnect");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        crate::agent_bus::push_to_agents(&store0, "/v1/agent/authorize", b"{\"controller\":0}");
        let line0 = h.read_line();
        assert!(line0.contains("\"controller\":0"), "controller0 push after reconnect: {line0}");
    }


    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_desired_mdns_policy_and_local_breakout_fingerprint() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        let mac = [0x02u8, 0, 0, 0, 0, 0x55];
        let mac_s = crate::splitmac::mac_str(&mac);
        let dev_s = "02:00:00:00:00:99";
        let dev_mac = crate::ha::parse_mac(dev_s).unwrap();
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({
                "area": "lobby",
                "mdns_whitelist_active": true,
                "mdns_device_macs": [dev_s],
                "mdns_devices": [{"mac": dev_s, "services": ["_ipp._tcp"]}],
            }),
            None,
        );
        let addr = start_bus_server(store.clone(), &certs).await;
        // Association through the real C agent bus records the AP clock.
        let assoc = serde_json::json!({
            "mac": mac_s, "vlan": 100, "new_assoc": true,
            "assoc_mono_ms": 5000, "sent_mono_ms": 5300,
        }).to_string();
        let (st, _) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                          "/v1/agent/client", &assoc).await;
        assert_eq!(st, "200 OK");
        // Local-breakout observations delivered by the agent's fingerprint
        // batching path over the bus.
        let ll = crate::proxy_integration_tests::client_ll(1);
        let rs = crate::proxy_integration_tests::rs_frame(mac, ll);
        let rs_hex: String = crate::dp_protocol::hex_encode(&rs);
        let batch = serde_json::json!([
            {"type":"rs","vlan":100,"observed_mono_ms":5050,"frame":rs_hex}
        ]).to_string();
        let (st, body) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                             "/v1/agent/fingerprint", &batch).await;
        assert_eq!(st, "200 OK");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["accepted"], 1, "{v}");
        let rows = crate::users::build_users(&store, crate::now_ms());
        assert_eq!(rows[0].rs_delay_ms, Some(50), "local breakout RS timing recorded");
        // mDNS local-breakout frame observation feeds the controller mDNS table
        // and device fingerprint.
        let ipp = crate::proxy_integration_tests::mdns_dns_frame(
            dev_mac, "_ipp._tcp", Some("Kyocera ECOSYS M5521cdn"), Some("printer.local"),
        );
        let ipp_hex: String = crate::dp_protocol::hex_encode(&ipp);
        let mdns_batch = serde_json::json!([
            {"type":"mdns","vlan":100,"frame":ipp_hex}
        ]).to_string();
        let (st, body) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                             "/v1/agent/fingerprint", &mdns_batch).await;
        assert_eq!(st, "200 OK");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["accepted"], 1, "{v}");
        let fp = store.get(
            &crate::StateKey::UserField { client: dev_s.into(), field: "mdns_fingerprint".into() },
            crate::now_ms(),
        ).expect("mDNS device fingerprint recorded");
        assert!(fp["services"].as_array().unwrap().iter().any(|s| s == "_ipp._tcp"), "{fp}");
        let snap = crate::mdns::snapshot_json(&store, crate::now_ms());
        assert_eq!(snap["devices"][0]["services"][0]["service"], "_ipp._tcp", "{snap}");
        // Desired-state response over the real C agent bus carries the
        // effective mDNS local-breakout whitelist and queued client action.
        crate::users::queue_client_action(&store, &mac_s, "reauth", "test", crate::now_ms()).unwrap();
        let (st, body) = run_harness_request(&harness, "GET", addr.port(), &certs,
                                             "/v1/agent/desired", "").await;
        assert_eq!(st, "200 OK");
        let desired: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(desired["mdns_whitelist_active"], true, "{desired}");
        assert_eq!(desired["mdns_devices"][0]["mac"], dev_s, "{desired}");
        assert_eq!(desired["mdns_devices"][0]["services"], serde_json::json!(["_ipp._tcp"]));
        assert_eq!(desired["client_actions"][0]["action"], "reauth", "{desired}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_blacklist_and_client_action_pushes() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({}),
            None,
        );
        let addr = start_bus_server(store.clone(), &certs).await;
        let mut h = StdioHarness::spawn_push_wait(&harness, addr.port(), &certs);
        assert_eq!(h.read_line(), "READY");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while crate::agent_bus::agent_by_cn_for("controller0", "ap1").is_none() {
            assert!(std::time::Instant::now() < deadline, "agent not registered");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let mac = "02:00:00:00:00:70";
        let now = crate::now_ms();
        crate::users::blacklist_client(&store, mac, Some("lost"), "test", now).unwrap();
        let line = h.read_line();
        assert!(line.starts_with("PUSH /v1/agent/blacklist "), "{line}");
        assert!(line.contains(r#""mac":"02:00:00:00:00:70""#) && line.contains(r#""banned":true"#), "{line}");
        crate::users::queue_client_action(&store, mac, "reauth", "test", now + 1).unwrap();
        let line = h.read_line();
        assert!(line.starts_with("PUSH /v1/agent/client_action "), "{line}");
        assert!(line.contains(r#""action":"reauth""#), "{line}");
        crate::users::unblacklist_client(&store, mac, now + 2).unwrap();
        let line = h.read_line();
        assert!(line.starts_with("PUSH /v1/agent/blacklist "), "{line}");
        assert!(line.contains(r#""banned":false"#), "{line}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_on_demand_pmksa_get() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        let ssid = "roam-ssid";
        let iface = "w2v5";
        let bssid = [0x02u8, 0, 0, 0, 0, 0xa2];
        let client = [0x02u8, 0, 0, 0, 0, 0x77];
        let client_s = crate::splitmac::mac_str(&client);
        for ap in ["ap1", "ap2"] {
            store.set_local(
                crate::StateKey::UserField { client: format!("ap:{ap}"), field: "profile:default_radio0".into() },
                serde_json::json!({
                    "ifaces": "default_radio0", "ifname": iface,
                    "profile_name": ssid, "ssid": ssid,
                    "encryption": "wpa2", "key": "", "okc": true,
                }),
                None,
            );
            store.set_local(
                crate::StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
                serde_json::json!({}),
                None,
            );
        }
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "bss_map".into() },
            serde_json::json!({iface: crate::splitmac::mac_str(&bssid)}),
            None,
        );
        let pmk = [0x44u8; 32];
        store.set_local(
            crate::StateKey::Pmk { client: client_s.clone(), pmkid: ssid.into() },
            serde_json::json!({"pmk": crate::dp_protocol::hex_encode(&pmk), "msk": ""}),
            None,
        );
        let addr = start_bus_server(store.clone(), &certs).await;
        let body = serde_json::json!({"mac": client_s, "iface": iface}).to_string();
        let (st, resp) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                             "/v1/agent/pmksa/get", &body).await;
        assert_eq!(st, "200 OK");
        let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
        let pm = &v["pmksa"];
        assert_eq!(pm["pmk"], crate::dp_protocol::hex_encode(&pmk));
        assert!(pm["pmkid"].as_str().is_some_and(|s| s.len() == 32), "{v}");
        assert_eq!(pm["akmp"], crate::ft_keys::WPA_KEY_MGMT_IEEE8021X);
    }


    #[tokio::test]
    async fn push_offline_queue_ack_and_reconnect_redelivery() {
        const CN: &str = "ap-push-reliability";
        let store = Arc::new(StateStore::new("controller0"));
        store.set_local(
            crate::StateKey::UserField { client: format!("ap:{CN}"), field: "fleet".into() },
            serde_json::json!({}),
            None,
        );
        // Push while the agent is offline: queued until a connection arrives.
        crate::agent_bus::push_to_agents(&store, "/v1/agent/authorize", b"{\"n\":1}");

        let (client, server) = connect_pair();
        let srv = tokio::spawn(serve_session(server, store.clone(), CN.into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await;
        let first = read_from(&mut c).await;
        let id1 = match &first {
            AgentBusMessage::Push { id, path, body } => {
                assert_eq!(path, "/v1/agent/authorize");
                assert_eq!(body, b"{\"n\":1}");
                *id
            }
            other => panic!("expected queued push, got {other:?}"),
        };
        // Drop the connection without acknowledging: reconnect must resend.
        drop(c);
        let _ = srv.await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let (client, server) = connect_pair();
        let _srv2 = tokio::spawn(serve_session(server, store.clone(), CN.into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await;
        let again = read_from(&mut c).await;
        match again {
            AgentBusMessage::Push { id, path, body } => {
                assert_eq!(id, id1, "redelivered with the same id");
                assert_eq!(path, "/v1/agent/authorize");
                assert_eq!(body, b"{\"n\":1}");
            }
            other => panic!("expected redelivered push, got {other:?}"),
        }
        write_to(
            &mut c,
            &AgentBusMessage::Response { id: id1, status: "200 OK".into(), body: Vec::new() },
        )
        .await;
        // A second online push rejected with 404 must also be cleared.
        crate::agent_bus::push_to_agents(&store, "/v1/agent/blacklist", b"{\"n\":2}");
        let second = read_from(&mut c).await;
        let id2 = match second {
            AgentBusMessage::Push { id, path, .. } => {
                assert_eq!(path, "/v1/agent/blacklist");
                id
            }
            other => panic!("expected online push, got {other:?}"),
        };
        write_to(
            &mut c,
            &AgentBusMessage::Response { id: id2, status: "404 Not Found".into(), body: Vec::new() },
        )
        .await;
        write_to(&mut c, &AgentBusMessage::BusPing).await;
        assert_eq!(read_from(&mut c).await, AgentBusMessage::BusPong);
        drop(c);

        // Reconnect again: both acknowledged pushes must be gone.
        let (client, server) = connect_pair();
        let _srv3 = tokio::spawn(serve_session(server, store, CN.into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await;
        write_to(&mut c, &AgentBusMessage::BusPing).await;
        assert_eq!(read_from(&mut c).await, AgentBusMessage::BusPong, "no stale push after ack");
    }


    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_remaining_agent_routes_over_bus() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        let mac = "02:00:00:00:00:55";
        let bssid = [0x02u8, 0, 0, 0, 0, 0x20];
        store.set_local(
            crate::StateKey::UserField { client: "ha".into(), field: "controllers".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() },
            serde_json::json!(["controller0", "controller1"]),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({"area": "lobby"}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "keyed_bss".into() },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&bssid)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0", "ifname": "w2v5", "ssid": "rt",
                "encryption": "psk2", "key": "hunter2", "ft": true,
                "controller_handshake": true, "vlan": 5,
            }),
            None,
        );
        let addr = start_bus_server(store.clone(), &certs).await;
        // Binding / HA owner selection.
        let body = serde_json::json!({
            "mac": mac, "ap_ip": "10.0.0.5", "ipv4": "10.0.100.5",
        }).to_string();
        let (st, resp) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                             "/v1/agent/binding", &body).await;
        assert_eq!(st, "200 OK");
        let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["mac"], mac, "{v}");
        assert!(v["owner"].as_str().is_some(), "{v}");
        let ips = store.get(
            &crate::StateKey::UserField { client: mac.into(), field: "ipv4".into() },
            crate::now_ms(),
        ).expect("bound ipv4 recorded");
        assert!(ips.as_array().unwrap().iter().any(|v| v == "10.0.100.5"), "{ips}");
        // BSS inventory and beacon reports.
        let inv = serde_json::json!([{
            "ifname": "w5", "bssid": "02:00:00:00:20:01", "ssid": "rt",
            "op_class": 115, "channel": 36,
        }]).to_string();
        let (st, resp) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                             "/v1/agent/bss-inventory", &inv).await;
        assert_eq!(st, "200 OK");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&resp).unwrap()["bss"], 1);
        let beacon = serde_json::json!({
            "ifname": "w5", "client": mac,
            "reports": [{"bssid": "02:00:00:00:20:01", "rcpi": 70}],
        }).to_string();
        let (st, resp) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                             "/v1/agent/beacon-report", &beacon).await;
        assert_eq!(st, "200 OK");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&resp).unwrap()["obs"], 1);
        // Ops report and AP info.
        let ops = serde_json::json!({
            "link": {"iface": "eth0", "carrier": true, "speed_mbps": 1000, "mtu": 1500},
            "mtu_path": 1500, "mtu_expected": 9000,
            "probes": [{"vlan": 5, "probe": "dhcp", "ok": true, "offered_ip": "10.0.0.5"}],
        }).to_string();
        let (st, _) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                          "/v1/agent/ops", &ops).await;
        assert_eq!(st, "200 OK");
        assert_eq!(store.get(
            &crate::StateKey::UserField { client: "ap:ap1".into(), field: "mtu_probe".into() },
            crate::now_ms(),
        ).unwrap()["degraded"], true);
        let (st, _) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                          "/v1/agent/ap-info", r#"{"radios":[]}"#).await;
        assert_eq!(st, "200 OK");
        assert!(store.get(
            &crate::StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            crate::now_ms(),
        ).is_some());
        // BFD state.
        let (st, _) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                          "/v1/agent/bfd", r#"{"peer":"10.0.0.5","up":true}"#).await;
        assert_eq!(st, "200 OK");
        assert_eq!(store.get(
            &crate::StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller0".into() },
            crate::now_ms(),
        ), Some(serde_json::json!(true)));
        // Target-BSS TK and XXKey reports.
        let tk = serde_json::json!({
            "mac": mac, "iface": "w2v5", "tk": "ab".repeat(16),
            "suite": "gcmp", "aa": crate::splitmac::mac_str(&bssid), "ft": true,
        }).to_string();
        let (st, _) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                          "/v1/agent/tk", &tk).await;
        assert_eq!(st, "200 OK");
        assert_eq!(crate::splitmac::lookup_tk(&store, mac, crate::now_ms()).unwrap().aa, bssid);
        let xx = serde_json::json!({
            "mac": mac, "iface": "w2v5", "xxkey": "55".repeat(32),
        }).to_string();
        let (st, _) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                          "/v1/agent/xxkey", &xx).await;
        assert_eq!(st, "200 OK");
        // Disconnect report.
        let (st, _) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                          "/v1/agent/disconnect",
                                          &serde_json::json!({"mac":mac,"reason":3,"iface":"w2v5"}).to_string()).await;
        assert_eq!(st, "200 OK");
        assert!(store.get(
            &crate::StateKey::UserField { client: mac.into(), field: "last_disconnect".into() },
            crate::now_ms(),
        ).is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_offline_push_delivered_on_connect() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({}),
            None,
        );
        let addr = start_bus_server(store.clone(), &certs).await;
        // Queue before any agent connection exists.
        crate::agent_bus::push_to_agents(&store, "/v1/agent/blacklist", br#"{"mac":"02:00:00:00:00:99","banned":true}"#);
        let mut h = StdioHarness::spawn_push_wait(&harness, addr.port(), &certs);
        let mut got_push = false;
        for _ in 0..3 {
            let line = h.read_line();
            if line.starts_with("PUSH /v1/agent/blacklist ") {
                assert!(line.contains(r#""banned":true"#), "{line}");
                got_push = true;
                break;
            }
        }
        assert!(got_push, "queued offline push was not delivered on connect");
    }


    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_mdns_local_breakout_policy_pipeline() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        let dev_s = "aa:bb:cc:dd:ee:ff";
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({
                "area": "lobby",
                "mdns_whitelist_active": true,
                "mdns_device_macs": [dev_s],
                "mdns_devices": [{"mac": dev_s, "services": ["_ipp._tcp"]}],
            }),
            None,
        );
        let addr = start_bus_server(store, &certs).await;
        let harness_path = harness.clone();
        let cert = certs.cli_crt.to_string_lossy().to_string();
        let key = certs.cli_key.to_string_lossy().to_string();
        let ca = certs.ca.to_string_lossy().to_string();
        let port = addr.port().to_string();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(&harness_path)
                .args(["--mdns-policy", &port, &cert, &key, &ca, "5000"])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "mdns policy harness failed: {stdout} {}",
                String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains("MDNS_POLICY OK"), "{stdout}");
    }


    #[test]
    fn c_agent_bus_e2e_dual_controller_storm() {
      let rt = tokio::runtime::Builder::new_multi_thread()
          .worker_threads(8)
          .max_blocking_threads(4096)
          .enable_all()
          .build()
          .unwrap();
      rt.block_on(async {
        let _g = crate::eap_relay::test_lock().await;
        crate::eap_relay::test_reset();
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        const CLIENTS: usize = 768;
        const ROUNDS: usize = 6;
        let certs = make_certs();
        let store0 = Arc::new(StateStore::new("controller0"));
        let store1 = Arc::new(StateStore::new("controller1"));
        setup_eap_store_radios(&store0);
        setup_eap_store_radios(&store1);
        let addr0 = start_bus_server(store0.clone(), &certs).await;
        let addr1 = start_bus_server(store1.clone(), &certs).await;
        let (mock, mock_addr, _peak, stop) =
            crate::eap_relay::eap_relay_tests::spawn_concurrent_radius(CLIENTS * 2, ROUNDS, 500);
        crate::eap_relay::init(crate::eap_relay::EapRelayConfig {
            upstream: mock_addr,
            acct_upstream: mock_addr,
            secret: Arc::new(b"relay-test-secret".to_vec()),
            nas_identifier: "test-nas".into(),
            timeout: std::time::Duration::from_secs(10),
        });
        let h0 = run_harness_storm_tag(&harness, addr0.port(), &certs, CLIENTS, ROUNDS, 15_000, 0);
        let h1 = run_harness_storm_tag(&harness, addr1.port(), &certs, CLIENTS, ROUNDS, 15_000, 1);
        let ((st0, out0, err0), (st1, out1, err1)) = tokio::join!(h0, h1);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        mock.join().unwrap();
        assert!(st0.success(), "controller0 storm failed: {st0:?} {err0}");
        assert!(st1.success(), "controller1 storm failed: {st1:?} {err1}");
        let limit = if cfg!(debug_assertions) { 5000 } else { 1000 };
        for (name, out, tag) in [("controller0", &out0, 0u8), ("controller1", &out1, 1u8)] {
            let done = out.lines().find_map(|l| l.strip_prefix("DONE ")).expect("DONE line");
            assert!(done.contains(&format!("completed={CLIENTS}")), "{name}: {done}");
            let ms: u64 = done.split("elapsed_ms=").nth(1).unwrap().trim().parse().unwrap();
            assert!(ms < limit, "{name} storm took {ms} ms; target < {limit} ms ({done})");
            let _ = tag;
        }
        // Both controllers captured PMKs for their own client sets.
        for (store, tag) in [(store0, 0u8), (store1, 1u8)] {
            for i in 0..CLIENTS {
                let mac = format!("02:02:bb:{tag:02x}:{:02x}:{:02x}",
                                  (i >> 8) & 0xff, i & 0xff);
                assert!(store.get(
                    &crate::StateKey::Pmk { client: mac, pmkid: "wavetail-eap".into() },
                    crate::now_ms(),
                ).is_some(), "missing PMK on controller{tag} for client {i}");
            }
        }
        crate::eap_relay::test_reset();
      });
    }


    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn sae_ppsk_concurrent_auth_storm() {
        let _g = crate::eap_relay::test_lock().await;
        const CLIENTS: usize = 32;
        let store = Arc::new(StateStore::new("controller0"));
        let ap = [0x02u8, 0, 0, 0, 0, 0x82];
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "keyed_bss".into() },
            serde_json::json!({"phy0-ap0": crate::splitmac::mac_str(&ap)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({
                "ifaces": "default_radio0", "ifname": "phy0-ap0",
                "ssid": "ppsk-sae", "encryption": "wpa3-sae", "key": "fallback-pass",
                "controller_handshake": true,
                "private_psks": [{"name": "alice", "key": "alice-pass"}],
            }),
            None,
        );
        let mut tasks = Vec::new();
        for i in 0..CLIENTS {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                let client = [0x02u8, 0, 0, 0, (i >> 8) as u8, i as u8];
                let mac = crate::splitmac::mac_str(&client);
                let mut c = crate::sae::TestSaeClient::new(ap, client, "ppsk-sae", b"alice-pass", true);
                let body = |frame: &[u8]| {
                    let hex: String = crate::dp_protocol::hex_encode(frame);
                    serde_json::json!({"mac": mac, "iface": "phy0-ap0", "frame": hex}).to_string()
                };
                let resp = crate::api::route(
                    &store, "POST", "/v1/agent/auth", body(&c.commit_frame()).as_bytes(),
                    false, Some("ap1"), None,
                ).await;
                let text = String::from_utf8_lossy(&resp);
                assert!(text.starts_with("HTTP/1.1 200"), "{text}");
                let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                let v: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
                let f1: Vec<u8> = (0..v["frame"].as_str().unwrap().len() / 2)
                    .map(|j| u8::from_str_radix(&v["frame"].as_str().unwrap()[j*2..j*2+2], 16).unwrap())
                    .collect();
                c.absorb_server_commit(&f1).unwrap();
                let resp = crate::api::route(
                    &store, "POST", "/v1/agent/auth", body(&c.confirm_frame(1)).as_bytes(),
                    false, Some("ap1"), None,
                ).await;
                let text = String::from_utf8_lossy(&resp);
                assert!(text.starts_with("HTTP/1.1 200"), "{text}");
                let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                let v: serde_json::Value = serde_json::from_slice(&resp[split + 4..]).unwrap();
                let f2: Vec<u8> = (0..v["frame"].as_str().unwrap().len() / 2)
                    .map(|j| u8::from_str_radix(&v["frame"].as_str().unwrap()[j*2..j*2+2], 16).unwrap())
                    .collect();
                assert!(c.verify_server_confirm(&f2, 1), "client {i} SAE confirm");
                assert!(store.get(
                    &crate::StateKey::Pmk { client: mac, pmkid: "ppsk-sae".into() },
                    crate::now_ms(),
                ).is_some(), "client {i} PMK missing");
            }));
        }
        let start = std::time::Instant::now();
        for t in tasks {
            t.await.unwrap();
        }
        let elapsed = start.elapsed();
        eprintln!("SAE_PPSK_STORM {CLIENTS} clients in {elapsed:?}");
        assert!(elapsed < std::time::Duration::from_secs(if cfg!(debug_assertions) { 30 } else { 5 }),
                "SAE/PPSK storm took {elapsed:?}");
    }


    async fn run_real_eap_method_storm(method: EapMethod, clients: usize) {
        let _g = crate::eap_relay::test_lock().await;
        crate::eap_relay::test_reset();
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        setup_eap_store(&store);
        let addr = start_bus_server(store.clone(), &certs).await;
        let stop = Arc::new(AtomicBool::new(false));
        let (mock, mock_addr) =
            spawn_method_radius_multi(&certs, method, clients, stop.clone());
        crate::eap_relay::init(crate::eap_relay::EapRelayConfig {
            upstream: mock_addr,
            acct_upstream: mock_addr,
            secret: Arc::new(METHOD_SECRET.to_vec()),
            nas_identifier: "test-nas".into(),
            timeout: std::time::Duration::from_secs(10),
        });
        let mut tasks = Vec::new();
        for tag in 1..=clients as u8 {
            let harness = harness.clone();
            let certs_c = certs.clone();
            let port = addr.port();
            tasks.push(tokio::task::spawn_blocking(move || {
                let mut h = StdioHarness::spawn_with_tag(&harness, port, &certs_c, tag);
                let res = drive_eap_method(&mut h, &certs_c, method);
                drop(h);
                (tag, res)
            }));
        }
        let start = std::time::Instant::now();
        for t in tasks {
            let (tag, (success, m1)) = t.await.unwrap();
            assert!(success, "{method:?} client {tag} did not complete");
            assert!(m1, "{method:?} client {tag}: missing M1 after Accept");
        }
        let elapsed = start.elapsed();
        stop.store(true, AtomicOrdering::Relaxed);
        mock.join().unwrap();
        for tag in 1..=clients as u8 {
            let mac = format!("02:aa:bb:00:00:{tag:02x}");
            assert!(store.get(
                &crate::StateKey::Pmk { client: mac, pmkid: "wavetail-eap".into() },
                crate::now_ms(),
            ).is_some(), "{method:?} client {tag}: PMK not captured");
        }
        let limit = std::time::Duration::from_secs(if cfg!(debug_assertions) { 20 } else { 5 });
        assert!(elapsed < limit, "{method:?} {clients}-client storm took {elapsed:?}");
        crate::eap_relay::test_reset();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_eap_tls_storm() {
        run_real_eap_method_storm(EapMethod::Tls, 8).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_eap_ttls_gtc_storm() {
        run_real_eap_method_storm(EapMethod::TtlsGtc, 8).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_eap_gtc_storm() {
        run_real_eap_method_storm(EapMethod::Gtc, 8).await;
    }


    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c_agent_bus_e2e_eapol_route_m2_authorize() {
        let _g = crate::eap_relay::test_lock().await;
        let Some(harness) = agent_bus_harness() else {
            eprintln!("skipping C agent bus e2e: no harness/SDK host");
            return;
        };
        let certs = make_certs();
        let store = Arc::new(StateStore::new("controller0"));
        let client = [0x02u8, 0, 0, 0, 0, 0x31];
        let bssid = [0x02u8, 0, 0, 0, 0, 0x32];
        let ssid = "wavetail-eapol-route";
        let pass = "hunter2";
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "keyed_bss".into() },
            serde_json::json!({"w2v5": crate::splitmac::mac_str(&bssid)}),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
            serde_json::json!({"ifaces": "default_radio0", "ifname": "w2v5",
                               "ssid": ssid, "encryption": "psk2", "key": pass}),
            None,
        );
        let addr = start_bus_server(store.clone(), &certs).await;
        let now = crate::now_ms();
        assert!(crate::ptk::handle_assoc_keyed(&store, "ap1", &client, "w2v5", now).is_some());
        let anonce_hex = store.get(
            &crate::StateKey::UserField {
                client: format!("eapol:{}", crate::splitmac::mac_str(&client)),
                field: "m1".into(),
            },
            now,
        ).unwrap()["anonce"].as_str().unwrap().to_string();
        let mut anonce = [0u8; 32];
        for (i, ch) in anonce_hex.as_bytes().chunks(2).enumerate() {
            anonce[i] = u8::from_str_radix(std::str::from_utf8(ch).unwrap(), 16).unwrap();
        }
        let pmk = crate::ptk::pmk_from_psk(pass, ssid);
        let snonce = [7u8; 32];
        let ptk = crate::ptk::derive_ptk(&pmk, &bssid, &client, &anonce, &snonce);
        let kck: [u8; 16] = ptk[0..16].try_into().unwrap();
        let rsn_ie = [
            0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x0c, 0x00,
        ];
        let eth = crate::ptk::build_eapol_key(
            0x0008 | 0x0100 | 2, 16, 1, &snonce, &rsn_ie, Some(&kck), bssid, client,
        );
        let eapol = &eth[14..];
        let frame_hex: String = crate::dp_protocol::hex_encode(eapol);
        let body = serde_json::json!({
            "src": crate::splitmac::mac_str(&client),
            "dst": crate::splitmac::mac_str(&bssid),
            "iface": "w2v5",
            "frame": frame_hex,
        }).to_string();
        let (st, resp) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                             "/v1/agent/eapol", &body).await;
        assert_eq!(st, "200 OK");
        let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(v["ok"], true, "{v}");
        assert!(v.get("authorize").is_none(), "authorize deferred to M4: {v}");
        let m3_rc = store
            .get(
                &crate::StateKey::UserField {
                    client: format!("eapol:{}", crate::splitmac::mac_str(&client)),
                    field: "tx_replay".into(),
                },
                crate::now_ms(),
            )
            .and_then(|v| v.as_u64())
            .unwrap();
        let m4_eth = crate::ptk::build_eapol_key(
            0x0008 | 0x0100 | 0x0200 | 2,
            16,
            m3_rc,
            &[0u8; 32],
            &[],
            Some(&kck),
            bssid,
            client,
        );
        let body4 = serde_json::json!({
            "src": crate::splitmac::mac_str(&client),
            "dst": crate::splitmac::mac_str(&bssid),
            "iface": "w2v5",
            "frame": crate::dp_protocol::hex_encode(&m4_eth[14..]),
        }).to_string();
        let (st4, resp4) = run_harness_request(&harness, "POST", addr.port(), &certs,
                                               "/v1/agent/eapol", &body4).await;
        assert_eq!(st4, "200 OK");
        let v4: serde_json::Value = serde_json::from_str(&resp4).unwrap();
        assert_eq!(v4["ok"], true, "{v4}");
        assert_eq!(v4["authorize"][0]["method"], "4wh", "{v4}");
        let tk = store.get(
            &crate::StateKey::UserField {
                client: crate::splitmac::mac_str(&client),
                field: "tk".into(),
            },
            crate::now_ms(),
        ).unwrap();
        assert_eq!(tk["kck_verified"], true);
    }

    #[tokio::test]
    async fn push_pb_ack_clears_pending_queue_and_reconnect_redelivery() {
        use crate::agent_bus_pb as pb;
        use prost::Message as _;
        const CN: &str = "ap-push-pb-reliability";
        let store = Arc::new(StateStore::new("controller0"));
        store.set_local(
            crate::StateKey::UserField { client: format!("ap:{CN}"), field: "fleet".into() },
            serde_json::json!({}),
            None,
        );
        crate::agent_bus::clear_pending_pushes(store.controller_id(), CN);
        let report = pb::AuthReport {
            mac: "02:00:00:00:00:01".into(),
            iface: "phy0-ap0".into(),
            frame: vec![0xb0, 0, 0, 0],
        };
        let payload = report.encode_to_vec();
        crate::agent_bus::queue_push_pb(
            store.controller_id(),
            CN,
            "/v1/agent/auth_tx",
            payload.clone(),
        );
        assert_eq!(
            crate::agent_bus::pending_push_messages(store.controller_id(), CN).len(),
            1,
        );

        let (client, server) = connect_pair();
        let srv = tokio::spawn(serve_session(server, store.clone(), CN.into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await;
        let push = read_from(&mut c).await;
        let id = match push {
            AgentBusMessage::PushPb { id, path, body } => {
                assert_eq!(path, "/v1/agent/auth_tx");
                assert_eq!(body, payload);
                id
            }
            other => panic!("expected queued PushPb, got {other:?}"),
        };
        write_to(
            &mut c,
            &AgentBusMessage::Response { id, status: "200 OK".into(), body: Vec::new() },
        )
        .await;
        write_to(&mut c, &AgentBusMessage::BusPing).await;
        assert_eq!(read_from(&mut c).await, AgentBusMessage::BusPong);
        assert!(crate::agent_bus::pending_push_messages(store.controller_id(), CN).is_empty(),
            "PushPb ack must clear the pending queue entry");
        drop(c);
        let _ = srv.await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let (client, server) = connect_pair();
        let _srv2 = tokio::spawn(serve_session(server, store, CN.into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await;
        write_to(&mut c, &AgentBusMessage::BusPing).await;
        assert_eq!(read_from(&mut c).await, AgentBusMessage::BusPong,
            "acknowledged PushPb must not replay on reconnect");
    }
}

#[cfg(test)]
mod tests {
    use crate::agent_bus::{agent_by_cn, read_msg, serve_session, write_msg, AgentBusMessage, PROTO};
    use crate::StateStore;
    use std::sync::Arc;
    use tokio::io::{AsyncRead, AsyncWrite};

    /// A minimal in-memory framed duplex pipe: anything written to one end
    /// becomes readable at the other, preserving frame boundaries via the
    /// length prefix (the codec reads exact lengths, so tokio's duplex
    /// stream suffices directly).
    async fn connect_pair() -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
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
        let (client, server) = connect_pair().await;
        let store = Arc::new(StateStore::new("controller0"));
        tokio::spawn(serve_session(server, store, "ap-1".into(), false));
        let mut c = client;

        // Wrong CN: server drops the connection without a Hello back.
        write_to(&mut c, &AgentBusMessage::Hello { ap: "other".into(), proto: PROTO }).await;
        let gone = tokio::time::timeout(std::time::Duration::from_millis(500), read_msg(&mut c)).await;
        assert!(matches!(gone, Err(_) | Ok(Err(_)) | Ok(Ok(None))), "mismatched CN must be dropped");

        // Right CN + proto: Hello comes back.
        let (client, server) = connect_pair().await;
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
        let (client, server) = connect_pair().await;
        let store = Arc::new(StateStore::new("controller0"));
        store.set_local(
            crate::StateKey::UserField { client: format!("ap:{CN}"), field: "profile".into() },
            serde_json::json!({"ssid": "wifictl-lab", "encryption": "psk2", "key": "secret"}),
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
                assert_eq!(v["profile"]["ssid"], "wifictl-lab", "route() body passed through");
            }
            other => panic!("expected Response, got {other:?}"),
        }
    }

    /// The storm property at the bus level: many requests in flight on one
    /// connection are all answered — the reader never blocks on a slow
    /// route, and the writer keeps the pipe drained. Slow-poll route
    /// (desired) interleaved with fast ones all complete.
    #[tokio::test]
    async fn pipelined_requests_all_answered() {
        let (client, server) = connect_pair().await;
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
        let (client, server) = connect_pair().await;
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

    /// EAP over the bus: the /v1/agent/eap route must work inside the bus's
    /// per-request current-thread runtime. block_in_place panics there —
    /// this pins the spawn_blocking hop (and the EAPoL parse + relay
    /// plumbing end to end; the relay is unconfigured here, so the exchange
    /// is a clean empty-frame reply).
    #[tokio::test]
    async fn eap_route_survives_current_thread_runtime() {
        const CN: &str = "ap-1-eap";
        let (client, server) = connect_pair().await;
        let store = Arc::new(StateStore::new("controller0"));
        tokio::spawn(serve_session(server, store, CN.into(), false));
        let mut c = client;
        write_to(&mut c, &AgentBusMessage::Hello { ap: CN.into(), proto: PROTO }).await;
        let _ = read_from(&mut c).await;

        // ToDS data frame carrying EAPoL (LLC/SNAP 88 8e), as the agent
        // reports it. ta=client (addr2), ra=BSSID (addr1) per
        // parse_eapol_frame_from_80211. EAPoL: ver 2, type 0, body_len 5.
        let mut raw = vec![0u8; 24 + 8 + 9];
        raw[0] = 0x08;
        raw[1] = 0x01; // fc: ToDS set (LE bit 8), else the parser rejects
        raw[4..10].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]); // addr1 = RA = BSSID
        raw[10..16].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]); // addr2 = TA = client
        raw[24..32].copy_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e]);
        raw[32..37].copy_from_slice(&[2, 0, 0, 5, 1]); // EAPoL hdr + EAP-Response/Id (body_len 5)
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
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
}

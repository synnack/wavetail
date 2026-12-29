use crate::peer_pb;
use crate::{StateStore, StateValue, TypedStateUpdate};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub(crate) const PEER_PROTO_VERSION: u32 = 1;

pub type PeerUpdate = TypedStateUpdate;

#[derive(Clone, Debug)]
pub enum PeerMessage {
    Hello { controller_id: String, conn_index: u32, proto: u32 },
    SnapshotRequest,
    Snapshot { updates: Vec<PeerUpdate> },
    Update(PeerUpdate),
    Ack { seq: u64 },
}

/// Transport-independent peer sync logic. The mTLS transport sends/receives
/// these messages; the store owns all LWW/TTL decisions.
pub struct PeerSync;

impl PeerSync {
    pub fn hello(store: &StateStore, conn_index: u32) -> PeerMessage {
        PeerMessage::Hello {
            controller_id: store.controller_id().to_string(),
            conn_index,
            proto: PEER_PROTO_VERSION,
        }
    }

    /// Connection 0 exchanges full snapshots on connect. Live connections
    /// only announce themselves and then drain the pending-update queue, so
    /// a large snapshot cannot head-of-line-block PMK replication.
    pub fn on_connect_snapshot(store: &StateStore, now_ms: u64) -> Vec<PeerMessage> {
        let mut out = vec![Self::hello(store, 0)];
        let snapshot = store.snapshot_typed(now_ms);
        if !snapshot.is_empty() {
            out.push(PeerMessage::Snapshot { updates: snapshot });
        }
        // Ask the server for its snapshot too. The peer client runs on both
        // controllers, but a restarted controller must not wait for the other
        // side's outbound connection to notice the disconnect before it gets
        // the surviving state (TKs, profiles, config).
        out.push(PeerMessage::SnapshotRequest);
        out
    }

    pub fn on_connect_live(store: &StateStore, conn_index: u32) -> Vec<PeerMessage> {
        vec![Self::hello(store, conn_index)]
    }

    /// Messages to send when a single peer connection is established:
    /// full snapshot first, then ask for the peer's snapshot.
    pub fn on_connect(store: &StateStore, now_ms: u64) -> Vec<PeerMessage> {
        Self::on_connect_snapshot(store, now_ms)
    }

    /// Apply one peer message. Returns messages to send back (snapshot replies
    /// or acks).
    pub fn handle(store: &StateStore, msg: PeerMessage, now_ms: u64) -> Vec<PeerMessage> {
        match msg {
            PeerMessage::Hello { .. } | PeerMessage::Ack { .. } => Vec::new(),
            PeerMessage::SnapshotRequest => vec![PeerMessage::Snapshot {
                updates: store.snapshot_typed(now_ms),
            }],
            PeerMessage::Snapshot { updates } => {
                for update in updates {
                    store.apply_remote_typed(update);
                }
                Vec::new()
            }
            PeerMessage::Update(update) => {
                let seq = update.version.seq;
                store.apply_remote_typed(update);
                vec![PeerMessage::Ack { seq }]
            }
        }
    }
}

fn key_to_proto(key: &crate::StateKey) -> peer_pb::PeerKey {
    use peer_pb::peer_key::Kind;
    let kind = match key {
        crate::StateKey::UserField { client, field } => Kind::UserField(peer_pb::PeerUserFieldKey {
            client: client.clone(),
            field: field.clone(),
        }),
        crate::StateKey::Pmk { client, pmkid } => Kind::Pmk(peer_pb::PeerPmkKey {
            client: client.clone(),
            pmkid: pmkid.clone(),
        }),
    };
    peer_pb::PeerKey { kind: Some(kind) }
}

fn key_from_proto(key: peer_pb::PeerKey) -> Result<crate::StateKey, String> {
    use peer_pb::peer_key::Kind;
    match key.kind {
        Some(Kind::UserField(k)) => Ok(crate::StateKey::UserField {
            client: k.client,
            field: k.field,
        }),
        Some(Kind::Pmk(k)) => Ok(crate::StateKey::Pmk {
            client: k.client,
            pmkid: k.pmkid,
        }),
        None => Err("peer key missing kind".into()),
    }
}

fn value_to_proto(value: &StateValue) -> Result<peer_pb::PeerStateValue, String> {
    use peer_pb::peer_state_value::Kind;
    let kind = match value {
        StateValue::Json(v) => Kind::Json(
            serde_json::to_vec(v).map_err(|e| format!("peer json value: {e}"))?,
        ),
        StateValue::Null => Kind::NullValue(true),
        StateValue::Bool(b) => Kind::BoolValue(*b),
        StateValue::U64(n) => Kind::U64Value(*n),
        StateValue::Identity(r) => Kind::Identity(peer_pb::PeerIdentityRecord {
            radius_user: r.radius_user.clone(),
            outer_identity: r.outer_identity.clone(),
        }),
        StateValue::EapAuthAt(n) => Kind::EapAuthAt(*n),
        StateValue::Pmk(r) => Kind::Pmk(peer_pb::PeerPmkRecord {
            pmk: r.pmk.to_vec(),
            msk: r.msk.clone(),
            pmkid: r.pmkid.to_vec(),
        }),
        StateValue::Pmksa(r) => Kind::Pmksa(peer_pb::PeerPmksaRecord {
            iface: r.iface.clone(),
            mac: r.mac.clone(),
            pmk: r.pmk.to_vec(),
            pmkid: r.pmkid.to_vec(),
            akmp: r.akmp,
            expires_s: r.expires_s,
        }),
        StateValue::M1(r) => Kind::M1(peer_pb::PeerM1Record {
            bssid: r.bssid.clone(),
            anonce: r.anonce.to_vec(),
            client: r.client.clone(),
            rc: r.rc,
            at_ms: r.at_ms,
        }),
        StateValue::TxReplay(n) => Kind::TxReplay(*n),
        StateValue::Acct(r) => Kind::Acct(peer_pb::PeerAcctRecord {
            session_id: r.session_id.clone(),
            ap: r.ap.clone(),
            bssid: r.bssid.clone(),
            ssid: r.ssid.clone(),
            started_ms: r.started_ms,
            base_in: r.base_in,
            base_out: r.base_out,
            last_ms: r.last_ms,
            in_octets: r.in_octets,
            out_octets: r.out_octets,
            open: r.open,
            terminate_cause: r.terminate_cause.clone(),
            session_time_s: r.session_time_s,
        }),
        StateValue::RadiusSession(r) => Kind::RadiusSession(peer_pb::PeerRadiusSessionRecord {
            status: r.status.clone(),
            acct_session_id: r.acct_session_id.clone(),
            input_octets: r.input_octets,
            output_octets: r.output_octets,
            session_time_s: r.session_time_s,
            terminate_cause: r.terminate_cause.clone(),
        }),
    };
    Ok(peer_pb::PeerStateValue { kind: Some(kind) })
}

fn fixed_bytes<const N: usize>(bytes: Vec<u8>, what: &str) -> Result<[u8; N], String> {
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("peer {what} has invalid length {len}, expected {N}"))
}

fn value_from_proto(value: peer_pb::PeerStateValue) -> Result<StateValue, String> {
    use peer_pb::peer_state_value::Kind;
    match value.kind {
        Some(Kind::Json(bytes)) => serde_json::from_slice(&bytes)
            .map(StateValue::Json)
            .map_err(|e| format!("peer json value: {e}")),
        Some(Kind::NullValue(_)) => Ok(StateValue::Null),
        Some(Kind::BoolValue(b)) => Ok(StateValue::Bool(b)),
        Some(Kind::U64Value(n)) => Ok(StateValue::U64(n)),
        Some(Kind::Identity(r)) => Ok(StateValue::Identity(crate::IdentityRecord {
            radius_user: r.radius_user,
            outer_identity: r.outer_identity,
        })),
        Some(Kind::EapAuthAt(n)) => Ok(StateValue::EapAuthAt(n)),
        Some(Kind::Pmk(r)) => Ok(StateValue::Pmk(crate::PmkRecord {
            pmk: fixed_bytes(r.pmk, "pmk")?,
            msk: r.msk,
            pmkid: fixed_bytes(r.pmkid, "pmkid")?,
        })),
        Some(Kind::Pmksa(r)) => Ok(StateValue::Pmksa(crate::PmksaRecord {
            iface: r.iface,
            mac: r.mac,
            pmk: fixed_bytes(r.pmk, "pmksa pmk")?,
            pmkid: fixed_bytes(r.pmkid, "pmksa pmkid")?,
            akmp: r.akmp,
            expires_s: r.expires_s,
        })),
        Some(Kind::M1(r)) => Ok(StateValue::M1(crate::M1Record {
            bssid: r.bssid,
            anonce: fixed_bytes(r.anonce, "anonce")?,
            client: r.client,
            rc: r.rc,
            at_ms: r.at_ms,
        })),
        Some(Kind::TxReplay(n)) => Ok(StateValue::TxReplay(n)),
        Some(Kind::Acct(r)) => Ok(StateValue::Acct(crate::AcctRecord {
            session_id: r.session_id,
            ap: r.ap,
            bssid: r.bssid,
            ssid: r.ssid,
            started_ms: r.started_ms,
            base_in: r.base_in,
            base_out: r.base_out,
            last_ms: r.last_ms,
            in_octets: r.in_octets,
            out_octets: r.out_octets,
            open: r.open,
            terminate_cause: r.terminate_cause,
            session_time_s: r.session_time_s,
        })),
        Some(Kind::RadiusSession(r)) => Ok(StateValue::RadiusSession(crate::RadiusSessionRecord {
            status: r.status,
            acct_session_id: r.acct_session_id,
            input_octets: r.input_octets,
            output_octets: r.output_octets,
            session_time_s: r.session_time_s,
            terminate_cause: r.terminate_cause,
        })),
        None => Err("peer state value missing kind".into()),
    }
}

fn update_to_proto(update: &PeerUpdate) -> Result<peer_pb::PeerUpdate, String> {
    Ok(peer_pb::PeerUpdate {
        key: Some(key_to_proto(&update.key)),
        value: Some(value_to_proto(&update.value)?),
        version: Some(peer_pb::PeerVersion {
            timestamp_ms: update.version.timestamp_ms,
            controller_id: update.version.controller_id.to_string(),
            seq: update.version.seq,
        }),
        expires_at_ms: update.expires_at_ms,
    })
}

fn update_from_proto(update: peer_pb::PeerUpdate) -> Result<PeerUpdate, String> {
    let key = update.key.ok_or("peer update missing key")?;
    let value = update.value.ok_or("peer update missing value")?;
    let version = update.version.ok_or("peer update missing version")?;
    Ok(PeerUpdate {
        key: key_from_proto(key)?,
        value: value_from_proto(value)?,
        version: crate::Version {
            timestamp_ms: version.timestamp_ms,
            controller_id: Arc::from(version.controller_id),
            seq: version.seq,
        },
        expires_at_ms: update.expires_at_ms,
    })
}

pub(crate) fn message_to_proto(msg: &PeerMessage) -> Result<peer_pb::PeerMessage, String> {
    use peer_pb::peer_message::Kind;
    let kind = match msg {
        PeerMessage::Hello {
            controller_id,
            conn_index,
            proto,
        } => Kind::Hello(peer_pb::PeerHello {
            controller_id: controller_id.clone(),
            conn_index: *conn_index,
            proto: *proto,
        }),
        PeerMessage::SnapshotRequest => {
            Kind::SnapshotRequest(peer_pb::PeerSnapshotRequest {})
        }
        PeerMessage::Snapshot { updates } => Kind::Snapshot(peer_pb::PeerSnapshot {
            updates: updates
                .iter()
                .map(update_to_proto)
                .collect::<Result<Vec<_>, _>>()?,
        }),
        PeerMessage::Update(update) => Kind::Update(Box::new(update_to_proto(update)?)),
        PeerMessage::Ack { seq } => Kind::Ack(peer_pb::PeerAck { seq: *seq }),
    };
    Ok(peer_pb::PeerMessage { kind: Some(kind) })
}

pub(crate) fn message_from_proto(msg: peer_pb::PeerMessage) -> Result<PeerMessage, String> {
    use peer_pb::peer_message::Kind;
    match msg.kind {
        Some(Kind::Hello(h)) => Ok(PeerMessage::Hello {
            controller_id: h.controller_id,
            conn_index: h.conn_index,
            proto: h.proto,
        }),
        Some(Kind::SnapshotRequest(_)) => Ok(PeerMessage::SnapshotRequest),
        Some(Kind::Snapshot(s)) => Ok(PeerMessage::Snapshot {
            updates: s
                .updates
                .into_iter()
                .map(update_from_proto)
                .collect::<Result<Vec<_>, _>>()?,
        }),
        Some(Kind::Update(u)) => Ok(PeerMessage::Update(update_from_proto(*u)?)),
        Some(Kind::Ack(a)) => Ok(PeerMessage::Ack { seq: a.seq }),
        None => Err("peer message missing kind".into()),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum LegacyPeerMessage {
    Hello {
        controller_id: String,
        #[serde(default)]
        conn_index: u32,
        #[serde(default)]
        proto: u32,
    },
    SnapshotRequest,
    Snapshot { updates: Vec<crate::StateUpdate> },
    Update(crate::StateUpdate),
    Ack { seq: u64 },
}

fn typed_to_state_update(u: PeerUpdate) -> crate::StateUpdate {
    crate::StateUpdate {
        key: u.key,
        value: u.value.to_json(),
        version: u.version,
        expires_at_ms: u.expires_at_ms,
    }
}

fn state_to_typed_update(u: crate::StateUpdate) -> PeerUpdate {
    PeerUpdate {
        value: StateValue::from_value(&u.key, u.value),
        key: u.key,
        version: u.version,
        expires_at_ms: u.expires_at_ms,
    }
}

/// Legacy JSON frame used only during rolling controller upgrades. Old
/// controllers ignore the extra `conn_index`/`proto` Hello fields.
pub(crate) fn message_to_legacy_json(msg: &PeerMessage) -> Result<Vec<u8>, String> {
    let legacy = match msg {
        PeerMessage::Hello {
            controller_id,
            conn_index,
            proto,
        } => LegacyPeerMessage::Hello {
            controller_id: controller_id.clone(),
            conn_index: *conn_index,
            proto: *proto,
        },
        PeerMessage::SnapshotRequest => LegacyPeerMessage::SnapshotRequest,
        PeerMessage::Snapshot { updates } => LegacyPeerMessage::Snapshot {
            updates: updates.iter().cloned().map(typed_to_state_update).collect(),
        },
        PeerMessage::Update(update) => {
            LegacyPeerMessage::Update(typed_to_state_update(update.clone()))
        }
        PeerMessage::Ack { seq } => LegacyPeerMessage::Ack { seq: *seq },
    };
    serde_json::to_vec(&legacy).map_err(|e| format!("legacy peer json: {e}"))
}

pub(crate) fn message_from_legacy_json(body: &[u8]) -> Result<PeerMessage, String> {
    let legacy: LegacyPeerMessage =
        serde_json::from_slice(body).map_err(|e| format!("legacy peer json: {e}"))?;
    Ok(match legacy {
        LegacyPeerMessage::Hello {
            controller_id,
            conn_index,
            proto,
        } => PeerMessage::Hello {
            controller_id,
            conn_index,
            proto,
        },
        LegacyPeerMessage::SnapshotRequest => PeerMessage::SnapshotRequest,
        LegacyPeerMessage::Snapshot { updates } => PeerMessage::Snapshot {
            updates: updates.into_iter().map(state_to_typed_update).collect(),
        },
        LegacyPeerMessage::Update(update) => {
            PeerMessage::Update(state_to_typed_update(update))
        }
        LegacyPeerMessage::Ack { seq } => PeerMessage::Ack { seq },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{now_ms, StateKey};
    use serde_json::json;

    #[test]
    fn snapshot_and_update_round_trip() {
        let a = StateStore::new("a");
        let b = StateStore::new("b");
        let k = StateKey::UserField {
            client: "aa:bb".into(),
            field: "ap".into(),
        };
        a.set_local(k.clone(), json!("ap1"), None);
        let msgs = PeerSync::on_connect(&a, now_ms());
        assert!(matches!(msgs[0], PeerMessage::Hello { .. }));
        for m in msgs {
            for reply in PeerSync::handle(&b, m, now_ms()) {
                let _ = PeerSync::handle(&a, reply, now_ms());
            }
        }
        assert_eq!(b.get(&k, 0), Some(json!("ap1")));
    }

    #[test]
    fn fresh_controller_restores_tk_from_peer_snapshot() {
        let survivor = StateStore::new("controller1");
        let restarted = StateStore::new("controller0");
        let k = StateKey::UserField {
            client: "02:00:00:00:00:11".into(),
            field: "tk".into(),
        };
        let tk = json!({"tk": "aac1f628d2b103b8ef2ac85214d400e9", "suite": "ccmp"});
        survivor.set_local(k.clone(), tk.clone(), Some(now_ms() + 60_000));
        let _ = survivor.drain_pending(100);

        // The restarted controller has empty state. Its on_connect includes a
        // SnapshotRequest, so the survivor replies with its full snapshot.
        let msgs = PeerSync::on_connect(&restarted, now_ms());
        assert!(msgs
            .iter()
            .any(|m| matches!(m, PeerMessage::SnapshotRequest)));
        for m in msgs {
            for reply in PeerSync::handle(&survivor, m, now_ms()) {
                let _ = PeerSync::handle(&restarted, reply, now_ms());
            }
        }
        assert_eq!(restarted.get(&k, now_ms()), Some(tk));
    }

    #[test]
    fn update_ack_and_lww() {
        let a = StateStore::new("a");
        let b = StateStore::new("b");
        let k = StateKey::Pmk {
            client: "aa:bb".into(),
            pmkid: "p1".into(),
        };
        a.set_local(k.clone(), json!("pmk"), Some(now_ms() + 60_000));
        let update = a.drain_pending_typed(1).pop().unwrap();
        let replies = PeerSync::handle(&b, PeerMessage::Update(update), now_ms());
        assert!(matches!(replies.as_slice(), [PeerMessage::Ack { .. }]));
        assert_eq!(b.get(&k, now_ms()), Some(json!("pmk")));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn proto_round_trip_all_typed_values() {
        use crate::{AcctRecord, IdentityRecord, M1Record, PmkRecord, PmksaRecord, RadiusSessionRecord, Version};
        let now = now_ms();
        let cases: Vec<(StateKey, StateValue)> = vec![
            (
                StateKey::UserField { client: "c".into(), field: "json".into() },
                StateValue::Json(json!({"a": 1, "b": "x"})),
            ),
            (
                StateKey::UserField { client: "c".into(), field: "null".into() },
                StateValue::Null,
            ),
            (
                StateKey::UserField { client: "c".into(), field: "bool".into() },
                StateValue::Bool(true),
            ),
            (
                StateKey::UserField { client: "c".into(), field: "u64".into() },
                StateValue::U64(42),
            ),
            (
                StateKey::UserField { client: "c".into(), field: "identity".into() },
                StateValue::Identity(IdentityRecord {
                    radius_user: Some("alice".into()),
                    outer_identity: Some("anon".into()),
                }),
            ),
            (
                StateKey::UserField { client: "c".into(), field: "eap_auth_at".into() },
                StateValue::EapAuthAt(now),
            ),
            (
                StateKey::Pmk { client: "c".into(), pmkid: "p".into() },
                StateValue::Pmk(PmkRecord {
                    pmk: [7u8; 32],
                    msk: vec![1, 2, 3],
                    pmkid: [9u8; 16],
                }),
            ),
            (
                StateKey::UserField { client: "ap:ap1".into(), field: "pmksa:c:w".into() },
                StateValue::Pmksa(PmksaRecord {
                    iface: "w".into(),
                    mac: "c".into(),
                    pmk: [1u8; 32],
                    pmkid: [4u8; 16],
                    akmp: 2,
                    expires_s: 600,
                }),
            ),
            (
                StateKey::UserField { client: "eapol:c".into(), field: "m1".into() },
                StateValue::M1(M1Record {
                    bssid: "b".into(),
                    anonce: [3u8; 32],
                    client: "c".into(),
                    rc: 5,
                    at_ms: now,
                }),
            ),
            (
                StateKey::UserField { client: "eapol:c".into(), field: "tx_replay".into() },
                StateValue::TxReplay(7),
            ),
            (
                StateKey::UserField { client: "c".into(), field: "acct".into() },
                StateValue::Acct(AcctRecord {
                    session_id: "s".into(),
                    ap: "ap".into(),
                    bssid: "b".into(),
                    ssid: "ssid".into(),
                    started_ms: 1,
                    base_in: 2,
                    base_out: 3,
                    last_ms: 4,
                    in_octets: 5,
                    out_octets: 6,
                    open: true,
                    terminate_cause: Some("Idle-Timeout".into()),
                    session_time_s: Some(9),
                }),
            ),
            (
                StateKey::UserField { client: "c".into(), field: "radius_session".into() },
                StateValue::RadiusSession(RadiusSessionRecord {
                    status: "Interim".into(),
                    acct_session_id: "s".into(),
                    input_octets: 10,
                    output_octets: 20,
                    session_time_s: 30,
                    terminate_cause: None,
                }),
            ),
        ];
        for (key, value) in cases {
            let update = PeerUpdate {
                key: key.clone(),
                value: value.clone(),
                version: Version {
                    timestamp_ms: now,
                    controller_id: Arc::from("ctl"),
                    seq: 11,
                },
                expires_at_ms: Some(now + 1000),
            };
            let proto = message_to_proto(&PeerMessage::Update(update)).unwrap();
            let decoded = message_from_proto(proto).unwrap();
            match decoded {
                PeerMessage::Update(u) => {
                    assert_eq!(u.key, key);
                    assert_eq!(u.value, value);
                    assert_eq!(u.version.seq, 11);
                    assert_eq!(u.expires_at_ms, Some(now + 1000));
                }
                _ => panic!("wrong peer message kind"),
            }
        }
    }
}

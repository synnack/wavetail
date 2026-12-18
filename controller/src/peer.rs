use crate::{StateStore, StateUpdate};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PeerMessage {
    Hello { controller_id: String },
    SnapshotRequest,
    Snapshot { updates: Vec<StateUpdate> },
    Update(StateUpdate),
    Ack { seq: u64 },
}

/// Transport-independent peer sync logic. The mTLS transport sends/receives
/// these messages; the store owns all LWW/TTL decisions.
pub struct PeerSync;

impl PeerSync {
    /// Messages to send when a peer connection is established: full snapshot
    /// first, then any queued live updates (dedup is harmless; LWW is idempotent).
    pub fn on_connect(store: &StateStore, now_ms: u64) -> Vec<PeerMessage> {
        let mut out = vec![PeerMessage::Hello {
            controller_id: store.controller_id().to_string(),
        }];
        let snapshot = store.snapshot(now_ms);
        if !snapshot.is_empty() {
            out.push(PeerMessage::Snapshot { updates: snapshot });
        }
        let pending = store.drain_pending(1024);
        for update in pending {
            out.push(PeerMessage::Update(update));
        }
        out
    }

    /// Apply one peer message. Returns messages to send back (snapshot replies
    /// or acks).
    pub fn handle(store: &StateStore, msg: PeerMessage, now_ms: u64) -> Vec<PeerMessage> {
        match msg {
            PeerMessage::Hello { .. } => Vec::new(),
            PeerMessage::SnapshotRequest => vec![PeerMessage::Snapshot {
                updates: store.snapshot(now_ms),
            }],
            PeerMessage::Snapshot { updates } => {
                for update in updates {
                    store.apply_remote(update);
                }
                Vec::new()
            }
            PeerMessage::Update(update) => {
                let seq = update.version.seq;
                store.apply_remote(update);
                vec![PeerMessage::Ack { seq }]
            }
            PeerMessage::Ack { .. } => Vec::new(),
        }
    }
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
    fn update_ack_and_lww() {
        let a = StateStore::new("a");
        let b = StateStore::new("b");
        let k = StateKey::Pmk {
            client: "aa:bb".into(),
            pmkid: "p1".into(),
        };
        let update = a.set_local(k.clone(), json!("pmk"), Some(now_ms() + 60_000));
        let replies = PeerSync::handle(&b, PeerMessage::Update(update), now_ms());
        assert!(matches!(replies.as_slice(), [PeerMessage::Ack { .. }]));
        assert_eq!(b.get(&k, now_ms()), Some(json!("pmk")));
    }
}

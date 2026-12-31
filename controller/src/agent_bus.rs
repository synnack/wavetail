//! Async agent message bus: framed, multiplexed request/response plus
//! server push over the agent's existing mTLS connection.
//!
//! Replaces the synchronous POST/response agent channel for flows that
//! cannot tolerate head-of-line blocking (EAP reauth storms: 1024 clients ×
//! 6 round trips per second per AP) and eventually carries everything the
//! agent does — including server-initiated push (desired state, authorize,
//! BTM, steering), which the 30 s poll cannot express.
//!
//! Wire format (identical to the controller↔controller peer wire in
//! transport.rs): 4-byte big-endian length + JSON payload, `MAX_FRAME` cap.
//! The first frame on a connection MUST be `Hello` carrying the agent's
//! cert CN; the server confirms with its own Hello.
//!
//! Authentication: the TLS client certificate's CN, exactly like every
//! other agent endpoint. A registry maps CN → connection so push flows can
//! find the agent without it polling.
//!
//! Concurrency model: one reader task parses frames and spawns each request
//! as an async task on the Tokio worker runtime; a writer task owns the
//! write half and serves responses plus push from an mpsc queue. No OS
//! thread, per-thread runtime or fork is created per request: the EAP relay
//! exchange is async Tokio UDP I/O, so a slow upstream yields the task. In-
//! flight requests are capped per connection (`MAX_IN_FLIGHT)`: overflow is
//! answered busy instead of queued, because hostapd/supplicant retransmit is
//! the correct recovery path (EAP is idempotent at every step).

use crate::agent_bus_pb as pb;
use prost::Message as _;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Frame cap, shared with the peer wire.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;

/// Encode one delimited protobuf frame (varint length + message).
pub(crate) fn encode_msg(msg: &AgentBusMessage) -> std::io::Result<Vec<u8>> {
    use pb::agent_bus_message::Kind;
    let proto = pb::AgentBusMessage {
        kind: Some(match msg {
            AgentBusMessage::Hello { ap, proto } => Kind::Hello(pb::Hello {
                ap: ap.clone(),
                proto: *proto,
            }),
            AgentBusMessage::Request { id, method, path, body } => Kind::Request(pb::Request {
                id: *id,
                method: method.clone(),
                path: path.clone(),
                body: body.clone(),
                body_format: 0,
            }),
            AgentBusMessage::RequestPb { id, method, path, body } => Kind::Request(pb::Request {
                id: *id,
                method: method.clone(),
                path: path.clone(),
                body: body.clone(),
                body_format: 1,
            }),
            AgentBusMessage::Response { id, status, body } => Kind::Response(pb::Response {
                id: *id,
                status: status.clone(),
                body: body.clone(),
            }),
            AgentBusMessage::Push { id, path, body } => Kind::Push(pb::Push {
                id: *id,
                path: path.clone(),
                body: body.clone(),
                body_format: 0,
            }),
            AgentBusMessage::PushPb { id, path, body } => Kind::Push(pb::Push {
                id: *id,
                path: path.clone(),
                body: body.clone(),
                body_format: 1,
            }),
            AgentBusMessage::BusPing => Kind::Ping(pb::BusPing {}),
            AgentBusMessage::BusPong => Kind::Pong(pb::BusPong {}),
        }),
    };
    let out = proto.encode_length_delimited_to_vec();
    if out.len() > MAX_FRAME + 10 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    Ok(out)
}

/// 4-byte BE length + protobuf `AgentBusMessage`.
pub(crate) async fn write_msg<W: AsyncWrite + Unpin>(w: &mut W, msg: &AgentBusMessage) -> std::io::Result<()> {
    let frame = encode_msg(msg)?;
    w.write_all(&frame).await?;
    w.flush().await
}

pub(crate) async fn read_msg<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Option<AgentBusMessage>> {
    let mut len = 0usize;
    let mut shift = 0u32;
    let mut got_header = false;
    for _ in 0..10 {
        let mut b = [0u8; 1];
        match r.read_exact(&mut b).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        len |= ((b[0] & 0x7f) as usize).checked_shl(shift).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "bad frame length")
        })?;
        if b[0] & 0x80 == 0 {
            got_header = true;
            break;
        }
        shift += 7;
        if shift >= usize::BITS {
            break;
        }
    }
    if !got_header {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad frame length"));
    }
    if len > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("frame too large: {len}")));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    use pb::agent_bus_message::Kind;
    let proto = pb::AgentBusMessage::decode(&body[..])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let msg = match proto.kind {
        Some(Kind::Hello(h)) => AgentBusMessage::Hello { ap: h.ap, proto: h.proto },
        Some(Kind::Request(r)) => {
            if r.body_format == 1 {
                AgentBusMessage::RequestPb {
                    id: r.id,
                    method: r.method,
                    path: r.path,
                    body: r.body,
                }
            } else {
                AgentBusMessage::Request {
                    id: r.id,
                    method: r.method,
                    path: r.path,
                    body: r.body,
                }
            }
        }
        Some(Kind::Response(r)) => AgentBusMessage::Response {
            id: r.id,
            status: r.status,
            body: r.body,
        },
        Some(Kind::Push(p)) => {
            if p.body_format == 1 {
                AgentBusMessage::PushPb { id: p.id, path: p.path, body: p.body }
            } else {
                AgentBusMessage::Push { id: p.id, path: p.path, body: p.body }
            }
        }
        Some(Kind::Ping(_)) => AgentBusMessage::BusPing,
        Some(Kind::Pong(_)) => AgentBusMessage::BusPong,
        None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing message kind",
            ))
        }
    };
    Ok(Some(msg))
}

/// Per-connection cap on simultaneously outstanding requests. Sized for
/// the design storm — 1024 clients × 1 in-flight EAP exchange each on ONE
/// agent connection, plus slack for retransmits and accounting — with
/// overflow answered busy (hostapd/supplicant retransmit is the correct
/// recovery path; EAP is idempotent at every step).
pub const MAX_IN_FLIGHT: usize = 4096;

/// Protocol version.
pub const PROTO: u32 = 1;

/// How long a connection may stay silent (no frames at all) before it is
/// reaped. Agents send `BusPing` well inside this window.
const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// How long the handshake Hello may take.
const HELLO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "t")]
pub enum AgentBusMessage {
    /// First frame from the agent; identifies the connection. `ap` is the
    /// cert CN. The server confirms with its own Hello.
    Hello { ap: String, proto: u32 },
    /// Application request: `path` mirrors the existing /v1/agent/* routes
    /// so `route()` serves both channels. `id` correlates the response.
    Request { id: u64, method: String, path: String, body: Vec<u8> },
    /// Hot-path request with a typed protobuf payload in `body` instead of
    /// JSON (`body_format` = 1 on the wire). Kept as a separate variant so the
    /// legacy JSON path and existing tests remain source-compatible.
    RequestPb { id: u64, method: String, path: String, body: Vec<u8> },
    /// Response to a Request (or ack of a Push) with the same id. `status`
    /// is an HTTP status line ("200 OK") so `route()` output passes through.
    Response { id: u64, status: String, body: Vec<u8> },
    /// Server-initiated push (desired-state change, authorize, BTM,
    /// steering). The agent replies with a Response carrying the push's id
    /// so delivery is acknowledged and push survives reconnects.
    Push { id: u64, path: String, body: Vec<u8> },
    /// Hot-path push with a typed protobuf body (`body_format` = 1).
    PushPb { id: u64, path: String, body: Vec<u8> },
    /// Keepalive; answered with `BusPong`.
    BusPing,
    BusPong,
}

/// A live agent connection: the CN and the channel the server can push on.
#[derive(Clone)]
pub struct AgentHandle {
    pub ap: String,
    controller_id: String,
    tx: mpsc::Sender<AgentBusMessage>,
}

impl AgentHandle {
    /// Queue a push for this agent. Returns false when the connection is
    /// gone or its queue is full; the push remains queued for reconnect.
    #[must_use] pub fn push(&self, id: u64, path: String, body: Vec<u8>) -> bool {
        let msg = AgentBusMessage::Push { id, path, body };
        remember_push(&self.controller_id, &self.ap, &msg);
        self.tx.try_send(msg).is_ok()
    }

    #[must_use] pub fn push_pb(&self, id: u64, path: String, body: Vec<u8>) -> bool {
        let msg = AgentBusMessage::PushPb { id, path, body };
        remember_push(&self.controller_id, &self.ap, &msg);
        self.tx.try_send(msg).is_ok()
    }
}

type AgentKey = (String, String);
type AgentRegistry = Mutex<HashMap<AgentKey, Vec<AgentHandle>>>;
type PendingPushMap = Mutex<HashMap<AgentKey, VecDeque<AgentBusMessage>>>;

static REGISTRY: std::sync::OnceLock<AgentRegistry> =
    std::sync::OnceLock::new();

fn registry() -> &'static Mutex<HashMap<(String, String), Vec<AgentHandle>>> {
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Unacknowledged pushes per (`controller_id`, AP). Kept until the agent
/// acknowledges with a Response carrying the push id, so reconnects resend
/// pushes that were sent but not confirmed.
const MAX_PENDING_PUSHES_PER_AP: usize = 512;
static PENDING_PUSHES: std::sync::OnceLock<PendingPushMap> = std::sync::OnceLock::new();

fn pending_pushes() -> &'static Mutex<HashMap<(String, String), VecDeque<AgentBusMessage>>> {
    PENDING_PUSHES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn remember_push(controller_id: &str, ap: &str, msg: &AgentBusMessage) {
    if let Ok(mut map) = pending_pushes().lock() {
        let q = map.entry((controller_id.to_string(), ap.to_string())).or_default();
        if q.len() >= MAX_PENDING_PUSHES_PER_AP {
            q.pop_front();
        }
        q.push_back(msg.clone());
    }
}

fn drain_pending_pushes(controller_id: &str, ap: &str, tx: &mpsc::Sender<AgentBusMessage>) {
    let msgs: Vec<AgentBusMessage> = pending_pushes()
        .lock()
        .ok()
        .and_then(|m| m.get(&(controller_id.to_string(), ap.to_string())).cloned())
        .map(|q| q.into_iter().collect())
        .unwrap_or_default();
    for msg in msgs {
        if tx.try_send(msg).is_err() {
            break;
        }
    }
}

#[cfg(test)]
pub(crate) fn clear_pending_pushes(controller_id: &str, ap: &str) {
    if let Ok(mut map) = pending_pushes().lock() {
        map.remove(&(controller_id.to_string(), ap.to_string()));
    }
}

#[cfg(test)]
pub(crate) fn pending_push_messages(controller_id: &str, ap: &str) -> Vec<(String, Vec<u8>)> {
    pending_pushes()
        .lock()
        .ok()
        .and_then(|map| map.get(&(controller_id.to_string(), ap.to_string())).cloned())
        .map(|q| {
            q.into_iter()
                .filter_map(|msg| match msg {
                    AgentBusMessage::Push { path, body, .. }
                    | AgentBusMessage::PushPb { path, body, .. } => Some((path, body)),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn ack_push(controller_id: &str, ap: &str, id: u64) {
    if let Ok(mut map) = pending_pushes().lock() {
        let key = (controller_id.to_string(), ap.to_string());
        let mut empty = false;
        if let Some(q) = map.get_mut(&key) {
            q.retain(|m| !matches!(
                m,
                AgentBusMessage::Push { id: mid, .. }
                    | AgentBusMessage::PushPb { id: mid, .. }
                    if *mid == id
            ));
            empty = q.is_empty();
        }
        if empty {
            map.remove(&key);
        }
    }
}

/// Queue a push even when the agent is offline. Delivery is retried on the
/// next connection until the agent acknowledges it.
pub fn queue_push(controller_id: &str, ap: &str, path: &str, body: &[u8]) {
    let msg = AgentBusMessage::Push {
        id: next_id(),
        path: path.to_string(),
        body: body.to_vec(),
    };
    remember_push(controller_id, ap, &msg);
    if let Some(handle) = agent_by_cn_for(controller_id, ap) {
        let _ = handle.tx.try_send(msg);
    }
}

pub fn queue_push_pb(controller_id: &str, ap: &str, path: &str, body: Vec<u8>) {
    let msg = AgentBusMessage::PushPb {
        id: next_id(),
        path: path.to_string(),
        body,
    };
    remember_push(controller_id, ap, &msg);
    if let Some(handle) = agent_by_cn_for(controller_id, ap) {
        let _ = handle.tx.try_send(msg);
    }
}

/// Send a controller-built 802.11 EAP/EAPOL MPDU to a non-split-MAC
/// controller-handshake BSS through the owning AP agent's hostapd relay.
pub(crate) fn push_eapol_tx(
    controller_id: &str,
    ap: &str,
    iface: &str,
    mac: &str,
    frame: Vec<u8>,
) {
    let msg = pb::AuthReport {
        mac: mac.to_string(),
        iface: iface.to_string(),
        frame,
    };
    queue_push_pb(controller_id, ap, "/v1/agent/eapol_tx", msg.encode_to_vec());
}

/// Install the controller-derived pairwise TK on a non-split-MAC
/// controller-handshake AP after M4 verification.
pub(crate) fn push_install_key(
    controller_id: &str,
    ap: &str,
    iface: &str,
    mac: &str,
    tk: &[u8; 16],
    suite: &str,
) {
    let msg = pb::InstallKeyPush {
        mac: mac.to_string(),
        iface: iface.to_string(),
        tk: tk.to_vec(),
        suite: suite.to_string(),
    };
    queue_push_pb(controller_id, ap, "/v1/agent/install_key", msg.encode_to_vec());
}

/// Look up an agent's push channel by CN (any controller; test helper).
#[must_use] pub fn agent_by_cn(cn: &str) -> Option<AgentHandle> {
    registry()
        .lock()
        .ok()?
        .values()
        .find_map(|hs| hs.iter().find(|h| h.ap == cn).cloned())
}

#[cfg(test)]
pub(crate) fn agent_conn_count(controller_id: &str, cn: &str) -> usize {
    registry()
        .lock()
        .ok()
        .and_then(|m| m.get(&(controller_id.to_string(), cn.to_string())).map(std::vec::Vec::len))
        .unwrap_or(0)
}

/// Look up an agent's push channel for a specific controller instance.
#[must_use] pub fn agent_by_cn_for(controller_id: &str, cn: &str) -> Option<AgentHandle> {
    registry()
        .lock()
        .ok()?
        .get(&(controller_id.to_string(), cn.to_string()))
        .and_then(|hs| hs.first().cloned())
}

/// Push a control event to every currently connected AP agent. Offline APs
/// catch up from the desired-state poll on reconnect.
pub fn push_to_agents(store: &crate::StateStore, path: &str, body: &[u8]) {
    for ap in store.ap_names() {
        queue_push(store.controller_id(), &ap, path, body);
    }
}

pub fn push_pb_to_agents(store: &crate::StateStore, path: &str, body: impl AsRef<[u8]>) {
    let body = body.as_ref();
    for ap in store.ap_names() {
        queue_push_pb(store.controller_id(), &ap, path, body.to_vec());
    }
}

/// Monotonic id source for pushes (ids correlate within one connection).
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub fn next_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Serve one established bus session. `stream` is any framed duplex
/// transport (the TLS stream in production, a duplex pipe in tests);
/// `cn` is the authenticated agent identity (extracted from the TLS peer
/// certificate by the accept loop) and `hello_ap` must match it.
pub async fn serve_session<S>(stream: S, store: Arc<crate::StateStore>, cn: String, is_admin: bool)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_session_ctx(stream, store, cn, is_admin, None).await;
}

pub(crate) async fn serve_session_ctx<S>(
    mut stream: S,
    store: Arc<crate::StateStore>,
    cn: String,
    is_admin: bool,
    local_ip: Option<std::net::IpAddr>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // Handshake: the agent's first frame must be Hello naming itself.
    let ap = match tokio::time::timeout(HELLO_TIMEOUT, read_msg(&mut stream)).await {
        Ok(Ok(Some(AgentBusMessage::Hello { ap, proto }))) if proto == PROTO && ap == cn => ap,
        _ => return,
    };
    let _ = write_msg(
        &mut stream,
        &AgentBusMessage::Hello { ap: store.controller_id().into(), proto: PROTO },
    )
    .await;

    let controller_id = store.controller_id().to_string();
    let (tx, mut rx) = mpsc::channel::<AgentBusMessage>(MAX_IN_FLIGHT * 2);
    let key = (controller_id.clone(), ap.clone());
    if let Ok(mut m) = registry()
        .lock() { m.entry(key.clone()).or_default().push(AgentHandle {
                ap: ap.clone(),
                controller_id: controller_id.clone(),
                tx: tx.clone(),
            }); }
    drain_pending_pushes(&controller_id, &ap, &tx);
    struct RegistryGuard {
        key: (String, String),
        tx: mpsc::Sender<AgentBusMessage>,
    }
    impl Drop for RegistryGuard {
        fn drop(&mut self) {
            if let Ok(mut m) = registry().lock() {
                let mut empty = false;
                if let Some(handles) = m.get_mut(&self.key) {
                    handles.retain(|h| !h.tx.same_channel(&self.tx));
                    empty = handles.is_empty();
                }
                if empty {
                    m.remove(&self.key);
                }
            }
        }
    }
    let registry_guard = RegistryGuard { key, tx: tx.clone() };

    // In-flight request count, shared with the spawned handlers so each can
    // release its slot exactly once before its response is queued.
    let inflight = Arc::new(AtomicU64::new(0));

    // Writer task: sole owner of the write half — responses, push acks and
    // pongs all flow through the channel in arrival order. The read half
    // stays with this task; frames never interleave because only the writer
    // writes.
    let (rh, mut wh) = tokio::io::split(stream);
    let mut rh = tokio::io::BufReader::new(rh);
    let writer = tokio::spawn(async move {
        const MAX_BATCH_BYTES: usize = 256 * 1024;
        let mut carry: Option<Vec<u8>> = None;
        loop {
            let first = if let Some(frame) = carry.take() { frame } else {
                let Some(msg) = rx.recv().await else { break };
                match encode_msg(&msg) {
                    Ok(frame) => frame,
                    Err(e) => {
                        eprintln!("agent-bus: encode response failed: {e}");
                        break;
                    }
                }
            };
            let mut buf = first;
            let mut overflow: Option<Vec<u8>> = None;
            let mut fatal = false;
            while buf.len() < MAX_BATCH_BYTES {
                let Ok(next) = rx.try_recv() else { break };
                let frame = match encode_msg(&next) {
                    Ok(frame) => frame,
                    Err(e) => {
                        eprintln!("agent-bus: encode response failed: {e}");
                        fatal = true;
                        break;
                    }
                };
                if buf.len() + frame.len() > MAX_BATCH_BYTES {
                    overflow = Some(frame);
                    break;
                }
                buf.extend_from_slice(&frame);
            }
            if wh.write_all(&buf).await.is_err() {
                break;
            }
            if wh.flush().await.is_err() {
                break;
            }
            carry = overflow;
            if fatal {
                break;
            }
        }
        let _ = wh.shutdown().await;
    });

    // Reader: dispatch each request onto the blocking pool.
    loop {
        let frame = tokio::time::timeout(IDLE_TIMEOUT, read_msg(&mut rh)).await;
        let Ok(Ok(Some(msg))) = frame else { break };
        match msg {
            AgentBusMessage::BusPing => {
                let _ = tx.send(AgentBusMessage::BusPong).await;
            }
            AgentBusMessage::Request { id, method, path, body } => {
                // Compare-exchange so concurrent readers can't overshoot the
                // cap; on overflow answer busy without spawning a task.
                if inflight
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        (n < MAX_IN_FLIGHT as u64).then_some(n + 1)
                    })
                    .is_err()
                {
                    let _ = tx
                        .send(AgentBusMessage::Response { id, status: "503 Busy".into(), body: b"{}".to_vec() })
                        .await;
                    continue;
                }
                let store = store.clone();
                let tx = tx.clone();
                let cn = ap.clone();
                let inflight = inflight.clone();
                tokio::spawn(async move {
                    let out = crate::api::route(
                        &store, &method, &path, &body, is_admin, Some(&cn), None,
                    ).await;
                    let (status, body) = split_status(&out);
                    // Release the slot before queueing the response: the
                    // agent may pipeline the next request before draining
                    // this one, and the reader's budget is in-flight work,
                    // not undelivered responses.
                    inflight.fetch_sub(1, Ordering::AcqRel);
                    let _ = tx.send(AgentBusMessage::Response { id, status, body }).await;
                });
            }
            AgentBusMessage::RequestPb { id, method, path, body } => {
                if inflight
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        (n < MAX_IN_FLIGHT as u64).then_some(n + 1)
                    })
                    .is_err()
                {
                    let _ = tx
                        .send(AgentBusMessage::Response { id, status: "503 Busy".into(), body: Vec::new() })
                        .await;
                    continue;
                }
                let store = store.clone();
                let tx = tx.clone();
                let cn = ap.clone();
                let inflight = inflight.clone();
                tokio::spawn(async move {
                    let (out, changed) = crate::api::route_proto_changed(
                        &store, &method, &path, &body, is_admin, Some(&cn), None, local_ip,
                    ).await;
                    let (status, body) = split_status(&out);
                    inflight.fetch_sub(1, Ordering::AcqRel);
                    let _ = tx.send(AgentBusMessage::Response { id, status, body }).await;
                    if changed {
                        if let Some(ip) = local_ip {
                            if let Err(e) = crate::tunnel_state::reconcile(&store, &ip.to_string()).await {
                                eprintln!("agent bus tunnel reconcile failed: {e}");
                            }
                        }
                    }
                });
            }
            // Frames only the agent sends from its side or that we never
            // emit twice per connection are ignored.
            AgentBusMessage::Response { id, .. } => {
                ack_push(&controller_id, &ap, id);
            }
            AgentBusMessage::Hello { .. }
            | AgentBusMessage::BusPong
            | AgentBusMessage::Push { .. }
            | AgentBusMessage::PushPb { .. } => {}
        }
    }
    drop(tx);
    drop(registry_guard);
    let _ = writer.await;
}

fn split_status(resp: &[u8]) -> (String, Vec<u8>) {
    // route() returns a full HTTP/1.1 response; split off the body and
    // normalize the status to the bare code line ("200 OK").
    match resp.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => {
            let head = String::from_utf8_lossy(&resp[..i]).to_string();
            let status = head
                .lines()
                .next()
                .unwrap_or("HTTP/1.1 200 OK")
                .trim_start_matches("HTTP/1.1 ")
                .trim_start_matches("HTTP/1.0 ")
                .to_string();
            (status, resp[i + 4..].to_vec())
        }
        None => ("200 OK".into(), resp.to_vec()),
    }
}

/// Accept mTLS TCP connections speaking the bus on a dedicated port. Runs
/// alongside the legacy HTTP agent listener until every fleet agent speaks
/// the bus, after which the HTTP listener retires.
fn record_bus_endpoint(
    store: &crate::StateStore,
    cn: &str,
    is_admin: bool,
    remote_ip: Option<std::net::IpAddr>,
    local_ip: Option<std::net::IpAddr>,
) -> bool {
    if is_admin {
        return false;
    }
    let Some(remote_ip) = remote_ip else { return false };
    let changed = crate::api::record_ap_endpoint(store, cn, remote_ip, local_ip);
    crate::api::touch_ap_contact(store, cn, crate::now_ms());
    changed
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn run_bus_server(
    addr: std::net::SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    store: Arc<crate::StateStore>,
) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    loop {
        let (tcp, _) = listener.accept().await?;
        let remote_ip = tcp.peer_addr().ok().map(|a| a.ip());
        let local_ip = tcp.local_addr().ok().map(|a| a.ip());
        let acceptor = acceptor.clone();
        let store = store.clone();
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else { return };
            let Some(cn) = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .and_then(|cert| crate::api::cert_cn(cert.as_ref()))
            else {
                return; // bus requires a client certificate
            };
            let is_admin = cn.starts_with("controller");
            let endpoint_changed = record_bus_endpoint(&store, &cn, is_admin, remote_ip, local_ip);
            if endpoint_changed {
                if let Some(local_ip) = local_ip {
                    let lan = crate::api::normalize_endpoint_ip(local_ip);
                    if let Err(e) = crate::tunnel_state::reconcile(&store, &lan).await {
                        eprintln!("agent bus endpoint tunnel reconcile failed: {e}");
                    }
                }
            }
            let (r, w) = tokio::io::split(tls);
            let joined = FramedStream::new(r, w);
            serve_session_ctx(joined, store, cn, is_admin, local_ip).await;
        });
    }
}

/// Join a read half and write half back into one framed duplex object.
struct FramedStream<R, W> {
    r: R,
    w: W,
}

impl<R, W> FramedStream<R, W> {
    fn new(r: R, w: W) -> Self {
        Self { r, w }
    }
}

impl<R: tokio::io::AsyncRead + Unpin, W: Unpin> tokio::io::AsyncRead for FramedStream<R, W> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.r).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for FramedStream<R, W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.w).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.w).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.w).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;
    use crate::StateKey;

    fn user_field(store: &crate::StateStore, client: &str, field: &str) -> Option<String> {
        store
            .get(
                &StateKey::UserField {
                    client: client.into(),
                    field: field.into(),
                },
                crate::now_ms(),
            )
            .and_then(|v| v.as_str().map(String::from))
    }

    #[test]
    fn bus_connection_records_ap_endpoint_and_local_address() {
        let store = crate::StateStore::new("controller0");
        let remote: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let local: std::net::IpAddr = "10.0.0.44".parse().unwrap();
        assert!(record_bus_endpoint(&store, "ap1", false, Some(remote), Some(local)));
        assert_eq!(user_field(&store, "ap:ap1", "endpoint"), Some("10.0.0.5".into()));
        assert_eq!(
            user_field(&store, "ap:ap1", "local_endpoint:controller0"),
            Some("10.0.0.44".into())
        );
        assert!(
            store
                .ap_field_get("ap1", "last_contact", crate::now_ms())
                .and_then(|v| v.as_u64())
                .is_some(),
            "bus connection must seed the AP heartbeat"
        );
        assert!(!record_bus_endpoint(&store, "ap1", false, Some(remote), Some(local)),
                "unchanged bus endpoint must not reconcile tunnels");
        let remote6: std::net::IpAddr = "2001:db8::5".parse().unwrap();
        let local6: std::net::IpAddr = "2001:db8::44".parse().unwrap();
        assert!(record_bus_endpoint(&store, "ap1", false, Some(remote6), Some(local6)),
                "IPv6 endpoint change must trigger tunnel reconcile");
        assert_eq!(user_field(&store, "ap:ap1", "endpoint"), Some("2001:db8::5".into()));
    }

    #[test]
    fn bus_connection_ignores_admin_and_missing_remote() {
        let store = crate::StateStore::new("controller0");
        let remote: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        assert!(!record_bus_endpoint(&store, "controller1", true, Some(remote), None));
        assert!(!record_bus_endpoint(&store, "ap2", false, None, None));
        assert!(user_field(&store, "ap:controller1", "endpoint").is_none());
        assert!(user_field(&store, "ap:ap2", "endpoint").is_none());
    }
}

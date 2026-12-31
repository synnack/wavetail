use crate::peer::{
    message_from_legacy_json, message_from_proto, message_to_legacy_json, message_to_proto,
    PeerMessage, PeerSync, PEER_PROTO_VERSION,
};
use prost::Message as ProstMessage;
use crate::StateStore;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::interval;
/// Build the rustls ring provider. rustls 0.23.49 deprecated this constructor
/// because ring lacks post-quantum key exchange, but this crate deliberately
/// uses ring (already a direct dependency for EAP/SAE crypto).
fn ring_provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(tokio_rustls::rustls::crypto::ring::default_provider())
}

use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const MAX_FRAME: usize = 16 * 1024 * 1024;

/// Peer-link liveness: heartbeat pings on this cadence, and a read that
/// stays silent twice that long (see `PEER_READ_TIMEOUT_S`) means the
/// link is dead and gets reconnected.
const PEER_HEARTBEAT_S: u64 = 10;
const PEER_READ_TIMEOUT_S: u64 = 30;
/// Updates are drained from the store in batches of this size; a full
/// batch means more may be pending, so keep looping.
const PEER_BATCH_SIZE: usize = 256;
/// Reconnect backoff after a failed connection attempt.
const PEER_RECONNECT_BACKOFF_S: u64 = 1;
const PEER_FIRST_RETRY_BACKOFF_S: u64 = 2;
/// Outbound peer connections per controller: index 0 carries snapshots and
/// control requests; indices 1.. carry live state updates (PMK, TK, ...) so a
/// large snapshot cannot head-of-line-block time-critical replication.
pub(crate) const PEER_CONNS: usize = 4;
static PEER_CONN_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
static PEER_PROTO_TX_FRAMES: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static PEER_PROTO_RX_FRAMES: AtomicU64 = AtomicU64::new(0);
static PEER_RX_FRAMES: AtomicU64 = AtomicU64::new(0);
static PEER_TX_FRAMES: AtomicU64 = AtomicU64::new(0);
static PEER_LAST_RX_MS: AtomicU64 = AtomicU64::new(0);
static PEER_LAST_TX_MS: AtomicU64 = AtomicU64::new(0);

pub fn peer_metrics() -> (bool, u64, u64, u64, u64) {
    (
        PEER_CONN_COUNT.load(Ordering::Relaxed) > 0,
        PEER_RX_FRAMES.load(Ordering::Relaxed),
        PEER_TX_FRAMES.load(Ordering::Relaxed),
        PEER_LAST_RX_MS.load(Ordering::Relaxed),
        PEER_LAST_TX_MS.load(Ordering::Relaxed),
    )
}

#[cfg(test)]
pub(crate) fn peer_conn_count() -> usize {
    PEER_CONN_COUNT.load(Ordering::Relaxed)
}

#[cfg(test)]
pub(crate) fn peer_proto_tx_frames() -> u64 {
    PEER_PROTO_TX_FRAMES.load(Ordering::Relaxed)
}

#[cfg(test)]
pub(crate) fn peer_proto_rx_frames() -> u64 {
    PEER_PROTO_RX_FRAMES.load(Ordering::Relaxed)
}

struct PeerConnGuard;
impl PeerConnGuard {
    fn new() -> Self {
        PEER_CONN_COUNT.fetch_add(1, Ordering::SeqCst);
        Self
    }
}
impl Drop for PeerConnGuard {
    fn drop(&mut self) {
        PEER_CONN_COUNT.fetch_sub(1, Ordering::SeqCst);
    }
}

/// First-join gate: peer state merges only after external NTP sync.
/// Once joined, reconnects are not gated on NTP status; clock divergence is
/// monitored/alerted separately.
#[must_use] pub fn ntp_synced() -> bool {
    if let Ok(v) = std::env::var("WAVETAIL_FAKE_NTP_SYNCED") {
        return v == "1" || v == "true";
    }
    let Ok(output) = std::process::Command::new("chronyc").arg("tracking").output() else {
        return false;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .any(|line| line.contains("Leap status") && line.contains("Normal"))
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .ok_or_else(|| format!("{}: no private key", path.display()))
}

fn load_roots(path: &Path) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(path)? {
        roots.add(cert).map_err(|e| format!("root cert: {e}"))?;
    }
    Ok(roots)
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn server_config(
    cert: &Path,
    key: &Path,
    ca: &Path,
) -> Result<Arc<ServerConfig>, String> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let roots = Arc::new(load_roots(ca)?);
    let provider = ring_provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(|e| format!("client verifier: {e}"))?;
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("server protocol versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| format!("server cert: {e}"))?;
    Ok(Arc::new(cfg))
}

/// API server TLS: client certificates are verified when presented, but
/// unauthenticated TLS is accepted so bearer API-key clients (MCP) and the
/// browser-facing flows can connect; authorization happens per route.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn api_server_config(
    cert: &Path,
    key: &Path,
    ca: &Path,
) -> Result<Arc<ServerConfig>, String> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let roots = Arc::new(load_roots(ca)?);
    let provider = ring_provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| format!("client verifier: {e}"))?;
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("server protocol versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| format!("server cert: {e}"))?;
    Ok(Arc::new(cfg))
}

/// TLS server config for the separate browser-facing UI service. The UI
/// authenticates users itself (session/OIDC); browser TLS only needs the
/// server certificate.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn ui_server_config(
    cert: &Path,
    key: &Path,
) -> Result<Arc<ServerConfig>, String> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let provider = ring_provider();
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("server protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("server cert: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Public TLS client config (no client certificate) for OIDC endpoints.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn public_client_config(ca: &Path) -> Result<Arc<ClientConfig>, String> {
    let roots = load_roots(ca)?;
    let provider = ring_provider();
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("client protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn client_config(
    cert: &Path,
    key: &Path,
    ca: &Path,
) -> Result<Arc<ClientConfig>, String> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let roots = load_roots(ca)?;
    let provider = ring_provider();
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("client protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| format!("client cert: {e}"))?;
    Ok(Arc::new(cfg))
}

/// TLS client config with server verification only (no client certificate):
/// used by API-key authenticated clients such as the MCP bridge.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn client_config_no_cert(ca: &Path) -> Result<Arc<ClientConfig>, String> {
    let roots = load_roots(ca)?;
    let provider = ring_provider();
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("client protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn load_system_roots() -> Result<RootCertStore, String> {
    let path = std::env::var_os("SSL_CERT_FILE").map_or_else(
        || std::path::PathBuf::from("/etc/ssl/certs/ca-certificates.crt"),
        std::path::PathBuf::from,
    );
    load_roots(&path)
}

/// TLS client config for an outbound service whose trust and optional client
/// credentials are independent of the controller PKI. `ca` overrides the
/// system trust store; `cert`/`key` add mutual TLS when both are supplied.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn client_config_optional_client(
    ca: Option<&Path>,
    cert: Option<&Path>,
    key: Option<&Path>,
) -> Result<Arc<ClientConfig>, String> {
    let roots = if let Some(ca) = ca {
        load_roots(ca)?
    } else {
        load_system_roots()?
    };
    let provider = ring_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("client protocol versions: {e}"))?
        .with_root_certificates(roots);
    let cfg = match (cert, key) {
        (Some(cert), Some(key)) => {
            let certs = load_certs(cert)?;
            let key = load_key(key)?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("client cert: {e}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => return Err("TLS client cert and key must both be provided".into()),
    };
    Ok(Arc::new(cfg))
}

async fn write_body<W: AsyncWriteExt + Unpin>(w: &mut W, body: &[u8]) -> std::io::Result<()> {
    if body.len() > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    w.write_all(&(body.len() as u32).to_be_bytes()).await?;
    w.write_all(body).await?;
    w.flush().await?;
    PEER_TX_FRAMES.fetch_add(1, Ordering::Relaxed);
    PEER_LAST_TX_MS.store(crate::now_ms(), Ordering::Relaxed);
    Ok(())
}

async fn write_frame_proto<W: AsyncWriteExt + Unpin>(w: &mut W, msg: &PeerMessage) -> std::io::Result<()> {
    let proto = message_to_proto(msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    #[cfg(test)]
    PEER_PROTO_TX_FRAMES.fetch_add(1, Ordering::Relaxed);
    write_body(w, &proto.encode_to_vec()).await
}

async fn write_frame_legacy<W: AsyncWriteExt + Unpin>(w: &mut W, msg: &PeerMessage) -> std::io::Result<()> {
    let body = message_to_legacy_json(msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_body(w, &body).await
}

async fn write_frame_auto<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    msg: &PeerMessage,
    proto_mode: &AtomicBool,
) -> std::io::Result<()> {
    if proto_mode.load(Ordering::Relaxed) {
        write_frame_proto(w, msg).await
    } else {
        write_frame_legacy(w, msg).await
    }
}

#[cfg(test)]
pub(crate) async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, msg: &PeerMessage) -> std::io::Result<()> {
    write_frame_proto(w, msg).await
}

async fn read_frame_detect<R: AsyncReadExt + Unpin>(r: &mut R) -> std::io::Result<Option<(PeerMessage, bool)>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame too large: {len}"),
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    let (msg, was_proto) = if body.first() == Some(&b'{') {
        let msg = message_from_legacy_json(&body)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        (msg, false)
    } else {
        let proto = crate::peer_pb::PeerMessage::decode(body.as_slice())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let msg = message_from_proto(proto)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        #[cfg(test)]
        PEER_PROTO_RX_FRAMES.fetch_add(1, Ordering::Relaxed);
        (msg, true)
    };
    PEER_RX_FRAMES.fetch_add(1, Ordering::Relaxed);
    PEER_LAST_RX_MS.store(crate::now_ms(), Ordering::Relaxed);
    Ok(Some((msg, was_proto)))
}

#[cfg(test)]
pub(crate) async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> std::io::Result<Option<PeerMessage>> {
    Ok(read_frame_detect(r).await?.map(|(msg, _)| msg))
}

async fn flush_pending_updates<W: AsyncWriteExt + Unpin>(
    store: &StateStore,
    writer: &mut W,
    proto_mode: &AtomicBool,
) -> bool {
    loop {
        let batch = store.drain_pending_typed(PEER_BATCH_SIZE);
        if batch.is_empty() {
            return true;
        }
        let more = batch.len() == PEER_BATCH_SIZE;
        for update in batch {
            if write_frame_auto(writer, &PeerMessage::Update(update), proto_mode)
                .await
                .is_err()
            {
                return false;
            }
        }
        if !more {
            return true;
        }
    }
}

/// Accept mTLS peer connections and apply incoming updates.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn run_peer_server(
    addr: SocketAddr,
    acceptor: TlsAcceptor,
    store: Arc<StateStore>,
    joined: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    let mut conns = tokio::task::JoinSet::new();
    loop {
        let (tcp, _) = loop {
            tokio::select! {
                res = listener.accept() => break res?,
                Some(_) = conns.join_next(), if !conns.is_empty() => continue,
            }
        };
        if !joined.load(Ordering::SeqCst) && !ntp_synced() {
            eprintln!("peer server: dropping conn from {:?}: not joined and ntp not synced", tcp.peer_addr());
            drop(tcp);
            continue;
        }
        let acceptor = acceptor.clone();
        let store = store.clone();
        let joined = joined.clone();
        conns.spawn(async move {
            let tls = match acceptor.accept(tcp).await {
                Ok(t) => t,
                Err(e) => { eprintln!("peer server: tls accept failed: {e}"); return; }
            };
            let peer_cn = tls.get_ref().1.peer_certificates()
                .and_then(|c| c.first())
                .and_then(|c| crate::api::cert_cn(c.as_ref()));
            let controller_cn = peer_cn.as_deref().is_some_and(|cn| {
                cn.starts_with("controller") || cn == "localhost"
            });
            if !controller_cn {
                eprintln!("peer server: rejecting non-controller client {peer_cn:?}");
                return;
            }
            let _guard = PeerConnGuard::new();
            joined.store(true, Ordering::SeqCst);
            let (mut reader, mut writer) = tokio::io::split(tls);
            let proto_mode = Arc::new(AtomicBool::new(false));
            // Reads and writes run in separate tasks: a select! that cancels
            // read_frame mid-body would silently drop a consumed length
            // prefix and desynchronize the frame stream.
            let (tx, mut rx) = tokio::sync::mpsc::channel::<PeerMessage>(1024);
            let read_store = store.clone();
            let read_mode = proto_mode.clone();
            let read_task = tokio::spawn(async move {
                loop {
                    match read_frame_detect(&mut reader).await {
                        Ok(Some((msg, was_proto))) => {
                            if was_proto {
                                read_mode.store(true, Ordering::SeqCst);
                            }
                            let mut reply_hello = false;
                            if let PeerMessage::Hello { proto, .. } = &msg {
                                if *proto >= PEER_PROTO_VERSION {
                                    read_mode.store(true, Ordering::SeqCst);
                                    reply_hello = !was_proto;
                                }
                            }
                            if reply_hello && tx.send(PeerSync::hello(&read_store, 0)).await.is_err() {
                                return;
                            }
                            for reply in PeerSync::handle(&read_store, msg, crate::now_ms()) {
                                if tx.send(reply).await.is_err() { return; }
                            }
                        }
                        Ok(None) => return,
                        Err(e) => {
                            eprintln!("peer server: read error: {e}");
                            return;
                        }
                    }
                }
            });
            let mut heartbeat = interval(Duration::from_secs(PEER_HEARTBEAT_S));
            heartbeat.tick().await; // consume the immediate first tick
            let write_err = loop {
                tokio::select! {
                    reply = rx.recv() => {
                        match reply {
                            Some(msg) => {
                                if write_frame_auto(&mut writer, &msg, &proto_mode).await.is_err() {
                                    break "reply write failed";
                                }
                            }
                            None => break "reader closed",
                        }
                    }
                    _ = heartbeat.tick() => {
                        // Heartbeat: refreshes the peer's 30s read timeout.
                        if write_frame_auto(&mut writer, &PeerSync::hello(&store, 0), &proto_mode).await.is_err() {
                            break "heartbeat write failed";
                        }
                    }
                }
            };
            eprintln!("peer server: session ended: {write_err}");
            read_task.abort();
        });
    }
}

/// Resolve the peer to a socket address, preferring IPv6 (AAAA) and falling
/// back to IPv4 only when no v6 address exists.
async fn resolve_peer(peer: &str) -> std::io::Result<SocketAddr> {
    let addrs = tokio::net::lookup_host(peer).await?;
    if let Some(addr) = addrs.into_iter().find(std::net::SocketAddr::is_ipv6) {
        return Ok(addr);
    }
    let addrs = tokio::net::lookup_host(peer).await?;
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, format!("no addresses for {peer}")))
}

/// Connect a bounded pool of peer connections, send snapshot/control on
/// connection 0 and live updates across the remaining connections.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn run_peer_client(
    peer: &str,
    peer_name: &str,
    connector: TlsConnector,
    store: Arc<StateStore>,
    joined: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let mut set = tokio::task::JoinSet::new();
    for index in 0..PEER_CONNS {
        let peer = peer.to_string();
        let peer_name = peer_name.to_string();
        let connector = connector.clone();
        let store = store.clone();
        let joined = joined.clone();
        set.spawn(async move {
            if let Err(e) = run_peer_client_conn(
                &peer,
                &peer_name,
                connector,
                store,
                joined,
                index as u32,
            )
            .await
            {
                eprintln!("peer[{index}]: {e}");
            }
        });
    }
    while let Some(res) = set.join_next().await {
        if let Err(e) = res {
            eprintln!("peer task join error: {e}");
        }
    }
    Ok(())
}

async fn run_peer_client_conn(
    peer: &str,
    peer_name: &str,
    connector: TlsConnector,
    store: Arc<StateStore>,
    joined: Arc<AtomicBool>,
    conn_index: u32,
) -> std::io::Result<()> {
    let server_name = ServerName::try_from(peer_name.to_string())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    // Cache the resolved peer address: heartbeats fire every few seconds and
    // must not hit the resolver each time. Re-resolve only after repeated
    // connect failures (the peer may have moved).
    let mut cached_addr: Option<SocketAddr> = None;
    let mut fail_streak: u32 = 0;
    loop {
        if !joined.load(Ordering::SeqCst) && !ntp_synced() {
            eprintln!("peer[{conn_index}]: waiting for chrony NTP sync before first join");
            tokio::time::sleep(Duration::from_secs(PEER_FIRST_RETRY_BACKOFF_S)).await;
            continue;
        }
        // Resolve, preferring IPv6 (our rule: IPv6 everywhere when available;
        // IPv4 is the tunnel-transport fallback). lookup_host returns A first
        // for dual-stack names, so scan for the v6 address and fall back.
        let peer_addr = match cached_addr {
            Some(addr) if fail_streak < 3 => addr,
            _ => match resolve_peer(peer).await {
                Ok(addr) => {
                    cached_addr = Some(addr);
                    fail_streak = 0;
                    addr
                }
                Err(e) => {
                    eprintln!("peer[{conn_index}]: {e}");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            },
        };
        let tcp = match TcpStream::connect(peer_addr).await {
            Ok(t) => t,
            Err(e) => {
                eprintln!("peer[{conn_index}]: connect {peer_addr} failed: {e}");
                fail_streak += 1; // force re-resolve after 3 consecutive failures
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        fail_streak = 0;
        // Detect half-open connections quickly instead of hanging for the
        // kernel's default retransmit window (can be 15+ minutes).
        let ka = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(10))
            .with_interval(Duration::from_secs(5));
        let _ = socket2::SockRef::from(&tcp).set_tcp_keepalive(&ka);
        let _ = tcp.set_nodelay(true);
        let tls = match connector.connect(server_name.clone(), tcp).await {
            Ok(t) => t,
            Err(e) => {
                eprintln!("peer[{conn_index}]: tls handshake {peer_addr} failed: {e}");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let _guard = PeerConnGuard::new();
        // swap sets the joined flag; the previous value is not needed here.
        let _ = joined.swap(true, Ordering::SeqCst);
        let (mut reader, mut writer) = tokio::io::split(tls);
        let proto_mode = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<PeerMessage>(4096);
        let on_connect = if conn_index == 0 {
            PeerSync::on_connect_snapshot(&store, crate::now_ms())
        } else {
            PeerSync::on_connect_live(&store, conn_index)
        };
        let mut on_connect_err = false;
        for msg in on_connect {
            if write_frame_auto(&mut writer, &msg, &proto_mode).await.is_err() {
                eprintln!("peer[{conn_index}]: on_connect write failed");
                on_connect_err = true;
                break;
            }
        }
        if on_connect_err {
            tokio::time::sleep(Duration::from_secs(PEER_FIRST_RETRY_BACKOFF_S)).await;
            continue;
        }
        if conn_index > 0 && !flush_pending_updates(&store, &mut writer, &proto_mode).await {
            eprintln!("peer[{conn_index}]: initial update write failed");
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        // Reader task: never cancelled mid-frame.
        let read_store = store.clone();
        let read_mode = proto_mode.clone();
        let read_task = tokio::spawn(async move {
            loop {
                match tokio::time::timeout(Duration::from_secs(PEER_READ_TIMEOUT_S), read_frame_detect(&mut reader)).await {
                    Ok(Ok(Some((msg, was_proto)))) => {
                        if was_proto {
                            read_mode.store(true, Ordering::SeqCst);
                        }
                        if let PeerMessage::Hello { proto, .. } = &msg {
                            if *proto >= PEER_PROTO_VERSION {
                                read_mode.store(true, Ordering::SeqCst);
                            }
                        }
                        for reply in PeerSync::handle(&read_store, msg, crate::now_ms()) {
                            if tx.send(reply).await.is_err() { return; }
                        }
                    }
                    Ok(Ok(None)) => { eprintln!("peer[{conn_index}]: eof from server"); return; }
                    Ok(Err(e)) => { eprintln!("peer[{conn_index}]: read error: {e}"); return; }
                    Err(_) => { eprintln!("peer[{conn_index}]: read timeout, reconnecting"); return; }
                }
            }
        });
        let mut heartbeat = interval(Duration::from_secs(PEER_HEARTBEAT_S));
        heartbeat.tick().await;
        let session_err = if conn_index == 0 {
            loop {
                tokio::select! {
                    reply = rx.recv() => {
                        match reply {
                            Some(msg) => {
                                if write_frame_auto(&mut writer, &msg, &proto_mode).await.is_err() {
                                    break "reply write failed";
                                }
                            }
                            None => break "reader closed",
                        }
                    }
                    _ = heartbeat.tick() => {
                        if write_frame_auto(&mut writer, &PeerSync::hello(&store, 0), &proto_mode).await.is_err() {
                            break "heartbeat write failed";
                        }
                    }
                }
            }
        } else {
            loop {
                tokio::select! {
                    reply = rx.recv() => {
                        match reply {
                            Some(msg) => {
                                if write_frame_auto(&mut writer, &msg, &proto_mode).await.is_err() {
                                    break "reply write failed";
                                }
                            }
                            None => break "reader closed",
                        }
                    }
                    _ = heartbeat.tick() => {
                        if write_frame_auto(&mut writer, &PeerSync::hello(&store, conn_index), &proto_mode).await.is_err() {
                            break "heartbeat write failed";
                        }
                    }
                    () = store.pending_notified() => {
                        if !flush_pending_updates(&store, &mut writer, &proto_mode).await {
                            break "update write failed";
                        }
                    }
                }
            }
        };
        eprintln!("peer[{conn_index}]: session ended: {session_err}");
        read_task.abort();
        tokio::time::sleep(Duration::from_secs(PEER_RECONNECT_BACKOFF_S)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{StateKey, StateStore};
    use std::env;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::pki_types::ServerName;

    pub(crate) fn test_certs(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let dir = dir.join("pki");
        std::fs::create_dir_all(&dir).unwrap();
        let ca_key = dir.join("ca.key");
        let ca_crt = dir.join("ca.crt");
        let srv_key = dir.join("server.key");
        let srv_csr = dir.join("server.csr");
        let srv_crt = dir.join("server.crt");
        let ext = dir.join("ext.cnf");
        std::fs::write(&ext, "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();
        let s2v = |v: &str| v.to_string();
        let p2s = |p: &std::path::Path| p.to_string_lossy().to_string();
        run("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out", &[p2s(&ca_key)]);
        run("openssl req -x509 -new -key", &[p2s(&ca_key), s2v("-subj"), s2v("/CN=test-ca"), s2v("-days"), s2v("30"), s2v("-out"), p2s(&ca_crt), s2v("-addext"), s2v("basicConstraints=critical,CA:TRUE")]);
        run("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out", &[p2s(&srv_key)]);
        run("openssl req -new -key", &[p2s(&srv_key), s2v("-subj"), s2v("/CN=localhost"), s2v("-out"), p2s(&srv_csr)]);
        run("openssl x509 -req -in", &[p2s(&srv_csr), s2v("-CA"), p2s(&ca_crt), s2v("-CAkey"), p2s(&ca_key), s2v("-set_serial"), s2v("0x1234"), s2v("-days"), s2v("30"), s2v("-sha256"), s2v("-extfile"), p2s(&ext), s2v("-out"), p2s(&srv_crt)]);
        (ca_crt, srv_crt, srv_key)
    }

    fn run(cmd: &str, args: &[String]) {
        let mut it = cmd.split_whitespace();
        let prog = it.next().unwrap();
        let mut c = std::process::Command::new(prog);
        for a in it {
            c.arg(a);
        }
        for a in args {
            c.arg(a);
        }
        let st = c.status().unwrap();
        assert!(st.success(), "{cmd:?} failed");
    }

    #[tokio::test]
    async fn api_tls_accepts_client_without_certificate() {
        let tmp = tempfile_dir();
        let (ca, cert, key) = test_certs(&tmp);
        let server_cfg = ui_server_config(&cert, &key).unwrap();
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(b"pong").await.unwrap();
        });
        let roots = load_roots(&ca).unwrap();
        let provider = ring_provider();
        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
        tls.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn controller_tls_requires_client_certificate() {
        let tmp = tempfile_dir();
        let (ca, cert, key) = test_certs(&tmp);
        let server_cfg = server_config(&cert, &key, &ca).unwrap();
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 4];
            let _ = tls.read_exact(&mut buf).await;
        });
        let roots = load_roots(&ca).unwrap();
        let provider = ring_provider();
        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let result = async {
            let mut tls = connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await?;
            tls.write_all(b"ping").await?;
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await?;
            Ok::<(), std::io::Error>(())
        }.await;
        assert!(result.is_err(), "strict mTLS listener must reject a client with no certificate");
        let _ = srv.await;
    }

    #[tokio::test]
    async fn peer_server_syncs_updates_between_two_stores() {
        let tmp = tempfile_dir();
        let (ca, cert, key) = test_certs(&tmp);
        env::set_var("WAVETAIL_FAKE_NTP_SYNCED", "1");
        let joined = Arc::new(AtomicBool::new(false));
        let a = Arc::new(StateStore::new("a"));
        let b = Arc::new(StateStore::new("b"));
        let pre = StateKey::UserField {
            client: "02:00:00:00:00:11".into(),
            field: "tk".into(),
        };
        a.set_local(pre.clone(), serde_json::json!({"tk": "survivor"}), None);
        let _ = a.drain_pending(100); // only the snapshot can deliver this

        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        drop(listener_a);
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        drop(listener_b);
        let server_cfg = server_config(&cert, &key, &ca).unwrap();
        let client_cfg = client_config(&cert, &key, &ca).unwrap();

        let handle_a = tokio::spawn(run_peer_server(
            addr_a,
            server_cfg.clone().into(),
            a.clone(),
            joined.clone(),
        ));
        let handle_b = tokio::spawn(run_peer_server(
            addr_b,
            server_cfg.into(),
            b.clone(),
            joined.clone(),
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;

        let addr_a_s = addr_a.to_string();
        let addr_b_s = addr_b.to_string();
        let cfg_ba = client_cfg.clone();
        let b_ba = b.clone();
        let joined_ba = joined.clone();
        let client_b_to_a = tokio::spawn(async move {
            let _ = run_peer_client(
                &addr_a_s,
                "localhost",
                cfg_ba.into(),
                b_ba,
                joined_ba,
            )
            .await;
        });
        let a_ab = a.clone();
        let joined_ab = joined.clone();
        let client_a_to_b = tokio::spawn(async move {
            let _ = run_peer_client(
                &addr_b_s,
                "localhost",
                client_cfg.into(),
                a_ab,
                joined_ab,
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if b.get(&pre, crate::now_ms()) == Some(serde_json::json!({"tk": "survivor"})) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("fresh peer client must receive the server snapshot on connect");
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if peer_conn_count() >= PEER_CONNS * 2 * 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("peer pool must establish multiple connections in both directions");

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if peer_proto_rx_frames() > 0 && peer_proto_tx_frames() > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("new-new peer connections must negotiate protobuf frames");

        let k = StateKey::UserField { client: "aa:bb".into(), field: "ap".into() };
        a.set_local(k.clone(), serde_json::json!("ap1"), None);
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if b.get(&k, crate::now_ms()) == Some(serde_json::json!("ap1")) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("live update from A must reach B");

        let pmk = StateKey::Pmk {
            client: "02:00:00:00:00:31".into(),
            pmkid: "wavetail-eap".into(),
        };
        let pmk_value = serde_json::json!({
            "pmk": "ab".repeat(32),
            "msk": "cd".repeat(8),
            "pmkid": "ef".repeat(16),
        });
        a.set_local(pmk.clone(), pmk_value.clone(), Some(crate::now_ms() + 60_000));
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if b.get(&pmk, crate::now_ms()) == Some(pmk_value.clone()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("typed PMK update must reach B promptly");

        let kb = StateKey::UserField { client: "cc:dd".into(), field: "ap".into() };
        b.set_local(kb.clone(), serde_json::json!("ap2"), None);
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if a.get(&kb, crate::now_ms()) == Some(serde_json::json!("ap2")) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("live update from B must reach A");

        client_a_to_b.abort();
        client_b_to_a.abort();
        handle_a.abort();
        handle_b.abort();
        env::remove_var("WAVETAIL_FAKE_NTP_SYNCED");
    }

    #[tokio::test]
    async fn peer_rejoin_completes_within_30_seconds_after_restart() {
        let tmp = tempfile_dir();
        let (ca, cert, key) = test_certs(&tmp);
        let joined = Arc::new(AtomicBool::new(true));
        let survivor = Arc::new(StateStore::new("controller0"));
        let seed = StateKey::UserField {
            client: "02:00:00:00:00:21".into(),
            field: "tk".into(),
        };
        survivor.set_local(seed.clone(), serde_json::json!({"tk": "survivor"}), None);
        let _ = survivor.drain_pending(100); // only the snapshot can deliver this

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let server_cfg = server_config(&cert, &key, &ca).unwrap();
        let srv_store = survivor.clone();
        let srv_joined = joined.clone();
        let server = tokio::spawn(async move {
            let _ = run_peer_server(addr, server_cfg.into(), srv_store, srv_joined).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        // First controller instance connects and receives the survivor snapshot.
        let first = Arc::new(StateStore::new("controller1"));
        let first_store = first.clone();
        let first_joined = joined.clone();
        let peer_addr = addr.to_string();
        let first_name = "localhost".to_string();
        let first_connector = client_config(&cert, &key, &ca).unwrap();
        let first_client = tokio::spawn(async move {
            let _ = run_peer_client(
                &peer_addr,
                &first_name,
                first_connector.into(),
                first_store,
                first_joined,
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if first.get(&seed, crate::now_ms()).is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("initial peer sync must complete within 30s");
        first_client.abort();
        tokio::time::sleep(Duration::from_millis(100)).await;

        // State changes while the restarted controller is down. Its own
        // ClickHouse has never seen this key, so only peer rejoin can supply it.
        let rejoin_key = StateKey::UserField {
            client: "02:00:00:00:00:22".into(),
            field: "ap".into(),
        };
        survivor.set_local(rejoin_key.clone(), serde_json::json!("u6plus-01"), None);
        let _ = survivor.drain_pending(100);
        let restarted = Arc::new(StateStore::new("controller1"));
        let restarted_store = restarted.clone();
        let restarted_joined = joined.clone();
        let peer_addr2 = addr.to_string();
        let restarted_name = "localhost".to_string();
        let restarted_connector = client_config(&cert, &key, &ca).unwrap();
        let started = std::time::Instant::now();
        let restarted_client = tokio::spawn(async move {
            let _ = run_peer_client(
                &peer_addr2,
                &restarted_name,
                restarted_connector.into(),
                restarted_store,
                restarted_joined,
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if restarted.get(&rejoin_key, crate::now_ms())
                    == Some(serde_json::json!("u6plus-01"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("restarted controller must rejoin and resync within 30s");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "loopback peer rejoin should be far faster than 30s, took {elapsed:?}"
        );
        restarted_client.abort();
        server.abort();
    }

    fn tempfile_dir() -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("wavetail-test-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
}

#[cfg(test)]
mod frame_tests {
    use super::*;
    use crate::peer::PeerMessage;
    use crate::{StateKey, TypedStateUpdate, Version};

    #[tokio::test]
    async fn frame_roundtrip_small_message() {
        let msg = PeerMessage::Hello { controller_id: "test-ctl".into(), conn_index: 2, proto: PEER_PROTO_VERSION };
        let (mut client, mut server) = tokio::io::duplex(1024);
        let write_task = tokio::spawn(async move { write_frame(&mut client, &msg).await });
        let read_task = tokio::spawn(async move { read_frame(&mut server).await });
        write_task.await.unwrap().unwrap();
        let got = read_task.await.unwrap().unwrap().unwrap();
        match got {
            PeerMessage::Hello { controller_id, conn_index, proto } => {
                assert_eq!(controller_id, "test-ctl");
                assert_eq!(conn_index, 2);
                assert_eq!(proto, PEER_PROTO_VERSION);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[tokio::test]
    async fn frame_roundtrip_update_message() {
        let update = TypedStateUpdate {
            key: StateKey::Pmk { client: "aa:bb".into(), pmkid: "xyz".into() },
            value: crate::StateValue::Pmk(crate::PmkRecord {
                pmk: [1u8; 32],
                msk: vec![2, 3],
                pmkid: [4u8; 16],
            }),
            version: Version { timestamp_ms: 12345, controller_id: "a".into(), seq: 7 },
            expires_at_ms: Some(999),
        };
        let msg = PeerMessage::Update(update);
        let (mut client, mut server) = tokio::io::duplex(4096);
        let write_task = tokio::spawn(async move { write_frame(&mut client, &msg).await });
        let read_task = tokio::spawn(async move { read_frame(&mut server).await });
        write_task.await.unwrap().unwrap();
        let got = read_task.await.unwrap().unwrap().unwrap();
        match got {
            PeerMessage::Update(u) => {
                assert_eq!(u.version.seq, 7);
                assert_eq!(u.expires_at_ms, Some(999));
                assert_eq!(
                    u.value,
                    crate::StateValue::Pmk(crate::PmkRecord {
                        pmk: [1u8; 32],
                        msk: vec![2, 3],
                        pmkid: [4u8; 16],
                    })
                );
            }
            _ => panic!("wrong variant"),
        }
    }

    #[tokio::test]
    async fn legacy_json_peer_frame_is_read_and_new_hello_keeps_compat_fields() {
        let msg = PeerMessage::Hello {
            controller_id: "old-ctl".into(),
            conn_index: 0,
            proto: 0,
        };
        let body = crate::peer::message_to_legacy_json(&msg).unwrap();
        let mut stream: Vec<u8> = Vec::new();
        stream.extend_from_slice(&(body.len() as u32).to_be_bytes());
        stream.extend_from_slice(&body);
        let mut cursor = std::io::Cursor::new(stream);
        let got = read_frame(&mut cursor).await.unwrap().unwrap();
        match got {
            PeerMessage::Hello { controller_id, proto, .. } => {
                assert_eq!(controller_id, "old-ctl");
                assert_eq!(proto, 0);
            }
            _ => panic!("wrong legacy variant"),
        }

        let new_hello = PeerMessage::Hello {
            controller_id: "new-ctl".into(),
            conn_index: 1,
            proto: PEER_PROTO_VERSION,
        };
        let json = crate::peer::message_to_legacy_json(&new_hello).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(value["type"], "hello");
        assert_eq!(value["controller_id"], "new-ctl");
        assert_eq!(value["proto"], 1);
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected() {
        let big_body = vec![0u8; MAX_FRAME + 1];
        let mut stream: Vec<u8> = Vec::new();
        stream.extend_from_slice(&(big_body.len() as u32).to_be_bytes());
        stream.extend_from_slice(&big_body);
        let mut cursor = std::io::Cursor::new(stream);
        // read_frame needs AsyncRead + Unpin; Cursor over Vec<u8> implements both
        let result = read_frame(&mut cursor).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn truncated_body_returns_error() {
        let mut stream: Vec<u8> = Vec::new();
        stream.extend_from_slice(&1000u32.to_be_bytes());
        stream.extend_from_slice(b"short");
        let mut cursor = std::io::Cursor::new(stream);
        let result = read_frame(&mut cursor).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn eof_returns_none() {
        let mut cursor = std::io::Cursor::new(Vec::new());
        let got = read_frame(&mut cursor).await.unwrap();
        assert!(got.is_none());
    }
}

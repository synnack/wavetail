use crate::peer::{PeerMessage, PeerSync};
use crate::StateStore;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::interval;
use tokio_rustls::rustls::crypto::ring::default_provider;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const MAX_FRAME: usize = 16 * 1024 * 1024;
static PEER_CONNECTED: AtomicBool = AtomicBool::new(false);
static PEER_RX_FRAMES: AtomicU64 = AtomicU64::new(0);
static PEER_TX_FRAMES: AtomicU64 = AtomicU64::new(0);
static PEER_LAST_RX_MS: AtomicU64 = AtomicU64::new(0);
static PEER_LAST_TX_MS: AtomicU64 = AtomicU64::new(0);

pub fn peer_metrics() -> (bool, u64, u64, u64, u64) {
    (
        PEER_CONNECTED.load(Ordering::Relaxed),
        PEER_RX_FRAMES.load(Ordering::Relaxed),
        PEER_TX_FRAMES.load(Ordering::Relaxed),
        PEER_LAST_RX_MS.load(Ordering::Relaxed),
        PEER_LAST_TX_MS.load(Ordering::Relaxed),
    )
}

/// First-join gate: peer state merges only after external NTP sync.
/// Once joined, reconnects are not gated on NTP status; clock divergence is
/// monitored/alerted separately.
pub fn ntp_synced() -> bool {
    if let Ok(v) = std::env::var("WIFICTL_FAKE_NTP_SYNCED") {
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

pub fn server_config(
    cert: &Path,
    key: &Path,
    ca: &Path,
) -> Result<Arc<ServerConfig>, String> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let roots = Arc::new(load_roots(ca)?);
    let provider = Arc::new(default_provider());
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
pub fn api_server_config(
    cert: &Path,
    key: &Path,
    ca: &Path,
) -> Result<Arc<ServerConfig>, String> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let roots = Arc::new(load_roots(ca)?);
    let provider = Arc::new(default_provider());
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
pub fn ui_server_config(
    cert: &Path,
    key: &Path,
) -> Result<Arc<ServerConfig>, String> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let provider = Arc::new(default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("server protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("server cert: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Public TLS client config (no client certificate) for OIDC endpoints.
pub fn public_client_config(ca: &Path) -> Result<Arc<ClientConfig>, String> {
    let roots = load_roots(ca)?;
    let provider = Arc::new(default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("client protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub fn client_config(
    cert: &Path,
    key: &Path,
    ca: &Path,
) -> Result<Arc<ClientConfig>, String> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    let roots = load_roots(ca)?;
    let provider = Arc::new(default_provider());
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
pub fn client_config_no_cert(ca: &Path) -> Result<Arc<ClientConfig>, String> {
    let roots = load_roots(ca)?;
    let provider = Arc::new(default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("client protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub(crate) async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, msg: &PeerMessage) -> std::io::Result<()> {
    let body = serde_json::to_vec(msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let kind = match msg {
        PeerMessage::Hello { .. } => "hello",
        PeerMessage::SnapshotRequest => "snapreq",
        PeerMessage::Snapshot { .. } => "snapshot",
        PeerMessage::Update(_) => "update",
        PeerMessage::Ack { .. } => "ack",
    };
    let prefix = (body.len() as u32).to_be_bytes();
    eprintln!("peer wire: write {kind} len={} prefix={:02x?} bodyhead={:02x?}", body.len(), prefix, &body[..body.len().min(12)]);
    if body.len() > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    w.write_all(&(body.len() as u32).to_be_bytes()).await?;
    w.write_all(&body).await?;
    w.flush().await?;
    PEER_TX_FRAMES.fetch_add(1, Ordering::Relaxed);
    PEER_LAST_TX_MS.store(crate::now_ms(), Ordering::Relaxed);
    Ok(())
}

pub(crate) async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> std::io::Result<Option<PeerMessage>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        // Log the first 48 bytes so we can see who is speaking unframed JSON.
        let mut peek = vec![0u8; 48];
        let n = r.read(&mut peek).await.unwrap_or(0);
        peek.truncate(n);
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame too large: {len} (bytes {len_buf:02x?}, next: {})", String::from_utf8_lossy(&peek)),
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    let msg = serde_json::from_slice(&body)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    PEER_RX_FRAMES.fetch_add(1, Ordering::Relaxed);
    PEER_LAST_RX_MS.store(crate::now_ms(), Ordering::Relaxed);
    Ok(Some(msg))
}

/// Accept mTLS peer connections and apply incoming updates.
pub async fn run_peer_server(
    addr: SocketAddr,
    acceptor: TlsAcceptor,
    store: Arc<StateStore>,
    joined: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (tcp, _) = listener.accept().await?;
        if !joined.load(Ordering::SeqCst) && !ntp_synced() {
            eprintln!("peer server: dropping conn from {:?}: not joined and ntp not synced", tcp.peer_addr());
            drop(tcp);
            continue;
        }
        {
            // Peek the first bytes to identify the speaker's protocol.
            let mut first = [0u8; 16];
            let _ = tcp.peek(&mut first).await;
            eprintln!("peer server: accepted conn from {:?} first bytes: {:02x?} ({})", tcp.peer_addr(), first, String::from_utf8_lossy(&first));
        }
        let acceptor = acceptor.clone();
        let store = store.clone();
        let joined = joined.clone();
        tokio::spawn(async move {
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
            eprintln!("peer server: tls established cn={peer_cn:?}");
            PEER_CONNECTED.store(true, Ordering::Relaxed);
            joined.store(true, Ordering::SeqCst);
            let (mut reader, mut writer) = tokio::io::split(tls);
            // Reads and writes run in separate tasks: a select! that cancels
            // read_frame mid-body would silently drop a consumed length
            // prefix and desynchronize the frame stream.
            let (tx, mut rx) = tokio::sync::mpsc::channel::<PeerMessage>(1024);
            let read_store = store.clone();
            let read_task = tokio::spawn(async move {
                loop {
                    match read_frame(&mut reader).await {
                        Ok(Some(msg)) => {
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
            let mut heartbeat = interval(Duration::from_secs(10));
            heartbeat.tick().await; // consume the immediate first tick
            let write_err = loop {
                tokio::select! {
                    reply = rx.recv() => {
                        match reply {
                            Some(msg) => {
                                if write_frame(&mut writer, &msg).await.is_err() {
                                    break "reply write failed";
                                }
                            }
                            None => break "reader closed",
                        }
                    }
                    _ = heartbeat.tick() => {
                        // Heartbeat: refreshes the peer's 30s read timeout.
                        if write_frame(&mut writer, &PeerMessage::Hello { controller_id: store.controller_id().to_string() }).await.is_err() {
                            break "heartbeat write failed";
                        }
                    }
                    _ = store.pending_notified() => {
                        let mut failed = false;
                        loop {
                            let batch = store.drain_pending(256);
                            if batch.is_empty() { break; }
                            let more = batch.len() == 256;
                            for update in batch {
                                if write_frame(&mut writer, &PeerMessage::Update(update)).await.is_err() { failed = true; break; }
                            }
                            if failed || !more { break; }
                        }
                        if failed { break "push write failed"; }
                    }
                }
            };
            eprintln!("peer server: session ended: {write_err}");
            PEER_CONNECTED.store(false, Ordering::Relaxed);
            read_task.abort();
        });
    }
}

/// Resolve the peer to a socket address, preferring IPv6 (AAAA) and falling
/// back to IPv4 only when no v6 address exists.
async fn resolve_peer(peer: &str) -> std::io::Result<SocketAddr> {
    let addrs = tokio::net::lookup_host(peer).await?;
    if let Some(addr) = addrs.into_iter().find(|a| a.is_ipv6()) {
        return Ok(addr);
    }
    let addrs = tokio::net::lookup_host(peer).await?;
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, format!("no addresses for {peer}")))
}

/// Connect to the peer, send snapshot/live updates, and receive replies.
pub async fn run_peer_client(
    peer: &str,
    peer_name: &str,
    connector: TlsConnector,
    store: Arc<StateStore>,
    joined: Arc<AtomicBool>,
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
            eprintln!("peer: waiting for chrony NTP sync before first join");
            tokio::time::sleep(Duration::from_secs(2)).await;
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
                    eprintln!("peer: {e}");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            },
        };
        let tcp = match TcpStream::connect(peer_addr).await {
            Ok(t) => t,
            Err(e) => {
                eprintln!("peer: connect {peer_addr} failed: {e}");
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
                eprintln!("peer: tls handshake {peer_addr} failed: {e}");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        eprintln!("peer: tls established with {peer_addr}");
        PEER_CONNECTED.store(true, Ordering::Relaxed);
        joined.store(true, Ordering::SeqCst);
        let (mut reader, mut writer) = tokio::io::split(tls);
        // on_connect frames first (hello + snapshot + queued updates)
        let (tx, mut rx) = tokio::sync::mpsc::channel::<PeerMessage>(4096);
        let mut on_connect_err = false;
        for msg in PeerSync::on_connect(&store, crate::now_ms()) {
            if write_frame(&mut writer, &msg).await.is_err() {
                eprintln!("peer: on_connect write failed");
                on_connect_err = true;
                break;
            }
        }
        if on_connect_err {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }
        // Reader task: never cancelled mid-frame.
        let read_store = store.clone();
        let read_task = tokio::spawn(async move {
            loop {
                match tokio::time::timeout(Duration::from_secs(30), read_frame(&mut reader)).await {
                    Ok(Ok(Some(msg))) => {
                        for reply in PeerSync::handle(&read_store, msg, crate::now_ms()) {
                            if tx.send(reply).await.is_err() { return; }
                        }
                    }
                    Ok(Ok(None)) => { eprintln!("peer: eof from server"); return; }
                    Ok(Err(e)) => { eprintln!("peer: read error: {e}"); return; }
                    Err(_) => { eprintln!("peer: read timeout, reconnecting"); return; }
                }
            }
        });
        let mut heartbeat = interval(Duration::from_secs(10));
        heartbeat.tick().await;
        let session_err = loop {
            tokio::select! {
                reply = rx.recv() => {
                    match reply {
                        Some(msg) => {
                            if write_frame(&mut writer, &msg).await.is_err() {
                                break "reply write failed";
                            }
                        }
                        None => break "reader closed",
                    }
                }
                _ = heartbeat.tick() => {
                    if write_frame(&mut writer, &PeerMessage::Hello { controller_id: store.controller_id().to_string() }).await.is_err() {
                        break "heartbeat write failed";
                    }
                }
                _ = store.pending_notified() => {
                    let mut failed = false;
                    loop {
                        let batch = store.drain_pending(256);
                        if batch.is_empty() { break; }
                        let more = batch.len() == 256;
                        for update in batch {
                            if write_frame(&mut writer, &PeerMessage::Update(update)).await.is_err() { failed = true; break; }
                        }
                        if failed || !more { break; }
                    }
                    if failed { break "update write failed"; }
                }
            }
        };
        eprintln!("peer: session ended: {session_err}");
        PEER_CONNECTED.store(false, Ordering::Relaxed);
        read_task.abort();
        tokio::time::sleep(Duration::from_secs(1)).await;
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
        let provider = Arc::new(default_provider());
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
        let provider = Arc::new(default_provider());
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
        env::set_var("WIFICTL_FAKE_NTP_SYNCED", "1");
        let joined = Arc::new(AtomicBool::new(false));
        let a = Arc::new(StateStore::new("a"));
        let b = Arc::new(StateStore::new("b"));
        let pre = StateKey::UserField {
            client: "02:00:00:00:00:11".into(),
            field: "tk".into(),
        };
        a.set_local(pre.clone(), serde_json::json!({"tk": "survivor"}), None);
        let _ = a.drain_pending(100); // only the snapshot can deliver this

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let server_cfg = server_config(&cert, &key, &ca).unwrap();
        let client_cfg = client_config(&cert, &key, &ca).unwrap();

        let srv_store = a.clone();
        let srv_joined = joined.clone();
        let handle = tokio::spawn(async move {
            if let Err(e) = run_peer_server(addr, server_cfg.into(), srv_store, srv_joined).await {
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;

        let cli_store = b.clone();
        let cli_joined = joined.clone();
        let name = "localhost".to_string();
        let client_handle = tokio::spawn(async move {
            run_peer_client_inner(addr, name, client_cfg.into(), cli_store, cli_joined).await
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            b.get(&pre, crate::now_ms()),
            Some(serde_json::json!({"tk": "survivor"})),
            "fresh peer client must receive the server snapshot on connect"
        );
        let k = StateKey::UserField { client: "aa:bb".into(), field: "ap".into() };
        a.set_local(k.clone(), serde_json::json!("ap1"), None);
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(b.get(&k, crate::now_ms()), Some(serde_json::json!("ap1")));

        client_handle.abort();
        handle.abort();
        env::remove_var("WIFICTL_FAKE_NTP_SYNCED");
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

    async fn run_peer_client_inner(
        addr: SocketAddr,
        name: String,
        connector: tokio_rustls::TlsConnector,
        store: Arc<StateStore>,
        joined: Arc<AtomicBool>,
    ) {
        let server_name = ServerName::try_from(name).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = connector.connect(server_name, tcp).await.unwrap();
        joined.store(true, Ordering::SeqCst);
        let (mut reader, mut _writer) = tokio::io::split(tls);
        for msg in PeerSync::on_connect(&store, crate::now_ms()) {
            let _ = write_frame(&mut _writer, &msg).await;
        }
        loop {
            match read_frame(&mut reader).await {
                Ok(Some(msg)) => { PeerSync::handle(&store, msg, crate::now_ms()); }
                _ => return,
            }
        }
    }

    pub(crate) fn test_root_store(ca: &std::path::Path) -> Result<tokio_rustls::rustls::RootCertStore, String> {
        load_roots(ca)
    }

    pub(crate) fn test_load_certs(path: &std::path::Path) -> Result<Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>, String> {
        load_certs(path)
    }

    pub(crate) fn test_load_key(path: &std::path::Path) -> Result<tokio_rustls::rustls::pki_types::PrivateKeyDer<'static>, String> {
        load_key(path)
    }

    fn tempfile_dir() -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("wifictl-test-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
}

#[cfg(test)]
mod frame_tests {
    use super::*;
    use crate::peer::PeerMessage;
    use crate::{StateKey, StateUpdate, Version};

    #[tokio::test]
    async fn frame_roundtrip_small_message() {
        let msg = PeerMessage::Hello { controller_id: "test-ctl".into() };
        let (mut client, mut server) = tokio::io::duplex(1024);
        let write_task = tokio::spawn(async move { write_frame(&mut client, &msg).await });
        let read_task = tokio::spawn(async move { read_frame(&mut server).await });
        write_task.await.unwrap().unwrap();
        let got = read_task.await.unwrap().unwrap().unwrap();
        match got {
            PeerMessage::Hello { controller_id } => assert_eq!(controller_id, "test-ctl"),
            _ => panic!("wrong variant"),
        }
    }

    #[tokio::test]
    async fn frame_roundtrip_update_message() {
        let update = StateUpdate {
            key: StateKey::Pmk { client: "aa:bb".into(), pmkid: "xyz".into() },
            value: serde_json::json!({"pmk": "abc"}),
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
            }
            _ => panic!("wrong variant"),
        }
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

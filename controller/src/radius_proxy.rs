use crate::radius::{
    capture_pmk_from_accept_with_msk, extract_msk, replace_mppe_keys, sign_request_authenticator,
    sign_response_authenticator, verify_message_authenticator, verify_request_authenticator,
    verify_response_authenticator, Packet, ACCESS_ACCEPT, ACCESS_CHALLENGE, ACCESS_REJECT,
    ACCESS_REQUEST, ACCOUNTING_REQUEST, ACCOUNTING_RESPONSE, ATTR_CALLING_STATION_ID,
    ATTR_PROXY_STATE, ATTR_USER_PASSWORD, EAP_FAILURE_CODE, EAP_HEADER_LEN,
    RADIUS_AUTHENTICATOR_LEN, RADIUS_FIXED_HEADER_LEN, RADIUS_HEADER_LEN,
    RADIUS_MAX_PACKET_LEN, TUNNEL_MEDIUM_TYPE_IEEE_802, TUNNEL_TYPE_VLAN,
};
use crate::StateStore;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

/// Source identity used to keep a stable upstream UDP source port per NAS
/// and RADIUS Identifier so upstream duplicate detection works
/// (RFC 2865 §2.4/§3: retransmissions use the same source port and ID).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum UpstreamClient {
    Direct,
    Udp(SocketAddr),
    RadSec(u64),
}

struct PooledUpstream {
    sock: Arc<UdpSocket>,
    /// Serializes exchanges sharing one RADIUS Identifier/source port.
    serial: tokio::sync::Mutex<()>,
    last_used_ms: AtomicU64,
}

const MAX_UPSTREAM_SOCKETS: usize = 1024;
const UPSTREAM_SOCKET_IDLE_MS: u64 = 60_000;

/// Persistent upstream UDP sockets keyed by (server, NAS source, Identifier).
#[derive(Default)]
pub struct UpstreamPool {
    entries: tokio::sync::Mutex<HashMap<(SocketAddr, UpstreamClient, u8), Arc<PooledUpstream>>>,
}

impl UpstreamPool {
    async fn socket_for(
        &self,
        target: SocketAddr,
        client: UpstreamClient,
        id: u8,
    ) -> Result<Arc<PooledUpstream>, String> {
        let now = crate::now_ms();
        let mut entries = self.entries.lock().await;
        if entries.len() >= MAX_UPSTREAM_SOCKETS {
            entries.retain(|_, e| {
                now.saturating_sub(e.last_used_ms.load(Ordering::Relaxed))
                    < UPSTREAM_SOCKET_IDLE_MS
            });
            if entries.len() >= MAX_UPSTREAM_SOCKETS {
                if let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, e)| e.last_used_ms.load(Ordering::Relaxed))
                    .map(|(k, _)| *k)
                {
                    entries.remove(&oldest);
                }
            }
        }
        let key = (target, client, id);
        if let Some(entry) = entries.get(&key) {
            entry.last_used_ms.store(now, Ordering::Relaxed);
            return Ok(entry.clone());
        }
        let bind_addr: SocketAddr = if target.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let sock = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| format!("upstream socket: {e}"))?;
        sock.connect(target)
            .await
            .map_err(|e| format!("upstream connect: {e}"))?;
        let entry = Arc::new(PooledUpstream {
            sock: Arc::new(sock),
            serial: tokio::sync::Mutex::new(()),
            last_used_ms: AtomicU64::new(now),
        });
        entries.insert(key, entry.clone());
        Ok(entry)
    }
}

#[derive(Clone)]
pub struct RadiusProxy {
    pub upstream: SocketAddr,
    pub acct_upstream: SocketAddr,
    pub ap_secret: Arc<Vec<u8>>,
    pub upstream_secret: Arc<Vec<u8>>,
    pub store: Arc<StateStore>,
    pub timeout: Duration,
    pub pool: Arc<UpstreamPool>,
}

async fn upstream_exchange(
    proxy: &RadiusProxy,
    target: SocketAddr,
    request: &[u8],
    client: UpstreamClient,
) -> Result<Vec<u8>, String> {
    if request.len() < RADIUS_HEADER_LEN {
        return Err("short upstream request".to_string());
    }
    let id = request[1];
    let entry = proxy.pool.socket_for(target, client, id).await?;
    let _serial = entry.serial.lock().await;
    // Discard a stale reply left behind by an earlier timed-out exchange on
    // this identifier.
    let mut drain = [0u8; RADIUS_MAX_PACKET_LEN];
    while entry.sock.try_recv(&mut drain).is_ok() {}
    let deadline = Instant::now() + proxy.timeout;
    let mut attempts = 0u8;
    let mut buf = vec![0u8; RADIUS_MAX_PACKET_LEN];
    loop {
        entry.sock.send(request)
            .await
            .map_err(|e| format!("upstream send: {e}"))?;
        attempts += 1;
        entry.last_used_ms.store(crate::now_ms(), Ordering::Relaxed);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("upstream timeout".to_string());
        }
        // Retransmit the identical request once halfway through the timeout
        // budget (RFC 2865 §2.4/§3).
        let wait = if attempts == 1 && remaining >= Duration::from_millis(400) {
            remaining / 2
        } else {
            remaining
        };
        match tokio::time::timeout(wait, entry.sock.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                buf.truncate(n);
                return Ok(buf);
            }
            Ok(Err(e)) => return Err(format!("upstream recv: {e}")),
            Err(_) => {
                if attempts >= 2 || Instant::now() >= deadline {
                    return Err("upstream timeout".to_string());
                }
            }
        }
    }
}

/// Build an EAP-Failure packet (RFC 3748 §4.2: code 4, matching id,
/// length 4) from the request's EAP-Message (RFC 3579 §3.1).
fn eap_failure_from_request(request: &Packet) -> Option<Vec<u8>> {
    let mut eap = Vec::new();
    for chunk in request.get_all(crate::radius::ATTR_EAP_MESSAGE) {
        eap.extend_from_slice(chunk);
    }
    if eap.len() < EAP_HEADER_LEN {
        return None;
    }
    Some(vec![EAP_FAILURE_CODE, eap[1], 0, EAP_HEADER_LEN as u8])
}

/// Build a local Access-Reject (RFC 2865 §4.3): copy Proxy-State (§5.33),
/// include EAP-Failure (RFC 3748 §4.2) and Message-Authenticator placeholder
/// when the upstream response used EAP/MA (RFC 3579 §3.1/§3.2).
fn make_accept_reject(resp: &Packet, request: &Packet) -> Packet {
    let mut p = Packet {
        code: ACCESS_REJECT,
        id: resp.id,
        authenticator: [0u8; RADIUS_AUTHENTICATOR_LEN],
        attrs: Vec::new(),
    };
    for a in &resp.attrs {
        if a.typ == ATTR_PROXY_STATE {
            p.add(ATTR_PROXY_STATE, a.value.clone());
        }
    }
    if let Some(eap) = eap_failure_from_request(request) {
        p.add(crate::radius::ATTR_EAP_MESSAGE, eap);
    }
    if p.has_eap_message() || resp.message_authenticator_attr().is_some() {
        p.add(crate::radius::ATTR_MESSAGE_AUTHENTICATOR, vec![0u8; RADIUS_AUTHENTICATOR_LEN]);
    }
    p
}

/// Re-hide User-Password between AP and upstream shared secrets without
/// changing the Request Authenticator (RFC 2865 §5.2).
fn reencrypt_user_password(
    packet: &Packet,
    upstream_pkt: &mut Packet,
    from_secret: &[u8],
    to_secret: &[u8],
    req_auth: &[u8; 16],
) {
    if let Some(enc) = packet.get(ATTR_USER_PASSWORD) {
        if let Ok(plain) = crate::radius::decrypt_user_password(enc, from_secret, req_auth) {
            let reenc = crate::radius::encrypt_user_password(&plain, to_secret, req_auth);
            for attr in &mut upstream_pkt.attrs {
                if attr.typ == ATTR_USER_PASSWORD {
                    attr.value = reenc;
                    break;
                }
            }
        }
    }
}

fn invalidate_stale_sessions(
    store: &StateStore,
    calling: Option<&str>,
    calling_mac: Option<[u8; 6]>,
    gen_before: u64,
    now: u64,
) -> bool {
    let blacklisted = calling
        .is_some_and(|client| crate::users::is_client_blacklisted(store, client, now));
    let gen_changed = calling_mac
        .is_some_and(|m| crate::eap_relay::session_generation(&m) != gen_before);
    if !blacklisted && !gen_changed {
        return false;
    }
    if let Some(client) = calling {
        crate::users::invalidate_client_sessions(store, client, now);
    }
    true
}

/// Proxy one RADIUS packet between AP and upstream. Access-Request/response
/// handling follows RFC 2865 §3/§4.1-§4.4/§5.2/§5.33 and RFC 3579
/// §2/§3.1/§3.2; accounting follows RFC 2866 §3/§4.1/§4.2; dynamic VLAN and
/// role attributes follow RFC 2868 §3.1-§3.6 and RFC 2865 §5.11.
pub async fn handle_packet(proxy: &RadiusProxy, data: &[u8]) -> Option<Vec<u8>> {
    handle_packet_from(proxy, data, UpstreamClient::Direct).await
}

async fn handle_packet_from(
    proxy: &RadiusProxy,
    data: &[u8],
    client: UpstreamClient,
) -> Option<Vec<u8>> {
    let packet = Packet::parse(data).ok()?;
    match packet.code {
        ACCESS_REQUEST => {
            crate::metrics::radius_access_request();
            if packet.message_authenticator_attr().is_some()
                && !verify_message_authenticator(&packet, None, &proxy.ap_secret)
            {
                crate::metrics::radius_bad_auth();
                eprintln!("radius: bad Message-Authenticator from AP");
                return None;
            }
            if packet.has_eap_message() {
                if packet.message_authenticator_attr().is_none() {
                    crate::metrics::radius_bad_auth();
                    eprintln!("radius: EAP Access-Request missing Message-Authenticator");
                    return None;
                }
                if !crate::radius::eap_attrs_valid(&packet, Some(2)) {
                    crate::metrics::radius_bad_auth();
                    eprintln!("radius: malformed EAP Access-Request");
                    return None;
                }
            }
            let calling = packet.get_string(ATTR_CALLING_STATION_ID);
            let calling_mac = calling
                .as_deref()
                .and_then(|s| crate::ha::parse_mac(s).ok());
            let gen_before = calling_mac
                .map_or(0, |m| crate::eap_relay::session_generation(&m));
            if let Some(client) = calling.as_deref() {
                if crate::users::is_client_blacklisted(&proxy.store, client, crate::now_ms()) {
                    return None;
                }
            }
            if let Some(mac) = calling_mac {
                if packet.has_eap_message() {
                    let client = crate::splitmac::mac_str(&mac);
                    crate::users::record_first_ts(
                        &proxy.store, &client, "eap_start_at", crate::now_ms(),
                    );
                    if packet.get(crate::radius::ATTR_STATE).is_none() {
                        crate::users::clear_radius_vlan(&proxy.store, &client);
                        crate::users::clear_client_role(&proxy.store, &client);
                    }
                }
            }
            let req_auth = packet.authenticator;
            let mut upstream_pkt = packet.clone();
            reencrypt_user_password(&packet, &mut upstream_pkt, &proxy.ap_secret, &proxy.upstream_secret, &req_auth);
            if upstream_pkt.message_authenticator_attr().is_some() {
                crate::radius::set_message_authenticator(&mut upstream_pkt, None, &proxy.upstream_secret);
            }
            let upstream_resp = upstream_exchange(proxy, proxy.upstream, &upstream_pkt.encode(), client).await.ok()?;
            let mut resp = Packet::parse(&upstream_resp).ok()?;
            if resp.id != packet.id {
                return None;
            }
            if !verify_response_authenticator(&resp, &req_auth, &proxy.upstream_secret) {
                eprintln!("radius: bad upstream response authenticator");
                return None;
            }
            if resp.has_eap_message() && resp.message_authenticator_attr().is_none() {
                eprintln!("radius: EAP upstream response missing Message-Authenticator");
                return None;
            }
            if resp.message_authenticator_attr().is_some()
                && !verify_message_authenticator(&resp, Some(&req_auth), &proxy.upstream_secret)
            {
                eprintln!("radius: bad upstream Message-Authenticator");
                return None;
            }
            if resp.has_eap_message() {
                let expected = match resp.code {
                    ACCESS_ACCEPT => 3,
                    ACCESS_REJECT => 4,
                    ACCESS_CHALLENGE => 1,
                    _ => 0,
                };
                if expected == 0 || !crate::radius::eap_attrs_valid(&resp, Some(expected)) {
                    eprintln!("radius: malformed upstream EAP response");
                    return None;
                }
            }
            let now_after = crate::now_ms();
            if invalidate_stale_sessions(
                &proxy.store,
                calling.as_deref(),
                calling_mac,
                gen_before,
                now_after,
            ) {
                return None;
            }
            let mut accept_vlan: Option<(Option<crate::fleet::DynamicVlanPolicy>, Option<u16>)> = None;
            if resp.code == ACCESS_ACCEPT {
                let called = packet
                    .get_string(crate::radius::ATTR_CALLED_STATION_ID)
                    .or_else(|| resp.get_string(crate::radius::ATTR_CALLED_STATION_ID))
                    .unwrap_or_default();
                let bssid = crate::radius::bssid_from_called_station(&called);
                let ssid = crate::radius::ssid_from_called_station(&called);
                let tunnel = crate::radius::parse_tunnel_vlan(&resp);
                let policy = crate::fleet::dynamic_vlan_policy_for_bss(
                    &proxy.store,
                    bssid,
                    ssid.as_deref(),
                    now_after,
                );
                let role_name_res = resp.filter_id();
                if let Err(e) = &role_name_res {
                    eprintln!("radius: invalid Filter-Id: {e}");
                }
                let role_name = role_name_res.as_ref().ok().cloned().flatten();
                let role_check = match (&role_name_res, &role_name) {
                    (Ok(_), Some(r)) => crate::acl::validate_role_for_policy(&proxy.store, r, policy.as_ref(), now_after),
                    (Ok(_), None) => Ok(None),
                    (Err(e), _) => Err(e.clone()),
                };
                let valid = match &tunnel {
                    Err(e) => {
                        eprintln!("radius: invalid tunnel VLAN attributes: {e}");
                        false
                    }
                    Ok(None) => true,
                    Ok(Some(vid)) => match &policy {
                        Some(p) if p.dynamic_vlan && p.allowed.contains(vid) => true,
                        Some(p) if p.dynamic_vlan => {
                            eprintln!("radius: dynamic VLAN {vid} not in profile allowlist");
                            false
                        }
                        Some(_) => {
                            eprintln!("radius: dynamic VLAN {vid} sent for profile without dynamic-vlan");
                            false
                        }
                        None => {
                            eprintln!("radius: dynamic VLAN {vid} sent but no matching profile policy");
                            false
                        }
                    },
                };
                let valid = valid && role_check.is_ok();
                if let Err(e) = &role_check {
                    eprintln!("radius: {e}");
                }
                if valid {
                    if let Some(mac) = calling_mac {
                        let client = crate::splitmac::mac_str(&mac);
                        crate::users::apply_client_role(&proxy.store, &client, role_name.as_deref(), now_after);
                    }
                    if let Ok(v) = tunnel {
                        let policy_dynamic = policy
                            .as_ref()
                            .is_some_and(|p| p.dynamic_vlan);
                        let role_vlan = role_check.as_ref().ok().copied().flatten();
                        if role_vlan.is_some() || v.is_some() || policy_dynamic {
                            accept_vlan = Some((policy, role_vlan.or(v)));
                        }
                    }
                } else {
                    if let Some(mac) = calling_mac {
                        let client = crate::splitmac::mac_str(&mac);
                        crate::users::invalidate_client_sessions(&proxy.store, &client, now_after);
                    }
                    resp = make_accept_reject(&resp, &packet);
                }
            }
            if resp.code == ACCESS_ACCEPT {
                if let Ok(Some((recv, send))) = extract_msk(&resp, &proxy.upstream_secret, &req_auth) {
                    if let Err(e) = capture_pmk_from_accept_with_msk(
                        &resp,
                        &packet,
                        &recv,
                        &send,
                        &proxy.store,
                    ) {
                        eprintln!("radius: key capture error: {e}");
                    }
                    if let Some(client) = calling.as_deref() {
                        let now = crate::now_ms();
                        if invalidate_stale_sessions(
                            &proxy.store,
                            Some(client),
                            calling_mac,
                            gen_before,
                            now,
                        ) {
                            return None;
                        }
                        crate::okc::on_pmk_available(&proxy.store, client, now);
                    }
                    if let Err(e) = replace_mppe_keys(
                        &mut resp,
                        &proxy.ap_secret,
                        &req_auth,
                        &recv,
                        &send,
                    ) {
                        eprintln!("radius: {e}");
                        return None;
                    }
                }
            }
            if resp.code == ACCESS_ACCEPT || resp.code == ACCESS_REJECT || resp.code == ACCESS_CHALLENGE {
                if resp.code == ACCESS_ACCEPT {
                    if let Some((policy, vid)) = accept_vlan {
                        if let Some(mac) = calling_mac {
                            let client = crate::splitmac::mac_str(&mac);
                            let now_vlan = crate::now_ms();
                            if invalidate_stale_sessions(
                                &proxy.store,
                                Some(&client),
                                Some(mac),
                                gen_before,
                                now_vlan,
                            ) {
                                return None;
                            }
                            crate::users::apply_radius_vlan(
                                &proxy.store,
                                &client,
                                policy.as_ref(),
                                vid,
                                now_vlan,
                            );
                            if let Some(vid) = vid {
                                if crate::users::client_role_for(&proxy.store, &client, now_vlan)
                                    .and_then(|r| crate::acl::role_config(&proxy.store, &r, now_vlan))
                                    .and_then(|c| c.vlan) == Some(vid)
                                {
                                    // Role VLAN overrides the RADIUS tunnel attributes
                                    // sent to hostapd so the AP places the client in
                                    // the role VLAN.
                                    resp.attrs.retain(|a| !matches!(a.typ,
                                        crate::radius::ATTR_TUNNEL_TYPE
                                        | crate::radius::ATTR_TUNNEL_MEDIUM_TYPE
                                        | crate::radius::ATTR_TUNNEL_PRIVATE_GROUP_ID));
                                    resp.add(crate::radius::ATTR_TUNNEL_TYPE, TUNNEL_TYPE_VLAN.to_be_bytes().to_vec());
                                    resp.add(crate::radius::ATTR_TUNNEL_MEDIUM_TYPE, TUNNEL_MEDIUM_TYPE_IEEE_802.to_be_bytes().to_vec());
                                    resp.add(crate::radius::ATTR_TUNNEL_PRIVATE_GROUP_ID, vid.to_string().into_bytes());
                                }
                            }
                            let recheck_now = crate::now_ms();
                            if invalidate_stale_sessions(
                                &proxy.store,
                                Some(&client),
                                Some(mac),
                                gen_before,
                                recheck_now,
                            ) {
                                return None;
                            }
                        }
                    }
                }
                if resp.code == ACCESS_REJECT {
                    if let Some(client) = packet.get_string(ATTR_CALLING_STATION_ID) {
                        crate::users::bump_counter(&proxy.store, &client, "auth_failures");
                    }
                    if let Some(mac) = calling_mac {
                        let called = packet
                            .get_string(crate::radius::ATTR_CALLED_STATION_ID)
                            .or_else(|| resp.get_string(crate::radius::ATTR_CALLED_STATION_ID))
                            .unwrap_or_default();
                        let policy = crate::fleet::dynamic_vlan_policy_for_bss(
                            &proxy.store,
                            crate::radius::bssid_from_called_station(&called),
                            crate::radius::ssid_from_called_station(&called).as_deref(),
                            crate::now_ms(),
                        );
                        let client = crate::splitmac::mac_str(&mac);
                        crate::users::clear_client_role(&proxy.store, &client);
                        crate::users::apply_radius_vlan(
                            &proxy.store,
                            &client,
                            policy.as_ref(),
                            None,
                            crate::now_ms(),
                        );
                    }
                }
                match resp.code {
                    ACCESS_ACCEPT => crate::metrics::radius_access_accept(),
                    ACCESS_REJECT => crate::metrics::radius_access_reject(),
                    ACCESS_CHALLENGE => crate::metrics::radius_access_challenge(),
                    _ => {}
                }
                if resp.message_authenticator_attr().is_some() {
                    crate::radius::set_message_authenticator(&mut resp, Some(&req_auth), &proxy.ap_secret);
                }
                sign_response_authenticator(&mut resp, &req_auth, &proxy.ap_secret);
                return Some(resp.encode());
            }
            None
        }
        // RADIUS Accounting-Request/Response (RFC 2866 §2/§3/§4.1/§4.2):
        // verify request authenticator, re-sign for upstream, verify reply.
        ACCOUNTING_REQUEST => {
            crate::metrics::radius_accounting_request();
            if !verify_request_authenticator(&packet, &proxy.ap_secret) {
                crate::metrics::radius_bad_auth();
                eprintln!("radius: bad accounting request authenticator");
                return None;
            }
            let req_auth = packet.authenticator;
            let mut upstream_pkt = packet.clone();
            reencrypt_user_password(&packet, &mut upstream_pkt, &proxy.ap_secret, &proxy.upstream_secret, &req_auth);
            // RFC 3579 §3.3: EAP-Message and Message-Authenticator MUST NOT
            // appear in an Accounting-Request. Removing them avoids the
            // circular Request-Authenticator/MA dependency and keeps the
            // forwarded Request Authenticator valid for upstream.
            upstream_pkt.remove(crate::radius::ATTR_EAP_MESSAGE);
            upstream_pkt.remove(crate::radius::ATTR_MESSAGE_AUTHENTICATOR);
            sign_request_authenticator(&mut upstream_pkt, &proxy.upstream_secret);
            let upstream_auth = upstream_pkt.authenticator;
            let upstream_resp = upstream_exchange(proxy, proxy.acct_upstream, &upstream_pkt.encode(), client).await.ok()?;
            let mut resp = Packet::parse(&upstream_resp).ok()?;
            if resp.code != ACCOUNTING_RESPONSE || resp.id != packet.id {
                return None;
            }
            if !verify_response_authenticator(&resp, &upstream_auth, &proxy.upstream_secret) {
                return None;
            }
            if resp.message_authenticator_attr().is_some()
                && !verify_message_authenticator(&resp, Some(&upstream_auth), &proxy.upstream_secret)
            {
                return None;
            }
            // Record presence only after the upstream accepted the accounting
            // request (RFC 2866 §3/§4.1), not when delivery failed.
            let _ = crate::radius::accounting_presence(&packet, &proxy.store);
            if resp.message_authenticator_attr().is_some() {
                crate::radius::set_message_authenticator(&mut resp, Some(&req_auth), &proxy.ap_secret);
            }
            sign_response_authenticator(&mut resp, &req_auth, &proxy.ap_secret);
            Some(resp.encode())
        }
        _ => None,
    }
}

/// Run the UDP RADIUS proxy listener (RFC 2865 §2.4/§2.5 retransmission
/// semantics handled by the NAS; each datagram is processed independently).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn run_udp_proxy(
    listen: SocketAddr,
    proxy: RadiusProxy,
) -> std::io::Result<()> {
    let sock = Arc::new(UdpSocket::bind(listen).await?);
    let mut buf = vec![0u8; RADIUS_MAX_PACKET_LEN];
    loop {
        let (n, src) = sock.recv_from(&mut buf).await?;
        let data = buf[..n].to_vec();
        let proxy = proxy.clone();
        let sock = sock.clone();
        tokio::spawn(async move {
            if let Some(resp) =
                handle_packet_from(&proxy, &data, UpstreamClient::Udp(src)).await
            {
                let _ = sock.send_to(&resp, src).await;
            }
        });
    }
}

/// Handle one `RadSec` TCP/TLS connection (RFC 6614 §2.1/§2.3/§2.5): RADIUS
/// packets are framed on the TLS stream by the 4-byte code/id/length header,
/// with the full packet read before dispatch.
const RADSEC_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

async fn handle_radsec_conn(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    proxy: RadiusProxy,
) {
    handle_radsec_conn_with_idle(stream, acceptor, proxy, RADSEC_IDLE_TIMEOUT).await;
}

async fn handle_radsec_conn_with_idle(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    proxy: RadiusProxy,
    idle: Duration,
) {
    static NEXT_RADSEC_CONN: AtomicU64 = AtomicU64::new(1);
    let conn_id = NEXT_RADSEC_CONN.fetch_add(1, Ordering::Relaxed);
    let Ok(mut tls) = acceptor.accept(stream).await else {
        return;
    };
    loop {
        let mut hdr = [0u8; RADIUS_FIXED_HEADER_LEN];
        if !matches!(tokio::time::timeout(idle, tls.read_exact(&mut hdr)).await, Ok(Ok(_))) {
            return;
        }
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        if !(RADIUS_HEADER_LEN..=RADIUS_MAX_PACKET_LEN).contains(&len) {
            return;
        }
        let mut pkt = vec![0u8; len];
        pkt[..RADIUS_FIXED_HEADER_LEN].copy_from_slice(&hdr);
        if !matches!(
            tokio::time::timeout(idle, tls.read_exact(&mut pkt[RADIUS_FIXED_HEADER_LEN..])).await,
            Ok(Ok(_))
        ) {
            return;
        }
        let Some(resp) =
            handle_packet_from(&proxy, &pkt, UpstreamClient::RadSec(conn_id)).await
        else {
            continue;
        };
        if tls.write_all(&resp).await.is_err() {
            return;
        }
    }
}

/// Run the `RadSec` TLS listener (RFC 6614 §2.1/§2.2/§2.3: TLS on the RADIUS
/// TCP port, certificate-verified peers, packet framing per §2.5).
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn run_radsec_proxy(
    listen: SocketAddr,
    acceptor: TlsAcceptor,
    proxy: RadiusProxy,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    loop {
        let (stream, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let proxy = proxy.clone();
        tokio::spawn(async move {
            handle_radsec_conn(stream, acceptor, proxy).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::radius::{
        derive_pmkid, set_message_authenticator, ATTR_CALLED_STATION_ID,
        ATTR_CALLING_STATION_ID, ATTR_EAP_MESSAGE, ATTR_USER_NAME,
    };
    use serde_json::json;
    use tokio::net::UdpSocket;

    fn metric_value(store: &StateStore, name: &str) -> u64 {
        crate::metrics::prometheus(store)
            .lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.rsplit(' ').next())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }

    fn make_request(id: u8, secret: &[u8]) -> Packet {
        let mut p = Packet {
            code: ACCESS_REQUEST,
            id,
            authenticator: [0x42; 16],
            attrs: Vec::new(),
        };
        p.add(ATTR_USER_NAME, b"alice".to_vec());
        p.add(ATTR_CALLING_STATION_ID, b"aa:bb:cc:dd:ee:ff".to_vec());
        p.add(ATTR_CALLED_STATION_ID, b"6e:63:f8:51:d9:51:wavetail-lab".to_vec());
        p.add(ATTR_EAP_MESSAGE, vec![2, 1, 0, 5, 1]);
        set_message_authenticator(&mut p, None, secret);
        p
    }

    async fn mock_upstream(
        accept: bool,
        upstream_secret: &'static [u8],
        recv: Vec<u8>,
        send: Vec<u8>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, src) = sock.recv_from(&mut buf).await.unwrap();
            let req = Packet::parse(&buf[..n]).unwrap();
            if req.code == ACCOUNTING_REQUEST {
                assert!(verify_request_authenticator(&req, upstream_secret));
                let mut resp = Packet {
                    code: ACCOUNTING_RESPONSE,
                    id: req.id,
                    authenticator: [0; 16],
                    attrs: Vec::new(),
                };
                sign_response_authenticator(&mut resp, &req.authenticator, upstream_secret);
                sock.send_to(&resp.encode(), src).await.unwrap();
                return;
            }
            assert!(verify_message_authenticator(&req, None, upstream_secret));
            let mut resp = Packet {
                code: if accept { ACCESS_ACCEPT } else { ACCESS_CHALLENGE },
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            resp.add(24, b"opaque-state".to_vec());
            resp.add(33, b"proxy-state".to_vec());
            if accept {
                resp.add(ATTR_EAP_MESSAGE, vec![3, 1, 0, 4]);
                replace_mppe_keys(&mut resp, upstream_secret, &req.authenticator, &recv, &send).unwrap();
            } else {
                resp.add(ATTR_EAP_MESSAGE, vec![1, 1, 0, 6, 1, 2]);
            }
            set_message_authenticator(&mut resp, Some(&req.authenticator), upstream_secret);
            sign_response_authenticator(&mut resp, &req.authenticator, upstream_secret);
            sock.send_to(&resp.encode(), src).await.unwrap();
        });
        (addr, handle)
    }

    fn proxy(upstream: SocketAddr, acct_upstream: SocketAddr, store: Arc<StateStore>) -> RadiusProxy {
        RadiusProxy {
            upstream,
            acct_upstream,
            ap_secret: Arc::new(b"ap-secret".to_vec()),
            upstream_secret: Arc::new(b"upstream-secret".to_vec()),
            store,
            timeout: Duration::from_secs(2),
            pool: Arc::default(),
        }
    }

    #[tokio::test]
    async fn blacklisted_or_kicked_access_request_is_dropped() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        // Pre-check: a blacklisted client must not reach upstream at all.
        let store = Arc::new(StateStore::new("test-blacklist"));
        let mac = "aa:bb:cc:dd:ee:ff";
        crate::users::blacklist_client(&store, mac, None, "test", crate::now_ms()).unwrap();
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let p = proxy(dead, dead, store.clone());
        let req = make_request(9, b"ap-secret");
        assert!(handle_packet(&p, &req.encode()).await.is_none());

        // In-flight: an Access-Accept arriving after kick/reauth must be
        // discarded and must not restore a PMK.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, src) = sock.recv_from(&mut buf).await.unwrap();
            let req = Packet::parse(&buf[..n]).unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut resp = Packet {
                code: ACCESS_ACCEPT,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            resp.add(ATTR_EAP_MESSAGE, vec![3, 1, 0, 4]);
            set_message_authenticator(&mut resp, Some(&req.authenticator), b"upstream-secret");
            sign_response_authenticator(&mut resp, &req.authenticator, b"upstream-secret");
            sock.send_to(&resp.encode(), src).await.unwrap();
        });
        let store = Arc::new(StateStore::new("test-inflight"));
        let p = proxy(addr, addr, store.clone());
        let req = make_request(10, b"ap-secret");
        let data = req.encode();
        let p2 = p.clone();
        let h = tokio::spawn(async move { handle_packet(&p2, &data).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        crate::users::kick_client(&store, mac, "test", crate::now_ms()).unwrap();
        assert!(h.await.unwrap().is_none(), "stale accept must be dropped");
        upstream.await.unwrap();
        assert!(store
            .get(&crate::StateKey::Pmk { client: mac.into(), pmkid: String::new() }, crate::now_ms())
            .is_none(), "dropped accept must not store a PMK");
    }

    #[tokio::test]
    async fn access_accept_reencrypts_mppe_keys_and_captures_pmk() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let recv = vec![0x11; 32];
        let send = vec![0x22; 32];
        let (upstream, task) = mock_upstream(true, b"upstream-secret", recv.clone(), send.clone()).await;
        let store = Arc::new(StateStore::new("test"));
        let p = proxy(upstream, upstream, store.clone());
        let req_before = metric_value(&store, "wavetail_radius_access_requests_total");
        let acc_before = metric_value(&store, "wavetail_radius_access_accepts_total");
        let req = make_request(7, b"ap-secret");
        let resp_bytes = handle_packet(&p, &req.encode()).await.expect("response");
        assert!(store.get(
            &crate::StateKey::UserField {
                client: "aa:bb:cc:dd:ee:ff".into(), field: "eap_start_at".into(),
            },
            crate::now_ms(),
        ).is_some(), "EAP Access-Request must record EAP start");
        assert!(store.get(
            &crate::StateKey::UserField {
                client: "aa:bb:cc:dd:ee:ff".into(), field: "eap_auth_at".into(),
            },
            crate::now_ms(),
        ).is_some(), "Access-Accept must record EAP completion");
        assert!(metric_value(&store, "wavetail_radius_access_requests_total") > req_before);
        assert!(metric_value(&store, "wavetail_radius_access_accepts_total") > acc_before);
        task.await.unwrap();
        let resp = Packet::parse(&resp_bytes).unwrap();
        assert_eq!(resp.code, ACCESS_ACCEPT);
        assert!(verify_response_authenticator(&resp, &req.authenticator, b"ap-secret"));
        assert!(verify_message_authenticator(&resp, Some(&req.authenticator), b"ap-secret"));
        assert_eq!(resp.get(24), Some(b"opaque-state".as_slice()));
        assert_eq!(resp.get(33), Some(b"proxy-state".as_slice()));
        let (r, s) = extract_msk(&resp, b"ap-secret", &req.authenticator).unwrap().unwrap();
        assert_eq!(r, recv);
        assert_eq!(s, send);
        let mut msk = recv.clone();
        msk.extend_from_slice(&send);
        let pmk = recv.clone();
        let key = crate::StateKey::Pmk { client: "aa:bb:cc:dd:ee:ff".into(), pmkid: "wavetail-lab".into() };
        let stored = store.get(&key, crate::now_ms()).expect("pmk stored");
        let expected_msk: String = crate::dp_protocol::hex_encode(&msk);
        assert_eq!(stored["pmk"], json!(hex_pmk(&pmk)));
        assert_eq!(stored["msk"], json!(expected_msk));
        // The derived PMKID is included in the value for the AP's benefit
        let expected_pmkid = derive_pmkid(&pmk, &[0x6e, 0x63, 0xf8, 0x51, 0xd9, 0x51], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        let expected_hex: String = crate::dp_protocol::hex_encode(&expected_pmkid);
        assert_eq!(stored["pmkid"], json!(expected_hex));
    }

    fn hex_pmk(pmk: &[u8]) -> String {
        crate::dp_protocol::hex_encode(pmk)
    }

    fn seed_dynamic_vlan_profile(store: &StateStore, dynamic: bool, allowed: &[u16]) {
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "profile:w5v102".into() },
            json!({
                "ifaces": "wavetail_5g_102",
                "ifname": "w5v102",
                "vlan": 102,
                "dynamic_vlan": dynamic,
                "dynamic_vlans": allowed,
                "ssid": "wavetail-lab",
                "encryption": "wpa2-enterprise",
            }),
            None,
        );
        store.set_local(
            crate::StateKey::UserField { client: "ap:ap1".into(), field: "bss_map".into() },
            json!({"w5v102": "6e:63:f8:51:d9:51"}),
            None,
        );
    }

    async fn accept_with_tunnel_case(
        store: Arc<StateStore>,
        group: Option<&[u8]>,
    ) -> (Packet, [u8; 16]) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let group = group.map(<[u8]>::to_vec);
        let upstream = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, src) = sock.recv_from(&mut buf).await.unwrap();
            let req = Packet::parse(&buf[..n]).unwrap();
            let mut resp = Packet {
                code: ACCESS_ACCEPT,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            resp.add(ATTR_EAP_MESSAGE, vec![3, 1, 0, 4]);
            if let Some(g) = group {
                resp.add(crate::radius::ATTR_TUNNEL_TYPE, TUNNEL_TYPE_VLAN.to_be_bytes().to_vec());
                resp.add(crate::radius::ATTR_TUNNEL_MEDIUM_TYPE, TUNNEL_MEDIUM_TYPE_IEEE_802.to_be_bytes().to_vec());
                resp.add(crate::radius::ATTR_TUNNEL_PRIVATE_GROUP_ID, g);
            }
            replace_mppe_keys(&mut resp, b"upstream-secret", &req.authenticator, &[0x11; 32], &[0x22; 32]).unwrap();
            set_message_authenticator(&mut resp, Some(&req.authenticator), b"upstream-secret");
            sign_response_authenticator(&mut resp, &req.authenticator, b"upstream-secret");
            sock.send_to(&resp.encode(), src).await.unwrap();
        });
        let p = proxy(addr, addr, store);
        let req = make_request(21, b"ap-secret");
        let req_auth = req.authenticator;
        let bytes = handle_packet(&p, &req.encode()).await.expect("response");
        upstream.await.unwrap();
        (Packet::parse(&bytes).unwrap(), req_auth)
    }

    #[tokio::test]
    async fn access_accept_dynamic_vlan_validates_allowlist_and_records_state() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let mac = "aa:bb:cc:dd:ee:ff";
        // Valid declared allowlist VLAN is accepted and recorded.
        let store = Arc::new(StateStore::new("dvlan-ok"));
        seed_dynamic_vlan_profile(&store, true, &[100, 102]);
        let (resp, req_auth) = accept_with_tunnel_case(store.clone(), Some(b"100")).await;
        assert_eq!(resp.code, ACCESS_ACCEPT);
        assert!(verify_response_authenticator(&resp, &req_auth, b"ap-secret"));
        assert_eq!(
            crate::users::radius_vlan_for(&store, mac, crate::now_ms()),
            Some(100)
        );
        assert_eq!(
            store.get(
                &crate::StateKey::UserField { client: mac.into(), field: "vlan".into() },
                crate::now_ms(),
            ),
            Some(json!(100))
        );

        // Undeclared VLAN, malformed id, out-of-range id, and VLAN sent to a
        // non-dynamic profile all fail closed as Access-Reject with no PMK.
        for (dynamic, allowed, group) in [
            (true, &[100u16, 102][..], b"101".as_slice()),
            (true, &[100u16, 102][..], b"abc".as_slice()),
            (true, &[100u16, 102][..], b"4095".as_slice()),
            (true, &[100u16, 102][..], b"0".as_slice()),
            (false, &[100u16, 102][..], b"100".as_slice()),
        ] {
            let store = Arc::new(StateStore::new("dvlan-reject"));
            seed_dynamic_vlan_profile(&store, dynamic, allowed);
            let (resp, req_auth) = accept_with_tunnel_case(store.clone(), Some(group)).await;
            assert_eq!(resp.code, ACCESS_REJECT, "group {:?}", String::from_utf8_lossy(group));
            assert!(verify_response_authenticator(&resp, &req_auth, b"ap-secret"));
            assert!(verify_message_authenticator(&resp, Some(&req_auth), b"ap-secret"));
            assert!(resp.get(ATTR_EAP_MESSAGE).is_some(), "reject carries EAP-Failure");
            assert_eq!(crate::users::radius_vlan_for(&store, mac, crate::now_ms()), None);
            assert!(store
                .get(
                    &crate::StateKey::Pmk { client: mac.into(), pmkid: "wavetail-lab".into() },
                    crate::now_ms(),
                )
                .is_none());
        }

        // Missing policy with tunnel attributes also fails closed.
        let store = Arc::new(StateStore::new("dvlan-nopolicy"));
        let (resp, _) = accept_with_tunnel_case(store, Some(b"100")).await;
        assert_eq!(resp.code, ACCESS_REJECT);

        // No tunnel attributes falls back to the static VLAN and clears a
        // stale dynamic override.
        let store = Arc::new(StateStore::new("dvlan-fallback"));
        seed_dynamic_vlan_profile(&store, true, &[100, 102]);
        crate::users::apply_radius_vlan(&store, mac, None, Some(100), crate::now_ms());
        let (resp, _) = accept_with_tunnel_case(store.clone(), None).await;
        assert_eq!(resp.code, ACCESS_ACCEPT);
        assert_eq!(crate::users::radius_vlan_for(&store, mac, crate::now_ms()), None);
        assert_eq!(
            store.get(
                &crate::StateKey::UserField { client: mac.into(), field: "vlan".into() },
                crate::now_ms(),
            ),
            Some(json!(102))
        );
    }

    async fn accept_with_role_case(
        store: Arc<StateStore>,
        group: Option<&[u8]>,
        filter_id: Option<&[u8]>,
    ) -> (Packet, [u8; 16]) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let group = group.map(<[u8]>::to_vec);
        let filter_id = filter_id.map(<[u8]>::to_vec);
        let upstream = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, src) = sock.recv_from(&mut buf).await.unwrap();
            let req = Packet::parse(&buf[..n]).unwrap();
            let mut resp = Packet { code: ACCESS_ACCEPT, id: req.id, authenticator: [0; 16], attrs: Vec::new() };
            resp.add(ATTR_EAP_MESSAGE, vec![3, 1, 0, 4]);
            if let Some(g) = group {
                resp.add(crate::radius::ATTR_TUNNEL_TYPE, TUNNEL_TYPE_VLAN.to_be_bytes().to_vec());
                resp.add(crate::radius::ATTR_TUNNEL_MEDIUM_TYPE, TUNNEL_MEDIUM_TYPE_IEEE_802.to_be_bytes().to_vec());
                resp.add(crate::radius::ATTR_TUNNEL_PRIVATE_GROUP_ID, g);
            }
            if let Some(f) = filter_id {
                resp.add(crate::radius::ATTR_FILTER_ID, f);
            }
            replace_mppe_keys(&mut resp, b"upstream-secret", &req.authenticator, &[0x11; 32], &[0x22; 32]).unwrap();
            set_message_authenticator(&mut resp, Some(&req.authenticator), b"upstream-secret");
            sign_response_authenticator(&mut resp, &req.authenticator, b"upstream-secret");
            sock.send_to(&resp.encode(), src).await.unwrap();
        });
        let p = proxy(addr, addr, store);
        let req = make_request(22, b"ap-secret");
        let req_auth = req.authenticator;
        let bytes = handle_packet(&p, &req.encode()).await.expect("response");
        upstream.await.unwrap();
        (Packet::parse(&bytes).unwrap(), req_auth)
    }

    #[tokio::test]
    async fn access_accept_role_filter_id_sets_role_and_overrides_vlan() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let mac = "aa:bb:cc:dd:ee:ff";
        let store = Arc::new(StateStore::new("role-accept"));
        seed_dynamic_vlan_profile(&store, true, &[100, 102, 105]);
        let role = crate::fleet::ClientRoleConfig {
            base_acl: "outbound-only".into(),
            vlan: Some(105),
            rules: vec![],
        };
        store.set_local(
            crate::StateKey::UserField { client: "client-role:managed".into(), field: "config".into() },
            serde_json::to_value(&role).unwrap(),
            None,
        );
        let (resp, req_auth) = accept_with_role_case(store.clone(), None, Some(b"managed")).await;
        assert_eq!(resp.code, ACCESS_ACCEPT);
        assert!(verify_response_authenticator(&resp, &req_auth, b"ap-secret"));
        assert_eq!(crate::radius::parse_tunnel_vlan(&resp).unwrap(), Some(105));
        assert_eq!(crate::users::client_role_for(&store, mac, crate::now_ms()).as_deref(), Some("managed"));
        assert_eq!(crate::users::radius_vlan_for(&store, mac, crate::now_ms()), Some(105));

        // Unknown role fails closed.
        let store2 = Arc::new(StateStore::new("role-unknown"));
        seed_dynamic_vlan_profile(&store2, true, &[100, 102, 105]);
        let (resp2, _) = accept_with_role_case(store2.clone(), None, Some(b"nope")).await;
        assert_eq!(resp2.code, ACCESS_REJECT);
        assert_eq!(crate::users::client_role_for(&store2, mac, crate::now_ms()), None);

        // Role VLAN not in profile allowlist fails closed.
        let store3 = Arc::new(StateStore::new("role-vlan-bad"));
        seed_dynamic_vlan_profile(&store3, true, &[100, 102]);
        store3.set_local(
            crate::StateKey::UserField { client: "client-role:managed".into(), field: "config".into() },
            serde_json::to_value(&role).unwrap(),
            None,
        );
        let (resp3, _) = accept_with_role_case(store3.clone(), None, Some(b"managed")).await;
        assert_eq!(resp3.code, ACCESS_REJECT);
    }

    #[tokio::test]
    async fn access_challenge_preserves_eap_state() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let (upstream, task) = mock_upstream(false, b"upstream-secret", vec![], vec![]).await;
        let store = Arc::new(StateStore::new("test"));
        let p = proxy(upstream, upstream, store);
        let req = make_request(8, b"ap-secret");
        let resp_bytes = handle_packet(&p, &req.encode()).await.expect("challenge");
        task.await.unwrap();
        let resp = Packet::parse(&resp_bytes).unwrap();
        assert_eq!(resp.code, ACCESS_CHALLENGE);
        assert_eq!(resp.get(ATTR_EAP_MESSAGE), Some([1, 1, 0, 6, 1, 2].as_slice()));
        assert_eq!(resp.get(24), Some(b"opaque-state".as_slice()));
        assert!(verify_response_authenticator(&resp, &req.authenticator, b"ap-secret"));
    }

    #[tokio::test]
    async fn bad_request_message_authenticator_is_dropped() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let store = Arc::new(StateStore::new("test"));
        let p = proxy(addr, addr, store);
        let mut req = make_request(9, b"ap-secret");
        req.attrs.last_mut().unwrap().value[0] ^= 0xff;
        assert!(handle_packet(&p, &req.encode()).await.is_none());
    }

    #[tokio::test]
    async fn accounting_request_is_forwarded_and_resigned() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let (upstream, task) = mock_upstream(true, b"upstream-secret", vec![], vec![]).await;
        let store = Arc::new(StateStore::new("test"));
        let p = proxy(upstream, upstream, store.clone());
        let acct_before = metric_value(&store, "wavetail_radius_accounting_requests_total");
        let mut req = Packet {
            code: ACCOUNTING_REQUEST,
            id: 10,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        req.add(ATTR_USER_NAME, b"alice".to_vec());
        crate::radius::sign_request_authenticator(&mut req, b"ap-secret");
        let resp_bytes = handle_packet(&p, &req.encode()).await.expect("acct response");
        assert!(metric_value(&store, "wavetail_radius_accounting_requests_total") > acct_before);
        task.await.unwrap();
        let resp = Packet::parse(&resp_bytes).unwrap();
        assert_eq!(resp.code, ACCOUNTING_RESPONSE);
        assert!(verify_response_authenticator(&resp, &req.authenticator, b"ap-secret"));
    }

    #[tokio::test]
    async fn accounting_forward_strips_eap_and_ma_and_signs_request() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let seen_srv = seen.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, src) = sock.recv_from(&mut buf).await.unwrap();
            let req = Packet::parse(&buf[..n]).unwrap();
            assert_eq!(req.code, ACCOUNTING_REQUEST);
            assert!(verify_request_authenticator(&req, b"upstream-secret"));
            assert!(req.get(crate::radius::ATTR_EAP_MESSAGE).is_none());
            assert!(req.get(crate::radius::ATTR_MESSAGE_AUTHENTICATOR).is_none());
            seen_srv.lock().unwrap().push(buf[..n].to_vec());
            let mut resp = Packet {
                code: ACCOUNTING_RESPONSE,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            sign_response_authenticator(&mut resp, &req.authenticator, b"upstream-secret");
            sock.send_to(&resp.encode(), src).await.unwrap();
        });
        let store = Arc::new(StateStore::new("acct-strip-ma"));
        let p = proxy(addr, addr, store);
        let mut req = Packet {
            code: ACCOUNTING_REQUEST,
            id: 14,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        req.add(ATTR_USER_NAME, b"alice".to_vec());
        req.add(crate::radius::ATTR_EAP_MESSAGE, vec![2, 1, 0, 4]);
        req.add(crate::radius::ATTR_MESSAGE_AUTHENTICATOR, vec![0u8; 16]);
        sign_request_authenticator(&mut req, b"ap-secret");
        let resp_bytes = handle_packet(&p, &req.encode()).await.expect("acct response");
        task.await.unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1);
        let resp = Packet::parse(&resp_bytes).unwrap();
        assert_eq!(resp.code, ACCOUNTING_RESPONSE);
        assert!(verify_response_authenticator(&resp, &req.authenticator, b"ap-secret"));
    }

    #[tokio::test]
    async fn upstream_retransmissions_keep_same_source_port() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<(SocketAddr, Vec<u8>)>::new()));
        let seen_srv = seen.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            for _ in 0..2 {
                let (n, src) = sock.recv_from(&mut buf).await.unwrap();
                let req = Packet::parse(&buf[..n]).unwrap();
                seen_srv.lock().unwrap().push((src, buf[..n].to_vec()));
                let mut resp = Packet {
                    code: ACCESS_CHALLENGE,
                    id: req.id,
                    authenticator: [0; 16],
                    attrs: Vec::new(),
                };
                resp.add(ATTR_EAP_MESSAGE, vec![1, 1, 0, 6, 1, 2]);
                set_message_authenticator(&mut resp, Some(&req.authenticator), b"upstream-secret");
                sign_response_authenticator(&mut resp, &req.authenticator, b"upstream-secret");
                sock.send_to(&resp.encode(), src).await.unwrap();
            }
        });
        let store = Arc::new(StateStore::new("radius-src-port"));
        let p = proxy(addr, addr, store);
        let req = make_request(21, b"ap-secret");
        let data = req.encode();
        assert!(handle_packet(&p, &data).await.is_some());
        assert!(handle_packet(&p, &data).await.is_some());
        task.await.unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].0, seen[1].0, "same upstream source port for retransmission");
        assert_eq!(seen[0].1, seen[1].1, "identical upstream request bytes");
    }

    #[tokio::test]
    async fn upstream_retransmits_once_on_timeout_with_same_request() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n1, src1) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .expect("first request")
                .unwrap();
            let first = buf[..n1].to_vec();
            // Do not answer the first transmission; wait for the retry.
            let (n2, src2) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .expect("retransmitted request")
                .unwrap();
            let second = buf[..n2].to_vec();
            assert_eq!(src1, src2, "retry must reuse the upstream source port");
            assert_eq!(first, second, "retry must be byte-identical");
            let req = Packet::parse(&second).unwrap();
            let mut resp = Packet {
                code: ACCESS_CHALLENGE,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            resp.add(ATTR_EAP_MESSAGE, vec![1, 1, 0, 6, 1, 2]);
            set_message_authenticator(&mut resp, Some(&req.authenticator), b"upstream-secret");
            sign_response_authenticator(&mut resp, &req.authenticator, b"upstream-secret");
            sock.send_to(&resp.encode(), src2).await.unwrap();
        });
        let store = Arc::new(StateStore::new("radius-retry"));
        let mut p = proxy(addr, addr, store);
        p.timeout = Duration::from_millis(600);
        let req = make_request(22, b"ap-secret");
        let resp = tokio::time::timeout(
            Duration::from_secs(2),
            handle_packet(&p, &req.encode()),
        )
        .await
        .expect("proxy timeout")
        .expect("response");
        assert_eq!(Packet::parse(&resp).unwrap().code, ACCESS_CHALLENGE);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn accounting_failed_upstream_does_not_record_presence() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let store = Arc::new(StateStore::new("acct-no-presence"));
        let p = proxy(dead, dead, store.clone());
        let mut req = Packet {
            code: ACCOUNTING_REQUEST,
            id: 16,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        req.add(ATTR_USER_NAME, b"alice".to_vec());
        req.add(ATTR_CALLING_STATION_ID, b"aa:bb:cc:dd:ee:ff".to_vec());
        req.add(crate::radius::ATTR_ACCT_SESSION_ID, b"sess-16".to_vec());
        req.add(crate::radius::ATTR_ACCT_STATUS_TYPE, 1u32.to_be_bytes().to_vec());
        crate::radius::sign_request_authenticator(&mut req, b"ap-secret");
        assert!(handle_packet(&p, &req.encode()).await.is_none());
        assert!(store.get(
            &crate::StateKey::UserField {
                client: "aa:bb:cc:dd:ee:ff".into(),
                field: "radius_session".into(),
            },
            crate::now_ms(),
        ).is_none(), "failed upstream delivery must not record presence");
    }

    #[tokio::test]
    async fn malformed_eap_access_request_is_dropped() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let store = Arc::new(StateStore::new("test-bad-eap"));
        let p = proxy(dead, dead, store);
        let mut req = make_request(15, b"ap-secret");
        req.attrs.retain(|a| a.typ != crate::radius::ATTR_EAP_MESSAGE);
        req.add(crate::radius::ATTR_EAP_MESSAGE, vec![2, 1, 0, 99, 1]);
        set_message_authenticator(&mut req, None, b"ap-secret");
        assert!(handle_packet(&p, &req.encode()).await.is_none());
    }

    #[tokio::test]
    async fn eap_request_without_message_authenticator_is_dropped() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let store = Arc::new(StateStore::new("test-missing-ma"));
        let p = proxy(dead, dead, store);
        let mut req = make_request(11, b"ap-secret");
        req.attrs.retain(|a| a.typ != crate::radius::ATTR_MESSAGE_AUTHENTICATOR);
        assert!(handle_packet(&p, &req.encode()).await.is_none());
    }

    #[tokio::test]
    async fn accounting_bad_authenticator_is_dropped() {
        let _eap_lock = crate::eap_relay::test_lock().await;
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let store = Arc::new(StateStore::new("test-acct-bad-auth"));
        let p = proxy(dead, dead, store);
        let mut req = Packet {
            code: ACCOUNTING_REQUEST,
            id: 12,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        req.add(ATTR_USER_NAME, b"alice".to_vec());
        crate::radius::sign_request_authenticator(&mut req, b"wrong-secret");
        assert!(handle_packet(&p, &req.encode()).await.is_none());
    }
}

#[cfg(test)]
mod radsec_tests {
    use super::*;
    use crate::radius::{
        set_message_authenticator, sign_response_authenticator,
        Packet, ACCESS_ACCEPT, ACCESS_REQUEST, ATTR_USER_NAME,
    };
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn gen_certs(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let dir = dir.join("pki");
        std::fs::create_dir_all(&dir).unwrap();
        let ca_key = dir.join("ca.key");
        let ca_crt = dir.join("ca.crt");
        let srv_key = dir.join("srv.key");
        let srv_csr = dir.join("srv.csr");
        let srv_crt = dir.join("srv.crt");
        let ext = dir.join("ext.cnf");
        std::fs::write(&ext, "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();
        let s = |p: &std::path::Path| p.to_string_lossy().to_string();
        for cmd in [
            format!("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out {}", s(&ca_key)),
            format!("openssl req -x509 -new -key {} -subj /CN=test-ca -days 30 -out {} -addext basicConstraints=critical,CA:TRUE", s(&ca_key), s(&ca_crt)),
            format!("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out {}", s(&srv_key)),
            format!("openssl req -new -key {} -subj /CN=localhost -out {}", s(&srv_key), s(&srv_csr)),
            format!("openssl x509 -req -in {} -CA {} -CAkey {} -set_serial 0x99 -days 30 -sha256 -extfile {} -out {}", s(&srv_csr), s(&ca_crt), s(&ca_key), s(&ext), s(&srv_crt)),
        ] {
            let mut it = cmd.split_whitespace();
            let prog = it.next().unwrap();
            let mut c = std::process::Command::new(prog);
            for a in it { c.arg(a); }
            assert!(c.status().unwrap().success(), "{cmd}");
        }
        (ca_crt, srv_crt, srv_key)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn radsec_roundtrip_via_handle_packet() {
        let tmp = std::env::temp_dir().join(format!("radsec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let (ca, cert, key) = gen_certs(&tmp);

        // Mock upstream
        let mock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock.local_addr().unwrap();
        let upstream_secret = Arc::new(b"upstream".to_vec());
        let recv = vec![0x11u8; 32];
        let send = vec![0x22u8; 32];
        let us = upstream_secret.clone();
        let r = recv.clone();
        let snd = send.clone();
        let mock_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, src) = mock.recv_from(&mut buf).await.unwrap();
            let req = Packet::parse(&buf[..n]).unwrap();
            let mut resp = Packet {
                code: ACCESS_ACCEPT,
                id: req.id,
                authenticator: [0; 16],
                attrs: Vec::new(),
            };
            resp.add(ATTR_USER_NAME, b"alice".to_vec());
            crate::radius::replace_mppe_keys(&mut resp, &us, &req.authenticator, &r, &snd).unwrap();
            set_message_authenticator(&mut resp, Some(&req.authenticator), &us);
            sign_response_authenticator(&mut resp, &req.authenticator, &us);
            mock.send_to(&resp.encode(), src).await.unwrap();
        });

        let store = Arc::new(StateStore::new("radsec-test"));
        let proxy = RadiusProxy {
            upstream: mock_addr,
            acct_upstream: mock_addr,
            ap_secret: Arc::new(b"ap".to_vec()),
            upstream_secret,
            store,
            timeout: Duration::from_secs(2),
            pool: Arc::default(),
        };

        let acceptor = TlsAcceptor::from(crate::transport::server_config(&cert, &key, &ca).unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let radsec_addr = listener.local_addr().unwrap();
        let acceptor2 = acceptor.clone();
        let proxy2 = proxy.clone();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_radsec_conn(stream, acceptor2, proxy2).await;
        });

        // Client: connect via TLS, send Access-Request, read response
        let connector = TlsConnector::from(crate::transport::client_config(&cert, &key, &ca).unwrap());
        let tcp = TcpStream::connect(radsec_addr).await.unwrap();
        let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
        let mut tls = connector.connect(server_name, tcp).await.unwrap();

        let mut req = Packet {
            code: ACCESS_REQUEST,
            id: 42,
            authenticator: [0x42; 16],
            attrs: Vec::new(),
        };
        req.add(ATTR_USER_NAME, b"alice".to_vec());
        crate::radius::set_message_authenticator(&mut req, None, b"ap");
        let encoded = req.encode();
        tls.write_all(&encoded).await.unwrap();
        tls.flush().await.unwrap();

        let mut hdr = [0u8; 4];
        tls.read_exact(&mut hdr).await.unwrap();
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        let mut pkt = vec![0u8; len];
        pkt[..4].copy_from_slice(&hdr);
        if len > 4 {
            tls.read_exact(&mut pkt[4..]).await.unwrap();
        }

        let resp = Packet::parse(&pkt).unwrap();
        assert_eq!(resp.code, ACCESS_ACCEPT);
        let (r2, s2) = extract_msk(&resp, b"ap", &req.authenticator).unwrap().unwrap();
        assert_eq!(r2, recv);
        assert_eq!(s2, send);

        srv.abort();
        mock_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn radsec_multiple_frames_and_truncated_frame() {
        let tmp = std::env::temp_dir().join(format!("radsec-multi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let (ca, cert, key) = gen_certs(&tmp);
        let mock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock.local_addr().unwrap();
        let mock_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            for _ in 0..2 {
                let (n, src) = mock.recv_from(&mut buf).await.unwrap();
                let req = Packet::parse(&buf[..n]).unwrap();
                let mut resp = Packet {
                    code: ACCESS_ACCEPT, id: req.id, authenticator: [0; 16], attrs: Vec::new(),
                };
                set_message_authenticator(&mut resp, Some(&req.authenticator), b"upstream");
                sign_response_authenticator(&mut resp, &req.authenticator, b"upstream");
                mock.send_to(&resp.encode(), src).await.unwrap();
            }
        });
        let store = Arc::new(StateStore::new("radsec-multi"));
        let proxy = RadiusProxy {
            upstream: mock_addr, acct_upstream: mock_addr,
            ap_secret: Arc::new(b"ap".to_vec()),
            upstream_secret: Arc::new(b"upstream".to_vec()),
            store, timeout: Duration::from_secs(2),
            pool: Arc::default(),
        };
        let acceptor = TlsAcceptor::from(crate::transport::server_config(&cert, &key, &ca).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_radsec_conn(stream, acceptor, proxy).await;
        });
        let connector = TlsConnector::from(crate::transport::client_config(&cert, &key, &ca).unwrap());
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        for id in [50u8, 51u8] {
            let mut req = Packet {
                code: ACCESS_REQUEST, id, authenticator: [id; 16], attrs: Vec::new(),
            };
            req.add(ATTR_USER_NAME, b"alice".to_vec());
            set_message_authenticator(&mut req, None, b"ap");
            tls.write_all(&req.encode()).await.unwrap();
            let mut hdr = [0u8; 4];
            tls.read_exact(&mut hdr).await.unwrap();
            let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
            let mut pkt = vec![0u8; len];
            pkt[..4].copy_from_slice(&hdr);
            if len > 4 { tls.read_exact(&mut pkt[4..]).await.unwrap(); }
            let resp = Packet::parse(&pkt).unwrap();
            assert_eq!(resp.id, id);
            assert_eq!(resp.code, ACCESS_ACCEPT);
        }
        srv.abort();
        mock_task.await.unwrap();

        // Truncated frame: server must return promptly without panicking.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(crate::transport::server_config(&cert, &key, &ca).unwrap());
        let store = Arc::new(StateStore::new("radsec-trunc"));
        let proxy = RadiusProxy {
            upstream: "127.0.0.1:9".parse().unwrap(), acct_upstream: "127.0.0.1:9".parse().unwrap(),
            ap_secret: Arc::new(b"ap".to_vec()), upstream_secret: Arc::new(b"up".to_vec()),
            store, timeout: Duration::from_millis(200),
            pool: Arc::default(),
        };
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_radsec_conn(stream, acceptor, proxy).await;
        });
        let connector = TlsConnector::from(crate::transport::client_config(&cert, &key, &ca).unwrap());
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        tls.write_all(&[1, 1, 0, 10]).await.unwrap();
        tls.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), srv).await.unwrap().unwrap();

        // Idle connection is closed after the configured timeout.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(crate::transport::server_config(&cert, &key, &ca).unwrap());
        let store = Arc::new(StateStore::new("radsec-idle"));
        let proxy = RadiusProxy {
            upstream: "127.0.0.1:9".parse().unwrap(), acct_upstream: "127.0.0.1:9".parse().unwrap(),
            ap_secret: Arc::new(b"ap".to_vec()), upstream_secret: Arc::new(b"up".to_vec()),
            store, timeout: Duration::from_millis(200),
            pool: Arc::default(),
        };
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_radsec_conn_with_idle(stream, acceptor, proxy, Duration::from_millis(50)).await;
        });
        let connector = TlsConnector::from(crate::transport::client_config(&cert, &key, &ca).unwrap());
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
        let _tls = connector.connect(name, tcp).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), srv).await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

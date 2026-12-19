use crate::radius::{
    capture_pmk_from_accept, extract_msk, replace_mppe_keys, sign_request_authenticator,
    sign_response_authenticator, verify_message_authenticator, verify_request_authenticator,
    verify_response_authenticator, Packet, ACCESS_ACCEPT, ACCESS_CHALLENGE, ACCESS_REJECT,
    ACCESS_REQUEST, ACCOUNTING_REQUEST, ACCOUNTING_RESPONSE,
};
use crate::StateStore;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

#[derive(Clone)]
pub struct RadiusProxy {
    pub upstream: SocketAddr,
    pub acct_upstream: SocketAddr,
    pub ap_secret: Arc<Vec<u8>>,
    pub upstream_secret: Arc<Vec<u8>>,
    pub store: Arc<StateStore>,
    pub timeout: Duration,
}

async fn upstream_exchange(
    proxy: &RadiusProxy,
    target: SocketAddr,
    request: &[u8],
) -> Result<Vec<u8>, String> {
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
    sock.send(request)
        .await
        .map_err(|e| format!("upstream send: {e}"))?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(proxy.timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| "upstream timeout".to_string())?
        .map_err(|e| format!("upstream recv: {e}"))?;
    buf.truncate(n);
    Ok(buf)
}

pub async fn handle_packet(proxy: &RadiusProxy, data: &[u8]) -> Option<Vec<u8>> {
    let packet = Packet::parse(data).ok()?;
    match packet.code {
        ACCESS_REQUEST => {
            if packet.message_authenticator_attr().is_some()
                && !verify_message_authenticator(&packet, None, &proxy.ap_secret)
            {
                eprintln!("radius: bad Message-Authenticator from AP");
                return None;
            }
            let req_auth = packet.authenticator;
            let mut upstream_pkt = packet.clone();
            if let Some(enc) = packet.get(2) {
                if let Ok(plain) = crate::radius::decrypt_user_password(enc, &proxy.ap_secret, &req_auth) {
                    let reenc = crate::radius::encrypt_user_password(&plain, &proxy.upstream_secret, &req_auth);
                    for attr in &mut upstream_pkt.attrs {
                        if attr.typ == 2 {
                            attr.value = reenc.clone();
                            break;
                        }
                    }
                }
            }
            if upstream_pkt.message_authenticator_attr().is_some() {
                crate::radius::set_message_authenticator(&mut upstream_pkt, None, &proxy.upstream_secret);
            }
            let upstream_resp = upstream_exchange(proxy, proxy.upstream, &upstream_pkt.encode()).await.ok()?;
            let mut resp = Packet::parse(&upstream_resp).ok()?;
            if resp.id != packet.id {
                return None;
            }
            if !verify_response_authenticator(&resp, &req_auth, &proxy.upstream_secret) {
                eprintln!("radius: bad upstream response authenticator");
                return None;
            }
            if resp.message_authenticator_attr().is_some()
                && !verify_message_authenticator(&resp, Some(&req_auth), &proxy.upstream_secret)
            {
                eprintln!("radius: bad upstream Message-Authenticator");
                return None;
            }
            if resp.code == ACCESS_ACCEPT {
                if let Ok(Some((recv, send))) = extract_msk(&resp, &proxy.upstream_secret, &req_auth) {
                    if let Err(e) = capture_pmk_from_accept(&resp, &packet, &proxy.upstream_secret, &req_auth, &proxy.store) {
                        eprintln!("radius: key capture error: {e}");
                    }
                    replace_mppe_keys(&mut resp, &proxy.ap_secret, &req_auth, &recv, &send);
                }
            }
            if resp.code == ACCESS_ACCEPT || resp.code == ACCESS_REJECT || resp.code == ACCESS_CHALLENGE {
                if resp.message_authenticator_attr().is_some() {
                    crate::radius::set_message_authenticator(&mut resp, Some(&req_auth), &proxy.ap_secret);
                }
                sign_response_authenticator(&mut resp, &req_auth, &proxy.ap_secret);
                return Some(resp.encode());
            }
            None
        }
        ACCOUNTING_REQUEST => {
            if !verify_request_authenticator(&packet, &proxy.ap_secret) {
                eprintln!("radius: bad accounting request authenticator");
                return None;
            }
            let req_auth = packet.authenticator;
            let mut upstream_pkt = packet.clone();
            if let Some(enc) = packet.get(2) {
                if let Ok(plain) = crate::radius::decrypt_user_password(enc, &proxy.ap_secret, &req_auth) {
                    let reenc = crate::radius::encrypt_user_password(&plain, &proxy.upstream_secret, &req_auth);
                    for attr in &mut upstream_pkt.attrs {
                        if attr.typ == 2 {
                            attr.value = reenc.clone();
                            break;
                        }
                    }
                }
            }
            if upstream_pkt.message_authenticator_attr().is_some() {
                crate::radius::set_message_authenticator(&mut upstream_pkt, None, &proxy.upstream_secret);
            }
            sign_request_authenticator(&mut upstream_pkt, &proxy.upstream_secret);
            let upstream_auth = upstream_pkt.authenticator;
            let upstream_resp = upstream_exchange(proxy, proxy.acct_upstream, &upstream_pkt.encode()).await.ok()?;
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
            if resp.message_authenticator_attr().is_some() {
                crate::radius::set_message_authenticator(&mut resp, Some(&req_auth), &proxy.ap_secret);
            }
            sign_response_authenticator(&mut resp, &req_auth, &proxy.ap_secret);
            Some(resp.encode())
        }
        _ => None,
    }
}

pub async fn run_udp_proxy(
    listen: SocketAddr,
    proxy: RadiusProxy,
) -> std::io::Result<()> {
    let sock = Arc::new(UdpSocket::bind(listen).await?);
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, src) = sock.recv_from(&mut buf).await?;
        let data = buf[..n].to_vec();
        let proxy = proxy.clone();
        let sock = sock.clone();
        tokio::spawn(async move {
            if let Some(resp) = handle_packet(&proxy, &data).await {
                let _ = sock.send_to(&resp, src).await;
            }
        });
    }
}

async fn handle_radsec_conn(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    proxy: RadiusProxy,
) {
    let Ok(mut tls) = acceptor.accept(stream).await else {
        return;
    };
    loop {
        let mut hdr = [0u8; 4];
        if tls.read_exact(&mut hdr).await.is_err() {
            return;
        }
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        if !(20..=4096).contains(&len) {
            return;
        }
        let mut pkt = vec![0u8; len];
        pkt[..4].copy_from_slice(&hdr);
        if tls.read_exact(&mut pkt[4..]).await.is_err() {
            return;
        }
        let Some(resp) = handle_packet(&proxy, &pkt).await else {
            continue;
        };
        if tls.write_all(&resp).await.is_err() {
            return;
        }
    }
}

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

//! AF_PACKET wiring for the controller proxy engine.
//!
//! Enabled only when `proxy_interfaces` is configured in controller.toml.
//! Each interface gets a worker that refreshes ownership/bindings from the
//! shared state store, answers ProxyARP/ND for owned clients, snoops genuine
//! RAs, and emits exact-copy unicast RAs on per-client timers.

use crate::ha;
use crate::proxy::ProxyEngine;
use crate::StateStore;
use std::ffi::CString;
use std::os::fd::RawFd;
use std::sync::Arc;
use std::time::Duration;

const ETH_P_ALL: u16 = 0x0003;
const ETH_P_ARP: u16 = 0x0806;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_8021Q: u16 = 0x8100;

pub fn vlan_from_frame(frame: &[u8]) -> u16 {
    if frame.len() >= 18 && u16::from_be_bytes([frame[12], frame[13]]) == ETH_P_8021Q {
        u16::from_be_bytes([frame[14], frame[15]]) & 0x0fff
    } else {
        0
    }
}

fn ifindex(name: &str) -> Option<i32> {
    let c = CString::new(name).ok()?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (idx != 0).then_some(idx as i32)
}

fn open_packet_socket(ifindex: i32) -> Option<RawFd> {
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, (ETH_P_ALL.to_be() as i32) & 0xffff) };
    if fd < 0 {
        return None;
    }
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = ETH_P_ALL.to_be();
    sll.sll_ifindex = ifindex;
    let rc = unsafe {
        libc::bind(
            fd,
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        unsafe { libc::close(fd) };
        return None;
    }
    Some(fd)
}

fn send_frame(fd: RawFd, ifindex: i32, frame: &[u8]) {
    if frame.len() < 14 {
        return;
    }
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    sll.sll_addr[..6].copy_from_slice(&frame[0..6]);
    sll.sll_protocol = u16::from_be_bytes([frame[12], frame[13]]).to_be();
    unsafe {
        libc::sendto(
            fd,
            frame.as_ptr() as *const libc::c_void,
            frame.len(),
            0,
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        );
    }
}

fn worker(
    store: Arc<StateStore>,
    iface: String,
    controller_id: String,
    ra_interval_ms: u64,
) {
    let Some(idx) = ifindex(&iface) else {
        eprintln!("proxy: interface '{iface}' not found");
        return;
    };
    let Some(fd) = open_packet_socket(idx) else {
        eprintln!("proxy: cannot open AF_PACKET on '{iface}'");
        return;
    };
    let mut engine = ProxyEngine::new(controller_id, Vec::new(), ra_interval_ms);
    let mut buf = vec![0u8; 4096];
    let mut last_sync = std::time::Instant::now() - Duration::from_secs(10);
    loop {
        if last_sync.elapsed() >= Duration::from_millis(200) {
            engine.sync_from_store(&store);
            last_sync = std::time::Instant::now();
        }
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
        if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
            let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut slen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                    &mut slen,
                )
            };
            if n > 0 {
                let frame = &buf[..n as usize];
                let is_outgoing = sll.sll_pkttype == libc::PACKET_OUTGOING;
                if !is_outgoing {
                    let ethertype = if frame.len() >= 14 {
                        u16::from_be_bytes([frame[12], frame[13]])
                    } else {
                        0
                    };
                    if ethertype == ETH_P_ARP {
                        if let Some(reply) = engine.handle_arp(frame) {
                            send_frame(fd, idx, &reply);
                        }
                    } else if ethertype == ETH_P_IPV6 {
                        if let Some(reply) = engine.handle_nd_ns(frame) {
                            send_frame(fd, idx, &reply);
                        } else {
                            let vlan = vlan_from_frame(frame);
                            engine.observe_ra(frame, vlan, crate::now_ms());
                        }
                    }
                }
            }
        }
        let now = crate::now_ms();
        for (_client, frame) in engine.poll_ra(now) {
            send_frame(fd, idx, &frame);
        }
    }
}

/// Spawn one proxy worker per configured interface. No-op when empty.
pub fn spawn(store: Arc<StateStore>, interfaces: Vec<String>, controller_id: String, ra_interval_ms: u64) {
    for iface in interfaces {
        if iface.trim().is_empty() {
            continue;
        }
        let store = store.clone();
        let controller_id = controller_id.clone();
        let _ = std::thread::Builder::new()
            .name(format!("proxy-{iface}"))
            .spawn(move || worker(store, iface, controller_id, ra_interval_ms));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlan_tag_is_extracted_from_8021q_frames() {
        let mut f = vec![0u8; 18];
        f[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        f[14..16].copy_from_slice(&0x0064u16.to_be_bytes());
        assert_eq!(vlan_from_frame(&f), 100);
        let untagged = vec![0u8; 18];
        assert_eq!(vlan_from_frame(&untagged), 0);
        assert_eq!(vlan_from_frame(&[0u8; 10]), 0);
    }
}

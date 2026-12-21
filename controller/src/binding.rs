//! Client binding bookkeeping.
//!
//! Bindings (MAC → IP/AP) live in the user table, keyed by the client's MAC
//! with TTLs set by the reporting AP. The kernel FDB is populated purely by
//! dynamic learning on the edge port (vxlan100) and advertised to the peer
//! controller by FRR (`advertise-all-vni`); the controller never programs
//! kernel state for a client. Static FDB entries were removed: they outlived
//! clients, survived controller restarts, and fought the dataplane on roaming.

use std::net::IpAddr;

fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

/// Legacy no-op: kept so the API shape stays stable. Always 0.
pub fn expire_stale(_max_age: std::time::Duration) -> usize {
    0
}

/// Legacy no-op count (for /health). Always 0.
pub fn programmed_count() -> usize {
    0
}

/// Legacy no-op: bindings live in the user table only. Always Ok(false).
pub fn program_binding(_mac: &str, _ip: IpAddr, _ap_ip: IpAddr) -> Result<bool, String> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_macs() {
        assert!(!valid_mac("nope"));
        assert!(!valid_mac("aa:bb:cc:dd:ee"));
        assert!(!valid_mac("aa:bb:cc:dd:ee:zz"));
        assert!(valid_mac("02:aa:bb:cc:dd:02"));
    }

    #[test]
    fn program_binding_is_a_noop() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 255, 200, 10));
        let ap = IpAddr::V4(std::net::Ipv4Addr::new(10, 255, 5, 43));
        assert_eq!(program_binding("02:aa:bb:cc:dd:10", ip, ap).unwrap(), false);
        assert_eq!(programmed_count(), 0);
        assert_eq!(expire_stale(std::time::Duration::from_secs(60)), 0);
    }
}

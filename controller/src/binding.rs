use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

/// Program a client MAC/IP binding into the controller EVPN registry port.
/// FRR's `advertise-all-vni` turns local FDB/neighbor entries into Type-2
/// MAC/IP routes; remote controllers install the corresponding VTEP FDB/neigh.
pub fn program_binding(mac: &str, ip: IpAddr, _ap_ip: IpAddr) -> Result<bool, String> {
    if !valid_mac(mac) {
        return Err("invalid mac".into());
    }
    if !Path::new("/sys/class/net/vxclients").exists() || !Path::new("/sys/class/net/br100").exists() {
        return Ok(false);
    }
    let st = Command::new("bridge")
        .args(["fdb", "replace", mac, "dev", "vxclients", "master", "static"])
        .status()
        .map_err(|e| format!("bridge fdb: {e}"))?;
    if !st.success() {
        return Err("bridge fdb replace failed".into());
    }
    let mut cmd = Command::new("ip");
    if ip.is_ipv6() {
        cmd.arg("-6");
    }
    let st = cmd
        .args(["neigh", "replace", &ip.to_string(), "lladdr", mac, "dev", "br100", "nud", "permanent"])
        .status()
        .map_err(|e| format!("ip neigh: {e}"))?;
    if !st.success() {
        return Err("ip neigh replace failed".into());
    }
    Ok(true)
}

//! AP tunnel protection. Each controller owns its credentials. Only the AP's
//! `WireGuard` public key is replicated. Route GRE and VXLAN by protocol, so
//! IKE, BFD, management and the `WireGuard` socket keep the original underlay.
use crate::{now_ms, StateKey, StateStore};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

const DIR: &str = "/etc/wavetail/transport";
const WG: &str = "wavetail-wg";
const TABLE: &str = "51820";
const PORT: u16 = 51820;
static CREDENTIALS: Mutex<()> = Mutex::new(());

/// IKE identity of this controller: the CN of its certificate. APs pin it
/// as the remote ID for controller-keyed transport SAs.
fn controller_cert_cn_from_pem(pem: &[u8]) -> Result<String, String> {
    let mut reader = std::io::Cursor::new(pem);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse controller certificate: {e}"))?;
    let der = certs.first().ok_or("controller certificate is empty")?;
    crate::api::cert_cn(der.as_ref()).ok_or_else(|| "controller certificate has no CN".to_string())
}

fn controller_cert_cn() -> Result<String, String> {
    let pem = fs::read("/etc/wavetail/pki/controller.crt")
        .map_err(|e| format!("read controller certificate: {e}"))?;
    controller_cert_cn_from_pem(&pem)
}

pub(crate) struct Peer {
    pub name: String,
    pub remote: IpAddr,
    pub local: IpAddr,
    pub wireguard: bool,
    pub public_key: Option<String>,
    pub mtu: u32,
    pub slot: usize,
}

fn field(client: &str, name: &str) -> StateKey {
    StateKey::UserField { client: client.into(), field: name.into() }
}

fn valid_key(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 44 && b[43] == b'=' && b"AEIMQUYcgkosw048".contains(&b[42])
        && b[..43].iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/'))
        && b[..43].iter().any(|c| *c != b'A')
}

// Never forward process stderr to a client or log a config line containing
// a secret. Key material is passed on stdin, never in argv.
pub(crate) fn run(tool: &str, args: &[&str], input: Option<&str>) -> Result<String, String> {
    let mut child = Command::new(tool).args(args)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped()).stderr(Stdio::null()).spawn()
        .map_err(|e| format!("{tool}: {e}"))?;
    let written = input.map(|v| child.stdin.take().unwrap().write_all(v.as_bytes()));
    let output = child.wait_with_output().map_err(|e| format!("{tool}: {e}"))?;
    if !output.status.success() || matches!(written, Some(Err(_))) {
        return Err(format!("{tool} {} failed ({})", args[0], output.status));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub(crate) fn atomic_secret(path: &Path, text: &str) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    let save = || -> std::io::Result<()> {
        let _ = fs::remove_file(&tmp);
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    };
    save().map_err(|e| format!("saving {}: {e}", path.display()))
}

#[cfg(test)]
static TEST_DIR_OVERRIDE: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

fn transport_dir() -> std::path::PathBuf {
    #[cfg(test)]
    if let Some(dir) = TEST_DIR_OVERRIDE.lock().ok().and_then(|g| g.clone()) {
        return dir;
    }
    Path::new(DIR).to_path_buf()
}

#[cfg(test)]
pub(crate) struct TestTransportDirGuard(Option<std::path::PathBuf>);

#[cfg(test)]
impl TestTransportDirGuard {
    pub(crate) fn new(path: std::path::PathBuf) -> Self {
        Self(TEST_DIR_OVERRIDE.lock().unwrap().replace(path))
    }
}

#[cfg(test)]
impl Drop for TestTransportDirGuard {
    fn drop(&mut self) {
        *TEST_DIR_OVERRIDE.lock().unwrap() = self.0.take();
    }
}

fn credential(name: &str, generate: impl FnOnce() -> Result<String, String>) -> Result<String, String> {
    let _guard = CREDENTIALS.lock().map_err(|_| "credential lock")?;
    let dir = transport_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    let path = dir.join(name);
    match fs::read_to_string(&path) {
        Ok(v) => Ok(v),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = generate()?;
            atomic_secret(&path, &key)?;
            Ok(key)
        }
        Err(e) => Err(e.to_string()),
    }
}

fn private_key() -> Result<String, String> {
    let key = credential("wireguard.key", || run("wg", &["genkey"], None))?;
    if !valid_key(key.trim()) { return Err("invalid WireGuard key".into()); }
    Ok(key)
}

/// Called only on the mTLS listener. Neither the AP name nor either peer
/// address is taken from the body. An AP gets just this controller's key.
pub(crate) fn exchange(store: &StateStore, cn: &str, body: &[u8], local: IpAddr)
    -> Result<(Value, bool), String>
{
    // The listener binds [::], so IPv4 peers arrive as IPv4-mapped IPv6
    // (::ffff:a.b.c.d); normalize to the numeric IPv4 endpoint the AP's
    // controller-URL match expects.
    let local = crate::api::normalize_endpoint_ip(local);
    let client = format!("ap:{cn}");
    let fleet = store.get(&field(&client, "fleet"), now_ms()).ok_or("unknown AP")?;
    let req: Value = serde_json::from_slice(body).map_err(|_| "bad transport request")?;
    let ipsec = fleet["ap_ipsec"] == true;
    let wg = fleet["ap_wireguard"] == true;
    if !crate::tunnel_state::safe_ipsec_name(cn) || ipsec == wg {
        return Err("no enabled AP transport".into());
    }
    if ipsec && req["mode"] == "ipsec" {
        // IKE authenticates by certificate; the AP gets the endpoint and
        // the controller cert CN it must expect as the remote IKE ID.
        let id = controller_cert_cn()?;
        return Ok((json!({"endpoint": local, "id": id}), false));
    }
    if !wg || req["mode"] != "wireguard" { return Err("transport mismatch".into()); }
    let key = req["public_key"].as_str().filter(|s| valid_key(s)).ok_or("invalid public key")?;
    let public = run("wg", &["pubkey"], Some(&private_key()?))?;
    if public.trim() == key || !valid_key(public.trim()) { return Err("invalid WG peer".into()); }
    let k = field(&client, "wireguard_public_key");
    let changed = store.get(&k, now_ms()).as_ref() != Some(&req["public_key"]);
    if changed {
        store.set_local(k, json!(key), None);
    }
    Ok((json!({"endpoint": local, "public_key": public.trim()}), changed))
}

/// Typed protobuf transport exchange used by the raw agent bus.
pub(crate) fn exchange_pb(
    store: &StateStore,
    cn: &str,
    req: &crate::agent_bus_pb::TransportRequest,
    local: IpAddr,
) -> Result<(crate::agent_bus_pb::TransportResponse, bool), String> {
    let client = format!("ap:{cn}");
    let fleet = store.get(&field(&client, "fleet"), now_ms()).ok_or("unknown AP")?;
    let ipsec = fleet["ap_ipsec"] == true;
    let wg = fleet["ap_wireguard"] == true;
    if !crate::tunnel_state::safe_ipsec_name(cn) || ipsec == wg {
        return Err("no enabled AP transport".into());
    }
    // See exchange(): the [::] listener reports IPv4 peers as IPv4-mapped IPv6.
    let endpoint = crate::api::normalize_endpoint_ip(local);
    if ipsec && req.mode == "ipsec" {
        let id = controller_cert_cn()?;
        return Ok((
            crate::agent_bus_pb::TransportResponse {
                endpoint,
                id,
                public_key: String::new(),
            },
            false,
        ));
    }
    if !wg || req.mode != "wireguard" {
        return Err("transport mismatch".into());
    }
    if !valid_key(&req.public_key) {
        return Err("invalid public key".into());
    }
    let public = run("wg", &["pubkey"], Some(&private_key()?))?;
    if public.trim() == req.public_key || !valid_key(public.trim()) {
        return Err("invalid WG peer".into());
    }
    let k = field(&client, "wireguard_public_key");
    let changed = store
        .get(&k, now_ms())
        .and_then(|v| v.as_str().map(String::from))
        .as_deref()
        != Some(req.public_key.as_str());
    if changed {
        store.set_local(k, json!(req.public_key), None);
    }
    Ok((
        crate::agent_bus_pb::TransportResponse {
            endpoint,
            id: String::new(),
            public_key: public.trim().to_string(),
        },
        changed,
    ))
}

pub(crate) fn peers(store: &StateStore, local_default: &str) -> Result<Vec<Peer>, String> {
    let mut out = Vec::new();
    let mut endpoints = BTreeSet::new();
    for update in store.snapshot(now_ms()) {
        let StateKey::UserField { client, field: prop } = &update.key else { continue };
        let Some(name) = client.strip_prefix("ap:") else { continue };
        if prop != "fleet" { continue; }
        let wg = update.value["ap_wireguard"] == true;
        if !wg && update.value["ap_ipsec"] != true { continue; }
        let get = |key: &str| store.get(&field(client, key), now_ms())
            .and_then(|v| v.as_str().map(str::to_owned));
        let Some(ip) = get("endpoint") else { continue };
        let remote: IpAddr = ip.parse().map_err(|_| "invalid AP endpoint")?;
        let local: IpAddr = get(&format!("local_endpoint:{}", store.controller_id()))
            .or_else(|| get("local_endpoint")).as_deref().unwrap_or(local_default)
            .parse().map_err(|_| "invalid controller endpoint")?;
        if !endpoints.insert(remote) || remote == local || remote.is_unspecified()
            || remote.is_multicast() || remote.is_loopback() || local.is_ipv4() != remote.is_ipv4()
            || (wg && update.value["ap_ipsec"] == true)
        {
            return Err(format!("invalid or conflicting protected endpoint for {name}"));
        }
        let slot = store.get(&field(client, "pair"), now_ms())
            .and_then(|v| v.as_array().cloned())
            .and_then(|a| a.iter().position(|x| x.as_str() == Some(store.controller_id())))
            .unwrap_or(0).min(1);
        out.push(Peer {
            name: name.into(), remote, local, wireguard: wg,
            public_key: get("wireguard_public_key"),
            mtu: update.value["mtu"].as_u64().unwrap_or(u64::from(crate::DEFAULT_AP_MTU)).clamp(u64::from(crate::ETH_MTU), u64::from(crate::UNDERLAY_JUMBO_MTU)) as u32,
            slot,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

// One atomic nft transaction. These checks cover cached tunnel routes,
// absent SAs, and the interval before a peer has supplied its public key.
fn guard_rules(peers: &[Peer]) -> String {
    let table = "inet wavetail_transport";
    let mut s = format!("add table {table}\ndelete table {table}\n");
    if peers.is_empty() { return s; }
    s.push_str(&format!("add table {table}\n"));
    for hook in ["input", "output", "forward"] {
        s.push_str(&format!("add chain {table} {hook} {{ type filter hook {hook} priority -5; policy accept; }}\n"));
    }
    for p in peers {
        let family = if p.remote.is_ipv6() { "ip6" } else { "ip" };
        let vxlan_sel = format!("udp dport {}", crate::VXLAN_DST_PORT);
        for proto in ["meta l4proto gre", vxlan_sel.as_str()] {
            let inbound = if p.wireguard { "iifname \"wavetail-wg\"" } else { "meta ipsec exists" };
            let outbound = if p.wireguard { "oifname \"wavetail-wg\"" } else { "rt ipsec exists" };
            for (hook, dir, check) in [("input", "saddr", inbound), ("output", "daddr", outbound)] {
                let rule = format!("add rule {table} {hook} {family} {dir} {} {proto}", p.remote);
                s.push_str(&format!("{rule} {check} return\n{rule} counter drop\n"));
            }
        }
    }
    s.push_str(&format!("add rule {table} input iifname \"{WG}\" counter drop\nadd rule {table} forward iifname \"{WG}\" counter drop\n"));
    s
}

pub(crate) fn guard(peers: &[Peer]) -> Result<(), String> {
    if peers.is_empty() && run("nft", &["list", "table", "inet", "wavetail_transport"], None).is_err() {
        return Ok(());
    }
    run("nft", &["-f", "-"], Some(&guard_rules(peers))).map(|_| ())
}

fn wg_config(peers: &[Peer], key: &str) -> Result<String, String> {
    let mut conf = format!("[Interface]\nPrivateKey = {}\nListenPort = {PORT}\n", key.trim());
    let mut seen = BTreeSet::new();
    for peer in peers.iter().filter(|p| p.wireguard) {
        let Some(public) = peer.public_key.as_deref() else { continue };
        if !valid_key(public) || !seen.insert(public) { return Err("invalid or duplicate WireGuard peer".into()); }
        let ip = peer.remote;
        let bits = if ip.is_ipv6() { 128 } else { 32 };
        conf.push_str(&format!("[Peer]\nPublicKey = {public}\nAllowedIPs = {ip}/{bits}\nEndpoint = {}\n", SocketAddr::new(ip, PORT)));
    }
    Ok(conf)
}

fn wg_rules(family: &str, enabled: bool) -> Result<(), String> {
    let vxlan_port = crate::VXLAN_DST_PORT.to_string();
    let vxlan_sel: &[&str] = &["ipproto", "udp", "dport", vxlan_port.as_str()];
    for (pref, selector) in [(crate::NFT_GUARD_PREF_GRE, &["ipproto", "gre"][..]), (crate::NFT_GUARD_PREF_VXLAN, vxlan_sel)] {
        let mut args = vec![family, "rule", "show", "pref", pref];
        args.extend_from_slice(selector);
        args.extend_from_slice(&["lookup", TABLE]);
        let exists = !run("ip", &args, None)?.trim().is_empty();
        if exists != enabled {
            args[2] = if enabled { "add" } else { "del" };
            run("ip", &args, None)?;
        }
    }
    Ok(())
}

pub(crate) fn wireguard(peers: &[Peer]) -> Result<(), String> {
    let wg: Vec<_> = peers.iter().filter(|p| p.wireguard).collect();
    let exists = Path::new("/sys/class/net/wavetail-wg").exists();
    if wg.is_empty() && !exists { return Ok(()); }
    if exists {
        run("wg", &["show", WG, "public-key"], None)?;
    }
    if wg.is_empty() {
        wg_rules("-4", false)?;
        wg_rules("-6", false)?;
        run("ip", &["link", "del", WG], None)?;
        return Ok(());
    }
    let conf = wg_config(peers, &private_key()?)?;
    if !exists {
        run("ip", &["link", "add", WG, "type", "wireguard"], None)?;
    }
    run("wg", &["syncconf", WG, "/dev/stdin"], Some(&conf))?;
    let overhead = if wg.iter().any(|p| p.remote.is_ipv6()) { 80 } else { 60 };
    let mtu = wg.iter().map(|p| p.mtu.saturating_sub(overhead)).min().unwrap();
    run("ip", &["link", "set", WG, "mtu", &mtu.to_string(), "up"], None)?;
    for family in ["-6", "-4"] {
        let wanted: BTreeSet<_> = wg.iter().filter(|p| p.remote.is_ipv6() == (family == "-6"))
            .map(|p| p.remote.to_string()).collect();
        // Only host routes in our private table. Never replace a connected
        // route or route the peer's UDP/51820 socket back through WireGuard.
        let old = run("ip", &[family, "route", "show", "table", TABLE, "dev", WG], None).unwrap_or_default();
        let old: BTreeSet<_> = old.lines().filter_map(|line| line.split_whitespace().next())
            .filter_map(|s| s.parse::<IpAddr>().ok()).map(|a| a.to_string()).collect();
        for ip in old.difference(&wanted) {
            run("ip", &[family, "route", "del", "table", TABLE, ip, "dev", WG], None)?;
        }
        for ip in wanted.difference(&old) {
            run("ip", &[family, "route", "add", "table", TABLE, ip, "dev", WG], None)?;
        }
        wg_rules(family, !wanted.is_empty())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_guards_and_wireguard_routes_are_peer_specific() {
        let mut peers = vec![Peer {
            name: "test".into(), remote: "2001:db8::2".parse().unwrap(),
            local: "2001:db8::1".parse().unwrap(), wireguard: true, public_key: None, mtu: 2000, slot: 0,
        }];
        let rules = guard_rules(&peers);
        assert!(rules.contains("ip6 daddr 2001:db8::2 meta l4proto gre oifname \"wavetail-wg\" return"));
        assert!(rules.contains("ip6 saddr 2001:db8::2 udp dport 4789 counter drop"));
        assert!(!wg_config(&peers, "test").unwrap().contains("[Peer]"));
        peers[0].public_key = Some(format!("{}=", "B".repeat(43)));
        assert!(wg_config(&peers, "test").is_err());
        peers[0].public_key = Some(format!("{}A=", "B".repeat(42)));
        let conf = wg_config(&peers, "test").unwrap();
        assert!(conf.contains("AllowedIPs = 2001:db8::2/128\nEndpoint = [2001:db8::2]:51820"));
        peers[0].wireguard = false;
        let rules = guard_rules(&peers);
        assert!(rules.contains("meta ipsec exists return"));
        assert!(rules.contains("rt ipsec exists return"));
        assert!(!rules.contains("tcp"));
        assert!(!guard_rules(&[]).contains("add rule"));
    }

    #[test]
    fn controller_cert_cn_comes_from_certificate_subject() {
        let dir = std::env::temp_dir().join(format!("wavetail-ap-transport-cn-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key.pem");
        let crt = dir.join("cert.pem");
        let status = Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-keyout", &key.to_string_lossy(), "-out", &crt.to_string_lossy(),
                "-subj", "/CN=controller-test", "-days", "1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "openssl test cert generation failed");
        let pem = fs::read(&crt).unwrap();
        assert_eq!(controller_cert_cn_from_pem(&pem).unwrap(), "controller-test");
        assert!(controller_cert_cn_from_pem(b"not a certificate").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipv4_mapped_endpoint_normalizes_to_v4() {
        let mapped: IpAddr = "::ffff:10.255.5.44".parse().unwrap();
        assert_eq!(crate::api::normalize_endpoint_ip(mapped), "10.255.5.44");
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(crate::api::normalize_endpoint_ip(v6), "2001:db8::1");
    }

    #[test]
    fn key_exchange_is_restricted_to_enrolled_enabled_aps() {
        let store = StateStore::new("test");
        let addr = "2001:db8::1".parse().unwrap();
        let req = br#"{"mode":"wireguard","public_key":"bad\n[Peer]"}"#;
        assert!(exchange(&store, "ap", req, addr).is_err());
        store.set_local(field("ap:ap", "fleet"), json!({"ap_wireguard":true}), None);
        assert!(exchange(&store, "ap", req, addr).is_err());
        assert!(exchange(&store, "ap", br#"{"mode":"ipsec"}"#, addr).is_err());
        assert!(store.get(&field("ap:ap", "wireguard_public_key"), now_ms()).is_none());
    }
}

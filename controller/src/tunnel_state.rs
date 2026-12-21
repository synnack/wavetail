//! Controller-side tunnel state machine.
//!
//! Reconciles the controller's tunnel topology with the desired state
//! from fleet.toml. Manages tunnel devices (vxlan100, gre-36, br100)
//! via netlink, and strongSwan SAs via the vici protocol.
//!
//! Design: bring up new tunnels first, never have both gre and vxlan
//! in the same bridge while both are up. AP-side config changes go
//! through the agent's desired state (least intrusive).

use serde_json::Value;
use std::process::Command;
use std::sync::Arc;

use crate::StateStore;

#[derive(Debug, Clone, PartialEq)]
pub enum TunnelMode {
    LocalBreakout,
    Vxlan,
    GrePlain,
    Gre,
}

impl TunnelMode {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "local_breakout" => Some(Self::LocalBreakout),
            "vxlan" => Some(Self::Vxlan),
            "gre-plain" => Some(Self::GrePlain),
            "gre" => Some(Self::Gre),
            _ => None,
        }
    }
    pub fn uses_bridge(&self) -> bool { matches!(self, Self::Vxlan) }
    pub fn uses_gre(&self) -> bool { matches!(self, Self::GrePlain | Self::Gre) }
    pub fn uses_vxlan(&self) -> bool { matches!(self, Self::Vxlan) }
}

#[derive(Debug, Clone)]
pub struct TunnelDevice {
    pub name: String,
    pub kind: String,
    pub master: Option<String>,
}

pub fn discover_devices() -> Vec<TunnelDevice> {
    let mut devices = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else { return devices; };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let kind = if name.starts_with("vxlan") { "vxlan".to_string() }
            else if name.starts_with("gre") && name != "gre0" && name != "gretap0" { "gre".to_string() }
            else if name.starts_with("br") { "bridge".to_string() }
            else { "other".to_string() };
        devices.push(TunnelDevice { name, kind, master: None });
    }
    devices
}

pub fn desired_state(store: &StateStore) -> Vec<(String, TunnelMode, bool, String)> {
    let mut result = Vec::new();
    for update in store.snapshot(0) {
        if let crate::StateKey::UserField { client, field } = &update.key {
            if field == "fleet" {
                let mode = update.value.get("tunnel_mode")
                    .and_then(|v| v.as_str()).unwrap_or("local_breakout");
                let ipsec = update.value.get("ap_ipsec")
                    .and_then(|v| v.as_bool()).unwrap_or(false);
                let ap_ip = update.value.get("mgmt_ip")
                    .and_then(|v| v.as_str()).unwrap_or("");
                if let Some(mode) = TunnelMode::from_str(mode) {
                    result.push((client.clone(), mode, ipsec, ap_ip.to_string()));
                }
            }
        }
    }
    result
}

fn run_cmd(cmd: &str) -> (bool, String) {
    match Command::new("sh").arg("-c").arg(cmd).output() {
        Ok(o) => (o.status.success(),
            String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)),
        Err(e) => (false, format!("exec error: {e}")),
    }
}

/// Discover the controller's LAN IP from eth0
pub fn discover_lan_ip() -> Option<String> {
    let output = Command::new("sh")
        .arg("-c")
        .arg("ip -4 addr show eth0 | grep -oE '10\\.255\\.5\\.[0-9]+' | head -1")
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

pub async fn reconcile(store: &Arc<StateStore>, my_lan_ip: &str) -> Result<(), String> {
    let desired = desired_state(store);
    for (_ap_name, mode, ipsec, ap_ip) in &desired {
        let current = discover_devices();
        let has_bridge = current.iter().any(|d| d.name == "br100");
        let has_vxlan = current.iter().any(|d| d.name == "vxlan100");
        let has_gre = current.iter().any(|d| d.name == "gre-36");

        if mode.uses_bridge() && !has_bridge {
            run_cmd("ip link add br100 type bridge && ip link set br100 up");
        }
        if mode.uses_vxlan() && !has_vxlan {
            let cmd = format!("ip link add vxlan100 type vxlan id 100 local {my_lan_ip} dstport 4789 nolearning && ip link set vxlan100 master br100 && ip link set vxlan100 up && bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst {ap_ip} self permanent");
            run_cmd(&cmd);
        }
        if mode.uses_gre() && !has_gre {
            let cmd = format!("ip link add gre-36 type gretap local {my_lan_ip} remote {ap_ip} && ip link set gre-36 up");
            run_cmd(&cmd);
        }

        // IPsec via vici
        if *ipsec {
            run_cmd("swanctl --load-conns 2>/dev/null; swanctl --load-creds 2>/dev/null; swanctl --initiate --child vxlan-0 --ike ctl-0 2>/dev/null; swanctl --initiate --child vxlan-1 --ike ctl-1 2>/dev/null");
        }

        // Remove old from bridge (graceful: nomaster before delete)
        if !mode.uses_vxlan() && has_vxlan {
            run_cmd("ip link set vxlan100 nomaster 2>/dev/null");
        }
        if !mode.uses_gre() && has_gre {
            run_cmd("ip link set gre-36 nomaster 2>/dev/null");
        }

        // IPsec teardown via vici
        if !ipsec {
            run_cmd("swanctl --terminate --ike ctl-0 2>/dev/null; swanctl --terminate --ike ctl-1 2>/dev/null");
        }

        // Delete old devices (after nomaster)
        if !mode.uses_vxlan() && has_vxlan {
            run_cmd("ip link del vxlan100");
        }
        if !mode.uses_gre() && has_gre {
            run_cmd("ip link del gre-36");
        }
    }
    Ok(())
}

pub fn spawn_reconcile_loop(store: Arc<StateStore>, my_lan_ip: String) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            interval.tick().await;
            if let Err(e) = reconcile(&store, &my_lan_ip).await {
                eprintln!("tunnel-state reconcile error: {e}");
            }
        }
    })
}

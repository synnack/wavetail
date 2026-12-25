# Hardware and infrastructure checklist

This is a checklist, not a purchase order. Final sizing depends on AP/client
counts, retention, and whether client traffic is tunneled through controllers.
The baseline is a single 4 GiB RAM / 40 GiB disk controller VM; a second VM is
optional. There is no witness/quorum node.

## Controllers

- **One controller is supported and sufficient to run the system.**
- **Optional second controller** for redundancy (active/active forwarding,
  BFD failover, local state merge after NTP sync; no DB replication). No witness,
  no etcd, no ClickHouse Keeper, no Patroni cluster.
- Per controller VM:
  - 4 GiB RAM, 40 GiB disk.
  - 2-4 vCPU baseline; add 1-2 vCPU only if VPP offload is enabled.
  - 1-10 GbE networking as appropriate; hardware AES-NI for IPsec if tunneled
    traffic is significant.
  - No 64 GB RAM or 16-core server requirement.
- UPS for controllers, switches, and AP PoE.
- If telemetry/accounting retention outgrows 40 GiB, export/ship to external
  ClickHouse or S3-compatible storage instead of growing the controller VM.
- No third witness/quorum VM. Largest target campus: ~80k users at once,
  ~40 Gbps average, up to ~80 Gbps worst-case; 40 Gbps/80 Gbps data plane needs
  VPP/DPDK or dedicated data-plane VMs, separate from the 4 GiB control plane.

Sizing rules:

- Measure samples/day from the Phase 0 telemetry prototype; apply retention and
  headroom, but keep ClickHouse TTL/rollups strict.
- High-cardinality per-client metrics and 11k beacon reports dominate storage.
  Sample/roll up; do not store every raw sample forever.
- Current keys/config are small and local: keep them in the Rust controller's
  in-memory DashMap, publishing mutations to the neighbor over mTLS (no
  Raft/KeyDB/SQLite/PostgreSQL; monitor NTP; optional snapshot/export). No need
  to back up PMKSA (clients re-auth). AP-local PMKSA/FT cache + reauth fallback
  covers restart/failover. Telemetry/accounting can be lossy.

## Network

- **Unmanaged switches are sufficient.** Do not require managed switches,
  switch VLANs, IGMP/MLD snooping, DHCP snooping/option 82, port security,
  switch ACLs, or EVPN leaf switches.
- APs and controllers need IP reachability over **any** IPv4 and/or IPv6
  underlay (routed, NAT, L2, unmanaged switches); controllers must be reachable
  on either family. Outer MTU must be at least **1492**; jumbo frames are
  optional, not required. AP/controller tunnels must preserve a 1500-byte client
  MTU for IPv4 and IPv6, including remote APs with IPsec, via outer
  fragmentation/reassembly (or jumbo underlay). No L2 adjacency/broadcast
  discovery dependency.
- Client segmentation/isolation comes from the AP/controller overlay
  (VXLAN/EVPN) and host firewalls, not from switch configuration. Separate
  physical management links are optional, not required.
- BUM traffic is dropped by default at AP/controller dataplane; no switch BUM
  suppression is needed. Only IPv6 RA is multicast-to-unicast converted for
  known clients, with zero RA throttling; known unicast RA refreshes/replies
  pass. DHCP relay/proxy and ARP/ND proxy are required so clients still work.
- PoE:
  - reference Wi-Fi 6 AP: 802.3af/at, ~9 W max.
  - legacy MIPS AP: verify 802.3af/at vs passive PoE requirement.
  - legacy MIPS AP (more RAM): 12 VDC adapter, not PoE; plan power outlets/injectors.
- 6 GHz is required, but a stable, affordable OpenWrt PoE 6 GHz AP with working
  RNR is not yet a safe out-of-the-box assumption. The future 6 GHz target is
  still to be selected; require AP-mode 6 GHz, PoE, RNR, fleet-scale install/
  recovery, and ~1 GbE practical IPsec for triple-band (~600 Mbps for reference Wi-Fi 6 AP);
  1 GbE is sufficient, 2.5 GbE optional. Old MIPS APs are exempt from IPsec.
- No Vector, Beats/Filebeat, Logstash, or OTel Collector on APs. Use a tiny
  OpenWrt-native collector/agent; test flash/RAM on 16 MB models.
- Deployment is an ImageBuilder base image + baked C packages + controller
  agent/Ansible; serial/TFTP is only for initial stock-to-OpenWrt conversion and
  brick recovery. Spares are out of scope.
- For active/active forwarding, APs must be able to reach both controllers over
  the underlay; BFD runs over IP. No switch BFD or switch ECMP is required.
  Controllers act as overlay VTEPs; dedicated leaf switches are optional.

## PKI, identity, and upstream services

- **OpenSSL** for the CA and certificates (AP, controller, RadSec, tunnel).
  Distribute certificates over a secure channel during provisioning/Ansible
  over SSH. **No step-ca, no ACME.**
- OIDC IdP for the web UI (existing IdP, or Kanidm/Keycloak/Authentik on
  systemd; no Docker) or a deliberately small local auth design.
- Upstream RADIUS/IdP for 802.1X (or a deliberate local identity design).
- NTP/chrony, DNS (with SRV for controller discovery if used), DHCP.
- Off-host backup target (NAS or S3-compatible) for config/analytics, with
  restrictive access and tested restores. No encryption-at-rest requirement.
  PMKSA/current keys are not backup-critical.
- Optional SIEM/syslog collector for audit and security logs.

## Lab and recovery kit

- Unmanaged PoE switch (to prove no switch features are needed), isolated test
  SSIDs/overlay networks, serial console adapters, TFTP server, and recovery
  images. Spares are out of scope.
- Test clients covering Android, iOS, Windows, Linux, and at least one legacy
  IoT device.
- RF-isolated area or attenuators for roaming/channel tests.

## Software stack

- Debian stable on controller VM(s).
- OpenWrt ImageBuilder and SDK for AP images; minimal AP agent/collector chosen
  for size (OpenWrt-native or small Rust binary; no language requirement).
- Ansible (controller install), systemd, nftables, chrony, OpenSSL.
- Rust controller in-memory DashMap for live state/keys with mTLS peer-publish;
  ClickHouse for telemetry/logs/history. No KeyDB/Redis/Valkey/NATS KV needed.
- ClickHouse single node + Vector **on controllers only** (OTLP/log/accounting
  ingest); Grafana optional. Scale/retention: 400 dual-radio APs, 100 clients/
  radio, raw 11k 15 min prod/7 days dev, quality rollups 30 days.
- FreeRADIUS with RadSec; FRR for EVPN/BFD; strongSwan or WireGuard. IPsec
  ~600 Mbps per reference Wi-Fi 6 AP / ~1 GbE practical per triple-band AP (radio sum ~1,050 =
  150 + 450 per higher band); 1 GbE sufficient; old MIPS APs exempt.
- VPP optional for data-plane offload (1-2 extra vCPU, small memory budget);
  validate EVPN/VPP integration and the 40 Gbps scale path before relying on it.
- 6 GHz AP: future OpenWrt PoE target TBD; validate 6 GHz AP mode, RNR, and
  mainline IPsec performance.

## People/skills needed

- Linux/systemd/Ansible and lightweight ClickHouse/Rust controller operations.
- OpenWrt image building, hostapd/mac80211/ath10k/mt76 troubleshooting.
- 802.11 RF/site survey, roaming, 11k/v/r, regulatory/DFS.
- RADIUS/EAP/RadSec and identity integration.
- EVPN/BGP/VXLAN/IPsec, BFD/failover, and optional VPP troubleshooting.
- Security/key handling and incident/DR testing.

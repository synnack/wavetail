# Wi-Fi controller design (draft)

Status: lab implementation in progress; see `docs/implementation-status.md`.

## 1. Constraints and shape

- **One controller must be enough.** A single VM with **4 GiB RAM and 40 GiB
  SSD** is the baseline deployment. All required functions must run in that
  envelope.
- **Two controllers are optional redundancy**, not a requirement for operation.
  **No third witness, no etcd, no Keeper, no Patroni/quorum cluster.**
- **Forwarding is active/active when two controllers exist.** Both controllers
  forward client traffic; a controller failure moves traffic to the survivor.
  BFD between APs and controllers is the intended fast failure detector.
- **Extra CPU cores are allowed for VPP offload**, but not a large server.
  Start with 2-4 vCPU; add 1-2 VPP worker cores only if the data plane needs it.
- **Reuse components over language choice.** Use OpenWrt, hostapd, FreeRADIUS,
  ClickHouse, Vector, FRR, VPP, Grafana, Ansible, etc. Rust is fine for thin
  glue/UI/agent code, but is not a goal by itself.
- **No Docker.** systemd services on Debian/Ubuntu VMs.
- **Data is mostly disposable.** Telemetry, logs, and a little accounting may be
  lossy on failure. **Current roaming/FT keys are the important state.**
- **All APs are targeted for the full feature set**, including the old 16 MB
  models. "Lightweight" is therefore a hard design constraint, not a tier
  excuse. Everything on an AP must fit its CPU/RAM/flash; no Vector, Beats,
  Filebeat, Logstash, or full OTel Collector on APs, ever.
- **6 GHz is required**, but none of the current OpenWrt APs have 6 GHz.
  A future 6 GHz OpenWrt port target is still to be selected; no supported
  port is assumed yet.
- **IPsec re-encryption:** old MIPS APs do not need to do IPsec. Use measured
  per-radio throughput for sizing, not a blanket per-radio number: ~150 Mbps for
  2.4 GHz and ~450 Mbps for 5 GHz VHT80 (6 GHz HE160 should be benchmarked;
  budget at least the same 450 Mbps or higher). That implies ~600 Mbps for a
  dual-band AP and ~1,050 Mbps radio-sum for a triple-band AP if each higher band
  carries 450 Mbps, while preserving the inner 1500-byte MTU. **1 GbE is fine for
  triple-band** (~940 Mbps practical ceiling); radios rarely peak simultaneously,
  and 2.5 GbE is an optional marketing feature. If all radios peak at once,
  channel-width/airtime planning is the real problem anyway. Triple-band IPsec
  acceptance target is practical 1 GbE line rate (~940 Mbps), with radio-sum
  ~1,050 Mbps as the upper bound.
- **11k/FTM scope:** neighbor reports, client beacon reports, and FTM/NGP
  range reports only; no raw beacon frames.
- **Tunneling is per WLAN profile**, not global.
- **Underlay:** any IPv4 or IPv6 network, routed/NAT/L2; controllers must be
  reachable over either family with an outer MTU of at least 1492.
- **Scale target:** 400 dual-radio APs, ~40k clients typical, up to ~80k
  (100 clients/radio); largest single campus ~80k users at once. Traffic
  target: ~40 Gbps average, up to ~80 Gbps worst-case (neighbor failure).
  Retention: raw 11k reports 15 minutes in production (7 days in development),
  converted to quality data within 15 minutes; per-client and per-AP/per-channel
  quality data 30 days. Security logs ship off-box; keep local telemetry tiny
  for now.
- **Fast rejoin:** 40k clients rejoining should complete within ~1 second;
  validate with FT/OKC/PMKSA cache, DHCP/EVPN binding reuse and RADIUS scale.
- **Regulatory:** configurable, default ETSI/NL.
- **Accounting:** zero billing; only client/AP/IP presence.
- **Recovery:** serial/TFTP; no spare APs.
- **Local state:** live current user/session/IP/key/config state lives in a
  **local in-memory DashMap** in the Rust controller; every update is also
  published to the neighbor controller over mTLS (versioned/idempotent, bounded
  retry backlog, LWW/anti-entropy on reconnect). **No Raft, no KeyDB, no
  SQLite/PostgreSQL, no witness.** ClickHouse holds telemetry/logs/history and
  temporal joins. DashMap is memory-only: a controller restart loses local
  state unless it gets it from the peer/AP cache; AP-local PMKSA/FT caches +
  reauth cover missing/conflicting keys. Optional periodic snapshot/export if
  restart continuity matters.

## 2. Resource envelope

### 2.1 Memory budget per controller (4 GiB)

Target steady-state, no VPP:

| Component | Target |
|---|---|
| Debian + systemd + SSH + chrony + nftables | 250-400 MiB |
| DashMap live state/keys (in-process) | ~20-100 MiB |
| FreeRADIUS + RadSec + PMK/FT cache | 80-150 MiB |
| ClickHouse (single node, tuned) | 800-1200 MiB |
| Vector (OTLP/log/accounting ingest) | 120-200 MiB |
| Control plane/API/UI glue | 100-200 MiB |
| Grafana (optional; can be disabled/offloaded) | 150-250 MiB |
| Reserve / page cache / spikes | 400-600 MiB |

That is roughly 2.5-3.3 GiB. Set systemd memory limits and ClickHouse
`max_server_memory_usage` so a query or log burst cannot OOM the RADIUS/key
path. If VPP is enabled, budget another ~256-512 MiB and 1-2 worker cores;
disable local Grafana or reduce ClickHouse memory if needed. Test under load.

### 2.2 Disk budget (40 GiB)

| Item | Budget |
|---|---|
| OS, packages, binaries | 3-5 GiB |
| ClickHouse data (telemetry/logs/accounting/history) | 20-25 GiB |
| Vector disk buffer | 0.5-1 GiB |
| journald/logs | 0.5-1 GiB |
| Free space | 5 GiB |

ClickHouse must have short TTLs, daily partitions, and rollups. 40 GiB is not a
long-term archive. If longer retention is needed, ship/export to external
ClickHouse/S3; do not grow the controller VM indefinitely.

### 2.3 Scale and retention at 400 APs / 80k clients

Target: 400 dual-radio APs x 100 clients/radio = up to 80,000 associated
clients. Raw high-frequency per-client telemetry from 80k clients must not be
sent/stored unchanged; AP agents aggregate locally and the controller stores
rollups.

| Data | Production retention | Development retention | Notes |
|---|---|---|---|
| Raw 11k neighbor/client beacon reports | 15 minutes | 7 days | Convert to quality data within 15 minutes |
| Per-client quality data | 30 days | 30 days | Aggregate to 5-minute (or coarser) rows; 30s raw only briefly |
| Per-AP/per-channel quality data | 30 days | 30 days | 1-5 minute rollups |
| Logs/accounting presence | 7-30 days (configurable) | 7 days | Accounting is presence, not billing |

Sizing warning: at 80k clients, 1-minute per-client rows for 30 days are
~3.5 billion rows and will not fit comfortably in 40 GiB. Use 5-minute or
15-minute per-client rollups (5-minute is ~690M rows for 30 days; a narrow,
compressed ClickHouse schema is roughly 10-20 GiB depending on columns/indexes).
Measure with the Phase 0 prototype. If full-resolution 30-day data is required,
external ClickHouse/S3 is required. Raw 7-day development reports at full 80k
scale can also exceed 40 GiB; keep dev fleets smaller or export.

### 2.4 CPU and VPP scale path

- **Control plane is modest:** 2-4 vCPU for control plane, RADIUS, ClickHouse,
  and ingest at steady state. Bursts matter more than steady state: 40k clients
  rejoining in ~1s, 80k per-client RA timers, EVPN binding updates, RADIUS auth,
  and ClickHouse/Vector ingest need load testing; add a few vCPU for headroom
  rather than a huge server.
- **Data plane is the CPU question:** if controllers terminate 40-80 Gbps of
  tunneled/IPsec traffic, CPU is dominated by encryption/VXLAN forwarding, not
  control plane. VPP offload is **not required initially**; for 40 Gbps average
  / 80 Gbps worst-case (80k users), VPP (DPDK, worker cores, hugepages) or
  dedicated data-plane VMs/NIC offload are the scale path. Two controllers are
  enough control plane; data-plane sizing is separate.
- No large CPU reservation for a quorum cluster; there is no quorum cluster.

## 3. AP targets, hardware, and 6 GHz

No exact fleet counts are needed for design. **Every AP is targeted for the
full feature set**; the old 16 MB models must use a lightweight implementation,
not a reduced feature list. Verify model revisions/firmware in the lab.

| Device | SoC / RAM / flash | Radios | OpenWrt | Target |
|---|---|---|---|---|
| Reference Wi-Fi 6 AP | MT7981A 2x Cortex-A53 1.3 GHz / 256 MB / 16 MB NOR + 4 GB eMMC | 2x2 Wi-Fi 6, 2.4 + 5 GHz, **no 6 GHz**; 1x 1GbE; 802.3af/at | Supported in current 25.12.x (and 24.10.x) builds | Full feature target; enough CPU/RAM for lightweight agent/collector. |
| Legacy MIPS AP (16 MB flash) | QCA9558 700 MHz MIPS / 128 MB / 16 MB NOR | 3x3 802.11n 2.4 GHz + QCA9880 3x3 802.11ac 5 GHz; 2x 1GbE; PoE | vendor OpenWrt profile in 25.12.x; verify exact board variant | Full feature target with lite agent; 16 MB flash/CPU are hard constraints. |
| Legacy MIPS AP (more RAM) | QCA9558 720 MHz MIPS / 256 MB / 16 MB NOR | 3x3 802.11n 2.4 GHz + QCA9880 3x3 802.11ac 5 GHz; 5x 1GbE; 12 VDC, no PoE | vendor OpenWrt profile in 25.12.x | Full feature target with lite agent; more RAM than legacy MIPS AP (16 MB flash). |

Platform support is current in 25.12.x for all three; that means base OpenWrt images
exist, not that every feature (11r/FT, SAE/PMF, beacon reports, VXLAN/tc) works
without validation on each ath10k/mt76 firmware. **11v/BTM is a hostapd feature**
(hostapd builds/sends BSS_TM_REQ; driver must transmit action frames), not an
ath10k firmware feature.

### 3.1 6 GHz AP status and RNR

The validated 6 GHz AP target is the Zyxel NWA130BE (`zyxel-00`,
`ath12k_wifi7` on OpenWrt): AP-mode 6 GHz EHT160 (`ieee80211ax=1`,
`ieee80211be=1`), NL 5945-6425 MHz LPI regulatory limits (23 dBm EIRP,
channels 1-93), and RNR advertising the co-located 6 GHz BSS on 2.4/5 GHz
BSSes. 6 GHz planning supports 20 MHz (high-density) through 320 MHz widths;
NL LPI exposes 20 MHz channels 1-93. Multi-link operation (MLO) link
management remains open and must default to disabled: it is only supported
with hostapd-authenticated BSSes in local-breakout mode, and not across
roaming.

6 GHz target requirements:

- OpenWrt support with working AP-mode 6 GHz, 6 GHz channels for NL/ETSI, and
  RNR in Beacon + Probe Response.
- PoE (802.3at/bt class 4/5) and enough RAM/flash for the lightweight agent.
- No assumption of vendor IPsec offload: benchmark ~600 Mbps IPsec for a
  dual-band reference AP (150 + 450) and ~1 GbE practical (~940 Mbps; radio sum ~1,050)
  for a triple-band AP with the baseline kernel crypto path. 1 GbE is sufficient;
  2.5 GbE is optional.
- Installation/recovery path must work at fleet scale (no per-device bootloader
  unlock if avoidable). If a candidate requires vendor-specific bootloader/
  secure-boot work, treat that as a separate porting project, not a blocker for
  the initial 6 GHz controller design.

**RNR (Reduced Neighbor Report):**

- RNR is an information element carried in 2.4/5 GHz Beacon and Probe Response
  frames (and 6 GHz discovery frames where applicable), not a standalone
  broadcast. Co-located 2.4/5 GHz APs must advertise the co-located 6 GHz BSS
  with the co-located bit set; non-colocated 6 GHz neighbors can also be
  advertised.
- OpenWrt hostapd has an `rnr` option and `rrm_nr_set`/neighbor-DB plumbing;
  OpenWrt wifi-scripts pass `rnr`. Hostapd builds RNR from the neighbor
  database, but support for RNR from `nr_db` in Probe Response (not just
  Beacon) has been patched/evolving. Verify both Beacon and Probe Response RNR
  on the exact OpenWrt/hostapd build.
- **The controller must supply direct-neighbor data** (BSSID, SSID/short SSID,
  operating class/channel, co-located flag, 6 GHz BSS parameters) to each AP for
  RNR and 11k neighbor reports. Do not expect an AP to discover arbitrary
  neighbors over an L3/NAT underlay. Controller computes the direct-neighbor
  graph from topology/RF data and pushes it to hostapd/ubus; AP only advertises
  the entries it is told to.
- RNR must survive the BUM-drop/RA rules: RNR lives in AP management frames,
  not client BUM data.

Keep 6 GHz/RNR support in the controller design now; the AP model is validated
for 6 GHz AP mode and RNR. Still validate ~600 Mbps dual-band / ~1 GbE
triple-band practical IPsec and MLO before fleet deployment.

### 3.2 AP implementation constraints

- **No Vector, Beats/Filebeat, Logstash, or full OTel Collector on APs, ever.**
  Use an OpenWrt-native tiny collector/agent with local aggregation/batching.
  **C telemetry base:** `EventInfra/ap_node_exporter` is reference code, not a
  drop-in dependency. Copy the C nl80211 collector and rewrite it as a separate
  OpenWrt apk (`wavetail-telemetry`) that **pushes OTLP over mTLS** (no Prometheus
  scrape, no inbound HTTP, single-process event loop, no fork-per-connection).
  Audit it for completeness first: the code is ~10 years old and its
  `nl80211.h`/metrics predate HE/EHT, per-link MLO stats, airtime weight/metrics,
  TX duration, scan time, BSS color, and newer station/survey attributes; it has
  no event/association stream, no IP/EVPN binding, and no TLS/config/service
  packaging. Keep it C with shared OpenSSL/libnl/OpenWrt libs. On 16 MB APs test
  image size; do not pull in a heavyweight agent stack.
- **ath10k feature support is not uniform.** 11v/BTM is hostapd (BSS_TM_REQ;
  driver action-frame TX), not firmware-specific; 11r/FT, SAE/PMF, beacon
  reports, 11k and VXLAN/tc still need validation per driver/firmware. Test
  WPA3, RadSec, VXLAN, IPsec, BUM drop, RA conversion, and 1500 MTU on each
  model.
- **Initial OpenWrt install is manual/bench work** for reference AP and old APs.
- **Deployment:** build an OpenWrt base image with our C packages baked in via
  ImageBuilder; no Python/Ansible runtime needed on APs. Ansible is for
  controllers; AP config/upgrades go through the controller agent (or SSH raw
  for lab). `opkg`/`apk` packages are fine for dev/updates, but on 16 MB APs bake
  them into the image to avoid overlay/kernel-module/package conflicts.
- **Serial/TFTP is only for initial stock-to-OpenWrt conversion and brick
  recovery**, not routine deployment. If the AP already runs OpenWrt, Ansible
  over SSH or the controller agent is enough. Spares are out of scope.

### 3.3 AP feature requirements and fit constraints

Required on every AP (old 16 MB models included, with lightweight implementation):

| Feature | Where it runs / note |
|---|---|
| OpenWrt + hostapd/wpa_supplicant, 11k/v/r, FT/OKC, SAE/WPA3, PMF, BTM | AP; 11v/BTM is hostapd; validate 11r/FT, SAE/PMF, beacon reports and driver action-frame TX per model. |
| Controller-managed SSID/WLAN profiles, RNR/11k direct-neighbor list | AP applies config via uci/ubus; controller computes neighbor data. |
| mTLS control agent, enrollment, health, signed image/sysupgrade, serial/TFTP only for initial conversion/brick recovery | Tiny AP agent; no Vector/Beats/OTel Collector. |
| Client auth/assoc/roam events, AP-local PMKSA/FT cache | AP -> controller; no heavy local DB. |
| Telemetry aggregation: AP/channel/client RSSI/SNR/rates/retries/airtime, `iw survey`, logs | Tiny OpenWrt-native collector; local aggregation/batching; no full `/sys` scraping. |
| Client beacon-report requests/collection, neighbor reports | hostapd `REQ_BEACON`/`BEACON-RESP-RX`, controller-pushed neighbor DB. |
| No broadcast/multicast on wireless/overlay paths; explicit unicast relays; zero RA throttling; DHCP still works | AP dataplane (eBPF/tc/nftables/hostapd/VPP depending model). |
| IPv4/IPv6 binding registration into EVPN (Type-2 MAC/IP); EVPN gateway does ProxyARP/NDP | AP learns/registers bindings; local-breakout APs also run the AP-local ARP/ND proxy. |

| **Four data plane modes per SSID** (tunnel_mode in profile): |
| Data plane modes per SSID (tunnel_mode in profile): |
| `local-breakout` — AP bridges directly; no tunnel; encryption by AP hw (CCMP, or GCMP where supported); ~0 μs; AP-local proxy handles ARP/ND and explicit DHCP/mDNS relay; generic wireless BUM is dropped |
| `vxlan` — AP decrypts with hw crypto (CCMP, or GCMP where supported); plain (unencrypted) VXLAN to controller; ~7 μs/pkt; controller routes; ProxyARP/NDP on controller |
| `ipsec+vxlan` — AP decrypts with hw crypto; plaintext VXLAN inside IPsec transport to controller; ~55-105 μs/pkt on MIPS (remote/untrusted underlay); controller routes; ProxyARP/NDP on controller |
| `gre` — AP forwards raw encrypted 802.11 frames in GRE (no hw decrypt, no TK install on AP); controller derives PTK from PMK and decrypts; AP CPU ~2 μs; PN managed by controller; Block Acks / RTS/CTS / PMF stay on AP (need TK); controller routes after decrypt; ProxyARP/NDP after decrypt; **enables GCMP/WPA3 on old MIPS APs that lack hw GCMP** — the AP just does GRE, the controller does AES-GCM in software |
| 1500-byte inner MTU over outer MTU >=1492; jumbo optional | reference AP/6 GHz with IPsec/VXLAN: outer fragmentation/reassembly; old APs no IPsec. |

Fit constraints on old APs (legacy MIPS AP (16 MB flash)/legacy MIPS AP (more RAM)) — likely fits, but measure:

- **16 MB NOR flash is probably enough with a custom image, not obviously a
  blocker.** OpenWrt kernel + ath10k firmware + full wpad/hostapd + iw/ubus/uci +
  VXLAN/BFD + C agent/collector + shared OpenSSL/libnl + CA certs should fit if
  built into the image with no LuCI, no extra packages, stripped binaries, and
  no static Rust/Vector/Beats. Earlier "won't fit" concern assumed static
  Rust + LuCI + heavy packages; with the C/shared-lib design, budget the actual
  image and verify. Flash becomes tight mainly with LuCI/opkg packages/static
  binaries.
- **RAM is the tighter old-AP limit:** legacy MIPS AP (16 MB flash) has 128 MB (legacy MIPS AP (more RAM) 256 MB);
  hostapd/ath10k firmware, VXLAN, BFD, agent/TLS and telemetry buffers compete.
  Avoid large caches/collectors; test 100 clients/radio.
- **CPU is the other real limit:** single-core 700 MHz MIPS; no IPsec required,
  but TLS/OTLP push, BUM drop, BFD, VXLAN encapsulation, beacon-report handling
  and telemetry aggregation can saturate it at high load. Old kernels may lack
  eBPF/JIT, making tc/nftables slower.
- **ath10k firmware/driver:** 11v/BTM is hostapd (not firmware), but 11r/FT,
  SAE/PMF, beacon reports and driver action-frame TX may require specific
  firmware and may be incomplete; no 6 GHz.
- **EVPN/FRR:** old APs should not run FRR. They are static/controller-programmed
  VXLAN endpoints and register client MAC/IP/IPv6 bindings to the controller over
  mTLS; the controller is the EVPN speaker/registry (FRR + FDB/Type-2 routes)
  and maps client -> AP/VTEP. APs do not need BGP/EVPN.
- **reference AP:** 4 GB eMMC / 256 MB RAM / dual A53 makes the full agent/IPsec/VXLAN
  feasible; 16 MB NOR is mostly bootloader/firmware, OpenWrt uses eMMC overlay.
- **6 GHz target (triple-band):** must meet the same lightweight agent + RNR +
  ~1 GbE practical IPsec (~940 Mbps; radio sum ~1,050) constraints; 1 GbE is
  sufficient, 2.5 GbE optional; no vendor offload assumption.

If a feature does not fit, first offload to the controller (neighbor/RNR,
channel/BTM decisions, EVPN gateway proxy ARP/NDP, telemetry aggregation), use a
smaller agent/collector, and strip the image; do not silently drop the feature.

Low-end AP-specific risks to validate early:

- **BUM drop without eBPF/JIT:** likely the hardest dataplane feature on
  single-core MIPS; tc/nftables/hostapd paths may be too slow at high rates.
  RA conversion is offloaded to the controller (`disable_dgaf=1` + unicast RA),
  so APs only need BUM drop + binding registration.
- **ath10k firmware feature gaps:** 11v/BTM is hostapd (validate action-frame
  TX); FT, SAE/PMF, beacon reports and `disable_dgaf` behavior may differ or
  require specific firmware; no OFDMA/MU-MIMO/Wi-Fi 6/6 GHz hardware.
- **VXLAN MTU on 1492 underlay:** old APs are exempt from IPsec, but VXLAN still
  adds overhead; inner 1500 requires outer fragmentation/reassembly unless local
  breakout or jumbo. CPU cost on MIPS.
- **No IPsec on old APs:** remote/untrusted underlay traffic is plain VXLAN
  unless IPsec is terminated elsewhere or local breakout is used.
- **128 MB RAM (legacy MIPS AP (16 MB flash)):** hostapd/ath10k + VXLAN + BFD + C agent/TLS/telemetry
  buffers may be tight at 100 clients/radio.
- **No A/B / no spares:** serial/TFTP only; a failed upgrade can take out the
  only coverage AP.
- **40k rejoin / 1s target and 100 clients/radio:** old MIPS CPU/TLS/FT may not
  meet high-density burst targets; load-test separately from reference AP.

## 4. Architecture

### 4.1 Single-controller mode (baseline)

```
                any IP underlay: IPv4 and/or IPv6,
                routed/NAT/L2, unmanaged switches,
                outer MTU >= 1492; no L2 assumption
                                |
                     +----------v-----------+
                     | Controller VM        |
                     | 4 GiB RAM / 40 GiB   |
                     |                      |
                     | wavetail glue/UI      |
                     | DashMap (live state/ |
                     |  keys) + ClickHouse  |
                     | FreeRADIUS/RadSec    |
                     | Vector (controller)  |
                     | FRR + VPP (optional) |
                     +----------+-----------+
                                |
                  mTLS control / RadSec / OTLP
                  + encrypted VXLAN/IPsec overlay
                                |
                 +--------------+--------------+
                 |              |              |
              +--v--+        +--v--+        +--v--+
              | AP  |        | AP  |        | AP  |
              | reference AP |        | reference AP |        | old |
              +-----+        +-----+        +-----+
```

**No managed switch is required.** Do not depend on switch VLANs, IGMP/MLD
snooping, DHCP snooping/option 82, port security, EVPN leaf switches, or
switch ACLs. **Do not assume L2 adjacency either:** the underlay may be routed,
NATed, IPv4-only, IPv6-only, or dual-stack. APs initiate outbound connections to
the controller endpoints (DNS SRV/static list; no broadcast discovery), and
BFD/control/RadSec/OTLP/VXLAN/IPsec all run over IP. Client
segmentation/isolation is done by the AP/controller overlay (VXLAN/EVPN) and
host firewalls, not by switches. A separate physical management network is
optional, not required.

Consequences of arbitrary IP underlay:

- Do not rely on AP-to-AP LAN broadcast/multicast (e.g. usteer peer discovery).
  The controller computes neighbor reports and coordinates 11k/11v via the AP
  agent/hostapd ubus; usteer/nrsyncd can be reused only where L2 adjacency
  exists, not as a requirement.
- Controllers must be reachable over IPv4 and/or IPv6; APs choose a reachable
  family. Certificate names/endpoints must work for both.
- Outer MTU is at least 1492, not 1500. The inner 1500-byte client MTU still
  applies; tunnel endpoints must fragment/reassemble the outer packet for a
  1492-byte path (see 5.8).

Everything is local. No etcd, Keeper, Patroni, PostgreSQL, SQLite, or witness.
Live state/keys live in the controller's in-memory DashMap; telemetry/logs/
history/accounting live in local ClickHouse. A controller failure loses live
state until the VM is restored (peer/AP cache can supply state); that is
acceptable for the single-controller mode.

### 4.2 Optional second controller (no witness, active/active forwarding)

> Authoritative locked HA/failover design: `docs/high-availability.md`. Where
> this section conflicts with that document, the locked design wins.

- **Both controllers forward traffic.** The simple, compatible pattern is
  **per-AP/per-VLAN sharding**: every AP/VLAN has one active controller, and
  the two controllers split the APs/VLANs between them. Both are actively
  forwarding, but a single flow uses one controller. If every AP/VLAN needs
  simultaneous ECMP paths to both controllers, use an anycast VTEP + EVPN
  anycast gateway; that is a separate, more complex data-plane mode and must be
  tested explicitly.
- **BFD between APs and controllers** is the fast liveness detector. Each AP
  runs a BFD session to both controllers (FRR `bfdd` on capable APs, or a tiny
  BFD responder in the AP agent on 16 MB devices). On failure, the AP removes
  the failed path and moves traffic to the survivor. BFD is only detection;
  the AP forwarding/control plane must actually switch the tunnel/FDB/route.
- Tune BFD for the VM/AP network (e.g. 150-300 ms transmit, 3x detection, with
  a conservative fallback); do not use aggressive timers that flap when the
  controller is busy with ClickHouse. Keep BFD/forwarding CPU priority separate
  from analytics. Also rely on IPsec IKE DPD or WireGuard keepalive for tunnel
  failure; do not assume BFD alone detects every failure mode.
- **Keys/config/state:** live current user/session/key state lives in a local
  in-process **DashMap** in the Rust controller. Each mutation is versioned
  (timestamp + controller ID/sequence) and published to the neighbor controller
  over mTLS; the peer applies idempotently (LWW per field/session), with a
  bounded retry backlog while disconnected and anti-entropy reconciliation on
  reconnect. No Raft/consensus, no KeyDB/Valkey, no SQLite/PostgreSQL, no
  witness. DashMap is memory-only: a restart loses local state unless supplied
  by the peer/AP cache; optional periodic snapshot/export can cover restart
  continuity. Per-session keys/TTLs and AP-local PMKSA/FT cache + reauth fallback
  are mandatory.
- **ClickHouse is not replicated** (no Keeper). Each controller has local
  ClickHouse; on failover, telemetry/accounting has a gap, which is acceptable.
  Current user/session tables are rebuildable; keys live in DashMap and are
  replicated by the peer-publish stream (in-flight/undelivered updates may be
  lost on a crash). If the survivor lacks a recent key, AP-local cache/reauth
  covers it.
- Both controllers may run FreeRADIUS for availability, using the controller
  DashMap/key cache. No shared DB primary is required. No fencing: when
  controllers reconnect after NTP sync, latest state wins; AP-local keys +
  reauth fallback cover missing keys.

### 4.4 Local state, NTP order, and anti-entropy merge

- **First join only:** bring up network -> sync clock from **external NTP
  sources first** -> **initial join/merge is gated on `chronyc tracking`
  reporting synchronized** (Leap status Normal, Stratum nonzero, offset within
  bound; reference not only an unsynchronized/peer source) -> only then compare
  time/offset with the peer (peer NTP is secondary/fallback, never trusted
  before external sync) -> exchange state digests/deltas over mTLS and merge.
  If `chronyc tracking` does not say synchronized, the controller stays local
  (serves its own state) and queues initial merge; no peer state is accepted.
  Both controllers must pass this gate on first join.
- **After joining:** do not gate ongoing merges on `chronyc tracking`. The
  controller stays joined and merges by timestamps; if clocks diverge after
  joining, that is an operational fault to alert/investigate, not a reason to
  stop syncing. Monitor chrony offset/skew and alert.
- **Merge granularity:** per client/session/field record with `updated_at`,
  source controller ID, local monotonic sequence/event ID, and optional expiry.
  Latest timestamp wins; ties break deterministically by controller ID/sequence.
  Keep event IDs/idempotency so retries do not duplicate. Use tombstones with
  expiry so deleted/disconnected state does not resurrect from a stale peer.
- **Conflict policy:** **latest state wins** per record/field by timestamp
  (deterministic tie-break by controller ID/sequence); no fencing and no
  operator promotion. Append both histories to ClickHouse. Keys are versioned
  per `(client, PMKID/session)`; latest valid record wins until expiry, and
  AP-local PMKSA/FT cache remains the immediate fallback if a key is missing or
  superseded. Mark conflicts for audit/re-auth where needed.
- **Protocol:** exchange per-entity version digests/watermarks; request only
  missing/newer records; apply in a transaction; persist watermark; repeat to
  convergence. Bound batch size/rate; validate schema; reject records from an
  unauthenticated peer or unsynced clock. This is anti-entropy, not continuous
  replication, and does not require fencing/quorum. **AP-originated telemetry/
  events are dual-pushed to both controllers** (idempotent event IDs, no sync
  needed); controller-originated events (RADIUS/EVPN) can be synced append-only
  by event ID or queried by CLI fan-out across both controllers while sync
  catches up.
- **Security:** peer links use mTLS; state is plain ClickHouse/files (no
  encryption at rest/LUKS); restrict file permissions/access; never merge keys
  from an unauthenticated peer; audit conflicts and rejected stale records.

### 4.3 Component choices (reuse first)

| Need | Reuse | Thin glue we own |
|---|---|---|
| AP OS / radios | OpenWrt, hostapd, wpa_supplicant, iw, ubus/uci/netifd | Minimal AP agent/collector; desired-state templates |
| 802.11k/v/r + RNR | hostapd/ubus (rnr/rrm_nr_set), FreeRADIUS; `usteer`/`nrsyncd` only where L2 allows | Controller-computed direct-neighbor graph/RNR/11k reports, conservative BTM settings, channel plan |
| RADIUS/EAP/RadSec | FreeRADIUS (proxy/`rlm_rest`/`rlm_detail`, RadSec) | Controller RADIUS proxy/key cache in DashMap; no SQLite/PostgreSQL |
| Keys / config state | ClickHouse `ReplacingMergeTree` (local per controller) | State/key tables, anti-entropy merge; no DB replication |
| Accounting/telemetry/logs | Vector **on controllers only** (OTLP/file -> ClickHouse) | VRL parsing for FreeRADIUS detail/AP metrics; no Vector/Beats on APs |
| Analytics / user state | ClickHouse single node (user/session history; latest via ReplacingMergeTree); optional Redis for live current state | TTLs, rollups, queries; Redis TTL/no-quorum HA if used |
| Web monitoring | Grafana optional (not currently deployed by Ansible) + ClickHouse datasource | Minimal admin UI for profiles/upgrades |
| EVPN/VXLAN | FRR + Linux VXLAN; optional VPP offload | Config generation; VPP integration spike |
| Provisioning/upgrades | OpenWrt ImageBuilder, `sysupgrade`/`owut`, `uci`/`ubus` | Rollout planner/health gates |
| Install/ops | Ansible, systemd, nftables, chrony, OpenSSL internal CA + certbot/ACME public HTTPS (no step-ca) | Roles/playbooks; certificate issuance/distribution over a secure channel |
| VPP | VPP (optional) | Tuned profile; integration with FRR/control plane |

No custom RADIUS/EAP stack, no custom OTLP/ClickHouse shipper, no custom
EVPN/VXLAN data plane, no custom graphing library.

## 5. Feature design

### 5.1 OKC / 802.11r key coordination

**Roles:** the **controller** is the control plane/key coordinator and owns
profiles, policy, current key state, AP key distribution, and peer anti-entropy.
**FreeRADIUS is a reused EAP/RADIUS/RadSec engine**, not the controller. The
controller proxies/coordinates with FreeRADIUS (e.g. RadSec/RADIUS proxy in
front of FreeRADIUS/upstream, or a FreeRADIUS REST/event integration) and caches
the resulting PMK/FT keys; do not assume FreeRADIUS is the authoritative
controller or that it pushes keys to APs by itself.

- **WPA2-Personal (PSK) and WPA3-SAE do not use RADIUS.** The controller
  distributes the SSID profile (including PSK/passphrase over mTLS) and
  consistent mobility domain/R0KH/R1KH IDs; APs derive PMK/FT keys locally
  (`ft_psk_generate_local` for FT-PSK). PMKSA caching/FT-SAE/FT-PSK keys stay
  local to the AP/client; no per-client controller key sync and no RADIUS.
  Test SAE/FT combinations on each driver.
- **Enterprise (802.1X) FT/OKC:** controller key service + FreeRADIUS/RadSec
  EAP engine. The controller can act as a **RadSec/RADIUS proxy** in front of
  FreeRADIUS/upstream: proxy EAP opaquely (no EAP termination), parse/rewrite the
  outer RADIUS packet, and intercept Access-Accept attributes containing the
  MSK/PMK keys (`MS-MPPE-Recv-Key`/`Send-Key`/EAP key attributes) and outer
  User-Name. It must decrypt/re-encrypt MS-MPPE attributes using the respective
  RADIUS shared secrets, validate Message-Authenticator/Response Authenticator,
  preserve EAP/State/Proxy-State across Access-Challenge, and protect against
  BlastRADIUS-style attacks. Inner identities in PEAP/TTLS are not visible
  without terminating EAP; record outer identity and get inner username from
  accounting/IdP if needed.
  The controller caches PMK/FT material in local ClickHouse key tables (on disk),
  derives/distributes per-AP PMK-R1 keys for FT-EAP, and serves cached PMK for
  OKC/PMKSA-caching on demand to the target AP (or candidate neighbors). No DB
  replication; APs keep
  local PMKSA/FT cache; optional best-effort mirror to a second controller;
  missing keys cause re-auth. **OKC is an 802.1X PMK-caching behavior:** the
  client presents a PMKID; the AP needs the cached PMK from the controller key
  service (or re-authenticates). For PSK, every AP derives the same PMK from the
  shared PSK, so no RADIUS/controller PMK cache is needed; for FT-EAP, the
  controller coordinates R0KH/R1KH (PMK-R0/R1). Test both FT-PSK and FT-EAP
  explicitly; verify that the upstream RADIUS actually returns MSK/PMK keys to
  the controller-as-NAS and how the controller pushes PMKSA/R1 keys to hostapd
  over the AP control channel (or RADIUS).
- **What syncs PMKSA:** only relevant to Enterprise 802.1X/FT-EAP. Not the
  telemetry or AP policy agent: the **controller key service** holds PMK/FT
  cache in ClickHouse key tables, delivers/derives PMKSA/FT keys to APs via its
  mTLS control channel or RadSec, and its state merges with the peer controller
  via anti-entropy after first-join NTP sync. APs cache PMKSA/FT locally in
  hostapd. PSK/SAE keys are derived locally and do not need controller sync.
  There is no AP-to-AP PMKSA protocol; on missing/conflicting key, fall back to
  AP-local cache or re-auth. FreeRADIUS is only the EAP/RADIUS engine; key cache
  lives in controller ClickHouse.
- **OKC is largely client-side** PMKSA caching; behavior varies by client.
  Do not promise cross-vendor identical OKC. Test Android/iOS/Windows/Linux/IoT.
  **11r/OKC is not truly seamless:** even with FT/OKC, expect ~1s downtime on
  Linux/wpa_supplicant in practice; wpa_supplicant is often stubborn and may
  roam right back. Roaming remains client-controlled; measure roam gaps and
  don't promise zero-downtime roaming.
- Key material stays on mTLS/RadSec paths and in the local ClickHouse key
  tables; never in logs/telemetry tables. **No encryption at rest and no LUKS**:
  store keys as normal ClickHouse rows/files, protected by OS permissions,
  host/VM access controls, and mTLS. Keys are current state; no need to back up
  PMKSA (clients re-authenticate); rotate certs/revoke lost APs.

### 5.2 Channel policy

- Thin planner in the control plane (constraint checks + heuristic/local search),
  using regulatory domain, AP capabilities, topology/neighbors, utilization,
  noise, retries, and manual locks.
- Regulatory domain is configurable per site/AP; default is ETSI/NL (channel 13
  allowed, DFS rules apply). 6 GHz channels only on 6 GHz APs once selected.
- Policies:
  - **High density:** 2.4 GHz 20 MHz with 1/5/9/13 where channel 13 is allowed
    (ETSI/NL yes; not US/CA); 5 GHz 20 MHz, non-DFS preferred with DFS fallback;
    6 GHz 20/40 MHz. Note 1/5/9/13 have adjacent-channel leakage; validate by
    survey.
  - **Roaming:** allow same/overlapping-channel clusters for zero-scan L2
    roaming; this increases co-channel contention, so make it a policy, not a
    high-density default.
  - **Low density:** widest supported channels (5 GHz 80/160, 2.4 GHz 40 where
    coexistence allows, 6 GHz 160/320 if supported).
- Dry-run/diff, apply one radio/channel at a time per RF neighborhood, keep a
  neighbor on the old channel during transition, health-check, roll back on
  regression. Avoid mass DFS CAC changes.

### 5.3 OpenWrt and upgrade coordination

- Reuse OpenWrt ImageBuilder and `sysupgrade`/`owut`; sign images, publish
  checksums. The controller is a rollout planner, not a new updater.
- **Upgrade groups/colors:** in the 1/5/9/13 2.4 GHz plan (ETSI/NL), the four
  channel colors form four AP groups; upgrade one color/group at a time, then
  soak/health-check before the next. 5 GHz/6 GHz coverage provides overlap.
  Hitless single-AP upgrade is not expected/required. Never take the only
  coverage AP for an area offline. BTM can nudge clients off an AP before its
  maintenance window, but because the old AP still beacons until taken down,
  expect some roam-back; take the old AP/radio down for the upgrade. Health
  gates: reachable, radios up, client reconnect/auth success, telemetry flowing,
  no reboot loop.
- Rollback is model-dependent. reference AP dual-partition behavior must be verified;
  old 16 MB APs need TFTP/serial recovery if an upgrade fails. Spares are out of
  scope, so recovery images and conservative canary/soak are mandatory; routine
  deployment is image/package + controller agent/Ansible, not serial/TFTP.
- Controller upgrades: single-controller mode has a short maintenance window;
  two-controller mode upgrades standby first, then fails over/upgrades primary.
  Keep DB migrations backward-compatible; back up keys first.

### 5.4 RADIUS proxying and accounting

- APs use RadSec (mTLS) to FreeRADIUS. FreeRADIUS must support proxying and
  upstream RADIUS/IdP variants (including RadSec where available); it does not
  terminate EAP in a Rust rewrite. "All should work" is handled by configuring
  FreeRADIUS upstreams, not hard-coding one IdP.
- Accounting is **zero-billing presence tracking** (who is on which AP/IP), not
  billing. FreeRADIUS `rlm_detail`/spool -> Vector VRL parse -> ClickHouse.
  Best-effort is acceptable; keep the spool bounded and dedupe where practical.
- Schema: session start/stop/interim, AP/SSID/NAS, username (pseudonymize or
  restrict access), station MAC, framed IP, overlay/VNI, octets, session time,
  terminate cause. Daily partitions, TTL 30-90 days (configurable).
- **RADIUS CoA/Disconnect (RFC 5176):** required for session policy changes,
  forced reauth, and admin disconnect. The AP is the RADIUS NAS; the controller
  sends CoA to the AP (with the AP's shared secret/RadSec) to change VLAN/role/
  session policy or disconnect. The AP applies the dynamic VLAN to the client;
  where VLAN→VNI mapping happens depends on tunnel mode: if the AP is the VTEP
  it maps VLAN→VNI and adds the VXLAN VNI; if the AP is a static tunnel endpoint
  to the controller/EVPN gateway, the controller maps VLAN/VNI to the EVPN
  segment. Prefer controller-side VLAN→VNI mapping for old APs; validate
  hostapd dynamic VLAN + CoA behavior on each AP.
- Upstream RADIUS outage: auth fails unless a deliberate local fallback exists;
  accounting spools/retries without blocking AP operation.

### 5.5 Telemetry and logs

- Reuse **Vector on controllers only** for OTLP/log/file ingest into ClickHouse.
  **Never run Vector, Beats/Filebeat, Logstash, or a full OTel Collector on
  APs.** AP side uses the smallest OpenWrt-native collector/agent that fits
  (C `wavetail-telemetry` apk) and sends small batches over mTLS. On 16 MB APs,
  test image size and RAM; no heavyweight agent stack.
- AP agents aggregate locally before sending; at 400 APs/80k clients, do not
  ship raw 30s per-client telemetry unchanged. Send 5-minute (or coarser)
  per-client quality rollups and 1-5 minute per-AP/channel rollups; raw
  high-frequency samples are short-lived. The C collector is a rewrite of
  `ap_node_exporter`; **push OTLP over mTLS** instead of Prometheus scrape/inbound
  HTTP (high-cardinality per-MAC series and NAT/L3 underlays make scraping a bad
  fit). Single-process event loop; no fork-per-connection. Deploy as a separate
  apk so it can be upgraded independently of the base image.
- **Dual-push to both controllers:** APs push OTLP telemetry/events to both
  controller endpoints (with idempotent event IDs and bounded local
  buffers/retry), so either controller can serve queries and failover has no
  telemetry gap; no controller-to-controller event sync is needed for AP data.
  Cost: 2x TLS/OTLP/ingest/storage and duplicate rows to dedupe by event ID.
  For old MIPS APs measure TLS/OTLP CPU; if too heavy, dual-push only
  events/logs/beacon reports and use primary/secondary for high-volume metrics,
  or batch/aggregate harder. ClickHouse dedupes/idempotently stores by event
  ID; dashboards/CLI query either controller (or both with dedupe).
- **Completeness audit before coding:** current `ap_node_exporter` covers
  classic station/survey metrics (signal, rates/MCS/VHT, retries, bytes,
  connected/inactive, authorized/authenticated/associated, channel busy/noise,
  TID stats) but is missing/outdated for HE/EHT/MLO per-link stats, airtime
  weight/metrics, TX duration, scan time, BSS color, newer nl80211 attributes,
  events/association transitions, IP/EVPN bindings, 11k beacon-report capture
  via ubus (`rrm_beacon_req`/`beacon-report` notifications), and
  OTLP/mTLS/config/service packaging. Update `nl80211.h` from the target
  kernel/OpenWrt headers and audit each metric against the design's required
  list.
- **ubus vs libnl:** libnl is not complete for hostapd/control-plane data. Use
  both: **prefer libnl** for raw driver/radio/station/survey counters
  (continuous, low-level), and hostapd ubus for hostapd-only data: per-client
  auth/assoc/authorized/capability flags, RRM/extended capabilities, signature,
  VHT/HE capability data, per-client `airtime` rx/tx, BSS RRM/WNM counters, DFS
  CAC status, BSS airtime/utilization, `get_status`/`get_clients`, beacon-report
  notifications, auth/assoc notifications, and WPS status. Ubus control methods
  (`rrm_beacon_req`, BTM, `del_client`, `update_airtime`, `switch_chan`, etc.)
  belong to the control agent, not the telemetry daemon.
- **Split daemons:** keep telemetry read-only and separate from policy/control.
  - `wavetail-telemetry` (C apk): libnl metrics + ubus read/subscriptions
    (`get_clients`/`get_status`, beacon-report/auth/assoc notifications),
    aggregation, OTLP/mTLS push. No config changes, no BTM, no beacon-request
    scheduling, no network/steering actions.
  - `wavetail-agent` (separate apk): enrollment, desired-state/UCI/hostapd apply,
    beacon-report request policy (low-SNR every 15 min, 3-strike blacklist,
    optional all-clients mode disabled for high density), BTM, BFD, EVPN
    binding registration, upgrades, and other control/policy actions.
  - This keeps least privilege/reliability: a telemetry crash doesn't break
    policy/control, telemetry can't change network state, and each apk upgrades
    independently. Correlate telemetry by MAC/BSSID/timestamp; do not duplicate
    hostapd policy state from libnl.
- Collect curated metrics: CPU/mem/load, interface counters, thermal, uptime,
  flash, `iw survey dump` channel utilization, station RSSI/SNR/rates/retries/
  inactive time, BSS/radio state. Snapshot full `iw phy`/`/sys` inventory on
  boot/change, not as a time series. Do not scrape all of `/sys`.
- Retention: raw 11k neighbor/client beacon reports 15 minutes in production
  (7 days in development); convert to quality data within 15 minutes. Per-client
  and per-AP/per-channel quality data 30 days. 5-minute per-client rollups for
  30 days at 80k clients are ~690M rows; narrow schema/compression must fit
  ~10-20 GiB. If full-resolution 30-day data is required, external ClickHouse/S3.
- ClickHouse tuning: single node, low memory limit, short TTL, no
  uncompressed cache, small mark cache, rollups; cap journald and Vector buffer.
- 802.11k/FTM scope is **neighbor reports, client beacon reports, and
  FTM/NGP range reports only; no raw beacon frames**:
  - **Neighbor reports + RNR:** controller computes the direct-neighbor graph
    and pushes BSSID/SSID/op-class/channel/co-located/6 GHz parameters to each
    AP; hostapd/ubus generates 11k Neighbor Reports and RNR. Do not rely on
    AP-to-AP discovery over L3/NAT. Verify RNR in both Beacon and Probe
    Response on the selected 6 GHz AP/hostapd build.
  - **Client beacon reports:** hostapd `REQ_BEACON`/`BEACON-RESP-RX`; client
    support is inconsistent (many clients only answer table mode, often empty).
    Store reporter, BSSID, channel, RCPI, report mode, timestamp; sample/rate
    limit; convert to quality data within 15 minutes and drop raw after 15 min
    in production. These reports also feed positioning/Tx-power tuning (5.9),
    but sampling must be bounded (do not poll every client continuously).
    **The C telemetry collector subscribes to ubus** `beacon-report`
    notifications (address, token, rep-mode, op-class, channel, RCPI/RSNI,
    BSSID, start-time/duration, report blob). The **control agent** calls
    `hostapd.<iface>.rrm_beacon_req` (`addr`, `mode`, `op_class`, `channel`,
    `duration`, etc.); hostapd already parses the management action frames.
    No libnl raw action-frame registration or Prometheus scrape needed.
  - **FTM/NGP range reports:** the locate path requests the 802.11k FTM
    Range Report (`hostapd.<iface>.rrm_range_req` with the FTM-capable
    same-SSID responder BSSIDs) together with the beacon request, never as a
    fallback. Hostapd emits a `range-report` ubus notification with the
    parsed Range Entries; the agent normalizes 1/4096 m and the error
    exponent to millimetres and posts `/v1/agent/range-report`. The
    controller fuses RCPI and range terms in the same wall-aware grid. The
    wire/estimator path accepts `method="ngp"` (802.11az) as well as `"ftm"`
    (802.11mc); current hostapd/ath12k only implements the 802.11mc responder
    path.
  - **Beacon-report policy (control agent/controller):** for every associated
    client with low SNR, request a report at most every 15 minutes if the client
    advertises support; if a client produces no usable report three times (no
    response, empty/table-only unusable), blacklist it from further requests
    (with a cooldown/clear on reassociation or config reset). Optional
    all-clients mode can request reports for all clients, with a policy switch
    to disable it for high-density WLANs/profiles. Never request for every
    client continuously in high density.

### 5.6 Conservative 802.11v BTM

- Controller-driven via hostapd/ubus (does not depend on AP-to-AP L2
  broadcast/multicast). `usteer`/`nrsyncd` can be reused only where L2
  adjacency exists, not as a requirement. Use passive BTM (`aggressiveness=1`/
  no disassociation imminent) or hostapd `BSS_TM_REQ` from a thin policy hook.
  Start in decide-and-log/shadow mode where possible.
- Default off per SSID/client; require sustained poor goodput, a clearly better
  candidate (RSSI/SNR/rate/load, same SSID/security, 11k-known), client 11v
  capability, hysteresis, cooldown (e.g. one BTM/hour), no ping-pong, no
  forced disassociation. Log responses. Expect client roam-back and ~1s
  disruption even with 11r/OKC; BTM is advisory, not seamless mobility.
- **wpa_supplicant's BSS selection is its own model:** it is not overly sticky,
  but 11v/BTM does not change its selection rules. A client may honor BTM and
  then move right back on the next scan if the old AP still beacons (or old scan
  results remain valid). BTM is useful to vacate an AP before maintenance, but
  take the old AP/radio down for the upgrade; don't expect BTM alone to keep it
  away.
- **BTM needs a candidate list/neighbor report:** a BSS_TM_REQ without a
  neighbor report/candidate list is not a useful hint — if the client has no
  scan results for the target, it may not move at all. Include the candidate
  BSSID/channel/op-class/preference list in the BTM request; still expect some
  clients to ignore it or lack scan data. 11k beacon-report requests can help
  populate scan data but are not guaranteed.
- 6 GHz steering is a target feature, but requires 6 GHz APs and reliable
  capability detection; treat as experimental until hardware is present. Many
  clients do not advertise 6 GHz while on 5 GHz.

### 5.7 Provisioning, profiles, UI

- Bench flash OpenWrt image with minimal bootstrap config, IP addressing
  (IPv4/IPv6), controller discovery (DNS SRV/static list; no broadcast/L2
  dependency), one-time enrollment token, mTLS enrollment. No password SSH in
  production.
- Desired-state profiles compiled to UCI/hostapd; validate/apply/rollback; no
  arbitrary remote shell.
- **SSID profile:** SSID, bands, security (WPA3/Enterprise/WPA2, FT, PMF),
  RADIUS profile, overlay/VNI, isolation, limits, steering/11k/v/r, scheduler,
  portal. Secrets stored in controller ClickHouse/config, write-only in UI,
  audited; no encryption at rest.
- **WLAN/radio profile:** channel policy, **channel width configurable per
  radio (20/40/80/160/320 MHz where supported; high-density default 20 MHz,
  low-density widest)**, Tx power, rates, airtime fairness, country/DFS, SSID
  bindings, **tunnel mode (per WLAN profile: local breakout or tunneled
  overlay)**, proxy ARP/NDP, multicast handling, upgrade channel. Wide 80 MHz
  channels are a low-density/office choice, not a high-density default.
  - **OFDMA and MU-MIMO:** selectable, **enabled by default** (driver/hostapd
    support permitting).
  - **Rates:** 802.11b rates are not enable-able; minimum data rate selectable,
    default 6 Mbps, high-density profile default 12 Mbps.
  - **DTIM:** configurable, default 5.
- UI: thin Rust admin UI for profiles/upgrades + **Grafana** for monitoring
  (ClickHouse datasource). OIDC/RBAC/audit; OIDC provider configurable
  (external OIDC or a lightweight internal OIDC service on the controllers);
  local assets/CSP. No custom chart stack.
- **CLI:** required for operations/debugging (secure local/admin access);
  no multi-tenant UI at this time.
- **Floorplan/RF view:** AP floorplan with RF quality overlay and a
  maintenance-window warning before a quick scan of a selected AP (5.9).

### 5.8 EVPN/VXLAN, active/active forwarding, BFD, BUM drop, client MTU 1500

> Authoritative locked HA/failover/high-density design:
> `docs/high-availability.md`. In particular, the locked design uses per-client
> ownership with ProxyARP/ND, DHCP proxy, exact-copy per-client unicast RAs,
> unknown-unicast drop, and EVPN for unicast ownership/upstream health rather
> than BUM/ESI-LAG/DF forwarding. Where this section conflicts, the locked
> design wins.

- **There is no broadcast/multicast on wireless or overlay paths.** Drop
  broadcast, unknown unicast, and multicast at the AP and controller overlay;
  do not flood/replicate BUM across VXLAN or the flat underlay. Do not use
  generic multicast-to-unicast conversion; deliver only explicit per-client
  unicast relays/proxies where required.
  - **Explicit unicast relays are the only path to wireless clients.**
    `disable_dgaf=1` on APs is allowed and breaks IPv6 multicast (including
    multicast RA); the controller/EVPN gateway compensates by sending a
    **unicast RA per known client, spoofed from the real router** (same source
    L2/L3 and RA payload) using a **per-client timer**. Local-breakout APs relay
    RA and multicast NA as per-client L2 unicast copies and relay
    policy-filtered mDNS the same way. Do not convert arbitrary multicast
    (NS/NA/SSDP/DHCP/other) to unicast.
  - **Only known unicast RA refreshes and unicast RA replies pass.** Unknown
    unicast/multicast RA is dropped; known unicast RA refreshes and unicast RA
    replies (e.g. reply to RS) are forwarded unchanged.
  - **Zero RA throttling.** Do not rate-limit, coalesce, suppress, proxy-rewrite
    intervals/lifetimes, or otherwise throttle RAs. The per-client timer must
    preserve the router's RA cadence and contents; every RA refresh is delivered
    to each known client (source/payload unchanged except unicast L2 delivery).
    Do not use generic `multicast_to_unicast` for everything.
  - **DHCP must still work** (relay/proxy or hostapd/AP handling). mDNS is
    policy-filtered through the controller's per-device lookup-area whitelist;
    passive mDNS inventory is kept for visibility. **SSDP is never proxied,
    whitelisted, or flooded**; generic BUM is dropped on local breakout too.
  - **ProxyARP/ProxyNDP belongs in the EVPN/VXLAN gateway/controller, not on the
    AP.** The AP registers the client's IPv4/IPv6 binding in EVPN (Type-2 MAC/IP
    via ARP/ND/DHCP/control-plane learning); the EVPN gateway does ARP/ND
    proxy/suppression so those broadcasts/multicasts do not need to reach the
    AP. Local-breakout APs are the exception: they run an AP-local ARP/ND proxy
    because there is no controller/gateway path. Old MIPS APs only need to
    register bindings on tunneled paths.
  - No switch IGMP/MLD/DHCP snooping or BUM suppression is available on an
    unmanaged switch; AP/controller dataplane must enforce this itself
    (eBPF/tc/nftables, hostapd/AP dataplane, or VPP). Old MIPS APs may need a
    lite profile; test RA/ND/DHCP rates and CPU.
- **Client MTU is exactly 1500, for IPv4 and IPv6, including remote APs with
  IPsec in the middle.** This is a hard data-plane requirement, not a
  TCP-MSS-clamping trick.
  - Do not lower the client MTU via DHCP, IPv6 RA MTU options, or ICMPv6
    Packet Too Big. The client must be able to send/receive 1500-byte IP
    packets (IPv4 payload test and IPv6 1500-byte packet test).
  - Use **IPsec transport mode with VXLAN** (not tunnel mode, which would add
    another IP header). VXLAN encapsulation itself is cheap (add headers); the
    expensive parts are crypto and any fragmentation/reassembly.
  - **Plain VXLAN overhead is 50 bytes (IPv4) / 70 bytes (IPv6)**, including the
    inner Ethernet header. With IPsec transport mode the combined overhead
    baseline is **92 bytes (IPv4) / 112 bytes (IPv6)** (actual ESP/AEAD/padding
    depends on cipher/profile), so a 1500-byte inner client packet needs
    ~1592/1612 bytes of outer path MTU.
  - **MTU-fit warning:** compare the configured tunnel/client MTU plus overhead
    (50/70 plain VXLAN, 92/112 with IPsec transport) against the configured
    underlay/path MTU. Whenever the configured underlay/path MTU is smaller than
    the required tunnel MTU, **warn that reassembly/fragmentation is needed**;
    do not silently accept it. Offer jumbo MTU or explicit fragmentation/
    reassembly as the choice.
  - If the underlay supports jumbo MTU (1600-1700+), use it; fragmentation cost
    is zero. **Do not require jumbo frames or managed-switch MTU configuration.**
  - If jumbo is unavailable and the profile is allowed to fragment, outer
    fragmentation/reassembly at the tunnel endpoints is required: the
    AP/controller encapsulates the full inner 1500-byte packet, fragments the
    outer packet to the path MTU (>=1492), and the peer reassembles
    before/around IPsec/VXLAN decapsulation. Must work for IPv4 and IPv6
    outer/inner packets and remote APs over IPsec.
  - Validate both kernel XFRM/VXLAN and VPP paths; if the kernel path cannot
    preserve inner 1500 over a 1492-byte underlay with IPsec, use VPP's
    fragmentation/reassembly or another tested endpoint. Do not ship until
    IPv4, IPv6, TCP, UDP/QUIC, and ICMPv6 work at 1500 MTU with remote IPsec.
  - Do not rely on TCP MSS clamping alone; it does not cover UDP/QUIC/ICMPv6
    and does not preserve the 1500-byte client MTU requirement.
- **VXLAN is not encrypted.** Use IPsec/IKEv2 (strongSwan) or WireGuard.
- **IPsec per AP tiering:**
  - **Old MIPS APs (legacy MIPS AP (16 MB flash)/legacy MIPS AP (more RAM)):** do **not** need to re-encrypt with
    IPsec. Use local breakout or plain VXLAN over a trusted underlay, or
    terminate IPsec elsewhere; do not load strongSwan on them.
  - **Per-radio sizing:** ~150 Mbps for 2.4 GHz, ~450 Mbps for 5 GHz VHT80;
    6 GHz benchmark and budget >=450 Mbps (HE160 may be higher). So dual-band
    reference AP target ~600 Mbps (150+450); triple-band radio sum ~1,050 Mbps
    (150+450+450), practical target ~1 GbE line rate (~940 Mbps). **1 GbE is
    sufficient; 2.5 GbE optional.** Test with `iperf3`, AES-GCM ESP, inner
    1500-byte IPv4/IPv6 MTU over outer path MTU >=1492, CPU headroom and loss.
  - **reference AP (MediaTek MT7981A):** has an EIP97 crypto engine, but mainline
    OpenWrt `crypto-safexcel`/offload support has had reliability issues. Treat
    ARMv8 Crypto Extensions software IPsec as the baseline and benchmark; do
    not depend on EIP97 offload until proven stable on this image.
  - **Future 6 GHz target (if Qualcomm-based):** mainline OpenWrt generally has
    no vendor NSS IPsec offload; NSS/QSDK offload is out-of-tree/community and
    support varies by firmware. Baseline is ARMv8 CE software IPsec; benchmark
    ~1 GbE practical (~940 Mbps; radio sum ~1,050) on the selected triple-band
    model (~600 Mbps for dual-band reference AP). Do not assume offload.
- **Aggregate note:** 400 APs x ~600-1,000 Mbps = 240-400 Gbps if all APs max
  out (typical is ~40 Gbps at 1 Mbps/client). The controller data plane must
  scale with VPP/DPDK or dedicated data-plane VMs; the 4 GiB/40 GiB control
  plane is not the 240-400 Gbps data plane.
- **Why VXLAN over GRE:** VXLAN is the standard EVPN data plane (FRR/VPP/
  Linux) and integrates with EVPN Type-2/anycast gateway/ARP-ND suppression.
  GRE/GRETAP has slightly lower overhead (~24/44 bytes vs 50/70), a 32-bit key
  field (not a standard EVPN VNI), and protocol 47 is often filtered. Typical
  deployments have all broadcast filtered and users in one VLAN, so per-WLAN
  VNI/tenant separation is not the deciding factor; VXLAN wins on standard
  EVPN/anycast/ecosystem. Do not use unencrypted NAT traversal as a reason: if
  NAT traversal is needed, crypto (IPsec NAT-T/WireGuard) is required anyway.
  GRE/GRETAP only makes sense for a simple point-to-point L2 tunnel without
  EVPN.
- **Default data plane:** Linux kernel VXLAN + FRR EVPN (mature, no extra
  daemon). Controllers are VTEPs/EVPN speakers and the **anycast gateway**
  (shared gateway MAC/IP, anycast VTEP); old APs are static VXLAN endpoints to
  the controller pair and do **not** run FRR. Each AP registers client
  MAC/IP/IPv6 bindings with the controller over mTLS; the controller maps
  client -> AP/VTEP, programs FDB/EVPN Type-2 routes, and handles ProxyARP/NDP.
  No EVPN/VLAN support on switches is needed. Tunneling is selected per WLAN
  profile (local breakout or tunneled overlay), not globally.
- **Static VXLAN + anycast:** APs do not need EVPN/BGP to use the controllers'
  anycast gateway. Each AP has two static VXLAN paths/tunnels (one to each
  controller, or to the anycast VTEP IP) with BFD; the controllers share the
  gateway MAC/IP and advertise EVPN anycast routes. On controller failure, BFD
  moves the AP to the survivor while clients keep the same gateway MAC/IP.
  APs only need static remote VTEP config/FDB + binding registration; verify
  asymmetric/ECMP behavior and anycast VTEP reachability on the target kernel.
- **Per-WLAN placement:** the controller can attach a WLAN to an **EVPN
  segment** (gateway may live elsewhere; controller is VTEP/EVPN speaker) or to
  a **VLAN**. VLAN attachment can cause client MAC moves when roaming between
  APs/controllers; EVPN MAC mobility handles it, but expect transient MAC-move
  churn. Gateway-on-controller uses anycast gateway; gateway-elsewhere does not
  require controller anycast gateway for that segment.
- **Active/active forwarding:** with two controllers, both forward client
  traffic. Default: shard APs/VLANs across both controllers (both active, one
  active path per AP/VLAN); failover via BFD moves the failed AP/VLAN to the
  survivor. For simultaneous per-flow paths, use anycast VTEP + EVPN anycast
  gateway and test state/convergence carefully. Do not use VRRP active/standby
  for forwarding if active/active is required.
- **BFD with APs:** APs need a BFD peer to each controller. reference AP can run FRR
  `bfdd` or a small BFD responder; old APs should use a tiny BFD responder in
  the agent rather than pulling in FRR. BFD detects failure; the AP must also
  withdraw/redirect the VXLAN/IPsec path. Use BFD + IKE DPD/WireGuard keepalive
  and test failure of: controller VM, VPP process, IPsec SA, and underlay link.
  Keep BFD/forwarding off the ClickHouse/analytics CPU/memory budget.
- **Data-plane convergence:** for fast L2/L3 failover without client-visible
  MAC/IP changes, use anycast gateway MAC/IP and EVPN MAC/IP state; otherwise
  expect ARP/ND refresh or a brief reconnect. Test established TCP sessions
  across failover. On controller loss, EVPN/BGP withdraws routes and the AP
  moves to the survivor; local ClickHouse/telemetry can be lost.
- **VPP offload (optional):** VPP can accelerate VXLAN/IPsec forwarding using
  1-2 extra vCPU and a small memory/hugepage budget. Be aware that dynamic
  FRR EVPN -> VPP programming is not a solved out-of-the-box path in common
  stacks; validate one of:
  - kernel VXLAN + FRR for EVPN control plane, VPP only for IPsec/forwarding; or
  - VPP VXLAN with controller-programmed/static FDB; or
  - a VPP+EVPN integration (e.g. BIRD `vppevpn`/custom sync) as a separate spike.
  Do not assume VPP gives dynamic EVPN for free. BFD can run in the control
  plane; VPP forwarding must be programmed to follow the failover decision.
- **ARP/ND suppression:** Linux bridge `neigh_suppress` on VXLAN ports works only
  with populated MAC/IP bindings (EVPN Type-2 routes/neighbor table). Pure L2
  traffic often does not populate IP; without switch DHCP snooping, use DHCP
  server/lease integration, ARP/ND gleaning, or probing. Not automatic.
- **AP-local ProxyARP/ProxyNDP:** avoid if possible. Prefer EVPN gateway ARP/ND
  suppression with the AP registering IPv4/IPv6 bindings in EVPN; APs should
  not need to answer ARP/ND. Test binding registration/EVPN Type-2 and old MIPS
  CPU cost.
- **No broadcast/multicast on wireless/overlay paths:** suppress BUM and use
  explicit per-client unicast relays/proxies only; do not use generic
  `multicast_to_unicast`. Local-breakout APs relay RA/multicast NA and
  policy-filtered mDNS as unicast copies. mDNS policy is per-device
  lookup-area; passive inventory does not imply forwarding. **SSDP is never
  proxied, whitelisted, or flooded.** Do not rely on switch IGMP/MLD snooping.
  DHCP must still work; ARP/ND is handled by EVPN gateway suppression with
  AP-registered IP/IPv6 bindings, or by the AP-local proxy on local breakout.
- **IP inventory:** EVPN Type-2 MAC/IP routes + DHCP server/leases + ARP/ND
  tables + probing, plus passive mDNS inventory and DHCP/mDNS fingerprinting
  from proxy-observed traffic; best-effort, privacy-sensitive. No switch DHCP
  snooping dependency; local-breakout APs insert DHCPv4 option 82 and DHCPv6
  Interface-ID for upstream DHCP logging.
- **ProxyARP/ProxyNDP:** EVPN gateway/controller proxy handling must not break
  IPv6 Neighbor Discovery or send RA MTU values below 1500. AP registers
  IPv4/IPv6 bindings in EVPN; test with 1500-byte IPv6 packets and ND/NS/NA
  under the tunnel.

### 5.9 Positioning and transmit-power tuning

Goal: approximate client position relative to APs, then tune **AP transmit
power** to improve coverage/overlap/roaming without creating sticky clients or
co-channel interference. This is approximate RSSI lateration/fingerprinting,
not precise multilateration; report confidence, not fake meters.

**Floorplan/RF view**

- AP floorplan feature showing APs, coverage/RF quality overlays, and client
  density/quality estimates.
- Option to run a **quick scan on a selected AP** only during a maintenance
  window, with an explicit warning (scan disrupts the AP/radio); no continuous
  off-channel scanning in high density. Dedicated monitor radios are optional,
  not required.

**Inputs**

- Known AP coordinates (floorplan/site model) and per-AP/band/channel antenna,
  Tx-power, and calibration data.
- Client beacon reports (RCPI to multiple BSSIDs) requested via hostapd
  `REQ_BEACON`/`BEACON-RESP-RX`; neighbor reports are AP-to-AP topology, not a
  client fix.
- 802.11mc FTM Range Reports (802.11-2020 §11.10.9.11) requested via hostapd
  `rrm_range_req`/`range-report` ubus notification. Ranging and RRM beacon
  reports are always requested together for a locate request and fused in the
  same wall-aware chi-square grid; neither is only a fallback for the other.
  802.11az NGP uses the same controller wire/estimator path (`method="ngp"`),
  but hostapd v2.12/ath12k currently only implements the 802.11mc responder
  path; mt76 APs do not advertise FTM responder support.
- Associated-AP station stats (RSSI/SNR/rates/retries) and, optionally, AP
  probe-request hearing maps. Neighbor APs cannot hear associated client data
  unless monitoring/probing; do not assume multi-AP AP-side RSSI for free.
- At least 3 non-collinear APs with fresh reports for a 2D fix; otherwise fall
  back to a cell/zone/nearest-AP estimate. Reject stale/outlier reports and
  downweight table-mode/unknown-age reports. FTM/NGP ranges carry their
  reported maximum error into the likelihood; cross-floor range geometry is
  not yet modelled separately.

**Sampling and scale**

- 80k clients cannot all be polled continuously. Sample a rotating subset of
  capable clients per AP (e.g. a few per minute), request reports only when
  needed (roaming/power-tuning/troubleshooting), and aggregate positions into
  5-minute/zone/AP-pair quality data. Raw reports keep 15 min prod / 7 days dev;
  position/quality aggregates 30 days.
- Client support varies (many only answer table mode and may return empty).
  Never block steering/power decisions on a beacon report that may not arrive.
- Position estimates are privacy-sensitive: pseudonymize/access-control, keep
  retention short, and avoid exposing raw client locations broadly.

**Tx-power tuning (conservative, aggregate, shadow first)**

- Do not chase individual clients by raising power. Tune per AP/radio over
  aggregate windows using coverage holes, cell-edge RSSI, neighbor overlap,
  co-channel overlap, retries/airtime, and client distribution.
- **Normal auto-tuning runs at most once per day.** Start in shadow mode to
  evaluate whether the positioning signal is useful before enabling changes.
- **Event-driven exceptions:** when a batch of APs on one channel goes down for
  upgrades, neighboring channels/APs increase Tx power to compensate; if one AP
  fails, its direct neighbors increase power. Restore normal levels after the
  event; apply one radio at a time, cap step size, respect EIRP/regulatory
  limits, verify health, and roll back on regression.
- Lower power when an AP covers clients far outside its intended cell and
  neighbors already cover them well; raise power only when there is a real hole
  with no neighbor coverage. Remember the AP cannot raise the client's uplink
  power: raising AP Tx power may improve downlink without fixing weak uplink.
- Keep neighbor overlap for roaming (at least one neighbor above the roam
  threshold), respect regulatory max EIRP and per-band minimums, step slowly
  (1-3 dB), add hysteresis, and verify health after each change.
- Separate 2.4/5/6 GHz policies; 6 GHz power is only relevant once 6 GHz APs
  exist. High-density channel policy and Tx-power tuning interact: co-channel
  interference may require channel changes, not just more power.

### 5.10 Client session, association, and IP timeline

Track per-client state transitions and timings, correlated across AP, RADIUS,
DHCP, and IPv6:

```
seen -> auth_started -> auth_ok/auth_fail -> assoc -> connected/authorized
     -> ipv4_assigned -> ipv6_assigned -> disconnected(reason)
```

- **Authentication:** timestamps/success/failure from FreeRADIUS
  Access-Request/Accept/Reject for Enterprise; hostapd/ubus events for
  PSK/SAE/FT/OKC. Record auth method/FT/OKC/PMKSA indicator, not keys. For PSK
  there may be no separate RADIUS auth event; record what hostapd exposes.
- **Association/connection:** hostapd/ubus `AP-STA-CONNECTED`/
  `AP-STA-DISCONNECTED` and station state; association vs 4-way-handshake
  timings where the driver exposes them. If only connected/disconnected is
  available, record that granularity explicitly rather than inventing
  intermediate timestamps. Record AP/BSSID/SSID/band/channel, disconnect
  reason, and roam previous-AP -> new-AP with gap.
- **IPv4 assignment:** DHCP relay/proxy/server events (Discover/Offer/Request/
  Ack/Nak/Release) or DHCP server lease integration; record IP, lease time,
  server, transaction ID, assignment timestamp. Static IPs are detected via
  ARP/ND/EVPN/inventory and marked `static/unknown`.
- **IPv6 assignment:** DHCPv6 relay/proxy/server events (Solicit/Advertise/
  Request/Reply/Renew/Rebind/Release) and/or RA prefix + ND/NS/NA/DAD
  observation (the AP/controller already handles RA conversion and ND proxy).
  Record addresses/prefixes, lease/lifetime, source (DHCPv6/SLAAC/ND/static),
  and confidence. Privacy/temporary addresses rotate; do not assume one stable
  IPv6 address. If traffic is local-breakout and the controller sees neither
  DHCPv6 nor ND, mark IPv6 unknown rather than guessing.
- **Timings/event sources:** no single component has the whole timeline.
  - AP (RADIUS NAS) knows 802.11 auth/assoc/connected/disconnected, BSSID/SSID,
    RSSI/beacon reports, capabilities, AP-local PMKSA/FT state, and the RADIUS
    Access-Accept/Reject result/timing + outer User-Name/EAP messages; it also
    receives the PMK/keys in Access-Accept. Inner PEAP/TTLS username is not
    visible without terminating EAP.
  - Controller (RADIUS proxy) sees the forwarded Access-Request/Accept/Reject
    timing, outer User-Name, captures PMK/FT material from MS-MPPE/key
    attributes, sends CoA, and — in tunnel mode / EVPN gateway — sees EVPN
    Type-2 IPv4/IPv6 bindings, DHCP snooping, and accounting. It does not know
    802.11 auth/assoc without AP events; the AP and controller share RADIUS
    visibility, but neither sees inner EAP identity without EAP termination.
  - Correlate by client MAC/BSSID/session ID/timestamp; use first EVPN Type-2
    IPv4/IPv6 binding as a proxy for DHCP/SLAAC assignment where exact
    DHCP/ND timestamps are unavailable. Store UTC timestamps from AP/controller
    with NTP skew checks; keep receipt time separately; mark unknown fields.
    Events split across controllers need the anti-entropy/fan-out path in 4.4
    so diagnostics work across both.
- **DHCP snooping on controllers (tunneled VLANs):** observe DHCPv4/DHCPv6
  relay/proxy traffic and build binding tables/EVPN IP bindings; no switch
  snooping dependency. Target: 40k clients rejoin within ~1 second (FT/OKC/
  PMKSA cache, DHCP/EVPN binding reuse, RADIUS scale; validate under load).
- **Airtime telemetry:** track per-client and per-AP/channel airtime, retries,
  rates, RSSI/SNR, channel busy; **no DPI/application visibility** (don't spend
  CPU on it).
- **Storage/data model:** the Rust controller holds live current user state and
  keys in an in-memory **DashMap** (fast point updates/TTL, per-field/versioned
  LWW), publishing mutations to the neighbor controller over mTLS with bounded
  retry/backlog and reconnect anti-entropy. **ClickHouse** holds user/session
  telemetry, logs, AP telemetry, quality data, and history (TTL/rollups on
  disk). CLI/Grafana query ClickHouse for history/analytics and the controller
  API/DashMap for live lookups. Do not put the whole ClickHouse data directory
  (20-25 GiB logs/telemetry/quality) on tmpfs in a 4 GiB VM. **No
  SQLite/PostgreSQL/KeyDB/NATS KV:** keys/config/current state in DashMap
  (memory-only; optional snapshot/export); telemetry/logs/history in ClickHouse.
  Peer publish is async: monitor NTP, use per-session key TTLs, and keep AP
  cache + reauth as fallback. The other controller has its own DashMap/keys.
  - **Concurrent same-key writes:** LWW replaces the whole key/value; if the
    value is a user JSON blob built by read-modify-write, one controller's
    update (e.g. IPv4 vs IPv6/association/timing) is silently lost. Do not model
    the user as one mutable JSON key. Use per-field keys (or hash fields with
    per-field versions) so only the same field conflicts, or keep DashMap as a
    current-state cache materialized from append-only ClickHouse events.
    PMK/PMKSA is **latest-wins per `(client, PMKID/session)` with TTL**.
    Association/AP/current-IP fields can be latest-wins per field.
    `first_ipv4_ts`/`first_ipv6_ts`/`t_first_*` are diagnostic; same-ms ties
    don't matter, and exact first timestamps can be derived from the ClickHouse
    event log if needed (min/first), rather than making every field conflict-free.
    During partition/failover both controllers may write the same field; LWW
    conflict/loss is expected for diagnostics and keys are protected by
    per-session IDs/TTL + AP cache/reauth.
  - **Per-field updates vs whole-row replace:** `ReplacingMergeTree` replaces
    whole rows for the same key, so a column update must either emit the full
    current row from in-memory state or be modeled as per-field rows. Don't
    update one column with a partial row and expect other columns to survive.
    Deletes are whole-row/tombstone (client/session); individual IP leases should
    have their own TTL/delete.
  - **IP addresses:** use a separate `client_ip` table keyed by
    `(client_id, ip, family)` with `first_seen`, `last_seen`, `lease_expiry`,
    `source` (DHCPv4/DHCPv6/SLAAC/ND/static), and confidence, rather than one
    JSON blob. IPv6 clients commonly have multiple/rotating privacy addresses;
    a joined table gives per-address TTL/lease expiry, history, and queries.
    The user table can keep summary columns (`first_ipv4_ts`, `first_ipv6_ts`,
    `last_ipv4`, `last_ipv6`) plus derived diagnostic timings computed from
    explicit event timestamps. **Do not use an ambiguous `auth` timestamp:**
    `t_80211_auth` (before assoc), `t_assoc`, `t_radius_auth`/EAP success
    (after assoc), `t_authorized`/4-way-handshake, `t_first_ipv4`,
    `t_first_ipv6`. `t_assoc - t_80211_auth` is normally positive;
    `t_radius_auth - t_assoc` is normally positive. JSON is acceptable only for
    opaque/rare attributes, not as the primary address store.
- **Optional OPC-UA:** add later as a narrow gateway/service, not by exposing
  raw ClickHouse/SQL. It should call the controller API/policy layer for
  limited control and read pre-aggregated telemetry; separate certs/security and
  not part of the initial build.
- **Privacy/security:** association + IP history is PII. Restrict access,
  pseudonymize where possible, avoid raw MAC/IP in broad dashboards/logs, and
  make retention configurable. Do not put keys in ClickHouse/Vector/logs.

## 6. Security

- **Use OpenSSL for internal certificates; no step-ca.** Issue mTLS/RADIUS
  certificates from an OpenSSL CA and distribute them over an already-secure
  channel (provisioning image/console/Ansible over SSH). Public controller HTTPS
  uses ACME via the Ansible `certbot` role. Support rotation/revocation and
  one-time AP enrollment. mTLS for control, RadSec, OTLP, tunnel auth.
- Isolate management/control and client traffic with host firewalls, mTLS, and
  the overlay; switch-based VLAN/port-security segmentation is optional, not
  required. Separate physical management links are optional.
- Signed images/configs; verify before apply; audit admin/profile/upgrade/BTM/
  certificate actions.
- Secrets are access-controlled plain ClickHouse/config/files; no encryption at
  rest. Never in logs/UI. Config backups are separate; PMKSA/current keys do not
  need backup (clients re-auth).
- Rate-limit API/OTLP/RADIUS; set memory/disk quotas for ClickHouse/Vector.

## 7. Ansible / install outline

Ansible configures controllers and minimal AP bootstrap (no Docker). Current
roles:

- `base`: users, SSH, nftables, NTP, DNS, sysctl, journald, unattended upgrades.
- `pki`: OpenSSL CA/cert issuance and rotation; distribute internal certs over
  a secure channel. No step-ca.
- `certbot`: public ACME certificates for controller HTTPS.
- `clickhouse`: single node; schemas, TTLs, memory limits, backups.
- `radius`: FreeRADIUS RadSec/proxy/detail; controller RADIUS proxy/key cache
  integration.
- `vector`: OTLP/file -> ClickHouse on controllers only; buffer limits; never
  deployed to APs.
- `wavetail`: thin control plane/UI, ClickHouse state/key/config tables, systemd
  units, migrations.
- `evpn`: FRR EVPN/VXLAN controller routing.
- `ipsec`: strongSwan IPsec configuration for controller/AP transport.
- `ap`: minimal AP bootstrap, wired-network provisioning and package setup.

Dedicated `monitor` and `backup` roles are not implemented; Grafana/monitoring
and off-host backups remain optional/manual.

Single-controller playbook is the default. The optional second-controller
playbook adds active/active forwarding, BFD, and a best-effort key mirror/snapshot;
no DB replication and no witness.

## 8. Decisions captured and remaining questions

Captured decisions:

- All APs are full-feature targets; everything must be lightweight; no
  Vector/Beats/Logstash/OTel Collector on APs.
- 6 GHz required; no current OpenWrt 6 GHz AP. Future 6 GHz target is still to
  be selected; 6 GHz AP mode/RNR and ~1 GbE practical triple-band IPsec
  validation are open.
- 11k/FTM = neighbor reports + client beacon reports + FTM/NGP range reports,
  no raw frames.
- Tunneling per WLAN profile.
- RADIUS/IdP: support upstream variants; RadSec where available.
- Scale: 400 dual-radio APs, 100 clients/radio. Raw 11k 15 min prod / 7 days
  dev; quality data 30 days. 40 GiB requires 5-minute/coarser rollups.
- VPP not required initially; optional scale path for 40 Gbps/30k clients.
- Regulatory configurable, default ETSI/NL.
- OIDC configurable or internal OIDC on controllers.
- Accounting is presence-only, zero billing.
- Underlay: any IPv4/IPv6, controllers reachable on either, outer MTU >=1492.
- Recovery: serial/TFTP, no spares.
- No Raft/KeyDB/SQLite/PostgreSQL; live state/keys in local DashMap with
  peer-publish over mTLS; telemetry/logs/history in ClickHouse; no encryption at
  rest.

Remaining to validate/decide:

1. Which affordable 6 GHz OpenWrt PoE AP can be installed/recovered at fleet
   scale, and can it meet 6 GHz AP-mode, RNR, and ~1 GbE practical IPsec targets?
2. Can reference AP sustain ~600 Mbps IPsec (triple-band ~1 GbE practical / ~1,050 radio
   sum) with mainline OpenWrt crypto (ARMv8 CE vs EIP97 offload) with acceptable
   CPU/latency?
3. Does 40 GiB hold 5-minute per-client quality rollups for 30 days at 80k
   clients, or is external ClickHouse/S3 needed? Measure in Phase 0.
4. VPP/EVPN integration path and whether 40 Gbps uses extra cores on the same
   VMs or dedicated data-plane VMs.
5. Internal OIDC provider choice (lightweight) vs external OIDC.
6. BUM suppression / explicit unicast relay implementation per AP model
   (eBPF/tc/VPP/hostapd) and old MIPS feasibility/CPU cost.
7. Conservative BTM thresholds/allowlists and shadow-mode evaluation.
8. Upstream RADIUS/IdP variants to configure in FreeRADIUS; certificate
   distribution process for OpenSSL certs over secure channels.
9. Floorplan/AP coordinate source and RF calibration process for positioning;
   acceptable position accuracy/privacy/retention; whether AP probe-request
   hearing maps are allowed.
10. Retention/access policy for client association + IP history (PII); whether
    IPv6 SLAAC/ND observation is available in local-breakout WLANs.

## 9. Expected problems and risks

- **1500-byte inner MTU over a 1492-byte outer path with IPsec/VXLAN:**
  plain VXLAN overhead is 50/70 bytes IPv4/IPv6; with IPsec transport mode it is
  ~92/112 bytes (plus cipher padding), so 1500 inner needs ~1592/1612 outer.
  Warn whenever configured underlay/path MTU is below the required tunnel MTU
  that reassembly/fragmentation is needed; jumbo makes it zero-CPU; otherwise
  outer fragmentation/reassembly costs CPU. Full 1500-byte client MTU is
  required for remote APs; hard acceptance test.
- **BUM drop + RA:** there is no broadcast/multicast on wireless/overlay paths;
  `disable_dgaf=1` breaks IPv6 multicast, so the controller sends per-client
  unicast RA spoofed from the real router on a per-client timer, unthrottled and
  payload-preserving. Local-breakout APs explicitly relay RA/multicast NA and
  policy-filtered mDNS as per-client unicast copies. DHCP must still work
  (relay/proxy/hostapd handling). mDNS is policy-filtered through the
  per-device lookup-area whitelist; SSDP is never proxied, whitelisted, or
  flooded. ProxyARP/NDP
  is handled by the EVPN gateway with AP-registered IPv4/IPv6 bindings on
  tunneled paths, or by the AP-local proxy on local breakout. Old MIPS APs may
  lack eBPF/tc performance for BUM handling; unicast RA moves RA work to the
  controller.
- **IPsec throughput:** typical load is ~1 Mbps/client, so ~40 Gbps for 40k
  clients (some APs higher), not 240-400 Gbps; ~600 Mbps/AP (reference AP) and ~1 GbE
  practical/AP (triple-band) are worst-case per-AP targets. reference AP and future
  triple-band APs are CPU-bound on ARMv8 CE software crypto;
  VPP/DPDK is the later 40 Gbps scale path and FRR EVPN -> VPP integration is
  not turnkey.
- **Local-state merge without fencing:** latest-timestamp wins can lose a valid
  key or pick stale state if clocks diverge after first join; partition/rejoin
  can produce conflicting keys/IP state. AP-local cache + reauth fallback is
  mandatory; **monitor NTP/clock divergence** and merge conflicts.
- **Active/active forwarding + BFD:** two EVPN tunnels per AP with BFD need **no
  witness**; residual risk is EVPN/anycast/ECMP convergence and transient packet
  loss/TCP resets during failover; validate in the lab.
- **4 GiB / 40 GiB at 80k clients:** ClickHouse/Vector memory and 30-day
  rollups are tight; dev 7-day raw 11k data can exceed 40 GiB. For ~40k clients
  a bit more telemetry space can be reserved if needed, but keep it tiny for
  now; security logging should ship off-box. Measure early; external
  ClickHouse/S3 may be needed.
- **Old 16 MB APs are a full-feature design target:** lightweight agent + BUM/RA
  + telemetry + BFD + 11k/v/r must fit/perform; validate on real hardware.
  Recovery is serial/TFTP; spares are out of scope.
- **Beacon-report positioning:** RRM RCPI and 802.11mc FTM ranges are fused
  whenever both arrive; client support is inconsistent (many table-mode or
  empty; FTM Range Report is less common), and RSSI lateration needs
  calibration/3+ APs, so accuracy can be coarse. 802.11az NGP is represented
  on the wire but not yet available in the current hostapd/ath12k build.
  Auto-tune Tx power at most once/day; event-driven exceptions for batch
  upgrades/AP failure. Start in shadow mode to measure usefulness.
- **Association/IP timeline is diagnostic, not perfect:** hostapd may not expose
  separate auth/assoc timestamps; use time to first EVPN Type-2 IPv4 and IPv6
  binding as a proxy for DHCP/SLAAC assignment. Mark unknown rather than
  fabricate; don't promise exact onboarding timings.
- **Roaming is not seamless in practice:** 11r/OKC still shows ~1s Linux
  wpa_supplicant downtime and roam-back; BTM is advisory and needs a candidate
  list/neighbor report plus client scan data, otherwise clients may not move.
  Expect client-driven behavior and validate real clients before claiming
  improvement.
- **Operational surface:** OpenSSL cert rotation without ACME, NTP dependency,
  RADIUS upstream variants, and many moving parts on 4 GiB VMs increase ops
  burden; lab validation and runbooks are required before production.

## 10. High-density feature decisions and remaining gaps

> Locked HA/failover/high-density behavior is specified in
> `docs/high-availability.md`.

Decisions from the high-density review:

- **No continuous off-channel scans.** Dedicated monitor radios are optional;
  normal APs stay on-channel.
- **No aggressive load balancing/band steering.** Conservative BTM only;
  aggressive steering confuses macOS/Linux clients and causes roam-back.
- **Floorplan/RF view is in scope:** AP floorplan with RF quality overlay and a
  maintenance-window warning before a quick scan of a selected AP.
- **Captive portal later; RADIUS CoA/Disconnect is on the list now.**
- **No L3 mobility/anchor:** client has one IP in one VLAN; L2/EVPN mobility
  only.
- **DHCP snooping on controllers in tunneled VLANs**; 40k clients rejoin within
  ~1 second target.
- **OFDMA/MU-MIMO:** selectable, enabled by default. **No 802.11b rates**;
  minimum data rate selectable (default 6 Mbps, high-density default 12 Mbps);
  DTIM configurable, default 5.
- **Upgrades:** no hitless single-AP upgrade; 1/5/9/13 2.4 GHz colors give four
  AP groups upgraded one at a time.
- **CLI required; no multi-tenancy at this time.**
- **No DPI/application visibility;** track airtime (per client/AP/channel),
  RSSI/SNR/rates/retries.
- **Two controllers are enough** for the largest campus (~80k users at once,
  ~40 Gbps average, up to ~80 Gbps worst-case/neighbor failure); data-plane
  VPP/DPDK scale is separate.

Remaining gaps versus typical commercial high-density controllers:

- **WIDS/WIPS, rogue/evil-twin/deauth detection, spectrum analysis:** optional
  dedicated monitor radios/sensors needed; no off-channel scanning on serving
  APs. Controller detection rules not designed.
- **RF planning:** floorplan/RF quality/quick scan is in scope; predictive
  site-survey/wall-attenuation model and spectrum-driven channel avoidance are
  still gaps.
- **Guest/captive portal, Passpoint/Hotspot 2.0, OWE, PPSK, dynamic VLAN/role,
  ACL/QoS/rate limits:** captive portal can come later; RADIUS CoA is required
  now. Other policy fields not designed yet.
- **DHCP/onboarding scale:** 40k rejoin in 1s and DHCP relay/proxy/EVPN binding
  under burst are targets, not yet proven; load-test FreeRADIUS/Vector/
  ClickHouse/upstream IdP.
- **ZTP/AP replacement:** OpenWrt initial flash is manual, serial/TFTP recovery,
  spares out of scope; fast replacement workflow still a gap.
- **Remote troubleshooting/API:** CLI required; packet capture, NetFlow/IPFIX/
  SNMP, and a full northbound API are not designed. Tenancy not needed now.
- **Client fingerprinting/device classification:** coarse OS/device-class
  fingerprinting from proxy-observed DHCPv4/DHCPv6/mDNS and Huginn-Muninn
  datasets is implemented; DPI/application classification remains out of
  scope.
- **Controller scale:** two-node active/active is the target; no >2 controller
  cluster. 80 Gbps worst-case data plane requires VPP/DPDK or dedicated
  data-plane VMs.
- **Per-client airtime/QoS:** airtime telemetry is in scope; no DPI/application
  visibility by design.

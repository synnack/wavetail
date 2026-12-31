# WaveTail

<p align="center">
  <img src="docs/img/wavetail-mark.svg" alt="Wavetail logo" width="120">
</p>

**WaveTail** is a lightweight, open-source Wi-Fi controller and access-point
fleet management platform built around OpenWrt, hostapd/mac80211 and a Rust
control plane, and in raw mode, a high speed Rust data plane. It manages
controller and AP configuration as code, provisions encrypted overlays,
authenticates clients through controller-handshake EAP relay to FreeRADIUS, and provides live telemetry,
floorplan modelling and RF planning from a single web interface.

The controller is designed to run on a small VM (4 GiB RAM / 40 GiB disk is the
baseline) and scales from a single controller to 10 controllers. APs run a
small C agent and C telemetry collector; no heavyweight agent stack or runtime
is required on the AP. It is optimized for 30Gbps per core (large packets),
10Gbps per core IMIX and reauthentication storms with >20k/s full assoc +
EAPoL/EAP-TTLS/EAP-GTC/PAP + DHCPv4 and DHCPv6 handshakes while already having
80k active associations on 4 control cores.

## Screenshots

### Dashboard

![Dashboard — summary cards and status](docs/img/screenshot-dashboard-top.png)

![Dashboard — charts and graphs](docs/img/screenshot-dashboard-graphs.png)

### RF planning

The floorplan editor imports walls and AP positions, runs a physics-based
propagation model, and produces channel and TX-power plans. The animation
below shows the planner iterating on a floor — it plays and loops
automatically on GitHub.

![RF planning in action](docs/img/rf-planning.gif)


# Key Architecture & Features

- High-Speed Rust Dataplane: Processes raw 802.11 data frames directly on central controllers for maximum throughput and low latency.
- Dual-Controller Redundancy: Every Access Point maintains active connections to two controllers simultaneously for seamless failover and high availability.
- Flexible Traffic Forwarding: Supports both local breakout at the AP and centralized tunneling back to the controllers.
- L2 and L3 Client Services: Controllers bridge client VLANs over EVPN/VXLAN/GRE and can also terminate them as routed interfaces with IPv4/IPv6 gateways, shared anycast gateway MAC/IP across the controller pair, managed DHCPv4 server or external DHCPv4 relay, DHCPv6 relay, and IPv6 router advertisements/RDNSS.
- BGP EVPN/VXLAN Core: Controllers interconnect via EVPN/VXLAN using FRR, keeping the core scalable and synchronized.
- Zero-Broadcast Edge Bridging: Eliminate broadcast storms over the air and across tunnels. Broadcast is always filtered — the controller answers for what it knows instead of flooding: Proxy ARP, Proxy NDP, Proxy DHCP, and per-client unicast Router Advertisements (RA)—cloning the upstream RA with dedicated per-client timers. This allows simple Layer 2/Layer 3 VM bridging on the controller without exposing complex EVPN configurations to external networks.
- OpenWrt Native: Lightweight agent integration built specifically to unlock enterprise-grade capabilities on OpenWrt hardware.

# Supported hardware
- Any OpenWrt AP is supported (though defaults are HE20 @ 2.4, HE80 @ 5GHz, HE160 @ 6 GHz, older need extra config)
- MediaTek-based (mt76) or Qualcomm (ath12k) is required for the highest security mode: full crypto on the controllers, APs don't get any keys.
- ath9k, ath10k under investigation
## Specific hardware
Validated hardware in our lab:
- Unifi U6+ (mt76)
- Cudy AX3000 outdoor (mt76)
- Zyxel NWA13BE (ath12k - using TIP OpenWiFi base image - considerably more work for the conversion, but doable)

# Supported features (more technical)

### Controller and control plane

- Rust controller with an in-memory versioned state store, TTL expiry, local
  ClickHouse persistence and mTLS peer synchronisation between two controllers.
- Single-controller operation or an optional two-controller active/active pair
  with BFD-based failure detection and peer state sync. No third witness or
  quorum cluster.
- mTLS control plane for agents and administrators, with certificate roles for
  controllers, APs and UI users.
- Control plane optimized for re-authentication storms: at least 20,000
  re-authentications per second with an 80,000-client base load, per
  controller.
- Controller-as-NAS EAP relay to the RADIUS server configured per SSID (`radius-server` / `radius-secret` or shared `radius-profile`, UDP or RadSec with optional custom CA/client cert and shared secret):
  EAP-TLS/TTLS/PEAP over the agent/raw path, Message-Authenticator handling,
  MS-MPPE key extraction, PMK/PMKID capture and RADIUS accounting.
- EVPN/FRR Type-2 MAC/IP binding registry with BFD, VXLAN/GRE overlays and
  binding expiry when an AP stops reporting.
- Per-VLAN L3 routed interfaces (`br100.<vid>`) with IPv4 and IPv6 gateway
  addresses, shared anycast gateway MAC/IP across the controller pair,
  connected-subnet/inter-VLAN forwarding, managed DHCPv4 server with
  replicated leases, external DHCPv4 relay, DHCPv6 relay/Interface-ID,
  IPv6 router advertisements with RDNSS, and RFC 8925 IPv6-only-preferred
  (option 108). Controller forwarding is enabled for IPv4 and IPv6 while
  preserving RA acceptance on the underlay.
- Declarative KDL fleet configuration with sites, per-site regulatory country,
  AP groups, areas, radio profiles, SSID profiles, VLANs, per-AP radio overrides,
  planned (unprovisioned) APs and configuration history.
- Device fingerprinting/classification and passive mDNS service inventory from
  traffic already observed by the proxies, using the Huginn-Muninn datasets.
- mDNS is proxied, not flooded: announcements and lookups are answered
  per-target as unicast instead of multicast over the air. mDNS devices can
  be assigned to declared areas — AirPlay/sharing devices are only visible to
  clients in their areas, which limits sharing noise and device range, so a
  client cannot accidentally cast to the wrong conference room. The lookup
  policy is scoped per device, service, and VLAN.
- Web UI and CLI for live state, configuration editing/commit review, client
  lookup, telemetry dashboards and RF planning.
- Bearer API keys (`api-key` in fleet config, plaintext token, read-only
  `redacted-viewer`, `full-viewer`, `redacted-viewer+basic-operations` or `admin`) for automation against the HTTPS API,
  including read-only JSON state/telemetry/log endpoints under `/v1/read/`.
- MCP endpoint (`https://<controller>/mcp`, Streamable HTTP JSON-RPC on 443)
  exposing the configuration, live state, telemetry aggregates and logs as
  MCP tools for LLM agents, authenticated with a bearer API key. A stdio
  bridge (`wavetail-mcp`) against the same read API is also included for
  clients that only speak stdio. UI assets comply with a strict
  Content-Security-Policy and support local accounts or OIDC.
- Ansible provisioning for controllers; AP preparation is limited to bootstrap
  and driver/package setup. AP inventory and configuration are owned by the AP
  agent.

### AP agent and data plane

- OpenWrt AP agent applying desired-state configuration through UCI, including
  SSIDs, encryption, VLANs, per-radio settings and hostapd controller-handshake
  options.
- Agent-reported hardware/radio inventory, binding/neighbour reporting, BFD
  health and event reporting over mTLS.
- Per-profile forwarding modes: local breakout, plain GRE, split-MAC GRE and
  VXLAN, including per-VLAN tunnel devices and controller/AP overlay routing.
- Dynamic VLAN assignment from RADIUS RFC 2868 `Tunnel-Private-Group-ID`:
  enterprise-only, restricted to the declared `vlans {}` allowlist, with
  AP-handshake hostapd dynamic VLANs and controller-handshake per-client VLAN
  assignment in controller state/dataplane. Client roles are assigned dynamically
  from RADIUS `Filter-Id`, assigning VLAN overrides and the compiled
  stateless, directional ACLs.
- PPSK (Private Pre-Shared Key) with client roles: per-identity PSKs on a
  shared SSID, each mapped to a fleet-declared `client-role`. A role assigns
  a VLAN and stateless, directional ACLs — a base policy (`none`,
  `outbound-only` or `default-deny`) plus per-rule source/destination
  prefixes, protocol and ports — compiled once and evaluated per packet in
  the data plane.
- Controller-handshake BSS support: the controller terminates the 4-way handshake
  for enterprise profiles on every tunnel mode and for all profiles on
  split-MAC (`gre-raw-crypted`), with patched hostapd/mt76 support.
- Fast roaming support with 802.11r FT/FT-EAP, OKC/PMKSA distribution to
  neighbour APs and per-client PMK-R1 coordination.
- Client steering: 11v BSS Transition Management requests with ping-pong
  guardrails (8 dB margin, no down-steer, blacklist window).
- Client localization from beacon-report RSSI lateration (coarse, with an
  explicit certainty statement), exposed via UI and MCP.
- Controller-computed 802.11k neighbor reports pushed to hostapd's neighbor
  database (rrm_nr_set) from floorplan topology.
- Per-client health scoring, disconnect reasons and authentication-latency
  timelines in the clients view.
- EVPN client binding reporting from APs and controller-side proxy ARP/ND,
  DHCPv4/DHCPv6 relay and IPv6 RA relay. APs stay L2 bridges and do not emit
  router advertisements; IPv6 is preserved as a first-class protocol.
- Local-breakout parity for fingerprinting and mDNS: APs report raw observed
  DHCPv4/DHCPv6/mDNS traffic to the controller for classification, insert
  DHCPv4 option 82 and DHCPv6 Interface-ID for upstream DHCP, and enforce the
  controller's effective per-area mDNS whitelist.
- Optional per-AP IPsec transport mode between APs and controllers.
- Client-sharded multi-process data-plane workers (kernel fanout, bridge-FDB
  downlink) for the raw split-MAC path.

### Telemetry and observability

- C telemetry collector using libnl and hostapd ubus to export station, radio,
  BSS, airtime, channel, noise and event data as OTLP over mTLS.
- Vector ingest into ClickHouse with bounded disk buffers, TTLs and rollups.
- Live and historical dashboards: AP status, clients, bandwidth, airtime,
  noise, per-radio series, per-client goodput estimates and events.
- Stacked associations-per-SSID time series next to bandwidth history.
- Long-term active-channel history for channel planning and interference
  analysis, with per-host/area weighting and AP survey filtering.
- Syslog forwarding over TLS to an external collector and structured RADIUS
  accounting ingestion.

### Floorplan and RF planning

- Floorplan import worker (SVG, DXF, PDF, IFC) with editable walls, openings,
  holes and AP placement/orientation in the UI.
- Frequency-dependent material models based on ITU-R P.2040-3, including
  realistic gypsum/rockwool/stud wall constructions and conductive low-e film.
- Physics-based RF coverage using an FDTD run with complex refractive index and
  absorption, plus the Helmholtz solver; coverage maps and wave animation are
  derived from the same simulation.
- Multi-floor propagation with slab counting and floor openings.
- RF planner that uses site country, channel width/overlap, AP-group allowed
  channels, CAC-aware defaults and long-term interference history.
- Neighbour-aware channel assignment (neighbours never share a channel),
  non-neighbour channel reuse, area-weighted interference avoidance and TX power
  optimisation with cross-band balance to avoid 2.4 GHz overpowering 5 GHz.
- Planned APs with group/site inheritance, HT/VHT/HE/EHT mode support and
  editable plan review/commit flow.

### API keys and MCP

```sh
# on the controller (admin cert via CLI): generate a key and commit it
wavetail set api-key mcp key-generate                   # prints the token once; stored plaintext in fleet.kdl
wavetail set api-key mcp role redacted-viewer           # default; or full-viewer / redacted-viewer+basic-operations / admin
wavetail commit
```

Point any MCP client at `https://<controller>/mcp` (port 443, public ACME certificate) with header
`Authorization: Bearer <secret>` (Streamable HTTP JSON-RPC).

### Deployment and tooling

- Ansible roles for controller installation (base, PKI, RADIUS, ClickHouse,
  Vector, wavetail, EVPN, IPsec) and a minimal AP bootstrap role.
- Reproducible AP apk builds via `ap/build-package.sh` using an OpenWrt SDK.
- Example inventory at `ansible/inventory.yml.example`; keep real inventory
  local and out of version control.
- Virtual STA simulator (`wavetail-sta-sim`) and network-namespace test helpers
  for scale and protocol testing.
- Rust unit/integration tests, host-compiled C packet tests, proxy integration
  tests and lab end-to-end scripts.

## Standards and compliance

Normative reference copies are kept in [`docs/spec`](docs/spec/README.md).
The tables below record the implemented scope; they are not a claim of full
compliance with every requirement of each standard.

### IEEE 802.11

| Standard | Implemented scope |
|---|---|
| IEEE 802.11-2020 (base) | Raw 802.11 data plane, CCMP/GCMP, RSN IE handling, EAPOL 4-way handshake and key installation. |
| IEEE 802.11k-2008 (RRM) | Neighbor Report computation and `rrm_nr_set` push; client beacon-report sampling policy, beacon-report ingestion and localization. |
| IEEE 802.11r-2008 (FT) | FT-PSK/FT-EAP/FT-SAE key hierarchy (PMK-R0/R1), mobility domain, neighbor pre-provisioning and OKC/PMKSA coordination. |
| IEEE 802.11v-2011 (WNM/BTM) | BSS Transition Management requests with candidate neighbor list, 8 dB margin, no down-steer, cooldown/blacklist and agent deduplication. |
| IEEE 802.11w-2009 (PMF) | Mandatory PMF for WPA3/SAE/OWE profiles with IGTK KDE in M3; WPA2 profiles currently keep `ieee80211w=0` for client compatibility. |

Not claimed: 802.11ai/FILS, 802.11s mesh, 802.11be/MLO.

### Identity, RADIUS and IP services

| Standard | Implemented scope |
|---|---|
| OpenID Connect Core 1.0, OpenID Connect Discovery 1.0, OAuth 2.0 (RFC 6749), JWS/JWK/JWA/JWT (RFC 7515/7517/7518/7519), PKCE (RFC 7636) | Authorization-code login with state/nonce binding and PKCE S256, discovery issuer validation, JWKS RSA/ECDSA signature verification, `iss`/`aud`/`azp`/`exp`/`iat`/`nbf`/`nonce`/`at_hash` validation, userinfo `sub` binding and configurable role claim; local break-glass accounts remain available. |
| RADIUS (RFC 2865/2866/2868/3579), EAP (RFC 3748) | Controller-as-NAS EAP relay to the per-SSID/shared `radius-profile` RADIUS server over UDP or RadSec (public or custom CA, optional mTLS client cert, RADIUS shared secret), Message-Authenticator handling, EAP-Message, MS-MPPE key handling and RFC 2868 `Tunnel-Private-Group-ID` dynamic VLAN assignment. |
| DHCPv4 (RFC 2131/2132/2563/3046/8925) | Managed DHCPv4 server, relay with option 82, and IPv6-only-preferred option 108. |
| DHCPv6 (RFC 8415) | Relay with Interface-ID option 18. |
| IPv6 ND/SLAAC/RDNSS (RFC 4861/4862/6106) | Routed-interface IPv6 gateway, router advertisements with RDNSS, and proxy ND/RA relay. |
| Syslog (RFC 5424), BFD (RFC 5880), AES key wrap/CMAC/CCM (RFC 3394/4493/3610), IPsec GCM (RFC 4106) | Syslog-TLS formatting, AP BFD liveness, AES key wrap/CMAC/CCM and IPsec AES-GCM usage. |

### Radio regulation

| Standard | Implemented scope |
|---|---|
| ETSI EN 301 893 V2.2.1 (5 GHz WAS/RLAN) | Planner-side compliance: per-country 5 GHz channel availability and EIRP limits from `wireless-regdb` (including NL 5725–5875 MHz at 13 dBm EIRP / channels 149–165), width-aware ETSI DFS CAC handling (60 s general, 10 min for blocks overlapping 5600–5650 MHz), and capped TX power search. Full equipment/radio compliance (DFS radar detection, TPC and certification) still depends on AP hardware, hostapd and driver validation. |

RFC 5176 CoA/Disconnect code points are defined, but active CoA/Disconnect
handling is still future work; reference copies for NAT64/DNS64/464XLAT and
other referenced documents are also kept in `docs/spec`.

## Use cases

- **Home, lab and small office:** one controller and one or more OpenWrt APs
  with local breakout or encrypted overlay, simple PSK/EAP SSIDs and a compact
  monitoring UI.
- **Multi-floor office, hotel, school or campus:** per-site regulatory settings,
  multiple SSIDs/VLANs, EVPN/FRR overlays, controller-handshake EAP authentication, fast
  roaming, floorplan RF planning and neighbour-aware channel/power planning.
- **High-density deployments:** AP-group allowed-channel policies, CAC-aware
  channel selection, long-term interference history, per-client goodput and
  airtime visibility, and conservative power planning.
- **Fleet operations and troubleshooting:** live client/AP state, historical
  telemetry, event/syslog correlation, configuration history and floorplan
  coverage/wave inspection.
- **Migration and staging:** planned AP placeholders allow RF planning before
  hardware is installed; AP hardware/radio inventory is reported by the agent
  rather than hardcoded in deployment files.

## To investigate

- Airtime fairness impact
- 802.11mc / 802.11az RTT / FTM client location improvement
- CSI phase / attenuation for adding angle tn client location
- Spectral scan feature, because it's fun
- ath9k, ath10k support

## License

wavetail is licensed under **GPL-2.0-or-later** — chosen for maximum
compatibility with the OpenWrt ecosystem, whose base system and packages are
predominantly GPL-2.0-or-later. The one library with additional terms is
`rustici` (the strongSwan vici client, LGPL-2.1-or-later), used by the
controller for IPsec control; its source is available on crates.io as
shipped. Third-party notices are collected in the `NOTICE` file.

## Not yet implemented / future work

- **Multi-link operation (MLO)**: MLO link management is not yet implemented end-to-end.
- **Captive portal:** guest/captive portals
- **Voice / Streaming optimization**: QoS DSCP set for Voice queue
- **WIDS/WIPS and spectrum analysis:** not planned; rogue/evil-twin detection
  and dedicated spectrum monitoring add little at the target scale, and
  serving APs do not perform continuous off-channel scans. Probe/telemetry
  visibility covers the operational basics.
- **Closed-loop TX-power tuning:** the RF planner produces reviewed plans;
  autonomous, event-driven live TX-power tuning is not implemented, like when
  an AP dies or upgrades, the neighbors increase TX power to cover the gaps.
- **On-demand packet capture:** temporary, targeted capture for incident
  debugging is a to-do; continuous traffic mirroring is not planned.
- **Easier provisioning and upgrades:** automated AP provisioning,
  hitless single-AP upgrades and fleet-scale image rollout workflows; initial
  OpenWrt conversion and recovery remain manual/serial/TFTP work.
- **Scale-out data plane:** VPP/DPDK or dedicated data-plane VMs for 40-80 Gbps
  tunneled/IPsec throughput. The current controller data plane is CPU-bound,
  but should reach about 30 Gbps per core at 2.4 GHz on a modern core.
- **More than two controllers per site:** untested beyond a pair, but not
  architecturally capped — the BGP/EVPN control plane meshes N controllers and
  each AP dual-homes to exactly two of them; the two-peer limit is per AP
  tunnel (by design, not a defect), so larger controller sets need no dataplane
  changes.
- **Multi-site on one controller pair:** out of scope. The config model has
  sites, but one deployment is one trust and blast-radius domain; running
  unrelated sites on a shared controller pair couples their failure domains
  for little gain. A separate management plane above controller pairs
  (multi-site planning, pooled long-term retention, fleet-wide orchestration)
  is a possible future project — not designed, and deliberately kept out of
  the controller itself.
- **Northbound automation API:** a complete external API, webhooks and
  third-party integrations beyond the current admin API/CLI.
- **Long-term external retention:** on-box ClickHouse retention is bounded by
  design; longer-term/archival retention is delegated to the existing
  syslog-TLS forwarder and the Prometheus `/metrics` endpoint feeding external
  storage. A bulk historical export to ClickHouse/S3 is not planned.

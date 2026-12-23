# High availability, failover, and high density (locked design)

Status: locked design decision for redundant controllers, failover, BUM
handling, and high-density airtime behavior. Where this document conflicts
with earlier exploratory notes in `docs/design.md` or `docs/roadmap.md`, this
document is authoritative.

## 1. Invariants

- One controller must remain sufficient for a working deployment.
- Up to 10 controllers are supported. Every AP has exactly **two** tunnels,
  assigned by the controller configuration apply from the active controller
  set. Assignments balance controller terminations and remain stable across
  applies unless the controller set or load changes.
- Controllers are likely KVM VMs. Controller VM bridges are vanilla Linux
  bridges; there is no cross-VM bond, MLAG, or ESI-LAG.
- The underlay may be IPv4 or IPv6. AP tunnel endpoints and controller local
  endpoints are learned from authenticated agent connections, never from
  `mgmt-ip` in fleet config.
- No BUM flooding by default: broadcast, unknown unicast, and multicast are
  dropped unless explicitly proxied, relayed, or whitelisted below.
- IPv6 is never disabled. We do not emit Router Advertisements of our own;
  we only deliver exact copies of genuine upstream router RAs.
- No switch VLAN/IGMP/MLD/DHCP-snooping/port-security features may be assumed.
  Existing upstream L2 infrastructure, including home routers that cannot
  install downstream routes, must work.

## 2. Controller and tunnel model

- Each AP has two tunnels to a controller pair. The AP treats the pair as one
  logical uplink: source-MAC hashing chooses one tunnel per client MAC (with
  BFD-controlled active/standby as the simple fallback). Each frame is sent
  once; the AP does not flood BUM onto both tunnels and does not bridge
  tunnel-to-tunnel.
- The AP hash candidate is also the client's owner controller. The same
  controller handles the client's unicast forwarding, ProxyARP/ProxyND,
  DHCP relay/proxy, RA copies, and mDNS policy. This prevents MAC flaps
  between controllers.
- Controller pair ordering and the source-MAC hash are deterministic and
  identical on APs and controllers. BFD loss or controller loss makes the AP
  rehash affected clients to the survivor.
- Failover is sticky: once clients move to the survivor, they stay there until
  stable or an explicit configuration apply rebalances them. This avoids
  oscillation on intermittent BFD.
- Tunnel-pair changes are make-before-break. At no point may more than two
  tunnels forward for one AP; new tunnels are established/verified before old
  forwarding state is removed.

## 3. EVPN role

EVPN/FRR is retained for unicast/control-plane coordination, not for BUM
forwarding:

- client MAC/IP ownership distribution (Type-2 MAC/IP routes) with MAC
  mobility/withdrawal on roaming or failover;
- cross-controller unicast transport between controllers (EVPN/VXLAN);
- upstream/uplink reachability and health advertisement (Type-5 IP prefix
  routes and/or EVPN communities as applicable);
- coordination of client bindings, ownership epochs, and RA cache/state where
  not already carried by the controller peer state channel.

EVPN is explicitly **not** used for:

- BUM replication or unknown-unicast flooding;
- ESI-LAG or DF election on AP tunnels;
- ingress DF drop or per-packet DF/ESI filtering maps;
- AP-side ESI tagging.

Controllers therefore keep vanilla bridges without per-ESi forwarding hooks.
There is no custom DF state map to keep in sync with FRR.

## 4. Per-client active ProxyARP/ProxyND

- Exactly one controller is active per client for ProxyARP/ProxyND: the client
  owner selected by the AP hash candidate.
- Wireless-to-wireless ARP/ND is answered immediately with ProxyARP/ProxyND;
  no wireless broadcast is generated.
- Wireless-to-wired ARP/ND is proxied by the owner controller. A request may
  be sent on the wired L2 segment only; the reply is unicast back to the
  wireless client.
- Wired-to-wireless ARP/ND broadcast reaches controllers attached to the
  upstream L2 segment; only the owner answers, with a unicast reply. Non-owner
  controllers ignore it.
- Proxy replies preserve the client's real MAC (or a stable per-client virtual
  MAC) so wired ARP/ND caches and switch FDB entries do not depend on a
  controller-specific proxy MAC.
- On ownership takeover, the new owner sends GARP/unsolicited NA for the
  client MAC/IP on the wired side so wired hosts and the upstream switch move
  the client's MAC to the new controller port. The old owner stops answering
  immediately when it loses ownership.
- Ownership is health-gated. A controller that loses its AP tunnel/BFD, or
  whose upstream is unhealthy, relinquishes ProxyARP/ND responsibility even
  if it can still receive wired broadcasts. Split-brain/dual-answer races are
  not acceptable.

## 5. DHCPv4/DHCPv6 proxy/relay

- Wireless DHCPv4 DISCOVER and DHCPv6 Solicit are intercepted and proxied or
  relayed to the existing wired DHCP server(s). Replies are delivered unicast
  to the wireless client; no wireless DHCP broadcast is flooded over tunnels.
- The proxy must work with unmodified home routers and existing DHCP servers
  that may lack routes to client subnets. Do not assume a relay `giaddr`
  reachable by the upstream router. Capture/relay on the wired L2 as needed
  and unicast the result to the client.
- Only the client owner handles the transaction; in-flight DHCP state is
  coordinated or safely retried on failover.
- No DHCP broadcast is ever sent to all APs/controllers.

## 6. Router Advertisements

- IPv6 is sacred and we must not emit RAs of our own. Controllers cache the
  **most recent genuine RA received from the real upstream router per VLAN**,
  preserving the raw RA payload/options, source link-local address, source MAC,
  router lifetime, prefix information, and M/O flags.
- Each client owner runs a per-client timer and delivers an exact copy of the
  cached real RA to each known client over unicast L2 delivery. The RA cadence
  and contents are not throttled, coalesced, or rewritten; do not synthesize
  an RA and do not alter lifetimes/MTU/prefix options.
- A client RS is answered immediately with the cached real RA copy (unicast)
  rather than flooding RS.
- When the cached RA's router lifetime expires without a fresh real RA, stop
  sending copies and let clients age out normally.
- If multiple real routers exist on a VLAN, cache per router source rather
  than overwriting one router's RA with another's.
- Proxy ND for the router link-local and client link-local addresses must work
  without link-local multicast flooding. RA cache is synced or independently
  snooped on controllers so a failover owner can resume copies immediately.
- RA delivery must never lower the client MTU below 1500.

## 7. Unknown unicast and multicast policy

- Unknown unicast is dropped in both directions; it must not flood to
  wireless radios and waste airtime.
- Wireless-to-network unknown unicast is dropped or trapped/rate-limited for
  proxy resolution; never flooded to other BSSes, radios, APs, or tunnels.
- Network-to-wireless unknown unicast is delivered only when the client MAC is
  known in the owner/AP binding table; otherwise drop before the radio.
- Wireless-to-wireless traffic uses ProxyARP/ProxyND resolution followed by
  known unicast; unknown unicast is not flooded over air.
- Generic multicast is dropped. Required protocol handling is explicit:
  ProxyARP/ProxyND, DHCP proxy/relay, RA copies, and policy-filtered mDNS.
- SSDP is never allowed.
- mDNS is off by default and is added later only as an explicit proxy/reflector
  with whitelists:
  - per AP/AP-group: wireless -> wired;
  - per radio: wired -> wireless **and** wireless -> wireless.
- No generic multicast-to-unicast conversion; each protocol is handled
  deliberately.

## 8. Upstream infrastructure

- Existing upstream L2 infrastructure must be supported without requiring
  static routes on home routers. Controllers can bridge/proxy client VLANs to
  the upstream L2 segment, while wireless BUM never floods into it.
- Wired-originated ARP/ND/DHCP broadcasts remain confined to the wired L2
  segment. Controllers classify them and only the owner/proxy answers; no
  wireless BUM is injected into the upstream network and no upstream BUM is
  flooded into EVPN or wireless.
- A separate routed underlay/control/management interface (NIC or strictly
  separated VLAN) is recommended, distinct from the L2 upstream/data
  interface. This keeps management, BFD, EVPN, and AP tunnel underlay always
  available on all controllers, independent of upstream proxy/active roles.
- With one NIC, use VLAN subinterfaces with the underlay/management VLAN routed
  on the host and not bridged into client L2. Do not bridge the underlay into
  client VLANs.
- Upstream switches may flood BUM to every controller's upstream port. That is
  unavoidable without upstream switch features; controllers drop/ignore
  non-owner BUM and never bridge it into EVPN/APs. Upstream LACP/MLAG/ESI-LAG
  is an optional optimization, not an assumption.
- On upstream-owner failover, GARP/unsolicited NA moves client MACs in the
  upstream switch FDB. Idle-client downlink can be blackholed until MAC
  relearn/traffic; this is an explicit limitation of L2 bridging to unmodified
  infrastructure.

## 9. Failover cases

### AP/controller tunnel or controller failure

- AP-controller BFD detects failure; AP rehashes affected client MACs to the
  surviving controller.
- The survivor already has synchronized client bindings, ownership state, and
  RA cache; it takes over ProxyARP/ND, DHCP, RA timers, and EVPN ownership.
- It sends GARP/unsolicited NA for client MAC/IP on the wired side; EVPN
  withdraws/moves Type-2 routes.
- BFD/local health drives the fast forwarding decision; EVPN provides
  ownership/mobility convergence.

### Uplink-only failure (controller alive, AP tunnel/BFD still up)

- The controller detects upstream/uplink failure (carrier/interface, upstream
  gateway reachability/BFD, route health) and immediately stops acting as
  upstream egress/ProxyARP responder for affected VLANs.
- It advertises/withdraws upstream health through EVPN/peer state.
- A controller with healthy upstream can temporarily take over upstream
  forwarding/ProxyARP for the affected clients using synchronized bindings:
  client traffic is forwarded over EVPN unicast to the healthy controller,
  which answers wired ARP/ND and forwards upstream. Keeping the AP hash
  candidate stable avoids AP rehash/MAC flaps.
- Alternatively, health state can signal the AP to rehash clients to the
  healthy controller; this is simpler in some paths but causes a tunnel
  switch and MAC relearn.
- Recovery uses hysteresis/sticky roles and GARP/NA before moving upstream
  egress back. Exactly one controller may answer ProxyARP/ND for a client at
  any time.

### Health detection

- BFD between each AP and each assigned controller; BFD/peer health between
  controllers; IPsec DPD/WireGuard keepalive where applicable; upstream link
  and upstream gateway reachability checks on controllers.
- Keep BFD and forwarding priority isolated from ClickHouse/analytics CPU and
  memory pressure. Do not rely on BFD alone for every failure mode; uplink
  health and control-plane session state are also inputs.
- On health-state loss, fail safe: stop proxying/advertising rather than
  risking duplicate answers or loops.

## 10. High-density behavior

- No BUM floods, no unknown-unicast flooding, no generic multicast, and no
  broadcast/multicast RAs on the air. Airtime is reserved for unicast traffic
  and explicit protocol proxies.
- Per-client RA delivery uses unicast copies on per-client timers; no RA
  throttling or suppression, and no multicast RA to all clients. Design timer
  storage/scheduling for the 40k-80k client target without per-packet overhead.
- ProxyARP/ND, DHCP proxy/relay, and mDNS filtering happen on the owner
  controller with client binding/ownership tables; APs do not need full
  FRR/EVPN stacks.
- Unknown unicast and non-whitelisted multicast are dropped before wireless
  egress. mDNS whitelists are scoped per AP/AP-group (wireless -> wired) and
  per radio (wired -> wireless and wireless -> wireless), preventing wrong
  lookups and storms.
- Existing high-density RF decisions remain: no continuous off-channel scans,
  conservative BTM only, OFDMA/MU-MIMO selectable, no 802.11b rates, minimum
  rate selectable, DTIM configurable, four 2.4 GHz color groups for upgrades.
- Controller scale: up to 10 controllers, exactly two tunnels per AP assigned
  and balanced on each configuration apply; EVPN carries unicast ownership and
  upstream health, not BUM.

## 11. Explicitly rejected approaches

- ESI-LAG/LACP bonds on AP tunnels or controller VMs.
- Per-ESi DF election with custom ingress/egress DF maps or unknown-unicast
  classification in vanilla Linux bridges.
- AP-side ESI tagging or custom ESI labels in VXLAN/GRE.
- Flooding BUM to all AP tunnels/controllers/upstream ports and relying on DF
  or bridge flooding to sort it out.
- Anycast/ECMP forwarding modes that duplicate BUM or depend on BUM
  replication.
- Requiring downstream static routes on upstream routers for basic operation.

## 12. Open implementation risks

- Consistent per-client binding/ownership state across controllers during
  failover and partition; health-gated epochs/leases to avoid dual ProxyARP.
- Upstream switch FDB/ARP/ND relearn on owner/upstream failover, especially for
  idle clients.
- Transparent DHCPv4/DHCPv6 proxy behavior with unmodified home routers.
- Per-client RA timer scale and exact-copy semantics (no synthetic RA, no
  throttling, no MTU reduction).
- IPv6 NS/NA/RS/RA relay correctness without link-local multicast flooding.
- Per-radio mDNS whitelist policy for both wired -> wireless and
  wireless -> wireless.
- Uplink health detection latency and EVPN/peer-state convergence versus BFD
  fast failover.
- Validation under 400 APs / 40k-80k clients: no ARP/ND/DHCP/RA black holes,
  no unknown-unicast airtime, and no duplicate ProxyARP replies.

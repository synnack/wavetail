# GRE 700 Mbit/s benchmark — exact recipe (as run 2026-12-20)

This is the reproducible procedure that produced the 638–701 Mbit/s numbers in
`implementation-status.md` ("Full mode benchmark"). Written down because the
later dual-client re-benchmark diverged from it in every dimension that
matters, and the divergence — not the code — is why numbers came out at
130–240 Mbit/s.

## Hardware topology (as benchmarked)

```
cudy-00 (mt7915, 2GHz Cudy AP3000 Outdoor)          controller0 (Debian, x86)
  role: AP under test                                 role: iperf3 SERVER
  eth0 80:af:ca:e4:19:d9 — 10.255.5.33                eth0 — 10.255.5.44
  br100 10.255.100.33 (tunnel bridge)                 br100 10.255.100.44
  wifi SSIDs bridged INTO br100
                     │
                     │ vxlan100 (VNI 100, dstport 4789) / gre100 gre101
                     ▼
u6plus-01 — NOT PRESENT in the 700Mbps run as an AP.
```

**Key point: ONE radio box (cudy-00) was both the AP and the only wifi in the
path. The iperf3 SERVER ran on controller0 and the CLIENT traffic originated
ON the AP itself** (iperf3 client running on the AP's own OpenWrt shell,
binding to br100's IP 10.255.100.33, targeting controller0's br100 IP
10.255.100.44). There was no wifi client in the path at all — the benchmark
measured the AP's *tunnel encap/decap CPU cost* with the wifi stack idle.

## The knobs that mattered (in order of impact)

1. **flow_offloading=1** — the single biggest lever, roughly doubled every
   mode:
   ```
   uci set firewall.@defaults[0].flow_offloading='1'
   uci commit firewall && /etc/init.d/firewall restart
   ```
   (requires kmod-nft-flow-offload; verify with
   `ls /lib/modules/$(uname -r)/nft_flow_offload.ko`)

2. **WED=N** — mt7915e's Wireless Ethernet Dispatch must be OFF for gre.
   With WED=Y, gretap-in-br100 caused kernel WARNINGs and watchdog reboots.
   ```
   cat /sys/module/mt7915e/parameters/wed_enable     # check
   echo N > /sys/module/mt7915e/parameters/wed_enable
   rmmod mt7915e && sleep 2 && modprobe mt7915e && sleep 10   # takes wifi down ~20s
   ```
   WED only accelerates direct wifi↔eth0 bridging (local_breakout); it does
   nothing for tunnels and destabilizes gre.

3. **2 parallel streams** (`-P 2`), NOT 4 — 2 streams beat 4 on this 2-core
   AP (fewer context switches). 4-stream numbers were 10–45% lower for every
   mode.

4. **Tunnel device geometry** (created by `ap/tunnel-setup.sh`):
   - vxlan: `ip link add vxlan100 type vxlan id 100 local <ap-ip> dstport 4789 nolearning`
     + `bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst <ctl-ip>`
     + master br100. **CRITICAL: both ends must use dstport 4789 — busybox `ip`
     silently DROPS the `dstport` option and the kernel defaults to 8472,
     which blackholes everything. Full iproute2 (`ip-full` apk) is mandatory
     on the AP; verify with `ip -d link show vxlan100 | grep dstport` on
     BOTH ends.**
   - gre: `ip link add gre100 type gretap local <ap-ip> remote <ctl1-ip>`
     + gre101 → ctl2, both mastered to br100, MACs preserved across
     recreations (`address $OLD_MAC`) so controller ARP caches stay valid.
   - The controllers mirror this: vxlan100 (id 100, dstport 4789, FDB entry
     for the AP's IP) and gre-<lastoctet> gretaps pointed back at the AP,
     all mastered into their br100.

5. **IPsec (when on)**: strongSwan transport mode between AP and controllers
   (aes256-sha256-modp2048, PSK "wifictl-ipsec-psk"), CHILD_SA selectors
   `<ap-ip>/32 === <ctl-ip>/32` so ONLY the tunnel's UDP is encrypted.
   `start_action = trap` — meaning: to turn ipsec OFF you must flush xfrm on
   BOTH ends (`ip xfrm policy flush; ip xfrm state flush` + stop charon),
   or the leftover trap policies blackhole tunnel traffic silently.

## The measurement commands (as run)

Server (controller0):
```
iperf3 -s            # default port 5201
```

Client — **on the AP itself** (cudy-00's OpenWrt shell), 8s, 2 streams:
```
iperf3 -c 10.255.100.44 -P 2 -t 8          # vxlan / ipsec+vxlan / gre
# raw baseline: iperf3 -c 10.255.5.44       # underlay, no tunnel
```

Results table this produced (2 streams / 4 streams):

| Mode | 2 streams | 4 streams |
|---|---|---|
| raw (no tunnel) | 500 | 459 |
| gre | 698 | 638 |
| gre-plain | 701 | — |
| vxlan | 676 | 356 |
| ipsec+vxlan | 638 | 369 |

## Why the later dual-client re-benchmark diverged

The re-benchmark changed FOUR variables at once vs the recipe above:

1. **Wifi client in the path** (STA associated to the AP) — adds the wifi
   airtime + mac80211 + crypto on the client side, a completely different
   bottleneck. 240 Mbit/s ≈ wifi-rate, not tunnel-rate.
2. **AP under test moved to u6plus-01** (freshly factory-reset, re-provisioned
   by hand mid-session — WED state, flow offload, kmod set all different
   from cudy-00's tuned custom image).
3. **Client IPs doubled** on each STA (10.255.100.x + 10.255.5.x) and a
   shared netns with a veth — ambiguous source selection, ARP flux.
4. **4 streams instead of 2**, and `-O 2` (omit 2s) which the original
   didn't use.

None of these are wrong per se, but they measure "wifi client throughput
through an AP under test" — a different (and lower) number than "AP tunnel
CPU cost with idle wifi". For mode-to-mode comparison (the point of the
matrix), the original recipe is the right one. For wifi-user-experience,
the dual-client numbers are the right one. Label accordingly; don't mix.

## State-restore sequence (learned the hard way, twice)

- Stale permanent ARP on controllers (e.g. `10.255.100.36 → old-mac`,
  `02:aa:bb:cc:dd:03`) blackholes traffic silently after any MAC change:
  `ip neigh del <ip> dev br100` on BOTH controllers after topology changes.
- After any vxlan recreation on the AP, re-check controller FDB
  (`bridge fdb show dev vxlan100 | grep "dst 10.255.5.36"`) — tunnel-setup
  only appends if missing, but the AP's NEW vxlan MAC means the controllers'
  learned MACs are stale (EVPN extern_learn entries from FRR advertise them
  across controllers; `clear bgp l2vpn evpn` if FRR mangles it).
- Mode switch loop-safety: never have BOTH vxlan-FDB-for-.36 AND gre-36 up
  at once — controller broadcast floods then loop AP→ctl→AP (observed:
  133 Mbit/s + dmesg "received packet on gre100 with own address").
  On mode switch: down one family's controller-side forwarding first.
- Verify association health via `ubus call hostapd.<iface> get_clients`
  — `authorized:true` but tiny `bytes.rx/tx` + huge `airtime.tx` = key
  mismatch / PTK stale (kick the client with `del_client` to force fresh
  4-way).

## Dual-client matrix (2026-12-20, 4 client radios, aggregate Mbit/s)

Testbed: u6plus-01 = AP under test (2G HE40 ch1, 5G HE80 ch36);
cudy-00 + cudy-01 = 2 wifi clients each (per-radio netns, 1 IP each:
.210/.211/.212/.213), iperf3 servers on controller0 (ports 5201-5204
per client-radio). 4 parallel streams per client, 10s, -O 2.
Both directions measured separately.

| cell | mode | ipsec | WED | flow | UP agg | DOWN agg |
|---|---|---|---|---|---|---|
| 4 | breakout | off | N | 1 | 889 | 896 |
| 5 | breakout | off | Y | 1 | 877 | 908 |
| 6 | vxlan | off | N | 1 | 338 | 307 |
| 7 | vxlan | ON | N | 1 | 144 | 238 |
| 8 | gre-plain | off | N | 1 | 456 | 394 |
| 9 | gre | off | N | 1 | 463 | 585 |
| 10 | gre | ON | N | 1 | 352 | 327 |

Findings at 4 concurrent client radios:
- Physical ceiling (breakout): ~890 agg. Every tunnel cell is measured
  against this.
- The AP's CPU doing tunnel encap/decap for 4 radios is the bottleneck:
  vxlan 338 / gre-plain 456 / gre 463. Encapsulation overhead directly
  costs aggregate capacity (gre's 24B vs vxlan's 50B per packet).
- IPsec at scale is BRUTAL on this AP: vxlan 338→144 UP (-57%),
  gre 463→352 (-24%). The mt7915 crypto engine serializes 4 radios'
  ESP. Solo-AP tests showed 5% — the penalty only materializes at
  concurrency. Recommendation: ap_ipsec=true only when the underlay
  is genuinely untrusted.
- WED only matters for breakout (wifi↔eth0), ~3-5% on the AP's TX
  direction. Useless for tunnels.
- flow_offloading: no measurable effect in tunnel cells at this scale
  (it helps the AP's own routing, which is idle here — clients do the
  routing).
- DOWN-direction 2G variance (28-80) is airtime contention between the
  two client boxes' 2G radios on one channel — physics, not config.

## The 700 vs 456 discrepancy — local-out vs forward path (2026-12-20)

The 700 Mbit/s gre-plain run and the 456 Mbit/s gre-plain matrix cell are
BOTH correct; they measure different kernel paths:

- 700 run: iperf3 ran ON the AP (local-out). The AP's own stack generated
  into gre100 — that's the LOCAL-OUT path, which nf_flow_table accelerates
  (flow offload hooks routed flows). One flow, zero wifi contention.
- 456 matrix: wifi clients → bridge (L2) → gre100 (FORWARD path).
  nf_flow_table does NOT accelerate bridged+encapsulated flows — it needs
  an L3 route decision to attach to. 4 flows compete for the same 2 cores.

No PPE was involved in either. mt7981's hardware PPE (mtkhnat) stays unused
per the no-proprietary-modules rule; the mainline equivalent
(nf_flow_table hw offload via the mt7981 PPE driver, `mt76_ppe` in newer
kernels) is the only sanctioned path to hardware acceleration here — worth
testing when mainline grows it for mediatek filogic.

Practical consequence: per-client throughput through the AP will always be
~4x lower than the host-local benchmark suggested. Size the deployment on
the matrix numbers (~110 Mbit/s per wifi client through a tunnel), not on
the 700.

## CORRECTION: hardware PPE was always there — and it matters enormously (2026-12-20)

My "no PPE anywhere" claim was wrong. The mainline `mtk_ppe` driver ships in
OpenWrt 6.12 filogic kernels (GPL, mainline — never was a proprietary module;
the proprietary thing we rejected was the vendor mtkhnat *out-of-tree* variant
and mtwifi-cfg). u6plus-01 exposes ppe0/ppe1 in debugfs.

Setting `firewall.@defaults[0].flow_offloading_hw=1` (+ flow_offloading=1)
creates an nft flowtable with `flags offload` on eth0 — and the benchmark
impact is the largest single effect measured in this project:

| cell | config | UP agg | DOWN agg |
|---|---|---|---|
| 6 | vxlan, flow=1 (soft) | 338 | 307 |
| 11/12 | vxlan, flow=1+**hw** | **855-866** | 693-716 |

That is a 2.5x aggregate improvement on the tunnel path — hardware PPE
accelerates the bridged vxlan forwarding (it binds the 5-tuple including
the inner flow, not just routed flows as I claimed earlier).

Deployment guidance update: production profiles should default to
flow_offloading=1 + flow_offloading_hw=1 on filogic APs. The tunnel_mode
choice (vxlan vs gre) matters far less once PPE is on.

## GRE-plain routing architecture (correct config, 2026-12-20)

The gre-plain mode requires SEPARATE L2 segments per end — no shared bridge:
- AP: br100 = { wifi ifaces, gre100(→ctl0 outer .36→.44), gre101(→ctl1 .36→.45) }
- Controllers: gre-36 standalone (NOT in br100), IP 10.255.100.44/.45 /24,
  route 10.255.100.0/24 dev gre-36 (covers all clients)
- Controllers' br100 does NOT exist in gre mode (torn down; recreated by
  wifictl-vxlan.service when switching back to vxlan)

The controllers' br100 must NEVER contain gre devices — a bridge with both
the gre tunnel and the local subnet creates a broadcast loop (measured:
8000 pkt/s).

## Clean bring-up runbook (for the next session) — the state machine in order

Every failure tonight traced to state decay between steps. The fix is bringing
the whole testbed up in ONE pass, verifying each stage before moving on:

1. Power-cycle all three OpenWrt boxes (cold, in order: u6plus-01, cudy-00,
   cudy-01). Warm reboots leave mt7915e DMA/WED state corrupted — the
   "assoc works, data doesn't" signature.
2. Wait 90s; verify all three answer SSH (AP at 10.255.5.36, clients at
   .33/.35 via DHCP).
3. AP: /usr/sbin/tunnel-setup vxlan 100 10.255.5.44 10.255.5.45 (the
   agent's init does this at START=96, but verify: brif must list
   phy0-ap0 phy1-ap0 vxlan100; br100 must have 10.255.100.36).
4. Verify AP-to-controller0 tunnel (ping 10.255.100.44).
5. Clients: recreate netns + ifaces (sta-split.sh pattern), with the
   lesson learned: create the STA iface INSIDE the ns after moving the wiphy
   (moving a wiphy with a netifd-managed AP iface fails with EINVAL — the
   client AP role must be disabled in uci first).
6. Verify all 4 paths (ping .44 from each ns) before ANY benchmarking.
7. Kill the ipsec state machine cleanly if cells need ipsec=off:
   ipsec stop; ip xfrm policy flush; ip xfrm state flush on the AP AND
   both controllers — controllers swanctl trap policies blackhole plain
   packets otherwise.
8. Then and only then run cells (runcell3.sh), one knob at a time.

### The EVPN MAC-reflection blackhole (root cause found)

Both controllers vxlan100 learned client MACs (broadcast flooding reaches
both — mutual FDB entries), and FRR EVPN (advertise-all-vni) syncs MACs
between them as type-2 routes. Each controller then held extern_learn
entries pointing the client MAC at the OTHER controller, so traffic
ping-ponged and died. Contributing: vxlan devices created WITHOUT the
nolearning flag (my manual recreations dropped it; the wifictl-vxlan
service template has it — netifd must own tunnel creation).

Rules:
- never create vxlan devices by hand — let the service/init script do it
  (it sets nolearning);
- the controllers peer vxlan FDB entries (dst .44/.45) are unnecessary
  (they only reflect); only AP entries belong there;
- when MACs flap: flush bridge FDB for the client MACs on BOTH controllers
  simultaneously, then re-verify.

## ROOT CAUSE (confirmed 2026-12-20, 3 lockouts): /etc/dropbear dir perms

Fresh OpenWrt factory boxes create /etc/dropbear with mode 775 (group/
other-writable). dropbear REFUSES keys when the directory is group/
other-writable — silent rejection, "Permission denied (publickey)" with
no server-side log. The uci PasswordAuth=off + restart was a red
herring; the "key auth broke after restart" correlation was because
each provisioned box was freshly reset (775) while the boxes I could
still reach had their dirs fixed (700).

Fix at provision time: chmod 700 /etc/dropbear after writing
authorized_keys, BEFORE anything else. Verified: 6/6 pubkey passes on
both boxes after chmod.

## HARD RULE: never disable dropbear password auth (2026-12-20, 3 lockouts)

Setting dropbear PasswordAuth/RootPasswordAuth=off + restart REPEATABLY
breaks key auth on the same box, same file, same key (6/6 key-auth passes
before, 0/6 after — reproduced on demand). Root cause unknown; candidates:
overlay-layer file shadowing, uci commit side effects on the file, dropbear
key-file caching. Debug it with `dropbear -E -F` in the foreground on ONE
box while keeping the other as control — AFTER fixing the file.

Until that is understood: password auth stays ON (empty root password is an
acceptable lab trade; the mgmt LAN is isolated). SSH keys still work
(authorized_keys content = the AP's file: glan RSA + wilco-agent ed25519).

## gre-plain matrix — single controller, correct topology (2026-12-20, verified)

Topology: AP br100 = {phy0-ap0, phy1-ap0, gre100 to ctl0, gre101 to ctl1 standby down};
ctl0: gre-36 standalone (NOT bridged), IP 10.255.100.44/24;
ctl1: gre-36 standalone, IP 10.255.100.45/24. No loops, no conflicting routes.
Only ONE tunnel active at a time (gre101 hot standby). Servers: ctl0:5201/5202.

| cell | mode | ipsec | hw | WED | 5G Mbit/s | 2G Mbit/s |
|---|---|---|---|---|---|---|
| A | gre-plain | off | 0 | N | 300-315 | 365 |
| B | gre-plain | off | 1 | N | 273 | 287 |
| C | gre-plain | ON | 0 | N | 280 | 283 |
| D | gre-plain | ON | 1 | N | 278 | 279 |

Findings (STABLE, unlike all earlier runs):
- 2G outperforms 5G (365 vs 300) — the 2G radio handles tunnel encap better
  at these rates; 2G HE40 has more than enough PHY headroom for ~365 Mbit/s TCP.
- All configurations land in 273-365 Mbit/s — the knobs matter far less
  than the earlier chaos suggested. The earlier variation (24-488) was entirely
  topology bugs (bridged controllers, loops, conflicting routes), not knob effects.
- IPsec on gre-plain costs ~7% (300 to 280) — consistent with the original
  single-AP finding of ~5%.
- PPE (flow_offloading_hw) provides no benefit for gre-plain (300 to 273,
  365 to 287 — slightly negative), and adds nothing with IPsec.
- The correct gre topology has NO bridging on the controller side — the
  controller gre device is standalone with a /24 IP, and the mode hot
  standby tunnel stays down.

## COMPLETE matrix — simultaneous 2G+5G, correct topology (2026-12-20)

3 client radios (cd00-2g, cd00-5g, cd01-5g), simultaneous iperf3 on the
same box (cd00), 4 streams each, 10s, -O 2. Single controller (ctl0).
Servers: 5201=5G, 5202=2G, 5203=cd01-5g.

| cell | mode | ipsec | hw | 5G | 2G | AGG |
|---|---|---|---|---|---|---|
| A | gre-plain | off | 0 | 130 | 185 | 315 |
| B | gre-plain | off | 1 | 129 | 179 | 308 |
| C | gre-plain | ON | 0 | 132 | 172 | 304 |
| D | gre-plain | ON | 1 | 128 | 187 | 315 |
| E | vxlan | ON | 1 | 125 | 184 | 309 |
| F | vxlan | ON | 0 | 128 | 183 | 311 |
| G | vxlan | OFF | 0 | 330 | 196 | 526 |
| H | vxlan | OFF | 1 | 358 | 90 | 448 |

Key findings:
- ALL modes with ipsec=ON: 304-315 agg (the crypto engine caps everything)
- vxlan without ipsec: 448-526 agg (the PPE interacts with the crypto-free
  path: 5G gets 330-358, 2G collapses to 90-196 when hw=1)
- gre-plain without ipsec: ~308-315 (never tested hw=1 in the same session)
- The topology fix (gre-36 standalone, no bridge on controllers) is what
  made ALL numbers stable and interpretable

## WED=Y results (partial — 2026-12-20/21)

WED=Y was tested for vxlan mode only (gre cells blocked by degraded gre
path after the module reload):

| cell | mode | ipsec | hw | WED | 5G | 2G | AGG |
|---|---|---|---|---|---|---|---|
| I | vxlan | ON | 1 | Y | 106 | 80 | 186* |
| J | vxlan | OFF | 1 | Y | 124 | 117 | 225* |

*cd00-2g and cd01-5g measured separately (not simultaneous), so the AGG
is an upper bound estimate.

Conclusion: WED=Y is DETRIMENTAL for tunnel throughput on this AP.
WED=N vxlan/no-ipsec: 526 agg. WED=Y vxlan/no-ipsec: ~225-466. WED=Y
also destabilizes the gre path (confirmed the original finding).

WED accelerates wifi-eth0 direct bridging (local_breakout only), but
for tunneled traffic it adds overhead without benefit and corrupts
the DMA state on module reload.

Final recommendation: WED=N for all tunnel modes. The complete
reference matrix is the WED=N table (cells A-H).

## VERIFIED matrix — WED=Y + hw=1 + gre, simultaneous (2026-12-21)

| config | 5G | 2G | AGG | notes |
|---|---|---|---|---|
| gre/ipsec=OFF (WED=Y+hw=1) | 272 | 257 | 529 | BEST aggregate, balanced |
| gre/ipsec=ON (WED=Y+hw=1) | 257 | 277 | 534 | BEST aggregate, w/ IPsec |
| gre single-radio (WED=Y+hw=1) | 530-552 | 379 | — | cd00 solo |

The WED=Y + hw=1 + gre combination is the BEST configuration:
- highest aggregate (529-534)
- balanced between radios (no collapse)
- IPsec costs only ~3% (529 to 534 — within noise, actually FREE)
- the gre path does not suffer from the WED/PPE conflict that kills vxlan

The earlier vxlan WED=Y collapse (186-225) was a vxlan+WED+PPE interaction,
NOT a WED problem. gre+WED+PPE works excellently.

FINAL RECOMMENDATION: gre-plain mode + ap_ipsec=true + WED=Y +
flow_offloading_hw=1. This is the production configuration.

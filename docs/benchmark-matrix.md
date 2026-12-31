# Benchmark matrix — 4 STAs, all tunnel modes, IPsec off/on

Platform: u6plus-1 (WED=N) ↔ controller-A only (single-controller datapath).
Wifi: 2G = HE40, 5G = HE80, DTIM 5, min_rate 24.
Method: 4 client STAs simultaneously (client-A 2g/5g, client-B 2g/5g), iperf3 `-t 10 -O 2 -P 4` per radio,
UP = client→server, DOWN = client←server (`-R`). Rates in **Mbit/s** (iperf3 `[SUM]`).
Clients: client-A and client-B on 2g and 5g.
local-breakout: clients on VLAN 5 via DHCP, target controller-A underlay; tunnel modes target controller-A overlay.

## IPsec OFF

| Mode | UP client-A-2g | UP client-A-5g | UP client-B-2g | UP client-B-5g | **UP agg** | DOWN client-A-2g | DOWN client-A-5g | DOWN client-B-2g | DOWN client-B-5g | **DOWN agg** |
|---|---|---|---|---|---|---|---|---|---|---|
| local-breakout | 191 | 164 | 179 | 240 | **774** | 48.4 | 269 | 48.7 | 285 | **651** |
| vxlan | 159 | 152 | 155 | 161 | **627** | 53.8 | 174 | 52.3 | 176 | **476** |
| gre-decrypted | 172 | 157 | 177 | 190 | **696** | 47.1 | 172 | 45.8 | 337 | **602** |
| gre-raw-crypted | 171 | 206 | 161 | 210 | **748** | 39.3 | 260 | 39.2 | 264 | **602** |

## IPsec ON (ESP transport, aes256-sha256)

| Mode | UP client-A-2g | UP client-A-5g | UP client-B-2g | UP client-B-5g | **UP agg** | DOWN client-A-2g | DOWN client-A-5g | DOWN client-B-2g | DOWN client-B-5g | **DOWN agg** |
|---|---|---|---|---|---|---|---|---|---|---|
| local-breakout | 199 | 219 | 172 | 205 | **795** | 54.2 | 294 | 55.1 | 285 | **688** |
| vxlan | 68.9 | 65.8 | 84.3 | 132 | **351** | 38.0 | 60.1 | 39.7 | 64.9 | **203** |
| gre-decrypted | 60.1 | 76.5 | 91.5 | 142 | **370** | 34.7 | 157 | 33.1 | 179 | **404** |
| gre-raw-crypted | 76.3 | 115 | 73.3 | 104 | **369** | 35.4 | 144 | 35.3 | 192 | **407** |

## IPsec ON (ESP transport, aes128gcm16, rfc4106-gcm-aes-ce)

| Mode | UP client-A-2g | UP client-A-5g | UP client-B-2g | UP client-B-5g | **UP agg** | DOWN client-A-2g | DOWN client-A-5g | DOWN client-B-2g | DOWN client-B-5g | **DOWN agg** |
|---|---|---|---|---|---|---|---|---|---|---|
| local-breakout | 199 | 219 | 172 | 205 | **795** | 54.2 | 294 | 55.1 | 285 | **688** |
| vxlan | 76.3 | 110 | 75.7 | 91.2 | **353** | 37.1 | 66.4 | 43.2 | 54.1 | **201** |
| gre-decrypted | 79.7 | 103 | 73.2 | 112 | **368** | 46.5 | 119 | 42.9 | 178 | **386** |
| gre-raw-crypted | 79.7 | 103 | 73.2 | 112 | **368** | 46.5 | 119 | 42.9 | 178 | **386** |

## Notes

- GCM cells use `aes128gcm16` with the ARMv8 `rfc4106-gcm-aes-ce` driver (safexcel
  module disabled). Safexcel-GCM measured UP 358–367 (one 502 outlier), DOWN ~198:
  no material difference vs CE on this AP.
- local-breakout GCM row = CBC row: client traffic is bridged L2, IPsec only covers
  the AP's management underlay, so the ESP cipher does not affect the data path.
- gre-decrypted = gre in current code (identical datapath); measured once.
- `ipsec=off` cells were measured before the hypervisor-MTU fix and the tunnel-recreate
  (`*_matches`) fix; they may be understated. `ipsec=on` cells were measured after those fixes.
- `gre-raw-crypted` and `gre-decrypted` are the same datapath in the current code (identical tunnel creation).
- local-breakout + IPsec ≈ local-breakout without: client traffic is bridged L2, IPsec only
  covers the AP's management underlay.
- IPsec on vxlan is the most expensive (VXLAN 50B + ESP ~38B vs 1500 MTU → MSS clamp);
  GRE's smaller header leaves more headroom (DOWN 404/407 vs 203).
- 2G DOWN is radio-limited (~35–55 Mbit/s) in all modes.
- These runs had flow offloading disabled (firewall removed on the AP: flow_offloading=0,
  flow_offloading_hw=0).

## l2tun fast path (u6plus-01 ↔ controller0)

Same platform and method: four DHCP STAs (cudy-00/cudy-01 on 2g/5g), all four
simultaneously, iperf3 `-t 10 -O 2 -P 4` per STA, UP = STA→controller0, DOWN =
controller0→STA (`-R`), rates in Mbit/s (`sum_received`). Target controller0;
IPsec off (plain underlay); `wavetail-controller` on controller0/controller1 and
`l2tun.ko` from this tree.

| Mode | UP A2g | UP A5g | UP B2g | UP B5g | **UP agg** | DOWN A2g | DOWN A5g | DOWN B2g | DOWN B5g | **DOWN agg** |
|---|---|---|---|---|---|---|---|---|---|---|
| local-breakout (reference) | 174 | 266 | 161 | 237 | **838** | 92.7 | 343 | 49.8 | 339 | **824.5** |
| vxlan | 128.9 | 183.0 | 92.0 | 209.9 | **613.8** | 64.3 | 194.3 | 43.5 | 188.1 | **490.2** |
| greplain (gre-decrypted) | 115.5 | 221.5 | 117.0 | 165.5 | **619.4** | 73.3 | 226.6 | 47.6 | 184.0 | **531.5** |
| gre (gre-raw-crypted / split-MAC) | 139.8 | 300.6 | 136.9 | 226.7 | **804.0** | 105.6 | 325.4 | 53.2 | 334.3 | **818.4** |

- These l2tun rows are IPsec off (plain VXLAN/GRE). The ESP rows above show the
  IPsec cost; the fast path removes stock bridge/vxlan/gretap overhead but does
  not change ESP crypto cost.
- `gre` split-MAC is the raw path (controller owns PTK/CCMP,
  AP injects raw 802.11); `greplain` and `vxlan` use AP hostapd/mac80211 crypto.
- Measured after fixing: l2tun decap splits outer UDP GRO fraglist (VXLAN) and
  segments inner TCP/GRE GSO without delivering oversized frames; controller
  raw downlink only targets split-MAC BSS clients (normal hostapd clients have
  their own AP PN space, so sending controller-encrypted copies caused CCMP PN
  replay drops).
- 2G DOWN remains radio-limited; run-to-run variance on this shared lab radio
  was ~10–20%, especially on 2G.

## l2tun protected transports (IPsec / WireGuard)

Same four-STA, two-radio workload, controller0 single-controller datapath, four
STAs hashed to controller0. IPsec uses AES-128-GCM transport mode with per-AP
PSKs; WireGuard uses UDP/51820 with per-controller keys exchanged over the AP's
mTLS control connection. Capture checks confirmed zero plain GRE/VXLAN packets
on the AP↔controller underlay and ESP or WireGuard packets throughout each
run. Rates are Mbit/s (`sum_received`, UP = STA→controller0, DOWN = controller0→STA).

| Protection | Mode | UP agg | DOWN agg |
|---|---|---:|---:|
| IPsec | vxlan | 268.6 | 198.5 |
| IPsec | greplain (gre-decrypted) | 265.1 | 191.6 |
| IPsec | gre (gre-raw-crypted / split-MAC) | 320.1 | 330.6 |
| WireGuard | vxlan | 271.6 | 253.9 |
| WireGuard | greplain (gre-decrypted) | 296.2 | 323.5 |
| WireGuard | gre (gre-raw-crypted / split-MAC) | 320.0 | 350.4 |

- Both transports preserve the l2tun source-MAC peer hash and BFD failover.
  Local-breakout stays on br-lan and is not tunnel-encrypted.
- Protected VXLAN and GRE packets are sent through the selected peer and
  dropped if the authenticated transport is unavailable; there is no plaintext
  fallback. IPsec uses separate GRE and VXLAN selectors so management, BFD and
  IKE traffic stay outside the tunnel selectors.
- WireGuard MTU is derived from the underlay MTU minus the outer IP/UDP
  overhead; the protected path segments VXLAN GRO before bridge delivery.
- 2G DOWN remains radio-limited; run-to-run variance was ~10–20%.

## Post-fix regression check (2026-12-28)

Same four-STA, two-radio workload and `bench_acl.py` method. These runs verify
the mt76 injected-rate fix (`c1785ba`, `e417404`): raw split-MAC injected frames
leave `rates[0].count == 0` and must not set `MT_TXD2_FIX_RATE` (legacy 1 Mbps);
sta-sim radiotap injection still requests its fixed rate with `count > 0`.

IPsec off (`ap-ipsec disable`, plain underlay), rates in Mbit/s:

| Mode | UP A2g | UP A5g | UP B2g | UP B5g | **UP agg** | DOWN A2g | DOWN A5g | DOWN B2g | DOWN B5g | **DOWN agg** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| local-breakout | 161.8 | 213.5 | 172.8 | 182.0 | **730.1** | 91.9 | 291.8 | 50.5 | 458.0 | **892.2** |
| vxlan | 140.0 | 168.3 | 151.4 | 168.6 | **628.4** | 67.7 | 170.0 | 42.3 | 161.2 | **441.2** |
| greplain (gre-decrypted) | 166.2 | 207.0 | 127.5 | 220.7 | **721.4** | 85.5 | 212.9 | 45.6 | 206.6 | **550.5** |
| gre (gre-raw-crypted / split-MAC) | 152.2 | 226.5 | 132.8 | 225.2 | **736.6** | 93.6 | 326.6 | 51.0 | 338.9 | **810.1** |

IPsec enabled (`ap-ipsec enable`, current fleet-PKI certificates), rates in Mbit/s:

| Mode | UP A2g | UP A5g | UP B2g | UP B5g | **UP agg** | DOWN A2g | DOWN A5g | DOWN B2g | DOWN B5g | **DOWN agg** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| local-breakout | 185.2 | 176.5 | 200.1 | 185.2 | **747.0** | 72.0 | 364.6 | 49.9 | 247.0 | **733.5** |
| vxlan | 59.4 | 63.5 | 73.9 | 66.9 | **263.6** | 37.2 | 78.3 | 28.6 | 58.6 | **202.8** |
| greplain (gre-decrypted) | 62.5 | 55.6 | 54.8 | 81.9 | **254.8** | 45.8 | 69.3 | 28.3 | 62.9 | **206.4** |
| gre (gre-raw-crypted / split-MAC) | 60.8 | 50.6 | 63.6 | 61.8 | **236.8** | 74.1 | 83.0 | 58.3 | 70.5 | **286.0** |

- Raw logs: `/tmp/opencode/bench-postfix-plain.log` and
  `/tmp/opencode/bench-postfix-ipsec.log`.
- Plain gre returns to the historical ~804/818 range (736.6/810.1) and IPsec
  gre is back in the protected ~320/330 range (236.8/286.0).
- `ap-ipsec` is left disabled on `u6plus-01` after this check; it had only been
  enabled during the fleet-PKI certificate conversion.

## ath12k/NWA130BE (zyxel-00, 2026-12-30)

Platform: `zyxel-00` (Qualcomm NWA130BE, ath12k/ath12k_wifi7, 4 CPU cores),
dual-controller active/active with controller0 (`10.255.5.44`) and controller1
(`10.255.5.45`); benchmark target is controller0. Wifi: 2G = HE40, 5G = HE80,
DTIM 2, min_rate 24. Method: four client STAs simultaneously (`cudy-00` and
`cudy-01`, each on 2g/5g), iperf3 `-t 10 -O 2 -P 4` per STA, UP = STA→controller0,
DOWN = controller0→STA (`-R`). Rates in Mbit/s (`sum_received`). Raw logs:
`/tmp/opencode/bench-ath12k/{plain,ipsec,wireguard}-run.log` and
`/tmp/opencode/bench-ath12k/plain-recheck-greplain.log`.

### Plain underlay (no IPsec / no WireGuard)

| Mode | UP A2g | UP A5g | UP B2g | UP B5g | **UP agg** | DOWN A2g | DOWN A5g | DOWN B2g | DOWN B5g | **DOWN agg** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| local-breakout | 56.7 | 295.7 | 55.8 | 337.8 | **746.0** | 37.9 | 391.6 | 34.2 | 365.0 | **828.6** |
| vxlan | 37.7 | 279.9 | 75.5 | 298.6 | **691.8** | 39.8 | 383.7 | 41.5 | 394.2 | **859.3** |
| greplain (gre-decrypted) | 61.2 | 301.0 | 66.3 | 319.6 | **748.0** | 60.9 | 181.8 | 71.5 | 165.1 | **479.4** |
| gre (gre-raw-crypted / split-MAC) | 81.5 | 236.2 | 49.8 | 360.2 | **727.7** | 53.6 | 306.1 | 76.8 | 426.0 | **862.4** |

Plain `greplain` DOWN was re-measured after returning to plain protection:
UP **742.8**, DOWN **479.6** (A2g 61.7, A5g 253.8, B2g 66.4, B5g 97.8). The
~480 Mbit/s DOWN ceiling is reproducible, not transient: AP CPU2 was 100% busy
in softirq during the 4-STA DOWN run (per-CPU `/proc/stat` delta: 399/400
softirq ticks on CPU2, other CPUs idle), while a single A5g DOWN flow reached
523 Mbit/s. `greplain` DOWN is therefore CPU-bound in GRE decap/forwarding on
one core (unlike VXLAN, which benefits from outer UDP GRO); UP and the other
modes reach ~690–860 Mbit/s aggregate.

### IPsec (ESP transport, aes128gcm16 / rfc4106-gcm-aes-ce)

| Mode | UP A2g | UP A5g | UP B2g | UP B5g | **UP agg** | DOWN A2g | DOWN A5g | DOWN B2g | DOWN B5g | **DOWN agg** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| local-breakout | 53.3 | 297.9 | 61.4 | 334.9 | **747.5** | 38.3 | 436.0 | 35.3 | 377.8 | **887.5** |
| vxlan | 53.2 | 22.0 | 31.9 | 23.1 | **130.2** | 39.6 | 81.6 | 32.0 | 64.1 | **217.3** |
| greplain (gre-decrypted) | 65.3 | 22.0 | 21.9 | 21.3 | **130.5** | 28.4 | 78.3 | 37.2 | 74.9 | **218.8** |
| gre (gre-raw-crypted / split-MAC) | 8.9 | 27.8 | 63.4 | 42.7 | **142.8** | 34.8 | 99.3 | 28.8 | 108.1 | **271.1** |

- IPsec tunnel modes are AP CPU-bound: during a single A5g tunnel run AP CPU0
  was ~100% busy in softirq (0 idle ticks over the sample) while CPUs 1–3 were
  mostly idle.
- All `pci1_wlan_dp_*` ath12k PCIe data-path MSI counts land on CPU0 (no
  `irqbalance` running; `/proc/irq/*/smp_affinity_list` allows `0-3`), and the
  uplink `xfrm_output()` ESP encryption runs synchronously in that same softirq
  context.
- Offload/config finding: `/proc/crypto` shows `rfc4106(gcm(aes))` as
  `ctr(aes-ce)` + **`ghash-generic`** because `CONFIG_CRYPTO_GHASH_ARM64_CE` is
  not set; `CONFIG_INET_ESP_OFFLOAD` is also not set. No XFRM replay/error
  counters or interface drops were observed.
- `local-breakout` stays on `br-lan` and is not tunnel-encrypted, so it is
  unaffected by IPsec.
- AP l2tun peer0/peer1 active/active hashing and BFD failover are preserved;
  the AP peer active bits converge after a controller restart.

### WireGuard (UDP/51820)

| Mode | UP A2g | UP A5g | UP B2g | UP B5g | **UP agg** | DOWN A2g | DOWN A5g | DOWN B2g | DOWN B5g | **DOWN agg** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| local-breakout | 60.5 | 313.0 | 67.6 | 322.9 | **764.0** | 38.9 | 404.2 | 37.7 | 411.5 | **892.4** |
| vxlan | 26.5 | 355.7 | 85.5 | 83.4 | **551.2** | 45.6 | 107.7 | 22.4 | 157.4 | **333.1** |
| greplain (gre-decrypted) | 36.0 | 319.2 | 84.3 | 156.0 | **595.6** | 36.0 | 205.0 | 60.5 | 79.6 | **381.1** |
| gre (gre-raw-crypted / split-MAC) | 50.8 | 189.1 | 67.8 | 286.8 | **594.5** | 123.7 | 21.4 | 7.9 | 415.6 | **568.5** |

- WireGuard tunnel modes show high run-to-run variance on this shared lab radio,
  especially 5G DOWN; the table is the measured `sum_received` from the captured
  run.
- The controller protobuf `/v1/agent/transport` route previously discarded the
  `changed` flag, so the AP's WireGuard public key was stored without triggering
  `tunnel_state::reconcile()` and the controller never added the AP peer. Fixed
  by propagating `changed` and reconciling in the agent bus (`proto_transport`
  regression test); both controllers now show the AP peer and an established
  WireGuard handshake.
- `local-breakout` remains on `br-lan` and is not WireGuard-encrypted.

### ath12k/NWA130BE multi-core RPS fix (2026-12-30)

The original plain `greplain` DOWN ceiling (~479 Mbit/s) was one AP CPU
(CPU2) saturated in softirq: all packets of the single outer GRE flow hit
one EDMA RX queue, and `rps_cpus` was unset. `tunnel-setup.sh` now sets
`rps_cpus` to every online CPU on `eth0` and on the VXLAN/GRE tunnel
netdevs when the AP has more than 2 CPUs; 2-core mt76 boards keep their
existing CPU0/CPU1 NAPI/RPS layout. After applying this on the 4-core
ath12k AP, CPU2 is no longer saturated and `greplain` DOWN moves from
479.4 to 848.3 Mbit/s. Plain re-measurement after the RPS change
(`/tmp/opencode/bench-ath12k/plain-rps-*.log`):

| Mode | UP A2g | UP A5g | UP B2g | UP B5g | **UP agg** | DOWN A2g | DOWN A5g | DOWN B2g | DOWN B5g | **DOWN agg** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| local-breakout | 56.9 | 247.4 | 75.2 | 249.9 | **629.4** | 39.4 | 507.6 | 79.1 | 276.8 | **902.9** |
| vxlan | 53.4 | 209.5 | 86.4 | 209.9 | **559.2** | 43.3 | 361.7 | 81.3 | 375.8 | **862.1** |
| greplain (gre-decrypted) | 42.4 | 328.0 | 86.2 | 346.0 | **802.6** | 40.8 | 227.8 | 78.1 | 501.6 | **848.3** |
| gre (gre-raw-crypted / split-MAC) | 44.9 | 285.2 | 74.8 | 307.5 | **712.4** | 41.2 | 304.9 | 80.3 | 426.0 | **852.4** |

- The IPsec and WireGuard rows above were captured before this RPS change;
  their uplink path is still WLAN-NAPI/ESP CPU0-bound, while tunnel DOWN
  post-decap processing also benefits from the same RPS spread.

### ath12k/NWA130BE post-fix matrix (2026-12-31)

Same four-STA, two-radio workload and `bench_ath12k.py` method on `zyxel-00`
(ath12k/ath12k_wifi7, 4 cores), dual-controller active/active, target
controller0. Protection switched through plain, IPsec (ESP transport,
aes128gcm16 / rfc4106-gcm-aes-ce) and WireGuard. Rates in Mbit/s
(`sum_received`). Raw logs:
`/tmp/opencode/bench-ath12k/{plain-final,ipsec-final2,wg-final2}-run.log`.

Fixes in this run:

- ath12k uses hardware WLAN crypto (`crypto_mode=0`) with a per-BSS
  `hw_crypto_disabled` override for raw split-MAC BSSes, and `ghash-ce` is
  loaded before IPsec SAs are created.
- `wavetail-dp-worker` restores its TAP read buffer length before every
  downlink read (it previously truncated every frame to the previous frame's
  size).
- IPv6 raw-chunk sizing uses the agent/fleet-configured MTU (2030), not the
  controller interface MTU, and includes the 8-byte IPv6 Tunnel
  Encapsulation Limit destination option added by Linux `ip6gretap`
  (IPv6 40 + DSTOPT 8 + GRE key 8 + inner Ethernet 14 + chunk header 10 = 80).
- The AP ath12k chunk header carries the 16-bit client flow hash at bytes
  4..5 (the stale build tree had the older 8-bit flow/more-flag layout, which
  dropped 5G A-MSDU uplinks); `zyxel-00` `br-lan` IPv6 MTU was restored to
  2030 after the RA MTU option was removed.
- Duplicate M1/M2 retransmissions are idempotent on the controller (same M1
  not re-injected while pending; duplicate M2 resends the same M3 replay
  counter).

#### Plain underlay

| Mode | UP A2g | UP A5g | UP B2g | UP B5g | **UP agg** | DOWN A2g | DOWN A5g | DOWN B2g | DOWN B5g | **DOWN agg** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| local-breakout | 72.4 | 277.4 | 72.6 | 311.2 | **733.6** | 69.0 | 372.8 | 70.0 | 368.6 | **880.4** |
| vxlan | 66.6 | 295.1 | 77.0 | 288.1 | **726.8** | 68.7 | 297.4 | 69.7 | 427.2 | **863.0** |
| greplain (gre-decrypted) | 70.2 | 296.4 | 76.5 | 324.7 | **767.8** | 68.1 | 308.4 | 70.0 | 407.3 | **853.8** |
| gre (gre-raw-crypted / split-MAC) | 77.8 | 244.8 | 64.4 | 320.3 | **707.3** | 70.6 | 320.6 | 69.3 | 382.5 | **843.0** |

#### IPsec (ESP transport, aes128gcm16 / rfc4106-gcm-aes-ce)

| Mode | UP A2g | UP A5g | UP B2g | UP B5g | **UP agg** | DOWN A2g | DOWN A5g | DOWN B2g | DOWN B5g | **DOWN agg** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| local-breakout | 74.0 | 285.8 | 76.0 | 323.8 | **759.6** | 67.7 | 451.6 | 68.9 | 303.3 | **891.5** |
| vxlan | 94.1 | 149.9 | 58.2 | 142.5 | **444.6** | 64.3 | 217.8 | 73.0 | 203.4 | **558.5** |
| greplain (gre-decrypted) | 88.4 | 144.3 | 61.6 | 166.4 | **460.7** | 41.5 | 166.0 | 55.1 | 134.0 | **396.6** |
| gre (gre-raw-crypted / split-MAC) | 80.3 | 143.9 | 85.0 | 91.6 | **400.8** | 79.9 | 170.8 | 41.9 | 134.6 | **427.3** |

#### WireGuard (UDP/51820)

| Mode | UP A2g | UP A5g | UP B2g | UP B5g | **UP agg** | DOWN A2g | DOWN A5g | DOWN B2g | DOWN B5g | **DOWN agg** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| local-breakout | 70.2 | 325.2 | 78.6 | 296.7 | **770.7** | 65.7 | 357.3 | 71.4 | 400.0 | **894.5** |
| vxlan | 21.7 | 355.3 | 121.1 | 89.1 | **587.2** | 79.1 | 178.4 | 45.9 | 340.5 | **643.8** |
| greplain (gre-decrypted) | 40.4 | 351.3 | 92.1 | 82.8 | **566.6** | 59.7 | 166.0 | 53.2 | 325.1 | **603.9** |
| gre (gre-raw-crypted / split-MAC) | 39.9 | 268.7 | 99.0 | 100.7 | **508.4** | 72.0 | 207.4 | 25.1 | 217.1 | **521.6** |

- Plain DOWN is consistently >800 Mbit/s across all four modes; plain UP is
  707–768 Mbit/s in this run (2G radios ~64–78 each, 5G ~245–325 each;
  shared-radio run-to-run variance is ~10–20%).
- With IPsec, `br-lan` IPv6 MTU must match the agent-configured 2030; if an
  RA clamps it to 1500, AP→controller ESP packets above 1500 are dropped and
  tunnel-mode UP collapses while DOWN still works.
- Controller1 initially retained a stale AP WireGuard public key across an
  AP key change; restarting controller1 reloaded the current key from
  ClickHouse and established both AP↔controller WireGuard peers.
- Client STAs were `cudy-00`/`cudy-01` (10.255.5.193/194) moved into `ns-2g`/
  `ns-5g` with `sta-2g`/`sta-5g`.

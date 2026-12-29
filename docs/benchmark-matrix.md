# Benchmark matrix — 4 STAs, all tunnel modes, IPsec off/on

Platform: AP-1 (WED=N) ↔ controller-A only (single-controller datapath).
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
- `gre` split-MAC is the controller-keyed raw path (controller owns PTK/CCMP,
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

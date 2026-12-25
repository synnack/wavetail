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

# CSI/CFR vector bearing for indoor localization

This document records the observable and model used by the controller's
CSI/CFR bearing fusion. It complements IEEE 802.11-2020 §19.3.11 (channel
state information / beamforming feedback) and §9.4.2.21 / §11.10.9.1
(measurement and beacon reports used alongside bearing observations).

## Observable

A two-chain receiver observes the cross-chain phase difference at the
channel centre:

```
Delta_phi_meas = arg(H1[k] * conj(H0[k]))   (evaluated at centre k)
```

For a linear two-element array with spacing `d`, at carrier frequency `f`,
and a transmitter at world bearing `phi` (0 = north, clockwise positive),
with array broadside world bearing `beta`:

```
Delta_phi_geom = 2*pi * d * f / c * sin(phi - beta)
Delta_phi_meas = Delta_phi_geom + Delta_phi_hw + noise
```

`sin(phi - beta)` is symmetric about the array axis: a two-element array
cannot distinguish `phi` from `beta + pi - (phi - beta)`. In 2D this gives
two mirror rays; in 3D it gives a cone. The controller therefore models the
observation as a wrapped phase-residual likelihood rather than a single
precise ray:

```
residual = wrap(Delta_phi_geom - (Delta_phi_meas - Delta_phi_hw))
chi2    += (residual / sigma_phi)^2
```

The mirror branch and any grating lobes (when `d > lambda/2`) are preserved
by evaluating the residual directly over the floorplan grid. Other anchors'
RSSI, wall attenuation and 802.11mc/11az ranges resolve the branches.

## Calibration

Calibration is per AP, per band (`2g`/`5g`/`6g`), stored in `fleet.kdl`:

```kdl
ap "ap1" {
    bearing "5g" {
        antenna-spacing-mm 30.0
        phase-offset-deg 12.5
        bearing-offset-deg 0.0
    }
}
```

CLI equivalent:

```sh
wavetail configure
wavetail set ap ap1 bearing 5g antenna-spacing-mm 30.0
wavetail set ap ap1 bearing 5g phase-offset-deg 12.5
wavetail set ap ap1 bearing 5g bearing-offset-deg 0.0
```

`phase-offset-deg` is the per-unit RF-chain phase offset (`Delta_phi_hw`),
measured once against a known reference position. `bearing-offset-deg`
rotates the physical array broadside relative to the AP placement azimuth
(the floorplan AP `azimuth`/`facing` field). Antenna spacing is model/band
specific, but phase offset is per unit and may drift with temperature;
recalibrate after repairs or antenna changes.

## Capture paths

- **ath12k CFR** (`method = "cfr"`): debugfs per-station `cfr_capture` arms
  up to four short captures within one locate request and the driver's
  relayfs stream (`cfr_capture0`) supplies metadata version 9 plus a
  per-subcarrier I/Q payload. The parser derives the cross-chain phase from
  the payload for both per-tone-interleaved and per-chain-block layouts,
  picking the layout with the lower phase-line residual, and rejects
  null/sentinel metadata (`0xffff`, all-zero chains). The firmware metadata
  `chain_phase[]` is only a fallback when the payload is absent or unusable.
  Requires the driver's `cfr_enable_bmap` module parameter to include the
  chipset at boot; the agent arms a method-1 NULL frame with phase
  (`1 0 0 1`).
- **mt76 CSI** (`method = "csi"`): nl80211 vendor subcommand
  `MTK_NL80211_VENDOR_SUBCMD_CSI_CTRL` (0xc2, vendor id 0x0ce7) on
  connac2 (mt7915e/mt798x). For each locate the agent configures the
  QoS Data frame-type filter (type 3, value 34), event output (type 9,
  value 1), and starts capture (mode 1); it dumps per-chain I/Q
  subcarriers while real over-the-air QoS Data frames are flowing, then
  stops capture (mode 0). Connac2 captures are unfiltered in firmware and
  target MACs are selected from the dumped records in userspace; no
  firmware station MAC filter is required (connac3 still uses the
  station-filter/type-9 active-report path). Firmware may segment 80 MHz
  reports; the driver reassembles segments per chain before exposing
  complete chain records. The agent pairs RX chains with the same
  timestamp and fits the cross-chain phase slope/intercept across
  subcarriers, collecting up to four observations per locate.

The AP agent reports compact observations only (no raw per-subcarrier I/Q)
to the controller over the mTLS agent bus at `/v1/agent/bearing-report`.
Observations for one BSSID are kept as a batch and fused on the controller
with a weighted circular mean, tightening the phase sigma when independent
captures agree. The report carries at most eight bearing observations.

### Background sweep and whitelist

On mt76 APs the agent keeps a bounded background CSI sweep at roughly one
short capture per second, rotating one radio per tick. When weak clients
(signal at or below `low_snr_threshold_dbm`, or `beacon_all_clients`) are
present, up to eight of them are requested as the capture targets for one
window (connac2 filters the dumped records in userspace; connac3 programs
the driver station filter); each client is retried at most once per 30 s.
When no weak clients are pending, the idle sweep runs without targets and
reports per-transmitter observations, with a 30 s per-client report cooldown.
Explicit locate requests queue ahead of the background sweep via the worker
busy check.

### Active AP-to-AP sounding

mt76 CSI only emits reports for real over-the-air QoS Data frames from a
transmitter present in the radio's firmware station table (IEEE
802.11-2020 §9.2.4.1.3/§9.2.4.5), so floor verification and calibration
cannot rely on monitor-injected local frames or beacons. The controller
therefore builds a full-mesh sounding plan per floor and per radio
(`sounding.rs`): every placed AP radio with a WPA2-PSK BSS (preferring
AP-handshake profiles over controller-handshake PSK profiles) is paired with
every other AP radio on the same op-class/channel. For each ordered pair
(local AP, peer AP) the local AP creates one managed sounding station vif
with a deterministic locally administered MAC (`02:57:54:xx:xx:xx`,
derived from the local AP, peer AP, op-class and channel) and associates it
to the peer's chosen BSS. Every peer BSSID is therefore present in each
AP's firmware station table, so the firmware emits CSI reports for frames
transmitted by all peers, and every AP BSS has associated sounding stations
from all peers without requiring real clients.

The chosen sounding BSSID is also the representative BSSID used by **Verify
floor** for that AP radio, so the verify target is exactly the transmitter
that sends sounding frames. While sounding is configured, each AP sends a
64-byte unicast Ethernet frame (experimental Ethertype `0x88b5`) every
200 ms from its chosen BSS to a sounding station associated to that BSS
(deduplicated per BSS/target). mac80211 transmits these as QoS Data frames
with the AP BSSID as transmitter address; every other AP on the channel
receives them and measures CSI against that BSSID. The frames are tiny (one
frame per AP BSS per 200 ms, <0.1% airtime) and are only sent on the
serving channel. Wildcard floor-verify locate requests capture QoS Data
(not beacons) so these active sounding frames are measured. Off-channel
sounding is a later optimization; the in-channel periodic frames already let
both explicit locate captures and the background sweep accumulate AP-to-AP
bearings. The internal sounding stations use the `02:57:54` prefix and are
not reported to the controller as clients.

The controller broadcasts locate requests to every other AP that has a
same-SSID BSS on the serving channel/op-class so all APs that can hear the
client contribute bearings. In the floorplan edit view step 4, **Verify
floor (all bands)** queues locate requests on every AP on the floor targeting
one representative BSSID per other AP radio sharing each channel/op-class,
in both directions for cross-verification; the agent wildcard interface path
selects one interface per distinct channel so each band is captured once
instead of once per BSS. **Calibrate floor**
jointly solves the bearing calibration (spacing, phase offset and bearing
offset) for all APs and bands on the floor from those AP-to-AP bearing
observations and stages the result in the candidate configuration. **Calibrate
selected AP** runs the same solver restricted to one AP when a single AP needs
recalibration. The step-4 progress bar polls AP/pair observation counts while
verify is running. The calibration solver cross-checks AP-to-AP RSSI and range
observations against the floorplan geometry; RSSI mismatches beyond 15 dB,
range mismatches beyond the reported uncertainty or 3 m, and inconsistent
bearing residuals are reported as conflicts with expected/observed values, and
any conflict blocks all calibration updates. Solved updates show old/new phase
and bearing offsets and are overlaid on the plan together with conflict lines.

The destructive **Place all radios on calibration channels** action requires a
confirmation dialog and stages per-AP channel and TX-power overrides of
2.4 GHz channel 1, 5 GHz channel 36, 6 GHz channel 1 and 20 dBm for every AP
placed on the floor, so all APs on each band share one channel and power level
during calibration. It only stages the
candidate configuration; review, commit or discard through the normal pending
configuration flow.

### 802.11mc FTM responder status

The controller and agent already propagate `ftm_responder` only to BSSes
whose phy advertises `ENABLE_FTM_RESPONDER`, and request 11k FTM Range
Reports from capable same-SSID responders. The mt76 driver in this tree
does not yet implement an 802.11mc FTM responder offload (MediaTek firmware
exposes no FTM responder command in the supported mt76 interfaces), so mt76
APs do not advertise the capability and ranging falls back to CFR/CSI
bearings, RSSI-derived ranges and client 11k beacon/range reports.

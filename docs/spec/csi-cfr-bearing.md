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

- **ath12k CFR** (`method = "cfr"`): debugfs per-station `cfr_capture` arms a
  single-shot capture and the driver's relayfs stream (`cfr_capture0`)
  supplies metadata version 9 with peer MAC, centre frequency and
  `chain_phase[]`. Requires the driver's `cfr_enable_bmap` module parameter
  to include the chipset at boot.
- **mt76 CSI** (`method = "csi"`): nl80211 vendor subcommand
  `MTK_NL80211_VENDOR_SUBCMD_CSI_CTRL` (0xc2, vendor id 0x0ce7) configures
  per-STA active-mode capture (QoS-NULL ACK) and dumps per-chain I/Q
  subcarriers. The agent pairs RX chains and fits the cross-chain phase
  slope/intercept across subcarriers.

The AP agent reports compact observations only (no raw per-subcarrier I/Q)
to the controller over the mTLS agent bus at `/v1/agent/bearing-report`.

# mt7915 nokey experiment (wavetail)

## What this proves (2026-12-19, on real mt7981/mt7915 hardware)

With `options mt7915e wavetail_nokey=Y`:

1. `mt7915_set_key()` returns `-EOPNOTSUPP` for pairwise CCMP/GCMP keys, so
   the WTBL entry stays keyless while mac80211 keeps the key for software
   crypto (that is how the 4-way handshake still completes: M3/M4 MIC is
   computed by mac80211, not the firmware).
2. **The client's encrypted data frames arrive at the AP via the keyless
   wcid** — verified by RX packet counters on phy1-ap0 incrementing with
   ping volume while no key exists anywhere in the driver/firmware.
3. They arrive *encrypted* and are dropped by mac80211 (undecryptable) —
   exactly the gre-mode contract: those frames are what the controller
   decrypts with the PTK it derives from the PMK (which it already holds
   from the RADIUS MSK) plus the nonces it sniffs from M1/M2 on the
   tunnel.

## Experiment artifacts

- `999-wavetail-nokey.patch` — the mt7915 patch (keyless split-MAC,
  raw uplink/downlink, and the write-only `sta_ack_slot` MUAR ACK-slot
  module parameter used by wavetail-sta-sim)
- `999-wavetail-sta-rate.patch` — optional STA-sim TX rate injection for
  legacy, HT, VHT and HE SU (`sta_he=1` by default; injected VHT MCS 10/11
  selects HE SU)
- `1000-wavetail-mt7915-csi.patch` — MediaTek connac2 (mt7915e/mt798x)
  nl80211 vendor CSI control and report path (`MTK_NL80211_VENDOR_SUBCMD_CSI_CTRL`,
  subcmd 0xc2) used by the agent's bearing capture. Applies after
  `999-wavetail-nokey.patch`.
- Built via OpenWrt 25.12.6 SDK as `kmod-mt7915e` replacement
- Test: AP-B (sta1, 5 GHz) associated to AP-A (wavetail-lab-5g)

## Follow-up (controller side, no AP changes)

- Controller derives PTK from stored (PMK, MSK) + nonces sniffed from
  M1/M2 on the raw-802.11 tunnel
- XDP/bpf_crypto_decrypt on the gretap ingress (AES-NI: ~1 GB/s/core;
  `bpf_crypto_decrypt` kfuncs present in Debian 6.12)
- Downlink: mac80211 sw-crypto on the AP works today (mt7981's A53 has
  ARMv8 crypto extensions); a controller-encrypts+AP-injects path is the
  follow-up if we want the AP fully keyless

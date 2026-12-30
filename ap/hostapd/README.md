# wavetail hostapd patches

## 701-wavetail-rrm-range.patch

Adds server-side 802.11mc FTM Range Report plumbing:

- `rrm_range_req` ubus method on the BSS object: takes `addr`,
  `random_interval`, `min_ap`, and a `responders` MAC array; calls
  `hostapd_send_range_req()` (802.11-2020 §11.10.9.11).
- `range-report` ubus notification: parses the Measurement Report's Range
  Entries/Error Entries (§9.4.2.21.18, Figures 9-281/9-282/9-283) and emits
  normalized range entries for the agent.
- Sets the Neighbor Report FTM bit (`NEI_REP_BSSID_INFO_FTM`, bit 13) in
  hostapd's own Neighbor Report when the BSS is configured as an FTM
  responder.

## 700-wavetail-controller-handshake.patch

Per-BSS mode where the **central controller is the authenticator**: the AP
process holds no MSK, no PMK, no PTK, no GTK.

## What the patch does (OpenWrt 24.10 hostapd, 2024-09-15)

| Hunk | File | Effect |
|---|---|---|
| config | `ap_config.h` + `config_file.c` | per-BSS `wavetail_controller_handshake=1` |
| suppress | `hostapd.c` `hostapd_notif_assoc` | `if (hapd->conf->wpa && !keyed)` — the whole wpa/EAP/4WH block is skipped; no wpa_auth state machine is created, so no EAPoL timers, no rekey, no deauth-on-timeout, no PMKSA expiry for these STAs |
| authorize | `hostapd_ubus.c` | new `wavetail_authorize` method → `ap_sta_set_authorized(hapd, sta, 1)` (the exact call wpa_auth uses on handshake completion) |

Beacons/probe/auth/assoc keep working: they are mac80211 MLME, untouched.
PMF beacons are plaintext (protected beacons are the optional BIGTK), so
no IGTK is needed on the AP unless BIGTK is configured.

## The uci layer (agent)

`apply_profiles_multi` writes `option wavetail_controller_handshake '1'` for
profiles whose desired-state JSON carries `"controller_handshake": true`,
collects the BSS netdev MACs after `wifi reconf`, and writes them to
`/sys/module/mt76/parameters/wavetail_keyed_bssids` (and into the raw-BSSID
list, keyed ⊆ raw). The authorize command travels from the controller in
the desired-state response (`authorize: [mac,...]`) and via
`/v1/agent/client` and `/v1/agent/eapol` response bodies
(`{"authorize":[{"mac":"…"}]}`); the agent maps MAC→BSS ifname and calls
`ubus call hostapd.<ifname> wavetail_authorize`.

## Wire formats (verified against wpa_supplicant 2.11 sources)

- M1: EAPOL-Key v2, key_info = ACK|PAIRWISE, zero MIC, ANonce only.
- M3: EAPOL-Key v2, key_info = ACK|MIC|PAIRWISE|SECURE, ANonce repeated,
  Key Data = AES-Key-Wrap(KEK, entire KDE blob) containing a fresh random
  per-STA GTK KDE `dd <len> 00:0f:ac:01 <GN|tx> <gtk>` (RSC goes in the
  EAPOL-Key Key RSC field). GTK KDE layout confirmed in `wpa_auth.c`
  (`wpa_add_kde(pos, RSN_KEY_DATA_GROUPKEY, hdr, 2, gtk, gtk_len)`,
  `hdr = {GN & 0x03, 0}`), whole-Key-Data wrapping confirmed in
  `wpa_supplicant_decrypt_key_data` (`aes_unwrap` over the full blob,
  len must be a multiple of 8).
- The client never receives a TK: it derives it. Only the (KEK-wrapped)
  GTK crosses the air, wrapped with a key the client derived. The GTK is
  per-STA and is never stored or rotated; client Group Key Requests are
  ignored. AP-authenticated/hostapd BSSes also always run with
  `disable_dgaf=1` (per-STA random GTK) without enabling HS20/ANQP.

## Status

- Patch is written against hostapd 2024-09-15 (OpenWrt 24.10/25.12) and
  needs a `make package/hostapd/{clean,compile} V=s` pass in the SDK;
  context lines may need rebasing like any OpenWrt patch.
- **Wired end-to-end (enterprise included):**
  1. **Keyed-BSS registry**: agent POSTs `/v1/agent/keyed`
     `[{"ifname","mac"}]` after each apply (writes
     `wavetail_keyed_bssids` + enforces keyed ⊆ raw first). Controller
     stores per-AP (`ap:<cn>` / `keyed_bss`).
  2. **M1 trigger**: `/v1/agent/client` assoc reports now carry
     `"iface"`; a keyed BSS match makes the controller build M1
     (`handle_assoc_keyed`) and inject via the raw path.
  3. **EAP relay** (`eap_relay.rs`, controller-as-NAS): EAPoL type 0
     frames arriving on the raw uplink are routed by BSSID to the relay,
     which terminates EAP toward FreeRADIUS (random Request
     Authenticator + mandatory Message-Authenticator per RFC 3579,
     EAP-Message fragmentation, State-attribute session tracking,
     client-retransmit replay). On Access-Accept: MSK/PMK captured,
     session opened, M1 triggered. The PMK never reaches the AP.
     Configured automatically in the controller main when RADIUS
     upstream is configured.
  4. **M3 on verified M2** with **per-STA GTK + IGTK**: a fresh random
     GTK and IGTK (BIP-CMAC-128 + IPN) are generated for each M3 and both
     KDEs are AES-Key-Wrapped in M3's Key Data (zero-padded to 8 bytes
     like wpa_auth). The keys are delivered **to the clients only** — under
     RSNA the client protects its group-addressed uplink with its PTK
     (RA = BSSID), so the AP never needs a group key; the GTK KDE is
     mandatory in M3 (wpa_supplicant fails "no GTK in msg 3") and the
     IGTK covers PMF group robust management. No GTK/IGTK state is stored
     or rotated; `disable_dgaf=1` gives the same per-STA behavior on
     AP-authenticated BSSes.
  5. **Authorize**: `run_authorize` on the M2 response sets the mac80211
     authorized bit via the patched hostapd's ubus method — the port
     opens the moment the controller verifies the KCK MIC.
  6. **Accounting + timing telemetry** (`eap_relay::accounting_tick`):
     the controller owns the session for keyed BSSes — Start on
     authenticate, Interim every ≥5 min with session time and per-session
     octet deltas (dataplane counts plaintext uplink/downlink octets per
     client), Stop with Idle Timeout when the TK dies. Sessions mirror
     into `radius_session` state so `wavetail show users` and ClickHouse
     see keyed sessions exactly like proxied ones.
- **Protected deauth for PMF clients**: before clearing the PTKSA on
  kick/reauth/blacklist, the controller builds an 802.11w CCMP/GCMP
  protected Deauthentication frame with the client's TK (802.11-2020
  §12.5.3.3/§12.5.5.3) and injects it over the raw split-MAC path. The
  mt76/ath12k raw TX paths accept management frames for associated
  stations; the agent's `del_client` remains the non-PMF path.
- Remaining:
  - **SDK compile** of the hostapd patch (context lines may need a
    rebase like any OpenWrt patch).
  - GTK rotation / group 2-way shadow: **not needed** — the GTK is
    per-STA and never stored or used on air for group traffic in this
    architecture (no downlink group frames, uplink group frames are
    PTK-protected).

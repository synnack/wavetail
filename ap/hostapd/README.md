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

Two independent per-BSS booleans:

- `wavetail_controller_handshake=1`: the controller owns EAP and the 4-way
  handshake for this BSS. hostapd skips its own EAP/4-way state machine;
  the agent authorizes the port via `wavetail_authorize` when the controller
  verifies the handshake.
- `wavetail_splitmac=1`: the BSS is split-MAC (derived by the agent from
  `tunnel_mode == "gre-raw-crypted"`). The controller owns data crypto and the
  AP installs no pairwise keys or PMKs.

`controller_handshake` is derived by the controller, not exposed in
`fleet.kdl`:

| `controller_handshake` | `splitmac` | When |
|---|---|---|
| false | false | non-enterprise + non-`gre-raw-crypted` (AP handshake and crypto) |
| true | false | enterprise + non-`gre-raw-crypted` (controller handshake, AP crypto) |
| true | true | any encryption + `gre-raw-crypted` (controller handshake and crypto) |

`wpad-openssl` cannot speak RadSec to the controller, so enterprise profiles
always use controller-handshake; the legacy AP→controller UDP RADIUS path
has been removed.

## What the patch does

| Hunk | File | Effect |
|---|---|---|
| config | `ap_config.h` + `config_file.c` | per-BSS `wavetail_controller_handshake` and `wavetail_splitmac` |
| suppress | `hostapd.c` `hostapd_notif_assoc` | controller-handshake BSS skips hostapd's own 802.1X/4-way state machine |
| authorize | `ubus.c` | `wavetail_authorize` sets the mac80211 authorized flag |
| auth-tx | `ubus.c` | `wavetail_auth_tx` injects controller-computed SAE Authentication frames |
| eapol-tx | `ubus.c` | `wavetail_eapol_tx` sends a controller-built EAPOL payload through `hostapd_drv_hapd_send_eapol` on non-split-MAC controller-handshake BSSes |
| install-key | `ubus.c` | `wavetail_install_key` installs the controller-derived pairwise TK (`hostapd_drv_set_key`, `KEY_FLAG_PAIRWISE_RX_TX`) and authorizes the station after M4 |
| split-MAC | `ieee802_11.c`, `sta_info.c` | split-MAC BSSes install no driver keys and re-arm the inactivity timer because raw uplink frames bypass mac80211 RX |
| FT PMKSA | `wpa_auth_ft.c` | for non-split-MAC BSSes (`!wavetail_splitmac`), derive PMK-R0/R1 from the controller-preloaded PMKSA so the target AP can run FT authentication without RRB peers; independent of who performed the 4-way handshake |
| helpers | `ubus.c` | `wavetail_sta_key`, `wavetail_sta_pmk`, `wavetail_sta_info`, `wavetail_pmksa_add/del` |

Beacons/probe/auth/assoc keep working: they are mac80211 MLME, untouched.
PMF beacons are plaintext (protected beacons are the optional BIGTK), so
no IGTK is needed on the AP unless BIGTK is configured.

## The uci layer (agent)

`apply_profiles_multi` writes `option wavetail_controller_handshake '1'` from
the desired-state `controller_handshake` boolean and `option wavetail_splitmac
'1'` when the profile's `tunnel_mode` is `gre-raw-crypted`. It collects the BSS
netdev MACs after `wifi reconf`: the driver raw/keyed BSSID lists carry the
split-MAC set, while the agent's local MAC→BSS map covers every
controller-handshake BSS. For non-split-MAC controller-handshake BSSes the
agent sniffs client EAP/EAPOL frames on a monitor interface, posts them to
`/v1/agent/eap` or `/v1/agent/eapol`, injects controller-returned frames via
`ubus call hostapd.<ifname> wavetail_eapol_tx`, and installs the pairwise key
via `wavetail_install_key` after M4. Split-MAC BSSes keep the raw controller
path. For AP-handshake shadow BSSes the authorize hint still travels in the
desired-state response (`authorize: [mac,...]`) and `/v1/agent/eapol`; the
agent maps MAC→BSS ifname and calls `wavetail_authorize`.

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
- **Wired end-to-end (controller handshake, split-MAC and non-split-MAC):**
  1. **Controller-handshake BSS registry**: agent POSTs `/v1/agent/keyed`
     `[{"ifname","mac"}]` after each apply (writes
     `wavetail_keyed_bssids` + enforces handshake ⊆ raw first). Controller
     stores per-AP (`ap:<cn>` / `keyed_bss`).
  2. **M1 trigger**: `/v1/agent/client` assoc reports carry `"iface"`; a
     controller-handshake BSS match makes the controller build M1
     (`handle_assoc_keyed`) and inject via the raw path.
  3. **EAP relay** (`eap_relay.rs`, controller-as-NAS): EAPoL type 0
     frames arriving on the raw uplink are routed by BSSID to the relay,
     which terminates EAP toward the RADIUS server configured on the SSID/radius profile over UDP or RadSec with independent TLS credentials (random Request
     Authenticator + mandatory Message-Authenticator per RFC 3579,
     EAP-Message fragmentation, State-attribute session tracking,
     client-retransmit replay). On Access-Accept: MSK/PMK captured,
     session opened, M1 triggered.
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
     the controller owns the session for controller-handshake BSSes — Start
     on authenticate, Interim every ≥5 min with session time and per-session
     octet deltas (dataplane counts plaintext uplink/downlink octets per
     client), Stop with Idle Timeout when the TK dies. Sessions mirror
     into `radius_session` state so `wavetail show users` and ClickHouse
     see them.
- **Non-split-MAC controller-handshake enterprise:** wired end-to-end through
  the production agent: the monitor relays client EAP/EAPOL to the controller,
  the controller returns EAP/EAPOL frames in the response, and the agent
  injects them via `wavetail_eapol_tx`; M4 pushes `wavetail_install_key`,
  which programs the PTK in the AP driver and authorizes the station. The
  agent authorizes/installs no keys for split-MAC BSSes.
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

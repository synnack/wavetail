# Control-plane performance log

All measurements below are release builds of the controller test suite on the
shared dev host. Host load varied significantly (load average ~6-12), so
elapsed times have noticeable run-to-run noise; CPU time splits are more
stable for identifying regressions.

Primary benchmark:

```sh
SCALE_SKIP_ASSOC=1 SCALE_SKIP_EAP=0 SCALE_SKIP_BINDING=1 SCALE_EAP_ROUNDS=6 \
  wifictl_core --exact scale_tests::controller_full_auth_storm_with_80k_active_clients --nocapture
```

This drives 2,000 concurrent full authentications, each with 6 EAP rounds
(12,000 RADIUS exchanges), against 80,000 seeded active clients. The reported
rate is full authentications per second (`2000 / elapsed`).

## Results

| Change set | Elapsed | Full auth/s | Controller CPU | Notes |
|---|---:|---:|---:|---|
| Pre-optimization checkpoint | 156-158 ms | 12.7-12.8k | ~146-150 ms | 6-round EAP-only storm, 1 Tokio worker |
| Async agent bus / EAP relay / state indexes | 142-149 ms | 13.4-14.1k | ~141-148 ms | Eliminated per-request threads/forks, snapshot scans, and JSON state duplication |
| Typed hot StateStore records | 142-147 ms | 13.5-14.1k | ~141-145 ms | No JSON build/parse for identity/PMK/PMKSA/M1/accounting; fewer writes |
| Batched shared RADIUS reactor + batching | 133-148 ms | 13.5-15.0k | ~130-144 ms | `sendmmsg`/`recvmmsg`, shared sockets, no per-exchange timer/socket registration |
| Dedicated epoll reactor thread + bounded batching | 96-112 ms | 17.8-20.9k | ~128-163 ms | Best observed 95.5 ms (~20.9k full auth/s) |
| Latest reactor slots + direct frame/RNG/attr optimizations | 111-112 ms | ~17.8k | ~152-158 ms | Measured under high host load; best single run before final slot tweak was 95.5 ms |

Full association + binding + EAP storm (HTTP JSON assoc/binding, 2,000 clients,
6 EAP rounds, 80k active) measured ~226-241 ms (~8.3-8.8k auth/s) before the
hot-path changes; the EAP-only numbers above isolate the reauthentication
path.

## What changed

### In-memory state

- Added typed `StateValue` variants for hot records: `Identity`, `Pmk`, `Pmksa`,
  `M1`, `EapAuthAt`, `TxReplay`, `Acct`, `RadiusSession`, plus `Null`/`Bool`/`U64`.
- Hot writes use typed setters (`set_pmk_record`, `set_pmksa_record`,
  `set_m1_record`, `set_acct_record`, etc.) instead of constructing
  `serde_json::Value` maps and hex strings.
- Added allocation-free hot reads: `m1_lookup`, `identity_matches`,
  `user_field_bool`, `user_field_u64`, and direct AP/control indexes.
- JSON is materialized only at API/UI/peer-sync/persistence boundaries.
- Specialized PMKSA indexing by client and AP avoids snapshot scans.

### EAP relay / RADIUS hot path

- Replaced per-exchange Tokio UDP sockets/timers on the normal path with a
  dedicated epoll reactor thread using 16 connected UDP sockets, batched
  `sendmmsg`, and batched `recvmmsg`.
- Removed per-exchange `tokio::sync::oneshot` and request-buffer copies by
  using reusable per-slot waiter state with direct waker completion.
- Added raw wire RADIUS encode/verify paths (no `Packet` allocation/parse on
  challenge/accept), cached HMAC-MD5 inner/outer states, single-pass attribute
  extraction, and direct 802.11 frame construction for EAPOL and M1.
- Batched ANonce generation (4 KiB thread-local RNG buffer) and reused EAP
  session identity/SSID `Arc`s across challenge rounds.
- Kept bounded workers (single Tokio worker plus one bounded reactor thread);
  no per-request threads, forks, or blocking API calls.

### Controller-AP API

- Added `proto/agent_bus.proto` and generated nanopb (C agent) / prost (Rust
  controller) codecs.
- Bus frames are length-prefixed protobuf envelopes instead of JSON.
- Hot endpoints use typed protobuf bodies: `/v1/agent/eap`, `/v1/agent/eapol`,
  `/v1/agent/client`, `/v1/agent/binding`, and `/v1/agent/auth`.
- Legacy JSON requests remain accepted during migration; desired-state and cold
  endpoints still use JSON bodies.

## Remaining bottlenecks / next targets

- Target is 40k full auth/s (50 ms for 2,000 full auths / 12,000 exchanges).
- Current controller CPU split per 12,000 exchanges (approximate):
  - reactor kernel I/O: ~39-45 ms
  - accept path: ~36-45 ms (state writes ~9-11 ms, PMK/OKC/M1 ~28 ms)
  - RADIUS request build + response verify: ~25-30 ms
  - async scheduling/wakes: ~20 ms
- To reach 40k full auth/s, the remaining per-exchange handler work and
  kernel UDP overhead need roughly another 2x reduction (or parallel reactor
  workers if the control-plane CPU budget allows).

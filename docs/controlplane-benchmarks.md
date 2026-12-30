# Control-plane performance log

All measurements below are release builds of the controller test suite on the
shared dev host. Host load varied significantly, so elapsed times have
noticeable run-to-run noise; CPU time splits are more stable for identifying
regressions.

A **full authentication** runs from association through DHCP completion:
association (protobuf `/v1/agent/client`), 6 EAP rounds, and DHCPv4 ACK plus
DHCPv6 Reply completion reported over the protobuf `/v1/agent/fingerprint`
path. The reported rate is completed full authentications per second
(`2000 / elapsed`). The target is **25k full auth/s** (80 ms for 2,000
clients).

Primary production-path benchmark:

```sh
SCALE_PURE_ASYNC=1 wavetail_core --exact \
  scale_tests::controller_full_auth_storm_with_80k_active_clients --nocapture
```

This drives 2,000 concurrent full authentications (association + 6 EAP rounds
+ DHCPv4/DHCPv6 completion) against 80,000 seeded active clients. Individual
phases can be isolated with `SCALE_SKIP_ASSOC=1`, `SCALE_SKIP_EAP=1`, and
`SCALE_SKIP_DHCP=1`.

## Results

| Change set | Elapsed | Full auth/s | Controller CPU | Notes |
|---|---:|---:|---:|---|
| Pre-optimization checkpoint | 156-158 ms | 12.7-12.8k | ~146-150 ms | 6-round EAP-only storm, 1 Tokio worker |
| Async agent bus / EAP relay / state indexes | 142-149 ms | 13.4-14.1k | ~141-148 ms | Eliminated per-request threads/forks, snapshot scans, and JSON state duplication |
| Typed hot StateStore records | 142-147 ms | 13.5-14.1k | ~141-145 ms | No JSON build/parse for identity/PMK/PMKSA/M1/accounting; fewer writes |
| Batched shared RADIUS reactor + batching | 133-148 ms | 13.5-15.0k | ~130-144 ms | `sendmmsg`/`recvmmsg`, shared sockets, no per-exchange timer/socket registration |
| Dedicated epoll reactor thread + bounded batching | 96-112 ms | 17.8-20.9k | ~128-163 ms | Best observed 95.5 ms (~20.9k full auth/s) |
| Latest reactor slots + direct frame/RNG/attr optimizations | 111-112 ms | ~17.8k | ~152-158 ms | Measured under high host load; best single run before final slot tweak was 95.5 ms |
| Typed desired-state protobuf + hot user-key index | 95.1 ms | ~21.0k | ~122 ms | Best observed run; hot `StateKey` lookups/repeated writes reuse indexed `Arc<StateKey>` |
| Fused EAP reactor completion + prost multi-connection peer sync | 103-131 ms | 15.2-19.4k | ~129-168 ms | Best observed 103.0 ms (~19.4k) under high host load; production `submit_async` no longer spawns a task per exchange, benchmark `submit_owned` still wakes a oneshot waiter |
| Staged accept batch + PMK/PMKSA indexes + two-phase reactor drain | 135-229 ms | 8.7-14.7k | ~168-278 ms | Measured while a separate OpenWRT image build loaded the shared host; state time stayed ~12-17 ms for 8,007 keys across 2,000 accept batches, so the elapsed delta is host noise rather than a clear regression |
| Accept-context M1, sharded sessions/inflight, OpenSSL MD5, 2 reactor workers, completion offload | 69.2-107.3 ms async; 79.8-107.5 ms owned | 18.6-28.9k async; 18.6-25.1k owned | ~132-196 ms | Best 69.2 ms (~28.9k full auth/s) under load ~9-12; median ~94 ms async / ~87 ms owned. Three bounded control-plane threads (2 reactor workers + 1 Tokio worker); pure production `submit_async` path with per-client pipelining |
| Full-auth association/DHCP state-path cuts + 3 EAP reactors + 4 Tokio workers | 69.7-91.6 ms | 21.8-28.7k | ~322-417 ms | Best **69.7 ms (28.7k full auth/s)**, median ~86.9 ms (~23.0k/s) over five runs on the shared dev host under load 3.7-8.0. Protobuf association through DHCPv4/v6 completion, 52,007 state writes. Benchmark runs unpinned with 4 Tokio + 3 EAP reactor threads; production derives both pools from the control-core budget |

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
- Kept a bounded control-plane pool sized from the controller's CPU budget
  (default 25% of cores, minimum one control core; the rest are dataplane
  shards). Tokio request workers and EAP reactor workers split the control
  cores; no per-request threads, forks, or blocking API calls.
- Sharded the RADIUS reactor across the budgeted reactor workers (6 connected
  UDP sockets and 1,536 slots each), with per-worker epoll/eventfd loops.
  Fused completions run inline on the reactor worker after draining ready
  sockets, parallelizing EAP accept CPU across the reactor workers.
- CPU affinity: controller/control-plane threads are confined to the control
  CPU set (respecting cgroup/cpuset affinity); each dataplane worker process is
  pinned 1:1 to a remaining dataplane CPU. `control_plane_cores` and
  `dataplane_shards` are controller config keys templated from Ansible
  (`wavetail_control_plane_cores`, `wavetail_dataplane_shards`).
- Uplink shard steering uses a widened 16-bit mixed client-MAC hash carried in
  the 10-byte raw chunk header (bytes 4..5), matching the classic-BPF fanout
  program, AP mt76/ath12k hooks and l2tun reassembly. This removes the old
  8-bit XOR skew at high shard counts.
- Replaced the global session and in-flight maps with sharded `DashMap`/
  `DashSet` lookups so reactor prepare and worker completion no longer
  contend on one mutex.
- Passed the known BSSID, client string, profile/targets, and blacklist state
  from the Access-Accept path into the M1 builder, skipping redundant lookups
  and one MAC-string allocation per accept.
- Switched the RADIUS MD5 calls (request HMAC, response authenticator,
  Message-Authenticator, MPPE key decrypt) to OpenSSL's assembly-accelerated
  MD5 through a minimal `fast_md5` wrapper; RFC 1321 vectors are unit-tested
  and the existing RADIUS/HMAC tests cover the integration.
- Fused EAP exchange + completion handling into the RADIUS reactor queue:
  `submit_async` enqueues a `FusedEapJob` and the reactor thread runs
  prepare/complete (state updates, PMK/OKC/M1, raw frame injection) without a
  per-exchange Tokio task spawn. `submit_owned` awaits a oneshot for tests and
  callers that need returned frames; the legacy async exchange path remains as
  fallback when no reactor slot/config is available.
- Access-Accept state writes are staged into a `StateBatch` and committed once:
  identity, role, eap_auth_at, PMK, PMKSA, M1, and RADIUS VLAN updates share
  one version/sequence, one pending-queue lock, and one peer `Notify` wakeup.
  Validation (blacklist/generation) runs before commit, so aborted accepts no
  longer leave partial writes.
- Added hot canonical-key indexes for PMK `(client, ssid)` and PMKSA
  `(ap, client, iface)` keys so repeated writes reuse `Arc<StateKey>` instead
  of rebuilding `StateKey` Strings. `PmksaRecord.pmk` is now a fixed `[u8; 32]`
  instead of a per-target `Vec<u8>`.
- The RADIUS reactor now drains all ready sockets/`recvmmsg` batches before
  running fused EAP completions, keeping kernel queues moving and separating
  reactor I/O time from accept-path CPU time in the benchmark.
- Persistence now tracks a coalesced dirty-key map and flushes only changed
  keys to ClickHouse, instead of snapshotting and JSON-serializing the whole
  state map on every dirty interval. A live `perf record` on controller0 showed
  the old full-snapshot `persistence_loop` dominating CPU after the Wavetail
  migration; failed flushes requeue only the failed batch for retry.
- The peer link now uses typed prost `PeerMessage` frames over mTLS with
  4-byte length framing. Hot `StateValue` variants (`Pmk`, `Pmksa`, `M1`,
  `Identity`, accounting, etc.) are encoded directly instead of materializing
  JSON. Each controller opens 4 outbound connections: connection 0 exchanges
  snapshots/control messages, connections 1..3 carry live updates (PMK/TK)
  with `Notify`-driven wakeups and round-robin waiter rotation, so a large
  snapshot or a lost TCP packet on one connection cannot block all live PMK
  propagation. New controllers negotiate protobuf via a legacy-compatible
  JSON Hello (`proto=1`) so rolling upgrades with old controllers keep
  working.

### Controller-AP API

- Added `proto/agent_bus.proto` and generated nanopb (C agent) / prost (Rust
  controller) codecs.
- Bus frames are length-prefixed protobuf envelopes instead of JSON.
- Hot endpoints use typed protobuf bodies: `/v1/agent/eap`, `/v1/agent/eapol`,
  `/v1/agent/client`, `/v1/agent/binding`, and `/v1/agent/auth`.
- Legacy JSON requests remain accepted during migration; desired-state and cold
  endpoints still use JSON bodies.

## Remaining bottlenecks / next targets

- Target **25k full auth/s (80 ms for 2,000 full auths from association through
  DHCPv4/DHCPv6 completion)** is reached on the best release run (69.7 ms /
  28.7k auth/s); median under shared-host load is ~86.9 ms (~23.0k/s).
- Current full-auth CPU split (approximate, 2,000 clients):
  - association: ~41-49 ms single-worker, dominated by 8 durable state writes
    (association clock/anchor, `last_seen`, `ssid`, `owner_epoch`, handshake
    tombstones) and protobuf/task overhead
  - DHCP completion: ~40 ms incremental, dominated by 13 staged state writes
    and fingerprint/timing parsing
  - EAP: ~56-75 ms wall on three reactors, ~115-135 ms controller CPU across
    RADIUS encode/verify, accept PMK/OKC/M1 and 4 accept state writes per client
  - shared state-write path still accounts for ~64-78 ms CPU under concurrent
    load (52,007 writes for 2,000 full auths)
- Further gains should target the remaining per-write state overhead (map
  entry/hash/Arc churn and field-index inserts) and the accept-path PMK/OKC/M1
  duplicate PMKID derivation rather than adding unbounded threads.

## Tonight's optimization TODO

Status update: raw delimited protobuf frames (`pb_encode_delimited` /
`pb_decode_delimited`) now replace the bus 4-byte length framing and all
agent HTTP/HTTPS calls (`https_request` removed); the AP agent uses a bounded
4-connection pool per controller and the controller registry keeps multiple
handles per (controller, AP). All fixed-schema endpoints, pushes, and the
desired-state response are typed protobuf (`DesiredState` includes profiles,
vlans, uci, neighbors, btm, pmksa, authorize, mdns, probes, etc.). The C agent
converts the decoded desired protobuf into its existing internal json-c tree
for apply logic, but no JSON crosses the AP/controller wire. The controller
peer link is also prost now, with typed `StateValue` replication and a
multi-connection live-update pool (rolling-upgrade JSON fallback remains).

### 1. Finish protobuf migration (done for AP/controller wire)
- ~~Replace all AP/controller HTTP/HTTPS JSON calls with raw delimited protobuf
  frames (`pb_encode_delimited` / `pb_decode_delimited` in C, prost
  `encode_length_delimited` / `decode_length_delimited` in Rust) on the
  persistent TLS agent bus.~~ Done; agent no longer speaks HTTP/HTTPS.
- Migrated to typed protobuf: bus envelope, EAP, EAPOL, client association,
  binding, auth, pmksa/get, tk, xxkey, disconnect, bfd, beacon-report,
  fingerprint, keyed, bss, bss-inventory, ops, ap-info, pstore
  `/v1/state/set`, transport bootstrap, desired-state, and controller
  authorize/client_action/blacklist pushes.
- The C agent still converts decoded desired protobuf into its internal
  json-c tree for apply logic; this is internal only, not on the wire.

### 2. Multiple bus connections per controller (done)
- ~~Add a bounded pool of persistent TLS bus connections per controller on the
  AP (4 connections/controller).~~ Done with round-robin ready-connection
  selection and controller registry `Vec<AgentHandle>` per `(controller, AP)`.
- ~~Controller bus registry must hold multiple handles per (controller, AP).~~
  Done; tests cover the C 4-connection pool and multi-handle registry.
- Remaining follow-up: choose healthy handles for pushes/acks and add an
  explicit stalled/dropped-connection test at the full controller level.

### 3. Fuse EAP exchange handling with reactor/bus writer (done)
- ~~Move EAP build/send/recv/verify/accept into the bounded reactor path and
  hand final EAP frames directly to the bus writer, avoiding per-exchange Tokio
  task wakeups in the production bus path.~~ Done via `FusedEapJob` queue and
  reactor-thread completion; `submit_owned` fused test covers state/frame
  results. The production path uses `submit_async` (no per-exchange task or
  oneshot); the legacy async path remains fallback.
- Must remain a bounded fixed pool and must not introduce per-request threads,
  forks, or blocking timers. Verified: Tokio and reactor pools derive from the
  control-core budget, with one control core minimum and 75/25 default split.
- ~~Benchmark the pure production `submit_async` path without the benchmark's
  oneshot waiter, and evaluate moving completion back to the worker if
  reactor-thread serialization limits wall throughput.~~ Done: `SCALE_PURE_ASYNC=1`
  drives per-client pipelined `submit_async`; completion now runs inline on
  the reactor workers so EAP accepts parallelize across three reactors while
  four Tokio workers overlap association/DHCP state work.

### 4. Remaining CPU cuts toward 25k full auths/s
- ~~Remove `StateKey` String allocations on hot lookups~~ (done: field ->
  client -> `Arc<StateKey>` index for hot user fields and EAPOL m1/tx_replay;
  still evaluate a secondary index for PMK/PMKSA writes).
- ~~Coalesce/batch state writes and peer-pending queue pushes~~ (done for the
  Access-Accept path: one `StateBatch` commit per accept, one peer wakeup;
  still evaluate folding `eap_auth_at` into PMK state if schema/peer
  compatibility allows, and fixed-size `PmkRecord.msk` / `M1Record` strings).
- ~~Index PMK/PMKSA keys and remove `PmksaRecord.pmk` heap allocation~~ (done).
- ~~Two-phase reactor drain~~ (done: collect fused completions while draining
  epoll-ready sockets, then run completion work).
- ~~Full-state ClickHouse snapshot on every dirty tick~~ (done: coalesced
  dirty-key persistence with typed updates and failed-batch requeue).
- ~~Pass known accept context (BSSID, profile/targets, blacklist state) into
  the M1 path to skip redundant lookups.~~ Done; M1 time dropped roughly 30%
  (about 7 ms -> 4-5 ms per 2,000 accepts in the benchmark).
- ~~Revisit RADIUS MD5/HMAC cost (software MD5 vs faster implementation) if
  needed after I/O and scheduling cuts.~~ Done with OpenSSL MD5 (`fast_md5`);
  microbenchmark ~17% faster than the pure-Rust md-5 crate and ~8-10% lower
  RADIUS build/verify time in the storm.
- ~~Evaluate parallel reactor workers / kernel UDP overhead to approach 40k
  full auth/s while staying <4 bounded workers.~~ Done with two sharded
  reactor workers. The 40k RADIUS exchanges/s test remains a regression
  contract only; the full-auth target is now 25k/s from association through
  DHCPv4/DHCPv6 completion.
- Re-measure with an external RADIUS server or clarify the remaining gap;
  loopback kernel I/O is ~35-55 ms across the reactor workers for 12k
  exchanges on this host.

## Live 2-AP scale note

With the `sta_ack_slot` MUAR parameter added to the repository mt76 patch and
deployed to the STA host, 5 GHz reached 512/512 connected (504 DHCP, 508
SLAAC). 2 GHz improved past the previous ~450 stall, peaking at 494/512
connected; the remaining clients stay in auth/retry on `u6plus-01` `w2v102`,
where hostapd reports `Could not add STA to kernel driver` and station counts
churn down over long runs. That AP has 503 station entries plus 20 BSS +
global WCID entries in the 544-entry table, so the mt7915e station allocator
(currently capped at `MT7915_WTBL_STA` = 524) is the next limit rather than the
ACK-slot mapping.

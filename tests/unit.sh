#!/bin/sh
# Local unit/integration tests that do not require the lab VMs.
set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"
cflags="-std=gnu17 -Wall -Wextra -Werror -pedantic -pedantic-errors -O3"
echo "== Protected AP tunnel peer and configuration tests =="
(
  tmp=$(mktemp /tmp/opencode/wavetail-transport.XXXXXX)
  trap 'rm -f "$tmp"' EXIT
  cc $cflags -Iap/agent/src -o "$tmp" ap/agent/tests/transport_peer_test.c
  "$tmp"
  sh tests/ap-transport.sh
)
echo "== Agent local breakout proxy packet tests =="
lb_tmp="/tmp/opencode/wavetail-lb-proxy-test.$$"
trap 'rm -f "$lb_tmp"' EXIT
cc $cflags -Iap/agent/src -o "$lb_tmp" \
  ap/agent/tests/lb_proxy_test.c ap/agent/src/lb_proxy_pkt.c
"$lb_tmp"
echo "== Local-breakout drops generic BUM =="
if grep -Eq 'g_bum_fd|lb_bum_fd_cb|lb_bum_bpf|htons\(0x0003\)' \
  ap/agent/src/lb_proxy_agent.c; then
  echo "FAIL: generic BUM capture/forwarding path in lb_proxy_agent.c" >&2
  exit 1
fi
if ! grep -q 'configure_local_breakout_ports' ap/tunnel-setup.sh; then
  echo "FAIL: local-breakout bridge flood configuration missing" >&2
  exit 1
fi
arp_tmp="/tmp/opencode/wavetail-arp-snoop-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp"' EXIT
cc $cflags -Iap/agent/src -o "$arp_tmp" \
  ap/agent/tests/arp_snoop_test.c ap/agent/src/arp_snoop_pkt.c
"$arp_tmp"
poll_tmp="/tmp/opencode/wavetail-poll-sched-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$poll_tmp"' EXIT
cc $cflags -Iap/agent/src -o "$poll_tmp" \
  ap/agent/tests/poll_sched_test.c
"$poll_tmp"
probe_tmp="/tmp/opencode/wavetail-probe-pkt-test.$$"
cc $cflags -Iap/agent/src -o "$probe_tmp" \
  ap/agent/tests/probe_test.c ap/agent/src/probe_pkt.c
"$probe_tmp"
rm -f "$probe_tmp"
echo "== Agent BFD packet/state tests =="
bfd_tmp="/tmp/opencode/wavetail-bfd-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$poll_tmp" "$bfd_tmp"' EXIT
cc $cflags -Iap/agent/src -o "$bfd_tmp" \
  ap/agent/tests/bfd_test.c ap/agent/src/bfd_pkt.c
"$bfd_tmp"
echo "== Standalone STA simulator tests =="
sta_tmp=$(mktemp /tmp/opencode/wavetail-sta-sim-test.XXXXXX)
trap 'rm -f "$lb_tmp" "$arp_tmp" "$poll_tmp" "$sta_tmp"' EXIT
cc $cflags -Iap/sta-sim/src -o "$sta_tmp" \
  ap/sta-sim/tests/sta_sim_test.c ap/sta-sim/src/sta_sim_core.c -lcrypto
"$sta_tmp"
cc $cflags -o "$sta_tmp" \
  ap/sta-sim/src/sta_sim_main.c ap/sta-sim/src/sta_sim_core.c -lcrypto
"$sta_tmp" -h
echo "== Agent beacon policy desired-state overrides =="
bp_tmp="/tmp/opencode/wavetail-beacon-policy-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$poll_tmp" "$sta_tmp" "$bp_tmp"' EXIT
sdkhost="$(cd tests/.. && ls -d /tmp/opencode/openwrt-sdk-*/staging_dir/host 2>/dev/null | head -1)"
bp_flags=""
bp_libs="-ljson-c"
if [ -n "$sdkhost" ]; then
  bp_flags="-I$sdkhost/include -L$sdkhost/lib"
  bp_libs="-Wl,-Bstatic -ljson-c -Wl,-Bdynamic"
fi
cc $cflags -Iap/agent/src $bp_flags -o "$bp_tmp" \
  ap/agent/tests/beacon_policy_test.c $bp_libs
"$bp_tmp"
echo "== Agent beacon observation queue / BTM args =="
bo_tmp="/tmp/opencode/wavetail-beacon-obs-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp"' EXIT
cc $cflags -Iap/agent/src $bp_flags -o "$bo_tmp" \
  ap/agent/tests/beacon_obs_test.c $bp_libs
"$bo_tmp"
echo "== Hostapd FTM range-report patch =="
hp_patch=ap/hostapd/701-wavetail-rrm-range.patch
for sym in hostapd_ubus_notify_range_report hostapd_rrm_range_req \
           MEASURE_TYPE_FTM_RANGE NEI_REP_BSSID_INFO_FTM; do
  grep -q "$sym" "$hp_patch" || {
    echo "FAIL: hostapd range patch missing $sym" >&2
    exit 1
  }
done
echo "== Agent range observation conversion =="
ro_tmp="/tmp/opencode/wavetail-range-obs-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp" "$ro_tmp"' EXIT
cc $cflags -Iap/agent/src -o "$ro_tmp" ap/agent/tests/range_obs_test.c
"$ro_tmp"
echo "== Agent CSI/CFR bearing phase estimation =="
br_tmp="/tmp/opencode/wavetail-bearing-obs-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp" "$ro_tmp" "$br_tmp"' EXIT
cc $cflags -Iap/agent/src -o "$br_tmp" ap/agent/tests/bearing_obs_test.c -lm
"$br_tmp"
rm -f "$br_tmp"
echo "== Agent active sounding helpers =="
if [ -n "$sdkhost" ]; then
  snd_tmp="/tmp/opencode/wavetail-sounding-test.$$"
  trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp" "$snd_tmp"' EXIT
  cc $cflags -Iap/agent/src -I"$sdkhost/include" -o "$snd_tmp" \
    ap/agent/tests/sounding_test.c ap/agent/src/sounding.c \
    "$sdkhost/lib/libjson-c.a" "$sdkhost/lib/libubox.a" -ldl -lpthread -lm
  "$snd_tmp"
  rm -f "$snd_tmp"
fi
echo "== Agent profile option helpers =="
po_tmp="/tmp/opencode/wavetail-profile-opts-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp" "$po_tmp" "$lr_tmp"' EXIT
cc $cflags -Iap/agent/src $bp_flags -o "$po_tmp" \
  ap/agent/tests/profile_opts_test.c $bp_libs
"$po_tmp"
rm -f "$po_tmp"
echo "== Agent locate request mode fallback =="
lr_tmp="/tmp/opencode/wavetail-locate-req-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp" "$lr_tmp"' EXIT
cc $cflags -Iap/agent/src -o "$lr_tmp" \
  ap/agent/tests/locate_req_test.c
"$lr_tmp"
echo "== Agent iface cache identity merge =="
ic_tmp="/tmp/opencode/wavetail-iface-cache-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp" "$ic_tmp"' EXIT
cc $cflags -Iap/agent/src -o "$ic_tmp" \
  ap/agent/tests/iface_cache_test.c
"$ic_tmp"
echo "== Agent client policy MAC validation =="
cp_tmp="/tmp/opencode/wavetail-client-policy-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp" "$ic_tmp" "$cp_tmp"' EXIT
cc $cflags -Iap/agent/src -o "$cp_tmp" \
  ap/agent/tests/client_policy_test.c
"$cp_tmp"
echo "== Agent bus C client e2e harness =="
bus_tmp="/tmp/opencode/wavetail-agent-bus-e2e-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp" "$ic_tmp" "$cp_tmp" "$bus_tmp"' EXIT
if [ -n "$sdkhost" ]; then
  cc $cflags -Iap/agent/src -I"$sdkhost/include" -o "$bus_tmp" \
    ap/agent/tests/agent_bus_e2e.c ap/agent/src/agent_bus.c ap/agent/src/lb_proxy_pkt.c \
    ap/agent/src/agent_bus.pb.c ap/agent/src/pb_common.c ap/agent/src/pb_decode.c \
    ap/agent/src/pb_encode.c \
    "$sdkhost/lib/libjson-c.a" "$sdkhost/lib/libubox.a" \
    "$sdkhost/lib/libssl.a" "$sdkhost/lib/libcrypto.a" -ldl -lpthread -lm
  export WAVETAIL_AGENT_BUS_HARNESS="$bus_tmp"
else
  echo "WARN: no OpenWrt SDK host libs; C agent bus e2e tests will try on-demand build"
fi
echo "== Client-to-client bridge hairpin ping =="
sh tests/client-to-client-hairpin.sh
echo "== UI band/channel formatter =="
node -e '
const src = require("fs").readFileSync("controller/src/ui/ui.js","utf8");
const m = src.match(/function fmtBandChan[\s\S]*?\n\}/);
if (!m) throw new Error("fmtBandChan missing");
eval(m[0]);
const mb = src.match(/function opClassBand[\s\S]*?\n\}/);
if (!mb) throw new Error("opClassBand missing");
eval(mb[0]);
const eq = (a,b) => { if (a!==b) throw new Error(a+" != "+b); };
eq(fmtBandChan("6g",5,80), "6g - Ch 5 @ 80 MHz");
eq(fmtBandChan("5g",36,null), "5g - Ch 36");
eq(fmtBandChan("2g",null,null), "2g");
eq(fmtBandChan(null,5,80), "? - Ch 5 @ 80 MHz");
eq(fmtBandChan(null,null,null), "-");
eq(fmtBandChan("6g",null,160), "6g @ 160 MHz");
eq(opClassBand(81), "2g");
eq(opClassBand(128), "5g");
eq(opClassBand(134), "6g");
'
echo "== UI STA timeline/timings/detail parity with wavetail =="
node <<'NODEEOF'
const src = require("fs").readFileSync("controller/src/ui/ui.js","utf8");
function fn(name) {
  const m = src.match(new RegExp("function " + name + "[\\s\\S]*?\\n\\}"));
  if (!m) throw new Error("missing function " + name);
  return m[0];
}
function constant(name) {
  const m = src.match(new RegExp("const " + name + " = [^;]+;"));
  if (!m) throw new Error("missing constant " + name);
  return m[0];
}
for (const c of ["STA_CONNECT_WINDOW_MS", "STA_TIMELINE_TARGET_MS"]) eval(constant(c).replace(/^const /, "var "));
for (const f of [
  "fmtDurMs", "fmtAgoMs", "staNum", "staOffset", "staJoinOffset",
  "staTimelineEvents", "staTimelineRows", "staTimings", "staFingerprints",
  "staDetailRows", "fmtBandChan", "fmtDevice",
]) eval(fn(f));
const eq = (a, b, msg) => { if (a !== b) throw new Error((msg || "") + " " + JSON.stringify(a) + " != " + JSON.stringify(b)); };
const has = (hay, needle, msg) => { if (!hay.includes(needle)) throw new Error((msg || "missing") + " " + needle + " in " + JSON.stringify(hay)); };

// Timeline phases, ordering and late clamping match wavetail sta.
const tl = staTimelineEvents({
  assoc_ms: 1000, auth_at_ms: 1010, authorized_at_ms: 1025,
  dhcpv4_start_ms: 1100, dhcpv4_ack_ms: 2001,
  rs_ms: 1090, ra_ms: 1999, dhcpv6_reply_ms: 1091,
});
eq(tl.map(e => e.label).join(","), "assoc,auth,rs→ra,dhcpv6 reply,dhcpv4");
const rows = staTimelineRows({
  assoc_ms: 1000, auth_at_ms: 1010, authorized_at_ms: 1025,
  dhcpv4_start_ms: 1100, dhcpv4_ack_ms: 2001,
  rs_ms: 1090, ra_ms: 1999, dhcpv6_reply_ms: 1091,
});
has(rows.map(r => r.when + r.late), "10-25ms (15ms)");
has(rows.map(r => r.when + r.late), "90-999ms (909ms)");
has(rows.map(r => r.when + r.late), "100-1001ms (901ms) (>=1s)");
has(rows.map(r => r.when + r.late), "91ms");

// Missing phases omitted; stale events dropped; no assoc -> no timeline.
const minimal = staTimelineEvents({
  assoc_ms: 95000, auth_at_ms: 95100, dhcpv4_start_ms: 95200,
  dhcpv4_ack_ms: 95300, rs_ms: 96000,
});
eq(minimal.map(e => e.label).join(","), "assoc,auth,dhcpv4,rs");
if (staTimelineEvents({ assoc_ms: 99000, auth_at_ms: 10000 }) !== null) throw new Error("stale timeline");
if (staTimelineEvents({ mac: "02:00:00:00:00:44" }) !== null) throw new Error("no assoc timeline");
eq(staTimelineRows({ assoc_ms: 1000, ra_ms: 1200 })[1].label, "ra (no rs)");

// EAP and first L3 activity spans/points.
const eap = staTimelineRows({
  assoc_ms: 1000, eap_start_ms: 1100, eap_auth_ms: 1400,
  first_arp_ms: 1500, first_nd_ms: 1600,
});
has(eap.map(r => r.label + ":" + r.when), "eap:100-400ms (300ms)");
has(eap.map(r => r.label + ":" + r.when), "first arp:500ms");
has(eap.map(r => r.label + ":" + r.when), "first nd:600ms");
const psk = staTimelineRows({ assoc_ms: 1000, authorized_at_ms: 1050 });
eq(psk.map(r => r.label).join(","), "assoc,authorized");

// Late DHCP is drawn late; timings stay inside the 30s join window.
const assoc = 1798420296656;
const late = staTimelineRows({
  assoc_ms: assoc, dhcpv4_start_ms: assoc + 911285,
  dhcpv4_offer_ms: assoc + 911285, dhcpv4_ack_ms: assoc + 911384,
  dhcpv4_requests: 2, dhcpv4_handshake_ms: 99,
  dhcpv4_start_delay_ms: 911285, dhcpv4_done_delay_ms: 911384,
  ra_ms: assoc + 131766, ra_delay_ms: 131766,
});
has(late.map(r => r.label + ":" + r.when + r.late), "dhcpv4:911285-911384ms (99ms) (late)");
has(late.map(r => r.label + ":" + r.when + r.late), "dhcpv4 offer:15m11s (late)");
const lateTimings = staTimings({
  assoc_ms: assoc, dhcpv4_start_ms: assoc + 911285,
  dhcpv4_ack_ms: assoc + 911384, dhcpv4_requests: 2,
  dhcpv4_handshake_ms: 99, dhcpv4_start_delay_ms: 911285,
  dhcpv4_done_delay_ms: 911384, ra_ms: assoc + 131766, ra_delay_ms: 131766,
});
eq(lateTimings.length, 0);
const join = staTimings({
  assoc_ms: assoc + 906485, authorized_at_ms: assoc + 906561,
  dhcpv4_start_ms: assoc + 911285, dhcpv4_ack_ms: assoc + 911384,
  dhcpv4_handshake_ms: 99,
});
has(join.map(r => r[0] + ":" + r[1]), "dhcpv4 handshake:99ms");
has(staTimelineRows({
  assoc_ms: assoc + 906485, authorized_at_ms: assoc + 906561,
  dhcpv4_start_ms: assoc + 911285, dhcpv4_ack_ms: assoc + 911384,
}).map(r => r.when + r.late), "4800-4899ms (99ms) (>=1s)");

// Summary rows mirror wavetail sta, including band/channel formatting.
const now = 10000;
const detail = staDetailRows({ now_ms: now, blacklisted: false }, {
  mac: "02:00:00:00:00:11", user: "alice", outer_identity: "alice@corp",
  owner: "controller0", vendor: "Apple, Inc.", device_vendor: "Apple, Inc.",
  ssid: "wavetail-gre-5g", ap: "ap1", band: "2g", channel: 1, channel_width_mhz: 40,
  vlan: 102, ipv4: "10.0.100.10", ipv6: "2001:db8::10", suite: "GCMP-256",
  auth_method: "sae", auth_failures: 1, assoc_ms: now - 1250,
  auth_at_ms: now - 1205, disconnect_count: 3, last_disconnect_reason: 15,
  last_disconnect_ms: now - 2000, fast_reconnects: 2,
  trouble: ["dhcpv4_retries", "roam_flap"], device_type: "phone",
  device_model_name: "iPhone 14 Pro", device_os: "iOS 17",
  device_confidence: "high", device_evidence: ["mdns", "dhcpv4"],
  mac_randomized: false, blacklisted: false,
  fingerprints: {
    dhcpv4: { option55: [1, 3, 6], vendor_class: "android-dhcp-14" },
    mdns: { models: ["iPhone15,2"], instances: ["Alice iPhone"] },
  },
});
const map = Object.fromEntries(detail);
eq(map.user, "alice");
eq(map["outer identity"], "alice@corp");
eq(map.vendor, "Apple, Inc.");
eq(map.band, "2g - Ch 1 @ 40 MHz");
eq(map.device, "phone (iPhone 14 Pro)");
eq(map.session, "ssid=wavetail-gre-5g ap=ap1 vlan=102");
eq(map.addresses, "10.0.100.10 · 2001:db8::10");
eq(map.auth, "sae, 45ms to auth");
eq(map.associated, "1.25s ago");
eq(map.disconnects, "3 (last reason 15, 2.00s ago)");
eq(map.trouble, "dhcpv4_retries, roam_flap");
eq(map["last seen"], undefined);
has(detail.map(r => r[0]), "evidence");
const bare = Object.fromEntries(staDetailRows({ now_ms: now }, { mac: "02:00:00:00:00:22" }));
eq(bare.user, "-");
eq(bare.band, "-");
eq(bare.auth, "initial timing unavailable");
eq(bare.trouble, "-");
eq(bare.disconnects, "-");
if (bare.vendor !== undefined || bare.evidence !== undefined) throw new Error("bare row extra fields");
const both = Object.fromEntries(staDetailRows({ now_ms: now }, {
  vendor: "Xiaomi Communications", device_vendor: "Apple, Inc.",
}));
eq(both["vendor (oui)"], "Xiaomi Communications");
eq(both["vendor (db)"], "Apple, Inc.");
const fps = staFingerprints({
  fingerprints: {
    dhcpv4: { option55: [1, 3, 6], vendor_class: "android-dhcp-14" },
    dhcpv6: { option16: [1, 2] },
    mdns: { models: ["iPhone15,2"], hostnames: ["alice.local"] },
  },
});
eq(fps.map(r => r[0]).join(","), "dhcpv4 opt55,dhcpv4 v-c class,dhcpv6,mdns models,mdns hostnames");
eq(fps[0][1], "1,3,6");
if (!src.includes("function renderStaTimeline") || !src.includes("sta-timeline-svg") ||
    !src.includes("svgEl('svg'")) throw new Error("SVG timeline renderer missing");
if (!src.includes("renderKeyValueTable($('sta-summary'), staDetailRows(d, u))")) throw new Error("pruned STA summary not wired");
console.log("STA timeline/timings/detail tests OK");
NODEEOF
echo "== UI VLAN name formatter =="
node -e '
const src = require("fs").readFileSync("controller/src/ui/ui.js","utf8");
const m = src.match(/function fmtVlan[\s\S]*?\n\}/);
if (!m) throw new Error("fmtVlan missing");
eval(m[0]);
const eq = (a,b) => { if (a!==b) throw new Error(a+" != "+b); };
eq(fmtVlan(100, {"100":"office"}), "office (100)");
eq(fmtVlan(100, {}), "100");
eq(fmtVlan(null, {}), "-");
eq(fmtVlan("none", {}), "none");
console.log("fmtVlan tests OK");
'
echo "== UI locate note formatter =="
# Fed via stdin: the script contains nested quotes a shell -e argument
# would mangle (the goto('/floorplan/') check lost its quotes and could
# never match).
node <<'NODEEOF'
const src = require("fs").readFileSync("controller/src/ui/ui.js","utf8");
const m = src.match(/function locateNoteText\(fix\)[\s\S]*?\n\}/);
if (!m) throw new Error("locateNoteText missing");
let locateBearings = [];
eval(m[0]);
const eq = (a,b) => { if (a!==b) throw new Error(a+" != "+b); };
eq(locateNoteText(null), "");
eq(locateNoteText({mac:"02:00:00:00:00:01", floor:"1", radius_mm:2340}), "Located client 02:00:00:00:00:01 on floor 1 (±2340 mm)");
eq(locateNoteText({mac:"02:00:00:00:00:01", floor:"1", radius_mm:20000, coarse:true}), "Located client 02:00:00:00:00:01 near serving AP on floor 1 (±20000 mm)");
locateBearings = [{floor:"1", rays_deg:[30,150]}, {floor:"1", rays_deg:[90,270]}];
eq(locateNoteText({mac:"02:00:00:00:00:01", floor:"1", radius_mm:2340}), "Located client 02:00:00:00:00:01 on floor 1 (±2340 mm) · 2 bearing vectors");
if (!src.includes("locateFocusFloor")) throw new Error("locateFocusFloor routing missing");
if (!src.includes("bv.rays_deg") || !src.includes("locateBearings = Array.isArray(r.bearing_vectors)")) throw new Error("bearing ray overlay missing");
if (!src.includes("serving AP location")) throw new Error("coarse locate fallback missing");
if (!src.includes("goto('/floorplan/' + encodeURIComponent(r.fix.floor))")) throw new Error("locate auto-floorplan navigation missing");
if (!src.includes("locateFix.region")) throw new Error("wall-aware locate region drawing missing");
console.log("locateNoteText tests OK");
NODEEOF
echo "== UI chart gap-splitting (pathWithGaps) =="
node -e '
const src = require("fs").readFileSync("controller/src/ui/ui.js","utf8");
const m = src.match(/function baseInterval[\s\S]*?\n}\n/);
const m2 = src.match(/function pathWithGaps[\s\S]*?\n}\n/);
if (!m || !m2) throw new Error("chart gap helpers missing");
eval(m[0]); eval(m2[0]);
const count = d => (d.match(/M/g)||[]).length;
const X = p => p.t_ms/1000, Y = p => p.value;
let d;
const dense = [0,10,20,30,40].map((t,i)=>({t_ms: 1000+t, value: i}));
d = pathWithGaps(dense, X, Y);
if (count(d) !== 1) throw new Error("dense: "+d);
const gappy = [{t_ms:0,value:1},{t_ms:30000,value:2},{t_ms:60000,value:3},{t_ms:660000,value:4},{t_ms:690000,value:5}];
d = pathWithGaps(gappy, X, Y);
if (count(d) !== 2) throw new Error("gappy: "+d);
const singles = [{t_ms:0,value:1},{t_ms:10000,value:2},{t_ms:600000,value:3},{t_ms:1200000,value:4},{t_ms:1230000,value:5}];
d = pathWithGaps(singles, X, Y);
if (count(d) !== 4 || !/M600\.0 3\.0 M/.test(d)) throw new Error("singles: "+d);
const even = [0,5000,10000,15000].map(t=>({t_ms:t,value:1}));
if (count(pathWithGaps(even, X, Y)) !== 1) throw new Error("even");
const jit = [0,5000,10500,15500,20000].map(t=>({t_ms:t,value:1}));
if (count(pathWithGaps(jit, X, Y)) !== 1) throw new Error("jitter");
const mixed = [0,10000,30000,40000,60000].map(t=>({t_ms:t,value:1}));
if (count(pathWithGaps(mixed, X, Y)) !== 1) throw new Error("mixed");
console.log("chart gap tests OK");
'
echo "== Lab STA mode event-driven helper =="
sh tests/lab-sta-mode-test.sh
echo "== Radio mode switching helper =="
sh tests/radio-mode-test.sh
echo "== Floorplan import worker tests =="
if [ -x /opt/wavetail-floorplan-venv/bin/python ]; then
  /opt/wavetail-floorplan-venv/bin/python controller/worker/test_worker.py
else
  python3 controller/worker/test_worker.py
fi
echo "== Rust tests =="
cargo test --manifest-path controller/Cargo.toml
echo "== Crypto line-rate cycle budget (release) =="
cargo test --release --manifest-path controller/Cargo.toml \
  2_6ghz_cpu_line_rate -- --nocapture
echo "== Agent bus end-to-end storm targets (release) =="
cargo test --release --manifest-path controller/Cargo.toml --lib \
  reauth_storm_1024_clients_6_rounds -- --nocapture
SCALE_PURE_ASYNC=1 cargo test --release --manifest-path controller/Cargo.toml --lib \
  controller_full_auth_storm_with_80k_active_clients -- --nocapture
cargo test --release --manifest-path controller/Cargo.toml --lib \
  c_agent_bus_e2e_eap_storm_768_full_reauths -- --nocapture
cargo test --release --manifest-path controller/Cargo.toml --lib \
  c_agent_bus_e2e_1024_assoc_eap_dhcp_ra_ns_dhcpv6 -- --nocapture
if [ "${1:-}" = "--with-clickhouse" ]; then
  ch="${2:?usage: $0 --with-clickhouse http://host:port}"
  echo "== ClickHouse persist roundtrip =="
  WAVETAIL_TEST_CLICKHOUSE="$ch" cargo test --manifest-path controller/Cargo.toml persist::roundtrip
fi
if [ "${1:-}" = "--with-sdk" ]; then
  sdk="${2:?usage: $0 --with-sdk /path/to/openwrt-sdk}"
  echo "== AP package build smoke test =="
  ./ap/build-package.sh telemetry "$sdk" >/dev/null
  ./ap/build-package.sh agent "$sdk" >/dev/null
  ./ap/build-package.sh sta-sim "$sdk" >/dev/null
  echo "AP apk builds OK"
fi
echo "== wifictl -> wavetail migration =="
sh tests/migration.sh

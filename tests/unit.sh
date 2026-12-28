#!/bin/sh
# Local unit/integration tests that do not require the lab VMs.
set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root"
echo "== Protected AP tunnel peer and configuration tests =="
(
  tmp=$(mktemp /tmp/opencode/wifictl-transport.XXXXXX)
  trap 'rm -f "$tmp"' EXIT
  cc -Wall -Wextra -Werror -Iap/agent/src -o "$tmp" ap/agent/tests/transport_peer_test.c
  "$tmp"
  sh tests/ap-transport.sh
)
echo "== Agent local breakout proxy packet tests =="
lb_tmp="/tmp/opencode/wifictl-lb-proxy-test.$$"
trap 'rm -f "$lb_tmp"' EXIT
cc -Wall -Wextra -Werror -Iap/agent/src -o "$lb_tmp" \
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
arp_tmp="/tmp/opencode/wifictl-arp-snoop-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp"' EXIT
cc -Wall -Wextra -Werror -Iap/agent/src -o "$arp_tmp" \
  ap/agent/tests/arp_snoop_test.c ap/agent/src/arp_snoop_pkt.c
"$arp_tmp"
poll_tmp="/tmp/opencode/wifictl-poll-sched-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$poll_tmp"' EXIT
cc -Wall -Wextra -Werror -Iap/agent/src -o "$poll_tmp" \
  ap/agent/tests/poll_sched_test.c
"$poll_tmp"
probe_tmp="/tmp/opencode/wifictl-probe-pkt-test.$$"
cc -Wall -Wextra -Werror -Iap/agent/src -o "$probe_tmp" \
  ap/agent/tests/probe_test.c ap/agent/src/probe_pkt.c
"$probe_tmp"
rm -f "$probe_tmp"
echo "== Agent BFD packet/state tests =="
bfd_tmp="/tmp/opencode/wifictl-bfd-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$poll_tmp" "$bfd_tmp"' EXIT
cc -Wall -Wextra -Werror -Iap/agent/src -o "$bfd_tmp" \
  ap/agent/tests/bfd_test.c ap/agent/src/bfd_pkt.c
"$bfd_tmp"
echo "== Standalone STA simulator tests =="
sta_tmp=$(mktemp /tmp/opencode/wifictl-sta-sim-test.XXXXXX)
trap 'rm -f "$lb_tmp" "$arp_tmp" "$poll_tmp" "$sta_tmp"' EXIT
cc -Wall -Wextra -Werror -Iap/sta-sim/src -o "$sta_tmp" \
  ap/sta-sim/tests/sta_sim_test.c ap/sta-sim/src/sta_sim_core.c -lcrypto
"$sta_tmp"
cc -Wall -Wextra -Werror -o "$sta_tmp" \
  ap/sta-sim/src/sta_sim_main.c ap/sta-sim/src/sta_sim_core.c -lcrypto
"$sta_tmp" -h
echo "== Agent beacon policy desired-state overrides =="
bp_tmp="/tmp/opencode/wifictl-beacon-policy-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$poll_tmp" "$sta_tmp" "$bp_tmp"' EXIT
sdkhost="$(cd tests/.. && ls -d /tmp/opencode/openwrt-sdk-*/staging_dir/host 2>/dev/null | head -1)"
bp_flags=""
bp_libs="-ljson-c"
if [ -n "$sdkhost" ]; then
  bp_flags="-I$sdkhost/include -L$sdkhost/lib"
  bp_libs="-Wl,-Bstatic -ljson-c -Wl,-Bdynamic"
fi
cc -Wall -Wextra -Werror -Iap/agent/src $bp_flags -o "$bp_tmp" \
  ap/agent/tests/beacon_policy_test.c $bp_libs
"$bp_tmp"
echo "== Agent beacon observation queue / BTM args =="
bo_tmp="/tmp/opencode/wifictl-beacon-obs-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp"' EXIT
cc -Wall -Wextra -Werror -Iap/agent/src $bp_flags -o "$bo_tmp" \
  ap/agent/tests/beacon_obs_test.c $bp_libs
"$bo_tmp"
echo "== Agent locate request mode fallback =="
lr_tmp="/tmp/opencode/wifictl-locate-req-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp" "$lr_tmp"' EXIT
cc -Wall -Wextra -Werror -Iap/agent/src -o "$lr_tmp" \
  ap/agent/tests/locate_req_test.c
"$lr_tmp"
echo "== Agent iface cache identity merge =="
ic_tmp="/tmp/opencode/wifictl-iface-cache-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp" "$ic_tmp"' EXIT
cc -Wall -Wextra -Werror -Iap/agent/src -o "$ic_tmp" \
  ap/agent/tests/iface_cache_test.c
"$ic_tmp"
echo "== Agent client policy MAC validation =="
cp_tmp="/tmp/opencode/wifictl-client-policy-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp" "$ic_tmp" "$cp_tmp"' EXIT
cc -Wall -Wextra -Werror -Iap/agent/src -o "$cp_tmp" \
  ap/agent/tests/client_policy_test.c
"$cp_tmp"
echo "== Agent bus C client e2e harness =="
bus_tmp="/tmp/opencode/wifictl-agent-bus-e2e-test.$$"
trap 'rm -f "$lb_tmp" "$arp_tmp" "$bp_tmp" "$bo_tmp" "$ic_tmp" "$cp_tmp" "$bus_tmp"' EXIT
if [ -n "$sdkhost" ]; then
  cc -O2 -Wall -Wextra -Werror -Iap/agent/src -I"$sdkhost/include" -o "$bus_tmp" \
    ap/agent/tests/agent_bus_e2e.c ap/agent/src/agent_bus.c ap/agent/src/lb_proxy_pkt.c \
    "$sdkhost/lib/libjson-c.a" "$sdkhost/lib/libubox.a" \
    "$sdkhost/lib/libssl.a" "$sdkhost/lib/libcrypto.a" -ldl -lpthread -lm
  export WIFICTL_AGENT_BUS_HARNESS="$bus_tmp"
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
const eq = (a,b) => { if (a!==b) throw new Error(a+" != "+b); };
eq(fmtBandChan("6g",5,80), "6g - Ch 5 @ 80 MHz");
eq(fmtBandChan("5g",36,null), "5g - Ch 36");
eq(fmtBandChan("2g",null,null), "2g");
eq(fmtBandChan(null,5,80), "? - Ch 5 @ 80 MHz");
eq(fmtBandChan(null,null,null), "-");
eq(fmtBandChan("6g",null,160), "6g @ 160 MHz");
'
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
eval(m[0]);
const eq = (a,b) => { if (a!==b) throw new Error(a+" != "+b); };
eq(locateNoteText(null), "");
eq(locateNoteText({mac:"02:00:00:00:00:01", floor:"1", radius_m:2.34}), "Located client 02:00:00:00:00:01 on floor 1 (±2.3 m)");
eq(locateNoteText({mac:"02:00:00:00:00:01", floor:"1", radius_m:20, coarse:true}), "Located client 02:00:00:00:00:01 near serving AP on floor 1 (±20.0 m)");
if (!src.includes("locateFocusFloor")) throw new Error("locateFocusFloor routing missing");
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
echo "== Floorplan import worker tests =="
if [ -x /opt/wifictl-floorplan-venv/bin/python ]; then
  /opt/wifictl-floorplan-venv/bin/python controller/worker/test_worker.py
else
  python3 controller/worker/test_worker.py
fi
echo "== Rust tests =="
cargo test --manifest-path controller/Cargo.toml
echo "== Crypto line-rate cycle budget (release) =="
cargo test --release --manifest-path controller/Cargo.toml \
  2_4ghz_line_rate -- --nocapture
echo "== Agent bus end-to-end storm targets (release) =="
cargo test --release --manifest-path controller/Cargo.toml --lib \
  reauth_storm_1024_clients_6_rounds -- --nocapture
cargo test --release --manifest-path controller/Cargo.toml --lib \
  reauth_storm_40k_radius_exchanges_per_second -- --nocapture
cargo test --release --manifest-path controller/Cargo.toml --lib \
  c_agent_bus_e2e_eap_storm_768_full_reauths -- --nocapture
cargo test --release --manifest-path controller/Cargo.toml --lib \
  c_agent_bus_e2e_1024_assoc_eap_dhcp_ra_ns_dhcpv6 -- --nocapture
if [ "${1:-}" = "--with-clickhouse" ]; then
  ch="${2:?usage: $0 --with-clickhouse http://host:port}"
  echo "== ClickHouse persist roundtrip =="
  WIFICTL_TEST_CLICKHOUSE="$ch" cargo test --manifest-path controller/Cargo.toml persist::roundtrip
fi
if [ "${1:-}" = "--with-sdk" ]; then
  sdk="${2:?usage: $0 --with-sdk /path/to/openwrt-sdk}"
  echo "== AP package build smoke test =="
  ./ap/build-package.sh telemetry "$sdk" >/dev/null
  ./ap/build-package.sh agent "$sdk" >/dev/null
  ./ap/build-package.sh sta-sim "$sdk" >/dev/null
  echo "AP apk builds OK"
fi

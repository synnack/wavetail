#!/bin/bash
# bench-matrix.sh — run the full mode matrix. For each mode: switch, wait,
# verify, then 4-STAs-simultaneous UP + DOWN. Collect results to a file.
set -u
KH="-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/opencode/known_hosts"
OUT=/tmp/opencode/matrix-results.txt
: > "$OUT"

STA_SCRIPT=/home/wilco/src/wificontroller/ap/bench-sta-phase.sh

run_phase() { # <mode-tag> <phase> <target>
  local tag=$1 phase=$2 target=$3
  # launch both cudys in parallel; each runs its 2 radios in parallel
  cat "$STA_SCRIPT" | timeout 120 ssh $KH root@10.255.5.193 "cat > /tmp/bs.sh && sh /tmp/bs.sh $target $phase cd00 5201 5202" 2>&1 | grep RESULT >> "$OUT" &
  local p1=$!
  cat "$STA_SCRIPT" | timeout 120 ssh $KH root@10.255.5.194 "cat > /tmp/bs.sh && sh /tmp/bs.sh $target $phase cd01 5203 5204" 2>&1 | grep RESULT >> "$OUT" &
  local p2=$!
  wait $p1 $p2
}

bench_mode() { # <mode> <target>
  local mode=$1 target=$2
  echo "=== switching to $mode (target $target)" | tee -a "$OUT"
  sh /home/wilco/src/wificontroller/ap/switch-mode.sh "$mode" 2>&1 | tail -2
  # connectivity check
  local ok
  case $mode in
    local_breakout) ok=$(timeout 20 ssh $KH root@10.255.5.44 "ping -c 2 -W 2 10.255.100.210 2>&1 | tail -1" 2>&1 | tail -1);;
    *) ok=$(timeout 20 ssh $KH root@10.255.5.44 "ping -c 2 -W 2 10.255.100.210 2>&1 | tail -1" 2>&1 | tail -1);;
  esac
  echo "connectivity: $ok" | tee -a "$OUT"
  run_phase "$mode" up "$target"
  run_phase "$mode" down "$target"
  echo "=== $mode done" | tee -a "$OUT"
}

# modes: no-ipsec first
bench_mode local_breakout 10.255.5.44
bench_mode vxlan 10.255.100.44
bench_mode gre-plain 10.255.100.44
bench_mode gre 10.255.100.44

echo "===== PHASE 1 (no ipsec) COMPLETE =====" | tee -a "$OUT"
cat "$OUT"

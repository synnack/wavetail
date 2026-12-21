#!/bin/bash
# bench-run.sh — benchmark one mode: 4 STAs simultaneous UP, then DOWN.
# Usage: bench-run.sh <tag> <target-ip>
# STAs: cd00-2g .210/5201, cd00-5g .211/5202, cd01-2g .212/5203, cd01-5g .213/5204
TAG="$1"; TARGET="$2"
KH="-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/opencode/known_hosts"

run_cudy() {
  local host=$1 p2=$2 p5=$3 tag=$4 phase=$5
  cat /tmp/bp-template.sh | sed "s/%P2%/$p2/g; s/%P5%/$p5/g; s/%TAG%/$tag/g; s/%TARGET%/$TARGET/g; s/%R%/$r/" | \
    timeout 120 ssh $KH root@$host "cat > /tmp/bp.sh && sh /tmp/bp.sh" 2>&1 | tail -1
}

# UP phase: both cudys in parallel
run_cudy 10.255.5.193 5201 5202 cd00 up &
run_cudy 10.255.5.194 5203 5204 cd01 up &
wait
echo "=== $TAG UP results:"
for f in cd00-2g cd00-5g cd01-2g cd01-5g; do
  echo -n "$f up: "
  sh /home/wilco/src/wificontroller/ap/extract-rate.sh /dev/null up 2>/dev/null
done

# DOWN phase: both cudys in parallel
run_cudy 10.255.5.193 5201 5202 cd00 down &
run_cudy 10.255.5.194 5203 5204 cd01 down &
wait
echo "=== $TAG DOWN results:"

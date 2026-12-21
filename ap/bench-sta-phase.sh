#!/bin/sh
# bench-sta-phase.sh <target> <phase> <tag> <port2g> <port5g>
# Runs BOTH netns radios in parallel for the given phase, prints rates.
IP=/usr/libexec/ip-full
TARGET="$1"; PHASE="$2"; TAG="$3"; P2="$4"; P5="$5"
R=""
[ "$PHASE" = "down" ] && R="-R"

$IP netns exec ns-2g iperf3 -c "$TARGET" -p "$P2" -t 10 -O 2 -P 4 $R > /tmp/b-$TAG-2g.txt 2>/dev/null &
p1=$!
$IP netns exec ns-5g iperf3 -c "$TARGET" -p "$P5" -t 10 -O 2 -P 4 $R > /tmp/b-$TAG-5g.txt 2>/dev/null &
p2=$!
wait $p1 $p2

for radio in 2g 5g; do
  f=/tmp/b-$TAG-$radio.txt
  pat=sender
  [ "$PHASE" = "down" ] && pat=receiver
  line=$(grep "\[SUM\]" "$f" | grep "$pat" | head -1)
  rate=$(echo "$line" | awk '{for(i=1;i<=NF;i++) if ($(i+1) ~ /^Mbits\/sec/) {print $i; exit} else if ($(i+1) ~ /^Gbits\/sec/) {print $i*1000; exit}}')
  echo "RESULT $TAG $PHASE $radio ${rate:-0}"
done

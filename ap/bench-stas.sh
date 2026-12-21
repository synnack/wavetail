#!/bin/sh
# Run simultaneous UP+DOWN iperf3 on this cudy's two netns STAs.
# Usage: bench-stas.sh <port-2g> <port-5g> <tag>
IP=/usr/libexec/ip-full
P2="$1"; P5="$2"; TAG="$3"
OUT=/tmp/bench-$TAG.txt

$IP netns exec ns-2g iperf3 -c 10.255.100.44 -p "$P2" -t 10 -O 2 -P 4 2>/dev/null > /tmp/up-2g.json &
UP2=$!
$IP netns exec ns-5g iperf3 -c 10.255.100.44 -p "$P5" -t 10 -O 2 -P 4 2>/dev/null > /tmp/up-5g.json &
UP5=$!
wait $UP2 $UP5

$IP netns exec ns-2g iperf3 -c 10.255.100.44 -p "$P2" -t 10 -O 2 -P 4 -R 2>/dev/null > /tmp/down-2g.json &
DN2=$!
$IP netns exec ns-5g iperf3 -c 10.255.100.44 -p "$P5" -t 10 -O 2 -P 4 -R 2>/dev/null > /tmp/down-5g.json &
DN5=$!
wait $DN2 $DN5

for f in up-2g up-5g down-2g down-5g; do
  # UP: [SUM] sender line; DOWN (-R): [SUM] receiver line (delivered)
  case $f in up-*) pat=sender;; down-*) pat=receiver;; esac
  rate=$(grep "\[SUM\]" /tmp/$f.json | grep "$pat" | awk '{for(i=1;i<=NF;i++) if($(i+1)~/Mbits\/sec|Gbits\/sec/) {print $i $(i+1); exit}}')
  echo "$TAG $f $rate"
done > "$OUT"
cat "$OUT"

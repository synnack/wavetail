#!/bin/sh
# bench-stas.sh <port-2g> <port-5g> <tag> <phase>
# phase = up | down : run ONLY that phase so both cudys can run UP
# simultaneously, then both DOWN simultaneously.
IP=/usr/libexec/ip-full
P2="$1"; P5="$2"; TAG="$3"; PHASE="$4"

if [ "$PHASE" = "up" ]; then
  $IP netns exec ns-2g iperf3 -c 10.255.100.44 -p "$P2" -t 10 -O 2 -P 4 > /tmp/up-2g.json 2>/dev/null &
  $IP netns exec ns-5g iperf3 -c 10.255.100.44 -p "$P5" -t 10 -O 2 -P 4 > /tmp/up-5g.json 2>/dev/null &
else
  $IP netns exec ns-2g iperf3 -c 10.255.100.44 -p "$P2" -t 10 -O 2 -P 4 -R > /tmp/down-2g.json 2>/dev/null &
  $IP netns exec ns-5g iperf3 -c 10.255.100.44 -p "$P5" -t 10 -O 2 -P 4 -R > /tmp/down-5g.json 2>/dev/null &
fi
wait

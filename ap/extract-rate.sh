#!/bin/sh
# extract-rate.sh <json-file> <direction: up|down>
# UP: report the sender's [SUM]; DOWN (-R): report the receiver's [SUM]
# (delivered). Handles Gbits/sec too, returns Mbits/sec.
F="$1"; DIR="$2"
[ "$DIR" = "up" ] && pat=sender || pat=receiver
line=$(grep "\[SUM\]" "$F" | grep "$pat" | head -1)
[ -n "$line" ] || { echo 0; exit 0; }
# rate is "<num> <unit>/sec" — find the token before Mbits/sec or Gbits/sec
rate=$(echo "$line" | awk '{for(i=1;i<=NF;i++) if ($(i+1) ~ /^Mbits\/sec/) {print $i; exit} else if ($(i+1) ~ /^Gbits\/sec/) {print $i*1000; exit}}')
echo "${rate:-0}"

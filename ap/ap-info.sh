#!/bin/sh
# ap-info: emit hardware/radio inventory JSON. mgmt_ip passed as $1.
BOARD=$(ubus call system board 2>/dev/null)
MEM_KB=$(awk "/MemTotal/ {print \$2}" /proc/meminfo)
RADIOS=""
for phy in /sys/class/ieee80211/phy*; do
  [ -d "$phy" ] || continue
  p=$(basename $phy)
  driver=$(readlink $phy/device/driver 2>/dev/null | xargs basename 2>/dev/null)
  devid=$(basename $(readlink -f $phy/device) 2>/dev/null)
  band=""
  for iface in $(iw dev 2>/dev/null | grep "Interface" | awk "{print \$2}"); do
    wphy=$(iw dev $iface info 2>/dev/null | grep "^\twiphy" | awk "{print \$2}")
    [ "$wphy" = "${p#phy}" ] || continue
    freq=$(iw dev $iface info 2>/dev/null | grep -m1 "channel" | awk "{print \$2}")
    [ -n "$freq" ] && band=$freq && break
  done
  entry="{\"phy\":\"$p\",\"driver\":\"$driver\",\"device\":\"$devid\",\"channel_mhz\":\"$band\"}"
  if [ -z "$RADIOS" ]; then RADIOS="$entry"; else RADIOS="$RADIOS,$entry"; fi
done
printf "{\"model\":\"%s\",\"board\":\"%s\",\"target\":\"%s\",\"arch\":\"%s\",\"mem_kb\":%s,\"radios\":[%s],\"mgmt_ip\":\"%s\",\"floor\":null,\"position\":null,\"floorplan_assigned\":false}" \
  "$(echo "$BOARD" | grep -o "\"model\": *\"[^\"]*\"" | cut -d"\"" -f4)" \
  "$(echo "$BOARD" | grep -o "\"board_name\": *\"[^\"]*\"" | cut -d"\"" -f4)" \
  "$(echo "$BOARD" | grep -o "\"target\": *\"[^\"]*\"" | cut -d"\"" -f4)" \
  "$(uname -m)" \
  "$MEM_KB" \
  "$RADIOS" \
  "${1:-unknown}"

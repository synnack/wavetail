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
  width_mhz=""
  for iface in $(iw dev 2>/dev/null | grep "Interface" | awk "{print \$2}"); do
    wphy=$(iw dev $iface info 2>/dev/null | grep "^\twiphy" | awk "{print \$2}")
    [ "$wphy" = "${p#phy}" ] || continue
    info_line=$(iw dev $iface info 2>/dev/null | grep -m1 "channel")
    # channel line: "channel 36 (5180 MHz), width: 80 MHz" — take the MHz value
    freq=$(echo "$info_line" | sed -n "s/.*(\([0-9]\{4,\}\) MHz).*/\1/p")
    width=$(echo "$info_line" | sed -n "s/.*width: \\([0-9]*\\) MHz.*/\\1/p")
    [ -n "$freq" ] && band=$freq
    [ -n "$width" ] && width_mhz=$width
    [ -n "$freq" ] && break
  done
  # Find uci wifi-iface sections bound to this phy's radio (device field)
  # The device name in uci (radio0/radio1) maps to phy0/phy1 by order, but the
  # reliable path is: for each wifi-device section, get its `path` and match with
  # the devid from sysfs.
  # phy index maps to radio index on OpenWrt: phy0→radio0, phy1→radio1, etc.
  radio_section="radio${p#phy}"
  ifaces_json=""
  if [ -n "$radio_section" ]; then
    for sec in $(uci -q show wireless 2>/dev/null | grep "=wifi-iface" | cut -d= -f1 | cut -d. -f2); do
      sec_device=$(uci -q get wireless.$sec.device 2>/dev/null)
      [ "$sec_device" = "$radio_section" ] || continue
      ssid=$(uci -q get wireless.$sec.ssid 2>/dev/null)
      enc=$(uci -q get wireless.$sec.encryption 2>/dev/null)
      disabled=$(uci -q get wireless.$sec.disabled 2>/dev/null)
      iface_entry="{\"iface\":\"$sec\",\"ssid\":\"$ssid\",\"encryption\":\"$enc\",\"disabled\":\"$disabled\"}"
      if [ -z "$ifaces_json" ]; then ifaces_json="$iface_entry"; else ifaces_json="$ifaces_json,$iface_entry"; fi
    done
  fi
  # Derive band from frequency: 2.4GHz ~2400-2500, 5GHz ~4900-5900, 6GHz ~5955-7135
  radioband=""
  if [ -n "$band" ]; then
    case "$band" in
      24*|25*) radioband="2g" ;;
      4*|5[0-8]*) radioband="5g" ;;
      59*|6*|7*) radioband="6g" ;;
    esac
  fi
  # Radio down (no channel)? Fall back to the uci band hint.
  if [ -z "$radioband" ] && [ -n "$radio_section" ]; then
    radioband=$(uci -q get wireless.$radio_section.band 2>/dev/null)
  fi
  entry="{\"phy\":\"$p\",\"driver\":\"$driver\",\"device\":\"$devid\",\"uci_section\":\"$radio_section\",\"band\":\"$radioband\",\"channel_mhz\":\"$band\",\"width_mhz\":\"$width_mhz\",\"ifaces\":[$ifaces_json]}"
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

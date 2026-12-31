#!/bin/sh
# ap-info: emit hardware/radio inventory JSON.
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
  # The device name in uci (radio0/radio1) maps to phy0/phy1 by ORDER of the
  # wifi-device sections, NOT by phy index — after a module reload phys renumber
  # (phy2/phy3) while the uci sections stay radio0/radio1. The robust link is the
  # band: find this phy's band from its frequency, then match the uci
  # wifi-device section whose `band` (or hwmode) agrees.
  # Derive band from the phy's supported frequencies (iw phy phyN info) — works
  # even when no interface is up (down radios have no channel to sniff).
  band=""
  first_freq=$(iw phy "$p" info 2>/dev/null | sed -n '/Frequencies:/,/bitrate/p' | sed -n 's/.*\* \([0-9][0-9][0-9][0-9]\).*MHz.*/\1/p' | head -1)
  [ -n "$first_freq" ] && band=$first_freq
  [ -z "$band" ] && [ -n "$freq" ] && band=$freq
  radioband=""
  if [ -n "$band" ]; then
    case "$band" in
      24*|25*) radioband="2g" ;;
      4*|5[0-8]*) radioband="5g" ;;
      59*|6*|7*) radioband="6g" ;;
    esac
  fi
  # Find the uci wifi-device section for this phy. Phys renumber across module
  # reloads while uci sections keep their names, so position mapping breaks.
  # The reliable link is the device path: ubus network.wireless status maps each
  # radio section to config.path (".../18000000.wifi", ".../18000000.wifi+1")
  # and the phy's sysfs device basename is the same string. Match on that.
  radio_section=""
  # Primary: match by band (the uci wifi-device section's `band` is authoritative
  # and unique per band on single/dual-radio devices). Phys renumber across module
  # reloads; uci sections don't.
  if [ -n "$radioband" ]; then
    for wsec in $(uci -q show wireless 2>/dev/null | grep "=wifi-device" | cut -d= -f1 | cut -d. -f2); do
      wband=$(uci -q get wireless.$wsec.band 2>/dev/null)
      whw=$(uci -q get wireless.$wsec.hwmode 2>/dev/null)
      wwant=""
      case "$wband" in
        2g|5g|6g) wwant="$wband" ;;
      esac
      if [ -z "$wwant" ]; then
        case "$whw" in
          11g|11b|11ng|11bg) wwant="2g" ;;
          11a|11na|11ac) wwant="5g" ;;
          11ax) wwant="6g" ;;
        esac
      fi
      if [ "$wwant" = "$radioband" ]; then
        radio_section="$wsec"
        break
      fi
    done
  fi
  # Fallback: ubus path suffix match (for multi-radio-same-band devices).
  if [ -z "$radio_section" ]; then
    for wsec in $(ubus call network.wireless status 2>/dev/null | grep -o '"[a-z0-9_]*": {' | tr -d '": {'); do
      [ "$wsec" = "config" ] && continue
      ubus_path=$(ubus call network.wireless status 2>/dev/null | awk -v sec="\"$wsec\"" 'BEGIN{p=0} $0 ~ sec {p=1} p && /"path"/ {print; exit}')
      ubus_path=${ubus_path#*path}
      ubus_path=${ubus_path#*: *\"}
      ubus_path=${ubus_path%%\"*}
      case "$ubus_path" in
        */"$devid"|"$devid") radio_section="$wsec"; break ;;
      esac
    done
  fi
  [ -z "$radio_section" ] && radio_section="radio${p#phy}"
  # A single wiphy can back multiple radio sections (multi-radio boards such as
  # ath12k WiFi 7). Emit every wifi-device section sharing this phy's path so
  # the controller can bind 2g/5g/6g independently.
  sections="$radio_section"
  match_path=$(uci -q get wireless.$radio_section.path 2>/dev/null)
  if [ -n "$match_path" ]; then
    for wsec in $(uci -q show wireless 2>/dev/null | grep "=wifi-device" | cut -d= -f1 | cut -d. -f2); do
      wpath=$(uci -q get wireless.$wsec.path 2>/dev/null)
      [ "$wpath" = "$match_path" ] || continue
      case " $sections " in
        *" $wsec "*) ;;
        *) sections="$sections $wsec" ;;
      esac
    done
  fi
  for radio_section in $sections; do
    ifaces_json=""
    for sec in $(uci -q show wireless 2>/dev/null | grep "=wifi-iface" | cut -d= -f1 | cut -d. -f2); do
      sec_device=$(uci -q get wireless.$sec.device 2>/dev/null)
      [ "$sec_device" = "$radio_section" ] || continue
      ssid=$(uci -q get wireless.$sec.ssid 2>/dev/null)
      enc=$(uci -q get wireless.$sec.encryption 2>/dev/null)
      disabled=$(uci -q get wireless.$sec.disabled 2>/dev/null)
      iface_entry="{\"iface\":\"$sec\",\"ssid\":\"$ssid\",\"encryption\":\"$enc\",\"disabled\":\"$disabled\"}"
      if [ -z "$ifaces_json" ]; then ifaces_json="$iface_entry"; else ifaces_json="$ifaces_json,$iface_entry"; fi
    done
    # Radio down (no channel)? Fall back to the uci band hint.
    sec_band=$(uci -q get wireless.$radio_section.band 2>/dev/null)
    [ -n "$sec_band" ] || sec_band="$radioband"
    entry="{\"phy\":\"$p\",\"driver\":\"$driver\",\"device\":\"$devid\",\"uci_section\":\"$radio_section\",\"band\":\"$sec_band\",\"channel_mhz\":\"$band\",\"width_mhz\":\"$width_mhz\",\"ifaces\":[$ifaces_json]}"
    if [ -z "$RADIOS" ]; then RADIOS="$entry"; else RADIOS="$RADIOS,$entry"; fi
  done
done
printf "{\"model\":\"%s\",\"board\":\"%s\",\"target\":\"%s\",\"arch\":\"%s\",\"mem_kb\":%s,\"radios\":[%s],\"floor\":null,\"position\":null,\"floorplan_assigned\":false}" \
  "$(echo "$BOARD" | grep -o "\"model\": *\"[^\"]*\"" | cut -d"\"" -f4)" \
  "$(echo "$BOARD" | grep -o "\"board_name\": *\"[^\"]*\"" | cut -d"\"" -f4)" \
  "$(echo "$BOARD" | grep -o "\"target\": *\"[^\"]*\"" | cut -d"\"" -f4)" \
  "$(uname -m)" \
  "$MEM_KB" \
  "$RADIOS"

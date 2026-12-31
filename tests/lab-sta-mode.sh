#!/bin/sh
# Configure two STA interfaces on a lab STA test box for one tunnel mode.
# Runs on the STA box. Usage:
#   lab-sta-mode.sh <if2g> <ssid2g> <bssid2g> <if5g> <ssid5g> <bssid5g> <psk>
# Interfaces may live in network namespaces; the script finds each iface's ns.
set -u

if [ "$#" -ne 7 ]; then
    echo "usage: $0 <if2g> <ssid2g> <bssid2g> <if5g> <ssid5g> <bssid5g> <psk>" >&2
    exit 2
fi

if_2g="$1"
ssid_2g="$2"
bssid_2g="$3"
if_5g="$4"
ssid_5g="$5"
bssid_5g="$6"
psk="$7"
tmp="${LAB_STA_TMPDIR:-/tmp}"
udhcpc_script="${UDHCPC_SCRIPT:-/usr/share/udhcpc/default.script}"

find_netns() {
    iface="$1"
    if ip link show dev "$iface" >/dev/null 2>&1; then
        return 0
    fi
    for ns in $(ip netns list 2>/dev/null | awk '{print $1}'); do
        if ip netns exec "$ns" ip link show dev "$iface" >/dev/null 2>&1; then
            printf '%s\n' "$ns"
            return 0
        fi
    done
    return 1
}

ns_2g=$(find_netns "$if_2g") || {
    echo "IFACE_MISSING $if_2g" >&2
    exit 1
}
ns_5g=$(find_netns "$if_5g") || {
    echo "IFACE_MISSING $if_5g" >&2
    exit 1
}

ns_exec() {
    ns="$1"
    shift
    if [ -n "$ns" ]; then
        ip netns exec "$ns" "$@"
    else
        "$@"
    fi
}

kill_iface_procs() {
    iface="$1"
    for proc_dir in /proc/[0-9]*; do
        [ -r "$proc_dir/cmdline" ] || continue
        cmdline=$(tr '\0' ' ' < "$proc_dir/cmdline" 2>/dev/null)
        case "$cmdline" in
            *wpa_supplicant*"-i $iface"*|*wpa_cli*"-i $iface"*|*udhcpc*"-i $iface"*|*odhcp6c*" $iface"*)
                kill -9 "${proc_dir#/proc/}" 2>/dev/null || true
                ;;
        esac
    done
}

prepare_iface() {
    iface="$1"
    ns="$2"
    pref="$3"
    ns_exec "$ns" ip -4 addr flush dev "$iface" 2>/dev/null || true
    ns_exec "$ns" ip -4 neigh flush dev "$iface" 2>/dev/null || true
    ns_exec "$ns" ip -6 addr flush dev "$iface" scope global 2>/dev/null || true
    ns_exec "$ns" ip -6 neigh flush dev "$iface" 2>/dev/null || true
    ns_exec "$ns" ip rule del pref "$pref" 2>/dev/null || true
    ns_exec "$ns" ip route flush table "$pref" 2>/dev/null || true
}

write_wpa_conf() {
    conf="$1"
    ssid="$2"
    bssid="$3"
    ctrl="$4"
    cat > "$conf" <<EOF
ctrl_interface=$ctrl
network={
  ssid="$ssid"
  bssid=$bssid
  psk="$psk"
}
EOF
}

write_action_script() {
    iface="$1"
    action="$2"
    cat > "$action" <<EOF
#!/bin/sh
iface="\$1"
event="\$2"
pid_dhcp="$tmp/wavetail-lab-$iface.dhcp.pid"
pid_odhcp="$tmp/wavetail-lab-$iface.odhcp6c.pid"
stop_dhcp() {
    for pidfile in "\$pid_dhcp" "\$pid_odhcp"; do
        if [ -f "\$pidfile" ]; then
            kill -9 "\$(cat "\$pidfile")" 2>/dev/null || true
            rm -f "\$pidfile"
        fi
    done
}
case "\$event" in
  CONNECTED)
    stop_dhcp
    (
      while :; do
        link_info=\$(ip -6 addr show dev "\$iface" scope link 2>/dev/null)
        case "\$link_info" in
          *fe80::*)
            case "\$link_info" in
              *tentative*) ;;
              *) break ;;
            esac
            ;;
        esac
      done
      exec odhcp6c -s /bin/true -Nnone -t 5 -e -l 7 -p "\$pid_odhcp" "\$iface"
    ) >"$tmp/wavetail-lab-$iface.odhcp6c.log" 2>&1 &
    echo \$! > "\$pid_odhcp"
    udhcpc -B -f -i "\$iface" -n -q -t 8 -T 2 -s "$tmp/wavetail-lab-$iface.dhcp.script" >"$tmp/wavetail-lab-$iface.dhcp.log" 2>&1 &
    echo \$! > "\$pid_dhcp"
    ;;
  DISCONNECTED)
    stop_dhcp
    ;;
esac
exit 0
EOF
    chmod 700 "$action"
}

write_dhcp_script() {
    iface="$1"
    pref="$2"
    script="$3"
    cat > "$script" <<EOF
#!/bin/sh
iface="$iface"
pref="$pref"
result_marker="$tmp/wavetail-lab-$iface.result"
fifo="$fifo"
configure_iface() {
    ip_addr=\$(ip -4 -o addr show dev "\$iface" 2>/dev/null | awk '{print \$4}' | cut -d/ -f1 | head -1)
    [ -n "\$ip_addr" ] || return 1
    gateway=\$(ip route show default dev "\$iface" 2>/dev/null | awk '{print \$3; exit}')
    [ -n "\$gateway" ] || return 1
    subnet=\$(ip -4 route show dev "\$iface" scope link 2>/dev/null | awk '{print \$1; exit}')
    ip rule add pref "\$pref" from "\$ip_addr/32" lookup "\$pref" 2>/dev/null || true
    if [ -n "\$subnet" ]; then
        ip route replace "\$subnet" dev "\$iface" src "\$ip_addr" table "\$pref" 2>/dev/null
    fi
    ip route replace default via "\$gateway" dev "\$iface" table "\$pref" 2>/dev/null
    if command -v nft >/dev/null 2>&1; then
        nft insert rule inet fw4 input iifname "\$iface" accept 2>/dev/null || true
    fi
    echo "RESULT \$iface \$ip_addr \$gateway"
}
notify() {
    line="\$1"
    if [ ! -f "\$result_marker" ]; then
        : > "\$result_marker"
        printf '%s\n' "\$line" > "\$fifo"
    fi
}
case "\$1" in
  deconfig)
    ip -4 addr flush dev "\$iface" 2>/dev/null || true
    ip -4 route flush dev "\$iface" 2>/dev/null || true
    ;;
  bound|renew)
    $udhcpc_script "\$1"
    line=\$(configure_iface) || { notify "NO_LEASE \$iface"; exit 0; }
    notify "\$line"
    ;;
  leasefail)
    notify "NO_LEASE \$iface"
    ;;
esac
exit 0
EOF
    chmod 700 "$script"
}

kill_iface_procs "$if_2g"
kill_iface_procs "$if_5g"
prepare_iface "$if_2g" "$ns_2g" 100
prepare_iface "$if_5g" "$ns_5g" 101

fifo="$tmp/wavetail-lab-results.fifo"
rm -f "$fifo"
mkfifo "$fifo"
chmod 600 "$fifo"
exec 3<> "$fifo"

for iface in "$if_2g" "$if_5g"; do
    rm -f "$tmp/wavetail-lab-$iface.result" \
          "$tmp/wavetail-lab-$iface.dhcp.pid" \
          "$tmp/wavetail-lab-$iface.odhcp6c.pid" \
          "$tmp/wavetail-lab-$iface.cli.pid" \
          "$tmp/wavetail-lab-$iface.pid"
    rm -rf "$tmp/wavetail-lab-$iface.ctrl"
done

setup_band() {
    iface="$1"
    ns="$2"
    pref="$3"
    ssid="$4"
    bssid="$5"
    conf="$tmp/wavetail-lab-$iface.conf"
    ctrl="$tmp/wavetail-lab-$iface.ctrl"
    action="$tmp/wavetail-lab-$iface.action"
    dhcp_script="$tmp/wavetail-lab-$iface.dhcp.script"
    mkdir -p "$ctrl"
    chmod 700 "$ctrl"
    write_wpa_conf "$conf" "$ssid" "$bssid" "$ctrl"
    write_action_script "$iface" "$action"
    write_dhcp_script "$iface" "$pref" "$dhcp_script"
    ns_exec "$ns" ip link set "$iface" up 2>/dev/null || true
    ns_exec "$ns" wpa_supplicant -Dnl80211 -i "$iface" -c "$conf" -B -W \
        -P "$tmp/wavetail-lab-$iface.pid"
    ns_exec "$ns" wpa_cli -p "$ctrl" -i "$iface" -a "$action" -B \
        -P "$tmp/wavetail-lab-$iface.cli.pid"
}

setup_band "$if_2g" "$ns_2g" 100 "$ssid_2g" "$bssid_2g"
setup_band "$if_5g" "$ns_5g" 101 "$ssid_5g" "$bssid_5g"

done_2g=0
done_5g=0
while [ "$done_2g" = 0 ] || [ "$done_5g" = 0 ]; do
    if ! read -t 25 line <&3; then
        break
    fi
    case "$line" in
        "RESULT $if_2g "*|"NO_LEASE $if_2g")
            echo "$line"
            done_2g=1
            ;;
        "RESULT $if_5g "*|"NO_LEASE $if_5g")
            echo "$line"
            done_5g=1
            ;;
        "")
            ;;
        *)
            echo "$line"
            ;;
    esac
done

[ "$done_2g" = 1 ] || echo "ASSOC_FAILED $if_2g"
[ "$done_5g" = 1 ] || echo "ASSOC_FAILED $if_5g"
exit 0

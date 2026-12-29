#!/bin/sh
# Configure two STA interfaces on a lab STA test box for one tunnel mode.
# Runs on the STA box. Usage:
#   lab-sta-mode.sh <if2g> <ssid2g> <bssid2g> <if5g> <ssid5g> <bssid5g> <psk>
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

kill_iface_wpa() {
    iface="$1"
    signal="$2"
    for proc_dir in /proc/[0-9]*; do
        [ -r "$proc_dir/cmdline" ] || continue
        cmdline=$(tr '\0' ' ' < "$proc_dir/cmdline" 2>/dev/null)
        case "$cmdline" in
            *wpa_supplicant*"-i $iface"*)
                kill "-$signal" "${proc_dir#/proc/}" 2>/dev/null || true
                ;;
        esac
    done
}

wait_iface_wpa_gone() {
    iface="$1"
    attempts=0
    while [ "$attempts" -lt 10 ]; do
        found=0
        for proc_dir in /proc/[0-9]*; do
            [ -r "$proc_dir/cmdline" ] || continue
            cmdline=$(tr '\0' ' ' < "$proc_dir/cmdline" 2>/dev/null)
            case "$cmdline" in
                *wpa_supplicant*"-i $iface"*) found=1 ;;
            esac
        done
        [ "$found" = "0" ] && return 0
        sleep 1
        attempts=$((attempts + 1))
    done
    return 1
}

for iface in "$if_2g" "$if_5g"; do
    kill_iface_wpa "$iface" TERM
done
for iface in "$if_2g" "$if_5g"; do
    wait_iface_wpa_gone "$iface" || true
    kill_iface_wpa "$iface" KILL
done

for iface in "$if_2g" "$if_5g"; do
    ip addr flush dev "$iface" 2>/dev/null || true
    ip neigh flush dev "$iface" 2>/dev/null || true
done
ip rule del pref 100 2>/dev/null || true
ip rule del pref 101 2>/dev/null || true
ip route flush table 100 2>/dev/null || true
ip route flush table 101 2>/dev/null || true

write_wpa_conf() {
    conf="$1"
    ssid="$2"
    bssid="$3"
    cat > "$conf" <<EOF
network={
  ssid="$ssid"
  bssid=$bssid
  psk="$psk"
}
EOF
}

conf_2g="/tmp/wavetail-lab-$if_2g.conf"
conf_5g="/tmp/wavetail-lab-$if_5g.conf"
write_wpa_conf "$conf_2g" "$ssid_2g" "$bssid_2g"
write_wpa_conf "$conf_5g" "$ssid_5g" "$bssid_5g"

ip link set "$if_2g" up 2>/dev/null || true
ip link set "$if_5g" up 2>/dev/null || true
wpa_supplicant -Dnl80211 -i "$if_2g" -c "$conf_2g" -B -P "/var/run/wavetail-lab-$if_2g.pid"
wpa_supplicant -Dnl80211 -i "$if_5g" -c "$conf_5g" -B -P "/var/run/wavetail-lab-$if_5g.pid"

wait_assoc() {
    iface="$1"
    bssid="$2"
    attempts=0
    while [ "$attempts" -lt 25 ]; do
        if iw dev "$iface" link 2>/dev/null | grep -Fq "$bssid"; then
            return 0
        fi
        sleep 1
        attempts=$((attempts + 1))
    done
    return 1
}
wait_assoc "$if_2g" "$bssid_2g" || echo "ASSOC_FAILED $if_2g"
wait_assoc "$if_5g" "$bssid_5g" || echo "ASSOC_FAILED $if_5g"

for iface in "$if_2g" "$if_5g"; do
    for attempt in 1 2; do
        if udhcpc -B -f -i "$iface" -n -q -t 8 -T 2 \
            -s /usr/share/udhcpc/default.script >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done
done

configure_iface() {
    iface="$1"
    preference="$2"
    ip_addr=$(ip -4 -o addr show dev "$iface" 2>/dev/null |
        awk '{print $4}' | cut -d/ -f1 | head -1)
    [ -n "$ip_addr" ] || return 1
    gateway=$(ip route show default dev "$iface" 2>/dev/null |
        awk '{print $3; exit}')
    [ -n "$gateway" ] || return 1
    subnet=$(ip -4 route show dev "$iface" scope link 2>/dev/null |
        awk '{print $1; exit}')
    ip rule add pref "$preference" from "$ip_addr/32" lookup "$preference" 2>/dev/null || true
    if [ -n "$subnet" ]; then
        ip route replace "$subnet" dev "$iface" src "$ip_addr" table "$preference"
    fi
    ip route replace default via "$gateway" dev "$iface" table "$preference"
    if command -v nft >/dev/null 2>&1; then
        nft insert rule inet fw4 input iifname "$iface" accept 2>/dev/null || true
    fi
    echo "RESULT $iface $ip_addr $gateway"
}

configure_iface "$if_2g" 100 || echo "NO_LEASE $if_2g"
configure_iface "$if_5g" 101 || echo "NO_LEASE $if_5g"
exit 0

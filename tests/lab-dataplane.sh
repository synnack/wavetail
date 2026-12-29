#!/usr/bin/env bash
# Lab data-plane checks that local unit/integration tests cannot cover:
# real AP/radio/hostapd/driver/controller paths for every tunnel mode.
#
# Requires two STA test boxes (STA0, STA1) reachable over SSH and configured
# with the lab SSIDs. Modes default to local, vxlan, greplain and splitmac.
# Override hosts/interfaces/SSIDs with environment variables.
set -u
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
CTL0="${CTL0:-controller-a.example.net}"
CTL1="${CTL1:-controller-b.example.net}"
AP="${AP:-192.0.2.101}"
STA0="${STA0:-sta-0.example.net}"
STA1="${STA1:-sta-1.example.net}"
STA0_2G_IF="${STA0_2G_IF:-sta-2g}"
STA0_5G_IF="${STA0_5G_IF:-sta-5g}"
STA1_2G_IF="${STA1_2G_IF:-sta-2g}"
STA1_5G_IF="${STA1_5G_IF:-sta-5g}"
WIFI_PSK="${WIFI_PSK:-wavetail-lab-test-key}"
MODES="${MODES:-local vxlan greplain splitmac}"
IPERF_PORT="${IPERF_PORT:-5299}"
SSH_KNOWN_HOSTS="${SSH_KNOWN_HOSTS:-/tmp/opencode/known_hosts}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$SSH_KNOWN_HOSTS")
fails=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }
run() { local host="$1"; shift; ssh "${SSH_OPTS[@]}" "root@$host" "$@"; }

mode_ssid() {
    local mode="$1" band="$2" value
    local var="SSID_${mode}_${band}"
    value="$(eval "printf '%s' \"\${$var:-}\"")"
    if [ -n "$value" ]; then
        printf '%s\n' "$value"
        return 0
    fi
    case "$mode:$band" in
        local:2g) printf 'wavetail-local-2g\n' ;;
        local:5g) printf 'wavetail-local-5g\n' ;;
        vxlan:2g) printf 'wavetail-vxlan-2g\n' ;;
        vxlan:5g) printf 'wavetail-vxlan-5g\n' ;;
        greplain:2g) printf 'wavetail-greplain-2g\n' ;;
        greplain:5g) printf 'wavetail-greplain-5g\n' ;;
        splitmac:2g) printf 'wavetail-gre-2g\n' ;;
        splitmac:5g) printf 'wavetail-gre-5g\n' ;;
        *) return 1 ;;
    esac
}

ap_bssids="$(run "$AP" '
    for net_dir in /sys/class/net/*; do
        iface=$(basename "$net_dir")
        ssid=$(iw dev "$iface" info 2>/dev/null | sed -n "s/^[[:space:]]*ssid //p")
        [ -n "$ssid" ] || continue
        printf "%s %s %s\n" "$ssid" "$iface" "$(cat "$net_dir/address")"
    done
')"
ap_bssid_for() {
    local ssid="$1"
    printf '%s\n' "$ap_bssids" | awk -v wanted="$ssid" '$1 == wanted {print $3; exit}'
}

copy_sta_helper() {
    local host="$1"
    ssh "${SSH_OPTS[@]}" "root@$host" \
        'cat > /tmp/wavetail-lab-sta-mode.sh && chmod 755 /tmp/wavetail-lab-sta-mode.sh' \
        < "$root/tests/lab-sta-mode.sh"
}
copy_sta_helper "$STA0"
copy_sta_helper "$STA1"

ping_client() {
    local host="$1" source_ip="$2" target_ip="$3"
    run "$host" "ping -I '$source_ip' -c 2 -W 2 '$target_ip' >/dev/null 2>&1"
}

mode_index=0
for mode in $MODES; do
    mode_index=$((mode_index + 1))
    iperf_port=$((IPERF_PORT + mode_index))
    echo "== Lab dataplane mode: $mode =="
    ssid_2g="$(mode_ssid "$mode" 2g)" || { fail "unknown mode: $mode"; continue; }
    ssid_5g="$(mode_ssid "$mode" 5g)" || { fail "unknown mode: $mode"; continue; }
    bssid_2g="$(ap_bssid_for "$ssid_2g")"
    bssid_5g="$(ap_bssid_for "$ssid_5g")"
    if [ -z "$bssid_2g" ] || [ -z "$bssid_5g" ]; then
        fail "$mode: AP SSIDs missing ($ssid_2g=$bssid_2g, $ssid_5g=$bssid_5g)"
        continue
    fi
    sta0_out="$(run "$STA0" "/tmp/wavetail-lab-sta-mode.sh '$STA0_2G_IF' '$ssid_2g' '$bssid_2g' '$STA0_5G_IF' '$ssid_5g' '$bssid_5g' '$WIFI_PSK'" 2>&1 || true)"
    sta1_out="$(run "$STA1" "/tmp/wavetail-lab-sta-mode.sh '$STA1_2G_IF' '$ssid_2g' '$bssid_2g' '$STA1_5G_IF' '$ssid_5g' '$bssid_5g' '$WIFI_PSK'" 2>&1 || true)"
    sta0_2g_ip="$(printf '%s\n' "$sta0_out" | awk -v i="$STA0_2G_IF" '$1=="RESULT" && $2==i {print $3}')"
    sta0_5g_ip="$(printf '%s\n' "$sta0_out" | awk -v i="$STA0_5G_IF" '$1=="RESULT" && $2==i {print $3}')"
    sta0_5g_gw="$(printf '%s\n' "$sta0_out" | awk -v i="$STA0_5G_IF" '$1=="RESULT" && $2==i {print $4}')"
    sta1_2g_ip="$(printf '%s\n' "$sta1_out" | awk -v i="$STA1_2G_IF" '$1=="RESULT" && $2==i {print $3}')"
    sta1_5g_ip="$(printf '%s\n' "$sta1_out" | awk -v i="$STA1_5G_IF" '$1=="RESULT" && $2==i {print $3}')"
    if [ -z "$sta0_2g_ip" ] || [ -z "$sta0_5g_ip" ] || [ -z "$sta1_2g_ip" ] || [ -z "$sta1_5g_ip" ]; then
        fail "$mode: STA DHCP/association failed"
        printf '%s\n' "$sta0_out" "$sta1_out" >&2
        continue
    fi
    pass "$mode: STAs associated and leased"

    ping_fail=0
    for src_ip in "$sta0_2g_ip" "$sta0_5g_ip"; do
        for dst_ip in "$sta1_2g_ip" "$sta1_5g_ip"; do
            ping_client "$STA0" "$src_ip" "$dst_ip" || {
                fail "$mode: $src_ip -> $dst_ip ping failed"
                ping_fail=1
            }
        done
    done
    for src_ip in "$sta1_2g_ip" "$sta1_5g_ip"; do
        for dst_ip in "$sta0_2g_ip" "$sta0_5g_ip"; do
            ping_client "$STA1" "$src_ip" "$dst_ip" || {
                fail "$mode: $src_ip -> $dst_ip ping failed"
                ping_fail=1
            }
        done
    done
    [ "$ping_fail" = "0" ] && pass "$mode: client-to-client pings both directions"

    if [ "$mode" = "local" ]; then
        run "$STA0" "ping -I '$sta0_5g_ip' -s 1400 -c 2 -W 2 '$sta1_5g_ip' >/dev/null 2>&1" \
            && pass "local: large client-to-client ping" \
            || fail "local: large client-to-client ping failed"
        continue
    fi

    if run "$AP" 'grep -q "^l2tun " /proc/modules && grep -q "active=1" /sys/class/net/l2tun*/peer0 /sys/class/net/l2tun*/peer1'; then
        pass "$mode: AP l2tun module and active peer present"
    else
        fail "$mode: AP l2tun module/active peer missing"
    fi
    if run "$STA0" "ping -I '$sta0_5g_ip' -s 1400 -c 2 -W 2 '$sta0_5g_gw' >/dev/null 2>&1"; then
        pass "$mode: large ping client -> gateway"
    else
        fail "$mode: large ping client -> gateway failed"
    fi

    # Reverse TCP transfer exercises controller encap -> AP l2tun decap
    # (GRO/GSO fraglist) over the real tunnel path.
    run "$CTL0" "timeout 4 iperf3 -s -1 -p $iperf_port >/dev/null 2>&1" &
    srv0=$!
    run "$CTL1" "timeout 4 iperf3 -s -1 -p $iperf_port >/dev/null 2>&1" &
    srv1=$!
    sleep 1
    iperf_out="$(run "$STA0" "iperf3 -c '$sta0_5g_gw' -p $iperf_port -t 2 -R --connect-timeout 3000 2>&1 || true")"
    if printf '%s\n' "$iperf_out" | grep -q 'receiver'; then
        pass "$mode: reverse TCP tunnel transfer (l2tun decap GSO)"
    else
        fail "$mode: reverse TCP tunnel transfer failed: $iperf_out"
    fi
    kill "$srv0" "$srv1" 2>/dev/null || true
    wait "$srv0" "$srv1" 2>/dev/null || true
done

echo
if [ "$fails" -eq 0 ]; then
    echo "ALL LAB DATA-PLANE CHECKS PASSED"
else
    echo "$fails LAB DATA-PLANE CHECK(S) FAILED"
    exit 1
fi

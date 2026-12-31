#!/bin/sh
# Switch a lab AP between normal wavetail-agent AP mode, real STA clients in
# network namespaces, and the virtual STA simulator.
#
# Usage:
#   radio-mode.sh agent
#   radio-mode.sh sta-netns <ssid2g> <bssid2g> <ssid5g> <bssid5g> <psk>
#   radio-mode.sh sta-sim   <ssid2g> <bssid2g> <ssid5g> <bssid5g> <psk>
#
# Environment overrides:
#   STA_2G_IF/STA_5G_IF, STA_2G_NS/STA_5G_NS, STA_2G_MAC/STA_5G_MAC
#   STA_SIM_2G_IF/STA_SIM_5G_IF, STA_2G_FREQ/STA_5G_FREQ
#   STA_SIM_BIN, STA_SIM_CLIENTS, STA_SIM_START_MS, STA_SIM_SUITE,
#   STA_SIM_MIC, STA_SIM_2G_MAC_BASE/STA_SIM_5G_MAC_BASE,
#   STA_SIM_RATE, STA_SIM_DATA_RATE, LAB_STA_MODE_SCRIPT
set -u

mode="${1:-}"
if [ "$#" -gt 0 ]; then
    shift
fi

usage() {
    echo "usage: $0 agent | sta-netns|sta-sim <ssid2g> <bssid2g> <ssid5g> <bssid5g> <psk>" >&2
    exit 2
}

init_dir="${RADIO_MODE_INIT_DIR:-/etc/init.d}"
sys_ieee="${RADIO_MODE_SYS_IEEE80211:-/sys/class/ieee80211}"
tmp="${RADIO_MODE_TMP:-/tmp}"
proc_root="${RADIO_MODE_PROC_DIR:-/proc}"
run_dir="${RADIO_MODE_RUN_DIR:-/var/run}"

if_2g="${STA_2G_IF:-sta-2g}"
if_5g="${STA_5G_IF:-sta-5g}"
ns_2g="${STA_2G_NS:-ns-2g}"
ns_5g="${STA_5G_NS:-ns-5g}"
mon_2g="${STA_SIM_2G_IF:-mon2}"
mon_5g="${STA_SIM_5G_IF:-mon5}"

host_name=$(cat /proc/sys/kernel/hostname 2>/dev/null || true)
case "$host_name" in
    *-01)
        default_mac_2g=02:ca:00:00:00:03
        default_mac_5g=02:ca:00:00:00:04
        ;;
    *)
        default_mac_2g=02:ca:00:00:00:01
        default_mac_5g=02:ca:00:00:00:02
        ;;
esac
mac_2g="${STA_2G_MAC:-$default_mac_2g}"
mac_5g="${STA_5G_MAC:-$default_mac_5g}"

kill_patterns() {
    for proc_dir in "$proc_root"/[0-9]*; do
        pid="${proc_dir##*/}"
        [ "$pid" = "$$" ] && continue
        [ "$pid" = "${PPID:-0}" ] && continue
        [ -r "$proc_dir/cmdline" ] || continue
        cmdline=$(tr '\0' ' ' < "$proc_dir/cmdline" 2>/dev/null)
        case "$cmdline" in
            *wavetail-agent*|*wavetail-telemetry*|*sta-sim*|\
            *wpa_supplicant*"-i $if_2g"*|*wpa_supplicant*"-i $if_5g"*|\
            *wpa_cli*"-i $if_2g"*|*wpa_cli*"-i $if_5g"*|\
            *udhcpc*"-i $if_2g"*|*udhcpc*"-i $if_5g"*|\
            *odhcp6c*" $if_2g"*|*odhcp6c*" $if_5g"*)
                kill -9 "$pid" 2>/dev/null || true
                ;;
        esac
    done
}

stop_services() {
    for svc in wavetail-agent wavetail-telemetry wavetail-sta-sim; do
        if [ -x "$init_dir/$svc" ]; then
            "$init_dir/$svc" stop 2>/dev/null || true
        fi
    done
    kill_patterns
    rm -f "$tmp"/sta-sim-*.pid "$run_dir"/wavetail-sta-sim*.pid 2>/dev/null || true
}

stop_wpad() {
    if [ -x "$init_dir/wpad" ]; then
        "$init_dir/wpad" stop 2>/dev/null || true
    fi
    rm -f "$run_dir/hostapd/"* "$run_dir/wpa_supplicant/"* 2>/dev/null || true
}

start_wpad() {
    if [ -x "$init_dir/wpad" ]; then
        "$init_dir/wpad" start 2>/dev/null || true
    fi
}

netns_exists() {
    ip netns list 2>/dev/null | awk '{print $1}' | grep -qx "$1"
}

ensure_netns() {
    netns_exists "$1" || ip netns add "$1"
}

list_phys_in_ctx() {
    ctx="$1"
    if [ -n "$ctx" ]; then
        RADIO_MODE_SYS_IEEE80211="$sys_ieee" ip netns exec "$ctx" sh -c '
            d="${RADIO_MODE_SYS_IEEE80211:-/sys/class/ieee80211}"
            for p in "$d"/phy*; do
                [ -e "$p" ] || continue
                echo "${p##*/}"
            done
        '
    else
        for p in "$sys_ieee"/phy*; do
            [ -e "$p" ] || continue
            echo "${p##*/}"
        done
    fi
}

phy_band() {
    ctx="$1"
    phy="$2"
    if [ -n "$ctx" ]; then
        ip netns exec "$ctx" iw phy "$phy" info 2>/dev/null |
            awk '/Band 1:/{print 2} /Band 2:/{print 5}' | head -1
    else
        iw phy "$phy" info 2>/dev/null |
            awk '/Band 1:/{print 2} /Band 2:/{print 5}' | head -1
    fi
}

find_phy_by_band() {
    want="$1"
    for ctx in "" "$ns_2g" "$ns_5g"; do
        for phy in $(list_phys_in_ctx "$ctx"); do
            if [ "$(phy_band "$ctx" "$phy")" = "$want" ]; then
                printf '%s %s\n' "${ctx:--}" "$phy"
                return 0
            fi
        done
    done
    return 1
}

move_phy() {
    src="$1"
    phy="$2"
    dst="$3"
    [ "$src" = "$dst" ] && return 0
    if [ -n "$dst" ]; then
        ip netns exec "$dst" sleep 300 &
        waiter=$!
        i=0
        while [ "$(ip netns identify "$waiter" 2>/dev/null)" != "$dst" ]; do
            i=$((i + 1))
            [ "$i" -gt 10000 ] && break
        done
    else
        sleep 300 &
        waiter=$!
    fi
    if [ -n "$src" ]; then
        ip netns exec "$src" iw phy "$phy" set netns "$waiter"
    else
        iw phy "$phy" set netns "$waiter"
    fi
    kill "$waiter" 2>/dev/null || true
}

delete_test_ifaces_in_ctx() {
    ctx="$1"
    for iface in "$if_2g" "$if_5g" "$mon_2g" "$mon_5g"; do
        if [ -n "$ctx" ]; then
            ip netns exec "$ctx" iw dev "$iface" del 2>/dev/null || true
        else
            iw dev "$iface" del 2>/dev/null || true
        fi
    done
}

delete_all_ifaces_in_ctx() {
    ctx="$1"
    for iface in $(ip netns exec "$ctx" iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
        ip netns exec "$ctx" iw dev "$iface" del 2>/dev/null || true
    done
}

mode_agent() {
    stop_services
    wifi down 2>/dev/null || true
    stop_wpad
    for ns in "$ns_2g" "$ns_5g"; do
        if netns_exists "$ns"; then
            delete_all_ifaces_in_ctx "$ns"
            for phy in $(list_phys_in_ctx "$ns"); do
                move_phy "$ns" "$phy" ""
            done
            ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
            ip netns del "$ns" 2>/dev/null || true
        fi
    done
    delete_test_ifaces_in_ctx ""
    start_wpad
    wifi up 2>/dev/null || true
    if [ -x "$init_dir/wavetail-agent" ]; then
        "$init_dir/wavetail-agent" start
    fi
    if [ -x "$init_dir/wavetail-telemetry" ]; then
        "$init_dir/wavetail-telemetry" start
    fi
}

prepare_sta_radios() {
    stop_services
    wifi down 2>/dev/null || true
    stop_wpad
    ensure_netns "$ns_2g"
    ensure_netns "$ns_5g"
    ip netns exec "$ns_2g" ip link set lo up 2>/dev/null || true
    ip netns exec "$ns_5g" ip link set lo up 2>/dev/null || true
    found_2g=$(find_phy_by_band 2) || {
        echo "radio-mode: no 2g phy found" >&2
        exit 1
    }
    found_5g=$(find_phy_by_band 5) || {
        echo "radio-mode: no 5g phy found" >&2
        exit 1
    }
    set -- $found_2g
    ctx_2g="$1"
    phy_2g="$2"
    set -- $found_5g
    ctx_5g="$1"
    phy_5g="$2"
    [ "$ctx_2g" = "-" ] && ctx_2g=""
    [ "$ctx_5g" = "-" ] && ctx_5g=""
    move_phy "$ctx_2g" "$phy_2g" "$ns_2g"
    move_phy "$ctx_5g" "$phy_5g" "$ns_5g"
    delete_all_ifaces_in_ctx "$ns_2g"
    delete_all_ifaces_in_ctx "$ns_5g"
}

mode_sta_netns() {
    ssid_2g="$1"
    bssid_2g="$2"
    ssid_5g="$3"
    bssid_5g="$4"
    psk="$5"
    prepare_sta_radios
    ip netns exec "$ns_2g" iw phy "$phy_2g" interface add "$if_2g" \
        type managed addr "$mac_2g"
    ip netns exec "$ns_5g" iw phy "$phy_5g" interface add "$if_5g" \
        type managed addr "$mac_5g"
    ip netns exec "$ns_2g" ip link set "$if_2g" up 2>/dev/null || true
    ip netns exec "$ns_5g" ip link set "$if_5g" up 2>/dev/null || true
    lab_script="${LAB_STA_MODE_SCRIPT:-}"
    if [ -z "$lab_script" ]; then
        for candidate in "$tmp/wavetail-lab-sta-mode.sh" "$tmp/lab-sta-mode.sh"; do
            if [ -x "$candidate" ]; then
                lab_script="$candidate"
                break
            fi
        done
    fi
    if [ -z "$lab_script" ] || [ ! -x "$lab_script" ]; then
        echo "radio-mode: lab-sta-mode.sh not found; set LAB_STA_MODE_SCRIPT" >&2
        exit 1
    fi
    "$lab_script" "$if_2g" "$ssid_2g" "$bssid_2g" \
        "$if_5g" "$ssid_5g" "$bssid_5g" "$psk"
}

mode_sta_sim() {
    ssid_2g="$1"
    bssid_2g="$2"
    ssid_5g="$3"
    bssid_5g="$4"
    psk="$5"
    freq_2g="${STA_SIM_2G_FREQ:-${STA_2G_FREQ:-}}"
    freq_5g="${STA_SIM_5G_FREQ:-${STA_5G_FREQ:-}}"
    if [ -z "$freq_2g" ] || [ -z "$freq_5g" ]; then
        echo "radio-mode: sta-sim requires STA_2G_FREQ and STA_5G_FREQ (MHz)" >&2
        exit 2
    fi
    sim_bin="${STA_SIM_BIN:-}"
    if [ -z "$sim_bin" ]; then
        if [ -x /usr/sbin/wavetail-sta-sim ]; then
            sim_bin=/usr/sbin/wavetail-sta-sim
        elif [ -x "$tmp/wifictl-sta-sim-512" ]; then
            sim_bin="$tmp/wifictl-sta-sim-512"
        else
            echo "radio-mode: wavetail-sta-sim binary not found; set STA_SIM_BIN" >&2
            exit 1
        fi
    fi
    sim_clients="${STA_SIM_CLIENTS:-32}"
    sim_start_ms="${STA_SIM_START_MS:-250}"
    sim_suite="${STA_SIM_SUITE:-psk2}"
    sim_mic="${STA_SIM_MIC:-sha1}"
    sim_rate="${STA_SIM_RATE:-}"
    sim_data_rate="${STA_SIM_DATA_RATE:-}"
    mac_base_2g="${STA_SIM_2G_MAC_BASE:-}"
    mac_base_5g="${STA_SIM_5G_MAC_BASE:-}"
    prepare_sta_radios
    ip netns exec "$ns_2g" iw phy "$phy_2g" interface add "$mon_2g" type monitor
    ip netns exec "$ns_5g" iw phy "$phy_5g" interface add "$mon_5g" type monitor
    ip netns exec "$ns_2g" ip link set "$mon_2g" up 2>/dev/null || true
    ip netns exec "$ns_5g" ip link set "$mon_5g" up 2>/dev/null || true
    ip netns exec "$ns_2g" iw dev "$mon_2g" set freq "$freq_2g"
    ip netns exec "$ns_5g" iw dev "$mon_5g" set freq "$freq_5g"
    start_sim_band 2g "$ns_2g" "$mon_2g" "$bssid_2g" "$ssid_2g" "$mac_base_2g"
    start_sim_band 5g "$ns_5g" "$mon_5g" "$bssid_5g" "$ssid_5g" "$mac_base_5g"
}

start_sim_band() {
    band="$1"
    ns="$2"
    mon="$3"
    bssid="$4"
    ssid="$5"
    mac_base="$6"
    set -- -i "$mon" -p - -B "$band" -b "$bssid" -s "$ssid" \
        -n "$sim_clients" -r "$sim_start_ms" -k "$sim_suite" -m "$sim_mic"
    [ -n "$mac_base" ] && set -- "$@" -M "$mac_base"
    [ -n "$sim_rate" ] && set -- "$@" -R "$sim_rate"
    [ -n "$sim_data_rate" ] && set -- "$@" -D "$sim_data_rate"
    printf '%s\n' "$psk" |
        ip netns exec "$ns" "$sim_bin" "$@" \
        >"$tmp/wavetail-radio-mode-sta-sim-$band.log" 2>&1 &
}

case "$mode" in
    agent)
        [ "$#" -eq 0 ] || usage
        mode_agent
        ;;
    sta-netns|sta-sim)
        if [ "$#" -eq 5 ]; then
            ssid_2g="$1"
            bssid_2g="$2"
            ssid_5g="$3"
            bssid_5g="$4"
            psk="$5"
        elif [ -n "${STA_SSID_2G:-}" ] && [ -n "${STA_BSSID_2G:-}" ] &&
             [ -n "${STA_SSID_5G:-}" ] && [ -n "${STA_BSSID_5G:-}" ] &&
             [ -n "${STA_PSK:-}" ]; then
            ssid_2g="$STA_SSID_2G"
            bssid_2g="$STA_BSSID_2G"
            ssid_5g="$STA_SSID_5G"
            bssid_5g="$STA_BSSID_5G"
            psk="$STA_PSK"
        else
            usage
        fi
        if [ "$mode" = "sta-netns" ]; then
            mode_sta_netns "$ssid_2g" "$bssid_2g" "$ssid_5g" "$bssid_5g" "$psk"
        else
            mode_sta_sim "$ssid_2g" "$bssid_2g" "$ssid_5g" "$bssid_5g" "$psk"
        fi
        ;;
    *)
        usage
        ;;
esac

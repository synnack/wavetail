#!/bin/sh
# tunnel-setup: reconcile tunnel interfaces to the desired data plane mode.
# Idempotent: only creates/modifies what differs from the current state.
# Preserves MAC addresses across recreations to keep ARP caches valid.
#
# Usage:
#   tunnel-setup teardown
#   tunnel-setup vxlan <ctl1> <ctl2> [vni]
#   tunnel-setup ipsec <ctl1> <ctl2> [vni]
#   tunnel-setup gre-raw-crypted <ctl1> <ctl2>
#   tunnel-setup gre-decrypted   <ctl1> <ctl2>
#   tunnel-setup local-breakout
#
# Design: the bridge (br100) and its IP are NEVER touched — only tunnel
# devices are created/destroyed. The vxlan MAC is preserved so ARP entries
# on the controllers stay valid across mode switches.

# The agent invokes us via system() under procd, which has a minimal PATH
# that misses /sbin (where the ip applet lives). Set it explicitly.
PATH=/usr/sbin:/sbin:/usr/bin:/bin
export PATH

detect_ip() {
    local ip="" gw=""
    gw=$(ip -4 route show default 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "via") { print $(i+1); exit }}')
    [ -n "$gw" ] && ip=$(ip -4 route get "$gw" 2>/dev/null | sed -n 's/.* src \([^ ]*\).*/\1/p' | head -1)
    [ -n "$ip" ] || ip=$(ip -4 addr show dev br-lan 2>/dev/null | awk '/inet / {print $2; exit}' | cut -d/ -f1)
    [ -n "$ip" ] || ip=$(ip -4 addr show dev eth0 2>/dev/null | awk '/inet / {print $2; exit}' | cut -d/ -f1)
    if [ -z "$ip" ]; then
        # IPv6-only underlay: derive the overlay host octet from the last
        # byte of a global IPv6 address so VLAN gateway addressing still has
        # a unique host id.
        local v6
        v6=$(ip -6 addr show dev eth0 scope global 2>/dev/null | awk '/inet6/ {print $2; exit}' | cut -d/ -f1)
        [ -n "$v6" ] || v6=$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/ {print $2; exit}' | cut -d/ -f1)
        if [ -n "$v6" ]; then
            local last
            last=$(echo "$v6" | awk -F: '{print $NF}')
            if [ -n "$last" ]; then
                ip="0.0.0.$((0x$last & 255))"
            fi
        fi
    fi
    echo "$ip"
}

detect_underlay_ip() {
    local remote="$1"
    local src=""
    case "$remote" in
        *:*)
            src=$(ip -6 route get "$remote" 2>/dev/null | sed -n 's/.* src \([^ ]*\).*/\1/p' | head -1)
            if [ -z "$src" ]; then
                src=$(ip -6 addr show dev eth0 scope global 2>/dev/null | awk '/inet6/ {print $2; exit}' | cut -d/ -f1)
            fi
            ;;
        *)
            src=$(ip -4 route get "$remote" 2>/dev/null | sed -n 's/.* src \([^ ]*\).*/\1/p' | head -1)
            if [ -z "$src" ]; then
                src=$(detect_ip)
            fi
            ;;
    esac
    echo "$src"
}

link_has_remote() {
    local dev="$1" remote="$2"
    ip -d link show "$dev" 2>/dev/null | grep -Fq "remote $remote " && return 0
    ip -d link show "$dev" 2>/dev/null | grep -Fq "remote [$remote] " && return 0
    return 1
}

link_has_local() {
    local dev="$1" local_ip="$2"
    ip -d link show "$dev" 2>/dev/null | grep -Fq "local $local_ip " && return 0
    ip -d link show "$dev" 2>/dev/null | grep -Fq "local [$local_ip] " && return 0
    return 1
}

overlay_prefix() {
    if [ -n "${WAVETAIL_OVERLAY_PREFIX:-}" ]; then
        echo "$WAVETAIL_OVERLAY_PREFIX"
        return
    fi
    if [ -r /etc/wavetail/agent.conf ]; then
        local ip
        ip=$(sed -n 's/^[[:space:]]*binding_exclude_ips[[:space:]]*=[[:space:]]*"\([^,"]*\).*/\1/p' /etc/wavetail/agent.conf | head -1)
        if [ -n "$ip" ]; then
            echo "${ip%.*}"
            return
        fi
    fi
    echo ""
}

ensure_bridge() {
    ip link show br100 >/dev/null 2>&1 || {
        ip link add br100 type bridge
        ip link set br100 up
    }
    # Ensure the tunnel IP exists on the bridge
    MYIP=$(detect_ip)
    [ -n "$MYIP" ] || return 1
    PREFIX=$(overlay_prefix)
    [ -n "$PREFIX" ] || { echo "tunnel-setup: cannot determine overlay prefix" >&2; return 1; }
    ip addr show dev br100 | grep -q "${PREFIX}.${MYIP##*.}/24" || \
        ip addr add "${PREFIX}.${MYIP##*.}/24" dev br100 2>/dev/null
    # netifd sets the bridge MTU (jumbo for split-MAC A-MSDU) but does not
    # propagate it to the underlay port; keep eth0 in sync with br-lan,
    # clamped to the port driver's maxmtu (mt7981 GMAC caps at 2030).
    if [ -r /sys/class/net/br-lan/mtu ] && [ -r /sys/class/net/eth0/mtu ]; then
        BRMTU=$(cat /sys/class/net/br-lan/mtu)
        ETHMTU=$(cat /sys/class/net/eth0/mtu)
        MAXMTU=$(ip -d link show eth0 2>/dev/null | sed -n 's/.*maxmtu \([0-9][0-9]*\).*/\1/p')
        TARGET=$BRMTU
        if [ -n "$MAXMTU" ] && [ "$TARGET" -gt "$MAXMTU" ]; then
            TARGET=$MAXMTU
        fi
        [ "$TARGET" = "$ETHMTU" ] || ip link set eth0 mtu "$TARGET" 2>/dev/null
    fi
    set_rps_all eth0
    spread_wlan_irqs
    # netifd rebuilds br100 at boot with only the wifi ports — re-assert tunnel
    # membership on EVERY invocation, not just at device creation, or the tunnel
    # silently drops off the bridge after any reboot/wifi reload.
    for t in vxlan100 gre100; do
        if ip link show "$t" >/dev/null 2>&1; then
            ip link set "$t" master br100 2>/dev/null
            ip link set "$t" up 2>/dev/null
            set_rps_all "$t"
        fi
    done
}

# Plain tunnel modes (vxlan/gre-decrypted) bridge the AP's wifi netdevs into br100:
# the AP decrypts 802.11 in hardware and forwards plain 802.3 frames.
attach_wifi_bridge() {
    for w in $(ls /sys/class/net/ | grep -- '^phy[0-9]*-ap'); do
        ip link set "$w" master br100 2>/dev/null
    done
}

# Split-MAC mode: wifi netdevs stay out of the bridge; raw 802.11 frames move
# between the driver's capture netdev (wavetail0, resolved by data_dev)
# and the controller over gre100.
detach_wifi_bridge() {
    for w in $(ls /sys/class/net/ | grep -- '^phy[0-9]*-ap'); do
        ip link set "$w" nomaster 2>/dev/null
    done
}

# Split-MAC mode: the raw 802.11 frames move between the patched driver's
# capture netdev (wavetail0) and the controller over gre100.
data_dev() {
    echo wavetail0
}

# Resolve a patched-driver module parameter path. mt76 (mt7915e/mt76) and
# ath12k expose the same wavetail_* contract on different modules, so
# search all of them by parameter name.
mt76_param() {
    local name="${1##*/}" mod path
    for mod in mt7915e mt76 ath12k ath12k_wifi7; do
        path="/sys/module/$mod/parameters/$name"
        if [ -e "$path" ]; then
            echo "$path"
            return 0
        fi
    done
    echo "$1"
    return 1
}

# Split-MAC mode: the capture netdev is the bridge port that injects
# controller-encrypted 802.11 frames into the driver and carries uplink
# raw frames to gre100.
ensure_wavetail_bridge() {
    dev=$(data_dev)
    if ip link show "$dev" >/dev/null 2>&1; then
        ip link set "$dev" mtu 9000 2>/dev/null
        ip link set "$dev" master br100 2>/dev/null
        ip link set "$dev" up 2>/dev/null
        # Pipeline the uplink without reordering: 2-core mt76 keeps its
        # NAPI/raw-hook kthreads on CPU0 and steers capture-dev backlog to
        # CPU1; >2-core APs spread it across all online CPUs.
        set_rps_cpu1 "$dev"
        for d in /proc/[0-9]*; do
            c=$(cat "$d/comm" 2>/dev/null) || continue
            case "$c" in
                napi/phy*|mt76-tx*)
                    taskset -p -c 0 "${d#/proc/}" >/dev/null 2>&1 ;;
            esac
        done
    else
        echo "tunnel-setup: WARNING: no capture netdev (wavetail raw netdev not present)" >&2
    fi
}

# Get the MAC of an interface (or empty if it doesn't exist)
get_mac() {
    cat "/sys/class/net/$1/address" 2>/dev/null
}

# Delete a tunnel but preserve its MAC for recreation
del_preserve_mac() {
    local ifname="$1"
    if ip link show "$ifname" >/dev/null 2>&1; then
        OLD_MAC=$(get_mac "$ifname")
        ip link del "$ifname" 2>/dev/null
    else
        OLD_MAC=""
    fi
    # Persist across reboots/wifi reloads: a changed tunnel MAC blackholes
    # every peer's ARP cache until it re-resolves.
    if [ -n "$OLD_MAC" ]; then
        mkdir -p /etc/wavetail 2>/dev/null
        echo "$OLD_MAC" > "/etc/wavetail/${ifname}.mac"
    fi
}

# Return the persistent MAC for an interface (file), else empty
persistent_mac() {
    cat "/etc/wavetail/$1.mac" 2>/dev/null
}

# Create a vxlan device, reusing the previous MAC if available
create_vxlan() {
    local vni="$1" myip="$2" preserve_mac="$3"
    if [ -n "$preserve_mac" ]; then
        ip link add vxlan100 address "$preserve_mac" type vxlan id "$vni" local "$myip" dstport 4789 nolearning
    else
        ip link add vxlan100 type vxlan id "$vni" local "$myip" dstport 4789 nolearning
    fi
    ip link set vxlan100 mtu 1500 2>/dev/null
    ip link set vxlan100 master br100
    ip link set vxlan100 up
}

create_gre() {
    local myip="$1" remote="$2" ifname="$3" preserve_mac="$4"
    if [ -n "$preserve_mac" ]; then
        ip link add "$ifname" address "$preserve_mac" type gretap local "$myip" remote "$remote"
    else
        ip link add "$ifname" type gretap local "$myip" remote "$remote"
    fi
    ip link set "$ifname" mtu 1500 2>/dev/null
    ip link set "$ifname" master br100
    ip link set "$ifname" up
}

# Ensure the vxlan FDB has entries for the given controller IPs
ensure_vxlan_fdb() {
    # ONLY the primary controller gets an FDB entry. A dual-homed AP
    # (bridged) with tunnels to two unbonded controllers is a broadcast
    # loop unless the controllers run ESI-LAG — which they don't. The
    # standby stays cold (no FDB entry, no forwarding) until failover
    # re-runs this script with the roles swapped.
    local vni="$1"; shift
    local primary="$1"
    [ -n "$primary" ] || return 0
    bridge fdb show dev vxlan100 2>/dev/null | grep -Fq "dst $primary" || \
        bridge fdb append 00:00:00:00:00:00 dst "$primary" dev vxlan100 2>/dev/null
    # Remove any other permanent entries (stale/loop-forming)
    for dst in $(bridge fdb show dev vxlan100 2>/dev/null | grep -F "dst " | grep -F "00:00:00:00:00:00" | awk '{for(i=1;i<=NF;i++) if($i=="dst") {print $(i+1); exit}}'); do
        [ "$dst" = "$primary" ] || bridge fdb del 00:00:00:00:00:00 dev vxlan100 dst "$dst" self 2>/dev/null
    done
}

# Check if a vxlan100 exists with the given VNI and controller peers,
# AND is a bridge port in br100. netifd can rebuild the device at boot
# leaving it unbridged (RX "otherhost" drops) — membership must be checked
# so the agent re-asserts it instead of no-op'ing.
vxlan_matches() {
    local vni="$1"; shift
    local primary="$1"
    ip link show vxlan100 >/dev/null 2>&1 || return 1
    ip -d link show vxlan100 2>/dev/null | grep -q "vxlan id $vni " || return 1
    [ -d /sys/class/net/vxlan100/brport ] || return 1
    bridge fdb show dev vxlan100 2>/dev/null | grep -Fq "dst $primary" || return 1
    return 0
}

# Check if a gretap pair exists with the given remote IPs,
# AND is a bridge port in br100 (same netifd rebuild hazard).
gre_matches() {
    local ctl1="$1"
    ip link show gre100 >/dev/null 2>&1 || return 1
    link_has_remote gre100 "$ctl1" || return 1
    [ -d /sys/class/net/gre100/brport ] || return 1
    return 0
}

# Remove interfaces that don't belong to the desired mode
cleanup_extras() {
    local keep="$1" # vxlan|gre-raw-crypted|gre-decrypted|local-breakout
    case "$keep" in
        vxlan)
            ip link del gre100 2>/dev/null
            ip link del gre101 2>/dev/null
            ;;
        gre-raw-crypted|gre|gre-decrypted|gre-plain)
            ip link del vxlan100 2>/dev/null
            ;;
        local-breakout|local_breakout)
            ip link del vxlan100 2>/dev/null
            ip link del gre100 2>/dev/null
            ip link del gre101 2>/dev/null
            ;;
    esac
}


bridge_port_vlan() {
    local port="$1" vid="$2"
    bridge vlan del dev "$port" vid 1 2>/dev/null || true
    bridge vlan add dev "$port" vid "$vid" pvid untagged 2>/dev/null || true
}

configure_local_breakout_ports() {
    # Local-breakout SSIDs share br-lan with the upstream wired port. The AP
    # agent's local-breakout proxy answers ARP/ND with unicast proxy replies,
    # relays exact-copy per-client RAs, and relays DHCPv4 broadcast replies
    # only to the target client. Kernel bridge proxy flags are cleared so only
    # the agent answers ARP/ND. Wireless ports have generic unicast/broadcast/
    # multicast flooding off; the uplink port keeps unknown-unicast flooding on
    # while the local-breakout proxy explicitly relays DHCPv4/v6, mDNS and
    # ARP/ND. Generic wireless BUM is dropped, matching the other modes, so
    # option82, DHCPv6 Interface-ID and the mDNS whitelist apply only to
    # explicitly handled protocols.
    local have=0
    [ -r /etc/wavetail/bss.runtime ] || return 0
    while read -r ifname vid mode sec splitmac; do
        [ -n "$ifname" ] || continue
        [ "$mode" = "local-breakout" ] || [ "$mode" = "local_breakout" ] || continue
        [ -e "/sys/class/net/$ifname" ] || continue
        have=1
        ip link set "$ifname" master br-lan 2>/dev/null || true
        ip link set "$ifname" up 2>/dev/null || true
        set_rps_cpu1 "$ifname"
        [ -w "/sys/class/net/$ifname/brport/learning" ] && \
            echo 1 > "/sys/class/net/$ifname/brport/learning" 2>/dev/null || true
        [ -w "/sys/class/net/$ifname/brport/hairpin_mode" ] && \
            echo 1 > "/sys/class/net/$ifname/brport/hairpin_mode" 2>/dev/null || true
        for f in proxyarp proxyarp_wifi neigh_suppress; do
            [ -w "/sys/class/net/$ifname/brport/$f" ] && \
                echo 0 > "/sys/class/net/$ifname/brport/$f" 2>/dev/null || true
        done
        for f in unicast_flood broadcast_flood multicast_flood; do
            [ -w "/sys/class/net/$ifname/brport/$f" ] && \
                echo 0 > "/sys/class/net/$ifname/brport/$f" 2>/dev/null || true
        done
    done < /etc/wavetail/bss.runtime
    if [ "$have" != "1" ]; then
        # No local-breakout BSS: restore normal BUM flooding on br-lan
        # without touching unrelated bridge-port settings.
        for p in /sys/class/net/br-lan/brif/*; do
            [ -e "$p" ] || continue
            for f in unicast_flood broadcast_flood multicast_flood; do
                [ -w "$p/$f" ] && echo 1 > "$p/$f" 2>/dev/null || true
            done
        done
        return 0
    fi
    for p in /sys/class/net/br-lan/brif/*; do
        [ -e "$p" ] || continue
        name=$(basename "$p")
        is_local=0
        while read -r ifname vid mode sec splitmac; do
            { [ "$mode" = "local-breakout" ] || [ "$mode" = "local_breakout" ]; } && [ "$ifname" = "$name" ] && is_local=1
        done < /etc/wavetail/bss.runtime
        [ "$is_local" = "1" ] && continue
        [ -w "$p/learning" ] && echo 1 > "$p/learning" 2>/dev/null || true
        [ -w "$p/hairpin_mode" ] && echo 0 > "$p/hairpin_mode" 2>/dev/null || true
        for f in proxyarp proxyarp_wifi neigh_suppress; do
            [ -w "$p/$f" ] && echo 0 > "$p/$f" 2>/dev/null || true
        done
        # With local breakout active the uplink keeps unknown-unicast flooding,
        # while broadcast/multicast from wireless clients is dropped unless
        # explicitly relayed by lb_proxy_agent (DHCPv4/v6, mDNS, ARP/ND) so
        # circuit/interface IDs and the mDNS whitelist apply. Locally-originated
        # AP traffic still floods because Linux br_flood ignores per-port BUM
        # flags for skb->dev==br.
        for f in unicast_flood broadcast_flood multicast_flood; do
            [ -w "$p/$f" ] || continue
            if [ "$f" = "unicast_flood" ]; then
                echo 1 > "$p/$f" 2>/dev/null || true
            else
                echo 0 > "$p/$f" 2>/dev/null || true
            fi
        done
    done
}

disable_tunnel_learning() {
    # Controller ProxyARP/ProxyND replies preserve the wireless client's real
    # MAC. If the tunnel bridge port learns that source MAC, it overwrites the
    # client's real wifi-port FDB entry and all subsequent downlink unicast is
    # sent back into the tunnel (dropped by the bridge). Keep learning off on
    # tunnel ports; wireless clients are learned on their wifi/BSS ports.
    for d in /sys/class/net/l2tun* /sys/class/net/vxlan* /sys/class/net/gre*; do
        [ -w "$d/brport/learning" ] && echo 0 > "$d/brport/learning" 2>/dev/null || true
    done
}

enable_wifi_bridge_hairpin() {
    # Multiple clients on one BSS share a single wireless bridge port. Plain
    # tunnel modes (vxlan/gre-decrypted) bridge that port directly in br100;
    # intra-BSS client-to-client traffic must hairpin back out the same port.
    for w in /sys/class/net/w[0-9]v* /sys/class/net/w[0-9]d* /sys/class/net/phy[0-9]*-ap; do
        [ -e "$w" ] || continue
        name=$(basename "$w")
        [ -e "/sys/class/net/br100/brif/$name" ] || continue
        [ -w "$w/brport/hairpin_mode" ] && echo 1 > "$w/brport/hairpin_mode" 2>/dev/null || true
    done
}

disable_unknown_unicast_flood() {
    # No generic BUM flooding toward wireless ports on br100: broadcast,
    # unknown unicast, and multicast must be explicitly proxied/relayed.
    # Tunnel ports keep flood enabled so a client's broadcast/multicast is
    # delivered to its controller owner once; local-breakout ports on br-lan
    # are intentionally left untouched.
    for w in /sys/class/net/w[0-9]v* /sys/class/net/w[0-9]d* /sys/class/net/phy[0-9]*-ap /sys/class/net/wavetail0; do
        [ -e "$w" ] || continue
        name=$(basename "$w")
        [ -e "/sys/class/net/br100/brif/$name" ] || continue
        for f in unicast_flood broadcast_flood multicast_flood; do
            [ -w "$w/brport/$f" ] && echo 0 > "$w/brport/$f" 2>/dev/null || true
        done
    done
    enable_wifi_bridge_hairpin
}

set_rps_cpu1() {
    # Preserve the 2-core mt76 CPU1 steering; on >2-core APs spread the
    # upper-stack/ESP work over all online CPUs instead of pinning CPU1.
    if [ "$(online_cpu_count)" -gt 2 ]; then
        set_rps_all "$1"
        return 0
    fi
    [ -w "/sys/class/net/$1/queues/rx-0/rps_cpus" ] && \
        echo 2 > "/sys/class/net/$1/queues/rx-0/rps_cpus" 2>/dev/null || true
}

online_cpu_mask() {
    local online part start end cpu mask=0
    online=$(cat /sys/devices/system/cpu/online 2>/dev/null) || return 0
    for part in $(echo "$online" | tr ',' ' '); do
        case "$part" in
            *-*) start=${part%-*}; end=${part#*-} ;;
            *) start=$part; end=$part ;;
        esac
        case "$start$end" in ''|*[!0-9]*) continue ;; esac
        cpu=$start
        while [ "$cpu" -le "$end" ]; do
            mask=$((mask | (1 << cpu)))
            cpu=$((cpu + 1))
        done
    done
    printf '%x\n' "$mask"
}

online_cpu_count() {
    local online part start end count=0
    online=$(cat /sys/devices/system/cpu/online 2>/dev/null) || return 0
    for part in $(echo "$online" | tr ',' ' '); do
        case "$part" in
            *-*) start=${part%-*}; end=${part#*-} ;;
            *) start=$part; end=$part ;;
        esac
        case "$start$end" in ''|*[!0-9]*) continue ;; esac
        count=$((count + end - start + 1))
    done
    echo "$count"
}

# Spread a device's RX processing across all online CPUs. A single outer
# tunnel flow (for example one GRE 4-tuple) lands on one NIC RX queue; RPS
# hashes the decapsulated inner flows so the bridge/Wi-Fi TX work does not
# stay pinned to one CPU. Only engage on >2-CPU APs: 2-core mt76 boards
# already pin mt76 NAPI/TX to CPU0 and steer the upper stack to CPU1.
set_rps_all() {
    local dev="$1" mask q
    [ -n "$dev" ] || return 0
    [ -d "/sys/class/net/$dev/queues" ] || return 0
    [ "$(online_cpu_count)" -gt 2 ] || return 0
    mask=$(online_cpu_mask)
    [ -n "$mask" ] || return 0
    for q in /sys/class/net/"$dev"/queues/rx-*/rps_cpus; do
        [ -w "$q" ] && echo "$mask" > "$q" 2>/dev/null || true
    done
}

# Spread the ath12k PCIe data-path MSI vectors over the online CPUs. Each
# vector backs an independent NAPI group; leaving all of them on CPU0 pins
# WLAN RX/NAPI and any synchronous crypto in that context to one core.
spread_wlan_irqs() {
    local online part start end cpu cpus count idx irq name group cpu_idx target
    [ "$(online_cpu_count)" -gt 2 ] || return 0
    online=$(cat /sys/devices/system/cpu/online 2>/dev/null) || return 0
    cpus=""
    for part in $(echo "$online" | tr ',' ' '); do
        case "$part" in
            *-*) start=${part%-*}; end=${part#*-} ;;
            *) start=$part; end=$part ;;
        esac
        case "$start$end" in ''|*[!0-9]*) continue ;; esac
        cpu=$start
        while [ "$cpu" -le "$end" ]; do
            cpus="$cpus $cpu"
            cpu=$((cpu + 1))
        done
    done
    set -- $cpus
    count=$#
    [ "$count" -gt 2 ] || return 0
    idx=0
    for irq in $(awk '/pci[0-9]+_wlan_dp_/ {gsub(":", "", $1); print $1}' /proc/interrupts 2>/dev/null); do
        name=$(awk -v n="$irq:" '$1 == n {print $NF}' /proc/interrupts 2>/dev/null)
        group=${name##*_}
        case "$group" in ''|*[!0-9]*) group=$idx ;; esac
        cpu_idx=$(( (group + group / count) % count ))
        eval target=\${$((cpu_idx + 1))}
        [ -w "/proc/irq/$irq/smp_affinity_list" ] && \
            echo "$target" > "/proc/irq/$irq/smp_affinity_list" 2>/dev/null || true
        idx=$((idx + 1))
    done
}

restore_brlan_mtu() {
    WANT=$(uci -q get 'network.@device[0].mtu' 2>/dev/null)
    case "$WANT" in ''|*[!0-9]*) return 0 ;; esac
    [ "$WANT" -ge 1500 ] && [ "$WANT" -le 9000 ] || return 0
    [ -r /sys/class/net/br-lan/mtu ] || return 0
    [ "$(cat /sys/class/net/br-lan/mtu 2>/dev/null)" = "$WANT" ] || \
        ip link set br-lan mtu "$WANT" 2>/dev/null || true
}

# l2tun fast path: load the out-of-tree module if it was pushed but is not
# yet loaded (e.g. after an AP reboot). Rule 9: patched modules stay out of
# /lib/modules until release, so they cannot autoload — tunnel-setup is the
# reconcile point that wants them, so it loads them explicitly. Failure is
# non-fatal: the caller falls back to the stock gretap/vxlan path.
raw_chunk_size() {
    local mtu="${2:-}" base prot chunk dev v6mtu
    [ -n "$mtu" ] || mtu=$(cat /sys/class/net/eth0/mtu 2>/dev/null) || mtu=2030
    case "$mtu" in ''|*[!0-9]*) mtu=2030 ;; esac
    case "${1:-}" in
        *:*)
            # IPv6 (40) + tunnel encap-limit DSTOPT option (8) + GRE key (8)
            # + inner Ethernet (14) + chunk header (10) = 80 bytes.
            base=80
            # IPv6 router advertisements can clamp the effective MTU below
            # the Ethernet device MTU; chunks must fit the IPv6 MTU too.
            dev=$(ip -6 -o addr show 2>/dev/null | awk -v ip="$1" 'index($4, ip "/") == 1 {print $2; exit}')
            if [ -n "$dev" ]; then
                v6mtu=$(cat "/proc/sys/net/ipv6/conf/$dev/mtu" 2>/dev/null)
                case "$v6mtu" in
                    ''|*[!0-9]*) ;;
                    *) [ "$v6mtu" -lt "$mtu" ] && mtu="$v6mtu" ;;
                esac
            fi
            ;;
        *) base=52 ;;
    esac
    prot=0
    case "${PROTECTION:-none}" in
        ipsec) prot=40 ;;
        wireguard) prot=80 ;;
    esac
    chunk=$((mtu - base - prot))
    [ "$chunk" -gt 1900 ] && chunk=1900
    [ "$chunk" -lt 256 ] && chunk=256
    echo "$chunk"
}

set_mt76_frag_size() {
    local chunk p
    p=$(mt76_param /sys/module/mt76/parameters/wavetail_frag_size)
    if [ ! -w "$p" ]; then
        echo "tunnel-setup: WARNING: wavetail frag_size param unavailable; raw chunks stay at the module default" >&2
        return 0
    fi
    chunk=$(raw_chunk_size "$1") || return 0
    echo "$chunk" > "$p" 2>/dev/null || \
        echo "tunnel-setup: WARNING: failed to set wavetail frag_size=$chunk" >&2
}

l2tun_available() {
    [ -d /sys/module/l2tun ] || grep -q '^l2tun ' /proc/modules 2>/dev/null
}

neigh_mac() {
    ip neigh show "$1" 2>/dev/null | \
        awk '{for (i = 1; i <= NF; i++) if ($i == "lladdr") { print $(i+1); exit }}'
}

# Configure a lean L2 fast-path tunnel netdev.  peer0 is the active
# controller; peer1 is configured as standby (set active=1 for L2-hash
# active/active dual-tunnel operation).
l2tun_peer_value() {
    local line="$1" key="$2" tok
    for tok in $line; do
        case "$tok" in
            "$key="*) printf '%s\n' "${tok#"$key"=}"; return 0 ;;
        esac
    done
    return 1
}

l2tun_peer_matches() {
    local path="$1" expected="$2" old exp_mode old_mode exp_dst old_dst
    [ -r "$path" ] || return 1
    old=$(cat "$path" 2>/dev/null) || return 1
    # sysfs shows the live peer as "active=.. mode=.. ipver=.. key=.. vni=.. dstip=..",
    # while the input line also carries srcmac/dstmac/srcip. Compare the
    # canonical fields so an unchanged peer (and its live BFD active bit) is
    # never rewritten on periodic tunnel reassert.
    exp_mode=$(l2tun_peer_value "$expected" mode) || return 1
    exp_dst=$(l2tun_peer_value "$expected" dstip) || return 1
    old_mode=$(l2tun_peer_value "$old" mode) || return 1
    old_dst=$(l2tun_peer_value "$old" dstip) || return 1
    [ "$old_mode" = "$exp_mode" ] || return 1
    [ "$old_dst" = "$exp_dst" ] || return 1
    case "$exp_mode" in
        vxlan)
            [ "$(l2tun_peer_value "$old" vni)" = "$(l2tun_peer_value "$expected" vni)" ]
            ;;
        gre)
            [ "$(l2tun_peer_value "$old" key)" = "$(l2tun_peer_value "$expected" key)" ]
            ;;
        *)
            return 1
            ;;
    esac
}

l2tun_dev() {
    local dev="$1" mode="$2" key="$3" vni="$4" ctl1="$5" ctl2="$6"
    local srcmac mac1 mac2 line
    ip link show "$dev" >/dev/null 2>&1 || ip link add "$dev" type l2tun || return 1
    if [ "$PROTECTION" != none ]; then
        # Older modules transmit straight to Ethernet. Never enable that
        # path or a stock tunnel while encryption is requested.
        [ -w "/sys/class/net/$dev/protection" ] || return 1
        if [ "$(cat "/sys/class/net/$dev/protection")" != "$PROTECTION" ]; then
            ip link set "$dev" down || return 1
            echo "$PROTECTION" > "/sys/class/net/$dev/protection" || return 1
        fi
        [ "$(cat "/sys/class/net/$dev/protection")" = "$PROTECTION" ] || return 1
        echo eth0 > "/sys/class/net/$dev/lower" || return 1
        local slot=0 ctl src peer active
        for ctl in "$ctl1" "$ctl2"; do
            [ -n "$ctl" ] || continue
            src=$(detect_underlay_ip "$ctl")
            [ -n "$src" ] || return 1
            peer="/sys/class/net/$dev/peer$slot"
            active=$((1 - slot))
            if grep -Fq "dstip=$ctl" "$peer"; then
                active=$(sed -n 's/^active=\([01]\) .*/\1/p' "$peer")
            fi
            echo "mode=$mode active=$active srcip=$src dstip=$ctl key=$key vni=$vni" > "$peer" || return 1
            slot=$((slot+1))
        done
        ip link set "$dev" up
        return $?
    fi
    echo eth0 > "/sys/class/net/$dev/lower" 2>/dev/null || return 1
    srcmac=$(cat /sys/class/net/eth0/address)
    mac1=$(neigh_mac "$ctl1")
    if [ -z "$mac1" ]; then
        ping -c 1 -W 1 "$ctl1" >/dev/null 2>&1 || true
        mac1=$(neigh_mac "$ctl1")
    fi
    [ -n "$mac1" ] || return 1
    local p0_new p1_new old0 old1
    if [ "$mode" = "vxlan" ]; then
        p0_new="mode=vxlan active=1 srcmac=$srcmac dstmac=$mac1 srcip=$UNDERLAY_IP dstip=$ctl1 vni=$vni"
    else
        p0_new="mode=gre active=1 srcmac=$srcmac dstmac=$mac1 srcip=$UNDERLAY_IP dstip=$ctl1 key=$key"
    fi
    p1_new=""
    if [ -n "$ctl2" ]; then
        mac2=$(neigh_mac "$ctl2")
        if [ -z "$mac2" ]; then
            ping -c 1 -W 1 "$ctl2" >/dev/null 2>&1 || true
            mac2=$(neigh_mac "$ctl2")
        fi
        if [ -n "$mac2" ]; then
            if [ "$mode" = "vxlan" ]; then
                p1_new="mode=vxlan active=0 srcmac=$srcmac dstmac=$mac2 srcip=$UNDERLAY_IP dstip=$ctl2 vni=$vni"
            else
                p1_new="mode=gre active=0 srcmac=$srcmac dstmac=$mac2 srcip=$UNDERLAY_IP dstip=$ctl2 key=$key"
            fi
        fi
    fi
    old0=$(cat "/sys/class/net/$dev/peer0" 2>/dev/null || true)
    old1=$(cat "/sys/class/net/$dev/peer1" 2>/dev/null || true)
    # Rolling peer-slot update (make-before-break within the two-peer limit):
    # configure the standby slot first, then the primary slot, preserving
    # live BFD active flags when the peer configuration is unchanged.
    if [ -n "$p1_new" ] && ! l2tun_peer_matches "/sys/class/net/$dev/peer1" "$p1_new"; then
        echo "$p1_new" > "/sys/class/net/$dev/peer1" 2>/dev/null || true
    fi
    if ! l2tun_peer_matches "/sys/class/net/$dev/peer0" "$p0_new"; then
        echo "$p0_new" > "/sys/class/net/$dev/peer0" || return 1
    fi
    : "$old0" "$old1"
    ip link set "$dev" up
    return 0
}

# Agent supplies validated peer records over a private descriptor.
# Both directory roots are overridable so tests can run hermetically.
install_ipsec_certs() {
    local pki_dir="${WAVETAIL_PKI_DIR:-/etc/wavetail/pki}"
    local swanctl_dir="${WAVETAIL_SWANCTL_DIR:-/etc/swanctl}"
    # The swanctl credentials are *copies* of the agent PKI (not symlinks —
    # AppArmor confines /usr/sbin/swanctl to /etc/swanctl/** and denies
    # resolving links into /etc/wavetail/**). Content-compared, so a renewed
    # certificate is re-copied on the next apply. All three files exist on
    # an enrolled AP (agent mTLS).
    [ -r "$pki_dir/ap.crt" ] || return 1
    [ -r "$pki_dir/ap.key" ] || return 1
    [ -r "$pki_dir/ca.crt" ] || return 1
    mkdir -p "$swanctl_dir/x509" "$swanctl_dir/private" "$swanctl_dir/x509ca" || return 1
    local pair src dst
    for pair in "ap.crt:x509/ap.crt" "ap.key:private/ap.key" "ca.crt:x509ca/ca.crt"; do
        src="$pki_dir/${pair%%:*}"
        dst="$swanctl_dir/${pair#*:}"
        cmp -s "$src" "$dst" 2>/dev/null && continue
        cat "$src" > "$dst" || return 1
        chmod 600 "$dst" || return 1
    done
}

ipsec_config() {
    local ctl secret src apts ctlts i=0 req
    # IKE authenticates both sides with certificates against the CA in
    # x509ca; the controller pins the AP identity (its cert SAN), while the
    # AP pins the controller cert CN supplied in the second peer field.
    install_ipsec_certs || return 1
    echo "connections {"
    while read -r ctl secret; do
        src=$(detect_underlay_ip "$ctl")
        [ -n "$src" ] || return 1
        # strongSwan swanctl traffic selectors are CIDR[proto/port]: IPv6
        # addresses stay bare because brackets delimit the protocol selector.
        case "$src" in *:*) apts="$src/128" ;; *) apts="$src/32" ;; esac
        case "$ctl" in *:*) ctlts="$ctl/128" ;; *) ctlts="$ctl/32" ;; esac
        # These reqids identify the two permitted SAs for this l2tun slot.
        req=$((18000 + 2 * i))
        cat <<CONF
  ctl-$i {
    version = 2
    local_addrs = $src
    remote_addrs = $ctl
    proposals = aes128gcm16-prfsha256-modp2048
    mobike = no
    keyingtries = 0
    dpd_delay = 20s
    local {
      auth = pubkey
      certs = ap.crt
    }
    remote {
      auth = pubkey
      id = CN=$secret
    }
    children {
      gre-$i {
        local_ts = $apts[47]
        remote_ts = $ctlts[47]
        reqid = $req
        mode = transport
        esp_proposals = aes128gcm16
        start_action = start
        dpd_action = restart
        close_action = start
      }
      vxlan-$i {
        local_ts = $apts[udp/4789]
        remote_ts = $ctlts[udp]
        reqid = $((req+1))
        mode = transport
        esp_proposals = aes128gcm16
        start_action = start
        dpd_action = restart
        close_action = start
      }
    }
  }
CONF
        i=$((i+1))
    done
    [ "$i" -gt 0 ] || return 1
    echo "}"
}

wg_key=/etc/wireguard/wavetail.key
ipsec_file=/etc/swanctl/conf.d/wavetail.conf
case "$1" in
    wg-pubkey)
        umask 077
        mkdir -p /etc/wireguard || exit 1
        if [ ! -f "$wg_key" ]; then
            wg genkey > "$wg_key.tmp" && mv "$wg_key.tmp" "$wg_key" || exit 1
        fi
        exec wg pubkey < "$wg_key"
        ;;
    wireguard-config)
        umask 077
        tmp=$(mktemp /var/run/wavetail-wg.XXXXXX) || exit 1
        trap 'rm -f "$tmp"' EXIT
        {
            echo '[Interface]'
            printf 'PrivateKey = '
            cat "$wg_key" || exit 1
            echo 'ListenPort = 51820'
            while read -r ctl key; do
                case "$ctl" in
                    *:*) endpoint="[$ctl]:51820"; bits=128 ;;
                    *) endpoint="$ctl:51820"; bits=32 ;;
                esac
                echo '[Peer]'
                echo "PublicKey = $key"
                echo "AllowedIPs = $ctl/$bits"
                echo "Endpoint = $endpoint"
                echo 'PersistentKeepalive = 25'
            done
        } > "$tmp" || exit 1
        # l2tun consumes only authenticated GRE/VXLAN at PRE_ROUTING.
        # A WG peer must not be able to access local services or forward IP.
        nft -f - <<'NFT' || exit 1
add table inet wavetail_transport
delete table inet wavetail_transport
add table inet wavetail_transport
add chain inet wavetail_transport input { type filter hook input priority -5; }
add chain inet wavetail_transport forward { type filter hook forward priority -5; }
add rule inet wavetail_transport input iifname "wavetail-wg" counter drop
add rule inet wavetail_transport forward iifname "wavetail-wg" counter drop
NFT
        ip link show wavetail-wg >/dev/null 2>&1 || ip link add wavetail-wg type wireguard || exit 1
        wg syncconf wavetail-wg "$tmp" || exit 1
        mtu=$(cat /sys/class/net/eth0/mtu) || exit 1
        overhead=60
        while read -r key value; do
            [ "$key" = "AllowedIPs" ] || continue
            case "$value" in *:*) overhead=80 ;; esac
        done < "$tmp"
        ip link set wavetail-wg mtu "$((mtu - overhead))" up || exit 1
        exit 0
        ;;
    ipsec-config)
        umask 077
        mkdir -p /etc/swanctl/conf.d /var/ipsec /var/swanctl || exit 1
        tmp=$(mktemp /var/run/wavetail-ipsec.XXXXXX) || exit 1
        trap 'rm -f "$tmp"' EXIT
        ipsec_config > "$tmp" || exit 1
        exec </dev/null
        if ! cmp -s "$tmp" "$ipsec_file"; then
            install_tmp=$(mktemp /etc/swanctl/conf.d/.wavetail.XXXXXX) || exit 1
            cat "$tmp" > "$install_tmp" && mv "$install_tmp" "$ipsec_file" || { rm -f "$install_tmp"; exit 1; }
            /etc/init.d/swanctl restart || exit 1
        elif ! swanctl --stats >/dev/null 2>&1; then
            /etc/init.d/swanctl start || exit 1
        elif swanctl --list-conns 2>/dev/null | grep -q '^ctl-0:'; then
            exit 0
        fi
        tries=0
        until swanctl --stats >/dev/null 2>&1; do
            [ "$tries" -lt 5 ] || exit 1
            tries=$((tries+1))
            sleep 1
        done
        swanctl --load-all --noprompt >/dev/null 2>&1 || exit 1
        exit 0
        ;;
    transport-off)
        if [ -f "$ipsec_file" ]; then
            mkdir -p /var/ipsec /var/swanctl || exit 1
            /etc/init.d/swanctl stop || exit 1
            rm -f "$ipsec_file" || exit 1
        fi
        if [ -d /sys/class/net/wavetail-wg ]; then
            ip link del wavetail-wg || exit 1
        fi
        if nft list table inet wavetail_transport >/dev/null 2>&1; then
            nft delete table inet wavetail_transport || exit 1
        fi
        exit 0
        ;;
esac

MYIP=$(detect_ip)
[ -n "$MYIP" ] || [ "$1" = teardown ] || { echo "tunnel-setup: cannot detect IP" >&2; exit 1; }

case "$1" in
    teardown)
        p=$(mt76_param /sys/module/mt7915e/parameters/wavetail_tunnel_iface)
        [ -w "$p" ] && \
            echo none > "$p" 2>/dev/null || true
        p=$(mt76_param /sys/module/mt76/parameters/wavetail_uplink_iface)
        [ -w "$p" ] && \
            echo none > "$p" 2>/dev/null || true
        p=$(mt76_param /sys/module/mt76/parameters/wavetail_frag_size)
        [ -w "$p" ] && \
            echo 1900 > "$p" 2>/dev/null || true
        failed=0
        for d in /sys/class/net/vxlan* /sys/class/net/gre[0-9]* /sys/class/net/l2tun*; do
            [ -e "$d" ] || continue
            [ "${d##*/}" = gre0 ] && continue
            ip link set "${d##*/}" down 2>/dev/null || true
            ip link del "${d##*/}" 2>/dev/null || failed=1
        done
        [ "$failed" = 0 ] || exit 1
        ;;
    multi)
        CTL1="${2:-}"; CTL2="${3:-}"
        PROTECTION="${4:-none}"
        case "$PROTECTION" in none|ipsec|wireguard) ;; *) exit 1 ;; esac
        [ -n "$CTL1" ] || { echo "tunnel-setup: multi requires controller IP" >&2; exit 1; }
        UNDERLAY_IP=$(detect_underlay_ip "$CTL1")
        [ -n "$UNDERLAY_IP" ] || UNDERLAY_IP="$MYIP"
        [ -r /etc/wavetail/vlans.runtime ] || { echo "tunnel-setup: no vlans.runtime" >&2; exit 1; }
        [ -r /etc/wavetail/bss.runtime ] || { echo "tunnel-setup: no bss.runtime" >&2; exit 1; }
        # VLAN-aware bridge. Local breakout stays on untagged br-lan.
        ip link show br100 >/dev/null 2>&1 || ip link add br100 type bridge
        ip link set br100 up
        # Split-MAC raw 802.11 frames (header+CCMP+A-MSDU) exceed 1500B.
        ip link set br100 mtu 9000 2>/dev/null || true
        ip link set dev br100 type bridge vlan_filtering 1 2>/dev/null || true
        ip -4 addr flush dev br100 2>/dev/null || true
        bridge vlan del dev br100 vid 1 self 2>/dev/null || true
        # Underlay MTU sync (clamp eth0 to driver maxmtu)
        if [ -r /sys/class/net/br-lan/mtu ] && [ -r /sys/class/net/eth0/mtu ]; then
            BRMTU=$(cat /sys/class/net/br-lan/mtu)
            MAXMTU=$(ip -d link show eth0 2>/dev/null | sed -n 's/.*maxmtu \([0-9][0-9]*\).*/\1/p')
            TARGET=$BRMTU
            [ -n "$MAXMTU" ] && [ "$TARGET" -gt "$MAXMTU" ] && TARGET=$MAXMTU
            [ "$TARGET" = "$(cat /sys/class/net/eth0/mtu)" ] || ip link set eth0 mtu "$TARGET" 2>/dev/null
        fi
        set_rps_all eth0
        spread_wlan_irqs

        # l2tun decapsulates GRE/VXLAN itself and injects raw 802.11 frames
        # straight into the driver's capture netdev.  Never insmod it here:
        # patched/out-of-tree modules live under /etc/wavetail/kmods and are
        # loaded only by an explicit live kmod swap (rule 9).  If already
        # loaded, use it; otherwise fall back to the stock tunnel path.
        L2TUN=0
        if l2tun_available; then
            L2TUN=1
            for d in /sys/class/net/l2tun*; do
                [ -e "$d" ] || continue
                [ "$(cat "$d/decap" 2>/dev/null)" = "none" ] || \
                    echo none > "$d/decap" 2>/dev/null || true
            done
            p=$(mt76_param /sys/module/mt7915e/parameters/wavetail_tunnel_iface)
            [ -w "$p" ] && \
                echo none > "$p" 2>/dev/null || true
            for d in /sys/class/net/vxlan* /sys/class/net/gre[0-9]*; do
                [ -e "$d" ] || continue
                name=$(basename "$d")
                [ "$name" = "gre0" ] && continue
                ip link del "$name" 2>/dev/null || [ "$PROTECTION" = none ] || exit 1
            done
        fi

        # Per-VLAN tunnel devices.
        while read -r vid mode vni tagged; do
            [ -n "$vid" ] || continue
            case "$mode" in
                vxlan)
                    dev="vxlan${vid}"
                    if [ "$L2TUN" = "1" ] && l2tun_dev "l2tun${vid}" vxlan 0 "$vni" "$CTL1" "$CTL2"; then
                        echo none > "/sys/class/net/l2tun${vid}/inject" 2>/dev/null || true
                        echo none > "/sys/class/net/l2tun${vid}/decap" 2>/dev/null || true
                        ip link set "l2tun${vid}" mtu 1500 2>/dev/null || true
                        ip link set "l2tun${vid}" master br100 2>/dev/null || true
                        ip link set "l2tun${vid}" up
                        set_rps_all "l2tun${vid}"
                        bridge_port_vlan "l2tun${vid}" "$vid"
                    else
                        [ "$PROTECTION" = none ] || exit 1
                        ip link show "$dev" >/dev/null 2>&1 || \
                            ip link add "$dev" mtu 1500 type vxlan id "$vni" local "$UNDERLAY_IP" dstport 4789 nolearning
                        ip link set "$dev" up
                        set_rps_all "$dev"
                        ip link set "$dev" master br100 2>/dev/null || true
                        bridge_port_vlan "$dev" "$vid"
                        bridge fdb show dev "$dev" 2>/dev/null | grep -q "dst $CTL1" || \
                            bridge fdb append 00:00:00:00:00:00 dst "$CTL1" dev "$dev" self permanent 2>/dev/null || true
                    fi
                    bridge vlan add dev br100 vid "$vid" self 2>/dev/null || true
                    ;;
                gre-decrypted|gre-plain)
                    dev="gre${vid}"
                    if [ "$L2TUN" = "1" ] && l2tun_dev "l2tun${vid}" gre "$vid" 0 "$CTL1" "$CTL2"; then
                        echo none > "/sys/class/net/l2tun${vid}/inject" 2>/dev/null || true
                        echo none > "/sys/class/net/l2tun${vid}/decap" 2>/dev/null || true
                        ip link set "l2tun${vid}" mtu 1500 2>/dev/null || true
                        ip link set "l2tun${vid}" master br100 2>/dev/null || true
                        ip link set "l2tun${vid}" up
                        set_rps_all "l2tun${vid}"
                        bridge_port_vlan "l2tun${vid}" "$vid"
                    else
                        [ "$PROTECTION" = none ] || exit 1
                        ip link show "$dev" >/dev/null 2>&1 || \
                            ip link add "$dev" type gretap local "$UNDERLAY_IP" remote "$CTL1" ikey "$vid" okey "$vid"
                        ip link set "$dev" mtu 1500 2>/dev/null || true
                        ip link set "$dev" up
                        set_rps_all "$dev"
                        ip link set "$dev" master br100 2>/dev/null || true
                        bridge_port_vlan "$dev" "$vid"
                    fi
                    bridge vlan add dev br100 vid "$vid" self 2>/dev/null || true
                    ;;
                gre-raw-crypted|gre)
                    dev="gre${vid}"
                    if [ "$L2TUN" = "1" ] && l2tun_dev "l2tun${vid}" gre "$vid" 0 "$CTL1" "$CTL2"; then
                        echo none > "/sys/class/net/l2tun${vid}/decap" 2>/dev/null || true
                        ip link set "l2tun${vid}" mtu 9000 2>/dev/null || true
                        ip link set "l2tun${vid}" nomaster 2>/dev/null || true
                        ip link set "l2tun${vid}" up
                        p=$(mt76_param /sys/module/mt7915e/parameters/wavetail_tunnel_iface)
                        [ -w "$p" ] && \
                            echo none > "$p" 2>/dev/null || true
                        p=$(mt76_param /sys/module/mt76/parameters/wavetail_uplink_iface)
                        [ -w "$p" ] && \
                            echo "l2tun${vid}" > "$p" 2>/dev/null || true
                        set_mt76_frag_size "$UNDERLAY_IP"
                    else
                        [ "$PROTECTION" = none ] || exit 1
                        ip link show "$dev" >/dev/null 2>&1 || \
                            ip link add "$dev" type gretap local "$UNDERLAY_IP" remote "$CTL1" ikey "$vid" okey "$vid"
                        ip link set "$dev" mtu 9000 2>/dev/null || true
                        ip link set "$dev" up
                        p=$(mt76_param /sys/module/mt7915e/parameters/wavetail_tunnel_iface)
                        if [ -w "$p" ]; then
                            ip link set "$dev" nomaster 2>/dev/null || true
                            [ -w "$p" ] && echo "$dev" > "$p" 2>/dev/null || true
                        else
                            ip link set "$dev" master br100 2>/dev/null || true
                            bridge_port_vlan "$dev" "$vid"
                        fi
                        p=$(mt76_param /sys/module/mt76/parameters/wavetail_uplink_iface)
                        [ -w "$p" ] && \
                            echo "$dev" > "$p" 2>/dev/null || true
                        set_mt76_frag_size "$UNDERLAY_IP"
                    fi
                    bridge vlan add dev br100 vid "$vid" self 2>/dev/null || true
                    dcap=$(data_dev)
                    if ip link show "$dcap" >/dev/null 2>&1; then
                        if [ "$L2TUN" = "1" ]; then
                            echo "$dcap" > "/sys/class/net/l2tun${vid}/inject" 2>/dev/null || true
                        fi
                        ip link set "$dcap" mtu 9000 2>/dev/null || true
                        ip link set "$dcap" master br100 2>/dev/null || true
                        ip link set "$dcap" up 2>/dev/null || true
                        bridge_port_vlan "$dcap" "$vid"
                        bridge vlan add dev br100 vid "$vid" self 2>/dev/null || true
                        set_rps_cpu1 "$dcap"
                        # Keep NAPI/TX threads schedulable on both cores:
                        # local-breakout/gre-decrypted modes need CPU1 for the upper
                        # stack path, not just split-MAC's capture-dev backlog.
                        for d in /proc/[0-9]*; do
                            c=$(cat "$d/comm" 2>/dev/null) || continue
                            case "$c" in
                                napi/phy*|mt76-tx*) taskset -p -c 0-1 "${d#/proc/}" >/dev/null 2>&1 || true ;;
                            esac
                        done
                    fi
                    ;;
                local-breakout|local_breakout)
                    ;;
            esac
        done < /etc/wavetail/vlans.runtime

        # Attach each BSS netdev to its VLAN/bridge (split-MAC BSS stays
        # unbridged; its raw frames are intercepted by mt7915).
        while read -r ifname vid mode sec splitmac; do
            [ -n "$ifname" ] || continue
            [ -e "/sys/class/net/$ifname" ] || continue
            if [ "$mode" = "local-breakout" ] || [ "$mode" = "local_breakout" ]; then
                ip link set "$ifname" master br-lan 2>/dev/null || true
                ip link set "$ifname" up
                set_rps_cpu1 "$ifname"
            elif [ "$mode" = "gre-raw-crypted" ] || [ "$mode" = "gre" ]; then
                ip link set "$ifname" up
            else
                ip link set "$ifname" master br100 2>/dev/null || true
                ip link set "$ifname" up
                bridge_port_vlan "$ifname" "$vid"
                bridge vlan add dev br100 vid "$vid" self 2>/dev/null || true
                set_rps_cpu1 "$ifname"
            fi
        done < /etc/wavetail/bss.runtime
        disable_unknown_unicast_flood
        disable_tunnel_learning
        configure_local_breakout_ports

        # Remove stale tunnel devices not in the current VLAN table.
        for d in /sys/class/net/vxlan* /sys/class/net/gre[0-9]* /sys/class/net/l2tun*; do
            [ -e "$d" ] || continue
            name=$(basename "$d")
            keep=0
            while read -r vid mode vni tagged; do
                case "$mode" in
                    vxlan) { [ "$name" = "vxlan${vid}" ] || [ "$name" = "l2tun${vid}" ]; } && keep=1 ;;
                    gre-raw-crypted|gre|gre-decrypted|gre-plain) { [ "$name" = "gre${vid}" ] || [ "$name" = "l2tun${vid}" ]; } && keep=1 ;;
                esac
            done < /etc/wavetail/vlans.runtime
            [ "$keep" = "1" ] || ip link del "$name" 2>/dev/null || true
        done
        ;;
    local-breakout|local_breakout)
        cleanup_extras local-breakout
        # Local breakout: client frames egress the AP's local LAN (VLAN 5).
        # The wifi ifaces belong to br-lan, not the tunnel bridge.
        ip link set "$(data_dev)" nomaster 2>/dev/null
        configure_local_breakout_ports
        disable_unknown_unicast_flood
        ;;
    vxlan|ipsec)
        cleanup_extras vxlan
        # $2=vni $3=ctl1 $4=ctl2
        VNI="${2:-100}"
        CTL1="${3:-}"; CTL2="${4:-}"
        UNDERLAY_IP=$(detect_underlay_ip "$CTL1")
        [ -n "$UNDERLAY_IP" ] || UNDERLAY_IP="$MYIP"
        ensure_bridge
        attach_wifi_bridge
        ip link set "$(data_dev)" nomaster 2>/dev/null

        if vxlan_matches "$VNI" "$CTL1" "$CTL2"; then
            : # already correct, no-op
        else
            # Preserve the MAC so ARP caches on the controllers stay valid
            OLD_MAC=$(get_mac vxlan100)
            [ -n "$OLD_MAC" ] || OLD_MAC=$(persistent_mac vxlan100)
            ip link del vxlan100 2>/dev/null
            create_vxlan "$VNI" "$UNDERLAY_IP" "$OLD_MAC"
        fi
        ensure_vxlan_fdb "$VNI" "$CTL1" "$CTL2"

        # ipsec mode additionally ensures swanctl is running
        if [ "$1" = "ipsec" ]; then
            /etc/init.d/swanctl start 2>/dev/null || true
        fi
        disable_unknown_unicast_flood
        disable_tunnel_learning
        ;;
    gre-raw-crypted|gre)
        cleanup_extras gre-raw-crypted
        CTL1="${2:-}"; CTL2="${3:-}"
        UNDERLAY_IP=$(detect_underlay_ip "$CTL1")
        [ -n "$UNDERLAY_IP" ] || UNDERLAY_IP="$MYIP"
        ensure_bridge
        # WED (Wireless Ethernet Dispatch) on mt7915/mt7981 interacts badly with
        # gretap bridges — causes kernel WARNINGs and eventually a watchdog
        # reboot. If WED is enabled, warn the operator.
        if [ -f /sys/module/mt7915e/parameters/wed_enable ] && \
           grep -q "^Y$" /sys/module/mt7915e/parameters/wed_enable 2>/dev/null; then
            echo "tunnel-setup: WARNING: WED is enabled; gre-raw-crypted mode on mt7915 requires wed_enable=N" >&2
        fi

        if gre_matches "$CTL1" "$CTL2"; then
            : # already correct
        else
            OLD_MAC_100=$(get_mac gre100)
            OLD_MAC_101=$(get_mac gre101)
            ip link del gre100 2>/dev/null
            ip link del gre101 2>/dev/null
            create_gre "$UNDERLAY_IP" "$CTL1" "gre100" "$OLD_MAC_100"
        fi
        # Split-MAC raw 802.11 frames are larger than plain 802.3 (CCMP
        # header + MIC + 802.11 header), so the tunnel/bridge MTU needs room.
        ip link set gre100 mtu 9000 2>/dev/null
        ip link set br100 mtu 9000 2>/dev/null
        # Wifi netdevs stay out of br100; the capture netdev + gre100 are the only ports.
        detach_wifi_bridge
        ensure_wavetail_bridge
        p=$(mt76_param /sys/module/mt7915e/parameters/wavetail_tunnel_iface)
        if [ -w "$p" ]; then
            ip link set gre100 nomaster 2>/dev/null || true
            echo gre100 > "$p" 2>/dev/null || true
        fi
        p=$(mt76_param /sys/module/mt76/parameters/wavetail_uplink_iface)
        [ -w "$p" ] && \
            echo gre100 > "$p" 2>/dev/null || true
        set_mt76_frag_size "$UNDERLAY_IP"
        # Remove vxlan if present (mode switch)
        ip link del vxlan100 2>/dev/null
        disable_unknown_unicast_flood
        disable_tunnel_learning
        ;;
    gre-decrypted|gre-plain)
        cleanup_extras gre-decrypted
        # Same datapath as vxlan (AP decrypts, plaintext in tunnel) but with
        # GRE encapsulation (~24 bytes overhead vs ~50 for VXLAN).
        CTL1="${2:-}"; CTL2="${3:-}"
        UNDERLAY_IP=$(detect_underlay_ip "$CTL1")
        [ -n "$UNDERLAY_IP" ] || UNDERLAY_IP="$MYIP"
        ensure_bridge
        attach_wifi_bridge
        ip link set "$(data_dev)" nomaster 2>/dev/null
        if gre_matches "$CTL1" "$CTL2"; then
            :
        else
            OLD_MAC_100=$(get_mac gre100)
            OLD_MAC_101=$(get_mac gre101)
            ip link del gre100 2>/dev/null
            ip link del gre101 2>/dev/null
            create_gre "$UNDERLAY_IP" "$CTL1" "gre100" "$OLD_MAC_100"
        fi
        ip link set gre100 mtu 1500 2>/dev/null
        ip link del vxlan100 2>/dev/null
        disable_unknown_unicast_flood
        disable_tunnel_learning
        ;;
    *)
        echo "usage: $0 {teardown|vxlan|ipsec|ipsec-config|gre-raw-crypted|gre-decrypted|local-breakout} ..." >&2
        exit 1
        ;;
esac
restore_brlan_mtu
echo "tunnel-setup: $1 done"

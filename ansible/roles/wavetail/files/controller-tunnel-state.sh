#!/bin/sh
# controller-tunnel-state.sh: controller-side state machine for tunnel modes.
# Reads the current tunnel_mode from the fleet and creates/destroys the
# controller's tunnel devices to match. Runs as a systemd timer or on boot.
#
# Modes and their controller-side requirements:
#   vxlan:     br100 bridge + vxlan100 (id 100, dstport 4789) + overlay IP
#   gre-decrypted:   gre-36 standalone (local <my-ip>, remote <ap-ip>) + overlay IP
#   gre-raw-crypted: same as gre-decrypted on the controller side
#   local-breakout:  nothing (the controller is not in the data path)
#
# The script is idempotent — it creates what's missing, removes what's stale.
# It derives the AP's IP from the fleet's mgmt_ip field.

MY_LAN_IP=$(ip -4 -o addr show eth0 | awk '{split($4,a,"/"); print a[1]; exit}')
FLEET=/etc/wavetail/fleet.toml

# Parse fleet.toml: get the AP's mgmt_ip and the default profile's tunnel_mode
# (for now: single AP group with one tunnel_mode — the per-profile case is
# future work). The tunnel_mode comes from the profiles referenced by the AP's
# groups. For simplicity: use the first profile's tunnel_mode.
AP_IP=$(grep 'mgmt_ip' "$FLEET" | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+')
TUNNEL_MODE=$(grep 'tunnel_mode' "$FLEET" | head -1 | grep -oE '"[a-z0-9_-]+"' | tr -d '"')
OVERLAY_PREFIX="${WAVETAIL_OVERLAY_PREFIX:-}"
if [ -z "$OVERLAY_PREFIX" ] && [ -r "$FLEET" ]; then
    SUBNET=$(grep -oE 'subnet "[0-9.]+/[0-9]+"' "$FLEET" | head -1 | sed -E 's/.*"([0-9.]+)\/.*/\1/')
    [ -n "$SUBNET" ] && OVERLAY_PREFIX="${SUBNET%.*}"
fi
if [ -z "$OVERLAY_PREFIX" ]; then
    echo "controller-tunnel-state: set WAVETAIL_OVERLAY_PREFIX or configure a vlan subnet" >&2
    exit 1
fi
MY_TUNNEL_IP="${OVERLAY_PREFIX}.${MY_LAN_IP##*.}"

echo "controller-tunnel-state: my_ip=$MY_LAN_IP ap_ip=$AP_IP mode=$TUNNEL_MODE tunnel_ip=$MY_TUNNEL_IP"

case "$TUNNEL_MODE" in
  vxlan)
    # Ensure: br100 bridge + vxlan100 + IP
    if ! ip link show br100 >/dev/null 2>&1; then
      ip link add br100 type bridge
      ip link set br100 up
    fi
    if ! ip link show vxlan100 >/dev/null 2>&1; then
      ip link add vxlan100 type vxlan id 100 local "$MY_LAN_IP" dstport 4789 nolearning
      ip link set vxlan100 master br100
      ip link set vxlan100 up
      bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst "$AP_IP" self permanent 2>/dev/null
    fi
    ip addr replace "$MY_TUNNEL_IP/24" dev br100 2>/dev/null
    # Remove stale gre device if present
    ip link del gre-36 2>/dev/null
    ;;
  gre-decrypted|gre-plain|gre-raw-crypted|gre)
    # Ensure: gre-36 standalone with tunnel IP + route to the client subnet
    if ! ip link show gre-36 >/dev/null 2>&1; then
      ip link add gre-36 type gretap local "$MY_LAN_IP" remote "$AP_IP"
      ip link set gre-36 up
    fi
    ip addr replace "$MY_TUNNEL_IP/24" dev gre-36 2>/dev/null
    # Remove stale vxlan/bridge if present
    ip link del vxlan100 2>/dev/null
    ip link del br100 2>/dev/null
    ;;
  local-breakout|local_breakout)
    # No tunnel needed — clean up
    ip link del vxlan100 2>/dev/null
    ip link del br100 2>/dev/null
    ip link del gre-36 2>/dev/null
    ;;
  *)
    echo "controller-tunnel-state: unknown mode $TUNNEL_MODE"
    ;;
esac

echo "controller-tunnel-state: done (mode=$TUNNEL_MODE)"

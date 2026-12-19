#!/bin/sh
# Push prebuilt kmod/userspace apks to an AP and install them (kmods feed
# HTTPS is unreliable from the AP network).
# Usage: ap/push-kmods.sh <ap-ip> [extra-apk...]
set -eu
ap="$1"; shift
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
for f in "$here/out/kmods/"*.apk "$@"; do
  [ -f "$f" ] || continue
  ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/tmp/opencode/known_hosts "root@$ap" "cat > /tmp/$(basename "$f")" < "$f"
done
ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/tmp/opencode/known_hosts "root@$ap" \
  'apk add --allow-untrusted /tmp/kmod-*.apk /tmp/ip-*.apk 2>&1 | tail -3'

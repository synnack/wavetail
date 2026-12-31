#!/bin/sh
# Build a standalone wavetail AP apk without the SDK kernel/kmod build.
# Usage: ap/build-package.sh <telemetry|agent|sta-sim> /path/to/openwrt-sdk
set -eu

pkg="${1:?usage: $0 <telemetry|agent|sta-sim> /path/to/openwrt-sdk}"
sdk="${2:?usage: $0 <telemetry|agent|sta-sim> /path/to/openwrt-sdk}"
root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
export STAGING_DIR="$sdk/staging_dir"
case "$pkg" in
  telemetry) name=wavetail-telemetry; conf=telemetry.conf; set -- "$root/ap/telemetry/src/node_exp.c"; libs="-lnl-3 -lnl-genl-3 -lubus -lubox -lssl -lcrypto"; inc="-isystem $sdk/staging_dir/target-aarch64_cortex-a53_musl/usr/include -isystem $sdk/staging_dir/target-aarch64_cortex-a53_musl/usr/include/libnl3" ;;
  agent) name=wavetail-agent; conf=agent.conf; set -- "$root/ap/agent/src/agent.c" "$root/ap/agent/src/agent_bus.c" "$root/ap/agent/src/lb_proxy_agent.c" "$root/ap/agent/src/lb_proxy_pkt.c" "$root/ap/agent/src/arp_snoop_pkt.c" "$root/ap/agent/src/bfd_pkt.c" "$root/ap/agent/src/probe_pkt.c" "$root/ap/agent/src/ops_probe.c" "$root/ap/agent/src/bearing_capture.c" "$root/ap/agent/src/sounding.c" "$root/ap/agent/src/agent_bus.pb.c" "$root/ap/agent/src/pb_common.c" "$root/ap/agent/src/pb_decode.c" "$root/ap/agent/src/pb_encode.c"; libs="-lubus -lubox -lblobmsg_json -lssl -lcrypto -ljson-c -lnl-tiny -lm"; inc="-I$root/ap/agent/src -isystem $sdk/staging_dir/target-aarch64_cortex-a53_musl/usr/include -isystem $sdk/staging_dir/target-aarch64_cortex-a53_musl/usr/include/libnl-tiny" ;;
  sta-sim) name=wavetail-sta-sim; conf=sta-sim.conf; set -- "$root/ap/sta-sim/src/sta_sim_main.c" "$root/ap/sta-sim/src/sta_sim_core.c"; libs="-lcrypto"; inc="-isystem $sdk/staging_dir/target-aarch64_cortex-a53_musl/usr/include" ;;
  *) echo "unknown package: $pkg" >&2; exit 2 ;;
esac

cc="$sdk/staging_dir/toolchain-aarch64_cortex-a53_gcc-14.3.0_musl/bin/aarch64-openwrt-linux-musl-gcc"
stage="$root/ap/out/$pkg-root"
out="$root/ap/out/$name-0.1.0-r1.apk"
rm -rf "$stage"
mkdir -p "$stage/usr/sbin" "$stage/etc/init.d" "$stage/etc/config" "$stage/etc/wavetail"
"$cc" -std=gnu17 -Wall -Wextra -Werror -pedantic -pedantic-errors -O3 $inc \
    -o "$stage/usr/sbin/$name" "$@" \
    -L"$sdk/staging_dir/target-aarch64_cortex-a53_musl/usr/lib" $libs
cp "$root/ap/$pkg/files/etc/init.d/$name" "$stage/etc/init.d/"
cp "$root/ap/$pkg/files/etc/config/$name" "$stage/etc/config/"
cp "$root/ap/$pkg/files/etc/wavetail/$conf" "$stage/etc/wavetail/"
# Pre-rename layout migration; shipped with the agent package (the primary
# entry point), whose init script runs it before the daemon starts.
if [ "$pkg" = agent ]; then
  cp "$root/ap/migrate-from-wifictl.sh" "$stage/usr/sbin/wavetail-migrate"
fi
if [ "$pkg" = agent ]; then
  cp "$root/ap/ap-info.sh" "$stage/usr/sbin/wavetail-ap-info"
  chmod 755 "$stage/usr/sbin/wavetail-ap-info"
fi
chmod 755 "$stage/usr/sbin/$name" "$stage/etc/init.d/$name"
[ "$pkg" = agent ] && chmod 755 "$stage/usr/sbin/wavetail-migrate"
chmod 644 "$stage/etc/wavetail/$conf" "$stage/etc/config/$name"
set -- "$sdk/staging_dir/host/bin/apk" mkpkg \
  --info "name:$name" --info "version:0.1.0-r1" \
  --info "arch:aarch64_cortex-a53" \
  --info "license:GPL-2.0-or-later" --info "origin:$name" \
  --files "$stage" --output "$out"
if [ "$pkg" = sta-sim ]; then
  # A root service and a PSK-bearing UCI file must not belong to the SDK user.
  find "$stage" -type d -exec chmod 755 {} +
  chmod 600 "$stage/etc/config/$name"
  STAGING_DIR_HOST="$sdk/staging_dir/host" "$sdk/staging_dir/host/bin/fakeroot" \
    "$@" --info 'description:wavetail standalone STA simulator' \
    --info 'depends:libopenssl3'
else
  "$@" --info "description:wavetail AP $pkg"
fi
echo "$out"

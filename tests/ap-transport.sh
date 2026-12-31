#!/bin/sh
# Exercise the deployed renderer without touching the host network.
set -eu
sh -n ap/tunnel-setup.sh
tmp=$(mktemp -d /tmp/opencode/wavetail-transport-test.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
sed -n '/^ipsec_config() {/,/^}/p' ap/tunnel-setup.sh > "$tmp/render"
sed -n '/^install_ipsec_certs() {/,/^}/p' ap/tunnel-setup.sh >> "$tmp/render"
sed -n '/^raw_chunk_size() {/,/^}/p' ap/tunnel-setup.sh >> "$tmp/render"
sed -n '/^l2tun_peer_value() {/,/^}/p' ap/tunnel-setup.sh >> "$tmp/render"
sed -n '/^l2tun_peer_matches() {/,/^}/p' ap/tunnel-setup.sh >> "$tmp/render"
. "$tmp/render"
# Live sysfs show output (with ipver/key/vni/dstip) must match the input
# peer spec so periodic reassert does not rewrite the peer and reset its
# BFD active bit.
printf '%s\n' 'active=0 mode=vxlan ipver=4 key=0 vni=10100 dstip=10.255.5.44' > "$tmp/peer"
l2tun_peer_matches "$tmp/peer" 'mode=vxlan active=1 srcmac=02:00:00:00:00:01 dstmac=02:00:00:00:00:02 srcip=10.255.5.43 dstip=10.255.5.44 vni=10100'
if l2tun_peer_matches "$tmp/peer" 'mode=vxlan active=1 srcmac=02:00:00:00:00:01 dstmac=02:00:00:00:00:02 srcip=10.255.5.43 dstip=10.255.5.45 vni=10100'; then exit 1; fi
printf '%s\n' 'active=1 mode=gre ipver=4 key=101 vni=0 dstip=10.255.5.44' > "$tmp/peer"
l2tun_peer_matches "$tmp/peer" 'mode=gre active=0 srcmac=02:00:00:00:00:01 dstmac=02:00:00:00:00:02 srcip=10.255.5.43 dstip=10.255.5.44 key=101'
if l2tun_peer_matches "$tmp/peer" 'mode=gre active=0 srcmac=02:00:00:00:00:01 dstmac=02:00:00:00:00:02 srcip=10.255.5.43 dstip=10.255.5.44 key=102'; then exit 1; fi
secrets=$tmp/secrets
PROTECTION=none
[ "$(raw_chunk_size 192.0.2.1 1492)" = 1440 ]
PROTECTION=ipsec
[ "$(raw_chunk_size 192.0.2.1 1492)" = 1400 ]
PROTECTION=wireguard
[ "$(raw_chunk_size 192.0.2.1 1492)" = 1360 ]
[ "$(raw_chunk_size 2001:db8::1 1492)" = 1332 ]
PROTECTION=none
# IPv6 RA may clamp the effective MTU (e.g. 1500) below the device MTU
# (2030); raw chunks must leave 80 bytes for IPv6/encap-limit/GRE/Ethernet/
# chunk headers.
ip() { echo "2: fake    inet6 2001:db8::1/64 scope global"; }
cat() {
    case "$1" in
        /proc/sys/net/ipv6/conf/fake/mtu) echo 1500 ;;
        *) command cat "$@" ;;
    esac
}
[ "$(raw_chunk_size 2001:db8::1 2030)" = 1420 ]
unset -f ip cat
detect_underlay_ip() {
    case "$1" in
        *:*) echo 2001:db8::1 ;;
        *) echo 192.0.2.1 ;;
    esac
}
# A fake PKI so the credential-symlink step runs hermetically.
mkdir -p "$tmp/pki" "$tmp/swan"
printf -- 'CERT\n' > "$tmp/pki/ap.crt"
printf -- 'KEY\n' > "$tmp/pki/ap.key"
printf -- 'CA\n' > "$tmp/pki/ca.crt"
export WAVETAIL_PKI_DIR="$tmp/pki" WAVETAIL_SWANCTL_DIR="$tmp/swan"
ipsec_config > "$tmp/conf" <<EOF
2001:db8::2 controller0.synnack.net
192.0.2.2 controller1.synnack.net
EOF
grep -Fq 'local_ts = 2001:db8::1/128[udp/4789]' "$tmp/conf"
grep -Fq 'remote_ts = 192.0.2.2/32[47]' "$tmp/conf"
# IKE authenticates by certificate: no PSKs anywhere in the render.
grep -Fq 'auth = pubkey' "$tmp/conf"
grep -Fq 'id = CN=controller1.synnack.net' "$tmp/conf"
grep -Fq 'certs = ap.crt' "$tmp/conf"
if grep -Fq 'auth = psk' "$tmp/conf"; then exit 1; fi
if grep -Eq 'secret|id-1' "$tmp/conf"; then exit 1; fi
# Credentials are content-copies of the (test) PKI, all three installed.
cmp -s "$tmp/pki/ap.crt" "$tmp/swan/x509/ap.crt"
cmp -s "$tmp/pki/ap.key" "$tmp/swan/private/ap.key"
cmp -s "$tmp/pki/ca.crt" "$tmp/swan/x509ca/ca.crt"
for id in 18000 18001 18002 18003; do
    grep -Fq "reqid = $id" "$tmp/conf"
done
# No PKI -> config refuses to render (nothing to authenticate with).
mv "$tmp/pki/ca.crt" "$tmp/pki/ca.bak"
if ipsec_config </dev/null >/dev/null 2>&1; then exit 1; fi
mv "$tmp/pki/ca.bak" "$tmp/pki/ca.crt"
# No peers -> empty but successful.
ipsec_config </dev/null | grep -Fq 'connections {'

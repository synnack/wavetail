# wavetail-telemetry

Separate OpenWrt apk for read-only AP telemetry. C, dynamic shared libraries
(OpenSSL/libnl/libubus/libubox), single-process event loop, OTLP/mTLS
push to both controllers, no Prometheus scrape/inbound HTTP, no Vector/Beats/
OTel Collector.

`src/node_exp.c` is the current initial rewrite: it uses libnl for station/
survey metrics and pushes OTLP/HTTP JSON over mTLS to both controllers, single
process, no inbound HTTP, no fork-per-connection. Configuration is
`/etc/wavetail/telemetry.conf` (endpoints, cert/key/ca, interval_ms).

Still to add: hostapd ubus read-only data/notifications, 11k beacon-report
policy hooks, events/IP bindings, and the completeness audit items in
`docs/telemetry-audit.md`. Cross-compiles with the OpenWrt SDK toolchain against
libnl/ubus/libubox/OpenSSL; full SDK package build still needs config cleanup.

# wifictl-telemetry

Separate OpenWrt apk for read-only AP telemetry. C, dynamic shared libraries
(OpenSSL/libnl/libubus/libubox/libcurl), single-process event loop, OTLP/mTLS
push to both controllers, no Prometheus scrape/inbound HTTP, no Vector/Beats/
OTel Collector.

`src/node_exp.c` and `src/nl80211.h` are copied from `EventInfra/ap_node_exporter`
as the starting reference; the old HTTP/fork-per-connection code is being
replaced. See `docs/telemetry-audit.md` for the completeness audit and required
metrics (libnl + hostapd ubus data/notifications).

Not yet build-validated against the OpenWrt SDK; package dependency names and
OTLP/mTLS transport are to be finalized.

#ifndef WAVETAIL_OPS_PROBE_H
#define WAVETAIL_OPS_PROBE_H

#include <stddef.h>

/* Update active operational-probe configuration from desired state. */
void ops_probe_set_config(const char *probe_domain, int expected_mtu,
			  const int *lb_vlans, int lb_count);

/* Collect LLDP frame (IEEE 802.1AB), link/PoE, AP->controller path MTU
 * (ICMP echo, RFC 791/792) and local-breakout DHCP/DNS probe results
 * (RFC 2131/2132, RFC 1035) as a JSON object string. Caller frees. Returns
 * NULL if nothing could be collected. */
char *ops_probe_collect_json(const char *controller_host);

#endif

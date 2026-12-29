#ifndef WAVETAIL_OPS_PROBE_H
#define WAVETAIL_OPS_PROBE_H

#include <stddef.h>

/* Update active operational-probe configuration from desired state. */
void ops_probe_set_config(const char *probe_domain, int expected_mtu,
			  const int *lb_vlans, int lb_count);

/* Collect LLDP frame, link/PoE, AP->controller path MTU and local-breakout
 * DHCP/DNS probe results as a JSON object string. Caller frees. Returns
 * NULL if nothing could be collected. */
char *ops_probe_collect_json(const char *controller_host);

#endif

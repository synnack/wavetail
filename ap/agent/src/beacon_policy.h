/*
 * wavetail-agent - fleet-managed 11k beacon-report policy overrides.
 *
 * The controller ships beacon_snr_dbm / beacon_interval_s /
 * beacon_all_clients in the desired state (sourced from the fleet.kdl
 * ap-group/ap beacon-* fields). Present keys override the agent.conf
 * locals; absent keys or wrong types leave the current values untouched,
 * so a controller running an older build can never degrade a
 * hand-tuned agent.conf.
 *
 * Host-testable: see tests/beacon_policy_test.c (only needs json-c).
 *
 * Protocol references: 802.11-2020 §9.4.2.37/Table 9-176 (RCPI) and
 * §11.10.9.1 (Beacon report measurement/request policy).
 */
#ifndef WAVETAIL_BEACON_POLICY_H
#define WAVETAIL_BEACON_POLICY_H

#include <json-c/json.h>
#include <stdbool.h>

static inline void beacon_policy_apply_json(struct json_object *root,
					    int *snr_dbm,
					    int *interval_s,
					    bool *all_clients)
{
	struct json_object *o;
	if (!root)
		return;
	if (json_object_object_get_ex(root, "beacon_snr_dbm", &o) &&
	    json_object_get_type(o) == json_type_int)
		*snr_dbm = json_object_get_int(o);
	if (json_object_object_get_ex(root, "beacon_interval_s", &o) &&
	    json_object_get_type(o) == json_type_int) {
		int v = json_object_get_int(o);
		if (v > 0)
			*interval_s = v;
	}
	if (json_object_object_get_ex(root, "beacon_all_clients", &o) &&
	    json_object_get_type(o) == json_type_boolean)
		*all_clients = json_object_get_boolean(o);
}

#endif /* WAVETAIL_BEACON_POLICY_H */

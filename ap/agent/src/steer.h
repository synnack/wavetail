/*
 * wavetail-agent - 802.11v BSS transition request argument assembly.
 *
 * The controller's desired state carries {"btm":[{mac,target,
 * neighbor_report}]}; the candidate list is the controller-built Neighbor
 * Report element (hex). This header builds the ubus argument JSON for
 * bss_transition_request — pure string work, host-testable
 * (tests/beacon_obs_test.c). The ubus invocation and per-(client,target)
 * rate limit stay in agent.c.
 *
 * Protocol references: 802.11-2020 §9.6.13.9 (BSS Transition Management
 * Request frame), §9.4.2.36 (Neighbor Report element), §11.21.7.3 (BTM
 * request procedure).
 */
#ifndef WAVETAIL_STEER_H
#define WAVETAIL_STEER_H

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "beacon_obs.h" /* bss_obs_mac */

/* Neighbor Report hex: 13..256 bytes, lowercase/uppercase hex, even length.
 * 13 bytes = the minimal report body (BSSID + info + op-class + chan + phy). */
static inline bool steer_neighbor_report_ok(const char *s)
{
	size_t n;
	if (!s || (n = strlen(s)) < 26 || n > 512 || (n % 2))
		return false;
	for (const char *p = s; *p; p++)
		if (!isxdigit((unsigned char)*p))
			return false;
	return true;
}

/* Build the single-quoted ubus argument blob for one BTM. With a valid
 * neighbor report the candidate list is included (abridged, one candidate);
 * without, a plain abridged request. Returns false when the input cannot be
 * trusted (caller skips the ubus call entirely). */
static inline bool steer_btm_args(const char *mac, const char *neighbor_report,
				  char *out, size_t outlen)
{
	char cmac[18];
	if (!out || outlen < 64 || !bss_obs_mac(mac, cmac))
		return false;
	if (neighbor_report && *neighbor_report) {
		if (!steer_neighbor_report_ok(neighbor_report) ||
		    strlen(neighbor_report) > outlen - 64)
			return false;
		snprintf(out, outlen,
			 "'{\"addr\":\"%s\",\"abridged\":true,"
			 "\"neighbors\":[\"%s\"]}'",
			 cmac, neighbor_report);
	} else {
		snprintf(out, outlen,
			 "'{\"addr\":\"%s\",\"abridged\":true}'", cmac);
	}
	return true;
}

#endif /* WAVETAIL_STEER_H */

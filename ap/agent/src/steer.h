/*
 * wifictl-agent - 802.11v BSS transition request argument assembly.
 *
 * The controller's desired state carries {"btm":[{mac,target,nr}]}; the
 * candidate list is the controller-built Neighbor Report element (hex).
 * This header builds the ubus argument JSON for bss_transition_request —
 * pure string work, host-testable (tests/beacon_obs_test.c). The ubus
 * invocation and per-(client,target) rate limit stay in agent.c.
 */
#ifndef WIFICTL_STEER_H
#define WIFICTL_STEER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "beacon_obs.h" /* bss_obs_mac */

/* Neighbor Report hex: 13..256 bytes, lowercase/uppercase hex, even length.
 * 13 bytes = the minimal NR body (BSSID + info + op-class + chan + phy). */
static inline bool steer_nr_ok(const char *s)
{
	size_t n;
	if (!s || (n = strlen(s)) < 26 || n > 512 || (n % 2))
		return false;
	for (const char *p = s; *p; p++)
		if (!isxdigit((unsigned char)*p))
			return false;
	return true;
}

/* Build the single-quoted ubus argument blob for one BTM. With a valid NR
 * the candidate list is included (abridged, one candidate); without, a
 * plain abridged request. Returns false when the input cannot be trusted
 * (caller skips the ubus call entirely). */
static inline bool steer_btm_args(const char *mac, const char *nr,
				  char *out, size_t outlen)
{
	char cmac[18];
	if (!out || outlen < 64 || !bss_obs_mac(mac, cmac))
		return false;
	if (nr && *nr) {
		if (!steer_nr_ok(nr) || strlen(nr) > outlen - 64)
			return false;
		snprintf(out, outlen,
			 "'{\"addr\":\"%s\",\"abridged\":true,"
			 "\"neighbors\":[\"%s\"]}'",
			 cmac, nr);
	} else {
		snprintf(out, outlen,
			 "'{\"addr\":\"%s\",\"abridged\":true}'", cmac);
	}
	return true;
}

#endif /* WIFICTL_STEER_H */

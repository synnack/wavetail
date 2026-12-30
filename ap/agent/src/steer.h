/*
 * wavetail-agent - 802.11v BSS transition request argument assembly.
 *
 * The controller's desired state carries {"btm":[{mac,target,
 * neighbor_report,neighbor_reports:[...]}]}; the candidate list is the
 * controller-built Neighbor Report element bodies (hex) in descending
 * preference order. This header builds the ubus argument JSON for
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
#include <json-c/json.h>

#include "beacon_obs.h" /* bss_obs_mac */

#define STEER_MAX_CANDIDATES 8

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

/* Extract validated Neighbor Report hex bodies from one desired-state BTM
 * entry. The full ordered candidate list lives in `neighbor_reports`; older
 * controllers only send the singular `neighbor_report`. Invalid entries are
 * skipped, and the result is capped at STEER_MAX_CANDIDATES. */
static inline size_t steer_btm_reports_from_json(json_object *entry,
						 const char **out, size_t max)
{
	if (!entry || !out || max == 0)
		return 0;
	size_t n = 0;
	json_object *arr = NULL;
	if (json_object_object_get_ex(entry, "neighbor_reports", &arr) &&
	    arr && json_object_get_type(arr) == json_type_array) {
		size_t len = json_object_array_length(arr);
		for (size_t i = 0; i < len && n < max; i++) {
			json_object *s = json_object_array_get_idx(arr, i);
			if (!s || json_object_get_type(s) != json_type_string)
				continue;
			const char *r = json_object_get_string(s);
			if (steer_neighbor_report_ok(r))
				out[n++] = r;
		}
	}
	if (n == 0) {
		json_object *s = NULL;
		if (json_object_object_get_ex(entry, "neighbor_report", &s) &&
		    s && json_object_get_type(s) == json_type_string) {
			const char *r = json_object_get_string(s);
			if (steer_neighbor_report_ok(r))
				out[n++] = r;
		}
	}
	return n;
}

/* Build the single-quoted ubus argument blob for one BTM. With valid
 * neighbor report candidate bodies the candidate list is included in the
 * given preference order (abridged); without any candidate, a plain
 * abridged request. Returns false when the input cannot be trusted (caller
 * skips the ubus call entirely). */
static inline bool steer_btm_args(const char *mac,
				  const char *const *reports, size_t n_reports,
				  char *out, size_t outlen)
{
	char cmac[18];
	if (!out || outlen < 64 || !bss_obs_mac(mac, cmac))
		return false;
	if (n_reports == 0) {
		snprintf(out, outlen,
			 "'{\"addr\":\"%s\",\"abridged\":true}'", cmac);
		return true;
	}
	if (!reports || n_reports > STEER_MAX_CANDIDATES)
		return false;
	size_t need = 64;
	for (size_t i = 0; i < n_reports; i++) {
		if (!reports[i] || !steer_neighbor_report_ok(reports[i]))
			return false;
		need += strlen(reports[i]) + 4;
	}
	if (need > outlen)
		return false;
	int off = snprintf(out, outlen,
			   "'{\"addr\":\"%s\",\"abridged\":true,\"neighbors\":[",
			   cmac);
	if (off < 0 || (size_t)off >= outlen)
		return false;
	for (size_t i = 0; i < n_reports; i++) {
		int w = snprintf(out + off, outlen - (size_t)off,
				 "%s\"%s\"", i ? "," : "", reports[i]);
		if (w < 0 || (size_t)w >= outlen - (size_t)off)
			return false;
		off += w;
	}
	int w = snprintf(out + off, outlen - (size_t)off, "]}'");
	return w > 0 && (size_t)w < outlen - (size_t)off;
}

#endif /* WAVETAIL_STEER_H */

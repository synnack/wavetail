/*
 * Per-profile UCI option helpers for wavetail-agent.
 *
 * OpenWrt's mac80211/hostapd scripts read dtim_period from each wifi-iface
 * (BSS) section and emit it into that BSS's hostapd config; putting it on the
 * wifi-device section has no effect. Keep the value parsing and command
 * construction host-testable (tests/profile_opts_test.c).
 */
#ifndef WAVETAIL_PROFILE_OPTS_H
#define WAVETAIL_PROFILE_OPTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <json-c/json.h>

/* Returns the desired DTIM period (1..255), or 0 when unset/invalid. */
static inline int profile_dtim_period(const json_object *pf)
{
	json_object *v = NULL;
	if (!pf || !json_object_object_get_ex((json_object *)pf, "dtim_period", &v) || !v)
		return 0;
	const char *s = json_object_get_string(v);
	if (!s || !*s)
		return 0;
	char *end = NULL;
	long val = strtol(s, &end, 10);
	if (end == s || *end != '\0' || val < 1 || val > 255)
		return 0;
	return (int)val;
}

/* Build the UCI command applying dtim_period to one wifi-iface section.
 * An unset/invalid value removes the per-BSS override so hostapd falls back
 * to its default. Returns false on invalid arguments or truncation. */
static inline bool profile_dtim_uci_cmd(const char *iface, const json_object *pf,
					char *out, size_t outlen)
{
	if (!iface || !*iface || !out || outlen == 0)
		return false;
	int dtim = profile_dtim_period(pf);
	int n = dtim > 0
		? snprintf(out, outlen, "uci -q set wireless.%s.dtim_period='%d'", iface, dtim)
		: snprintf(out, outlen, "uci -q delete wireless.%s.dtim_period", iface);
	return n > 0 && (size_t)n < outlen;
}

#endif /* WAVETAIL_PROFILE_OPTS_H */

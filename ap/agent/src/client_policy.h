/*
 * wavetail-agent - operator client policy helpers.
 *
 * The controller's desired state carries a persistent MAC blacklist and
 * one-shot kick/reauth actions. This header holds the pure validation and
 * timing helpers; the ubus calls stay in agent.c.
 */
#ifndef WAVETAIL_CLIENT_POLICY_H
#define WAVETAIL_CLIENT_POLICY_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <time.h>

/* Hostapd's del_client ubus API takes ban_time in milliseconds, and the
 * OpenWrt 24.10 implementation computes time * 1000 in a 32-bit int. Keep
 * the ban comfortably under that overflow limit and refresh it well before
 * expiry. */
#define CLIENT_POLICY_BAN_TIME_MS 1800000   /* 30 min */
#define CLIENT_POLICY_REBAN_S 600           /* refresh every 10 min */
#define CLIENT_POLICY_MAX_BLACKLIST 1024

static inline int client_policy_hexval(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

/* Strictly parse aa:bb:cc:dd:ee:ff into lowercase canonical form. Rejects
 * wrong length, non-hex octets and extra characters, so the result is safe
 * for ubus JSON and log lines. */
static inline bool client_policy_mac(const char *s, char out[18])
{
	if (!s || !out || strlen(s) != 17)
		return false;
	uint8_t m[6];
	for (int i = 0; i < 6; i++) {
		int hi = client_policy_hexval(s[i * 3]);
		int lo = client_policy_hexval(s[i * 3 + 1]);
		if (hi < 0 || lo < 0)
			return false;
		if (i < 5 && s[i * 3 + 2] != ':')
			return false;
		m[i] = (uint8_t)((hi << 4) | lo);
	}
	snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
		 m[0], m[1], m[2], m[3], m[4], m[5]);
	return true;
}

/* Refresh a hostapd ban before its 24h timer can expire. A zero timestamp
 * (new entry or AP restart) always applies. */
static inline bool client_policy_reban_due(time_t now, time_t last, int interval_s)
{
	if (last == 0)
		return true;
	if (interval_s <= 0)
		return false;
	return now - last >= interval_s;
}

static inline bool client_policy_ban_timing_ok(void)
{
	return CLIENT_POLICY_BAN_TIME_MS > 0 &&
	       CLIENT_POLICY_BAN_TIME_MS <= INT_MAX / 1000 &&
	       CLIENT_POLICY_REBAN_S > 0 &&
	       (long long)CLIENT_POLICY_REBAN_S * 1000 < CLIENT_POLICY_BAN_TIME_MS;
}

#endif /* WAVETAIL_CLIENT_POLICY_H */

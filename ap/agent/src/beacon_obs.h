/*
 * wavetail-agent - client beacon observation queue (11k visibility data).
 *
 * beacon-report notifications carry the MEASURED bssid + RCPI: one report
 * per BSS the client heard. Queue them per (iface, client) group and flush
 * batched to the controller; the group body builder is pure so the queue,
 * dedup and JSON assembly are host-testable (tests/beacon_obs_test.c).
 * The HTTP POST itself stays in agent.c.
 *
 * Protocol references: 802.11-2020 §11.10.9.1 (Beacon report),
 * §9.4.2.21.7 (Measurement Report field), §9.4.2.37/Table 9-176 (RCPI
 * range 0..220 and conversion).
 */
#ifndef WAVETAIL_BEACON_OBS_H
#define WAVETAIL_BEACON_OBS_H

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define BSS_OBS_MAX 4096

struct bss_obs {
	char iface[32];
	char client[18];
	char bssid[18];
	int rcpi;
	int rsni;
};

/* Validate and canonicalize a MAC ("AA:BB:.." -> "aa:bb:.."). */
static inline bool bss_obs_mac(const char *in, char *out)
{
	unsigned int m[6];
	char extra[2];
	if (!in || sscanf(in, "%2x:%2x:%2x:%2x:%2x:%2x%1s",
			  &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], extra) != 6)
		return false;
	if (m[0] > 0xff || m[1] > 0xff || m[2] > 0xff ||
	    m[3] > 0xff || m[4] > 0xff || m[5] > 0xff)
		return false;
	snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
		 m[0], m[1], m[2], m[3], m[4], m[5]);
	return true;
}

/* Iface names round-trip into JSON and shell-free ubus args: keep the same
 * charset the agent uses for FT tokens, length-capped. */
static inline bool bss_obs_ifname_ok(const char *s)
{
	size_t n;
	if (!s || !(n = strlen(s)) || n > 31)
		return false;
	for (const char *p = s; *p; p++) {
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
		      (*p >= '0' && *p <= '9') || *p == '_' || *p == '-' ||
		      *p == '.'))
			return false;
	}
	return true;
}

/* Queue one observation. Duplicates (same iface+client+bssid) update the
 * RCPI/RSNI in place; invalid input is dropped, never queued truncated.
 * cap bounds the caller's array. */
static inline void bss_obs_push(struct bss_obs *q, int *n, int cap,
				const char *iface, const char *client,
				const char *bssid, int rcpi, int rsni)
{
	char cmac[18], cbssid[18];
	if (!q || !n || *n < 0 || *n >= cap || cap <= 0)
		return;
	if (!bss_obs_ifname_ok(iface))
		return;
	if (rcpi <= 0 || rcpi > 220)
		return; /* 0 = not available, >220 malformed */
	if (!bss_obs_mac(client, cmac) || !bss_obs_mac(bssid, cbssid))
		return;
	for (int i = 0; i < *n; i++) {
		if (!strcmp(q[i].client, cmac) && !strcmp(q[i].bssid, cbssid) &&
		    !strcmp(q[i].iface, iface)) {
			q[i].rcpi = rcpi;
			q[i].rsni = rsni;
			return;
		}
	}
	struct bss_obs *slot = &q[(*n)++];
	snprintf(slot->iface, sizeof(slot->iface), "%s", iface);
	snprintf(slot->client, sizeof(slot->client), "%s", cmac);
	snprintf(slot->bssid, sizeof(slot->bssid), "%s", cbssid);
	slot->rcpi = rcpi;
	slot->rsni = rsni;
}

/* Build the /v1/agent/beacon-report body for the oldest queued
 * (iface, client) group and remove those entries from the queue.
 * Returns the body length, or 0 when the queue is empty. */
static inline size_t bss_obs_take_group(char *body, size_t len,
					struct bss_obs *q, int *n)
{
	if (!body || !len || !q || !n || *n <= 0)
		return 0;
	size_t off = (size_t)snprintf(body, len,
				      "{\"ifname\":\"%s\",\"client\":\"%s\",\"reports\":[",
				      q[0].iface, q[0].client);
	if (off >= len)
		return 0;
	int count = 0;
	int w = 0;
	for (int i = 0; i < *n; i++) {
		bool group = !strcmp(q[i].iface, q[0].iface) &&
			     !strcmp(q[i].client, q[0].client);
		if (!group) {
			q[w++] = q[i];
			continue;
		}
		if (off < len - 1) {
			int written = snprintf(body + off, len - off,
					       "%s{\"bssid\":\"%s\",\"rcpi\":%d,\"rsni\":%d}",
					       count ? "," : "",
					       q[i].bssid, q[i].rcpi, q[i].rsni);
			if (written > 0 && (size_t)written < len - off)
				off += (size_t)written;
		}
		count++;
	}
	*n = w;
	if (count <= 0 || off >= len - 2)
		return 0;
	off += (size_t)snprintf(body + off, len - off, "]}");
	return off < len ? off : 0;
}

#endif /* WAVETAIL_BEACON_OBS_H */

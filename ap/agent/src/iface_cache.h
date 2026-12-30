/*
 * wavetail-agent - hostapd iface cache identity merge.
 *
 * poll_clients() refreshes the hostapd object list every cycle; the ubus
 * lookup callback only knows id+name and memsets the rest. The cached BSS
 * identity (bssid/ssid/op_class/channel) is read by the inventory report,
 * the 11k/11v paths and the controller's channel fill, so a refresh must
 * merge by name instead of overwriting. Host-testable (iface_cache_test.c).
 *
 * Protocol references: 802.11-2020 §9.4.2.36 (Neighbor Report fields),
 * §9.4.2.35 (AP Channel Report), and §11.10.10 (neighbor report use).
 */
#ifndef WAVETAIL_IFACE_CACHE_H
#define WAVETAIL_IFACE_CACHE_H

#include <stdbool.h>
#include <string.h>

struct iface_entry {
	unsigned int id;
	char name[64];
	char bssid[32];
	char ssid[64];
	unsigned int op_class;
	unsigned int channel;
};

/* Merge the freshly discovered entries (fresh[0..fresh_n)) into cache
 * (cache[0..*cache_n)) by name: id always updates, identity fields only
 * move forward (an entry that just appeared has no identity yet). Returns
 * the new count. Output is always fresh_n entries; stale ones drop. */
static inline int iface_cache_merge(struct iface_entry *cache, int *cache_n,
				    const struct iface_entry *fresh, int fresh_n)
{
	if (!cache || !cache_n || *cache_n < 0 || !fresh || fresh_n < 0)
		return *cache_n ? *cache_n : 0;
	/* Work from a copy: fresh order may differ from cache order, and
	 * overwriting cache[i] in place would destroy an old entry before
	 * it is matched by name. */
	struct iface_entry old[64];
	int old_n = *cache_n;
	if (old_n > (int)(sizeof(old) / sizeof(old[0])))
		old_n = (int)(sizeof(old) / sizeof(old[0]));
	memcpy(old, cache, (size_t)old_n * sizeof(old[0]));
	for (int i = 0; i < fresh_n; i++) {
		struct iface_entry *dst = &cache[i];
		const struct iface_entry *prev = NULL;
		for (int j = 0; j < old_n; j++) {
			if (strncmp(old[j].name, fresh[i].name, sizeof(old[j].name)) == 0) {
				prev = &old[j];
				break;
			}
		}
		if (!prev || !prev->bssid[0] || !prev->ssid[0]) {
			/* New iface, or no identity yet: take fresh wholesale. */
			*dst = fresh[i];
			continue;
		}
		*dst = fresh[i];
		memcpy(dst->bssid, prev->bssid, sizeof(dst->bssid));
		memcpy(dst->ssid, prev->ssid, sizeof(dst->ssid));
		dst->op_class = prev->op_class;
		dst->channel = prev->channel;
	}
	*cache_n = fresh_n;
	return fresh_n;
}

/* True when every entry has a cached identity (bssid + ssid). The inventory
 * report waits for this so the controller's map is only ever replaced by a
 * complete snapshot. */
static inline bool iface_cache_complete(const struct iface_entry *cache, int n)
{
	if (n <= 0)
		return false;
	for (int i = 0; i < n; i++) {
		if (!cache[i].bssid[0] || !cache[i].ssid[0])
			return false;
	}
	return true;
}

#endif /* WAVETAIL_IFACE_CACHE_H */

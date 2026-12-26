/*
 * Host unit test: iface cache identity merge (iface_cache.h).
 * Covers the poll-clients refresh bug: a refresh must preserve the cached
 * BSS identity instead of wiping it, or the inventory report degrades to
 * partial snapshots and the controller's bss map flip-flops.
 */
#include <stdio.h>
#include <string.h>
#include "iface_cache.h"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

#define CHECK_MSG(cond, msg) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, msg); \
		failures++; \
	} \
} while (0)

static struct iface_entry entry(const char *name, const char *bssid,
				const char *ssid, unsigned oc, unsigned ch)
{
	struct iface_entry e;
	memset(&e, 0, sizeof(e));
	snprintf(e.name, sizeof(e.name), "%s", name);
	if (bssid) snprintf(e.bssid, sizeof(e.bssid), "%s", bssid);
	if (ssid) snprintf(e.ssid, sizeof(e.ssid), "%s", ssid);
	e.op_class = oc;
	e.channel = ch;
	return e;
}

int main(void)
{
	struct iface_cache_placeholder { int _; }; (void)0;
	struct iface_entry cache[8];
	int n = 0;

	/* First refresh: bare entries (no identity yet). */
	struct iface_entry fresh1[] = {
		entry("w5v100", NULL, NULL, 0, 0),
		entry("w2v5", NULL, NULL, 0, 0),
	};
	n = iface_cache_merge(cache, &n, fresh1, 2);
	CHECK(n == 2);
	CHECK_MSG(!iface_cache_complete(cache, n), "no identity yet");

	/* Identity lands via get_status. */
	cache[0].op_class = 128; cache[0].channel = 36;
	snprintf(cache[0].bssid, sizeof(cache[0].bssid), "02:00:00:00:10:01");
	snprintf(cache[0].ssid, sizeof(cache[0].ssid), "net");
	cache[1].op_class = 81; cache[1].channel = 6;
	snprintf(cache[1].bssid, sizeof(cache[1].bssid), "02:00:00:00:10:02");
	snprintf(cache[1].ssid, sizeof(cache[1].ssid), "net");
	CHECK(iface_cache_complete(cache, n));

	/* Refresh reorders and adds an iface: identity must survive. */
	struct iface_entry fresh2[] = {
		entry("w2v5", NULL, NULL, 0, 0),
		entry("w5v100", NULL, NULL, 0, 0),
		entry("w5v102", NULL, NULL, 0, 0),
	};
	n = iface_cache_merge(cache, &n, fresh2, 3);
	CHECK(n == 3);
	/* w2v5/w5v100 keep identity; the new w5v102 is bare -> not complete. */
	CHECK_MSG(!iface_cache_complete(cache, n), "new iface is bare so not complete");
	CHECK_MSG(!strcmp(cache[0].name, "w2v5") && cache[0].channel == 6, "w2v5 keeps its identity after reorder");
	CHECK_MSG(!strcmp(cache[1].name, "w5v100") && cache[1].channel == 36 && !strcmp(cache[1].bssid, "02:00:00:00:10:01"), "w5v100 keeps its identity after reorder");
	CHECK_MSG(cache[2].channel == 0, "new iface starts bare");
	CHECK_MSG(!iface_cache_complete(cache, n), "one iface still bare");

	/* Iface disappears: it drops out, others keep identity. */
	struct iface_entry fresh3[] = {
		entry("w5v100", NULL, NULL, 0, 0),
	};
	n = iface_cache_merge(cache, &n, fresh3, 1);
	CHECK(n == 1);
	CHECK(cache[0].channel == 36 && !strcmp(cache[0].bssid, "02:00:00:00:10:01"));
	CHECK(iface_cache_complete(cache, n));

	/* Same iface reported again (lookup only knows name): the cached
	 * identity is what the agent actually uses, it must survive. */
	struct iface_entry fresh4[] = {
		entry("w5v100", NULL, NULL, 0, 0),
	};
	n = iface_cache_merge(cache, &n, fresh4, 1);
	CHECK(cache[0].channel == 36 && !strcmp(cache[0].bssid, "02:00:00:00:10:01")
	      && !strcmp(cache[0].ssid, "net"));

	/* Empty cache with fresh entries: straight copy. */
	struct iface_entry cache2[4];
	int n2 = 0;
	struct iface_entry fresh5[] = { entry("w2v5", "aa", "s", 81, 6) };
	n2 = iface_cache_merge(cache2, &n2, fresh5, 1);
	CHECK(n2 == 1 && cache2[0].channel == 6 && iface_cache_complete(cache2, n2));

	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("iface_cache: ok\n");
	return 0;
}

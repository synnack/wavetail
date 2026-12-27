/*
 * Host unit test: beacon observation queue + BTM argument assembly
 * (beacon_obs.h / steer.h). Needs json-c to validate the produced bodies.
 */
#include <stdio.h>
#include <string.h>
#include <json-c/json.h>
#include "beacon_obs.h"
#include "steer.h"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

static void reset(struct bss_obs *q, int *n) { memset(q, 0, BSS_OBS_MAX * sizeof(*q)); *n = 0; }

static void test_push_validation_and_dedup(void)
{
	struct bss_obs q[BSS_OBS_MAX];
	int n;
	reset(q, &n);

	bss_obs_push(q, &n, (int)(sizeof(q) / sizeof(q[0])), "wlan0",
		     "AA:BB:CC:DD:EE:01", "02:00:00:00:10:02", 90, 5);
	CHECK(n == 1);
	CHECK(!strcmp(q[0].client, "aa:bb:cc:dd:ee:01")); /* canonical lowercase */
	CHECK(!strcmp(q[0].bssid, "02:00:00:00:10:02"));

	/* Same observation again: update in place, no duplicate. */
	bss_obs_push(q, &n, (int)(sizeof(q) / sizeof(q[0])), "wlan0",
		     "aa:bb:cc:dd:ee:01", "02:00:00:00:10:02", 95, 7);
	CHECK(n == 1);
	CHECK(q[0].rcpi == 95 && q[0].rsni == 7);

	/* Invalid input dropped, nothing queued, no crash. */
	bss_obs_push(q, &n, (int)(sizeof(q) / sizeof(q[0])), "wlan0", "zz", "02:00:00:00:10:02", 50, 0);
	bss_obs_push(q, &n, (int)(sizeof(q) / sizeof(q[0])), "wlan0", "aa:bb:cc:dd:ee:02", "xx:00:00:00:00:01", 50, 0);
	bss_obs_push(q, &n, (int)(sizeof(q) / sizeof(q[0])), "wlan0", "aa:bb:cc:dd:ee:02", "02:00:00:00:10:03", 0, 0);
	bss_obs_push(q, &n, (int)(sizeof(q) / sizeof(q[0])), "wlan0", "aa:bb:cc:dd:ee:02", "02:00:00:00:10:03", 300, 0);
	bss_obs_push(q, &n, (int)(sizeof(q) / sizeof(q[0])), "wl an0", "aa:bb:cc:dd:ee:02", "02:00:00:00:10:03", 50, 0);
	CHECK(n == 1);

	/* Different client/bssid/iface queue separately. */
	bss_obs_push(q, &n, (int)(sizeof(q) / sizeof(q[0])), "wlan0", "aa:bb:cc:dd:ee:02", "02:00:00:00:10:03", 60, 1);
	bss_obs_push(q, &n, (int)(sizeof(q) / sizeof(q[0])), "wlan1", "aa:bb:cc:dd:ee:01", "02:00:00:00:10:04", 70, 2);
	CHECK(n == 3);
}

static void test_take_group_splits_and_compacts(void)
{
	struct bss_obs q[BSS_OBS_MAX];
	int n;
	reset(q, &n);
	char body[2048];

	/* Empty queue. */
	CHECK(bss_obs_take_group(body, sizeof(body), q, &n) == 0);

	bss_obs_push(q, &n, 999, "wlan0", "aa:bb:cc:dd:ee:01", "02:00:00:00:10:02", 90, 5);
	bss_obs_push(q, &n, 999, "wlan0", "aa:bb:cc:dd:ee:01", "02:00:00:00:10:03", 60, 1);
	bss_obs_push(q, &n, 999, "wlan1", "aa:bb:cc:dd:ee:02", "02:00:00:00:10:04", 70, 2);

	size_t len = bss_obs_take_group(body, sizeof(body), q, &n);
	CHECK(len > 0);
	CHECK(n == 1); /* only the wlan1 entry remains */
	struct json_object *root = json_tokener_parse(body);
	CHECK(root != NULL);
	struct json_object *reports = NULL;
	if (root) {
		CHECK(json_object_object_get_ex(root, "reports", &reports));
		CHECK(reports && json_object_get_type(reports) == json_type_array);
		CHECK(json_object_array_length(reports) == 2);
		const char *ifname = json_object_get_string(json_object_object_get(root, "ifname"));
		CHECK(!strcmp(ifname, "wlan0"));
		json_object_put(root);
	}

	/* Remaining group flushes next. */
	len = bss_obs_take_group(body, sizeof(body), q, &n);
	CHECK(len > 0);
	CHECK(n == 0);
	root = json_tokener_parse(body);
	CHECK(root != NULL);
	if (root) {
		const char *cl = json_object_get_string(json_object_object_get(root, "client"));
		CHECK(!strcmp(cl, "aa:bb:cc:dd:ee:02"));
		json_object_put(root);
	}
	CHECK(bss_obs_take_group(body, sizeof(body), q, &n) == 0);
}

static void test_btm_args(void)
{
	char out[512];

	/* With candidate neighbor report: abridged + neighbors array, canonical MAC. */
	CHECK(steer_btm_args("AA:BB:CC:DD:EE:01",
			     "0200000000020080248100006c02012c00", out, sizeof(out)));
	CHECK(strstr(out, "\"addr\":\"aa:bb:cc:dd:ee:01\""));
	CHECK(strstr(out, "\"abridged\":true"));
	CHECK(strstr(out, "\"neighbors\":[\"0200000000020080248100006c02012c00\"]"));
	/* The blob is single-quoted for shell-safe ubus invocation. */
	CHECK(out[0] == '\'' && out[strlen(out) - 1] == '\'');

	/* Without a neighbor report (empty or NULL): plain abridged request. */
	CHECK(steer_btm_args("aa:bb:cc:dd:ee:02", "", out, sizeof(out)));
	CHECK(strstr(out, "\"addr\":\"aa:bb:cc:dd:ee:02\""));
	CHECK(!strstr(out, "neighbors"));
	CHECK(steer_btm_args("aa:bb:cc:dd:ee:02", NULL, out, sizeof(out)));

	/* Invalid inputs rejected: bad MAC, odd-length hex, too-short report. */
	CHECK(!steer_btm_args("zz", NULL, out, sizeof(out)));
	CHECK(!steer_btm_args("aa:bb:cc:dd:ee:03", "abcde", out, sizeof(out)));
	CHECK(!steer_btm_args("aa:bb:cc:dd:ee:03", "aabb", out, sizeof(out)));
}

int main(void)
{
	test_push_validation_and_dedup();
	test_take_group_splits_and_compacts();
	test_btm_args();
	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("beacon_obs/steer: ok\n");
	return 0;
}

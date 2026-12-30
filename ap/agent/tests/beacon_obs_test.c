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
	const char *one[] = {"0200000000020080248100006c02012c00"};
	const char *two[] = {
		"0200000000020080248100006c02012c00",
		"0200000000030080248100006c02012d00",
	};

	/* One candidate: abridged + neighbors array, canonical MAC. */
	CHECK(steer_btm_args("AA:BB:CC:DD:EE:01", one, 1, out, sizeof(out)));
	CHECK(strstr(out, "\"addr\":\"aa:bb:cc:dd:ee:01\""));
	CHECK(strstr(out, "\"abridged\":true"));
	CHECK(strstr(out, "\"neighbors\":[\"0200000000020080248100006c02012c00\"]"));
	/* The blob is single-quoted for shell-safe ubus invocation. */
	CHECK(out[0] == '\'' && out[strlen(out) - 1] == '\'');

	/* Multiple candidates preserve controller preference order. */
	CHECK(steer_btm_args("aa:bb:cc:dd:ee:01", two, 2, out, sizeof(out)));
	CHECK(strstr(out,
		     "\"neighbors\":[\"0200000000020080248100006c02012c00\","
		     "\"0200000000030080248100006c02012d00\"]"));

	/* Without a neighbor report (empty/NULL list): plain abridged request. */
	CHECK(steer_btm_args("aa:bb:cc:dd:ee:02", NULL, 0, out, sizeof(out)));
	CHECK(strstr(out, "\"addr\":\"aa:bb:cc:dd:ee:02\""));
	CHECK(!strstr(out, "neighbors"));
	const char *empty[] = {""};
	CHECK(steer_btm_args("aa:bb:cc:dd:ee:02", empty, 0, out, sizeof(out)));
	CHECK(!strstr(out, "neighbors"));

	/* Invalid inputs rejected: bad MAC, odd-length hex, too-short report,
	 * too many candidates, output buffer too small. */
	CHECK(!steer_btm_args("zz", NULL, 0, out, sizeof(out)));
	const char *odd[] = {"abcde"};
	const char *shorthex[] = {"aabb"};
	const char *bad[] = {NULL};
	CHECK(!steer_btm_args("aa:bb:cc:dd:ee:03", odd, 1, out, sizeof(out)));
	CHECK(!steer_btm_args("aa:bb:cc:dd:ee:03", shorthex, 1, out, sizeof(out)));
	CHECK(!steer_btm_args("aa:bb:cc:dd:ee:03", bad, 1, out, sizeof(out)));
	CHECK(!steer_btm_args("aa:bb:cc:dd:ee:03", NULL, 1, out, sizeof(out)));
	CHECK(!steer_btm_args("aa:bb:cc:dd:ee:03", two, 2, out, 64));
	const char *many[STEER_MAX_CANDIDATES + 1];
	for (size_t i = 0; i <= STEER_MAX_CANDIDATES; i++)
		many[i] = one[0];
	CHECK(!steer_btm_args("aa:bb:cc:dd:ee:03", many,
			      STEER_MAX_CANDIDATES + 1, out, sizeof(out)));
}

static void test_btm_reports_from_json(void)
{
	const char *reports[STEER_MAX_CANDIDATES];
	const char *r1 = "0200000000020080248100006c02012c00";
	const char *r2 = "0200000000030080248100006c02012d00";

	/* Preferred full list is extracted in order. */
	json_object *e = json_tokener_parse(
		"{\"mac\":\"aa:bb:cc:dd:ee:01\",\"target\":\"02:00:00:00:00:02\","
		"\"neighbor_report\":\"bad\","
		"\"neighbor_reports\":[\"0200000000020080248100006c02012c00\","
		"\"not-hex\",\"0200000000030080248100006c02012d00\"]}");
	CHECK(e != NULL);
	size_t n = steer_btm_reports_from_json(e, reports, STEER_MAX_CANDIDATES);
	CHECK(n == 2);
	CHECK(n == 2 && !strcmp(reports[0], r1));
	CHECK(n == 2 && !strcmp(reports[1], r2));
	json_object_put(e);

	/* Legacy single-report desired entries still work. */
	e = json_tokener_parse(
		"{\"mac\":\"aa:bb:cc:dd:ee:01\",\"target\":\"02:00:00:00:00:02\","
		"\"neighbor_report\":\"0200000000020080248100006c02012c00\"}");
	CHECK(e != NULL);
	n = steer_btm_reports_from_json(e, reports, STEER_MAX_CANDIDATES);
	CHECK(n == 1 && !strcmp(reports[0], r1));
	json_object_put(e);

	/* Invalid full list falls back to the legacy singular report. */
	e = json_tokener_parse(
		"{\"mac\":\"aa:bb:cc:dd:ee:01\",\"target\":\"02:00:00:00:00:02\","
		"\"neighbor_report\":\"0200000000020080248100006c02012c00\","
		"\"neighbor_reports\":[\"bad\"]}");
	CHECK(e != NULL);
	n = steer_btm_reports_from_json(e, reports, STEER_MAX_CANDIDATES);
	CHECK(n == 1 && !strcmp(reports[0], r1));
	json_object_put(e);

	/* Missing or invalid reports yield none. */
	e = json_tokener_parse("{\"mac\":\"aa:bb:cc:dd:ee:01\",\"neighbor_reports\":[]}");
	CHECK(e != NULL);
	CHECK(steer_btm_reports_from_json(e, reports, STEER_MAX_CANDIDATES) == 0);
	json_object_put(e);

	/* More than STEER_MAX_CANDIDATES entries are capped safely. */
	e = json_object_new_object();
	CHECK(e != NULL);
	json_object *arr = json_object_new_array();
	for (int i = 0; i < STEER_MAX_CANDIDATES + 2; i++)
		json_object_array_add(arr, json_object_new_string(r1));
	json_object_object_add(e, "neighbor_reports", arr);
	n = steer_btm_reports_from_json(e, reports, STEER_MAX_CANDIDATES);
	CHECK(n == STEER_MAX_CANDIDATES);
	json_object_put(e);
}

int main(void)
{
	test_push_validation_and_dedup();
	test_take_group_splits_and_compacts();
	test_btm_args();
	test_btm_reports_from_json();
	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("beacon_obs/steer: ok\n");
	return 0;
}

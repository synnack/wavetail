/*
 * Host unit test: beacon_policy.h desired-state override semantics.
 * Links only against json-c (SDK host staging or system libjson-c-dev).
 */
#include <stdio.h>
#include <string.h>
#include <json-c/json.h>
#include "beacon_policy.h"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

static void apply(const char *json, int *snr, int *interval, bool *all)
{
	struct json_object *root = json_tokener_parse(json);
	CHECK(root != NULL);
	beacon_policy_apply_json(root, snr, interval, all);
	json_object_put(root);
}

int main(void)
{
	/* All three keys present: values override. */
	int snr = -70, interval = 900;
	bool all = false;
	apply("{\"beacon_snr_dbm\":-72,\"beacon_interval_s\":300,"
	      "\"beacon_all_clients\":true}",
	      &snr, &interval, &all);
	CHECK(snr == -72);
	CHECK(interval == 300);
	CHECK(all == true);

	/* Absent keys: keep current values (agent.conf fallback intact). */
	snr = -65; interval = 120; all = true;
	apply("{}", &snr, &interval, &all);
	CHECK(snr == -65);
	CHECK(interval == 120);
	CHECK(all == true);

	/* Partial update: only the present key changes. */
	apply("{\"beacon_interval_s\":60}", &snr, &interval, &all);
	CHECK(snr == -65);
	CHECK(interval == 60);
	CHECK(all == true);

	/* Wrong types are ignored, not coerced or crashed on. */
	snr = -70; interval = 900; all = false;
	apply("{\"beacon_snr_dbm\":\"loud\",\"beacon_interval_s\":true,"
	      "\"beacon_all_clients\":1}",
	      &snr, &interval, &all);
	CHECK(snr == -70);
	CHECK(interval == 900);
	/* json_type_boolean check: 1 parses as int, not bool -> ignored. */
	CHECK(all == false);

	/* Non-positive interval never zero-disables the sampler. */
	apply("{\"beacon_interval_s\":0}", &snr, &interval, &all);
	CHECK(interval == 900);

	/* NULL root is a no-op. */
	beacon_policy_apply_json(NULL, &snr, &interval, &all);
	CHECK(snr == -70 && interval == 900 && all == false);

	/* Negative SNR thresholds are legal (that is the point). */
	apply("{\"beacon_snr_dbm\":-80}", &snr, &interval, &all);
	CHECK(snr == -80);

	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("beacon_policy: ok\n");
	return 0;
}

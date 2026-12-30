#include <stdio.h>
#include "range_obs.h"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

int main(void)
{
	/* 4096 raw units = exactly 1 m = 1000 mm. */
	CHECK(range_raw_to_mm(4096) == 1000);
	CHECK(range_raw_to_mm(0) == 0);
	CHECK(range_raw_to_mm(2048) == 500);
	CHECK(range_raw_to_mm(1) == 0); /* rounds down below 0.5 mm */
	CHECK(range_raw_to_mm(0xffffff) == 4096000);

	/* Error exponent: e=14 -> 2 m, e=13 -> 1 m, e=12 -> 0.5 m,
	 * e=25 -> 4096 m, e=0/26 unknown. */
	CHECK(range_error_exp_to_mm(0) == 0);
	CHECK(range_error_exp_to_mm(12) == 500);
	CHECK(range_error_exp_to_mm(13) == 1000);
	CHECK(range_error_exp_to_mm(14) == 2000);
	CHECK(range_error_exp_to_mm(25) == 4096000);
	CHECK(range_error_exp_to_mm(26) == 0);

	CHECK(range_obs_valid(1, 0));
	CHECK(range_obs_valid(1000, 2000));
	CHECK(!range_obs_valid(0, 0));
	CHECK(!range_obs_valid(4096001, 0));
	CHECK(!range_obs_valid(1000, 4096001));

	if (failures)
		return 1;
	printf("range_obs: ok\n");
	return 0;
}

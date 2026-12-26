/* Host unit test: client policy MAC validation and re-ban timing. */
#include <stdio.h>
#include <string.h>
#include "client_policy.h"

static int failures;
#define CHECK(cond) do { \
	if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } \
} while (0)

int main(void)
{
	char out[18];
	CHECK(client_policy_mac("AA:BB:CC:DD:EE:0F", out));
	CHECK(!strcmp(out, "aa:bb:cc:dd:ee:0f"));
	CHECK(client_policy_mac("02:00:00:00:00:01", out));
	CHECK(!strcmp(out, "02:00:00:00:00:01"));

	CHECK(!client_policy_mac(NULL, out));
	CHECK(!client_policy_mac("", out));
	CHECK(!client_policy_mac("02:00:00:00:00:0", out));
	CHECK(!client_policy_mac("02:00:00:00:00:001", out));
	CHECK(!client_policy_mac("02:00:00:00:00:0g", out));
	CHECK(!client_policy_mac("02-00-00-00-00-01", out));
	CHECK(!client_policy_mac("02:00:00:00:00:01 ", out));
	CHECK(!client_policy_mac("02:00:00:00:00:01\n", out));
	CHECK(!client_policy_mac("02:00:00:00:00:01'; reboot", out));

	CHECK(client_policy_ban_timing_ok());
	CHECK(CLIENT_POLICY_BAN_TIME_MS <= INT_MAX / 1000);
	CHECK((long long)CLIENT_POLICY_REBAN_S * 1000 < CLIENT_POLICY_BAN_TIME_MS);
	CHECK(client_policy_reban_due(1000, 0, CLIENT_POLICY_REBAN_S));
	CHECK(!client_policy_reban_due(1000, 999, CLIENT_POLICY_REBAN_S));
	CHECK(!client_policy_reban_due(600, 1, CLIENT_POLICY_REBAN_S));
	CHECK(client_policy_reban_due(601, 1, CLIENT_POLICY_REBAN_S));
	CHECK(!client_policy_reban_due(100000, 1, 0));

	if (failures) {
		fprintf(stderr, "client_policy: %d failure(s)\n", failures);
		return 1;
	}
	printf("client_policy: ok\n");
	return 0;
}

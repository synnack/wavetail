/*
 * Host unit test: per-BSS profile option helpers (profile_opts.h).
 * DTIM period must be applied to the wifi-iface section, not the wifi-device.
 */
#include <stdio.h>
#include <string.h>
#include <json-c/json.h>
#include "profile_opts.h"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

static json_object *parse(const char *s)
{
	json_object *o = json_tokener_parse(s);
	CHECK(o != NULL);
	return o;
}

int main(void)
{
	char cmd[128];

	json_object *pf = parse("{\"dtim_period\":\"5\"}");
	CHECK(profile_dtim_period(pf) == 5);
	CHECK(profile_dtim_uci_cmd("w6v5", pf, cmd, sizeof(cmd)));
	CHECK(!strcmp(cmd, "uci -q set wireless.w6v5.dtim_period='5'"));
	json_object_put(pf);

	pf = parse("{\"dtim_period\":255}");
	CHECK(profile_dtim_period(pf) == 255);
	CHECK(profile_dtim_uci_cmd("w2v100", pf, cmd, sizeof(cmd)));
	CHECK(!strcmp(cmd, "uci -q set wireless.w2v100.dtim_period='255'"));
	json_object_put(pf);

	pf = parse("{\"dtim_period\":\"0\"}");
	CHECK(profile_dtim_period(pf) == 0);
	CHECK(profile_dtim_uci_cmd("w6v5", pf, cmd, sizeof(cmd)));
	CHECK(!strcmp(cmd, "uci -q delete wireless.w6v5.dtim_period"));
	json_object_put(pf);

	pf = parse("{\"dtim_period\":\"300\"}");
	CHECK(profile_dtim_period(pf) == 0);
	json_object_put(pf);

	pf = parse("{\"dtim_period\":\"5x\"}");
	CHECK(profile_dtim_period(pf) == 0);
	json_object_put(pf);

	pf = parse("{}");
	CHECK(profile_dtim_period(pf) == 0);
	CHECK(profile_dtim_uci_cmd("w6v5", pf, cmd, sizeof(cmd)));
	CHECK(!strcmp(cmd, "uci -q delete wireless.w6v5.dtim_period"));
	json_object_put(pf);

	CHECK(!profile_dtim_uci_cmd("", NULL, cmd, sizeof(cmd)));
	CHECK(!profile_dtim_uci_cmd("w6v5", NULL, cmd, 8));
	CHECK(!profile_dtim_uci_cmd(NULL, NULL, cmd, sizeof(cmd)));

	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("profile_opts: ok\n");
	return 0;
}

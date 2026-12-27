#include <stdio.h>
#include "locate_req.h"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

int main(void)
{
	CHECK(locate_req_attempts() == 3);
	CHECK(locate_req_mode(0) == 2);
	CHECK(locate_req_mode(1) == 1);
	CHECK(locate_req_mode(2) == 0);
	CHECK(locate_req_duration(2) == 20);
	CHECK(locate_req_duration(1) == 50);
	CHECK(locate_req_duration(0) == 300);
	CHECK(locate_req_iface_selected(NULL, "w2v102"));
	CHECK(locate_req_iface_selected("", "w2v102"));
	CHECK(locate_req_iface_selected("w2v102", "w2v102"));
	CHECK(!locate_req_iface_selected("w2v102", "w5v102"));
	CHECK(!locate_req_iface_selected("w2v102", NULL));
	if (failures)
		return 1;
	printf("locate_req: ok\n");
	return 0;
}

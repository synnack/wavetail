#include <stdio.h>
#include "poll_sched.h"
#include "bfd_timer.h"

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "poll_sched_test: %s:%d: %s\n", __FILE__, __LINE__, #x); \
	return 1; } } while (0)

int main(void)
{
	struct poll_sched s = {0};
	CHECK(poll_sched_refresh(&s, 1000));
	CHECK(!poll_sched_refresh(&s, 1001));
	CHECK(poll_sched_next(&s, 3) == 0);
	CHECK(poll_sched_next(&s, 3) == 1);
	CHECK(poll_sched_next(&s, 3) == 2);
	CHECK(poll_sched_next(&s, 3) == -1);
	CHECK(!poll_sched_refresh(&s, 30000));
	CHECK(poll_sched_refresh(&s, 31001));
	CHECK(poll_sched_next(&s, 3) == 0);
	CHECK(poll_sched_next(&s, 0) == -1);
	CHECK(bfd_detect_ms(3, 500000) == BFD_MIN_DETECT_MS);
	CHECK(bfd_detect_ms(4, BFD_TX_USEC) == 40000);
	CHECK(bfd_detect_ms(0, 1000000) == BFD_MIN_DETECT_MS);
	puts("poll_sched tests OK");
	return 0;
}

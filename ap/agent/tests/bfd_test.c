#include <stdio.h>
#include <string.h>
#include "bfd_pkt.h"
#include "bfd_timer.h"

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "bfd_test: %s:%d: %s\n", __FILE__, __LINE__, #x); \
	return 1; } } while (0)

int main(void)
{
	uint8_t pkt[24];
	struct bfd_pkt p;
	bfd_pkt_encode(pkt, BFD_STATE_UP, true, 0x11223344, 0x55667788, 3, 500000, 500000);
	CHECK(pkt[0] == (1 << 5));
	CHECK(pkt[1] == ((BFD_STATE_UP << 6) | 0x10));
	CHECK(pkt[2] == 3 && pkt[3] == 24);
	CHECK(bfd_pkt_decode(pkt, sizeof(pkt), &p));
	CHECK(p.state == BFD_STATE_UP && p.final && !p.poll);
	CHECK(p.my_disc == 0x11223344 && p.your_disc == 0x55667788);
	CHECK(p.desired_tx_usec == 500000 && p.required_rx_usec == 500000);

	CHECK(!bfd_pkt_decode(pkt, 23, &p));
	uint8_t bad[24];
	memcpy(bad, pkt, sizeof(bad)); bad[0] = 0; CHECK(!bfd_pkt_decode(bad, sizeof(bad), &p));
	memcpy(bad, pkt, sizeof(bad)); bad[3] = 23; CHECK(!bfd_pkt_decode(bad, sizeof(bad), &p));
	memcpy(bad, pkt, sizeof(bad)); bad[3] = 25; CHECK(!bfd_pkt_decode(bad, sizeof(bad), &p));
	memcpy(bad, pkt, sizeof(bad)); bad[2] = 0; CHECK(!bfd_pkt_decode(bad, sizeof(bad), &p));
	memcpy(bad, pkt, sizeof(bad)); bad[1] |= 0x01; CHECK(!bfd_pkt_decode(bad, sizeof(bad), &p));
	memcpy(bad, pkt, sizeof(bad)); memset(&bad[4], 0, 4); CHECK(!bfd_pkt_decode(bad, sizeof(bad), &p));

	CHECK(bfd_state_transition(BFD_STATE_DOWN, BFD_STATE_DOWN) == BFD_STATE_INIT);
	CHECK(bfd_state_transition(BFD_STATE_DOWN, BFD_STATE_UP) == BFD_STATE_UP);
	CHECK(bfd_state_transition(BFD_STATE_INIT, BFD_STATE_INIT) == BFD_STATE_UP);
	CHECK(bfd_state_transition(BFD_STATE_INIT, BFD_STATE_DOWN) == BFD_STATE_INIT);
	CHECK(bfd_state_transition(BFD_STATE_UP, BFD_STATE_INIT) == BFD_STATE_UP);
	CHECK(bfd_state_transition(BFD_STATE_UP, BFD_STATE_DOWN) == BFD_STATE_DOWN);
	CHECK(bfd_state_transition(BFD_STATE_UP, BFD_STATE_ADMIN_DOWN) == BFD_STATE_DOWN);

	CHECK(bfd_detect_ms(4, 500000) == 2000);
	CHECK(bfd_detect_ms(3, 500000) == 1500);
	CHECK(bfd_detect_ms(0, 1000000) == 3000);
	CHECK(bfd_detect_ms(3, 0) == 1500);
	CHECK(bfd_detect_ms(4, 60000000) == 60000);
	puts("bfd tests OK");
	return 0;
}

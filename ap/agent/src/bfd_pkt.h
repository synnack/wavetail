#ifndef WAVETAIL_BFD_PKT_H
#define WAVETAIL_BFD_PKT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* RFC 5880 §4.1 BFD Control packet fields/§6.2 state values. */
#define BFD_STATE_ADMIN_DOWN 0
#define BFD_STATE_DOWN 1
#define BFD_STATE_INIT 2
#define BFD_STATE_UP 3

struct bfd_pkt {
	uint8_t diag;
	uint8_t state;
	bool poll;
	bool final;
	bool cpi;
	bool auth;
	uint8_t detect_mult;
	uint8_t length;
	uint32_t my_disc;
	uint32_t your_disc;
	uint32_t desired_tx_usec;
	uint32_t required_rx_usec;
};

void bfd_pkt_encode(uint8_t out[24], uint8_t state, bool final,
		    uint32_t local_disc, uint32_t remote_disc,
		    uint8_t detect_mult, uint32_t tx_usec, uint32_t rx_usec);
bool bfd_pkt_decode(const uint8_t *buf, size_t len, struct bfd_pkt *out);
uint8_t bfd_state_transition(uint8_t local_state, uint8_t remote_state);

#endif

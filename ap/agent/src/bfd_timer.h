#ifndef WAVETAIL_BFD_TIMER_H
#define WAVETAIL_BFD_TIMER_H

#include <stdint.h>

/* BFD runs in its own thread now, so use a fast single-hop async interval
 * compatible with FRR bfdd (500 ms, multiplier 3/4).  Keep a small floor for
 * timer jitter, not the old uloop-stall 40 s floor.
 * RFC 5880 §6.8.2/§6.8.4: transmission interval negotiation and detection
 * time = detect_mult * max(remote_tx, local_tx), bounded here to [0.5, 60] s. */
#define BFD_TX_USEC 500000u
#define BFD_MIN_DETECT_MS 500u

static inline uint32_t bfd_detect_ms(uint8_t detect_mult, uint32_t remote_tx_usec)
{
	uint32_t tx_usec = remote_tx_usec > BFD_TX_USEC ? remote_tx_usec : BFD_TX_USEC;
	uint64_t ms = (uint64_t)(detect_mult ? detect_mult : 3) *
		      (uint64_t)(tx_usec / 1000);
	if (ms < BFD_MIN_DETECT_MS)
		ms = BFD_MIN_DETECT_MS;
	if (ms > 60000)
		ms = 60000;
	return (uint32_t)ms;
}

#endif

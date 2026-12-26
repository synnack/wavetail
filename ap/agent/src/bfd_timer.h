#ifndef WIFICTL_BFD_TIMER_H
#define WIFICTL_BFD_TIMER_H

#include <stdint.h>

/* The agent's HTTPS control-plane calls are synchronous and can hold the
 * single uloop thread for a couple of seconds on a busy AP.  Advertise a
 * relaxed BFD interval and keep a floor on our own detection timer so a
 * control-plane stall does not tear down a healthy AP-controller session. */
#define BFD_TX_USEC 10000000u
#define BFD_MIN_DETECT_MS 40000u

static inline uint32_t bfd_detect_ms(uint8_t detect_mult, uint32_t remote_tx_usec)
{
	uint64_t ms = (uint64_t)(detect_mult ? detect_mult : 3) *
		      (uint64_t)(remote_tx_usec / 1000);
	if (ms < BFD_MIN_DETECT_MS)
		ms = BFD_MIN_DETECT_MS;
	if (ms > 60000)
		ms = 60000;
	return (uint32_t)ms;
}

#endif

#ifndef WAVETAIL_POLL_SCHED_H
#define WAVETAIL_POLL_SCHED_H

#include <stdbool.h>
#include <stdint.h>

/* Incremental interface polling for the beacon-policy sampler.  A single
 * ubus get_clients call can block for hundreds of milliseconds on a busy BSS;
 * doing every BSS in one timer callback starves BFD and makes the AP look dead
 * to the controllers.  Refresh the interface list once per cycle, then handle
 * one interface per tick. */
#define POLL_SCHED_CYCLE_MS 30000ULL

struct poll_sched {
	uint64_t cycle_ms;
	int cursor;
	bool valid;
};

static inline bool poll_sched_refresh(struct poll_sched *s, uint64_t now)
{
	if (!s->valid || now - s->cycle_ms >= POLL_SCHED_CYCLE_MS) {
		s->cycle_ms = now;
		s->cursor = 0;
		s->valid = true;
		return true;
	}
	return false;
}

static inline int poll_sched_next(struct poll_sched *s, int count)
{
	if (s->cursor >= count)
		return -1;
	return s->cursor++;
}

#endif

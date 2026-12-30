#include "bfd_pkt.h"
#include <string.h>

static uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

/* RFC 5880 §4.1 BFD Control packet format (24 bytes): version/diag,
 * state/poll/final/cpi/auth bits, detect multiplier, length, discriminators,
 * desired/required timers. */
void bfd_pkt_encode(uint8_t out[24], uint8_t state, bool final,
		    uint32_t local_disc, uint32_t remote_disc,
		    uint8_t detect_mult, uint32_t tx_usec, uint32_t rx_usec)
{
	memset(out, 0, 24);
	out[0] = 1 << 5; /* version 1, diag 0 */
	out[1] = (uint8_t)((state << 6) | (final ? 0x10 : 0));
	out[2] = detect_mult;
	out[3] = 24;
	put_be32(&out[4], local_disc);
	put_be32(&out[8], remote_disc);
	put_be32(&out[12], tx_usec);
	put_be32(&out[16], rx_usec);
	put_be32(&out[20], 0);
}

/* RFC 5880 §4.1/§6.8.6 validation and decode of a received BFD Control
 * packet; rejects bad version/length, detect-multiplier 0, multipoint, and
 * missing local discriminator. */
bool bfd_pkt_decode(const uint8_t *buf, size_t len, struct bfd_pkt *out)
{
	if (!buf || !out || len < 24)
		return false;
	if ((buf[0] >> 5) != 1)
		return false;
	uint8_t plen = buf[3];
	if (plen < 24 || plen > len)
		return false;
	if (buf[2] == 0 || (buf[1] & 0x01)) /* detect mult 0 or multipoint */
		return false;
	uint32_t my_disc = get_be32(&buf[4]);
	if (my_disc == 0)
		return false;
	out->diag = buf[0] & 0x1f;
	out->state = (buf[1] >> 6) & 3;
	out->poll = (buf[1] & 0x20) != 0;
	out->final = (buf[1] & 0x10) != 0;
	out->cpi = (buf[1] & 0x08) != 0;
	out->auth = (buf[1] & 0x04) != 0;
	out->detect_mult = buf[2];
	out->length = plen;
	out->my_disc = my_disc;
	out->your_disc = get_be32(&buf[8]);
	out->desired_tx_usec = get_be32(&buf[12]);
	out->required_rx_usec = get_be32(&buf[16]);
	return true;
}

/* RFC 5880 §6.2 BFD state machine transitions (AdminDown/Down/Init/Up). */
uint8_t bfd_state_transition(uint8_t local_state, uint8_t remote_state)
{
	if (remote_state == BFD_STATE_ADMIN_DOWN)
		return BFD_STATE_DOWN;
	if (local_state == BFD_STATE_DOWN)
		return remote_state == BFD_STATE_DOWN ? BFD_STATE_INIT : BFD_STATE_UP;
	if (local_state == BFD_STATE_INIT)
		return (remote_state == BFD_STATE_INIT || remote_state == BFD_STATE_UP)
		       ? BFD_STATE_UP : local_state;
	if (local_state == BFD_STATE_UP)
		return remote_state == BFD_STATE_DOWN ? BFD_STATE_DOWN : local_state;
	return local_state;
}

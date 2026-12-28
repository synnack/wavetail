#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "probe_pkt.h"

static uint32_t eval_bpf(const struct sock_filter *insns, int count,
			 const uint8_t *frame, size_t len)
{
	uint32_t a = 0, x = 0;
	for (int pc = 0; pc < count; ) {
		const struct sock_filter *i = &insns[pc];
		uint32_t load = 0;
		size_t off = i->k;
		switch (i->code) {
		case BPF_LD | BPF_H | BPF_ABS:
			if (off + 2 <= len)
				load = ((uint32_t)frame[off] << 8) | frame[off + 1];
			a = load; pc++; break;
		case BPF_LD | BPF_B | BPF_ABS:
			if (off < len) a = frame[off];
			pc++; break;
		case BPF_LD | BPF_H | BPF_IND:
			off = x + i->k;
			if (off + 2 <= len)
				load = ((uint32_t)frame[off] << 8) | frame[off + 1];
			a = load; pc++; break;
		case BPF_ALU | BPF_AND | BPF_K:
			a &= i->k; pc++; break;
		case BPF_ALU | BPF_LSH | BPF_K:
			a <<= i->k; pc++; break;
		case BPF_MISC | BPF_TAX:
			x = a; pc++; break;
		case BPF_JMP | BPF_JEQ | BPF_K:
			pc += 1 + (a == i->k ? i->jt : i->jf); break;
		case BPF_RET | BPF_K:
			return i->k;
		default:
			return 0;
		}
	}
	return 0;
}

int main(void)
{
	uint8_t mac[6] = { 0x02, 0x57, 0x49, 0x46, 0, 5 };
	uint8_t frame[400];
	int n = probe_build_dhcp_discover(frame, sizeof(frame), mac, 0x12345678u);
	assert(n > 0);
	assert(frame[12] == 0x08 && frame[13] == 0x00);
	const uint8_t *b = frame + 14 + 20 + 8;
	assert(b[0] == 1 && b[4] == 0x12 && b[5] == 0x34 && b[6] == 0x56 && b[7] == 0x78);
	assert(memcmp(b + 28, mac, 6) == 0);
	assert(b[236] == 99 && b[237] == 130 && b[238] == 83 && b[239] == 99);

	/* Turn the request into a matching OFFER with server/DNS options. */
	uint8_t offer[400];
	memcpy(offer, frame, (size_t)n);
	memset(offer, 0xff, 6);
	offer[6] = 0x02; offer[7] = 0; offer[8] = 0; offer[9] = 0; offer[10] = 0; offer[11] = 0xfe;
	uint8_t *ip = offer + 14;
	ip[12] = 10; ip[13] = 0; ip[14] = 100; ip[15] = 1;
	ip[16] = ip[17] = ip[18] = ip[19] = 255;
	uint8_t *udp = ip + 20;
	udp[0] = 0; udp[1] = 67; udp[2] = 0; udp[3] = 68;
	uint8_t *d = udp + 8;
	d[0] = 2;
	d[16] = 10; d[17] = 0; d[18] = 100; d[19] = 50;
	size_t opt = 240;
	d[opt++] = 53; d[opt++] = 1; d[opt++] = 2;
	d[opt++] = 54; d[opt++] = 4; d[opt++] = 10; d[opt++] = 0; d[opt++] = 100; d[opt++] = 1;
	d[opt++] = 6; d[opt++] = 4; d[opt++] = 10; d[opt++] = 0; d[opt++] = 100; d[opt++] = 2;
	d[opt++] = 255;
	uint8_t offered[4], server[4], dns[4][4];
	int dns_count = 0;
	assert(probe_parse_dhcp_reply(offer, (size_t)n, 0x12345678u, mac, 0,
				      offered, server, dns, &dns_count) == 1);
	assert(offered[0] == 10 && offered[3] == 50);
	assert(server[0] == 10 && server[3] == 1);
	assert(dns_count == 1 && dns[0][3] == 2);
	size_t offer_len = (size_t)n;

	uint8_t q[128];
	n = probe_build_dns_a(q, sizeof(q), 0x4242, "host.test");
	assert(n > 0);
	assert(q[0] == 0x42 && q[1] == 0x42);
	uint8_t resp[256];
	memset(resp, 0, sizeof(resp));
	resp[0] = 0x42; resp[1] = 0x42; resp[2] = 0x81; resp[3] = 0x80;
	resp[5] = 1; resp[7] = 1;
	memcpy(resp + 12, q + 12, (size_t)(n - 12));
	size_t roff = 12 + (size_t)(n - 12);
	resp[roff++] = 0xc0; resp[roff++] = 0x0c;
	resp[roff++] = 0; resp[roff++] = 1;
	resp[roff++] = 0; resp[roff++] = 1;
	resp[roff++] = 0; resp[roff++] = 0; resp[roff++] = 0; resp[roff++] = 60;
	resp[roff++] = 0; resp[roff++] = 4;
	resp[roff++] = 192; resp[roff++] = 0; resp[roff++] = 2; resp[roff++] = 9;
	uint8_t out[4];
	assert(probe_parse_dns_a(resp, roff, 0x4242, out) == 1);
	assert(out[0] == 192 && out[3] == 9);

	/* DHCP probe filter accepts server replies (UDP dport 68) only. */
	struct sock_filter code[16];
	int nc = probe_build_dhcp_reply_bpf(code, 16);
	assert(nc > 0);
	assert(eval_bpf(code, nc, offer, offer_len) == 0xffff);
	assert(eval_bpf(code, nc, frame, offer_len) == 0);
	uint8_t bad[400];
	memcpy(bad, offer, offer_len);
	bad[14 + 20 + 2] = 69;
	assert(eval_bpf(code, nc, bad, offer_len) == 0);
	memcpy(bad, offer, offer_len);
	bad[14 + 9] = 6;
	assert(eval_bpf(code, nc, bad, offer_len) == 0);

	struct timespec t_a = { .tv_sec = 1, .tv_nsec = 500000000 };
	struct timespec t_b = { .tv_sec = 2, .tv_nsec = 250000000 };
	assert(probe_elapsed_ms(&t_a, &t_b) == 750);
	assert(probe_elapsed_ms(&t_b, &t_a) == 0);

	/* Probe MACs must be locally administered, unicast, VLAN-scoped and
	 * distinct per AP so multiple APs do not collide on the L2 segment. */
	uint8_t hw_a[6] = { 0x6c, 0x63, 0xf8, 0x51, 0xd9, 0x51 };
	uint8_t hw_b[6] = { 0x80, 0xaf, 0xca, 0xe4, 0x19, 0xd9 };
	uint16_t tag_a = probe_ap_tag(hw_a);
	uint16_t tag_b = probe_ap_tag(hw_b);
	assert(tag_a != tag_b);
	uint8_t mac_a[6], mac_b[6], mac_vlan[6];
	probe_build_client_mac(mac_a, tag_a, 5);
	probe_build_client_mac(mac_b, tag_b, 5);
	probe_build_client_mac(mac_vlan, tag_a, 0x0102);
	assert((mac_a[0] & 1) == 0 && (mac_a[0] & 2) == 2);
	assert(memcmp(mac_a, mac_b, 6) != 0);
	assert(mac_a[4] == 0 && mac_a[5] == 5);
	assert(mac_vlan[4] == 1 && mac_vlan[5] == 2);
	printf("probe packet tests OK\n");
	return 0;
}

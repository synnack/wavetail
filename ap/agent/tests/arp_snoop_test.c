/* Host-compiled tests for the ARP/ND snooper packet module: frame parsing
 * and per-MAC capacity/eviction (sizing rule: 256 clients/radio, 8 v4 +
 * 32 v6 addresses per client). Run from tests/unit.sh. */
#include "arp_snoop_pkt.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xff);
}

static size_t build_arp(uint8_t *b, uint16_t oper, const uint8_t sha[6],
			const uint8_t spa[4], uint8_t hlen, uint8_t plen,
			uint16_t ptype)
{
	memset(b, 0, 42);
	memcpy(b + 6, sha, 6);
	b[12] = 0x08;
	b[13] = 0x06;
	uint8_t *a = b + 14;
	put16(a, 1); /* htype ethernet */
	put16(a + 2, ptype);
	a[4] = hlen;
	a[5] = plen;
	put16(a + 6, oper);
	memcpy(a + 8, sha, 6);
	memcpy(b + 28, spa, 4);
	return 42;
}

static const uint8_t mac1[6] = {0x02, 0, 0, 0, 0, 1};

static void test_arp_parse(void)
{
	uint8_t b[64];
	char mac[18], ip[46];
	const uint8_t spa[4] = {10, 0, 0, 5};
	assert(build_arp(b, 1, mac1, spa, 6, 4, 0x0800) == 42);
	assert(arp_parse_frame(b, sizeof(b), mac, sizeof(mac), ip, sizeof(ip)) == 1);
	assert(!strcmp(mac, "02:00:00:00:00:01"));
	assert(!strcmp(ip, "10.0.0.5"));

	/* Non-ARP ethertype */
	b[12] = 0x86; b[13] = 0xdd;
	assert(arp_parse_frame(b, sizeof(b), mac, sizeof(mac), ip, sizeof(ip)) == 0);
	build_arp(b, 1, mac1, spa, 6, 4, 0x0800);

	/* ARP carrying an IPv6 protocol address: no v4 binding */
	{
		uint8_t w[42];
		memset(w, 0, 42);
		memcpy(w + 6, mac1, 6);
		w[12] = 0x08; w[13] = 0x06;
		put16(w + 16, 0x86dd); /* ptype */
		w[18] = 6; w[19] = 4;
		put16(w + 20, 1); /* oper request */
		memcpy(w + 22, mac1, 6);
		memcpy(w + 28, spa, 4);
		assert(arp_parse_frame(w, 42, mac, sizeof(mac), ip, sizeof(ip)) == 0);
	}

	/* Wrong hlen/plen */
	build_arp(b, 1, mac1, spa, 8, 4, 0x0800);
	assert(arp_parse_frame(b, sizeof(b), mac, sizeof(mac), ip, sizeof(ip)) == 0);
	build_arp(b, 1, mac1, spa, 6, 16, 0x0800);
	assert(arp_parse_frame(b, sizeof(b), mac, sizeof(mac), ip, sizeof(ip)) == 0);

	/* Oper 3: not a request/reply sender binding */
	build_arp(b, 3, mac1, spa, 6, 4, 0x0800);
	assert(arp_parse_frame(b, sizeof(b), mac, sizeof(mac), ip, sizeof(ip)) == 0);

	/* Truncated */
	build_arp(b, 1, mac1, spa, 6, 4, 0x0800);
	assert(arp_parse_frame(b, 40, mac, sizeof(mac), ip, sizeof(ip)) == 0);

	/* Single 802.1Q VLAN tag on the binding bridge */
	build_arp(b, 1, mac1, spa, 6, 4, 0x0800);
	uint8_t tagged[64];
	memset(tagged, 0, sizeof(tagged));
	memcpy(tagged, b, 12);
	tagged[12] = 0x81; tagged[13] = 0x00;
	tagged[14] = 0x00; tagged[15] = 100;
	memcpy(tagged + 16, b + 12, 30);
	assert(arp_parse_frame(tagged, 46, mac, sizeof(mac), ip, sizeof(ip)) == 1);
	assert(!strcmp(mac, "02:00:00:00:00:01"));
	assert(!strcmp(ip, "10.0.0.5"));
}

static void put_ipv6(uint8_t *out, const char *hex)
{
	memset(out, 0, 16);
	for (int i = 0; i < 16; i++) {
		char byte[3] = {hex[2 * i], hex[2 * i + 1], 0};
		out[i] = (uint8_t)strtol(byte, NULL, 16);
	}
}

static size_t build_nd(uint8_t *b, uint8_t type, const uint8_t smac[6],
		       const uint8_t src6[16])
{
	memset(b, 0, 86);
	memcpy(b + 6, smac, 6);
	b[12] = 0x86; b[13] = 0xdd;
	b[14 + 6] = 58; /* next header ICMPv6 */
	memcpy(b + 14 + 8, src6, 16);
	b[14 + 40] = type;
	return 86;
}

static void test_nd_parse(void)
{
	uint8_t b[96];
	char mac[18], ip6[46];
	uint8_t src[16];
	put_ipv6(src, "fe8000000000000004aa00fffe0042c0");
	build_nd(b, 135, mac1, src);
	assert(nd_parse_frame(b, sizeof(b), mac, sizeof(mac), ip6, sizeof(ip6)) == 1);
	assert(!strcmp(mac, "02:00:00:00:00:01"));
	assert(!strcmp(ip6, "fe80:0000:0000:0000:04aa:00ff:fe00:42c0"));

	/* Unspecified source (DAD probe): no usable binding */
	uint8_t unspec[16] = {0};
	build_nd(b, 135, mac1, unspec);
	assert(nd_parse_frame(b, sizeof(b), mac, sizeof(mac), ip6, sizeof(ip6)) == 0);

	/* Wrong ICMPv6 type (Router Solicitation = 133) */
	build_nd(b, 133, mac1, src);
	assert(nd_parse_frame(b, sizeof(b), mac, sizeof(mac), ip6, sizeof(ip6)) == 0);

	/* Not IPv6 */
	build_nd(b, 135, mac1, src);
	b[12] = 0x08; b[13] = 0x06;
	assert(nd_parse_frame(b, sizeof(b), mac, sizeof(mac), ip6, sizeof(ip6)) == 0);

	/* Truncated */
	build_nd(b, 135, mac1, src);
	assert(nd_parse_frame(b, 60, mac, sizeof(mac), ip6, sizeof(ip6)) == 0);

	/* Single 802.1Q VLAN tag on the binding bridge */
	build_nd(b, 136, mac1, src);
	uint8_t tagged[96];
	memset(tagged, 0, sizeof(tagged));
	memcpy(tagged, b, 12);
	tagged[12] = 0x81; tagged[13] = 0x00;
	tagged[14] = 0x00; tagged[15] = 101;
	memcpy(tagged + 16, b + 12, 74);
	assert(nd_parse_frame(tagged, 90, mac, sizeof(mac), ip6, sizeof(ip6)) == 1);
	assert(!strcmp(mac, "02:00:00:00:00:01"));
	assert(!strcmp(ip6, "fe80:0000:0000:0000:04aa:00ff:fe00:42c0"));
}

static void rec(struct snoop_pair *t, int *n, int max, int cap,
		const char *mac, const char *addr, time_t now)
{
	snoop_record(t, n, max, cap, mac, addr, now);
}

static int count_mac(struct snoop_pair *t, int n, const char *mac)
{
	int c = 0;
	for (int i = 0; i < n; i++)
		if (!strcmp(t[i].mac, mac)) c++;
	return c;
}

static int has_pair(struct snoop_pair *t, int n, const char *mac, const char *addr)
{
	for (int i = 0; i < n; i++)
		if (!strcmp(t[i].mac, mac) && !strcmp(t[i].addr, addr)) return 1;
	return 0;
}

static void test_per_mac_cap(void)
{
	struct snoop_pair t[32];
	int n = 0;
	char m[18], a[46];
	/* One MAC filling its 8-slot cap */
	for (int i = 0; i < 12; i++) {
		snprintf(m, sizeof(m), "02:00:00:00:00:01");
		snprintf(a, sizeof(a), "10.0.0.%d", i);
		rec(t, &n, 32, 8, m, a, 1000 + i);
	}
	assert(n == 8);
	assert(count_mac(t, n, "02:00:00:00:00:01") == 8);
	/* The two oldest addresses (10.0.0.0/1) were evicted, newest kept */
	assert(!has_pair(t, n, "02:00:00:00:00:01", "10.0.0.0"));
	assert(!has_pair(t, n, "02:00:00:00:00:01", "10.0.0.1"));
	assert(has_pair(t, n, "02:00:00:00:00:01", "10.0.0.11"));
}

static void test_pair_refresh(void)
{
	struct snoop_pair t[32];
	int n = 0;
	/* DHCP renew: same pair refreshes instead of growing */
	rec(t, &n, 32, 8, "02:00:00:00:00:01", "10.0.0.5", 1000);
	rec(t, &n, 32, 8, "02:00:00:00:00:01", "10.0.0.5", 2000);
	rec(t, &n, 32, 8, "02:00:00:00:00:01", "10.0.0.5", 3000);
	assert(n == 1);
	assert(t[0].seen == 3000);
}

static void test_global_eviction(void)
{
	struct snoop_pair t[4];
	int n = 0;
	char a[46], m[18];
	/* Fill 4 macs x 1 addr each (per-mac cap 8, table max 4) */
	for (int i = 0; i < 4; i++) {
		snprintf(m, sizeof(m), "02:00:00:00:00:%02x", i + 1);
		snprintf(a, sizeof(a), "10.0.%d.1", i);
		rec(t, &n, 4, 8, m, a, 1000 + i);
	}
	assert(n == 4);
	/* A 5th mac evicts the globally oldest (mac 01, seen 1000) */
	rec(t, &n, 4, 8, "02:00:00:00:00:05", "10.0.9.9", 2000);
	assert(n == 4);
	assert(!has_pair(t, n, "02:00:00:00:00:01", "10.0.0.1"));
	assert(has_pair(t, n, "02:00:00:00:00:05", "10.0.9.9"));
}

static void test_post_cadence(void)
{
	/* New pair: due immediately. */
	assert(snoop_needs_post(1000, 0, 1000) == 1);
	/* Freshly posted pair: not due again within the interval. */
	assert(snoop_needs_post(1000, 1000, 1000 + 599) == 0);
	/* Refresh due at TTL/6. */
	assert(snoop_needs_post(1000, 1000, 1000 + SNOOP_POST_INTERVAL_S) == 1);
	/* Long-silent client: still due (until pruned), and never a crash. */
	assert(snoop_needs_post(1000, 1000, 1000 + 3600) == 1);
}

static void test_local_mac_filter(void)
{
	const char *locals[] = {"36:9e:44:96:de:cb", "6c:63:f8:51:d9:51"};
	assert(snoop_mac_in_list("36:9e:44:96:de:cb", locals, 2) == 1);
	assert(snoop_mac_in_list("36:9E:44:96:DE:CB", locals, 2) == 1);
	assert(snoop_mac_in_list("02:00:00:00:00:01", locals, 2) == 0);
	assert(snoop_mac_in_list("02:00:00:00:00:01", NULL, 0) == 0);
}

int main(void)
{
	test_arp_parse();
	test_nd_parse();
	test_local_mac_filter();
	test_per_mac_cap();
	test_pair_refresh();
	test_global_eviction();
	test_post_cadence();
	printf("arp_snoop packet tests OK\n");
	return 0;
}

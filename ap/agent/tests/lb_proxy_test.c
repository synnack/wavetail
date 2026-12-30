#include "lb_proxy_pkt.h"

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xff);
}

static void finish_ipv4(uint8_t *b)
{
	uint8_t *ip = b + 14;
	size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
	ip[10] = ip[11] = 0;
	uint32_t sum = 0;
	for (size_t i = 0; i + 1 < ihl; i += 2)
		sum += ((uint32_t)ip[i] << 8) | ip[i + 1];
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	uint16_t csum = (uint16_t)~sum;
	put16(ip + 10, csum);
}

static void finish_udp6(uint8_t *b, size_t udp_len)
{
	uint8_t *ip6 = b + 14;
	uint8_t *udp = ip6 + 40;
	udp[6] = udp[7] = 0;
	uint32_t sum = 0;
	for (int i = 0; i < 32; i += 2)
		sum += ((uint32_t)ip6[8 + i] << 8) | ip6[9 + i];
	sum += (uint32_t)((udp_len >> 16) & 0xffff);
	sum += (uint32_t)(udp_len & 0xffff);
	sum += 17;
	for (size_t i = 0; i + 1 < udp_len; i += 2)
		sum += ((uint32_t)udp[i] << 8) | udp[i + 1];
	if (udp_len & 1)
		sum += (uint32_t)udp[udp_len - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	uint16_t csum = (uint16_t)~sum;
	if (!csum)
		csum = 0xffff;
	put16(udp + 6, csum);
}

static size_t build_arp_req(uint8_t *b, const uint8_t sha[6],
			    const uint8_t spa[4], const uint8_t tpa[4])
{
	memset(b, 0, 42);
	memset(b, 0xff, 6);
	memcpy(b + 6, sha, 6);
	b[12] = 0x08;
	b[13] = 0x06;
	uint8_t *a = b + 14;
	put16(a, 1);
	put16(a + 2, 0x0800);
	a[4] = 6;
	a[5] = 4;
	put16(a + 6, 1);
	memcpy(a + 8, sha, 6);
	memcpy(a + 14, spa, 4);
	memcpy(a + 24, tpa, 4);
	return 42;
}

static size_t build_dhcp(uint8_t *b, uint8_t msgtype,
			 const uint8_t yiaddr[4], const uint8_t chaddr[6])
{
	memset(b, 0, 400);
	memset(b, 0xff, 6);
	b[6] = 0x9c; b[7] = 0x6b; b[8] = 0x00; b[9] = 0xcf; b[10] = 0x6e; b[11] = 0x06;
	b[12] = 0x08; b[13] = 0x00;
	uint8_t *ip = b + 14;
	ip[0] = 0x45;
	put16(ip + 2, 20 + 8 + 240 + 3);
	ip[8] = 64;
	ip[9] = 17;
	ip[12] = 10; ip[13] = 255; ip[14] = 5; ip[15] = 1;
	ip[16] = 255; ip[17] = 255; ip[18] = 255; ip[19] = 255;
	uint8_t *udp = ip + 20;
	put16(udp, 67);
	put16(udp + 2, 68);
	put16(udp + 4, 8 + 240 + 3);
	uint8_t *bootp = udp + 8;
	bootp[0] = 2;
	bootp[1] = 1;
	bootp[2] = 6;
	memcpy(bootp + 16, yiaddr, 4);
	memcpy(bootp + 28, chaddr, 6);
	bootp[236] = 0x63; bootp[237] = 0x82; bootp[238] = 0x53; bootp[239] = 0x63;
	bootp[240] = 53; bootp[241] = 1; bootp[242] = msgtype;
	bootp[243] = 255;
	finish_ipv4(b);
	return 14 + 20 + 8 + 243;
}

static void set_nd_checksum(uint8_t *b, size_t icmp_len);

static size_t build_nd(uint8_t *b, uint8_t type, const uint8_t eth_src[6],
		       const uint8_t src6[16], const uint8_t dst6[16],
		       const uint8_t target6[16], uint8_t opt_type, const uint8_t opt_mac[6])
{
	memset(b, 0, 256);
	memset(b, 0x33, 6);
	memset(b + 6, 0, 6);
	memcpy(b + 6, eth_src, 6);
	b[12] = 0x86;
	b[13] = 0xdd;
	uint8_t *ip6 = b + 14;
	ip6[0] = 0x60;
	ip6[6] = 58;
	ip6[7] = 255;
	memcpy(ip6 + 8, src6, 16);
	memcpy(ip6 + 24, dst6, 16);
	uint8_t *icmp = ip6 + 40;
	icmp[0] = type;
	size_t icmp_len;
	if (type == 135 || type == 136) {
		memcpy(icmp + 8, target6, 16);
		icmp_len = 24;
	} else {
		icmp_len = 8;
	}
	if (opt_mac) {
		icmp[icmp_len] = opt_type;
		icmp[icmp_len + 1] = 1;
		memcpy(icmp + icmp_len + 2, opt_mac, 6);
		icmp_len += 8;
	}
	put16(ip6 + 4, (uint16_t)icmp_len);
	set_nd_checksum(b, icmp_len);
	return 14 + 40 + icmp_len;
}

static void fill_v6_solicited_dst(const uint8_t target[16], uint8_t out[16])
{
	memset(out, 0, 16);
	out[0] = 0xff; out[1] = 0x02;
	out[11] = 0x01; out[12] = 0xff;
	out[13] = target[13];
	out[14] = target[14];
	out[15] = target[15];
}

static void set_nd_checksum(uint8_t *b, size_t icmp_len)
{
	uint8_t *ip6 = b + 14;
	uint8_t *icmp = ip6 + 40;
	icmp[2] = 0;
	icmp[3] = 0;
	uint16_t csum = lb_icmp6_checksum(ip6 + 8, ip6 + 24, icmp, icmp_len);
	icmp[2] = (uint8_t)(csum >> 8);
	icmp[3] = (uint8_t)(csum & 0xff);
}

static void test_large_local_mac_set(void)
{
	static struct lb_table big;
	static uint8_t dsts[LB_MAX_LOCAL_MACS][6];
	lb_table_init(&big);
	const uint8_t router_mac[6] = {0x9c,0x6b,0x00,0xcf,0x6e,0x06};
	lb_add_uplink_mac(&big, router_mac);
	for (int i = 0; i < AP_MAX_STAS; i++) {
		uint8_t mac[6] = {
			0x02, 0x10, (uint8_t)(i >> 8), (uint8_t)i, 0x00, 0x01
		};
		lb_add_local_mac(&big, mac);
	}
	assert(big.local_mac_count == AP_MAX_STAS);
	uint8_t ra_buf[128];
	memset(ra_buf, 0, sizeof(ra_buf));
	memset(ra_buf, 0x33, 6);
	memcpy(ra_buf + 6, router_mac, 6);
	ra_buf[12] = 0x86; ra_buf[13] = 0xdd;
	ra_buf[14] = 0x60; ra_buf[18] = 0; ra_buf[19] = 16;
	ra_buf[20] = 58; ra_buf[21] = 255;
	const uint8_t ra_src[16] = {
		0xfe,0x80,0,0,0,0,0,0,0x9e,0x6b,0x00,0xff,0xfe,0xcf,0x6e,0x06
	};
	uint8_t ra_dst[16] = {0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
	memcpy(ra_buf + 14 + 8, ra_src, 16);
	memcpy(ra_buf + 14 + 24, ra_dst, 16);
	ra_buf[54] = 134;
	set_nd_checksum(ra_buf, 16);
	bool is_ra = false;
	int n = lb_nd_multicast_relay_targets(&big, ra_buf, 54 + 16, dsts,
					     LB_MAX_LOCAL_MACS, &is_ra);
	assert(is_ra);
	assert(n == AP_MAX_STAS);
	assert(n > 512);
}

static size_t build_dhcp4_req(uint8_t *b, const uint8_t chaddr[6])
{
	memset(b, 0, 400);
	memset(b, 0xff, 6);
	memcpy(b + 6, chaddr, 6);
	b[12] = 0x08; b[13] = 0x00;
	uint8_t *ip = b + 14;
	ip[0] = 0x45;
	put16(ip + 2, 20 + 8 + 248);
	ip[8] = 64; ip[9] = 17;
	ip[12] = 0; ip[13] = 0; ip[14] = 0; ip[15] = 0;
	ip[16] = 255; ip[17] = 255; ip[18] = 255; ip[19] = 255;
	uint8_t *udp = ip + 20;
	put16(udp, 68); put16(udp + 2, 67); put16(udp + 4, 8 + 248);
	uint8_t *bootp = udp + 8;
	bootp[0] = 1; bootp[1] = 1; bootp[2] = 6;
	memcpy(bootp + 28, chaddr, 6);
	bootp[236] = 0x63; bootp[237] = 0x82; bootp[238] = 0x53; bootp[239] = 0x63;
	bootp[240] = 53; bootp[241] = 1; bootp[242] = 1;
	bootp[243] = 55; bootp[244] = 2; bootp[245] = 1; bootp[246] = 3;
	bootp[247] = 255;
	return 14 + 20 + 8 + 248;
}

static size_t build_dhcp6(uint8_t *b, uint8_t msgtype, const uint8_t mac[6])
{
	memset(b, 0, 400);
	memset(b, 0x33, 6);
	memcpy(b + 6, mac, 6);
	b[12] = 0x86; b[13] = 0xdd;
	uint8_t *ip6 = b + 14;
	ip6[0] = 0x60;
	ip6[6] = 17; ip6[7] = 64;
	uint8_t src[16] = {0xfe,0x80,0,0,0,0,0,0,0x02,0,0,0xff,0xfe,0,0,1};
	uint8_t dst[16] = {0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0x01,0,0x02};
	memcpy(ip6 + 8, src, 16);
	memcpy(ip6 + 24, dst, 16);
	uint8_t *udp = ip6 + 40;
	uint16_t sp = msgtype == 7 ? 547 : 546;
	uint16_t dp = msgtype == 7 ? 546 : 547;
	put16(udp, sp); put16(udp + 2, dp);
	uint8_t *msg = udp + 8;
	msg[0] = msgtype;
	/* client-id option 1: DUID-LL type 3, hwtype 1, MAC */
	msg[4] = 0; msg[5] = 1; msg[6] = 0; msg[7] = 10;
	msg[8] = 0; msg[9] = 3; msg[10] = 0; msg[11] = 1;
	memcpy(msg + 12, mac, 6);
	size_t mlen = 4 + 4 + 10;
	put16(udp + 4, (uint16_t)(8 + mlen));
	put16(ip6 + 4, (uint16_t)(8 + mlen));
	finish_udp6(b, 8 + mlen);
	return 14 + 40 + 8 + mlen;
}

static size_t build_mdns(uint8_t *b, const uint8_t src_mac[6], int response)
{
	memset(b, 0, 512);
	b[0] = 0x01; b[1] = 0x00; b[2] = 0x5e; b[3] = 0; b[4] = 0; b[5] = 0xfb;
	memcpy(b + 6, src_mac, 6);
	b[12] = 0x08; b[13] = 0x00;
	uint8_t *ip = b + 14;
	ip[0] = 0x45; ip[8] = 64; ip[9] = 17;
	uint8_t *udp = ip + 20;
	put16(udp, 5353); put16(udp + 2, 5353);
	uint8_t *dns = udp + 8;
	dns[2] = response ? 0x84 : 0x00; dns[3] = 0;
	dns[4] = 0; dns[5] = 1;
	dns[6] = 0; dns[7] = response ? 1 : 0;
	size_t off = 12;
	const char *parts[3] = {"_ipp", "_tcp", "local"};
	for (int i = 0; i < 3; i++) {
		size_t l = strlen(parts[i]);
		dns[off++] = (uint8_t)l;
		memcpy(dns + off, parts[i], l); off += l;
	}
	dns[off++] = 0;
	dns[off++] = 0; dns[off++] = 12; dns[off++] = 0; dns[off++] = 1;
	if (response) {
		/* PTR answer owner compressed to question, target instance name */
		dns[off++] = 0xc0; dns[off++] = 12;
		dns[off++] = 0; dns[off++] = 12; dns[off++] = 0; dns[off++] = 1;
		dns[off++] = 0; dns[off++] = 0; dns[off++] = 0; dns[off++] = 120;
		size_t rdlen_at = off; off += 2;
		size_t rstart = off;
		const char *inst = "Kyocera";
		dns[off++] = (uint8_t)strlen(inst);
		memcpy(dns + off, inst, strlen(inst)); off += strlen(inst);
		dns[off++] = 0xc0; dns[off++] = 12;
		put16(dns + rdlen_at, (uint16_t)(off - rstart));
	}
	size_t dlen = off;
	put16(udp + 4, (uint16_t)(8 + dlen));
	put16(ip + 2, (uint16_t)(20 + 8 + dlen));
	return 14 + 20 + 8 + dlen;
}

static bool test_has_bytes(const uint8_t *hay, size_t hlen,
			   const void *needle, size_t nlen)
{
	if (!nlen || nlen > hlen) return false;
	for (size_t i = 0; i + nlen <= hlen; i++)
		if (!memcmp(hay + i, needle, nlen)) return true;
	return false;
}

static int test_count_dhcpv4_opt(const uint8_t *b, size_t n, uint8_t want)
{
	if (n < 14 + 20 + 8 + 240) return -1;
	const uint8_t *ip = b + 14;
	size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
	const uint8_t *udp = ip + ihl;
	const uint8_t *bootp = udp + 8;
	size_t end = (size_t)((udp[4] << 8) | udp[5]) - 8;
	size_t pos = 240, count = 0;
	while (pos < end) {
		uint8_t code = bootp[pos++];
		if (code == 0) continue;
		if (code == 255) break;
		if (pos >= end) break;
		uint8_t l = bootp[pos++];
		if (pos + l > end) break;
		if (code == want) count++;
		pos += l;
	}
	return (int)count;
}

static int test_count_dhcpv6_opt(const uint8_t *b, size_t n, uint16_t want)
{
	if (n < 14 + 40 + 8 + 4) return -1;
	const uint8_t *udp = b + 14 + 40;
	const uint8_t *msg = udp + 8;
	size_t end = (size_t)((udp[4] << 8) | udp[5]) - 8;
	size_t off = 4, count = 0;
	while (off + 4 <= end) {
		uint16_t code = (uint16_t)((msg[off] << 8) | msg[off + 1]);
		uint16_t l = (uint16_t)((msg[off + 2] << 8) | msg[off + 3]);
		if (off + 4 + l > end) break;
		if (code == want) count++;
		off += 4 + l;
	}
	return (int)count;
}

int main(void)
{
	static struct lb_table t;
	lb_table_init(&t);

	const uint8_t client_mac[6] = {0x02,0x00,0x00,0x00,0x00,0x96};
	const uint8_t client2_mac[6] = {0x02,0x00,0x00,0x00,0x00,0x97};
	const uint8_t wired_mac[6] = {0x02,0x00,0x00,0x00,0x00,0xaa};
	const uint8_t wired2_mac[6] = {0x02,0x00,0x00,0x00,0x00,0xbb};
	const uint8_t router_mac[6] = {0x9c,0x6b,0x00,0xcf,0x6e,0x06};
	const uint8_t client_ip[4] = {10,255,5,179};
	const uint8_t client2_ip[4] = {10,255,5,210};
	const uint8_t gw_ip[4] = {10,255,5,1};
	const uint8_t ap_ip[4] = {10,255,5,43};
	const uint8_t wired_ip[4] = {10,255,5,91};
	const uint8_t unknown_ip[4] = {10,255,5,250};

	lb_add_local_mac(&t, client_mac);
	lb_add_local_mac(&t, client2_mac);
	lb_add_uplink_mac(&t, router_mac);
	lb_add_local_v4(&t, ap_ip);
	const uint8_t ap_ll[16] = {0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,0x43};
	const uint8_t ap_global[16] = {0x2a,0x10,0x37,0x81,0x3e,0xc7,0,5,0,0,0,0,0,0,0,0x43};
	lb_add_local_v6(&t, ap_ll);
	lb_add_local_v6(&t, ap_global);

	uint8_t buf[512], out[256];
	size_t olen = 0;
	time_t now = 1000;

	/* Client ARP request for gateway learns sender, no proxy reply. */
	assert(build_arp_req(buf, client_mac, client_ip, gw_ip) == 42);
	assert(lb_handle_arp_frame(&t, buf, 42, out, sizeof(out), &olen, now) == 0);
	assert(lb_lookup_v4(&t, client_ip, now) != NULL);

	/* Client ARP probe/request for its own address must not loop back. */
	assert(build_arp_req(buf, client_mac, client_ip, client_ip) == 42);
	assert(lb_handle_arp_frame(&t, buf, 42, out, sizeof(out), &olen, now) == 0);

	/* Wired ARP request for known wireless client gets unicast proxy reply. */
	assert(build_arp_req(buf, wired_mac, wired_ip, client_ip) == 42);
	assert(lb_handle_arp_frame(&t, buf, 42, out, sizeof(out), &olen, now) == 1);
	assert(olen == 42);
	assert(!memcmp(out, wired_mac, 6));
	assert(!memcmp(out + 6, client_mac, 6));
	uint16_t op = 0;
	uint8_t sha[6], spa[4], tha[6], tpa[4];
	assert(lb_parse_arp(out, olen, &op, sha, spa, tha, tpa));
	assert(op == 2);
	assert(!memcmp(sha, client_mac, 6));
	assert(!memcmp(spa, client_ip, 4));
	assert(!memcmp(tha, wired_mac, 6));
	assert(!memcmp(tpa, wired_ip, 4));

	/* Unknown target, AP local IP, non-local target: no reply. */
	assert(build_arp_req(buf, wired_mac, wired_ip, unknown_ip) == 42);
	assert(lb_handle_arp_frame(&t, buf, 42, out, sizeof(out), &olen, now) == 0);
	lb_learn_v4(&t, ap_ip, client_mac, now);
	assert(build_arp_req(buf, wired_mac, wired_ip, ap_ip) == 42);
	assert(lb_handle_arp_frame(&t, buf, 42, out, sizeof(out), &olen, now) == 0);
	lb_learn_v4(&t, unknown_ip, wired2_mac, now);
	assert(lb_lookup_v4(&t, unknown_ip, now) == NULL); /* non-local MAC ignored */
	assert(build_arp_req(buf, wired_mac, wired_ip, unknown_ip) == 42);
	assert(lb_handle_arp_frame(&t, buf, 42, out, sizeof(out), &olen, now) == 0);
	uint8_t zero_ip[4] = {0,0,0,0};
	lb_learn_v4(&t, client_ip, client_mac, now);
	/* Another host's ARP probe for the client's address is answered. */
	assert(build_arp_req(buf, wired_mac, zero_ip, client_ip) == 42);
	assert(lb_handle_arp_frame(&t, buf, 42, out, sizeof(out), &olen, now) == 1);
	assert(!memcmp(out, wired_mac, 6));
	assert(!memcmp(out + 6, client_mac, 6));
	/* The client's own ARP probe must not loop back to itself. */
	assert(build_arp_req(buf, client_mac, zero_ip, client_ip) == 42);
	assert(lb_handle_arp_frame(&t, buf, 42, out, sizeof(out), &olen, now) == 0);

	/* DHCP ACK learns IPv4; OFFER does not. */
	size_t dn = build_dhcp(buf, 5, client2_ip, client2_mac);
	assert(lb_handle_dhcp_frame(&t, buf, dn, now) == 1);
	assert(lb_lookup_v4(&t, client2_ip, now) != NULL);
	const uint8_t tmp_ip[4] = {10,255,5,211};
	dn = build_dhcp(buf, 2, tmp_ip, client2_mac);
	assert(lb_handle_dhcp_frame(&t, buf, dn, now) == 0);
	assert(lb_lookup_v4(&t, tmp_ip, now) == NULL);
	/* Truncated DHCP ACK ignored. */
	dn = build_dhcp(buf, 5, tmp_ip, client2_mac);
	assert(lb_handle_dhcp_frame(&t, buf, dn - 50, now) == 0);
	uint8_t mtype = 0, yi[4], ch[6];
	/* UDP length exactly 248 (BOOTP header, no options) must not parse
	 * trailing option bytes past the UDP payload. */
	dn = build_dhcp(buf, 5, tmp_ip, client2_mac);
	put16(buf + 14 + 2, 20 + 248);      /* IP total length */
	put16(buf + 14 + 20 + 4, 248);      /* UDP length */
	assert(lb_parse_dhcp_reply(buf, dn, &mtype, yi, ch) == false);
	/* IP total length larger than captured frame is rejected. */
	dn = build_dhcp(buf, 5, tmp_ip, client2_mac);
	put16(buf + 14 + 2, 600);
	assert(lb_parse_dhcp_reply(buf, dn, &mtype, yi, ch) == false);
	/* Corrupt IPv4 header or nonzero invalid UDP checksum is rejected. */
	dn = build_dhcp(buf, 5, tmp_ip, client2_mac);
	buf[14 + 10] ^= 1;
	assert(lb_parse_dhcp_reply(buf, dn, &mtype, yi, ch) == false);
	dn = build_dhcp(buf, 5, tmp_ip, client2_mac);
	put16(buf + 14 + 20 + 6, 0x1234);
	assert(lb_parse_dhcp_reply(buf, dn, &mtype, yi, ch) == false);
	/* Non-local DHCP chaddr does not enter the binding table. */
	const uint8_t nonlocal_ip[4] = {10,255,5,212};
	const uint8_t nonlocal_mac[6] = {0x02,0x00,0x00,0x00,0x00,0xee};
	dn = build_dhcp(buf, 5, nonlocal_ip, nonlocal_mac);
	assert(lb_handle_dhcp_frame(&t, buf, dn, now) == 0);
	assert(lb_lookup_v4(&t, nonlocal_ip, now) == NULL);

	/* IPv6: client DAD NS learns target -> MAC. */
	const uint8_t client_ll[16] = {0xfe,0x80,0,0,0,0,0,0,0x00,0x00,0x00,0xff,0xfe,0x00,0x00,0x96};
	const uint8_t client_global[16] = {0x2a,0x10,0x37,0x81,0x3e,0xc7,0,5,0,0,0xff,0xfe,0x00,0x00,0x00,0x96};
	const uint8_t wired_ll[16] = {0xfe,0x80,0,0,0,0,0,0,0x00,0x00,0x00,0xff,0xfe,0x00,0x00,0xaa};
	const uint8_t client2_ll[16] = {0xfe,0x80,0,0,0,0,0,0,0x00,0x00,0x00,0xff,0xfe,0x00,0x00,0x97};
	uint8_t unspec[16] = {0};
	uint8_t sn_dst[16];
	fill_v6_solicited_dst(client_global, sn_dst);
	size_t n = build_nd(buf, 135, client_mac, unspec, sn_dst,
			    client_global, 0, NULL);
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 0);
	assert(lb_lookup_v6(&t, client_global, now) != NULL);

	/* DAD NS carrying an SLLAO violates RFC 4862 §5.4.2 and is rejected. */
	n = build_nd(buf, 135, client_mac, unspec, sn_dst,
		     client_global, 1, client_mac);
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 0);

	/* Another host's DAD probe for the client's address is proxied with
	 * Solicited=0, Override=0 and the all-nodes multicast destination. */
	n = build_nd(buf, 135, wired_mac, unspec, sn_dst,
		     client_global, 0, NULL);
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 1);
	assert(!memcmp(out, (const uint8_t[]){0x33,0x33,0,0,0,1}, 6));
	assert(!memcmp(out + 6, client_mac, 6));
	assert(out[14 + 40 + 4] == 0x00);
	assert(!memcmp(out + 14 + 24,
		       (const uint8_t[]){0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,1}, 16));

	/* Client NS for its own address (non-DAD) must not loop back. */
	n = build_nd(buf, 135, client_mac, client_ll, sn_dst,
		     client_global, 1, client_mac);
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 0);

	/* Client RS learns link-local binding. */
	n = build_nd(buf, 133, client_mac, client_ll, sn_dst, NULL, 1, client_mac);
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 0);
	assert(lb_lookup_v6(&t, client_ll, now) != NULL);

	/* Wired NS for known wireless client gets unicast NA with valid checksum. */
	fill_v6_solicited_dst(client_global, sn_dst);
	n = build_nd(buf, 135, wired_mac, wired_ll, sn_dst,
		     client_global, 1, wired_mac);
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 1);
	assert(olen == 14 + 40 + 32);
	assert(!memcmp(out, wired_mac, 6));
	assert(!memcmp(out + 6, client_mac, 6));
	uint8_t type = 0, eth_src[6], src6[16], dst6[16], target6[16], lladdr[6];
	bool has_ll = false;
	assert(lb_parse_nd(out, olen, &type, eth_src, src6, dst6, target6, lladdr, &has_ll));
	assert(type == 136);
	assert(!memcmp(src6, client_global, 16));
	assert(!memcmp(dst6, wired_ll, 16));
	assert(!memcmp(target6, client_global, 16));
	assert(has_ll && !memcmp(lladdr, client_mac, 6));
	const uint8_t *icmp = out + 14 + 40;
	assert(icmp[0] == 136 && icmp[1] == 0);
	/* Solicited=1, proxy Override=0 (RFC 4861 §7.2.8). */
	assert(icmp[4] == 0x40 && icmp[5] == 0 && icmp[6] == 0 && icmp[7] == 0);
	assert(lb_icmp6_checksum(src6, dst6, icmp, 32) == 0);

	/* Wireless NS for another wireless client is also proxied. */
	n = build_nd(buf, 135, client2_mac, client2_ll, sn_dst,
		     client_global, 1, client2_mac);
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 1);
	assert(!memcmp(out, client2_mac, 6));
	assert(!memcmp(out + 6, client_mac, 6));

	/* NS for local AP IPv6 address and unknown target: no reply. */
	n = build_nd(buf, 135, wired_mac, wired_ll, sn_dst,
		     ap_global, 1, wired_mac);
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 0);
	uint8_t unknown6[16] = {0x2a,0x10,0x37,0x81,0x3e,0xc7,0,5,0,0,0,0,0,0,0,0xfe};
	fill_v6_solicited_dst(unknown6, sn_dst);
	n = build_nd(buf, 135, wired_mac, wired_ll, sn_dst,
		     unknown6, 1, wired_mac);
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 0);

	/* NA learns target -> TLLAO MAC. */
	const uint8_t client2_global[16] = {0x2a,0x10,0x37,0x81,0x3e,0xc7,0,5,0,0,0xff,0xfe,0x00,0x00,0x00,0x97};
	uint8_t dst_all[16] = {0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
	n = build_nd(buf, 136, client2_mac, client2_global, dst_all,
		     client2_global, 2, client2_mac);
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 0);
	assert(lb_lookup_v6(&t, client2_global, now) != NULL);

	/* Multicast RA relay targets: only genuine upstream RAs go to local
	 * wireless clients; NA multicast is relayed to all except the sender. */
	uint8_t dsts[LB_MAX_LOCAL_MACS][6];
	bool is_ra = false;
	uint8_t ra_buf[128];
	memset(ra_buf, 0, sizeof(ra_buf));
	memset(ra_buf, 0x33, 6);
	memcpy(ra_buf + 6, router_mac, 6);
	ra_buf[12] = 0x86; ra_buf[13] = 0xdd;
	ra_buf[14] = 0x60; ra_buf[18] = 0; ra_buf[19] = 16;
	ra_buf[20] = 58; ra_buf[21] = 255;
	const uint8_t ra_src[16] = {0xfe,0x80,0,0,0,0,0,0,0x9e,0x6b,0x00,0xff,0xfe,0xcf,0x6e,0x06};
	uint8_t ra_dst[16] = {0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
	memcpy(ra_buf + 14 + 8, ra_src, 16);
	memcpy(ra_buf + 14 + 24, ra_dst, 16);
	ra_buf[54] = 134;
	set_nd_checksum(ra_buf, 16);
	int nrel = lb_nd_multicast_relay_targets(&t, ra_buf, 54 + 16, dsts,
						 LB_MAX_LOCAL_MACS, &is_ra);
	assert(nrel == 2 && is_ra);
	/* RA from a local wireless client is not an upstream RA. */
	memcpy(ra_buf + 6, client_mac, 6);
	nrel = lb_nd_multicast_relay_targets(&t, ra_buf, 54 + 16, dsts,
					     LB_MAX_LOCAL_MACS, &is_ra);
	assert(nrel == 0);
	/* Unicast RA is forwarded by the bridge normally, not relayed. */
	memcpy(ra_buf, client_mac, 6);
	nrel = lb_nd_multicast_relay_targets(&t, ra_buf, 54 + 16, dsts,
					     LB_MAX_LOCAL_MACS, &is_ra);
	assert(nrel == 0);
	/* RA validation: bad checksum, hop limit, link-local source, or
	 * non-uplink source MAC must not relay. */
	uint8_t ra_bad[128];
	memcpy(ra_bad, ra_buf, 54 + 16);
	ra_bad[54 + 2] ^= 0xff;
	assert(lb_nd_multicast_relay_targets(&t, ra_bad, 54 + 16, dsts,
					     LB_MAX_LOCAL_MACS, &is_ra) == 0);
	memcpy(ra_bad, ra_buf, 54 + 16);
	ra_bad[14 + 7] = 64;
	assert(lb_nd_multicast_relay_targets(&t, ra_bad, 54 + 16, dsts,
					     LB_MAX_LOCAL_MACS, &is_ra) == 0);
	memcpy(ra_bad, ra_buf, 54 + 16);
	ra_bad[14 + 8] = 0x20; /* global source, not link-local */
	ra_bad[14 + 9] = 0x01;
	set_nd_checksum(ra_bad, 16);
	assert(lb_nd_multicast_relay_targets(&t, ra_bad, 54 + 16, dsts,
					     LB_MAX_LOCAL_MACS, &is_ra) == 0);
	memcpy(ra_bad, ra_buf, 54 + 16);
	memcpy(ra_bad + 6, wired2_mac, 6); /* known neither local nor uplink */
	assert(lb_nd_multicast_relay_targets(&t, ra_bad, 54 + 16, dsts,
					     LB_MAX_LOCAL_MACS, &is_ra) == 0);

	/* Client-originated multicast NA is already flooded to wired by the
	 * bridge; do not relay it to other wireless clients. */
	uint8_t na_buf[128];
	memset(na_buf, 0, sizeof(na_buf));
	memset(na_buf, 0x33, 6);
	memcpy(na_buf + 6, client2_mac, 6);
	na_buf[12] = 0x86; na_buf[13] = 0xdd;
	na_buf[14] = 0x60; na_buf[18] = 0; na_buf[19] = 24;
	na_buf[20] = 58; na_buf[21] = 255;
	memcpy(na_buf + 14 + 8, client2_global, 16);
	uint8_t na_dst[16] = {0xff,0x02,0,0,0,0,0,0,0,0,0,1,0xff,0,0,0x97};
	memcpy(na_buf + 14 + 24, na_dst, 16);
	memcpy(na_buf + 54 + 8, client2_global, 16);
	na_buf[54] = 136;
	set_nd_checksum(na_buf, 24);
	nrel = lb_nd_multicast_relay_targets(&t, na_buf, 54 + 24, dsts,
					     LB_MAX_LOCAL_MACS, &is_ra);
	assert(nrel == 0);
	/* Upstream/wired multicast NA is relayed to all local wireless clients. */
	memcpy(na_buf + 6, router_mac, 6);
	nrel = lb_nd_multicast_relay_targets(&t, na_buf, 54 + 24, dsts,
					     LB_MAX_LOCAL_MACS, &is_ra);
	assert(nrel == 2 && !is_ra);
	/* NA from a MAC not known local or uplink is not relayed. */
	memcpy(na_buf + 6, wired2_mac, 6);
	nrel = lb_nd_multicast_relay_targets(&t, na_buf, 54 + 24, dsts,
					     LB_MAX_LOCAL_MACS, &is_ra);
	assert(nrel == 0);

	/* DHCP broadcast replies: parse OFFER/ACK/NAK for targeted relay. */
	dn = build_dhcp(buf, 2, tmp_ip, client2_mac);
	assert(lb_parse_dhcp_reply(buf, dn, &mtype, yi, ch));
	assert(mtype == 2 && !memcmp(yi, tmp_ip, 4) && !memcmp(ch, client2_mac, 6));
	dn = build_dhcp(buf, 5, client2_ip, client2_mac);
	assert(lb_parse_dhcp_reply(buf, dn, &mtype, yi, ch));
	assert(mtype == 5);
	dn = build_dhcp(buf, 6, tmp_ip, client2_mac);
	assert(lb_parse_dhcp_reply(buf, dn, &mtype, yi, ch));
	assert(mtype == 6);

	/* ARP SHA must match Ethernet source. */
	const uint8_t conflict_ip[4] = {10,255,5,220};
	uint8_t arp_bad[64];
	build_arp_req(arp_bad, client_mac, conflict_ip, gw_ip);
	memcpy(arp_bad + 14 + 8, client2_mac, 6); /* SHA != Ethernet src */
	assert(lb_handle_arp_frame(&t, arp_bad, 42, out, sizeof(out), &olen, now) == 0);
	assert(lb_lookup_v4(&t, conflict_ip, now) == NULL);
	/* IP->MAC conflicts are rejected for ARP/ND, but trusted DHCP ACK may rebind. */
	build_arp_req(arp_bad, client_mac, conflict_ip, gw_ip);
	assert(lb_handle_arp_frame(&t, arp_bad, 42, out, sizeof(out), &olen, now) == 0);
	assert(lb_lookup_v4(&t, conflict_ip, now) != NULL);
	assert(!memcmp(lb_lookup_v4(&t, conflict_ip, now)->mac, client_mac, 6));
	build_arp_req(arp_bad, client2_mac, conflict_ip, gw_ip);
	assert(lb_handle_arp_frame(&t, arp_bad, 42, out, sizeof(out), &olen, now) == 0);
	assert(!memcmp(lb_lookup_v4(&t, conflict_ip, now)->mac, client_mac, 6));
	dn = build_dhcp(buf, 5, conflict_ip, client2_mac);
	assert(lb_handle_dhcp_frame(&t, buf, dn, now) == 1);
	assert(!memcmp(lb_lookup_v4(&t, conflict_ip, now)->mac, client2_mac, 6));

	/* ND hop limit, checksum, and SLLAO/Ethernet-source consistency. */
	n = build_nd(buf, 135, wired_mac, wired_ll, sn_dst,
		     client_global, 1, wired_mac);
	buf[14 + 7] = 64;
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 0);
	n = build_nd(buf, 135, wired_mac, wired_ll, sn_dst,
		     client_global, 1, wired_mac);
	buf[14 + 40 + 2] ^= 0xff;
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 0);
	n = build_nd(buf, 135, wired_mac, wired_ll, sn_dst,
		     client_global, 1, wired2_mac); /* SLLAO mismatch */
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 0);

	/* ND parser validates IPv6 payload length and ICMPv6 code. */
	n = build_nd(buf, 135, wired_mac, wired_ll, sn_dst,
		     client_global, 1, wired_mac);
	put16(buf + 14 + 4, 12); /* too short for NS target+option */
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 0);
	n = build_nd(buf, 135, wired_mac, wired_ll, sn_dst,
		     client_global, 1, wired_mac);
	buf[14 + 40 + 1] = 1; /* nonzero ICMPv6 code */
	assert(lb_handle_nd_frame(&t, buf, n, out, sizeof(out), &olen, now) == 0);
	/* Short RA/NA payloads are not relayed. */
	ra_buf[19] = 8;
	assert(lb_nd_multicast_relay_targets(&t, ra_buf, 54 + 8, dsts,
					     LB_MAX_LOCAL_MACS, &is_ra) == 0);
	na_buf[19] = 16;
	assert(lb_nd_multicast_relay_targets(&t, na_buf, 54 + 16, dsts,
					     LB_MAX_LOCAL_MACS, &is_ra) == 0);

	/* EUI-64 address for client_mac cannot be claimed by client2_mac,
	 * even before it is bound. */
	struct lb_table t2;
	lb_table_init(&t2);
	lb_add_local_mac(&t2, client_mac);
	lb_add_local_mac(&t2, client2_mac);
	uint8_t eui_new[16] = {0x2a,0x10,0x37,0x81,0x3e,0xc7,0,6,
			       0x00,0x00,0x00,0xff,0xfe,0x00,0x00,0x96};
	uint8_t some_dst[16];
	fill_v6_solicited_dst(ap_global, some_dst);
	n = build_nd(buf, 135, client2_mac, eui_new, some_dst,
		     ap_global, 1, client2_mac);
	assert(lb_handle_nd_frame(&t2, buf, n, out, sizeof(out), &olen, now) == 0);
	assert(lb_lookup_v6(&t2, eui_new, now) == NULL);
	n = build_nd(buf, 135, client_mac, eui_new, some_dst,
		     ap_global, 1, client_mac);
	assert(lb_handle_nd_frame(&t2, buf, n, out, sizeof(out), &olen, now) == 0);
	assert(lb_lookup_v6(&t2, eui_new, now) != NULL);
	assert(!memcmp(lb_lookup_v6(&t2, eui_new, now)->mac, client_mac, 6));
	/* Privacy-style address conflict is rejected, then relearned after TTL. */
	uint8_t priv6[16] = {0x2a,0x10,0x37,0x81,0x3e,0xc7,0,5,
			     0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0};
	n = build_nd(buf, 135, client_mac, priv6, some_dst,
		     ap_global, 1, client_mac);
	assert(lb_handle_nd_frame(&t2, buf, n, out, sizeof(out), &olen, now) == 0);
	assert(lb_lookup_v6(&t2, priv6, now) != NULL);
	n = build_nd(buf, 135, client2_mac, priv6, some_dst,
		     ap_global, 1, client2_mac);
	assert(lb_handle_nd_frame(&t2, buf, n, out, sizeof(out), &olen, now) == 0);
	assert(!memcmp(lb_lookup_v6(&t2, priv6, now)->mac, client_mac, 6));
	time_t later = now + LB_BINDING_TTL_S + 1;
	n = build_nd(buf, 135, client2_mac, priv6, some_dst,
		     ap_global, 1, client2_mac);
	assert(lb_handle_nd_frame(&t2, buf, n, out, sizeof(out), &olen, later) == 0);
	assert(lb_lookup_v6(&t2, priv6, later) != NULL);
	assert(!memcmp(lb_lookup_v6(&t2, priv6, later)->mac, client2_mac, 6));

	/* Per-MAC IPv6 cap: one client cannot fill the binding table.
	 * The sizing rule allows up to 32 ND entries per client. */
	uint8_t v6tmp[16];
	for (int i = 0; i < 40; i++) {
		memset(v6tmp, 0, sizeof(v6tmp));
		v6tmp[0] = 0x2a; v6tmp[1] = 0x10;
		v6tmp[14] = (uint8_t)(i >> 8);
		v6tmp[15] = (uint8_t)i;
		lb_learn_v6(&t, v6tmp, client_mac, now);
	}
	int per_mac = 0;
	for (int i = 0; i < t.count; i++)
		if (t.entries[i].family == AF_INET6 &&
		    !memcmp(t.entries[i].mac, client_mac, 6))
			per_mac++;
	assert(per_mac <= SNOOP_MAX_V6_PER_MAC);

	/* Binding expiry. */
	lb_prune_bindings(&t, now + LB_BINDING_TTL_S + 1);
	assert(lb_lookup_v4(&t, client_ip, now + LB_BINDING_TTL_S + 1) == NULL);

	test_large_local_mac_set();

	/* Local-breakout DHCPv4 option82 insertion/strip, DHCPv6 interface-id,
	 * and mDNS service extraction. */
	static uint8_t b2[2048], o2[2048];
	size_t n2 = build_dhcp4_req(b2, client_mac);
	uint8_t mt4 = 0, ch4[6];
	assert(lb_parse_dhcp_request(b2, n2, &mt4, ch4));
	assert(mt4 == 1 && !memcmp(ch4, client_mac, 6));
	size_t olen2 = 0;
	assert(lb_insert_dhcpv4_option82(b2, n2, "ap-1/5GHz/lab", "02:00:00:00:00:01",
					 o2, sizeof(o2), &olen2) == 1);
	assert(olen2 > n2);
	uint16_t ip_tot = (uint16_t)((o2[14 + 2] << 8) | o2[14 + 3]);
	assert(ip_tot == n2 - 14 + (olen2 - n2));
	assert(test_count_dhcpv4_opt(o2, olen2, 82) == 1);
	/* Client-supplied option 82 is replaced, not passed through. */
	static uint8_t o3[2048];
	size_t olen3 = 0;
	assert(lb_insert_dhcpv4_option82(o2, olen2, "ap-2/5GHz/lab", "02:00:00:00:00:02",
					 o3, sizeof(o3), &olen3) == 1);
	assert(test_count_dhcpv4_opt(o3, olen3, 82) == 1);
	assert(test_has_bytes(o3, olen3, "ap-2/5GHz/lab", 13));
	assert(!test_has_bytes(o3, olen3, "ap-1/5GHz/lab", 13));
	uint8_t m2 = 0, ch2[6], yi2[4];
	assert(lb_parse_dhcp_reply(o2, olen2, &m2, yi2, ch2) == false); /* op=1 */
	/* Turn the tagged frame into a reply and strip option82 again. */
	o2[14 + 20 + 8] = 2;
	put16(o2 + 14 + 20, 67); put16(o2 + 14 + 20 + 2, 68);
	size_t stripped = 0;
	assert(lb_strip_dhcpv4_option82(o2, olen2, b2, sizeof(b2), &stripped));
	assert(stripped == n2);

	size_t n6 = build_dhcp6(b2, 1, client_mac);
	uint8_t mt6 = 0, cid[128], sm[6], sip[16];
	size_t cidlen = 0;
	assert(lb_parse_dhcpv6(b2, n6, &mt6, cid, &cidlen, sm, sip));
	assert(mt6 == 1 && cidlen == 10);
	b2[14 + 40 + 6] ^= 1;
	assert(lb_parse_dhcpv6(b2, n6, &mt6, cid, &cidlen, sm, sip) == false);
	b2[14 + 40 + 6] ^= 1;
	olen2 = 0;
	assert(lb_insert_dhcpv6_interface_id(b2, n6, "ap-1/5GHz/lab", o2, sizeof(o2), &olen2) == 1);
	assert(olen2 == n6 + 4 + strlen("ap-1/5GHz/lab"));
	assert(o2[14 + 40 + 8 + 4] == 0 && o2[14 + 40 + 8 + 5] == 18);
	assert(test_count_dhcpv6_opt(o2, olen2, 18) == 1);
	/* Client-supplied Interface-ID is replaced, not passed through. */
	assert(lb_insert_dhcpv6_interface_id(o2, olen2, "ap-2/5GHz/lab",
					      o3, sizeof(o3), &olen3) == 1);
	assert(test_count_dhcpv6_opt(o3, olen3, 18) == 1);
	assert(test_has_bytes(o3, olen3, "ap-2/5GHz/lab", 13));
	assert(!test_has_bytes(o3, olen3, "ap-1/5GHz/lab", 13));
	size_t n6r = build_dhcp6(b2, 7, client_mac);
	uint8_t cll[16] = {0xfe,0x80,0,0,0,0,0,0,0x02,0,0,0xff,0xfe,0,0,2};
	olen2 = 0;
	assert(lb_rewrite_dhcpv6_reply(b2, n6r, client_mac, cll, o2, sizeof(o2), &olen2));
	assert(!memcmp(o2, client_mac, 6));
	assert(!memcmp(o2 + 14 + 24, cll, 16));
	assert(((o2[14 + 40 + 6] << 8) | o2[14 + 40 + 7]) != 0);

	size_t nm = build_mdns(b2, client_mac, 0);
	bool is_resp = true;
	char svcs[16][32];
	int nsvc = 0;
	assert(lb_mdns_services(b2, nm, &is_resp, svcs, 16, &nsvc));
	assert(!is_resp && nsvc == 1 && !strcmp(svcs[0], "_ipp._tcp"));
	nm = build_mdns(b2, client_mac, 1);
	assert(lb_mdns_services(b2, nm, &is_resp, svcs, 16, &nsvc));
	assert(is_resp && nsvc == 1 && !strcmp(svcs[0], "_ipp._tcp"));

	/* mDNS policy parsing and fail-closed matching. */
	struct lb_mdns_policy pol;
	lb_mdns_policy_reset(&pol);
	assert(lb_mdns_policy_parse_line(&pol, "active 1\n"));
	assert(lb_mdns_policy_parse_line(&pol, "device aa:bb:cc:dd:ee:ff _ipp._tcp _http._tcp\n"));
	uint8_t devmac[6] = {0xaa,0xbb,0xcc,0xdd,0xee,0xff};
	char psvc[1][32];
	snprintf(psvc[0], 32, "_ipp._tcp");
	assert(lb_mdns_policy_allows(&pol, devmac, psvc, 1, true));
	assert(lb_mdns_policy_allows(&pol, devmac, psvc, 1, false));
	snprintf(psvc[0], 32, "_printer._tcp");
	assert(!lb_mdns_policy_allows(&pol, devmac, psvc, 1, true));
	snprintf(psvc[0], 32, "_ipp._tcp");
	assert(lb_mdns_policy_allows(&pol, client_mac, psvc, 1, false));
	assert(!lb_mdns_policy_allows(&pol, client_mac, psvc, 1, true));
	struct lb_mdns_policy empty;
	lb_mdns_policy_reset(&empty);
	assert(lb_mdns_policy_parse_line(&empty, "active 1"));
	assert(!lb_mdns_policy_allows(&empty, devmac, psvc, 1, true));
	assert(!lb_mdns_policy_allows(&empty, devmac, psvc, 1, false));
	lb_mdns_policy_reset(&empty);
	assert(lb_mdns_policy_allows(&empty, devmac, psvc, 1, true));
	assert(!lb_mdns_policy_parse_line(&empty, "active"));
	assert(!lb_mdns_policy_parse_line(&empty, "active junk"));
	assert(!lb_mdns_policy_parse_line(&empty, "activexyz 1"));

	printf("lb_proxy packet tests OK\n");
	return 0;
}

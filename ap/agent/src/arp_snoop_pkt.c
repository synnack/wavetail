#include "arp_snoop_pkt.h"

#include <stdio.h>
#include <string.h>

#define ETH_HLEN 14
#define ARP_HLEN 28

static void format_mac(char *out, int outsz, const unsigned char mac[6])
{
	snprintf(out, outsz, "%02x:%02x:%02x:%02x:%02x:%02x",
		 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* Full lowercase IPv6 form (no :: compression): deterministic and always
 * parseable by the controller; a few bytes per entry is not a concern. */
static void format_ipv6(char *out, int outsz, const unsigned char a[16])
{
	int pos = 0;
	for (int i = 0; i < 16; i += 2) {
		if (i > 0 && pos < outsz - 1) out[pos++] = ':';
		pos += snprintf(out + pos, outsz - pos, "%02x%02x", a[i], a[i + 1]);
	}
}

int arp_parse_frame(const unsigned char *buf, int n, char *mac, int macsz,
		    char *ip, int ipsz)
{
	// eth: dst(6) src(6) type(2); ARP: htype(2) ptype(2) hlen(1) plen(1)
	// oper(2) sha(6) spa(4) tha(6) tpa(4)
	if (n < ETH_HLEN + ARP_HLEN) return 0;
	if (buf[12] != 0x08 || buf[13] != 0x06) return 0;
	if (buf[14 + 2] != 0x08 || buf[14 + 3] != 0x00) return 0; /* IPv4 in ptype */
	if (buf[14 + 4] != 6 || buf[14 + 5] != 4) return 0;       /* eth+ipv4 addrs */
	unsigned short oper = (unsigned short)((buf[14 + 6] << 8) | buf[14 + 7]);
	/* sender bindings appear in requests AND replies */
	if (oper != 1 && oper != 2) return 0;
	const unsigned char *sha = buf + 14 + 8;
	const unsigned char *spa = buf + 14 + 8 + 6;
	format_mac(mac, macsz, sha);
	snprintf(ip, ipsz, "%u.%u.%u.%u", spa[0], spa[1], spa[2], spa[3]);
	return 1;
}

int nd_parse_frame(const unsigned char *buf, int n, char *mac, int macsz,
		   char *ip6, int ipsz)
{
	// eth(14) + ipv6(40) + icmp6(8 minimum for NS/NA)
	if (n < 14 + 40 + 8) return 0;
	if (buf[12] != 0x86 || buf[13] != 0xdd) return 0;
	if (buf[14 + 6] != 58) return 0; /* next header = ICMPv6 */
	unsigned char type = buf[14 + 40];
	if (type != 135 && type != 136) return 0; /* NS / NA */
	const unsigned char *src6 = buf + 14 + 8;
	static const unsigned char unspecified[16] = {0};
	if (!memcmp(src6, unspecified, 16)) return 0; /* DAD probe: no binding */
	format_mac(mac, macsz, buf + 6);              /* ethernet src */
	format_ipv6(ip6, ipsz, src6);
	return 1;
}

void snoop_record(struct snoop_pair *t, int *n, int max_total, int per_mac,
		  const char *mac, const char *addr, time_t now)
{
	for (int i = 0; i < *n; i++) {
		if (!strcmp(t[i].mac, mac) && !strcmp(t[i].addr, addr)) {
			t[i].seen = now;
			return;
		}
	}
	/* MAC at its address cap: recycle its own oldest slot. */
	int mac_count = 0, mac_oldest = -1;
	for (int i = 0; i < *n; i++) {
		if (strcmp(t[i].mac, mac)) continue;
		mac_count++;
		if (mac_oldest < 0 || t[i].seen < t[mac_oldest].seen)
			mac_oldest = i;
	}
	int slot;
	if (mac_count >= per_mac && mac_oldest >= 0) {
		slot = mac_oldest;
	} else if (*n < max_total) {
		slot = (*n)++;
	} else {
		/* Table full: the globally oldest binding makes room. */
		slot = 0;
		for (int i = 1; i < *n; i++)
			if (t[i].seen < t[slot].seen)
				slot = i;
	}
	snprintf(t[slot].mac, sizeof(t[slot].mac), "%s", mac);
	snprintf(t[slot].addr, sizeof(t[slot].addr), "%s", addr);
	t[slot].seen = now;
}

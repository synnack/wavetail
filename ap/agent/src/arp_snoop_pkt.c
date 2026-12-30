#include "arp_snoop_pkt.h"

#include <ctype.h>
#include <stdint.h>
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

static int l3_offset(const unsigned char *buf, int n, uint16_t want)
{
	if (n >= ETH_HLEN && (uint16_t)((buf[12] << 8) | buf[13]) == want)
		return ETH_HLEN;
	if (n >= ETH_HLEN + 4 && buf[12] == 0x81 && buf[13] == 0x00 &&
	    (uint16_t)((buf[16] << 8) | buf[17]) == want)
		return ETH_HLEN + 4;
	return 0;
}

/* Parse an Ethernet ARP request/reply sender binding (RFC 826 packet
 * format: htype=1 Ethernet, ptype=0x0800 IPv4, hlen=6, plen=4, op 1/2). */
int arp_parse_frame(const unsigned char *buf, int n, char *mac, int macsz,
		    char *ip, int ipsz)
{
	// eth: dst(6) src(6) [vlan(4)] type(2); ARP: htype(2) ptype(2)
	// hlen(1) plen(1) oper(2) sha(6) spa(4) tha(6) tpa(4)
	int l3 = l3_offset(buf, n, 0x0806);
	if (!l3 || n < l3 + ARP_HLEN) return 0;
	const unsigned char *a = buf + l3;
	if (a[2] != 0x08 || a[3] != 0x00) return 0; /* IPv4 in ptype */
	if (a[4] != 6 || a[5] != 4) return 0;       /* eth+ipv4 addrs */
	unsigned short oper = (unsigned short)((a[6] << 8) | a[7]);
	/* sender bindings appear in requests AND replies */
	if (oper != 1 && oper != 2) return 0;
	const unsigned char *sha = a + 8;
	const unsigned char *spa = a + 8 + 6;
	format_mac(mac, macsz, sha);
	snprintf(ip, ipsz, "%u.%u.%u.%u", spa[0], spa[1], spa[2], spa[3]);
	return 1;
}

/* Parse an Ethernet IPv6 Neighbor Solicitation/Advertisement (RFC 4861
 * §4.3/§4.4, ICMPv6 type 135/136); skip DAD probes whose source is the
 * unspecified address (RFC 4862 §5.4.2). */
int nd_parse_frame(const unsigned char *buf, int n, char *mac, int macsz,
		   char *ip6, int ipsz)
{
	// eth(14) [vlan(4)] + ipv6(40) + icmp6(8 minimum for NS/NA)
	int l3 = l3_offset(buf, n, 0x86dd);
	if (!l3 || n < l3 + 40 + 8) return 0;
	if (buf[l3 + 6] != 58) return 0; /* next header = ICMPv6 */
	unsigned char type = buf[l3 + 40];
	if (type != 135 && type != 136) return 0; /* NS / NA */
	const unsigned char *src6 = buf + l3 + 8;
	static const unsigned char unspecified[16] = {0};
	if (!memcmp(src6, unspecified, 16)) return 0; /* DAD probe: no binding */
	format_mac(mac, macsz, buf + 6);              /* ethernet src */
	format_ipv6(ip6, ipsz, src6);
	return 1;
}

int snoop_mac_in_list(const char *mac, const char *const *macs, int n)
{
	if (!mac)
		return 0;
	for (int i = 0; i < n; i++) {
		const char *m = macs ? macs[i] : NULL;
		if (!m)
			continue;
		const char *a = mac, *b = m;
		while (*a && *b &&
		       tolower((unsigned char)*a) == tolower((unsigned char)*b)) {
			a++;
			b++;
		}
		if (!*a && !*b)
			return 1;
	}
	return 0;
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

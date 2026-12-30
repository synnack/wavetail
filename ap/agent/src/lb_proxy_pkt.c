/* Local-breakout proxy packet helpers.
 * Protocol references: RFC 826 (ARP), RFC 4861 §4.3/§4.4/§6.1.1/§6.1.2/
 * §7.2.3/§7.2.4/§7.2.8 (ND/Proxy NA), RFC 4862 §5.4.2 (DAD), RFC 2131
 * §4.1/RFC 2132 §2/§9 (DHCPv4), RFC 3046 §2.1/§2.2/§3.1/§3.2 (option 82),
 * RFC 8415 §7.2/§7.3/§8/§9/§21.18 (DHCPv6/Interface-ID), RFC 6762 §5/§18
 * and RFC 6763 §4.1.2/§5 (mDNS/DNS-SD), RFC 1035 §4.1.4 (DNS name
 * compression), and RFC 791/768/8200/4443/1071 (IP/UDP/ICMPv6 checksums).
 */
#include "lb_proxy_pkt.h"
#include "arp_snoop_pkt.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define ETH_HLEN 14
#define ETH_ADDR_LEN 6
#define ARP_HLEN 28
#define IPV4_ADDR_LEN 4
#define IPV6_HLEN 40
#define IPV6_ADDR_LEN 16
#define ICMP6_NA_LEN 32

static const uint8_t LB_IPV6_ALL_NODES_MULTICAST[IPV6_ADDR_LEN] = {
	0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
};

static uint16_t rd16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void wr16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xff);
}

static bool all_zero(const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (p[i])
			return false;
	return true;
}

bool lb_mac_valid_unicast(const uint8_t mac[6])
{
	if (all_zero(mac, 6))
		return false;
	if (mac[0] & 1)
		return false;
	return true;
}

bool lb_ipv4_valid_unicast(const uint8_t ip4[4])
{
	if (ip4[0] == 0 || ip4[0] == 127 || ip4[0] >= 224)
		return false;
	return true;
}

bool lb_ipv6_valid_unicast(const uint8_t ip6[16])
{
	if (all_zero(ip6, 16))
		return false;
	if (ip6[0] == 0xff)
		return false;
	if (all_zero(ip6, 15) && ip6[15] == 1) /* ::1 */
		return false;
	return true;
}

void lb_table_init(struct lb_table *t)
{
	memset(t, 0, sizeof(*t));
}

static bool parse_mac_token(const char *s, uint8_t out[6])
{
	if (!s || strlen(s) != 17)
		return false;
	for (int i = 0; i < 17; i++) {
		if (i % 3 == 2) {
			if (s[i] != ':') return false;
		} else if (!isxdigit((unsigned char)s[i])) {
			return false;
		}
	}
	unsigned int m[6];
	if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x",
		   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
		return false;
	for (int i = 0; i < 6; i++)
		out[i] = (uint8_t)m[i];
	return true;
}

void lb_mdns_policy_reset(struct lb_mdns_policy *p)
{
	if (p)
		memset(p, 0, sizeof(*p));
}

bool lb_mdns_policy_parse_line(struct lb_mdns_policy *p, const char *line)
{
	if (!p || !line)
		return false;
	char buf[512];
	snprintf(buf, sizeof(buf), "%s", line);
	char *nl = strchr(buf, '\n');
	if (nl) *nl = 0;
	if (!strncmp(buf, "active", 6) &&
	    (buf[6] == ' ' || buf[6] == '\t')) {
		errno = 0;
		char *end = NULL;
		long v = strtol(buf + 6, &end, 10);
		if (errno || end == buf + 6)
			return false;
		while (*end == ' ' || *end == '\t' || *end == '\r')
			end++;
		if (*end)
			return false;
		p->active = v != 0;
		return true;
	}
	char *save = NULL;
	char *tok = strtok_r(buf, " \t\r", &save);
	if (!tok || strcmp(tok, "device"))
		return false;
	char *macs = strtok_r(NULL, " \t\r", &save);
	if (!macs || p->ndevices >= LB_MDNS_MAX_DEVICES)
		return false;
	struct lb_mdns_device *d = &p->devices[p->ndevices];
	memset(d, 0, sizeof(*d));
	if (!parse_mac_token(macs, d->mac))
		return false;
	while ((tok = strtok_r(NULL, " \t\r", &save)) &&
	       d->nservices < LB_MDNS_MAX_SERVICES) {
		char *dst = d->services[d->nservices++];
		snprintf(dst, 32, "%s", tok);
		for (char *q = dst; *q; q++)
			*q = (char)tolower((unsigned char)*q);
	}
	p->ndevices++;
	return true;
}

static bool lb_mdns_device_service(const struct lb_mdns_device *d,
				   char services[][32], int nservices)
{
	for (int i = 0; i < nservices; i++)
		for (int j = 0; j < d->nservices; j++)
			if (!strcmp(services[i], d->services[j]))
				return true;
	return false;
}

bool lb_mdns_policy_allows(const struct lb_mdns_policy *p, const uint8_t mac[6],
			   char services[][32], int nservices, bool is_response)
{
	if (!p || !p->active)
		return true;
	if (is_response) {
		for (int i = 0; i < p->ndevices; i++)
			if (!memcmp(p->devices[i].mac, mac, 6))
				return lb_mdns_device_service(&p->devices[i],
							      services, nservices);
		return false;
	}
	if (nservices == 0)
		return p->ndevices > 0;
	for (int i = 0; i < p->ndevices; i++)
		if (lb_mdns_device_service(&p->devices[i], services, nservices))
			return true;
	return false;
}

static void remove_expired(struct lb_table *t, time_t now)
{
	int out = 0;
	for (int i = 0; i < t->count; i++) {
		struct lb_binding *b = &t->entries[i];
		if (now - b->seen > LB_BINDING_TTL_S)
			continue;
		if (out != i)
			t->entries[out] = *b;
		out++;
	}
	t->count = out;
}

void lb_prune_bindings(struct lb_table *t, time_t now)
{
	remove_expired(t, now);
}

static struct lb_binding *find_or_alloc(struct lb_table *t, int family,
					const uint8_t *addr, size_t alen, time_t now)
{
	remove_expired(t, now);
	for (int i = 0; i < t->count; i++) {
		struct lb_binding *b = &t->entries[i];
		if (b->family == family && !memcmp(b->addr, addr, alen))
			return b;
	}
	if (t->count >= LB_MAX_BINDINGS) {
		int oldest = 0;
		for (int i = 1; i < t->count; i++) {
			if (t->entries[i].seen < t->entries[oldest].seen)
				oldest = i;
		}
		t->entries[oldest] = t->entries[t->count - 1];
		t->count--;
	}
	struct lb_binding *b = &t->entries[t->count++];
	memset(b, 0, sizeof(*b));
	b->family = family;
	memcpy(b->addr, addr, alen);
	return b;
}

#define LB_MAX_V6_PER_MAC SNOOP_MAX_V6_PER_MAC

static bool ipv6_iid_is_eui64(const uint8_t ip6[16])
{
	const uint8_t *iid = ip6 + 8;
	return iid[3] == 0xff && iid[4] == 0xfe;
}

static bool ipv6_eui64_matches_mac(const uint8_t ip6[16], const uint8_t mac[6])
{
	const uint8_t *iid = ip6 + 8;
	uint8_t eui[8] = {
		(uint8_t)(mac[0] ^ 0x02), mac[1], mac[2],
		0xff, 0xfe,
		mac[3], mac[4], mac[5]
	};
	return !memcmp(iid, eui, 8);
}

static void log_v6_conflict(const char *kind, const uint8_t ip6[16],
			    const uint8_t *owner, const uint8_t contender[6])
{
	static time_t last_mismatch, last_conflict;
	time_t now = time(NULL);
	time_t *last = owner ? &last_conflict : &last_mismatch;
	if (*last && now - *last < 5)
		return;
	*last = now;
	char addr[INET6_ADDRSTRLEN];
	if (!inet_ntop(AF_INET6, ip6, addr, sizeof(addr)))
		snprintf(addr, sizeof(addr), "<invalid>");
	if (owner) {
		fprintf(stderr,
			"lb_proxy: IPv6 %s: %s owned by %02x:%02x:%02x:%02x:%02x:%02x, contender %02x:%02x:%02x:%02x:%02x:%02x\n",
			kind, addr,
			owner[0], owner[1], owner[2], owner[3], owner[4], owner[5],
			contender[0], contender[1], contender[2],
			contender[3], contender[4], contender[5]);
	} else {
		fprintf(stderr,
			"lb_proxy: IPv6 %s: %s source MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
			kind, addr,
			contender[0], contender[1], contender[2],
			contender[3], contender[4], contender[5]);
	}
}

static void learn_v4_impl(struct lb_table *t, const uint8_t ip4[4],
			  const uint8_t mac[6], time_t now, bool allow_rebind)
{
	if (!lb_mac_valid_unicast(mac) || !lb_ipv4_valid_unicast(ip4) ||
	    !lb_mac_is_local_wifi(t, mac))
		return;
	remove_expired(t, now);
	for (int i = 0; i < t->count; i++) {
		const struct lb_binding *b = &t->entries[i];
		if (b->family == AF_INET && !memcmp(b->addr, ip4, 4) &&
		    memcmp(b->mac, mac, 6) && !allow_rebind)
			return; /* reject unauthenticated IP->MAC conflict */
	}
	/* A client's DHCP lease/IP changed: drop its previous IPv4 binding. */
	for (int i = 0; i < t->count; ) {
		struct lb_binding *b = &t->entries[i];
		if (b->family == AF_INET && !memcmp(b->mac, mac, 6) &&
		    memcmp(b->addr, ip4, 4)) {
			t->entries[i] = t->entries[t->count - 1];
			t->count--;
			continue;
		}
		i++;
	}
	struct lb_binding *b = find_or_alloc(t, AF_INET, ip4, 4, now);
	memcpy(b->addr, ip4, 4);
	memcpy(b->mac, mac, 6);
	b->seen = now;
}

void lb_learn_v4(struct lb_table *t, const uint8_t ip4[4], const uint8_t mac[6], time_t now)
{
	learn_v4_impl(t, ip4, mac, now, false);
}

void lb_learn_v4_dhcp(struct lb_table *t, const uint8_t ip4[4], const uint8_t mac[6], time_t now)
{
	learn_v4_impl(t, ip4, mac, now, true);
}

void lb_learn_v6(struct lb_table *t, const uint8_t ip6[16], const uint8_t mac[6], time_t now)
{
	if (!lb_mac_valid_unicast(mac) || !lb_ipv6_valid_unicast(ip6) ||
	    !lb_mac_is_local_wifi(t, mac))
		return;
	if (ipv6_iid_is_eui64(ip6) && !ipv6_eui64_matches_mac(ip6, mac)) {
		log_v6_conflict("EUI-64 mismatch", ip6, NULL, mac);
		return; /* EUI-64 address belongs to a different MAC */
	}
	remove_expired(t, now);
	for (int i = 0; i < t->count; i++) {
		const struct lb_binding *b = &t->entries[i];
		if (b->family == AF_INET6 && !memcmp(b->addr, ip6, 16) &&
		    memcmp(b->mac, mac, 6)) {
			log_v6_conflict("binding conflict", ip6, b->mac, mac);
			return; /* reject unauthenticated IP->MAC conflict */
		}
	}
	/* Cap IPv6 addresses per MAC so one client cannot exhaust the table. */
	int mac_v6 = 0, oldest_i = -1;
	time_t oldest_seen = 0;
	bool exists = false;
	for (int i = 0; i < t->count; i++) {
		const struct lb_binding *b = &t->entries[i];
		if (b->family != AF_INET6 || memcmp(b->mac, mac, 6))
			continue;
		if (!memcmp(b->addr, ip6, 16)) {
			exists = true;
			break;
		}
		mac_v6++;
		if (oldest_i < 0 || b->seen < oldest_seen) {
			oldest_i = i;
			oldest_seen = b->seen;
		}
	}
	if (!exists && mac_v6 >= LB_MAX_V6_PER_MAC && oldest_i >= 0) {
		t->entries[oldest_i] = t->entries[t->count - 1];
		t->count--;
	}
	struct lb_binding *b = find_or_alloc(t, AF_INET6, ip6, 16, now);
	memcpy(b->addr, ip6, 16);
	memcpy(b->mac, mac, 6);
	b->seen = now;
}

const struct lb_binding *lb_lookup_v4(const struct lb_table *t, const uint8_t ip4[4], time_t now)
{
	for (int i = 0; i < t->count; i++) {
		const struct lb_binding *b = &t->entries[i];
		if (b->family == AF_INET && now - b->seen <= LB_BINDING_TTL_S &&
		    !memcmp(b->addr, ip4, 4))
			return b;
	}
	return NULL;
}

const struct lb_binding *lb_lookup_v6(const struct lb_table *t, const uint8_t ip6[16], time_t now)
{
	for (int i = 0; i < t->count; i++) {
		const struct lb_binding *b = &t->entries[i];
		if (b->family == AF_INET6 && now - b->seen <= LB_BINDING_TTL_S &&
		    !memcmp(b->addr, ip6, 16))
			return b;
	}
	return NULL;
}

void lb_clear_local_macs(struct lb_table *t)
{
	t->local_mac_count = 0;
}

void lb_add_local_mac(struct lb_table *t, const uint8_t mac[6])
{
	if (!lb_mac_valid_unicast(mac))
		return;
	for (int i = 0; i < t->local_mac_count; i++)
		if (!memcmp(t->local_macs[i], mac, 6))
			return;
	if (t->local_mac_count >= LB_MAX_LOCAL_MACS)
		return;
	memcpy(t->local_macs[t->local_mac_count++], mac, 6);
}

bool lb_mac_is_local_wifi(const struct lb_table *t, const uint8_t mac[6])
{
	for (int i = 0; i < t->local_mac_count; i++)
		if (!memcmp(t->local_macs[i], mac, 6))
			return true;
	return false;
}

void lb_clear_uplink_macs(struct lb_table *t)
{
	t->uplink_mac_count = 0;
}

void lb_add_uplink_mac(struct lb_table *t, const uint8_t mac[6])
{
	if (!lb_mac_valid_unicast(mac))
		return;
	for (int i = 0; i < t->uplink_mac_count; i++)
		if (!memcmp(t->uplink_macs[i], mac, 6))
			return;
	if (t->uplink_mac_count >= LB_MAX_LOCAL_MACS)
		return;
	memcpy(t->uplink_macs[t->uplink_mac_count++], mac, 6);
}

bool lb_mac_is_uplink(const struct lb_table *t, const uint8_t mac[6])
{
	for (int i = 0; i < t->uplink_mac_count; i++)
		if (!memcmp(t->uplink_macs[i], mac, 6))
			return true;
	return false;
}

void lb_clear_local_addrs(struct lb_table *t)
{
	t->local_v4_count = 0;
	t->local_v6_count = 0;
}

void lb_add_local_v4(struct lb_table *t, const uint8_t ip4[4])
{
	for (int i = 0; i < t->local_v4_count; i++)
		if (!memcmp(t->local_v4[i], ip4, 4))
			return;
	if (t->local_v4_count >= LB_MAX_LOCAL_ADDRS)
		return;
	memcpy(t->local_v4[t->local_v4_count++], ip4, 4);
}

void lb_add_local_v6(struct lb_table *t, const uint8_t ip6[16])
{
	for (int i = 0; i < t->local_v6_count; i++)
		if (!memcmp(t->local_v6[i], ip6, 16))
			return;
	if (t->local_v6_count >= LB_MAX_LOCAL_ADDRS)
		return;
	memcpy(t->local_v6[t->local_v6_count++], ip6, 16);
}

bool lb_ip_is_local(const struct lb_table *t, int family, const uint8_t *addr)
{
	if (family == AF_INET) {
		for (int i = 0; i < t->local_v4_count; i++)
			if (!memcmp(t->local_v4[i], addr, 4))
				return true;
	} else if (family == AF_INET6) {
		for (int i = 0; i < t->local_v6_count; i++)
			if (!memcmp(t->local_v6[i], addr, 16))
				return true;
	}
	return false;
}

/* Parse an Ethernet ARP packet (RFC 826 packet format/opcodes). */
bool lb_parse_arp(const uint8_t *buf, size_t len, uint16_t *op,
		  uint8_t sha[6], uint8_t spa[4], uint8_t tha[6], uint8_t tpa[4])
{
	if (len < ETH_HLEN + ARP_HLEN)
		return false;
	if (buf[12] != 0x08 || buf[13] != 0x06)
		return false;
	const uint8_t *a = buf + ETH_HLEN;
	if (rd16(a) != 1 || rd16(a + 2) != 0x0800 || a[4] != 6 || a[5] != 4)
		return false;
	*op = rd16(a + 6);
	if (sha)
		memcpy(sha, a + 8, 6);
	if (spa)
		memcpy(spa, a + 14, 4);
	if (tha)
		memcpy(tha, a + 18, 6);
	if (tpa)
		memcpy(tpa, a + 24, 4);
	return true;
}

/* Build a unicast ARP reply preserving the target's real MAC (RFC 826). */
size_t lb_build_arp_reply(uint8_t *out, size_t outlen,
			  const uint8_t dst_mac[6], const uint8_t src_mac[6],
			  const uint8_t sender_ip[4], const uint8_t target_mac[6],
			  const uint8_t target_ip[4])
{
	size_t total = ETH_HLEN + ARP_HLEN;
	if (outlen < total)
		return 0;
	memcpy(out, dst_mac, 6);
	memcpy(out + 6, src_mac, 6);
	out[12] = 0x08;
	out[13] = 0x06;
	uint8_t *a = out + ETH_HLEN;
	wr16(a, 1);
	wr16(a + 2, 0x0800);
	a[4] = 6;
	a[5] = 4;
	wr16(a + 6, 2); /* ARPOP_REPLY */
	memcpy(a + 8, src_mac, 6);
	memcpy(a + 14, sender_ip, 4);
	memcpy(a + 18, target_mac, 6);
	memcpy(a + 24, target_ip, 4);
	return total;
}

static uint16_t csum16(const uint8_t *p, size_t n);
static uint16_t udp4_checksum(const uint8_t src[4], const uint8_t dst[4],
			      const uint8_t *udp, size_t len);
static uint16_t udp6_checksum(const uint8_t src[16], const uint8_t dst[16],
			      const uint8_t *udp, size_t len);

/* Parse a DHCPv4 server reply (RFC 2131 §4.1 BOOTREPLY, RFC 2132 §2/§9). */
bool lb_parse_dhcp_reply(const uint8_t *buf, size_t len, uint8_t *msgtype,
			 uint8_t yiaddr[4], uint8_t chaddr[6])
{
	if (len < ETH_HLEN + 20 + 8 + 240)
		return false;
	if (buf[12] != 0x08 || buf[13] != 0x00)
		return false;
	const uint8_t *ip = buf + ETH_HLEN;
	if ((ip[0] >> 4) != 4)
		return false;
	size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
	if (ihl < 20 || len < ETH_HLEN + ihl + 8 + 240)
		return false;
	size_t ip_total = rd16(ip + 2);
	if (ip_total < ihl + 8 + 240 || ip_total > len - ETH_HLEN)
		return false;
	if (csum16(ip, ihl) != 0) /* IPv4 header checksum */
		return false;
	if (ip[9] != 17) /* UDP */
		return false;
	if (!lb_ipv4_valid_unicast(ip + 12)) /* server source address */
		return false;
	if (rd16(ip + 6) & 0x3fff) /* fragments (offset or MF) */
		return false;
	const uint8_t *udp = ip + ihl;
	if (rd16(udp) != 67 || rd16(udp + 2) != 68)
		return false;
	size_t udp_len = rd16(udp + 4);
	if (udp_len < 8 + 240 || udp_len > ip_total - ihl)
		return false;
	if (rd16(udp + 6) &&
	    udp4_checksum(ip + 12, ip + 16, udp, udp_len) != 0xffff)
		return false;
	const uint8_t *bootp = udp + 8;
	if (bootp[0] != 2 || bootp[1] != 1 || bootp[2] != 6) /* BOOTREPLY, ethernet */
		return false;
	if (bootp[236] != 0x63 || bootp[237] != 0x82 ||
	    bootp[238] != 0x53 || bootp[239] != 0x63)
		return false;
	uint8_t mtype = 0;
	size_t pos = 240;
	size_t end = udp_len - 8; /* BOOTP payload length after the UDP header */
	while (pos < end) {
		uint8_t opt = bootp[pos++];
		if (opt == 0)
			continue;
		if (opt == 255)
			break;
		if (pos >= end)
			break;
		uint8_t olen = bootp[pos++];
		if (pos + olen > end)
			break;
		if (opt == 53 && olen == 1)
			mtype = bootp[pos];
		pos += olen;
	}
	if (!mtype)
		return false;
	if (msgtype)
		*msgtype = mtype;
	if (yiaddr)
		memcpy(yiaddr, bootp + 16, 4);
	if (chaddr)
		memcpy(chaddr, bootp + 28, 6);
	return true;
}

/* Parse a DHCPACK (RFC 2131 §4.3.2 msg type 5) for yiaddr/chaddr. */
bool lb_parse_dhcp_ack(const uint8_t *buf, size_t len, uint8_t yiaddr[4], uint8_t chaddr[6])
{
	uint8_t mtype = 0;
	if (!lb_parse_dhcp_reply(buf, len, &mtype, yiaddr, chaddr))
		return false;
	return mtype == 5;
}

static bool parse_nd_options(const uint8_t *opt, size_t optlen,
			     uint8_t want_type, uint8_t lladdr[6])
{
	size_t pos = 0;
	while (pos + 2 <= optlen) {
		uint8_t type = opt[pos];
		uint8_t olen = opt[pos + 1];
		if (olen == 0)
			break;
		size_t bytes = (size_t)olen * 8;
		if (pos + bytes > optlen)
			break;
		if (type == want_type && bytes >= 8) {
			memcpy(lladdr, opt + pos + 2, 6);
			return true;
		}
		pos += bytes;
	}
	return false;
}

/* Parse an IPv6 Neighbor Solicitation/Advertisement or RA (RFC 4861
 * §4.2/§4.3/§4.4, §6.1.1/§6.1.2; ICMPv6 checksum RFC 4443 §2.3). */
bool lb_parse_nd(const uint8_t *buf, size_t len, uint8_t *type,
		 uint8_t eth_src[6], uint8_t src_ip6[16], uint8_t dst_ip6[16],
		 uint8_t target_ip6[16], uint8_t lladdr[6], bool *has_lladdr)
{
	if (len < ETH_HLEN + IPV6_HLEN + 8)
		return false;
	if (buf[12] != 0x86 || buf[13] != 0xdd)
		return false;
	const uint8_t *ip6 = buf + ETH_HLEN;
	if ((ip6[0] >> 4) != 6)
		return false;
	if (ip6[6] != 58) /* ICMPv6 */
		return false;
	if (ip6[7] != 255) /* ND hop limit must be 255 */
		return false;
	size_t plen = rd16(ip6 + 4);
	if (plen < 8 || plen > len - (ETH_HLEN + IPV6_HLEN))
		return false;
	const uint8_t *icmp = ip6 + IPV6_HLEN;
	if (icmp[1] != 0) /* ICMPv6 code must be zero for ND */
		return false;
	if (lb_icmp6_checksum(ip6 + 8, ip6 + 24, icmp, plen) != 0)
		return false;
	*type = icmp[0];
	if (eth_src)
		memcpy(eth_src, buf + 6, 6);
	if (src_ip6)
		memcpy(src_ip6, ip6 + 8, 16);
	if (dst_ip6)
		memcpy(dst_ip6, ip6 + 24, 16);
	if (has_lladdr)
		*has_lladdr = false;
	if (*type == 135 || *type == 136) { /* NS / NA */
		if (plen < 24)
			return false;
		if (target_ip6)
			memcpy(target_ip6, icmp + 8, 16);
		if (has_lladdr && lladdr) {
			uint8_t want = (*type == 135) ? 1 : 2; /* SLLAO / TLLAO */
			*has_lladdr = parse_nd_options(icmp + 24, plen - 24,
						       want, lladdr);
		}
		return true;
	}
	if (*type == 134) { /* RA */
		return plen >= 16;
	}
	if (*type == 133) { /* RS: source LL + SLLAO, no target */
		if (has_lladdr && lladdr)
			*has_lladdr = parse_nd_options(icmp + 8, plen - 8,
						       1, lladdr);
		return true;
	}
	return false;
}

static uint32_t sum16(const uint8_t *p, size_t len, uint32_t sum)
{
	while (len > 1) {
		sum += ((uint32_t)p[0] << 8) | p[1];
		p += 2;
		len -= 2;
	}
	if (len)
		sum += (uint32_t)p[0] << 8;
	return sum;
}

/* ICMPv6 checksum with IPv6 pseudo-header (RFC 4443 §2.3, RFC 8200 §8.1). */
uint16_t lb_icmp6_checksum(const uint8_t src6[16], const uint8_t dst6[16],
			   const uint8_t *icmp, size_t len)
{
	uint32_t sum = 0;
	sum = sum16(src6, 16, sum);
	sum = sum16(dst6, 16, sum);
	uint8_t pseudo[8] = {0};
	uint32_t l = (uint32_t)len;
	pseudo[0] = (uint8_t)(l >> 24);
	pseudo[1] = (uint8_t)(l >> 16);
	pseudo[2] = (uint8_t)(l >> 8);
	pseudo[3] = (uint8_t)l;
	pseudo[7] = 58;
	sum = sum16(pseudo, 8, sum);
	sum = sum16(icmp, len, sum);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)(~sum & 0xffff);
}

/* Build a Neighbor Advertisement (RFC 4861 §4.4/§7.2.4/§7.2.6). */
size_t lb_build_na(uint8_t *out, size_t outlen,
		   const uint8_t dst_mac[6], const uint8_t src_mac[6],
		   const uint8_t src_ip6[16], const uint8_t dst_ip6[16],
		   const uint8_t target_ip6[16], uint8_t flags)
{
	size_t total = ETH_HLEN + IPV6_HLEN + ICMP6_NA_LEN;
	if (outlen < total)
		return 0;
	memset(out, 0, total);
	memcpy(out, dst_mac, 6);
	memcpy(out + 6, src_mac, 6);
	out[12] = 0x86;
	out[13] = 0xdd;
	uint8_t *ip6 = out + ETH_HLEN;
	ip6[0] = 0x60;
	wr16(ip6 + 4, ICMP6_NA_LEN);
	ip6[6] = 58;
	ip6[7] = 255;
	memcpy(ip6 + 8, src_ip6, 16);
	memcpy(ip6 + 24, dst_ip6, 16);
	uint8_t *na = ip6 + IPV6_HLEN;
	na[0] = 136; /* NDISC_NEIGHBOUR_ADVERTISEMENT */
	na[1] = 0;
	na[4] = flags; /* Solicited as applicable; proxy Override=0. */
	na[5] = 0x00;
	na[6] = 0x00;
	na[7] = 0x00;
	memcpy(na + 8, target_ip6, 16);
	na[24] = 2; /* ND_OPT_TARGET_LL_ADDR */
	na[25] = 1;
	memcpy(na + 26, src_mac, 6);
	uint16_t csum = lb_icmp6_checksum(src_ip6, dst_ip6, na, ICMP6_NA_LEN);
	wr16(na + 2, csum);
	return total;
}

/* Select local-wifi recipients for a multicast RA/NS/NA (RFC 4861 §4.2/
 * §4.3/§4.4); replies/relays stay unicast to avoid wireless flooding. */
int lb_nd_multicast_relay_targets(const struct lb_table *t, const uint8_t *buf,
				  size_t len, uint8_t dsts[][6], int max_dsts,
				  bool *is_ra)
{
	if (len < ETH_HLEN + IPV6_HLEN + 8)
		return 0;
	if (buf[12] != 0x86 || buf[13] != 0xdd)
		return 0;
	if (!(buf[0] & 1)) /* only multicast L2 destinations need relay */
		return 0;
	const uint8_t *ip6 = buf + ETH_HLEN;
	if ((ip6[0] >> 4) != 6 || ip6[6] != 58 || ip6[7] != 255)
		return 0;
	size_t plen = rd16(ip6 + 4);
	if (plen < 8 || plen > len - (ETH_HLEN + IPV6_HLEN))
		return 0;
	const uint8_t *icmp = ip6 + IPV6_HLEN;
	if (icmp[1] != 0 || lb_icmp6_checksum(ip6 + 8, ip6 + 24, icmp, plen) != 0)
		return 0;
	if (ip6[24] != 0xff) /* IPv6 destination must be multicast */
		return 0;
	uint8_t type = icmp[0];
	if (type != 134 && type != 136)
		return 0;
	if (type == 134 && plen < 16)
		return 0;
	if (type == 136 && plen < 24)
		return 0;
	const uint8_t *src_mac = buf + 6;
	if (!lb_mac_valid_unicast(src_mac))
		return 0;
	if (is_ra)
		*is_ra = (type == 134);
	if (type == 134) {
		const uint8_t *src6 = ip6 + 8;
		if (!(src6[0] == 0xfe && (src6[1] & 0xc0) == 0x80))
			return 0; /* RA source must be link-local */
		if (lb_mac_is_local_wifi(t, src_mac) ||
		    !lb_mac_is_uplink(t, src_mac))
			return 0; /* only relay RAs from the wired/uplink side */
	} else if (lb_mac_is_local_wifi(t, src_mac) ||
		   !lb_mac_is_uplink(t, src_mac)) {
		/* Client-originated multicast NA already goes to the wired
		 * uplink via bridge multicast_flood; only relay upstream NAs
		 * to the isolated wireless clients (DAD/unsolicited NA). */
		return 0;
	}
	int n = 0;
	for (int i = 0; i < t->local_mac_count && n < max_dsts; i++) {
		const uint8_t *mac = t->local_macs[i];
		if (type == 136 && !memcmp(mac, src_mac, 6))
			continue;
		memcpy(dsts[n++], mac, 6);
	}
	return n;
}

/* Proxy ARP decision (RFC 826): answer only for a learned local-wifi
 * client, preserving its real MAC. */
int lb_handle_arp_frame(struct lb_table *t, const uint8_t *buf, size_t len,
			uint8_t *out, size_t outlen, size_t *out_len, time_t now)
{
	uint16_t op = 0;
	uint8_t sha[6], spa[4], tha[6], tpa[4];
	if (!lb_parse_arp(buf, len, &op, sha, spa, tha, tpa))
		return 0;
	if (op != 1 && op != 2)
		return 0;
	if (memcmp(sha, buf + 6, 6))
		return 0; /* ARP SHA must match Ethernet source */
	/* Learn sender bindings from both requests and replies. */
	if (!all_zero(spa, IPV4_ADDR_LEN))
		lb_learn_v4(t, spa, sha, now);
	if (op != 1) /* only answer ARP requests */
		return 0;
	bool probe = all_zero(spa, IPV4_ADDR_LEN);
	if (!probe && !lb_ipv4_valid_unicast(spa))
		return 0;
	if (!lb_ipv4_valid_unicast(tpa) || lb_ip_is_local(t, AF_INET, tpa))
		return 0;
	const struct lb_binding *b = lb_lookup_v4(t, tpa, now);
	if (!b || !lb_mac_is_local_wifi(t, b->mac))
		return 0;
	if (!memcmp(b->mac, sha, ETH_ADDR_LEN))
		return 0; /* client resolving/probing its own address */
	if (!lb_mac_valid_unicast(sha))
		return 0;
	size_t n = lb_build_arp_reply(out, outlen, sha, b->mac, tpa, sha, spa);
	if (!n)
		return 0;
	*out_len = n;
	return 1;
}

/* Proxy ND decision (RFC 4861 §7.2.8): answer NS for a learned local-wifi
 * client with a unicast NA; DAD handling per RFC 4862 §5.4.2. */
int lb_handle_nd_frame(struct lb_table *t, const uint8_t *buf, size_t len,
		       uint8_t *out, size_t outlen, size_t *out_len, time_t now)
{
	uint8_t type = 0, eth_src[6], src6[16], dst6[16], target6[16], lladdr[6];
	bool has_lladdr = false;
	if (!lb_parse_nd(buf, len, &type, eth_src, src6, dst6, target6, lladdr, &has_lladdr))
		return 0;
	if (!lb_mac_valid_unicast(eth_src))
		return 0;
	if (has_lladdr && memcmp(lladdr, eth_src, 6))
		return 0; /* ND link-layer option must match Ethernet source */

	if (type == 136) { /* NA */
		if (!lb_ipv6_valid_unicast(target6))
			return 0;
		if (has_lladdr)
			lb_learn_v6(t, target6, eth_src, now);
		return 0;
	}
	if (type == 133) { /* RS */
		if (has_lladdr && lb_ipv6_valid_unicast(src6))
			lb_learn_v6(t, src6, eth_src, now);
		return 0;
	}
	if (type != 135) /* NS */
		return 0;

	bool unspecified = all_zero(src6, IPV6_ADDR_LEN);
	if (unspecified) {
		/* RFC 4861 §4.3/§6.1.1 + RFC 4862 §5.4.2: DAD NS has no SLLAO and
		 * targets the solicited-node multicast address of the target. */
		if (has_lladdr)
			return 0;
		uint8_t want[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0,
				    0, 0, 0, 1, 0xff, target6[13], target6[14], target6[15]};
		if (memcmp(dst6, want, 16))
			return 0;
	}
	if (!unspecified) {
		lb_learn_v6(t, src6, eth_src, now);
	} else if (!lb_lookup_v6(t, target6, now)) {
		lb_learn_v6(t, target6, eth_src, now); /* DAD of unbound addr */
	}
	if (!unspecified && !lb_ipv6_valid_unicast(src6))
		return 0;
	if (!lb_ipv6_valid_unicast(target6) || lb_ip_is_local(t, AF_INET6, target6))
		return 0;
	const struct lb_binding *b = lb_lookup_v6(t, target6, now);
	if (!b || !lb_mac_is_local_wifi(t, b->mac))
		return 0;
	if (!memcmp(b->mac, eth_src, ETH_ADDR_LEN))
		return 0; /* self NS/DAD must not loop back */
	const uint8_t *na_dst = unspecified ? LB_IPV6_ALL_NODES_MULTICAST : src6;
	const uint8_t all_nodes_mac[6] = {0x33, 0x33, 0, 0, 0, 1};
	const uint8_t *na_dst_mac = unspecified ? all_nodes_mac : eth_src;
	uint8_t na_flags = unspecified ? 0x00 : 0x40; /* S only; proxy Override=0 */
	size_t n = lb_build_na(out, outlen, na_dst_mac, b->mac, target6, na_dst, target6, na_flags);
	if (!n)
		return 0;
	*out_len = n;
	return 1;
}

/* Learn the client IPv4 binding from a DHCPACK (RFC 2131 §4.3.2). */
int lb_handle_dhcp_frame(struct lb_table *t, const uint8_t *buf, size_t len, time_t now)
{
	uint8_t yiaddr[4], chaddr[6];
	if (!lb_parse_dhcp_ack(buf, len, yiaddr, chaddr))
		return 0;
	if (!lb_mac_is_local_wifi(t, chaddr))
		return 0;
	lb_learn_v4_dhcp(t, yiaddr, chaddr, now);
	return 1;
}

/* ---- DHCPv4 / DHCPv6 local-breakout relay helpers ---- */

/* One's-complement Internet checksum (RFC 1071 §1). */
static uint16_t csum16(const uint8_t *p, size_t n)
{
	uint32_t sum = 0;
	while (n > 1) {
		sum += ((uint16_t)p[0] << 8) | p[1];
		p += 2;
		n -= 2;
	}
	if (n)
		sum += (uint16_t)p[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}

/* UDP over IPv6 checksum with IPv6 pseudo-header (RFC 768, RFC 8200 §8.1). */
static uint16_t udp6_checksum(const uint8_t src[16], const uint8_t dst[16],
			      const uint8_t *udp, size_t len)
{
	uint32_t sum = 0;
	for (int i = 0; i < 16; i += 2)
		sum += ((uint16_t)src[i] << 8) | src[i + 1];
	for (int i = 0; i < 16; i += 2)
		sum += ((uint16_t)dst[i] << 8) | dst[i + 1];
	sum += (uint32_t)((len >> 16) & 0xffff);
	sum += (uint32_t)(len & 0xffff);
	sum += 17;
	for (size_t i = 0; i + 1 < len; i += 2)
		sum += ((uint16_t)udp[i] << 8) | udp[i + 1];
	if (len & 1)
		sum += (uint16_t)udp[len - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	uint16_t out = (uint16_t)~sum;
	return out ? out : 0xffff;
}

/* UDP over IPv4 checksum with IPv4 pseudo-header (RFC 768, RFC 1071). */
static uint16_t udp4_checksum(const uint8_t src[4], const uint8_t dst[4],
			      const uint8_t *udp, size_t len)
{
	uint32_t sum = 0;
	sum += ((uint16_t)src[0] << 8) | src[1];
	sum += ((uint16_t)src[2] << 8) | src[3];
	sum += ((uint16_t)dst[0] << 8) | dst[1];
	sum += ((uint16_t)dst[2] << 8) | dst[3];
	sum += 17;
	sum += (uint32_t)((len >> 16) & 0xffff);
	sum += (uint32_t)(len & 0xffff);
	for (size_t i = 0; i + 1 < len; i += 2)
		sum += ((uint16_t)udp[i] << 8) | udp[i + 1];
	if (len & 1)
		sum += (uint16_t)udp[len - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	uint16_t out = (uint16_t)~sum;
	return out ? out : 0xffff;
}

/* Recompute IPv4 total length/header checksum and UDP length/checksum after
 * an option insert/strip (RFC 791 §3.1, RFC 768, RFC 1071). */
static bool adjust_v4_lengths(uint8_t *frame, size_t len, int delta)
{
	if (len < 14 + 20 || frame[12] != 0x08 || frame[13] != 0x00)
		return false;
	uint8_t *ip = frame + 14;
	if ((ip[0] >> 4) != 4 || ip[9] != 17)
		return false;
	size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
	if (ihl < 20 || len < 14 + ihl + 8)
		return false;
	uint16_t ip_total = rd16(ip + 2);
	uint16_t udp_len = rd16(ip + ihl + 4);
	if ((int)ip_total + delta < (int)(ihl + 8) || (int)udp_len + delta < 8)
		return false;
	if ((size_t)(14 + (int)ip_total + delta) > len ||
	    (size_t)(14 + ihl + (int)udp_len + delta) > len)
		return false;
	wr16(ip + 2, (uint16_t)(ip_total + delta));
	uint8_t *udp = ip + ihl;
	wr16(udp + 4, (uint16_t)(udp_len + delta));
	ip[10] = 0;
	ip[11] = 0;
	wr16(ip + 10, csum16(ip, ihl));
	udp[6] = 0;
	udp[7] = 0;
	wr16(udp + 6, udp4_checksum(ip + 12, ip + 16, udp,
				   (size_t)udp_len + delta));
	return true;
}

/* Parse DHCPv4 BOOTP header/options (RFC 2131 §4.1, RFC 2132 §2). */
static bool parse_dhcpv4_common(const uint8_t *buf, size_t len, uint8_t want_op,
				uint8_t *msgtype, uint8_t yiaddr[4], uint8_t chaddr[6])
{
	if (len < 14 + 20 + 8 + 240)
		return false;
	if (buf[12] != 0x08 || buf[13] != 0x00)
		return false;
	const uint8_t *ip = buf + 14;
	if ((ip[0] >> 4) != 4 || ip[9] != 17)
		return false;
	size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
	if (ihl < 20 || len < 14 + ihl + 8 + 240)
		return false;
	size_t ip_total = rd16(ip + 2);
	if (ip_total < ihl + 8 + 240 || ip_total > len - 14)
		return false;
	if (rd16(ip + 6) & 0x3fff)
		return false;
	const uint8_t *udp = ip + ihl;
	if (rd16(udp + 4) < 8 + 240 || rd16(udp + 4) > ip_total - ihl)
		return false;
	const uint8_t *bootp = udp + 8;
	if (bootp[0] != want_op || bootp[1] != 1 || bootp[2] != 6)
		return false;
	if (bootp[236] != 0x63 || bootp[237] != 0x82 ||
	    bootp[238] != 0x53 || bootp[239] != 0x63)
		return false;
	uint8_t mtype = 0;
	size_t pos = 240;
	size_t end = rd16(udp + 4) - 8;
	while (pos < end) {
		uint8_t opt = bootp[pos++];
		if (opt == 0)
			continue;
		if (opt == 255)
			break;
		if (pos >= end)
			break;
		uint8_t olen = bootp[pos++];
		if (pos + olen > end)
			break;
		if (opt == 53 && olen == 1)
			mtype = bootp[pos];
		pos += olen;
	}
	if (!mtype)
		return false;
	if (msgtype) *msgtype = mtype;
	if (yiaddr) memcpy(yiaddr, bootp + 16, 4);
	if (chaddr) memcpy(chaddr, bootp + 28, 6);
	return true;
}

/* Parse a DHCPv4 client request (RFC 2131 §4.1 BOOTREQUEST). */
bool lb_parse_dhcp_request(const uint8_t *buf, size_t len, uint8_t *msgtype,
			   uint8_t chaddr[6])
{
	if (len < 14 + 20 + 8 + 240)
		return false;
	const uint8_t *ip = buf + 14;
	if (buf[12] != 0x08 || buf[13] != 0x00 || (ip[0] >> 4) != 4 || ip[9] != 17)
		return false;
	size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
	if (ihl < 20 || len < 14 + ihl + 8)
		return false;
	const uint8_t *udp = ip + ihl;
	if (rd16(udp) != 68 || rd16(udp + 2) != 67)
		return false;
	return parse_dhcpv4_common(buf, len, 1, msgtype, NULL, chaddr);
}

/* Insert Relay Agent Information option 82 (RFC 3046 §2.1/§3.1/§3.2):
 * Circuit ID and Remote ID suboptions, never a second option. */
int lb_insert_dhcpv4_option82(const uint8_t *in, size_t inlen,
			      const char *circuit_id, const char *remote_id,
			      uint8_t *out, size_t outcap, size_t *outlen)
{
	if (!circuit_id || !remote_id || inlen < 14 + 20 + 8 + 240)
		return -1;
	if (in[12] != 0x08 || in[13] != 0x00)
		return -1;
	const uint8_t *ip = in + 14;
	if ((ip[0] >> 4) != 4 || ip[9] != 17)
		return -1;
	size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
	if (ihl < 20 || inlen < 14 + ihl + 8 + 240)
		return -1;
	const uint8_t *udp = ip + ihl;
	if (rd16(udp) != 68 || rd16(udp + 2) != 67)
		return -1;
	uint16_t ip_total = rd16(ip + 2);
	uint16_t udp_len = rd16(udp + 4);
	if (ip_total < ihl + 8 + 240 || ip_total > inlen - 14 ||
	    udp_len < 8 + 240 || udp_len > ip_total - ihl)
		return -1;
	const uint8_t *bootp = udp + 8;
	if (bootp[0] != 1 || bootp[236] != 0x63 || bootp[237] != 0x82 ||
	    bootp[238] != 0x53 || bootp[239] != 0x63)
		return -1;
	size_t cid_len = strlen(circuit_id), rid_len = strlen(remote_id);
	if (cid_len > 200 || rid_len > 200 || cid_len + rid_len + 4 > 255)
		return -1;
	uint8_t opt[512];
	size_t olen = 0;
	opt[olen++] = 82;
	size_t sub_len_at = olen++;
	opt[olen++] = 1;
	opt[olen++] = (uint8_t)cid_len;
	memcpy(opt + olen, circuit_id, cid_len);
	olen += cid_len;
	opt[olen++] = 2;
	opt[olen++] = (uint8_t)rid_len;
	memcpy(opt + olen, remote_id, rid_len);
	olen += rid_len;
	opt[sub_len_at] = (uint8_t)(olen - 2);

	size_t opt_start = (size_t)(bootp - in) + 240;
	size_t end = (size_t)udp_len - 8;
	size_t limit = opt_start + end - 240;
	if (limit > inlen) limit = inlen;
	size_t pos = opt_start, end_pos = 0, removed = 0;
	while (pos < limit) {
		uint8_t code = in[pos];
		if (code == 0) { pos++; continue; }
		if (code == 255) { end_pos = pos; break; }
		if (pos + 2 > limit)
			return 0;
		size_t l = in[pos + 1];
		if (pos + 2 + l > limit)
			return 0;
		if (code == 82)
			removed += 2 + l;
		pos += 2 + l;
	}
	if (!end_pos)
		return 0;
	size_t kept_len = (end_pos - opt_start) - removed;
	size_t newlen = opt_start + kept_len + olen + (inlen - end_pos);
	if (newlen > outcap || newlen > 0xffff)
		return -1;
	memcpy(out, in, opt_start);
	size_t w = opt_start;
	pos = opt_start;
	while (pos < end_pos) {
		uint8_t code = in[pos];
		if (code == 0) {
			out[w++] = in[pos++];
			continue;
		}
		size_t l = in[pos + 1];
		if (code != 82) {
			memcpy(out + w, in + pos, 2 + l);
			w += 2 + l;
		}
		pos += 2 + l;
	}
	memcpy(out + w, opt, olen);
	w += olen;
	memcpy(out + w, in + end_pos, inlen - end_pos);
	w += inlen - end_pos;
	if (w != newlen)
		return -1;
	if (!adjust_v4_lengths(out, newlen, (int)newlen - (int)inlen))
		return -1;
	*outlen = newlen;
	return 1;
}

/* Strip option 82 from a server reply (RFC 3046 §2.2 server/relay removal). */
bool lb_strip_dhcpv4_option82(const uint8_t *in, size_t inlen,
			      uint8_t *out, size_t outcap, size_t *outlen)
{
	if (inlen < 14 + 20 + 8 + 240 || in[12] != 0x08 || in[13] != 0x00)
		return false;
	const uint8_t *ip = in + 14;
	if ((ip[0] >> 4) != 4 || ip[9] != 17)
		return false;
	size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
	if (ihl < 20 || inlen < 14 + ihl + 8 + 240)
		return false;
	const uint8_t *udp = ip + ihl;
	if (rd16(udp) != 67 || rd16(udp + 2) != 68)
		return false;
	uint16_t ip_total = rd16(ip + 2);
	uint16_t udp_len = rd16(udp + 4);
	if (ip_total < ihl + 8 + 240 || ip_total > inlen - 14 ||
	    udp_len < 8 + 240 || udp_len > ip_total - ihl)
		return false;
	const uint8_t *bootp = udp + 8;
	if (bootp[0] != 2 || bootp[236] != 0x63 || bootp[237] != 0x82 ||
	    bootp[238] != 0x53 || bootp[239] != 0x63)
		return false;
	size_t opt_start = (size_t)(bootp - in) + 240;
	size_t end = (size_t)udp_len - 8;
	size_t limit = opt_start + end - 240;
	if (limit > inlen) limit = inlen;
	size_t pos = opt_start, end_pos = 0, removed = 0;
	while (pos < limit) {
		uint8_t code = in[pos];
		if (code == 0) { pos++; continue; }
		if (code == 255) { end_pos = pos; break; }
		if (pos + 2 > limit)
			return false;
		size_t l = in[pos + 1];
		if (pos + 2 + l > limit)
			return false;
		if (code == 82)
			removed += 2 + l;
		pos += 2 + l;
	}
	if (!end_pos || !removed)
		return false;
	size_t newlen = inlen - removed;
	if (newlen > outcap)
		return false;
	memcpy(out, in, opt_start);
	size_t w = opt_start;
	pos = opt_start;
	while (pos < end_pos) {
		uint8_t code = in[pos];
		if (code == 0) {
			out[w++] = in[pos++];
			continue;
		}
		size_t l = in[pos + 1];
		if (code != 82) {
			memcpy(out + w, in + pos, 2 + l);
			w += 2 + l;
		}
		pos += 2 + l;
	}
	memcpy(out + w, in + end_pos, inlen - end_pos);
	w += inlen - end_pos;
	if (w != newlen)
		return false;
	if (!adjust_v4_lengths(out, newlen, -(int)removed))
		return false;
	*outlen = newlen;
	return true;
}

/* Parse a DHCPv6 client/server message and Client Identifier (RFC 8415
 * §8/§9/§21.2, DUID §11). */
bool lb_parse_dhcpv6(const uint8_t *buf, size_t len, uint8_t *msgtype,
		     uint8_t *client_id, size_t *client_id_len,
		     uint8_t src_mac[6], uint8_t src_ip6[16])
{
	if (len < 14 + 40 + 8 + 4)
		return false;
	if (buf[12] != 0x86 || buf[13] != 0xdd)
		return false;
	const uint8_t *ip6 = buf + 14;
	if ((ip6[0] >> 4) != 6 || ip6[6] != 17)
		return false;
	size_t plen = rd16(ip6 + 4);
	if (plen < 8 + 4 || plen > len - 54)
		return false;
	const uint8_t *udp = ip6 + 40;
	uint16_t sport = rd16(udp), dport = rd16(udp + 2);
	if (!((sport == 546 && dport == 547) || (sport == 547 && dport == 546)))
		return false;
	size_t ulen = rd16(udp + 4);
	if (ulen < 8 + 4 || ulen > plen)
		return false;
	if (udp6_checksum(ip6 + 8, ip6 + 24, udp, ulen) != 0xffff)
		return false;
	const uint8_t *msg = udp + 8;
	if (msgtype) *msgtype = msg[0];
	if (src_mac) memcpy(src_mac, buf + 6, 6);
	if (src_ip6) memcpy(src_ip6, ip6 + 8, 16);
	size_t off = 4, outlen = 0;
	while (off + 4 <= ulen - 8) {
		uint16_t code = rd16(msg + off);
		uint16_t l = rd16(msg + off + 2);
		if (off + 4 + l > ulen - 8)
			break;
		if (code == 1 && client_id && client_id_len) {
			size_t n = l > 128 ? 128 : l;
			memcpy(client_id, msg + off + 4, n);
			outlen = n;
		}
		off += 4 + l;
	}
	if (client_id_len) *client_id_len = outlen;
	return true;
}

/* Insert Interface-ID option 18 into a DHCPv6 client message (RFC 8415
 * §21.18; L2-proxy analogue of option 82 as in the controller proxy). */
int lb_insert_dhcpv6_interface_id(const uint8_t *in, size_t inlen,
				  const char *interface_id,
				  uint8_t *out, size_t outcap, size_t *outlen)
{
	if (!interface_id || inlen < 14 + 40 + 8 + 4)
		return -1;
	if (in[12] != 0x86 || in[13] != 0xdd)
		return -1;
	const uint8_t *ip6 = in + 14;
	if ((ip6[0] >> 4) != 6 || ip6[6] != 17)
		return -1;
	const uint8_t *udp = ip6 + 40;
	if (rd16(udp) != 546 || rd16(udp + 2) != 547)
		return -1;
	size_t plen = rd16(ip6 + 4);
	size_t ulen = rd16(udp + 4);
	if (plen < 8 + 4 || plen > inlen - 54 ||
	    ulen < 8 + 4 || ulen > plen)
		return -1;
	const uint8_t *msg = udp + 8;
	if (!((msg[0] == 1) || (msg[0] == 3) || (msg[0] == 4) ||
	      (msg[0] == 5) || (msg[0] == 6) || (msg[0] == 11)))
		return -1;
	size_t old_payload = ulen - 8;
	size_t off = 4, removed = 0;
	while (off + 4 <= old_payload) {
		uint16_t code = rd16(msg + off);
		uint16_t l = rd16(msg + off + 2);
		if (off + 4 + l > old_payload)
			return -1;
		if (code == 18)
			removed += 4 + l;
		off += 4 + l;
	}
	size_t idlen = strlen(interface_id);
	if (idlen > 512)
		return -1;
	size_t optlen = 4 + idlen;
	size_t new_payload = old_payload - removed + optlen;
	long delta = (long)new_payload - (long)old_payload;
	long newlen_l = (long)inlen + delta;
	long new_plen_l = (long)plen + delta;
	long new_ulen_l = (long)ulen + delta;
	if (newlen_l <= 0 || newlen_l > 0xffff || (size_t)newlen_l > outcap ||
	    new_plen_l < 8 + 4 || new_plen_l > 0xffff ||
	    new_ulen_l < 8 + 4 || new_ulen_l > 0xffff)
		return -1;
	size_t newlen = (size_t)newlen_l;
	size_t payload_off = 14 + 40 + 8;
	memcpy(out, in, payload_off + 4);
	size_t w = payload_off + 4;
	out[w++] = 0;
	out[w++] = 18;
	out[w++] = (uint8_t)(idlen >> 8);
	out[w++] = (uint8_t)(idlen & 0xff);
	memcpy(out + w, interface_id, idlen);
	w += idlen;
	off = 4;
	while (off + 4 <= old_payload) {
		uint16_t code = rd16(msg + off);
		uint16_t l = rd16(msg + off + 2);
		if (code != 18) {
			memcpy(out + w, in + payload_off + off, 4 + l);
			w += 4 + l;
		}
		off += 4 + l;
	}
	if (off < old_payload) {
		memcpy(out + w, in + payload_off + off, old_payload - off);
		w += old_payload - off;
	}
	size_t old_payload_abs = payload_off + old_payload;
	memcpy(out + w, in + old_payload_abs, inlen - old_payload_abs);
	w += inlen - old_payload_abs;
	if (w != newlen)
		return -1;
	uint8_t *oip6 = out + 14;
	wr16(oip6 + 4, (uint16_t)new_plen_l);
	uint8_t *oudp = oip6 + 40;
	wr16(oudp + 4, (uint16_t)new_ulen_l);
	oudp[6] = 0;
	oudp[7] = 0;
	uint16_t csum = udp6_checksum(oip6 + 8, oip6 + 24, oudp,
				      (size_t)new_ulen_l);
	wr16(oudp + 6, csum);
	*outlen = newlen;
	return 1;
}

/* Rewrite a DHCPv6 server reply for the client link-local address and MAC
 * (RFC 8415 §8/§9/§18, UDP checksum RFC 8200 §8.1). */
bool lb_rewrite_dhcpv6_reply(const uint8_t *in, size_t inlen,
			     const uint8_t client_mac[6],
			     const uint8_t client_ll[16],
			     uint8_t *out, size_t outcap, size_t *outlen)
{
	if (inlen < 14 + 40 + 8 || inlen > outcap)
		return false;
	if (in[12] != 0x86 || in[13] != 0xdd)
		return false;
	const uint8_t *ip6 = in + 14;
	if ((ip6[0] >> 4) != 6 || ip6[6] != 17)
		return false;
	const uint8_t *udp = ip6 + 40;
	if (rd16(udp) != 547 || rd16(udp + 2) != 546)
		return false;
	size_t plen = rd16(ip6 + 4);
	size_t ulen = rd16(udp + 4);
	if (plen < 8 || plen > inlen - 54 || ulen < 8 || ulen > plen)
		return false;
	memcpy(out, in, inlen);
	memcpy(out, client_mac, 6);
	uint8_t *oip6 = out + 14;
	memcpy(oip6 + 24, client_ll, 16);
	uint8_t *oudp = oip6 + 40;
	oudp[6] = 0;
	oudp[7] = 0;
	wr16(oudp + 6, udp6_checksum(oip6 + 8, oip6 + 24, oudp, ulen));
	*outlen = inlen;
	return true;
}

static bool mdns_service_from_name(const char *name, char out[32])
{
	const char *labels[16];
	int n = 0;
	const char *p = name;
	while (*p && n < 16) {
		const char *dot = strchr(p, '.');
		size_t l = dot ? (size_t)(dot - p) : strlen(p);
		if (l == 0 || l >= 32)
			break;
		static char store[16][32];
		memcpy(store[n], p, l);
		store[n][l] = 0;
		labels[n] = store[n];
		n++;
		if (!dot) break;
		p = dot + 1;
	}
	for (int i = 0; i + 1 < n; i++) {
		const char *a = labels[i];
		const char *b = labels[i + 1];
		if (a[0] != '_' || a[1] == 0)
			continue;
		if (strcasecmp(b, "_tcp") != 0 && strcasecmp(b, "_udp") != 0)
			continue;
		snprintf(out, 32, "%s.%s", a, b);
		for (char *q = out; *q; q++) *q = (char)tolower((unsigned char)*q);
		return true;
	}
	return false;
}

/* Decode a DNS name with compression pointers (RFC 1035 §4.1.4). */
static bool dns_read_name(const uint8_t *buf, size_t len, size_t off,
			  char *out, size_t outcap, size_t *next)
{
	size_t pos = off, jumps = 0, ret = off;
	bool jumped = false;
	size_t o = 0;
	for (;;) {
		if (pos >= len) return false;
		uint8_t l = buf[pos];
		if (l == 0) {
			if (!jumped) ret = pos + 1;
			break;
		}
		if ((l & 0xc0) == 0xc0) {
			if (pos + 1 >= len) return false;
			if (!jumped) { ret = pos + 2; jumped = true; }
			pos = ((size_t)(l & 0x3f) << 8) | buf[pos + 1];
			if (++jumps > 16) return false;
			continue;
		}
		if (l & 0xc0) return false;
		if (pos + 1 + l > len) return false;
		if (o && o + 1 < outcap) out[o++] = '.';
		if (o + l >= outcap) return false;
		memcpy(out + o, buf + pos + 1, l);
		o += l;
		pos += 1 + l;
	}
	if (o < outcap) out[o] = 0;
	*next = ret;
	return true;
}

static void mdns_add_service(char services[][32], int max, int *n, const char *name)
{
	char svc[32];
	if (!mdns_service_from_name(name, svc))
		return;
	for (int i = 0; i < *n; i++)
		if (!strcmp(services[i], svc)) return;
	if (*n < max) snprintf(services[(*n)++], 32, "%s", svc);
}

/* Extract mDNS/DNS-SD service types and response flag (RFC 6762 §18,
 * RFC 1035 §4.1, RFC 6763 §4.1.2/§5). */
bool lb_mdns_services(const uint8_t *buf, size_t len, bool *is_response,
		      char services[][32], int max_services, int *nservices)
{
	*nservices = 0;
	if (len < 14) return false;
	size_t off = 14;
	uint16_t et = rd16(buf + 12);
	if (et == 0x8100 && len >= 18) { et = rd16(buf + 16); off = 18; }
	const uint8_t *udp = NULL;
	size_t ulen = 0;
	if (et == 0x0800) {
		if (len < off + 20) return false;
		const uint8_t *ip = buf + off;
		if ((ip[0] >> 4) != 4 || ip[9] != 17) return false;
		size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
		if (ihl < 20 || len < off + ihl + 8) return false;
		uint16_t ip_total = rd16(ip + 2);
		if (ip_total < ihl + 8 || ip_total > len - off) return false;
		if (rd16(ip + 6) & 0x3fff) return false;
		udp = ip + ihl;
		ulen = rd16(udp + 4);
		if (ulen < 8 || ulen > ip_total - ihl) return false;
	} else if (et == 0x86dd) {
		if (len < off + 40 + 8) return false;
		const uint8_t *ip6 = buf + off;
		if ((ip6[0] >> 4) != 6 || ip6[6] != 17) return false;
		udp = ip6 + 40;
		ulen = rd16(udp + 4);
		if (ulen < 8 || off + 40 + ulen > len) return false;
	} else return false;
	uint16_t sp = rd16(udp), dp = rd16(udp + 2);
	if (sp != 5353 && dp != 5353) return false;
	const uint8_t *dns = udp + 8;
	size_t dlen = ulen - 8;
	if (dlen < 12) return false;
	uint16_t flags = rd16(dns + 2);
	if (is_response) *is_response = (flags & 0x8000) != 0;
	uint16_t qd = rd16(dns + 4), an = rd16(dns + 6), ns = rd16(dns + 8), ar = rd16(dns + 10);
	if (qd + an + ns + ar > 512) return false;
	size_t pos = 12;
	char name[256];
	for (uint16_t i = 0; i < qd; i++) {
		if (!dns_read_name(dns, dlen, pos, name, sizeof(name), &pos)) return false;
		if (pos + 4 > dlen) break;
		pos += 4;
		mdns_add_service(services, max_services, nservices, name);
	}
	for (uint16_t i = 0; i < an + ns + ar; i++) {
		if (!dns_read_name(dns, dlen, pos, name, sizeof(name), &pos)) break;
		if (pos + 10 > dlen) break;
		uint16_t typ = rd16(dns + pos);
		uint16_t rdlen = rd16(dns + pos + 8);
		pos += 10;
		if (pos + rdlen > dlen) break;
		mdns_add_service(services, max_services, nservices, name);
		if ((typ == 12 || typ == 33) && rdlen > 0) {
			size_t roff = (typ == 33) ? pos + 6 : pos;
			char target[256];
			size_t dummy;
			if (roff < pos + rdlen && dns_read_name(dns, dlen, roff, target, sizeof(target), &dummy))
				mdns_add_service(services, max_services, nservices, target);
		}
		pos += rdlen;
	}
	return true;
}

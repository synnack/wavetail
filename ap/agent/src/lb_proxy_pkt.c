#include "lb_proxy_pkt.h"
#include "arp_snoop_pkt.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

#define ETH_HLEN 14
#define ARP_HLEN 28
#define IPV6_HLEN 40
#define ICMP6_NA_LEN 32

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

size_t lb_build_na(uint8_t *out, size_t outlen,
		   const uint8_t dst_mac[6], const uint8_t src_mac[6],
		   const uint8_t src_ip6[16], const uint8_t dst_ip6[16],
		   const uint8_t target_ip6[16])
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
	/* Solicited + override, router=0. */
	na[4] = 0x60;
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
	if (!all_zero(spa, 4))
		lb_learn_v4(t, spa, sha, now);
	if (op != 1) /* only answer ARP requests */
		return 0;
	if (all_zero(spa, 4)) /* ARP probe */
		return 0;
	if (!lb_ipv4_valid_unicast(spa))
		return 0;
	if (!lb_ipv4_valid_unicast(tpa) || lb_ip_is_local(t, AF_INET, tpa))
		return 0;
	const struct lb_binding *b = lb_lookup_v4(t, tpa, now);
	if (!b || !lb_mac_is_local_wifi(t, b->mac))
		return 0;
	if (!memcmp(b->mac, sha, 6) && !memcmp(spa, tpa, 4))
		return 0;
	if (!lb_mac_valid_unicast(sha))
		return 0;
	size_t n = lb_build_arp_reply(out, outlen, sha, b->mac, tpa, sha, spa);
	if (!n)
		return 0;
	*out_len = n;
	return 1;
}

int lb_handle_nd_frame(struct lb_table *t, const uint8_t *buf, size_t len,
		       uint8_t *out, size_t outlen, size_t *out_len, time_t now)
{
	uint8_t type = 0, eth_src[6], src6[16], dst6[16], target6[16], lladdr[6];
	bool has_lladdr = false;
	if (!lb_parse_nd(buf, len, &type, eth_src, src6, dst6, target6, lladdr, &has_lladdr))
		return 0;
	if (has_lladdr && memcmp(lladdr, eth_src, 6))
		return 0; /* ND link-layer option must match Ethernet source */

	if (type == 136) { /* NA */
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

	bool unspecified = all_zero(src6, 16);
	if (has_lladdr) {
		if (!unspecified)
			lb_learn_v6(t, src6, eth_src, now);
		else
			lb_learn_v6(t, target6, eth_src, now); /* DAD */
	} else if (!unspecified) {
		lb_learn_v6(t, src6, eth_src, now);
	}
	if (unspecified) /* DAD NS: no proxy reply */
		return 0;
	if (!lb_ipv6_valid_unicast(src6))
		return 0;
	if (!lb_ipv6_valid_unicast(target6) || lb_ip_is_local(t, AF_INET6, target6))
		return 0;
	const struct lb_binding *b = lb_lookup_v6(t, target6, now);
	if (!b || !lb_mac_is_local_wifi(t, b->mac))
		return 0;
	if (!lb_mac_valid_unicast(eth_src))
		return 0;
	if (!memcmp(b->mac, eth_src, 6))
		return 0;
	size_t n = lb_build_na(out, outlen, eth_src, b->mac, target6, src6, target6);
	if (!n)
		return 0;
	*out_len = n;
	return 1;
}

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

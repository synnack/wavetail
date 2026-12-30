#include "probe_pkt.h"
#include <string.h>

#define PROBE_MAC_LOCAL_UNICAST 0x02
#define PROBE_MAC_PREFIX_1 0x57
#define PROBE_AP_TAG_FNV_OFFSET 2166136261u
#define PROBE_AP_TAG_FNV_PRIME 16777619u

long probe_elapsed_ms(const struct timespec *start, const struct timespec *now)
{
	long ms = (now->tv_sec - start->tv_sec) * 1000L +
		  (now->tv_nsec - start->tv_nsec) / 1000000L;
	return ms > 0 ? ms : 0;
}

enum {
	ETHERTYPE_OFFSET = 12,
	ETHERTYPE_IPV4 = 0x0800,
	IP_PROTO_OFFSET = 23,
	IPPROTO_UDP = 17,
	IP_IHL_OFFSET = 14,
	IHL_MASK = 0x0f,
	IHL_TO_BYTES_SHIFT = 2,
	UDP_DPORT_FROM_IHL = 16,
	DHCP_CLIENT_PORT = 68,
	BPF_ACCEPT_SNAPLEN = 0xffff,
};

uint16_t probe_ap_tag(const uint8_t hw[6])
{
	uint32_t hash = PROBE_AP_TAG_FNV_OFFSET;
	for (int i = 0; i < 6; i++) {
		hash ^= hw[i];
		hash *= PROBE_AP_TAG_FNV_PRIME;
	}
	return (uint16_t)((hash >> 16) ^ hash);
}

void probe_build_client_mac(uint8_t mac[6], uint16_t ap_tag, uint16_t vlan)
{
	mac[0] = PROBE_MAC_LOCAL_UNICAST;
	mac[1] = PROBE_MAC_PREFIX_1;
	mac[2] = (uint8_t)(ap_tag >> 8);
	mac[3] = (uint8_t)ap_tag;
	mac[4] = (uint8_t)(vlan >> 8);
	mac[5] = (uint8_t)vlan;
}

/* Classic-BPF filter for DHCPv4 replies (RFC 791 §3.1 IPv4, RFC 768 UDP,
 * RFC 2131 §4.1 UDP 67->68): match IPv4/UDP and destination port 68. */
int probe_build_dhcp_reply_bpf(struct sock_filter *out, size_t cap)
{
	static const struct sock_filter code[] = {
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, ETHERTYPE_OFFSET),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETHERTYPE_IPV4, 0, 9),
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, IP_PROTO_OFFSET),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP, 0, 7),
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, IP_IHL_OFFSET),
		BPF_STMT(BPF_ALU | BPF_AND | BPF_K, IHL_MASK),
		BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, IHL_TO_BYTES_SHIFT),
		BPF_STMT(BPF_MISC | BPF_TAX, 0),
		BPF_STMT(BPF_LD | BPF_H | BPF_IND, UDP_DPORT_FROM_IHL),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, DHCP_CLIENT_PORT, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, BPF_ACCEPT_SNAPLEN),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	const size_t n = sizeof(code) / sizeof(code[0]);
	if (!out || cap < n)
		return -1;
	memcpy(out, code, sizeof(code));
	return (int)n;
}

/* One's-complement Internet checksum (RFC 1071 §1), used for IPv4 headers
 * (RFC 791 §3.1), UDP (RFC 768) and ICMPv6 (RFC 4443 §2.3). */
uint16_t probe_csum16(const void *data, size_t len, uint32_t init)
{
	const uint8_t *p = data;
	uint32_t sum = init;
	size_t i = 0;
	while (i + 1 < len) {
		sum += (uint32_t)((p[i] << 8) | p[i + 1]);
		i += 2;
	}
	if (i < len)
		sum += (uint32_t)p[i] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}

/* Build a DHCPv4 DISCOVER probe frame (RFC 2131 §4.1 BOOTREQUEST, RFC 2132
 * §2 option format, option 53=1, option 55 PRL). */
int probe_build_dhcp_discover(uint8_t *buf, size_t cap,
			      const uint8_t mac[6], uint32_t xid)
{
	const size_t dhcp_len = 300;
	const size_t ip_len = 20 + 8 + dhcp_len;
	const size_t total = 14 + ip_len;
	if (!buf || cap < total)
		return -1;
	memset(buf, 0, total);
	memset(buf, 0xff, 6);
	memcpy(buf + 6, mac, 6);
	buf[12] = 0x08; buf[13] = 0x00;
	uint8_t *ip = buf + 14;
	ip[0] = 0x45;
	ip[2] = (uint8_t)(ip_len >> 8);
	ip[3] = (uint8_t)ip_len;
	ip[8] = 64;
	ip[9] = 17;
	ip[16] = ip[17] = ip[18] = ip[19] = 0xff;
	uint16_t csum = probe_csum16(ip, 20, 0);
	ip[10] = (uint8_t)(csum >> 8);
	ip[11] = (uint8_t)csum;
	uint8_t *udp = ip + 20;
	udp[0] = 0; udp[1] = 68;
	udp[2] = 0; udp[3] = 67;
	uint16_t ulen = (uint16_t)(8 + dhcp_len);
	udp[4] = (uint8_t)(ulen >> 8);
	udp[5] = (uint8_t)ulen;
	uint8_t *b = udp + 8;
	b[0] = 1; b[1] = 1; b[2] = 6;
	b[4] = (uint8_t)(xid >> 24); b[5] = (uint8_t)(xid >> 16);
	b[6] = (uint8_t)(xid >> 8); b[7] = (uint8_t)xid;
	b[10] = 0x80;
	memcpy(b + 28, mac, 6);
	b[236] = 99; b[237] = 130; b[238] = 83; b[239] = 99;
	b[240] = 53; b[241] = 1; b[242] = 1;
	b[243] = 55; b[244] = 5; b[245] = 1; b[246] = 3; b[247] = 6; b[248] = 15; b[249] = 51;
	b[250] = 255;
	return (int)total;
}

/* Parse a DHCPv4 server reply (RFC 2131 §4.1 BOOTREPLY, RFC 2132 §2/§3.3/
 * §3.6/§9.2/§9.10: type 53, server id 54, DNS 6) and match xid/MAC. */
int probe_parse_dhcp_reply(const uint8_t *frame, size_t len,
			   uint32_t xid, const uint8_t mac[6],
			   uint8_t msg_type, uint8_t offered_ip[4],
			   uint8_t server_ip[4], uint8_t dns[4][4],
			   int *dns_count)
{
	if (dns_count)
		*dns_count = 0;
	if (!frame || len < 14 + 20 + 8 + 240 || frame[12] != 0x08 || frame[13] != 0)
		return 0;
	const uint8_t *ip = frame + 14;
	if ((ip[0] >> 4) != 4 || ip[9] != 17)
		return 0;
	size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
	if (ihl < 20 || len < 14 + ihl + 8 + 240)
		return 0;
	const uint8_t *udp = ip + ihl;
	if (udp[0] != 0 || udp[1] != 67 || udp[2] != 0 || udp[3] != 68)
		return 0;
	const uint8_t *b = udp + 8;
	if (b[0] != 2 || memcmp(b + 28, mac, 6) != 0)
		return 0;
	uint32_t rxid = ((uint32_t)b[4] << 24) | ((uint32_t)b[5] << 16) |
			((uint32_t)b[6] << 8) | b[7];
	if (rxid != xid)
		return 0;
	if (offered_ip)
		memcpy(offered_ip, b + 16, 4);
	if (server_ip)
		memset(server_ip, 0, 4);
	size_t off = 240;
	uint8_t mt = 0;
	while (off < 240 + 300 && 14 + ihl + 8 + off < len) {
		uint8_t code = b[off];
		if (code == 255)
			break;
		if (code == 0) { off++; continue; }
		if (off + 2 > len - (14 + ihl + 8))
			break;
		uint8_t olen = b[off + 1];
		if (off + 2 + olen > len - (14 + ihl + 8))
			break;
		const uint8_t *v = b + off + 2;
		if (code == 53 && olen == 1)
			mt = v[0];
		else if (code == 54 && olen == 4 && server_ip)
			memcpy(server_ip, v, 4);
		else if (code == 6 && olen >= 4 && dns && dns_count) {
			for (size_t k = 0; k + 4 <= olen && *dns_count < 4; k += 4) {
				memcpy(dns[*dns_count], v + k, 4);
				(*dns_count)++;
			}
		}
		off += 2 + olen;
	}
	if (msg_type && mt != msg_type)
		return 0;
	return 1;
}

static int dns_encode_name(uint8_t *out, size_t cap, const char *name)
{
	size_t pos = 0;
	if (!name || !*name || !strcmp(name, ".")) {
		if (cap < 1) return -1;
		out[0] = 0;
		return 1;
	}
	const char *p = name;
	while (*p) {
		const char *dot = strchr(p, '.');
		size_t l = dot ? (size_t)(dot - p) : strlen(p);
		if (l == 0 || l > 63 || pos + 1 + l + 1 > cap)
			return -1;
		out[pos++] = (uint8_t)l;
		memcpy(out + pos, p, l);
		pos += l;
		if (!dot) break;
		p = dot + 1;
		if (!*p) break;
	}
	if (pos + 1 > cap) return -1;
	out[pos++] = 0;
	return (int)pos;
}

/* Build a DNS A query (RFC 1035 §4.1.1/§4.1.2: RD, QDCOUNT=1, QTYPE A/IN). */
int probe_build_dns_a(uint8_t *buf, size_t cap, uint16_t id, const char *name)
{
	if (!buf || cap < 12 + 5 + 4)
		return -1;
	memset(buf, 0, 12);
	buf[0] = (uint8_t)(id >> 8);
	buf[1] = (uint8_t)id;
	buf[2] = 0x01; /* RD */
	buf[5] = 1;    /* QDCOUNT */
	int n = dns_encode_name(buf + 12, cap - 12 - 4, name);
	if (n < 0)
		return -1;
	size_t off = 12 + (size_t)n;
	buf[off++] = 0; buf[off++] = 1; /* A */
	buf[off++] = 0; buf[off++] = 1; /* IN */
	return (int)off;
}

static int dns_skip_name(const uint8_t *buf, size_t len, size_t off, size_t *next)
{
	int hops = 0;
	while (off < len) {
		uint8_t l = buf[off];
		if (l == 0) { *next = off + 1; return 0; }
		if ((l & 0xc0) == 0xc0) {
			if (off + 2 > len) return -1;
			*next = off + 2;
			return 0;
		}
		if (l & 0xc0) return -1;
		off += 1 + l;
		if (++hops > 128) return -1;
	}
	return -1;
}

/* Parse a DNS response (RFC 1035 §4.1.1/§4.1.3/§4.1.4): id, response bit,
 * NOERROR, and first IN A record. */
int probe_parse_dns_a(const uint8_t *buf, size_t len, uint16_t id, uint8_t out[4])
{
	if (!buf || len < 12)
		return 0;
	if (((uint16_t)buf[0] << 8 | buf[1]) != id)
		return 0;
	if (!(buf[2] & 0x80) || (buf[3] & 0x0f) != 0)
		return 0;
	int qd = (buf[4] << 8) | buf[5];
	int an = (buf[6] << 8) | buf[7];
	size_t off = 12;
	for (int i = 0; i < qd; i++) {
		if (dns_skip_name(buf, len, off, &off) < 0 || off + 4 > len)
			return 0;
		off += 4;
	}
	for (int i = 0; i < an; i++) {
		if (dns_skip_name(buf, len, off, &off) < 0 || off + 10 > len)
			return 0;
		uint16_t typ = ((uint16_t)buf[off] << 8) | buf[off + 1];
		uint16_t cls = ((uint16_t)buf[off + 2] << 8) | buf[off + 3];
		uint16_t rdlen = ((uint16_t)buf[off + 8] << 8) | buf[off + 9];
		off += 10;
		if (off + rdlen > len) return 0;
		if (typ == 1 && cls == 1 && rdlen == 4) {
			if (out) memcpy(out, buf + off, 4);
			return 1;
		}
		off += rdlen;
	}
	return 0;
}

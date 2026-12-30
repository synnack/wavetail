#define _GNU_SOURCE
#include "ops_probe.h"
#include "probe_pkt.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_LB_VLANS 16
#define DHCP_PROBE_TIMEOUT_MS 1440L
#define DHCP_PROBE_POLL_SLICE_MS 120L

static pthread_mutex_t g_cfg_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_probe_domain[256];
static int g_expected_mtu;
static int g_lb_vlans[MAX_LB_VLANS];
static int g_lb_count;

void ops_probe_set_config(const char *probe_domain, int expected_mtu,
			  const int *lb_vlans, int lb_count)
{
	pthread_mutex_lock(&g_cfg_lock);
	memset(g_probe_domain, 0, sizeof(g_probe_domain));
	if (probe_domain) {
		bool ok = true;
		size_t n = strlen(probe_domain);
		if (n >= sizeof(g_probe_domain)) ok = false;
		for (size_t i = 0; i < n && ok; i++) {
			char c = probe_domain[i];
			if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			      (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'))
				ok = false;
		}
		if (ok) snprintf(g_probe_domain, sizeof(g_probe_domain), "%s", probe_domain);
	}
	g_expected_mtu = expected_mtu > 0 ? expected_mtu : 2030;
	if (lb_count < 0) lb_count = 0;
	if (lb_count > MAX_LB_VLANS) lb_count = MAX_LB_VLANS;
	g_lb_count = 0;
	for (int i = 0; i < lb_count; i++) {
		if (lb_vlans[i] > 0 && lb_vlans[i] < 4095)
			g_lb_vlans[g_lb_count++] = lb_vlans[i];
	}
	pthread_mutex_unlock(&g_cfg_lock);
}

static int read_sys_int(const char *path)
{
	FILE *f = fopen(path, "r");
	if (!f) return -1;
	int v = -1;
	if (fscanf(f, "%d", &v) != 1) v = -1;
	fclose(f);
	return v;
}

static int iface_index(const char *iface)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return 0;
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%.*s", (int)sizeof(ifr.ifr_name) - 1, iface);
	int idx = 0;
	if (ioctl(fd, SIOCGIFINDEX, &ifr) == 0)
		idx = ifr.ifr_ifindex;
	close(fd);
	return idx;
}

static int iface_hwaddr(const char *iface, uint8_t hw[6])
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return 0;
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%.*s", (int)sizeof(ifr.ifr_name) - 1, iface);
	int ok = ioctl(fd, SIOCGIFHWADDR, &ifr) == 0;
	if (ok) memcpy(hw, ifr.ifr_hwaddr.sa_data, 6);
	close(fd);
	return ok;
}

/* Attach the DHCP reply cBPF filter (RFC 791/768/2131) to the probe socket. */
static void attach_udp_bpf(int fd)
{
	struct sock_filter code[16];
	int n = probe_build_dhcp_reply_bpf(code, sizeof(code) / sizeof(code[0]));
	if (n <= 0)
		return;
	struct sock_fprog prog = { .len = (unsigned short)n, .filter = code };
	(void)setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog));
}

/* Active DHCPv4 DISCOVER probe on a local-breakout VLAN (RFC 2131 §4.1,
 * RFC 2132 §2/§9); parses the first matching server reply. */
static int dhcp_probe_iface(const char *iface, int vlan, uint8_t offered[4],
			    uint8_t server[4], uint8_t dns[4][4], int *dns_count,
			    uint8_t *msg_type, long *latency_ms)
{
	int idx = iface_index(iface);
	if (!idx) return 0;
	int fd = socket(AF_PACKET, SOCK_RAW, htons(0x0800));
	if (fd < 0) return 0;
	attach_udp_bpf(fd);
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(0x0800);
	sll.sll_ifindex = idx;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(fd);
		return 0;
	}
	uint8_t hw[6];
	if (!iface_hwaddr(iface, hw)) { close(fd); return 0; }
	uint8_t mac[6];
	probe_build_client_mac(mac, probe_ap_tag(hw), (uint16_t)vlan);
	uint32_t xid = (uint32_t)time(NULL) ^ ((uint32_t)vlan << 16) ^ (uint32_t)getpid();
	uint8_t frame[400];
	int flen = probe_build_dhcp_discover(frame, sizeof(frame), mac, xid);
	if (flen <= 0) { close(fd); return 0; }
	struct sockaddr_ll tx = sll;
	tx.sll_halen = 6;
	memset(tx.sll_addr, 0xff, 6);
	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	if (sendto(fd, frame, (size_t)flen, 0, (struct sockaddr *)&tx, sizeof(tx)) < 0) {
		close(fd);
		return 0;
	}
	uint8_t buf[1600];
	int ok = 0;
	while (!ok) {
		clock_gettime(CLOCK_MONOTONIC, &t1);
		long elapsed = probe_elapsed_ms(&t0, &t1);
		if (elapsed >= DHCP_PROBE_TIMEOUT_MS)
			break;
		long left = DHCP_PROBE_TIMEOUT_MS - elapsed;
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		long slice = left < DHCP_PROBE_POLL_SLICE_MS ? left : DHCP_PROBE_POLL_SLICE_MS;
		if (poll(&pfd, 1, (int)slice) <= 0)
			continue;
		ssize_t n = recv(fd, buf, sizeof(buf), 0);
		if (n <= 0)
			continue;
		if (probe_parse_dhcp_reply(buf, (size_t)n, xid, mac, 0,
					   offered, server, dns, dns_count)) {
			/* Determine msg type separately: accept any server reply. */
			if (n >= 14 + 28 + 240 + 4) {
				const uint8_t *b = buf + 14 + 20 + 8;
				uint8_t mt = 0;
				size_t off = 240;
				while (off + 2 < (size_t)n - (14 + 20 + 8)) {
					uint8_t c = b[off];
					if (c == 255) break;
					if (c == 0) { off++; continue; }
					uint8_t l = b[off + 1];
					if (c == 53 && l == 1) { mt = b[off + 2]; break; }
					off += 2 + l;
				}
				if (mt) *msg_type = mt;
			}
			ok = 1;
		}
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	if (latency_ms)
		*latency_ms = (long)((t1.tv_sec - t0.tv_sec) * 1000 +
				     (t1.tv_nsec - t0.tv_nsec) / 1000000);
	close(fd);
	return ok;
}

/* Active DNS A query probe against a learned DHCP DNS server (RFC 1035
 * §4.1.1/§4.1.2/§4.1.3). */
static int dns_probe_server(const uint8_t server[4], const char *domain,
			    uint8_t out[4], long *latency_ms)
{
	if (!domain || !*domain) return 0;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return 0;
	struct timeval tv = { .tv_sec = 0, .tv_usec = 600000 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	struct sockaddr_in dst;
	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_port = htons(53);
	memcpy(&dst.sin_addr, server, 4);
	uint16_t id = (uint16_t)(time(NULL) ^ getpid());
	uint8_t q[512];
	int qlen = probe_build_dns_a(q, sizeof(q), id, domain);
	if (qlen <= 0) { close(fd); return 0; }
	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	if (sendto(fd, q, (size_t)qlen, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
		close(fd);
		return 0;
	}
	uint8_t resp[1024];
	ssize_t n = recv(fd, resp, sizeof(resp), 0);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	int ok = 0;
	if (n > 0 && probe_parse_dns_a(resp, (size_t)n, id, out)) {
		ok = 1;
		if (latency_ms)
			*latency_ms = (long)((t1.tv_sec - t0.tv_sec) * 1000 +
					     (t1.tv_nsec - t0.tv_nsec) / 1000000);
	}
	close(fd);
	return ok;
}

static int lldp_fd = -1;
static int lldp_idx;

/* LLDP receive socket on Ethernet (IEEE 802.1AB, EtherType 0x88cc). */
static void lldp_init(void)
{
	if (lldp_fd >= 0) return;
	lldp_idx = iface_index("eth0");
	if (!lldp_idx) return;
	int fd = socket(AF_PACKET, SOCK_RAW, htons(0x88cc));
	if (fd < 0) return;
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(0x88cc);
	sll.sll_ifindex = lldp_idx;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(fd);
		return;
	}
	struct packet_mreq mr;
	memset(&mr, 0, sizeof(mr));
	mr.mr_ifindex = lldp_idx;
	mr.mr_type = PACKET_MR_PROMISC;
	(void)setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr));
	int fl = fcntl(fd, F_GETFL, 0);
	if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	lldp_fd = fd;
}

static int collect_lldp_hex(char *out, size_t outlen)
{
	lldp_init();
	if (lldp_fd < 0) return 0;
	uint8_t buf[1500];
	int got = 0;
	for (int i = 0; i < 8; i++) {
		ssize_t n = recv(lldp_fd, buf, sizeof(buf), 0);
		if (n <= 0) break;
		if (n < 14 || buf[12] != 0x88 || buf[13] != 0xcc) continue;
		if ((size_t)n * 2 + 1 > outlen) continue;
		static const char hex[] = "0123456789abcdef";
		for (ssize_t k = 0; k < n; k++) {
			out[k * 2] = hex[buf[k] >> 4];
			out[k * 2 + 1] = hex[buf[k] & 0x0f];
		}
		out[n * 2] = 0;
		got = (int)n;
	}
	return got;
}

/* Path-MTU probe via ICMP echo with DF and padded payload (RFC 791 §3.1,
 * RFC 792 Echo Request/Reply). */
static int mtu_ping_once(int fd, struct sockaddr_in *dst, int mtu, uint16_t seq)
{
	if (mtu < 1280) mtu = 1280;
	int icmp_len = mtu - 20;
	if (icmp_len < 8) icmp_len = 8;
	uint8_t *pkt = calloc(1, (size_t)icmp_len);
	if (!pkt) return 0;
	pkt[0] = 8; /* echo request */
	pkt[1] = 0;
	uint16_t id = (uint16_t)(getpid() & 0xffff);
	uint16_t s = htons(seq);
	memcpy(pkt + 4, &id, 2);
	memcpy(pkt + 6, &s, 2);
	for (int i = 8; i < icmp_len; i++) pkt[i] = (uint8_t)i;
	uint16_t csum = probe_csum16(pkt, (size_t)icmp_len, 0);
	pkt[2] = (uint8_t)(csum >> 8);
	pkt[3] = (uint8_t)csum;
	if (sendto(fd, pkt, (size_t)icmp_len, 0, (struct sockaddr *)dst, sizeof(*dst)) < 0) {
		free(pkt);
		return 0;
	}
	free(pkt);
	uint8_t buf[10000];
	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	for (;;) {
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		clock_gettime(CLOCK_MONOTONIC, &t1);
		long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
		if (ms >= 400) return 0;
		int pr = poll(&pfd, 1, 400 - (int)ms);
		if (pr <= 0) continue;
		ssize_t n = recv(fd, buf, sizeof(buf), 0);
		if (n < 28) continue;
		int ihl = (buf[0] & 0x0f) * 4;
		if (ihl < 20 || n < ihl + 8) continue;
		const uint8_t *ic = buf + ihl;
		if (ic[0] != 0 || ic[1] != 0) continue;
		uint16_t rid, rseq;
		memcpy(&rid, ic + 4, 2);
		memcpy(&rseq, ic + 6, 2);
		if (rid == id && ntohs(rseq) == seq) return 1;
	}
}

static int mtu_probe(const char *host, int expected)
{
	if (!host || !*host) return 0;
	struct addrinfo hints, *res = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res)
		return 0;
	struct sockaddr_in dst;
	memcpy(&dst, res->ai_addr, sizeof(dst));
	freeaddrinfo(res);
	int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (fd < 0) return 0;
	int pmtu = 2; /* IP_PMTUDISC_DO */
	if (setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu)) < 0) {
		/* keep going; raw socket may still enforce DF on some kernels */
	}
	int sizes[8];
	int ns = 0;
	int exp = expected > 1280 ? expected : 9000;
	if (exp > 9000) exp = 9000;
	sizes[ns++] = exp;
	const int fallback[] = { 9000, 4000, 2000, 1600, 1500, 1492, 1400, 1280 };
	for (size_t i = 0; i < sizeof(fallback) / sizeof(fallback[0]) && ns < 8; i++) {
		int dup = 0;
		for (int j = 0; j < ns; j++) if (sizes[j] == fallback[i]) dup = 1;
		if (!dup && fallback[i] < sizes[0]) sizes[ns++] = fallback[i];
	}
	int path = 0;
	for (int i = 0; i < ns; i++) {
		if (mtu_ping_once(fd, &dst, sizes[i], (uint16_t)(100 + i))) {
			path = sizes[i];
			break;
		}
	}
	close(fd);
	return path;
}

static int json_append(char *buf, size_t cap, int off, const char *fmt, ...)
{
	if (off < 0 || (size_t)off >= cap) return -1;
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(buf + off, cap - (size_t)off, fmt, ap);
	va_end(ap);
	if (n < 0 || (size_t)off + (size_t)n >= cap) return -1;
	return off + n;
}

static void ip4_str(const uint8_t ip[4], char *out, size_t outlen)
{
	snprintf(out, outlen, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

char *ops_probe_collect_json(const char *controller_host)
{
	char domain[256];
	int expected;
	int vlans[MAX_LB_VLANS], vcount;
	pthread_mutex_lock(&g_cfg_lock);
	snprintf(domain, sizeof(domain), "%s", g_probe_domain);
	expected = g_expected_mtu;
	vcount = g_lb_count;
	memcpy(vlans, g_lb_vlans, sizeof(vlans));
	pthread_mutex_unlock(&g_cfg_lock);

	char *buf = calloc(1, 16384);
	if (!buf) return NULL;
	int off = json_append(buf, 16384, 0, "{");
	bool first = true;
	char lldp_hex[3000];
	if (collect_lldp_hex(lldp_hex, sizeof(lldp_hex)) > 0) {
		off = json_append(buf, 16384, off, "\"lldp_frame\":\"%s\"", lldp_hex);
		first = false;
	}
	int speed = read_sys_int("/sys/class/net/eth0/speed");
	int carrier = read_sys_int("/sys/class/net/eth0/carrier");
	int lmtu = read_sys_int("/sys/class/net/eth0/mtu");
	if (off >= 0) {
		off = json_append(buf, 16384, off, "%s\"link\":{\"iface\":\"eth0\",\"carrier\":%s,\"speed_mbps\":%d,\"mtu\":%d}",
				  first ? "" : ",", carrier > 0 ? "true" : "false",
				  speed > 0 ? speed : 0, lmtu > 0 ? lmtu : 0);
		first = false;
	}
	int path = mtu_probe(controller_host, expected);
	if (path > 0 && off >= 0) {
		if (expected > 0)
			off = json_append(buf, 16384, off, "%s\"mtu_path\":%d,\"mtu_expected\":%d",
					  first ? "" : ",", path, expected);
		else
			off = json_append(buf, 16384, off, "%s\"mtu_path\":%d",
					  first ? "" : ",", path);
		first = false;
	}
	if (vcount > 0 && off >= 0) {
		off = json_append(buf, 16384, off, "%s\"probes\":[", first ? "" : ",");
		bool pfirst = true;
		for (int i = 0; i < vcount && off >= 0; i++) {
			int vlan = vlans[i];
			char iface[64], vpath[96];
			struct stat st;
			if (stat("/sys/class/net/br-lan", &st) != 0)
				continue;
			snprintf(vpath, sizeof(vpath), "/sys/class/net/br-lan.%d", vlan);
			if (stat(vpath, &st) == 0)
				snprintf(iface, sizeof(iface), "br-lan.%d", vlan);
			else
				snprintf(iface, sizeof(iface), "br-lan");
			uint8_t offered[4] = {0}, server[4] = {0}, dns[4][4];
			int dns_count = 0;
			uint8_t mt = 0;
			long ms = 0;
			int ok = dhcp_probe_iface(iface, vlan, offered, server, dns, &dns_count, &mt, &ms);
			char sip[32] = "", oip[32] = "";
			ip4_str(server, sip, sizeof(sip));
			ip4_str(offered, oip, sizeof(oip));
			if (ok && mt == 6) {
				off = json_append(buf, 16384, off,
					"%s{\"vlan\":%d,\"probe\":\"dhcp\",\"ok\":false,\"latency_ms\":%ld,\"detail\":\"dhcp nak\"}",
					pfirst ? "" : ",", vlan, ms);
				ok = 0;
			} else if (ok) {
				off = json_append(buf, 16384, off,
					"%s{\"vlan\":%d,\"probe\":\"dhcp\",\"ok\":true,\"latency_ms\":%ld,\"offered_ip\":\"%s\",\"dns_servers\":[",
					pfirst ? "" : ",", vlan, ms, oip);
				for (int d = 0; d < dns_count && off >= 0; d++) {
					char dip[32];
					ip4_str(dns[d], dip, sizeof(dip));
					off = json_append(buf, 16384, off, "%s\"%s\"", d ? "," : "", dip);
				}
				off = json_append(buf, 16384, off, "]}");
			} else {
				off = json_append(buf, 16384, off,
					"%s{\"vlan\":%d,\"probe\":\"dhcp\",\"ok\":false,\"latency_ms\":%ld,\"detail\":\"dhcp timeout\"}",
					pfirst ? "" : ",", vlan, ms);
			}
			pfirst = false;
			if (ok && dns_count > 0 && domain[0]) {
				uint8_t rip[4];
				long dms = 0;
				int dok = dns_probe_server(dns[0], domain, rip, &dms);
				char dip[32] = "";
				ip4_str(rip, dip, sizeof(dip));
				off = json_append(buf, 16384, off,
					"%s{\"vlan\":%d,\"probe\":\"dns\",\"ok\":%s,\"latency_ms\":%ld,\"resolved_ip\":\"%s\",\"detail\":\"%s\"}",
					pfirst ? "" : ",", vlan, dok ? "true" : "false", dms,
					dok ? dip : "", dok ? "ok" : "dns failed");
				pfirst = false;
			}
		}
		off = json_append(buf, 16384, off, "]");
	}
	off = json_append(buf, 16384, off, "}");
	if (off < 0) {
		free(buf);
		return NULL;
	}
	return buf;
}

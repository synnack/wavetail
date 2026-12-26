/*
 * Local-breakout ARP/ND proxy and BUM suppression helper.
 *
 * Local-breakout SSIDs share br-lan with the wired upstream port. Wireless
 * bridge ports have unicast/broadcast/multicast flooding disabled, so ARP and
 * ND requests cannot rely on bridge flooding. This module snoops ARP/ND/DHCP
 * on the bridge with kernel-filtered AF_PACKET sockets, learns IPv4/IPv6
 * bindings for clients currently learned on local-breakout wifi ports (bridge
 * FDB), and answers ARP/ND requests with unicast proxy replies preserving the
 * client's real MAC. Unknown requests still go once to the wired uplink; they
 * are never flooded to other wireless clients.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/netlink.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <libubox/uloop.h>

#include "lb_proxy_pkt.h"

#define LB_MAX_IFACES 32
#define LB_FDB_MIN_INTERVAL_MS 1000

static struct lb_table g_lb_table;
static uint32_t g_lb_ifindexes[LB_MAX_IFACES];
static int g_lb_ifindex_count;
static int g_br_ifindex;
static bool g_sockets_open;
static uint64_t g_fdb_last_ms;

static int g_arp_fd = -1;
static int g_nd_fd = -1;
static int g_dhcp_fd = -1;
static int g_dhcp_req_fd = -1;
static int g_dhcp6_req_fd = -1;
static int g_dhcp6_rep_fd = -1;
static int g_mdns4_fd = -1;
static int g_mdns6_fd = -1;
static int g_bum_fd = -1;
static int g_tx_fd = -1;
static int g_uplink_ifindex;
static int g_lb_vlan;
static int g_local_mac_ifidx[LB_MAX_LOCAL_MACS];
static struct uloop_fd g_arp_ufd;
static struct uloop_fd g_nd_ufd;
static struct uloop_fd g_dhcp_ufd;
static struct uloop_fd g_dhcp_req_ufd;
static struct uloop_fd g_dhcp6_req_ufd;
static struct uloop_fd g_dhcp6_rep_ufd;
static struct uloop_fd g_mdns4_ufd;
static struct uloop_fd g_mdns6_ufd;
static struct uloop_fd g_bum_ufd;

extern void agent_fp_observe(const char *json);
static bool ifindex_is_local(int ifindex);

static uint64_t lb_now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

struct lb_identity {
	int ifindex;
	int vid;
	char ifname[IFNAMSIZ];
	char band[8];
	char bssid[24];
	char ssid[128];
};
static struct lb_identity g_identities[64];
static int g_identity_count;
static char g_ap_name[64];
static time_t g_identity_mtime;
static long g_identity_mtime_ns;
static ino_t g_identity_ino;
static off_t g_identity_size;

static struct lb_mdns_policy g_mdns_policy;
static time_t g_mdns_policy_mtime;
static long g_mdns_policy_mtime_ns;
static ino_t g_mdns_policy_ino;
static off_t g_mdns_policy_size;

struct lb_v6_pending {
	uint8_t duid[128];
	size_t duid_len;
	uint8_t mac[6];
	uint8_t ll[16];
	uint64_t at_ms;
};
static struct lb_v6_pending g_v6_pending[LB_MAX_LOCAL_MACS];
static int g_v6_pending_n;

static const char *lb_band_label(const char *band)
{
	if (!strcmp(band, "2g")) return "2.4GHz";
	if (!strcmp(band, "5g")) return "5GHz";
	if (!strcmp(band, "6g")) return "6GHz";
	return band;
}

static bool lb_build_circuit(const struct lb_identity *id, char *out, size_t cap)
{
	if (!g_ap_name[0] || cap < 2)
		return false;
	size_t n = (size_t)snprintf(out, cap, "%s", g_ap_name);
	if (n >= cap)
		return false;
	if (id && id->band[0]) {
		size_t add = (size_t)snprintf(out + n, cap - n, "/%s",
					       lb_band_label(id->band));
		if (add >= cap - n)
			return false;
		n += add;
	}
	if (id && id->ssid[0]) {
		size_t add = (size_t)snprintf(out + n, cap - n, "/%s", id->ssid);
		if (add >= cap - n)
			return false;
		n += add;
	}
	return true;
}

static void lb_refresh_identities(void)
{
	const char *path = "/etc/wifictl/bss.identity";
	struct stat st;
	if (stat(path, &st) != 0) {
		g_identity_count = 0;
		g_ap_name[0] = 0;
		g_lb_vlan = 0;
		g_identity_mtime = 0;
		g_identity_mtime_ns = 0;
		g_identity_ino = 0;
		g_identity_size = 0;
		return;
	}
	if (st.st_mtime == g_identity_mtime &&
	    st.st_mtim.tv_nsec == g_identity_mtime_ns &&
	    st.st_ino == g_identity_ino && st.st_size == g_identity_size)
		return;
	g_identity_mtime = st.st_mtime;
	g_identity_mtime_ns = st.st_mtim.tv_nsec;
	g_identity_ino = st.st_ino;
	g_identity_size = st.st_size;
	g_identity_count = 0;
	g_ap_name[0] = 0;
	g_lb_vlan = 0;
	FILE *f = fopen(path, "r");
	if (!f) {
		g_identity_mtime = 0;
		g_identity_mtime_ns = 0;
		g_identity_ino = 0;
		g_identity_size = 0;
		return;
	}
	char line[512];
	while (fgets(line, sizeof(line), f)) {
		char *nl = strchr(line, '\n');
		if (nl) *nl = 0;
		if (!strncmp(line, "ap\t", 3)) {
			snprintf(g_ap_name, sizeof(g_ap_name), "%s", line + 3);
			continue;
		}
		if (g_identity_count >= 64) continue;
		char *fields[5] = {0};
		int nf = 0;
		char *p = line;
		while (p && nf < 5) {
			fields[nf++] = p;
			char *tab = strchr(p, '\t');
			if (!tab) break;
			*tab = 0;
			p = tab + 1;
		}
		if (nf < 5) continue;
		errno = 0;
		char *vend = NULL;
		long vlong = strtol(fields[1], &vend, 10);
		if (errno || !vend || vend == fields[1] || *vend ||
		    vlong < 0 || vlong > 4094)
			continue;
		int vid = (int)vlong;
		int idx = (int)if_nametoindex(fields[0]);
		if (idx <= 0) continue;
		struct lb_identity *id = &g_identities[g_identity_count++];
		memset(id, 0, sizeof(*id));
		id->ifindex = idx;
		id->vid = vid;
		snprintf(id->ifname, sizeof(id->ifname), "%s", fields[0]);
		snprintf(id->band, sizeof(id->band), "%s", fields[2]);
		snprintf(id->bssid, sizeof(id->bssid), "%s", fields[3]);
		snprintf(id->ssid, sizeof(id->ssid), "%s", fields[4]);
		if (g_lb_vlan == 0 && vid > 0) g_lb_vlan = vid;
	}
	fclose(f);
}

static const struct lb_identity *lb_identity_for_mac(const uint8_t mac[6])
{
	for (int i = 0; i < g_lb_table.local_mac_count; i++) {
		if (memcmp(g_lb_table.local_macs[i], mac, 6))
			continue;
		int ifidx = g_local_mac_ifidx[i];
		for (int j = 0; j < g_identity_count; j++)
			if (g_identities[j].ifindex == ifidx)
				return &g_identities[j];
	}
	return NULL;
}

static int lb_vlan_for_mac(const uint8_t mac[6])
{
	const struct lb_identity *id = lb_identity_for_mac(mac);
	if (id && id->vid > 0)
		return id->vid;
	return g_lb_vlan;
}

static void lb_refresh_mdns_policy(void)
{
	const char *path = "/etc/wifictl/mdns.policy";
	struct stat st;
	if (stat(path, &st) != 0) {
		if (g_mdns_policy_mtime || g_mdns_policy_ino) {
			memset(&g_mdns_policy, 0, sizeof(g_mdns_policy));
		}
		g_mdns_policy_mtime = 0;
		g_mdns_policy_mtime_ns = 0;
		g_mdns_policy_ino = 0;
		g_mdns_policy_size = 0;
		return;
	}
	if (st.st_mtime == g_mdns_policy_mtime &&
	    st.st_mtim.tv_nsec == g_mdns_policy_mtime_ns &&
	    st.st_ino == g_mdns_policy_ino && st.st_size == g_mdns_policy_size)
		return;
	g_mdns_policy_mtime = st.st_mtime;
	g_mdns_policy_mtime_ns = st.st_mtim.tv_nsec;
	g_mdns_policy_ino = st.st_ino;
	g_mdns_policy_size = st.st_size;
	lb_mdns_policy_reset(&g_mdns_policy);
	FILE *f = fopen(path, "r");
	if (!f) {
		g_mdns_policy.active = true; /* fail closed */
		g_mdns_policy_mtime = 0;
		g_mdns_policy_mtime_ns = 0;
		g_mdns_policy_ino = 0;
		g_mdns_policy_size = 0;
		return;
	}
	char line[512];
	bool saw_active = false;
	while (fgets(line, sizeof(line), f)) {
		bool ok = lb_mdns_policy_parse_line(&g_mdns_policy, line);
		if (ok && !strncmp(line, "active", 6) &&
		    (line[6] == ' ' || line[6] == '\t'))
			saw_active = true;
	}
	fclose(f);
	if (!saw_active)
		g_mdns_policy.active = true; /* malformed policy: fail closed */
}

static void lb_v6_pending_prune(uint64_t now)
{
	int out = 0;
	for (int i = 0; i < g_v6_pending_n; i++) {
		if (now - g_v6_pending[i].at_ms > 60000)
			continue;
		if (out != i) g_v6_pending[out] = g_v6_pending[i];
		out++;
	}
	g_v6_pending_n = out;
}

static bool lb_duid_mac_ok(const uint8_t *duid, size_t dlen, const uint8_t mac[6])
{
	if (!duid || dlen < 4)
		return true;
	uint16_t type = (uint16_t)(((uint16_t)duid[0] << 8) | duid[1]);
	uint16_t hw = (uint16_t)(((uint16_t)duid[2] << 8) | duid[3]);
	if (type == 3 && dlen >= 10 && hw == 1)
		return !memcmp(duid + 4, mac, 6);
	if (type == 1 && dlen >= 14 && hw == 1)
		return !memcmp(duid + 8, mac, 6);
	return true;
}

static void lb_v6_pending_store(const uint8_t *duid, size_t dlen,
				const uint8_t mac[6], const uint8_t ll[16], uint64_t now)
{
	if (!duid || !dlen || dlen > 128 || !lb_mac_valid_unicast(mac) ||
	    !lb_ipv6_valid_unicast(ll))
		return;
	lb_v6_pending_prune(now);
	for (int i = 0; i < g_v6_pending_n; i++) {
		if (g_v6_pending[i].duid_len == dlen &&
		    !memcmp(g_v6_pending[i].duid, duid, dlen) &&
		    !memcmp(g_v6_pending[i].mac, mac, 6)) {
			memcpy(g_v6_pending[i].ll, ll, 16);
			g_v6_pending[i].at_ms = now;
			return;
		}
		if (g_v6_pending[i].duid_len == dlen &&
		    !memcmp(g_v6_pending[i].duid, duid, dlen) &&
		    !memcmp(g_v6_pending[i].ll, ll, 16) &&
		    memcmp(g_v6_pending[i].mac, mac, 6)) {
			/* One pending entry per (DUID, link-local): do not let a
			 * duplicate request with a different Ethernet MAC hijack it. */
			return;
		}
	}
	int slot = -1;
	if (g_v6_pending_n < LB_MAX_LOCAL_MACS) {
		slot = g_v6_pending_n++;
	} else {
		slot = 0;
		for (int i = 1; i < g_v6_pending_n; i++)
			if (g_v6_pending[i].at_ms < g_v6_pending[slot].at_ms)
				slot = i;
	}
	struct lb_v6_pending *p = &g_v6_pending[slot];
	memcpy(p->duid, duid, dlen);
	p->duid_len = dlen;
	memcpy(p->mac, mac, 6);
	memcpy(p->ll, ll, 16);
	p->at_ms = now;
}

static const struct lb_v6_pending *lb_v6_pending_find(const uint8_t *duid,
						      size_t dlen, const uint8_t *dst6)
{
	const struct lb_v6_pending *fallback = NULL;
	for (int i = 0; i < g_v6_pending_n; i++) {
		if (g_v6_pending[i].duid_len != dlen ||
		    memcmp(g_v6_pending[i].duid, duid, dlen))
			continue;
		if (dst6 && !memcmp(g_v6_pending[i].ll, dst6, 16))
			return &g_v6_pending[i];
		if (!fallback || g_v6_pending[i].at_ms > fallback->at_ms)
			fallback = &g_v6_pending[i];
	}
	return fallback;
}

static uint64_t g_uplink_check_ms;

static bool lb_uplink_if_valid(void)
{
	if (g_uplink_ifindex <= 0 || ifindex_is_local(g_uplink_ifindex))
		return false;
	uint64_t now = lb_now_ms();
	if (g_uplink_check_ms && now - g_uplink_check_ms < 1000)
		return true;
	char name[IFNAMSIZ], path[160];
	if (!if_indextoname((unsigned int)g_uplink_ifindex, name))
		return false;
	snprintf(path, sizeof(path), "/sys/class/net/br-lan/brif/%s", name);
	if (access(path, F_OK) != 0)
		return false;
	g_uplink_check_ms = now;
	return true;
}

static void lb_refresh_uplink_ifindex(void)
{
	if (lb_uplink_if_valid())
		return;
	g_uplink_ifindex = 0;
	g_uplink_check_ms = 0;
	DIR *d = opendir("/sys/class/net/br-lan/brif");
	if (!d) return;
	struct dirent *e;
	while ((e = readdir(d)) != NULL) {
		if (e->d_name[0] == '.') continue;
		int idx = (int)if_nametoindex(e->d_name);
		if (idx <= 0 || ifindex_is_local(idx)) continue;
		g_uplink_ifindex = idx;
		break;
	}
	closedir(d);
}

static void lb_report_frame(const char *type, int vlan, const uint8_t *buf, size_t len)
{
	if (!buf || len < 14 || len > 2048) return;
	static const char hex[] = "0123456789abcdef";
	size_t cap = len * 2 + 96;
	char *out = malloc(cap);
	if (!out) return;
	int off = snprintf(out, cap,
			   "{\"type\":\"%s\",\"vlan\":%d,\"frame\":\"", type, vlan);
	if (off < 0 || (size_t)off + len * 2 + 3 > cap) {
		free(out);
		return;
	}
	for (size_t i = 0; i < len; i++) {
		out[off++] = hex[buf[i] >> 4];
		out[off++] = hex[buf[i] & 0x0f];
	}
	out[off++] = '"';
	out[off++] = '}';
	out[off] = 0;
	agent_fp_observe(out);
	free(out);
}

static void lb_send_tx(int ifindex, const uint8_t *frame, size_t len)
{
	if (ifindex <= 0) {
		lb_refresh_uplink_ifindex();
		ifindex = g_uplink_ifindex;
	} else if (ifindex == g_uplink_ifindex && !lb_uplink_if_valid()) {
		lb_refresh_uplink_ifindex();
		ifindex = g_uplink_ifindex;
	}
	if (g_tx_fd < 0 || ifindex <= 0 || len < 14) return;
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = ifindex;
	sll.sll_protocol = htons(((uint16_t)frame[12] << 8) | frame[13]);
	sll.sll_halen = 6;
	memcpy(sll.sll_addr, frame, 6);
	if (sendto(g_tx_fd, frame, len, 0, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		static time_t last_err;
		time_t now = time(NULL);
		if (now - last_err > 10) {
			last_err = now;
			fprintf(stderr, "lb_proxy: tx frame failed: %s\n", strerror(errno));
		}
	}
}

static void lb_send_local_clients(const uint8_t *frame, size_t len, const uint8_t *skip)
{
	if (len < 14 || len > 2048) return;
	uint8_t out[2048];
	memcpy(out, frame, len);
	for (int i = 0; i < g_lb_table.local_mac_count; i++) {
		const uint8_t *dst = g_lb_table.local_macs[i];
		if (skip && !memcmp(dst, skip, 6)) continue;
		memcpy(out, dst, 6);
		lb_send_tx(g_br_ifindex, out, len);
	}
}

static bool ifindex_is_local(int ifindex)
{
	for (int i = 0; i < g_lb_ifindex_count; i++)
		if ((int)g_lb_ifindexes[i] == ifindex)
			return true;
	return false;
}

static bool mac_in_list(uint8_t list[][6], int count, const uint8_t mac[6])
{
	for (int i = 0; i < count; i++)
		if (!memcmp(list[i], mac, 6))
			return true;
	return false;
}

/* ---- bridge FDB -> set of MACs on local-breakout wireless ports ---- */

static bool lb_fdb_refresh(void)
{
	if (g_br_ifindex <= 0 || g_lb_ifindex_count <= 0)
		return false;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0)
		return false;
	struct timeval tv = { .tv_sec = 0, .tv_usec = 100000 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	struct sockaddr_nl sa;
	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return false;
	}

	struct {
		struct nlmsghdr nlh;
		struct ndmsg ndm;
	} req;
	memset(&req, 0, sizeof(req));
	static uint32_t seq;
	req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.nlh.nlmsg_type = RTM_GETNEIGH;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nlh.nlmsg_seq = ++seq;
	req.ndm.ndm_family = AF_BRIDGE;
	if (sendto(fd, &req, req.nlh.nlmsg_len, 0,
		   (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return false;
	}

	static uint8_t macs[LB_MAX_LOCAL_MACS][6];
	static uint8_t umacs[LB_MAX_LOCAL_MACS][6];
	static int lifidxs[LB_MAX_LOCAL_MACS];
	static uint8_t buf[65536] __attribute__((aligned(8)));
	int nmacs = 0, numacs = 0;
	bool done = false;
	bool failed = false;
	bool ok = false;
	for (;;) {
		struct sockaddr_nl from;
		socklen_t fromlen = sizeof(from);
		ssize_t n = recvfrom(fd, buf, sizeof(buf), MSG_TRUNC,
				     (struct sockaddr *)&from, &fromlen);
		if (n <= 0)
			break;
		if ((size_t)n > sizeof(buf)) {
			failed = true;
			break;
		}
		if (fromlen < sizeof(from) || from.nl_family != AF_NETLINK ||
		    from.nl_pid != 0)
			continue; /* only accept kernel netlink messages */
		int len = (int)n;
		struct nlmsghdr *nlh;
		for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, len);
		     nlh = NLMSG_NEXT(nlh, len)) {
			if (nlh->nlmsg_seq != req.nlh.nlmsg_seq)
				continue;
			if (nlh->nlmsg_flags & NLM_F_DUMP_INTR) {
				failed = true;
				break;
			}
			if (nlh->nlmsg_type == NLMSG_DONE) {
				int done_err = 0;
				if (nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(int)))
					memcpy(&done_err, NLMSG_DATA(nlh), sizeof(done_err));
				if (done_err)
					fprintf(stderr, "lb_proxy: fdb dump done error %d\n",
						done_err);
				else
					ok = true;
				done = true;
				break;
			}
			if (nlh->nlmsg_type == NLMSG_ERROR) {
				if (nlh->nlmsg_len >=
				    NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
					struct nlmsgerr *e = NLMSG_DATA(nlh);
					if (e->error)
						fprintf(stderr, "lb_proxy: fdb dump error %d\n",
							e->error);
				}
				failed = true;
				break;
			}
			if (nlh->nlmsg_type != RTM_NEWNEIGH)
				continue;
			if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ndmsg)))
				continue;
			struct ndmsg *ndm = NLMSG_DATA(nlh);
			if (ndm->ndm_family != AF_BRIDGE)
				continue;
			if (ndm->ndm_state & NUD_FAILED)
				continue;
			bool local_port = ifindex_is_local(ndm->ndm_ifindex);
			if (!local_port && ndm->ndm_ifindex == g_br_ifindex)
				continue; /* bridge-local MAC, not an uplink port */
			if (ndm->ndm_ifindex <= 0)
				continue;
			size_t payload = nlh->nlmsg_len - NLMSG_HDRLEN;
			size_t off = NLMSG_ALIGN(sizeof(struct ndmsg));
			if (payload < off)
				continue;
			uint8_t *p = (uint8_t *)NLMSG_DATA(nlh) + off;
			size_t rem = payload - off;
			uint8_t lladdr[6] = {0};
			bool have_lladdr = false;
			uint32_t master = 0;
			bool have_master = false;
			while (rem >= sizeof(struct nlattr)) {
				struct nlattr *na = (struct nlattr *)p;
				int alen = na->nla_len;
				if (alen < NLA_HDRLEN || (size_t)alen > rem)
					break;
				int type = na->nla_type & NLA_TYPE_MASK;
				int dlen = alen - NLA_HDRLEN;
				const uint8_t *data = p + NLA_HDRLEN;
				if (type == NDA_LLADDR && dlen == 6) {
					memcpy(lladdr, data, 6);
					have_lladdr = true;
				} else if (type == NDA_MASTER && dlen >= 4) {
					memcpy(&master, data, 4);
					have_master = true;
				}
				size_t step = (size_t)NLA_ALIGN(alen);
				if (step > rem)
					break;
				p += step;
				rem -= step;
			}
			if (!have_lladdr || !have_master || (int)master != g_br_ifindex)
				continue;
			if (!lb_mac_valid_unicast(lladdr))
				continue;
			if (local_port) {
				if (mac_in_list(macs, nmacs, lladdr))
					continue;
				if (nmacs < LB_MAX_LOCAL_MACS) {
					memcpy(macs[nmacs], lladdr, 6);
					lifidxs[nmacs] = ndm->ndm_ifindex;
					nmacs++;
				}
			} else {
				if (mac_in_list(umacs, numacs, lladdr))
					continue;
				if (numacs < LB_MAX_LOCAL_MACS)
					memcpy(umacs[numacs++], lladdr, 6);
			}
		}
		if (done || failed)
			break;
	}
	close(fd);
	if (ok) {
		lb_clear_local_macs(&g_lb_table);
		lb_clear_uplink_macs(&g_lb_table);
		for (int i = 0; i < nmacs; i++) {
			int slot = g_lb_table.local_mac_count;
			lb_add_local_mac(&g_lb_table, macs[i]);
			if (g_lb_table.local_mac_count > slot)
				g_local_mac_ifidx[slot] = lifidxs[i];
		}
		for (int i = 0; i < numacs; i++)
			lb_add_uplink_mac(&g_lb_table, umacs[i]);
	}
	return ok;
}

static bool lb_fdb_refresh_throttled(uint64_t min_ms)
{
	if (g_br_ifindex <= 0 || g_lb_ifindex_count <= 0)
		return false;
	uint64_t now = lb_now_ms();
	if (now - g_fdb_last_ms < min_ms)
		return false;
	g_fdb_last_ms = now;
	return lb_fdb_refresh();
}

static void lb_fdb_ensure(void)
{
	(void)lb_fdb_refresh_throttled(LB_FDB_MIN_INTERVAL_MS);
}

/* Cache recently seen non-local source MACs so wired ARP/ND traffic does not
 * trigger a netlink FDB dump per packet. A new wireless client MAC is not in
 * this cache, so its first frame forces one immediate FDB refresh. */
#define LB_NEG_MAC_TTL_MS 30000
#define LB_MAX_NEG_MACS SNOOP_MAX_MACS
struct lb_neg_mac {
	uint8_t mac[6];
	uint64_t until_ms;
};
static struct lb_neg_mac g_neg_macs[LB_MAX_NEG_MACS];
static int g_neg_mac_count;

static bool neg_mac_recent(const uint8_t mac[6], uint64_t now)
{
	for (int i = 0; i < g_neg_mac_count; i++) {
		if (g_neg_macs[i].until_ms > now &&
		    !memcmp(g_neg_macs[i].mac, mac, 6))
			return true;
	}
	return false;
}

static void neg_mac_add(const uint8_t mac[6], uint64_t until_ms)
{
	for (int i = 0; i < g_neg_mac_count; i++) {
		if (!memcmp(g_neg_macs[i].mac, mac, 6)) {
			g_neg_macs[i].until_ms = until_ms;
			return;
		}
	}
	int slot = -1;
	uint64_t oldest = UINT64_MAX;
	for (int i = 0; i < g_neg_mac_count; i++) {
		if (g_neg_macs[i].until_ms <= lb_now_ms()) {
			slot = i;
			break;
		}
		if (g_neg_macs[i].until_ms < oldest) {
			oldest = g_neg_macs[i].until_ms;
			slot = i;
		}
	}
	if (slot < 0 && g_neg_mac_count < LB_MAX_NEG_MACS)
		slot = g_neg_mac_count++;
	if (slot < 0)
		slot = 0;
	memcpy(g_neg_macs[slot].mac, mac, 6);
	g_neg_macs[slot].until_ms = until_ms;
}

static void ensure_source_local(const uint8_t *buf, size_t len)
{
	if (len < 14)
		return;
	const uint8_t *src = buf + 6;
	if (!lb_mac_valid_unicast(src))
		return;
	if (lb_mac_is_local_wifi(&g_lb_table, src) ||
	    lb_mac_is_uplink(&g_lb_table, src))
		return;
	uint64_t now = lb_now_ms();
	if (neg_mac_recent(src, now))
		return;
	if (!lb_fdb_refresh_throttled(250))
		return;
	if (lb_mac_is_local_wifi(&g_lb_table, src) ||
	    lb_mac_is_uplink(&g_lb_table, src))
		return;
	neg_mac_add(src, now + LB_NEG_MAC_TTL_MS);
}

/* ---- local interface/address discovery ---- */

static int refresh_local_ifaces(void)
{
	uint32_t old_idx[LB_MAX_IFACES];
	int old_count = g_lb_ifindex_count;
	memcpy(old_idx, g_lb_ifindexes, sizeof(old_idx));
	int old_br = g_br_ifindex;

	g_lb_ifindex_count = 0;
	FILE *f = fopen("/etc/wifictl/bss.runtime", "r");
	if (f) {
		char line[512];
		while (fgets(line, sizeof(line), f)) {
			char ifname[64], mode[64], sec[64];
			int vid = 0, splitmac = 0;
			if (sscanf(line, "%63s %d %63s %63s %d",
				   ifname, &vid, mode, sec, &splitmac) < 3)
				continue;
			if (strcmp(mode, "local-breakout") != 0 &&
			    strcmp(mode, "local_breakout") != 0)
				continue;
			int idx = (int)if_nametoindex(ifname);
			if (idx <= 0)
				continue;
			bool dup = false;
			for (int i = 0; i < g_lb_ifindex_count; i++)
				if ((int)g_lb_ifindexes[i] == idx) {
					dup = true;
					break;
				}
			if (!dup && g_lb_ifindex_count < LB_MAX_IFACES)
				g_lb_ifindexes[g_lb_ifindex_count++] = (uint32_t)idx;
		}
		fclose(f);
	}
	g_br_ifindex = (int)if_nametoindex("br-lan");

	bool changed = (old_br != g_br_ifindex) ||
		       (old_count != g_lb_ifindex_count);
	if (!changed) {
		for (int i = 0; i < old_count; i++)
			if (old_idx[i] != g_lb_ifindexes[i]) {
				changed = true;
				break;
			}
	}
	return changed ? 1 : 0;
}

static void refresh_local_addrs(void)
{
	if (g_br_ifindex <= 0) {
		lb_clear_local_addrs(&g_lb_table);
		return;
	}
	struct ifaddrs *ifas = NULL;
	if (getifaddrs(&ifas) < 0)
		return;
	lb_clear_local_addrs(&g_lb_table);
	for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
		if (!ifa->ifa_addr)
			continue;
		if ((int)if_nametoindex(ifa->ifa_name) != g_br_ifindex)
			continue;
		if (ifa->ifa_addr->sa_family == AF_INET) {
			const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
			lb_add_local_v4(&g_lb_table, (const uint8_t *)&sin->sin_addr);
		} else if (ifa->ifa_addr->sa_family == AF_INET6) {
			const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
			lb_add_local_v6(&g_lb_table, (const uint8_t *)&sin6->sin6_addr);
		}
	}
	freeifaddrs(ifas);
}

/* ---- packet sockets with explicit kernel BPF filters ---- */

static const struct sock_filter lb_arp_bpf[] = {
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0806, 0, 4),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 20),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 1, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};

static const struct sock_filter lb_nd_bpf[] = {
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x86dd, 0, 8),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 20),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 58, 0, 6),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 54),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 133, 3, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 134, 2, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 135, 1, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 136, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};

static const struct sock_filter lb_dhcp_bpf[] = {
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0800, 0, 15),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 23),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 13),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 14),
	BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0f),
	BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 5, 0, 10),
	BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, 2),
	BPF_STMT(BPF_MISC | BPF_TAX, 0),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 20),
	BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x3fff),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 5),
	BPF_STMT(BPF_LD | BPF_H | BPF_IND, 14),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 67, 0, 3),
	BPF_STMT(BPF_LD | BPF_H | BPF_IND, 16),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 68, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};

static const struct sock_filter lb_dhcp_req_bpf[] = {
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0800, 0, 15),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 23),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 13),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 14),
	BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0f),
	BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 5, 0, 10),
	BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, 2),
	BPF_STMT(BPF_MISC | BPF_TAX, 0),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 20),
	BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x3fff),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 5),
	BPF_STMT(BPF_LD | BPF_H | BPF_IND, 14),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 68, 0, 3),
	BPF_STMT(BPF_LD | BPF_H | BPF_IND, 16),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 67, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};

static const struct sock_filter lb_dhcp6_req_bpf[] = {
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x86dd, 0, 7),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 20),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 5),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 54),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 546, 0, 3),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 56),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 547, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};

static const struct sock_filter lb_dhcp6_rep_bpf[] = {
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x86dd, 0, 7),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 20),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 5),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 54),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 547, 0, 3),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 56),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 546, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};

static const struct sock_filter lb_mdns4_bpf[] = {
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0800, 0, 15),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 23),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 13),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 14),
	BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0f),
	BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 5, 0, 10),
	BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, 2),
	BPF_STMT(BPF_MISC | BPF_TAX, 0),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 20),
	BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x3fff),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 5),
	BPF_STMT(BPF_LD | BPF_H | BPF_IND, 14),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5353, 2, 0),
	BPF_STMT(BPF_LD | BPF_H | BPF_IND, 16),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5353, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};

static const struct sock_filter lb_mdns6_bpf[] = {
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x86dd, 0, 7),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 20),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 5),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 54),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5353, 2, 0),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 56),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5353, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};

/* Any L2 broadcast/multicast not handled by the specific sockets above
 * (ARP, ND, DHCP, mDNS) still needs to reach the wired uplink, because
 * local-breakout wireless ports and the uplink have BUM flooding disabled. */
static const struct sock_filter lb_bum_bpf[] = {
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),
	BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 1),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};

static const struct sock_filter lb_tx_bpf[] = {
	BPF_STMT(BPF_RET | BPF_K, 0),
};

static int open_lb_socket(int ifindex, uint16_t proto,
			  const struct sock_filter *code, size_t code_len)
{
	if (ifindex <= 0)
		return -1;
	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(proto));
	if (fd < 0)
		return -1;
	struct sock_fprog prog = {
		.len = (unsigned short)code_len,
		.filter = (struct sock_filter *)code,
	};
	if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) < 0) {
		close(fd);
		return -1;
	}
#ifdef PACKET_IGNORE_OUTGOING
	int one = 1;
	setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof(one));
#endif
	int flags = fcntl(fd, F_GETFL, 0);
	if (flags >= 0)
		fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = ifindex;
	sll.sll_protocol = htons(proto);
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int open_lb_tx_socket(void)
{
	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	struct sock_fprog prog = {
		.len = (unsigned short)(sizeof(lb_tx_bpf) / sizeof(lb_tx_bpf[0])),
		.filter = (struct sock_filter *)lb_tx_bpf,
	};
	(void)setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog));
	return fd;
}

static void send_lb_frame(int fd, uint16_t proto, const uint8_t *frame, size_t len)
{
	if (fd < 0 || len < 6)
		return;
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = g_br_ifindex;
	sll.sll_protocol = htons(proto);
	sll.sll_halen = 6;
	memcpy(sll.sll_addr, frame, 6);
	if (sendto(fd, frame, len, 0, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		static time_t last_err;
		time_t now = time(NULL);
		if (now - last_err > 10) {
			last_err = now;
			fprintf(stderr, "lb_proxy: send frame failed: %s\n", strerror(errno));
		}
	}
}

#define LB_RX_BATCH 512

static void lb_arp_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	lb_fdb_ensure();
	time_t now = time(NULL);
	uint8_t buf[2048], out[128];
	for (int i = 0; i < LB_RX_BATCH; i++) {
		struct sockaddr_ll sll;
		socklen_t slen = sizeof(sll);
		ssize_t n = recvfrom(u->fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&sll, &slen);
		if (n <= 0)
			break;
		if (sll.sll_pkttype == PACKET_OUTGOING)
			continue;
		ensure_source_local(buf, (size_t)n);
		size_t olen = 0;
		if (lb_handle_arp_frame(&g_lb_table, buf, (size_t)n,
					out, sizeof(out), &olen, now)) {
			send_lb_frame(u->fd, ETH_P_ARP, out, olen);
		} else if (n >= 42 && lb_mac_is_local_wifi(&g_lb_table, buf + 6)) {
			uint16_t op = 0;
			if (lb_parse_arp(buf, (size_t)n, &op, NULL, NULL, NULL, NULL) &&
			    (op == 1 || (op == 2 && (buf[0] & 1))))
				lb_send_tx(g_uplink_ifindex, buf, (size_t)n);
		}
	}
}

#define LB_ND_RELAY_BUDGET (AP_MAX_STAS * 8)

static void lb_nd_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	lb_fdb_ensure();
	time_t now = time(NULL);
	uint8_t buf[2048], out[160], relay[2048];
	uint8_t dsts[LB_MAX_LOCAL_MACS][6];
	int relay_budget = LB_ND_RELAY_BUDGET;
	for (int i = 0; i < LB_RX_BATCH; i++) {
		struct sockaddr_ll sll;
		socklen_t slen = sizeof(sll);
		ssize_t n = recvfrom(u->fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&sll, &slen);
		if (n <= 0)
			break;
		if (sll.sll_pkttype == PACKET_OUTGOING)
			continue;
		/* RA/NA relay needs a reasonably fresh local-wifi/uplink MAC set. */
		bool mcast_nd = (buf[0] & 1) && n >= 14 + 40 + 8 &&
				buf[12] == 0x86 && buf[13] == 0xdd &&
				buf[20] == 58 &&
				(buf[54] == 134 || buf[54] == 136);
		if (mcast_nd)
			(void)lb_fdb_refresh_throttled(250);
		ensure_source_local(buf, (size_t)n);
		size_t olen = 0;
		if (lb_handle_nd_frame(&g_lb_table, buf, (size_t)n,
				       out, sizeof(out), &olen, now))
			send_lb_frame(u->fd, ETH_P_IPV6, out, olen);
		bool is_ra = false;
		int ndst = lb_nd_multicast_relay_targets(&g_lb_table, buf,
							 (size_t)n, dsts,
							 LB_MAX_LOCAL_MACS,
							 &is_ra);
		if (ndst > 0 && (size_t)n <= sizeof(relay)) {
			int tosend = ndst;
			if (!is_ra && tosend > relay_budget)
				tosend = relay_budget;
			memcpy(relay, buf, (size_t)n);
			for (int j = 0; j < tosend; j++) {
				memcpy(relay, dsts[j], 6);
				send_lb_frame(u->fd, ETH_P_IPV6, relay, (size_t)n);
			}
			relay_budget -= tosend;
		}
		if (n >= 14 && (buf[0] & 1) && lb_mac_is_local_wifi(&g_lb_table, buf + 6))
			lb_send_tx(g_uplink_ifindex, buf, (size_t)n);
		if (relay_budget <= 0)
			break;
	}
}

static bool is_broadcast_mac(const uint8_t *mac)
{
	for (int i = 0; i < 6; i++)
		if (mac[i] != 0xff)
			return false;
	return true;
}

#define LB_DHCP_RELAY_RATE_PER_S (AP_MAX_STAS * 4)

static bool dhcp_relay_allowed(void)
{
	static uint64_t tokens = LB_DHCP_RELAY_RATE_PER_S, last_ms;
	uint64_t now = lb_now_ms();
	if (!last_ms)
		last_ms = now;
	uint64_t elapsed = now - last_ms;
	if (elapsed) {
		uint64_t add = elapsed * LB_DHCP_RELAY_RATE_PER_S / 1000;
		tokens += add;
		if (tokens > LB_DHCP_RELAY_RATE_PER_S)
			tokens = LB_DHCP_RELAY_RATE_PER_S;
		last_ms = now;
	}
	if (!tokens)
		return false;
	tokens--;
	return true;
}

static void lb_dhcp_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	time_t now = time(NULL);
	uint8_t buf[2048], relay[2048];
	for (int i = 0; i < LB_RX_BATCH; i++) {
		struct sockaddr_ll sll;
		socklen_t slen = sizeof(sll);
		ssize_t n = recvfrom(u->fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&sll, &slen);
		if (n <= 0)
			break;
		if (sll.sll_pkttype == PACKET_OUTGOING)
			continue;
		uint8_t mtype = 0, yiaddr[4], chaddr[6];
		if (!lb_parse_dhcp_reply(buf, (size_t)n, &mtype, yiaddr, chaddr))
			continue;
		if (!lb_mac_valid_unicast(chaddr))
			continue;
		const uint8_t *src_mac = buf + 6;
		(void)lb_fdb_refresh_throttled(250);
		if (!lb_mac_is_uplink(&g_lb_table, src_mac))
			continue; /* reject replies from local/unknown clients */
		if (!lb_mac_is_local_wifi(&g_lb_table, chaddr))
			(void)lb_fdb_refresh_throttled(250);
		bool local = lb_mac_is_local_wifi(&g_lb_table, chaddr);
		if (!local)
			continue;
		lb_report_frame("dhcpv4", lb_vlan_for_mac(chaddr), buf, (size_t)n);
		if (mtype == 5)
			(void)lb_handle_dhcp_frame(&g_lb_table, buf, (size_t)n, now);
		if (mtype != 2 && mtype != 5 && mtype != 6)
			continue; /* OFFER, ACK, NAK */
		if (!is_broadcast_mac(buf))
			continue;
		if (!dhcp_relay_allowed())
			continue;
		if ((size_t)n > sizeof(relay))
			continue;
		size_t stripped_len = 0;
		if (lb_strip_dhcpv4_option82(buf, (size_t)n, relay, sizeof(relay), &stripped_len)) {
			memcpy(relay, chaddr, 6);
			send_lb_frame(u->fd, ETH_P_IP, relay, stripped_len);
		} else {
			memcpy(relay, buf, (size_t)n);
			memcpy(relay, chaddr, 6);
			send_lb_frame(u->fd, ETH_P_IP, relay, (size_t)n);
		}
	}
}

static void lb_dhcp_req_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	lb_fdb_ensure();
	lb_refresh_identities();
	uint8_t buf[2048], out[2048];
	for (int i = 0; i < LB_RX_BATCH; i++) {
		struct sockaddr_ll sll;
		socklen_t slen = sizeof(sll);
		ssize_t n = recvfrom(u->fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&sll, &slen);
		if (n <= 0) break;
		if (sll.sll_pkttype == PACKET_OUTGOING) continue;
		ensure_source_local(buf, (size_t)n);
		if (!lb_mac_is_local_wifi(&g_lb_table, buf + 6)) continue;
		lb_report_frame("dhcpv4", lb_vlan_for_mac(buf + 6), buf, (size_t)n);
		uint8_t mtype = 0, chaddr[6];
		if (!lb_parse_dhcp_request(buf, (size_t)n, &mtype, chaddr)) {
			lb_send_tx(g_uplink_ifindex, buf, (size_t)n);
			continue;
		}
		const uint8_t *src_mac = buf + 6;
		const struct lb_identity *id = lb_identity_for_mac(src_mac);
		size_t olen = 0;
		int r = 0;
		char circuit[256], remote[32];
		if (lb_build_circuit(id, circuit, sizeof(circuit))) {
			if (id && id->bssid[0])
				snprintf(remote, sizeof(remote), "%s", id->bssid);
			else
				snprintf(remote, sizeof(remote), "%02x:%02x:%02x:%02x:%02x:%02x",
					 src_mac[0], src_mac[1], src_mac[2], src_mac[3], src_mac[4], src_mac[5]);
			r = lb_insert_dhcpv4_option82(buf, (size_t)n, circuit, remote,
						      out, sizeof(out), &olen);
			if (r != 1)
				continue; /* malformed: do not forward client-tagged */
			lb_send_tx(g_uplink_ifindex, out, olen);
		} else {
			lb_send_tx(g_uplink_ifindex, buf, (size_t)n);
		}
	}
}

static void lb_dhcp6_req_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	lb_fdb_ensure();
	lb_refresh_identities();
	uint8_t buf[2048], out[2048];
	for (int i = 0; i < LB_RX_BATCH; i++) {
		struct sockaddr_ll sll;
		socklen_t slen = sizeof(sll);
		ssize_t n = recvfrom(u->fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&sll, &slen);
		if (n <= 0) break;
		if (sll.sll_pkttype == PACKET_OUTGOING) continue;
		ensure_source_local(buf, (size_t)n);
		if (!lb_mac_is_local_wifi(&g_lb_table, buf + 6)) continue;
		lb_report_frame("dhcpv6", lb_vlan_for_mac(buf + 6), buf, (size_t)n);
		uint8_t mtype = 0, cid[128], src_mac[6], src_ip6[16];
		size_t cidlen = 0;
		if (!lb_parse_dhcpv6(buf, (size_t)n, &mtype, cid, &cidlen, src_mac, src_ip6)) {
			lb_send_tx(g_uplink_ifindex, buf, (size_t)n);
			continue;
		}
		if (cidlen > 0 && lb_duid_mac_ok(cid, cidlen, buf + 6))
			lb_v6_pending_store(cid, cidlen, buf + 6, src_ip6, lb_now_ms());
		const struct lb_identity *id = lb_identity_for_mac(buf + 6);
		size_t olen = 0;
		int r = 0;
		char interface_id[256];
		if (lb_build_circuit(id, interface_id, sizeof(interface_id))) {
			r = lb_insert_dhcpv6_interface_id(buf, (size_t)n, interface_id,
							 out, sizeof(out), &olen);
			if (r != 1)
				continue; /* malformed: do not forward client-tagged */
			lb_send_tx(g_uplink_ifindex, out, olen);
		} else {
			lb_send_tx(g_uplink_ifindex, buf, (size_t)n);
		}
	}
}

static void lb_dhcp6_rep_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	lb_fdb_ensure();
	uint8_t buf[2048], out[2048];
	for (int i = 0; i < LB_RX_BATCH; i++) {
		struct sockaddr_ll sll;
		socklen_t slen = sizeof(sll);
		ssize_t n = recvfrom(u->fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&sll, &slen);
		if (n <= 0) break;
		if (sll.sll_pkttype == PACKET_OUTGOING) continue;
		if (!lb_mac_is_uplink(&g_lb_table, buf + 6))
			continue;
		uint8_t mtype = 0, cid[128], src_mac[6], src_ip6[16];
		size_t cidlen = 0;
		if (!lb_parse_dhcpv6(buf, (size_t)n, &mtype, cid, &cidlen, src_mac, src_ip6))
			continue;
		if (!(mtype == 2 || mtype == 7 || mtype == 8 || mtype == 9 || mtype == 10 || mtype == 13))
			continue;
		const struct lb_v6_pending *p =
			lb_v6_pending_find(cid, cidlen, buf + 14 + 24);
		if (!p) continue;
		lb_report_frame("dhcpv6", lb_vlan_for_mac(p->mac), buf, (size_t)n);
		size_t olen = 0;
		if (lb_rewrite_dhcpv6_reply(buf, (size_t)n, p->mac, p->ll,
					    out, sizeof(out), &olen))
			lb_send_tx(g_br_ifindex, out, olen);
	}
}

static void lb_mdns_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	lb_fdb_ensure();
	lb_refresh_mdns_policy();
	lb_refresh_identities();
	uint8_t buf[2048];
	for (int i = 0; i < LB_RX_BATCH; i++) {
		struct sockaddr_ll sll;
		socklen_t slen = sizeof(sll);
		ssize_t n = recvfrom(u->fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&sll, &slen);
		if (n <= 0) break;
		if (sll.sll_pkttype == PACKET_OUTGOING) continue;
		ensure_source_local(buf, (size_t)n);
		const uint8_t *src = buf + 6;
		bool is_local = lb_mac_is_local_wifi(&g_lb_table, src);
		bool is_response = false;
		char services[16][32];
		int nservices = 0;
		if (!lb_mdns_services(buf, (size_t)n, &is_response, services, 16, &nservices)) {
			if (!g_mdns_policy.active) {
				if (is_local)
					lb_send_tx(g_uplink_ifindex, buf, (size_t)n);
				lb_send_local_clients(buf, (size_t)n, is_local ? src : NULL);
			}
			continue;
		}
		lb_report_frame("mdns", lb_vlan_for_mac(src), buf, (size_t)n);
		if (!lb_mdns_policy_allows(&g_mdns_policy, src, services, nservices, is_response))
			continue;
		if (is_local) {
			lb_send_tx(g_uplink_ifindex, buf, (size_t)n);
			lb_send_local_clients(buf, (size_t)n, src);
		} else {
			lb_send_local_clients(buf, (size_t)n, NULL);
		}
	}
}

static void close_lb_socket(int *fd, struct uloop_fd *ufd)
{
	if (*fd >= 0) {
		uloop_fd_delete(ufd);
		close(*fd);
		*fd = -1;
	}
}

static bool lb_bum_handled(const uint8_t *b, size_t n)
{
	if (n < 14) return true;
	size_t off = 14;
	uint16_t et = (uint16_t)((b[12] << 8) | b[13]);
	if (et == 0x8100)
		return false; /* tagged frames are not handled by specific sockets */
	if (et == 0x0806)
		return true; /* ARP */
	if (et == 0x0800) {
		if (n < off + 20 || (b[off] >> 4) != 4 || b[off + 9] != 17)
			return false;
		size_t ihl = (size_t)(b[off] & 0x0f) * 4;
		if (ihl < 20 || n < off + ihl + 8)
			return false;
		const uint8_t *udp = b + off + ihl;
		uint16_t sp = (uint16_t)((udp[0] << 8) | udp[1]);
		uint16_t dp = (uint16_t)((udp[2] << 8) | udp[3]);
		return dp == 67 || sp == 5353 || dp == 5353;
	}
	if (et == 0x86dd) {
		if (n < off + 40)
			return true;
		const uint8_t *ip6 = b + off;
		uint8_t nh = ip6[6];
		if (nh == 58 && n >= off + 40 + 1) {
			uint8_t t = ip6[40];
			if (t >= 133 && t <= 136)
				return true; /* ND */
		}
		if (nh == 17 && n >= off + 40 + 8) {
			const uint8_t *udp = ip6 + 40;
			uint16_t sp = (uint16_t)((udp[0] << 8) | udp[1]);
			uint16_t dp = (uint16_t)((udp[2] << 8) | udp[3]);
			return dp == 547 || sp == 5353 || dp == 5353;
		}
	}
	return false;
}

static void lb_bum_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	lb_fdb_ensure();
	uint8_t buf[2048];
	for (int i = 0; i < LB_RX_BATCH; i++) {
		struct sockaddr_ll sll;
		socklen_t slen = sizeof(sll);
		ssize_t n = recvfrom(u->fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&sll, &slen);
		if (n <= 0) break;
		if (sll.sll_pkttype == PACKET_OUTGOING) continue;
		if (n < 14) continue;
		if (lb_bum_handled(buf, (size_t)n)) continue;
		ensure_source_local(buf, (size_t)n);
		if (!lb_mac_is_local_wifi(&g_lb_table, buf + 6))
			continue; /* uplink/wired-originated: already reached LAN */
		lb_send_tx(g_uplink_ifindex, buf, (size_t)n);
	}
}

static void close_lb_sockets(void)
{
	close_lb_socket(&g_arp_fd, &g_arp_ufd);
	close_lb_socket(&g_nd_fd, &g_nd_ufd);
	close_lb_socket(&g_dhcp_fd, &g_dhcp_ufd);
	close_lb_socket(&g_dhcp_req_fd, &g_dhcp_req_ufd);
	close_lb_socket(&g_dhcp6_req_fd, &g_dhcp6_req_ufd);
	close_lb_socket(&g_dhcp6_rep_fd, &g_dhcp6_rep_ufd);
	close_lb_socket(&g_mdns4_fd, &g_mdns4_ufd);
	close_lb_socket(&g_mdns6_fd, &g_mdns6_ufd);
	close_lb_socket(&g_bum_fd, &g_bum_ufd);
	if (g_tx_fd >= 0) { close(g_tx_fd); g_tx_fd = -1; }
	g_sockets_open = false;
}

static bool open_one_lb_socket(int *fd, struct uloop_fd *ufd,
			       void (*cb)(struct uloop_fd *, unsigned int),
			       uint16_t proto, const struct sock_filter *code,
			       size_t code_len)
{
	if (*fd >= 0)
		return true;
	int nfd = open_lb_socket(g_br_ifindex, proto, code, code_len);
	if (nfd < 0)
		return false;
	ufd->cb = cb;
	ufd->fd = nfd;
	if (uloop_fd_add(ufd, ULOOP_READ) < 0) {
		close(nfd);
		ufd->fd = -1;
		return false;
	}
	*fd = nfd;
	return true;
}

static uint64_t g_open_attempt_ms;

static void open_lb_sockets(void)
{
	close_lb_sockets();
	if (g_lb_ifindex_count <= 0 || g_br_ifindex <= 0)
		return;
	bool a = open_one_lb_socket(&g_arp_fd, &g_arp_ufd, lb_arp_fd_cb,
				    ETH_P_ARP, lb_arp_bpf,
				    sizeof(lb_arp_bpf) / sizeof(lb_arp_bpf[0]));
	bool n = open_one_lb_socket(&g_nd_fd, &g_nd_ufd, lb_nd_fd_cb,
				    ETH_P_IPV6, lb_nd_bpf,
				    sizeof(lb_nd_bpf) / sizeof(lb_nd_bpf[0]));
	/* DHCP replies are received on br-lan: protocol-specific packet sockets
	 * on a bridge slave (eth0) run after the bridge rx_handler consumes the
	 * frame, while broadcast replies are delivered to br-lan local stack. */
	bool d = open_one_lb_socket(&g_dhcp_fd, &g_dhcp_ufd, lb_dhcp_fd_cb,
				    ETH_P_IP, lb_dhcp_bpf,
				    sizeof(lb_dhcp_bpf) / sizeof(lb_dhcp_bpf[0]));
	bool dq = open_one_lb_socket(&g_dhcp_req_fd, &g_dhcp_req_ufd, lb_dhcp_req_fd_cb,
				     ETH_P_IP, lb_dhcp_req_bpf,
				     sizeof(lb_dhcp_req_bpf) / sizeof(lb_dhcp_req_bpf[0]));
	bool d6 = open_one_lb_socket(&g_dhcp6_req_fd, &g_dhcp6_req_ufd, lb_dhcp6_req_fd_cb,
				     ETH_P_IPV6, lb_dhcp6_req_bpf,
				     sizeof(lb_dhcp6_req_bpf) / sizeof(lb_dhcp6_req_bpf[0]));
	bool d6r = open_one_lb_socket(&g_dhcp6_rep_fd, &g_dhcp6_rep_ufd, lb_dhcp6_rep_fd_cb,
				      ETH_P_IPV6, lb_dhcp6_rep_bpf,
				      sizeof(lb_dhcp6_rep_bpf) / sizeof(lb_dhcp6_rep_bpf[0]));
	bool m4 = open_one_lb_socket(&g_mdns4_fd, &g_mdns4_ufd, lb_mdns_fd_cb,
				     ETH_P_IP, lb_mdns4_bpf,
				     sizeof(lb_mdns4_bpf) / sizeof(lb_mdns4_bpf[0]));
	bool m6 = open_one_lb_socket(&g_mdns6_fd, &g_mdns6_ufd, lb_mdns_fd_cb,
				     ETH_P_IPV6, lb_mdns6_bpf,
				     sizeof(lb_mdns6_bpf) / sizeof(lb_mdns6_bpf[0]));
	bool bum = open_one_lb_socket(&g_bum_fd, &g_bum_ufd, lb_bum_fd_cb,
				      0x0003, lb_bum_bpf,
				      sizeof(lb_bum_bpf) / sizeof(lb_bum_bpf[0]));
	if (g_tx_fd < 0)
		g_tx_fd = open_lb_tx_socket();
	g_sockets_open = (g_arp_fd >= 0 || g_nd_fd >= 0 || g_dhcp_fd >= 0 ||
			  g_dhcp_req_fd >= 0 || g_dhcp6_req_fd >= 0 ||
			  g_dhcp6_rep_fd >= 0 || g_mdns4_fd >= 0 || g_mdns6_fd >= 0 ||
			  g_bum_fd >= 0);
	fprintf(stderr,
		"lb_proxy: local-breakout ifaces=%d br-lan=%d uplink=%d arp=%d nd=%d dhcp=%d dreq=%d d6=%d d6r=%d mdns=%d/%d bum=%d ok=%d/%d/%d/%d/%d/%d/%d/%d\n",
		g_lb_ifindex_count, g_br_ifindex, g_uplink_ifindex,
		g_arp_fd, g_nd_fd, g_dhcp_fd, g_dhcp_req_fd, g_dhcp6_req_fd,
		g_dhcp6_rep_fd, g_mdns4_fd, g_mdns6_fd, g_bum_fd,
		a, n, d, dq, d6, d6r, m4 && m6, bum);
}

static void ensure_lb_sockets(void)
{
	if (g_arp_fd >= 0 && g_nd_fd >= 0 && g_dhcp_fd >= 0 &&
	    g_dhcp_req_fd >= 0 && g_dhcp6_req_fd >= 0 && g_dhcp6_rep_fd >= 0 &&
	    g_mdns4_fd >= 0 && g_mdns6_fd >= 0 && g_bum_fd >= 0)
		return;
	uint64_t now = lb_now_ms();
	if (now - g_open_attempt_ms < 5000)
		return;
	g_open_attempt_ms = now;
	bool a = open_one_lb_socket(&g_arp_fd, &g_arp_ufd, lb_arp_fd_cb,
				    ETH_P_ARP, lb_arp_bpf,
				    sizeof(lb_arp_bpf) / sizeof(lb_arp_bpf[0]));
	bool n = open_one_lb_socket(&g_nd_fd, &g_nd_ufd, lb_nd_fd_cb,
				    ETH_P_IPV6, lb_nd_bpf,
				    sizeof(lb_nd_bpf) / sizeof(lb_nd_bpf[0]));
	bool d = open_one_lb_socket(&g_dhcp_fd, &g_dhcp_ufd, lb_dhcp_fd_cb,
				    ETH_P_IP, lb_dhcp_bpf,
				    sizeof(lb_dhcp_bpf) / sizeof(lb_dhcp_bpf[0]));
	bool dq = open_one_lb_socket(&g_dhcp_req_fd, &g_dhcp_req_ufd, lb_dhcp_req_fd_cb,
				     ETH_P_IP, lb_dhcp_req_bpf,
				     sizeof(lb_dhcp_req_bpf) / sizeof(lb_dhcp_req_bpf[0]));
	bool d6 = open_one_lb_socket(&g_dhcp6_req_fd, &g_dhcp6_req_ufd, lb_dhcp6_req_fd_cb,
				     ETH_P_IPV6, lb_dhcp6_req_bpf,
				     sizeof(lb_dhcp6_req_bpf) / sizeof(lb_dhcp6_req_bpf[0]));
	bool d6r = open_one_lb_socket(&g_dhcp6_rep_fd, &g_dhcp6_rep_ufd, lb_dhcp6_rep_fd_cb,
				      ETH_P_IPV6, lb_dhcp6_rep_bpf,
				      sizeof(lb_dhcp6_rep_bpf) / sizeof(lb_dhcp6_rep_bpf[0]));
	bool m4 = open_one_lb_socket(&g_mdns4_fd, &g_mdns4_ufd, lb_mdns_fd_cb,
				     ETH_P_IP, lb_mdns4_bpf,
				     sizeof(lb_mdns4_bpf) / sizeof(lb_mdns4_bpf[0]));
	bool m6 = open_one_lb_socket(&g_mdns6_fd, &g_mdns6_ufd, lb_mdns_fd_cb,
				     ETH_P_IPV6, lb_mdns6_bpf,
				     sizeof(lb_mdns6_bpf) / sizeof(lb_mdns6_bpf[0]));
	bool bum = open_one_lb_socket(&g_bum_fd, &g_bum_ufd, lb_bum_fd_cb,
				      0x0003, lb_bum_bpf,
				      sizeof(lb_bum_bpf) / sizeof(lb_bum_bpf[0]));
	if (a || n || d || dq || d6 || d6r || m4 || m6 || bum) {
		g_sockets_open = true;
		fprintf(stderr, "lb_proxy: reopened arp=%d nd=%d dhcp=%d dreq=%d d6=%d d6r=%d mdns=%d/%d bum=%d\n",
			g_arp_fd, g_nd_fd, g_dhcp_fd, g_dhcp_req_fd, g_dhcp6_req_fd,
			g_dhcp6_rep_fd, g_mdns4_fd, g_mdns6_fd, g_bum_fd);
	}
}

void lb_proxy_tick(void)
{
	static bool initialized;
	if (!initialized) {
		lb_table_init(&g_lb_table);
		initialized = true;
	}
	bool changed = refresh_local_ifaces() != 0;
	if (changed) {
		/* Interface topology changed: reopen sockets and refresh FDB. */
		g_fdb_last_ms = 0;
		g_open_attempt_ms = 0;
		g_neg_mac_count = 0;
		g_uplink_ifindex = 0;
		lb_table_init(&g_lb_table);
		lb_refresh_uplink_ifindex();
		open_lb_sockets();
	} else if (g_lb_ifindex_count <= 0 || g_br_ifindex <= 0) {
		if (g_sockets_open)
			close_lb_sockets();
		g_neg_mac_count = 0;
		lb_table_init(&g_lb_table);
	} else {
		if (g_arp_fd < 0 || g_nd_fd < 0 || g_dhcp_fd < 0 ||
		    g_dhcp_req_fd < 0 || g_dhcp6_req_fd < 0 || g_dhcp6_rep_fd < 0 ||
		    g_mdns4_fd < 0 || g_mdns6_fd < 0 || g_bum_fd < 0)
			ensure_lb_sockets();
		lb_refresh_uplink_ifindex();
		lb_refresh_identities();
		lb_refresh_mdns_policy();
		(void)lb_fdb_refresh_throttled(5000);
		refresh_local_addrs();
		lb_prune_bindings(&g_lb_table, time(NULL));
		lb_v6_pending_prune(lb_now_ms());
	}
}

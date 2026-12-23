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
static struct uloop_fd g_arp_ufd;
static struct uloop_fd g_nd_ufd;
static struct uloop_fd g_dhcp_ufd;

static uint64_t lb_now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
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

static bool local_ifname_is(const char *name)
{
	for (int i = 0; i < g_lb_ifindex_count; i++) {
		char buf[IFNAMSIZ];
		if (!if_indextoname(g_lb_ifindexes[i], buf))
			continue;
		if (!strcmp(buf, name))
			return true;
	}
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
	struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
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

	uint8_t macs[LB_MAX_LOCAL_MACS][6];
	int nmacs = 0;
	bool done = false;
	bool ok = false;
	uint8_t buf[16384];
	for (;;) {
		ssize_t n = recv(fd, buf, sizeof(buf), 0);
		if (n <= 0)
			break;
		struct nlmsghdr *nlh;
		for (nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, (unsigned int)n);
		     nlh = NLMSG_NEXT(nlh, n)) {
			if (nlh->nlmsg_type == NLMSG_DONE) {
				done = true;
				ok = true;
				break;
			}
			if (nlh->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *e = NLMSG_DATA(nlh);
				if (e->error)
					fprintf(stderr, "lb_proxy: fdb dump error %d\n", e->error);
				break;
			}
			if (nlh->nlmsg_type != RTM_NEWNEIGH)
				continue;
			if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ndmsg)))
				continue;
			struct ndmsg *ndm = NLMSG_DATA(nlh);
			if (ndm->ndm_family != AF_BRIDGE)
				continue;
			if (!ifindex_is_local(ndm->ndm_ifindex))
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
				if (type == NDA_LLADDR && dlen >= 6) {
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
			if (!lb_mac_valid_unicast(lladdr) || mac_in_list(macs, nmacs, lladdr))
				continue;
			if (nmacs < LB_MAX_LOCAL_MACS)
				memcpy(macs[nmacs++], lladdr, 6);
		}
		if (done)
			break;
	}
	close(fd);
	if (ok) {
		lb_clear_local_macs(&g_lb_table);
		for (int i = 0; i < nmacs; i++)
			lb_add_local_mac(&g_lb_table, macs[i]);
	}
	return ok;
}

static void lb_fdb_ensure(void)
{
	if (g_br_ifindex <= 0 || g_lb_ifindex_count <= 0)
		return;
	uint64_t now = lb_now_ms();
	if (now - g_fdb_last_ms < LB_FDB_MIN_INTERVAL_MS)
		return;
	g_fdb_last_ms = now;
	(void)lb_fdb_refresh();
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
			if (strcmp(mode, "local_breakout") != 0)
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
	if (g_br_ifindex <= 0)
		return;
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
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0800, 0, 13),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 23),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 11),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 14),
	BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0f),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5, 0, 8),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 20),
	BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x1fff),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 5),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 34),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 67, 0, 3),
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 36),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 68, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffff),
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
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = ifindex;
	sll.sll_protocol = htons(proto);
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(fd);
		return -1;
	}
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

static void lb_arp_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	lb_fdb_ensure();
	time_t now = time(NULL);
	uint8_t buf[2048], out[128];
	for (int i = 0; i < 64; i++) {
		struct sockaddr_ll sll;
		socklen_t slen = sizeof(sll);
		ssize_t n = recvfrom(u->fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&sll, &slen);
		if (n <= 0)
			break;
		if (sll.sll_pkttype == PACKET_OUTGOING)
			continue;
		size_t olen = 0;
		if (lb_handle_arp_frame(&g_lb_table, buf, (size_t)n,
					out, sizeof(out), &olen, now))
			send_lb_frame(u->fd, ETH_P_ARP, out, olen);
	}
}

static void lb_nd_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	lb_fdb_ensure();
	time_t now = time(NULL);
	uint8_t buf[2048], out[160], relay[2048];
	uint8_t dsts[LB_MAX_LOCAL_MACS][6];
	for (int i = 0; i < 64; i++) {
		struct sockaddr_ll sll;
		socklen_t slen = sizeof(sll);
		ssize_t n = recvfrom(u->fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&sll, &slen);
		if (n <= 0)
			break;
		if (sll.sll_pkttype == PACKET_OUTGOING)
			continue;
		/* RA/NA relay needs the current local-wifi MAC set. RAs are
		 * infrequent; refresh unconditionally for multicast ND. */
		bool mcast_nd = (buf[0] & 1) && n >= 14 + 40 + 8 &&
				buf[12] == 0x86 && buf[13] == 0xdd &&
				buf[20] == 58 &&
				(buf[54] == 134 || buf[54] == 136);
		if (mcast_nd)
			(void)lb_fdb_refresh();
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
			memcpy(relay, buf, (size_t)n);
			for (int j = 0; j < ndst; j++) {
				memcpy(relay, dsts[j], 6);
				send_lb_frame(u->fd, ETH_P_IPV6, relay, (size_t)n);
			}
		}
	}
}

static bool is_broadcast_mac(const uint8_t *mac)
{
	for (int i = 0; i < 6; i++)
		if (mac[i] != 0xff)
			return false;
	return true;
}

static void lb_dhcp_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	time_t now = time(NULL);
	uint8_t buf[2048], relay[2048];
	for (int i = 0; i < 64; i++) {
		struct sockaddr_ll sll;
		socklen_t slen = sizeof(sll);
		ssize_t n = recvfrom(u->fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&sll, &slen);
		if (n <= 0)
			break;
		if (sll.sll_pkttype == PACKET_OUTGOING)
			continue;
		(void)lb_handle_dhcp_frame(&g_lb_table, buf, (size_t)n, now);
		uint8_t mtype = 0, yiaddr[4], chaddr[6];
		if (!lb_parse_dhcp_reply(buf, (size_t)n, &mtype, yiaddr, chaddr))
			continue;
		if (mtype != 2 && mtype != 5 && mtype != 6)
			continue; /* OFFER, ACK, NAK */
		if (!is_broadcast_mac(buf))
			continue;
		if (!lb_mac_valid_unicast(chaddr))
			continue;
		if (!lb_mac_is_local_wifi(&g_lb_table, chaddr))
			(void)lb_fdb_refresh();
		if (!lb_mac_is_local_wifi(&g_lb_table, chaddr))
			continue;
		if ((size_t)n > sizeof(relay))
			continue;
		memcpy(relay, buf, (size_t)n);
		memcpy(relay, chaddr, 6);
		send_lb_frame(u->fd, ETH_P_IP, relay, (size_t)n);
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

static void close_lb_sockets(void)
{
	close_lb_socket(&g_arp_fd, &g_arp_ufd);
	close_lb_socket(&g_nd_fd, &g_nd_ufd);
	close_lb_socket(&g_dhcp_fd, &g_dhcp_ufd);
	g_sockets_open = false;
}

static void open_lb_sockets(void)
{
	close_lb_sockets();
	if (g_lb_ifindex_count <= 0 || g_br_ifindex <= 0)
		return;
	g_arp_fd = open_lb_socket(g_br_ifindex, ETH_P_ARP,
				  lb_arp_bpf, sizeof(lb_arp_bpf) / sizeof(lb_arp_bpf[0]));
	if (g_arp_fd >= 0) {
		g_arp_ufd.cb = lb_arp_fd_cb;
		g_arp_ufd.fd = g_arp_fd;
		uloop_fd_add(&g_arp_ufd, ULOOP_READ);
	}
	g_nd_fd = open_lb_socket(g_br_ifindex, ETH_P_IPV6,
				 lb_nd_bpf, sizeof(lb_nd_bpf) / sizeof(lb_nd_bpf[0]));
	if (g_nd_fd >= 0) {
		g_nd_ufd.cb = lb_nd_fd_cb;
		g_nd_ufd.fd = g_nd_fd;
		uloop_fd_add(&g_nd_ufd, ULOOP_READ);
	}
	/* DHCP replies are received on br-lan: protocol-specific packet sockets
	 * on a bridge slave (eth0) run after the bridge rx_handler consumes the
	 * frame, while broadcast replies are delivered to br-lan local stack. */
	g_dhcp_fd = open_lb_socket(g_br_ifindex, ETH_P_IP,
				   lb_dhcp_bpf,
				   sizeof(lb_dhcp_bpf) / sizeof(lb_dhcp_bpf[0]));
	if (g_dhcp_fd >= 0) {
		g_dhcp_ufd.cb = lb_dhcp_fd_cb;
		g_dhcp_ufd.fd = g_dhcp_fd;
		uloop_fd_add(&g_dhcp_ufd, ULOOP_READ);
	}
	g_sockets_open = true;
	fprintf(stderr,
		"lb_proxy: local_breakout ifaces=%d br-lan=%d arp=%d nd=%d dhcp=%d\n",
		g_lb_ifindex_count, g_br_ifindex,
		g_arp_fd, g_nd_fd, g_dhcp_fd);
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
		lb_clear_local_macs(&g_lb_table);
		open_lb_sockets();
	} else if (g_lb_ifindex_count <= 0) {
		if (g_sockets_open)
			close_lb_sockets();
		lb_clear_local_macs(&g_lb_table);
	} else if (g_arp_fd < 0 || g_nd_fd < 0 || g_dhcp_fd < 0) {
		open_lb_sockets();
	}
	if (g_lb_ifindex_count > 0 && g_br_ifindex > 0) {
		refresh_local_addrs();
		lb_prune_bindings(&g_lb_table, time(NULL));
	}
}

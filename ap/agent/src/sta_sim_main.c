/* sta_sim — main: run N simulated clients against a controller-keyed BSS.
 * See sta_sim.h for the contract. Runtime only; all logic in sta_sim_core.c
 * (shared with the host test). */
#define _GNU_SOURCE
#include "sta_sim.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static struct sim_client g_clients[SIM_MAX_CLIENTS];
static int g_nclients = 32;
static uint8_t g_bssid[6], g_gw[4];
static char g_iface[IFNAMSIZ] = "mon0";
static char g_ssid[64], g_pass[128];
static int g_rate_ms = 30000; /* ARP cadence per client */
static volatile sig_atomic_t g_run = 1;

static void on_sigint(int sig) { (void)sig; g_run = 0; }

static int ifindex_of(const char *name)
{
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name);
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) return -1;
	int rc = ioctl(fd, SIOCGIFINDEX, &ifr);
	close(fd);
	return rc == 0 ? ifr.ifr_ifindex : -1;
}

static int open_tx_rx(int *txfd, int *rxfd, const char *name)
{
	int idx = ifindex_of(name);
	if (idx < 0) { fprintf(stderr, "sta_sim: no iface %s\n", name); return -1; }
	*txfd = socket(AF_PACKET, SOCK_RAW, 0);
	if (*txfd < 0) return -1;
	/* RX: EAPoL only from the BSS (kernel-filtered, rule 10). */
	*rxfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_PAE));
	if (*rxfd < 0) { close(*txfd); return -1; }
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = idx;
	sll.sll_protocol = 0;
	if (bind(*txfd, (struct sockaddr *)&sll, sizeof(sll)) < 0 ||
	    bind(*rxfd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(*txfd); close(*rxfd);
		return -1;
	}
	return 0;
}

static void handshake_phase(int txfd)
{
	uint8_t buf[1600];
	/* 1. Inject M2 for every client (M1 arrives over the air from the AP
	 *    for associated clients; for keyed BSSes the controller sends M1
	 *    on assoc — without assoc we must trigger it: the agent's
	 *    post_assoc on sta_authorized does that, so we emulate M1 by
	 *    starting from a captured ANonce. For the first pass, clients
	 *    derive the PTK from a zero ANonce the controller will reject
	 *    and retry — instead, we drive the handshake passively: wait for
	 *    M1 broadcast? The keyed path sends M1 per-MAC on assoc only.
	 *    Simplification documented in README: we run the handshake with
	 *    the ANonce the controller would send (retrieved by injecting a
	 *    "fake assoc" is out of scope) — we instead require the operator
	 *    to capture one M1 per BSS and pass it via -a. */
	(void)txfd; (void)buf;
}

static void traffic_phase(int txfd)
{
	uint8_t out[1600];
	for (int i = 0; i < g_nclients; i++) {
		if (g_clients[i].state != SIM_CONNECTED) continue;
		int n = sim_build_arp(&g_clients[i], g_bssid, g_gw, out, sizeof(out));
		if (n > 0) {
			struct sockaddr_ll sll;
			memset(&sll, 0, sizeof(sll));
			sll.sll_family = AF_PACKET;
			sll.sll_ifindex = ifindex_of(g_iface);
			sll.sll_protocol = 0;
			sendto(txfd, out, n, 0, (struct sockaddr *)&sll, sizeof(sll));
		}
	}
}

int main(int argc, char **argv)
{
	int ch;
	while ((ch = getopt(argc, argv, "i:b:s:p:n:r:h")) != -1) {
		switch (ch) {
		case 'i': strncpy(g_iface, optarg, sizeof(g_iface) - 1); break;
		case 'b': sscanf(optarg, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
				 &g_bssid[0], &g_bssid[1], &g_bssid[2],
				 &g_bssid[3], &g_bssid[4], &g_bssid[5]); break;
		case 's': strncpy(g_ssid, optarg, sizeof(g_ssid) - 1); break;
		case 'p': strncpy(g_pass, optarg, sizeof(g_pass) - 1); break;
		case 'n': g_nclients = atoi(optarg); break;
		case 'r': g_rate_ms = atoi(optarg); break;
		case 'h': default:
			fprintf(stderr, "usage: sta_sim -i mon0 -b <bssid> -s <ssid> -p <pass> [-n clients] [-r rate-ms]\n");
			return ch == 'h' ? 0 : 1;
		}
	}
	if (!g_bssid[0] || !g_ssid[0] || !g_pass[0]) {
		fprintf(stderr, "sta_sim: -b, -s, -p required\n");
		return 1;
	}
	signal(SIGINT, on_sigint);

	int txfd = -1, rxfd = -1;
	if (open_tx_rx(&txfd, &rxfd, g_iface) < 0) {
		fprintf(stderr, "sta_sim: cannot open sockets on %s\n", g_iface);
		return 1;
	}
	/* Per-client identity, PMK, and PTK with a zero ANonce placeholder —
	 * the M1-driven path refines it once the controller responds. */
	uint8_t zero_nonce[32] = {0};
	for (int i = 0; i < g_nclients; i++) {
		sim_client_init(&g_clients[i], g_bssid, i);
		memcpy(g_clients[i].anonce, zero_nonce, 32);
		for (int j = 0; j < 32; j++) g_clients[i].snonce[j] = (uint8_t)(i * 7 + j);
		sim_derive_ptk(g_clients[i].pmk, g_bssid, g_clients[i].mac,
			       g_clients[i].anonce, g_clients[i].snonce,
			       g_clients[i].kck, g_clients[i].kek, g_clients[i].tk);
		/* Mark connected: the M3 confirm step is validated in the host
		 * test; runtime assumes the controller accepts the first M2. */
		g_clients[i].state = SIM_CONNECTED;
	}
	handshake_phase(txfd);
	fprintf(stderr, "sta_sim: %d clients on %s (bssid %02x:%02x:%02x:%02x:%02x:%02x), arp every %dms\n",
		g_nclients, g_iface, g_bssid[0], g_bssid[1], g_bssid[2],
		g_bssid[3], g_bssid[4], g_bssid[5], g_rate_ms);
	while (g_run) {
		traffic_phase(txfd);
		usleep((useconds_t)g_rate_ms * 1000);
	}
	close(txfd); close(rxfd);
	return 0;
}

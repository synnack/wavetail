/* sta_sim — runtime: N virtual clients against a configurable BSS.
 *
 * Injects/receives 802.11 frames on a monitor vif (radiotap-wrapped) and
 * drives the per-client state machine: auth -> assoc -> 4-way handshake ->
 * DHCP -> RS, then answers echo requests and keeps the association alive
 * with null-function frames. All protocol logic lives in sta_sim_core.c
 * (shared with the host test).
 */
#define _GNU_SOURCE
#include "sta_sim.h"

#include <arpa/inet.h>
#include <netpacket/packet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Optional client-MAC base override (-M). NULL = derive from the BSSID. */
const uint8_t *mac_base = NULL;

static struct sim_client g_clients[SIM_MAX_CLIENTS];
static int g_nclients = 32;
static uint8_t g_bssid[6];
static char g_iface[IFNAMSIZ] = "mon0";
static char g_ssid[SIM_SSID_MAX], g_pass[SIM_PASS_MAX];
static sim_suite_t g_suite = SIM_SUITE_PSK2;
static int g_mic_algo = SIM_MIC_CMAC;
static int g_start_ms = 250;  /* stagger between client startups */
static volatile sig_atomic_t g_run = 1;
static time_t g_boot;

static void on_signal(int sig) { (void)sig; g_run = 0; }

static uint64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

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

/* Radiotap header for injection: 8 bytes, no fields (rate chosen by driver). */
static const uint8_t radiotap[8] = {0x00, 0x00, 0x08, 0x00, 0, 0, 0, 0};

static int inject(int fd, int idx, const uint8_t *frame, int len)
{
	uint8_t buf[2400];
	if (len < 0 || len > (int)sizeof(buf) - (int)sizeof(radiotap)) return -1;
	memcpy(buf, radiotap, sizeof(radiotap));
	memcpy(buf + sizeof(radiotap), frame, (size_t)len);
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = idx;
	sll.sll_protocol = 0;
	return (int)sendto(fd, buf, len + (int)sizeof(radiotap), 0,
			   (struct sockaddr *)&sll, sizeof(sll));
}

static int parse_mac(const char *s, uint8_t out[6])
{
	unsigned int m[6];
	return sscanf(s, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3],
		      &m[4], &m[5]) == 6;
}

static sim_suite_t parse_suite(const char *s)
{
	if (!strcmp(s, "psk3") || !strcmp(s, "wpa3")) return SIM_SUITE_PSK3;
	return SIM_SUITE_PSK2; /* psk2, wpa2 */
}

static int parse_mic(const char *s)
{
	if (!strcmp(s, "sha1")) return SIM_MIC_SHA1;
	return SIM_MIC_CMAC;
}

static int client_tx(int fd, int idx, struct sim_client *c)
{
	uint8_t out[2400];
	int n = 0;
	switch (c->state) {
	case SIM_IDLE:
		n = sim_build_auth_req(c->mac, g_bssid, c->seq++, out, sizeof(out));
		c->state = SIM_AUTH_SENT;
		time(&c->state_time);
		break;
	case SIM_AUTH_SENT:
	case SIM_ASSOC_SENT:
		/* retransmit (assoc uses the same seq; APs tolerate) */
		if (c->state == SIM_AUTH_SENT)
			n = sim_build_auth_req(c->mac, g_bssid, c->seq++,
					       out, sizeof(out));
		else
			n = sim_build_assoc_req(c, g_bssid, g_suite, g_ssid,
						out, sizeof(out));
		break;
	case SIM_WAIT_M1:
	case SIM_SENT_M2:
		return 0; /* AP-driven; M1 retransmit triggers a new M2 */
	case SIM_CONNECTED:
		if (!c->sent_discover) {
			n = sim_build_dhcp(c, 0, g_bssid, out, sizeof(out));
			c->sent_discover = 1;
			c->dhcp_tries++;
		} else if (c->got_offer && !c->sent_request) {
			n = sim_build_dhcp(c, 1, g_bssid, out, sizeof(out));
			c->sent_request = 1;
			c->dhcp_tries++;
		} else if (time(NULL) - c->state_time >= 2 &&
			   c->dhcp_tries < 10) {
			/* stage timeout: go back one step and retry */
			if (c->got_offer) c->sent_request = 0;
			else c->sent_discover = 0;
			c->state_time = time(NULL);
		}
		break;
	case SIM_DHCP_BOUND:
		if (!c->sent_rs) {
			n = sim_build_rs(c, g_bssid, out, sizeof(out));
			c->sent_rs = 1;
			c->state = SIM_SLAAC_READY;
			time(&c->state_time);
		}
		break;
	case SIM_SLAAC_READY:
		/* keepalive: refresh AP inactivity timers every 30 s */
		if (time(NULL) - c->state_time >= 30) {
			n = sim_build_null(c, g_bssid, out, sizeof(out));
			c->state_time = time(NULL);
		}
		break;
	}
	if (n <= 0) return 0;
	return inject(fd, idx, out, n);
}

static void drive(int fd, int idx, uint64_t now)
{
	for (int i = 0; i < g_nclients; i++) {
		struct sim_client *c = &g_clients[i];
		if (now < (uint64_t)i * (uint64_t)g_start_ms) continue; /* stagger */
		switch (c->state) {
		case SIM_IDLE:
			client_tx(fd, idx, c);
			break;
		case SIM_AUTH_SENT:
		case SIM_ASSOC_SENT:
			if (now >= (uint64_t)c->state_time * 1000 + 1000) {
				if (now >= (uint64_t)c->state_time * 1000 + 20000) {
					c->state = SIM_IDLE; /* full restart */
				} else {
					client_tx(fd, idx, c);
					c->state_time = time(NULL);
				}
			}
			break;
		case SIM_WAIT_M1:
			if (now >= (uint64_t)c->state_time * 1000 + 10000)
				c->state = SIM_IDLE;
			break;
		case SIM_CONNECTED:
			client_tx(fd, idx, c); /* self-gating on time */
			break;
		case SIM_DHCP_BOUND:
			client_tx(fd, idx, c);
			break;
		case SIM_SLAAC_READY:
			if (now >= (uint64_t)c->state_time * 1000 + 30000)
				client_tx(fd, idx, c);
			break;
		}
	}
}

int main(int argc, char **argv)
{
	int ch;
	while ((ch = getopt(argc, argv, "i:b:s:p:n:r:k:m:M:h")) != -1) {
		switch (ch) {
		case 'i': snprintf(g_iface, IFNAMSIZ, "%s", optarg); break;
		case 'b': parse_mac(optarg, g_bssid); break;
		case 'M': {
			static uint8_t base[6];
			if (parse_mac(optarg, base) == 6) mac_base = base;
			break;
		}
		case 's': snprintf(g_ssid, SIM_SSID_MAX, "%s", optarg); break;
		case 'p': snprintf(g_pass, SIM_PASS_MAX, "%s", optarg); break;
		case 'n': g_nclients = atoi(optarg); break;
		case 'r': g_start_ms = atoi(optarg); break;
		case 'k': g_suite = parse_suite(optarg); break;
		case 'm': g_mic_algo = parse_mic(optarg); break;
		default:
			fprintf(stderr,
				"usage: wifictl-sta-sim -i <mon vif> -b <bssid> "
				"-s <ssid> -p <psk> [-n clients] [-r start-ms] "
				"[-k psk2|psk3|wpa2|wpa3] [-m cmac|sha1]\n");
			return ch == 'h' ? 0 : 1;
		}
	}
	if (g_nclients < 1) g_nclients = 1;
	if (g_nclients > SIM_MAX_CLIENTS) g_nclients = SIM_MAX_CLIENTS;
	if (!g_bssid[0] || !g_ssid[0] || !g_pass[0]) {
		fprintf(stderr, "wifictl-sta-sim: -b, -s, -p are required\n");
		return 1;
	}
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	int idx = ifindex_of(g_iface);
	if (idx < 0) {
		fprintf(stderr, "wifictl-sta-sim: no such interface: %s\n", g_iface);
		return 1;
	}
	int fd = socket(AF_PACKET, SOCK_RAW, 0);
	if (fd < 0) {
		perror("socket");
		return 1;
	}
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = idx;
	sll.sll_protocol = 0;
	sll.sll_hatype = 1; /* ARPHRD_IEEE80211 monitor vif */
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0 && errno != EINVAL) {
		perror("bind");
		close(fd);
		return 1;
	}

	g_boot = time(NULL);
	for (int i = 0; i < g_nclients; i++) {
		sim_client_init(&g_clients[i], g_bssid, i, g_suite, g_pass, g_ssid,
				      mac_base);
		g_clients[i].mic = g_mic_algo;
	}
	fprintf(stderr, "wifictl-sta-sim: %d clients, %s (%s) on %s -> "
			"%02x:%02x:%02x:%02x:%02x:%02x, start every %dms\n",
		g_nclients, g_ssid, g_suite == SIM_SUITE_PSK3 ? "GCMP-128" : "CCMP-128",
		g_iface, g_bssid[0], g_bssid[1], g_bssid[2],
		g_bssid[3], g_bssid[4], g_bssid[5], g_start_ms);

	while (g_run) {
		struct pollfd pfd = {.fd = fd, .events = POLLIN};
		int rc = poll(&pfd, 1, 20);
		if (rc > 0) {
			uint8_t buf[2400];
			int n;
			while ((n = (int)read(fd, buf, sizeof(buf))) > 0) {
				if (n < 24 + 8) continue;
				int rtlen = (int)(buf[2] | ((int)buf[3] << 8));
				if (rtlen < 8 || rtlen >= n) continue;
				const uint8_t *frame = buf + rtlen;
				int flen = n - rtlen;
				/* which client is this for? */
				int ci = -1;
				for (int i = 0; i < g_nclients; i++)
					if (!memcmp(frame + 4, g_clients[i].mac, 6)) {
						ci = i;
						break;
					}
				if (ci < 0) continue;
				struct sim_client *c = &g_clients[ci];
				uint8_t reply[2400];
				int rn = sim_handle_frame(c, g_bssid, g_suite,
							  g_ssid, g_pass, frame,
							  flen, reply, sizeof(reply));
				if (rn > 0) inject(fd, idx, reply, rn);
				if (n < (int)sizeof(buf)) break;
			}
		}
		drive(fd, idx, now_ms());
		/* progress line every 10 s */
		static time_t last;
		if (time(NULL) - last >= 10) {
			last = time(NULL);
			int cnt[8] = {0};
			for (int i = 0; i < g_nclients; i++) cnt[g_clients[i].state]++;
			fprintf(stderr,
				"wifictl-sta-sim: up %lds | idle %d auth %d assoc %d "
				"m1 %d m2 %d connected %d dhcp %d slaac %d\n",
				(long)(time(NULL) - g_boot), cnt[0], cnt[1],
				cnt[2], cnt[3], cnt[4], cnt[5], cnt[6], cnt[7]);
		}
	}
	close(fd);
	return 0;
}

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
#include <net/ethernet.h>
#include <linux/filter.h>
#include <netpacket/packet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <fcntl.h>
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

/* TX rate in radiotap units (500 kbps); 0 = driver default. */
static uint8_t g_txrate;

static struct sim_client g_clients[SIM_MAX_CLIENTS];
static int g_nclients = 32;
static uint8_t g_bssid[6];
static char g_iface[IFNAMSIZ] = "mon0";
static char g_ssid[SIM_SSID_MAX], g_pass[SIM_PASS_MAX];
static sim_suite_t g_suite = SIM_SUITE_PSK2;
static int g_mic_algo = SIM_MIC_CMAC;
static int g_start_ms = 250;  /* stagger between client startups */
static volatile sig_atomic_t g_run = 1;
static int g_debug;
static int g_rxdbg;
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

/* Radiotap header for injection: present = 0x04 (rate only), rate in
 * 500 kbps units (mt76 ignores zero-field radiotap on TX). */
static uint8_t g_txrate_unused;
static int g_txerr;

static uint8_t rt_hdr[10] = {0x00, 0x00, 10, 0, 0x04, 0, 0, 0, 0, 0};

static int inject(int fd, int idx, const uint8_t *frame, int len)
{
	uint8_t buf[2400];
	int rtlen;
	if (g_txrate) { /* rate-bearing radiotap */
		rt_hdr[2] = 10; rt_hdr[3] = 0;
		rt_hdr[4] = 0x04; rt_hdr[8] = g_txrate;
		rtlen = 10;
	} else { /* plain header, driver picks the rate */
		rt_hdr[2] = 8; rt_hdr[3] = 0;
		rt_hdr[4] = 0; rt_hdr[8] = 0;
		rtlen = 8;
	}
	if (len < 0 || len > (int)sizeof(buf) - rtlen) return -1;
	memcpy(buf, rt_hdr, (size_t)rtlen);
	memcpy(buf + rtlen, frame, (size_t)len);
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = idx;
	sll.sll_protocol = 0;
	int n = (int)sendto(fd, buf, len + rtlen, MSG_DONTWAIT,
			    (struct sockaddr *)&sll, sizeof(sll));
	if (n < 0 && g_txerr++ < 5)
		fprintf(stderr, "tx failed (%d): %s\n", len, strerror(errno));
	return n;
}

static int parse_mac(const char *s, uint8_t out[6])
{
	unsigned int m[6] = {0};
	int n = sscanf(s, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3],
		       &m[4], &m[5]);
	if (n < 4) return 0; /* 4 groups = base (rest zero), 6 = full */
	for (int i = 0; i < 6; i++) {
		if (m[i] > 0xff) return 0;
		out[i] = (uint8_t)m[i];
	}
	return n;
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
		/* DHCP with unbounded retry; null keepalives keep the AP's
		 * inactivity timer fed even while DHCP is failing. */
		if (!c->sent_discover ||
		    (time(NULL) - c->state_time >= 2 && !c->got_offer)) {
			n = sim_build_dhcp(c, 0, g_bssid, out, sizeof(out));
			c->sent_discover = 1;
			c->dhcp_tries++;
			c->state_time = time(NULL);
		} else if (c->got_offer && !c->sent_request) {
			n = sim_build_dhcp(c, 1, g_bssid, out, sizeof(out));
			c->sent_request = 1;
			c->dhcp_tries++;
		} else if (time(NULL) - c->state_time >= 5) {
			n = sim_build_null(c, g_bssid, out, sizeof(out));
			c->state_time = time(NULL);
		}
		break;
	case SIM_DHCP_BOUND:
		if (!c->sent_rs) {
			n = sim_build_rs(c, g_bssid, out, sizeof(out));
			c->sent_rs = 1;
			c->state = SIM_SLAAC_READY;
			time(&c->state_time);
		} else if (time(NULL) - c->state_time >= 15) {
			n = sim_build_null(c, g_bssid, out, sizeof(out));
			c->state_time = time(NULL);
		}
		break;
	case SIM_SLAAC_READY:
		/* keepalive: refresh AP inactivity timers every 15 s */
		if (time(NULL) - c->state_time >= 15) {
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
	(void)now;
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
	for (int i = 0; i < g_nclients; i++) {
		struct sim_client *c = &g_clients[i];
		if (now < (uint64_t)i * (uint64_t)g_start_ms) continue; /* stagger */
		switch (c->state) {
		case SIM_IDLE:
			client_tx(fd, idx, c);
			break;
		case SIM_AUTH_SENT:
		case SIM_ASSOC_SENT:
			if (time(NULL) >= c->state_time + 20)
				c->state = SIM_IDLE; /* give up, restart */
			else if (time(NULL) >= c->state_time + 1)
				client_tx(fd, idx, c);
			break;
		case SIM_WAIT_M1:
		case SIM_SENT_M2:
			if (time(NULL) >= c->state_time + 10)
				c->state = SIM_IDLE;
			break;
		case SIM_CONNECTED:
			client_tx(fd, idx, c); /* self-gating on time */
			break;
		case SIM_DHCP_BOUND:
		case SIM_SLAAC_READY:
			if (time(NULL) >= c->state_time + 15)
				client_tx(fd, idx, c);
			break;
		}
	}
}

int main(int argc, char **argv)
{
	int ch;
	while ((ch = getopt(argc, argv, "i:b:s:p:n:r:k:m:M:R:dh")) != -1) {
		switch (ch) {
		case 'd': g_debug = 1; break;
		case 'i': snprintf(g_iface, IFNAMSIZ, "%s", optarg); break;
		case 'b': parse_mac(optarg, g_bssid); break;
		case 'M': {
			static uint8_t base[6];
			if (parse_mac(optarg, base) >= 4) mac_base = base;
			break;
		}
		case 's': snprintf(g_ssid, SIM_SSID_MAX, "%s", optarg); break;
		case 'p': snprintf(g_pass, SIM_PASS_MAX, "%s", optarg); break;
		case 'n': g_nclients = atoi(optarg); break;
		case 'r': g_start_ms = atoi(optarg); break;
		case 'k': g_suite = parse_suite(optarg); break;
		case 'm': g_mic_algo = parse_mic(optarg); break;
		case 'R': {
			int r = atoi(optarg);
			if (r > 0) g_txrate = (uint8_t)(r * 2); /* Mbps -> 500kbps units */
			break;
		}
		default:
			fprintf(stderr,
				"usage: wifictl-sta-sim -i <mon vif> -b <bssid> "
				"-s <ssid> -p <psk> [-n clients] [-r start-ms] "
				"[-k psk2|psk3|wpa2|wpa3] [-m cmac|sha1] [-M mac-base] [-R tx-mbps]\n");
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
	/* TX socket (raw, protocol 0) + RX socket (ETH_P_ALL so we see every
	 * frame the monitor vif delivers). TX injection on the RX socket also
	 * works in theory, but the split matches the known-good path. */
	int fd = socket(AF_PACKET, SOCK_RAW, 0);
	int rxfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (fd < 0 || rxfd < 0) {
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
		perror("bind tx");
		close(fd);
		close(rxfd);
		return 1;
	}
	sll.sll_protocol = htons(ETH_P_ALL);
	if (bind(rxfd, (struct sockaddr *)&sll, sizeof(sll)) < 0 && errno != EINVAL) {
		perror("bind rx");
		close(fd);
		close(rxfd);
		return 1;
	}
	int flags = fcntl(rxfd, F_GETFL, 0);
	if (flags >= 0) fcntl(rxfd, F_SETFL, flags | O_NONBLOCK);

	g_boot = time(NULL);
	setvbuf(stderr, NULL, _IONBF, 0);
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

	/* Our clients' MACs share a 4-byte prefix (mac[0..3]); with -M it is
	 * the base, without it 0x02 || bssid[3..5]. */
	static uint8_t mac_prefix[4];
	if (mac_base) {
		memcpy(mac_prefix, mac_base, 4);
	} else {
		mac_prefix[0] = 0x02;
		mac_prefix[1] = g_bssid[3];
		mac_prefix[2] = g_bssid[4];
		mac_prefix[3] = g_bssid[5];
	}
	/* RX: accept unicast to our clients, IPv6 solicited-node multicast
	 * (33:33:ff:<low3 of client MAC>), and broadcast (ARP/DHCP). Beacon
	 * noise is skipped cheaply in userspace; the blocking read is
	 * latency-critical for the software-ACK so nothing may queue ahead
	 * of an AP->client frame for long. */
	struct timeval tv = {.tv_sec = 0, .tv_usec = 200000};
	setsockopt(rxfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	uint8_t buf[2400];
	while (g_run) {
		int n = (int)read(rxfd, buf, sizeof(buf));
		static int frames_since_drive;
		if (n <= 0 || ++frames_since_drive >= 500) {
			/* timeout (scheduler tick) or periodic drive */
			frames_since_drive = 0;
			drive(fd, idx, now_ms());
		}
		if (n <= 0) continue;
		if (n < 24) continue;
		int rtlen = (int)(buf[2] | ((int)buf[3] << 8));
		if (rtlen < 8 || rtlen >= n) continue;
		const uint8_t *frame = buf + rtlen;
		int flen = n - rtlen;
		/* Software-ACK burst: unicast mgmt/data to one of our clients,
		 * from our BSS. hostapd gates the auth/assoc completion on the
		 * AP's hw seeing our ACK; our injection latency (~300 us)
		 * loses the first window, but the AP's hw retries open more.
		 * Three copies per received retry reliably catch one. Plain
		 * radiotap (driver default rate): explicit CCK rates are
		 * unreliable on mt76 injection. */
		if ((frame[0] & 0x0c) != 0x04 && /* not ctrl */
		    !(frame[4] & 0x01) &&        /* unicast DA */
		    !memcmp(frame + 4, mac_prefix, 4) &&
		    !memcmp(frame + 10, g_bssid, 6)) {
			uint8_t ack[24];
			ack[0] = 0xd4; ack[1] = 0x00;
			ack[2] = 0; ack[3] = 0;
			memcpy(ack + 4, frame + 10, 6); /* RA = AP */
			/* Cycle rates across the burst: the ACK must be
			 * decodable at one of the AP's basic rates, and the
			 * driver's default for injected ctrl frames may be
			 * undecodable. 1M/2M/6M/12M x2 (covers window span). */
			static const uint8_t rates[] = {0x0c, 0x04, 0x02, 0x18,
							0x0c, 0x04, 0x02, 0x18};
			for (int k = 0; k < 8; k++) {
				rt_hdr[2] = 10; rt_hdr[4] = 0x04;
				rt_hdr[8] = rates[k];
				inject(fd, idx, ack, 10);
			}
			rt_hdr[2] = 8; rt_hdr[4] = 0; rt_hdr[8] = 0;
		}
		if (n < 24 + 8) continue;
		uint16_t fctmp = (uint16_t)(frame[0] | ((uint16_t)frame[1] << 8));
		/* skip noise: beacons/probe-responses not addressed to our
		 * BSS, and our own loopbacks */
		static const uint8_t bcast_mac[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
		if ((fctmp & 0x0300) == 0x0100 /* to-DS (our TX loopback) */)
			continue;
		if (memcmp(frame + 10, g_bssid, 6) != 0 && /* a2 != BSSID */
		    memcmp(frame + 4, bcast_mac, 6) != 0 &&
		    memcmp(frame + 4, "\x33\x33", 2) != 0)
			continue;
		/* which client? unicast by MAC; broadcast/mcast by content */
		int ci = -1;
		for (int i = 0; i < g_nclients; i++)
			if (!memcmp(frame + 4, g_clients[i].mac, 6)) {
				ci = i;
				break;
			}
		if (ci < 0 && (memcmp(frame + 4, bcast_mac, 6) == 0 ||
			       !memcmp(frame + 4, "\x33\x33", 2))) {
			/* broadcast/multicast: EAPoL/MIPv6 to group or ARP.
			 * Deliver to the client whose solicited-node multicast
			 * matches, else to client 0 (DHCP/ARP handled there). */
			if (!memcmp(frame + 4, "\x33\x33\xff", 3)) {
				for (int i = 0; i < g_nclients; i++)
					if (!memcmp(frame + 7, g_clients[i].mac + 3, 3)) {
						ci = i;
						break;
					}
			} else {
				ci = 0; /* broadcast L2: ARP/DHCP -> client 0 */
			}
		}
		if (ci < 0) continue;
		struct sim_client *c = &g_clients[ci];
		uint8_t reply[2400];
		int rn = sim_handle_frame(c, g_bssid, g_suite,
					  g_ssid, g_pass, frame,
					  flen, reply, sizeof(reply));
		if (rn > 0) inject(fd, idx, reply, rn);
	}
	close(fd); close(rxfd);
	return 0;
}

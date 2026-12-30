/* Standalone STA bench. The operator owns the monitor vif and its channel.
 * Protocol references: 802.11-2020 §9.3.2.1 (data/LLC-SNAP), §9.3.3.5/
 * §9.3.3.11 (Association/Authentication), §12.5.3/§12.5.5 (CCMP/GCMP),
 * §12.7.2/§12.7.6.4/§12.7.6.5 (EAPOL-Key/4-way), RFC 3610/4106. */
#define _GNU_SOURCE
#include "sta_sim.h"
#include "sta_sim_monitor.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netpacket/packet.h>
#include <openssl/crypto.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#define SIM_MAX_BSS 8

struct bss_profile {
	uint8_t bssid[6];
	char ssid[33];
	sim_suite_t suite;
	uint8_t pmk[32];
	int first;
	int count;
};

static struct sim_client clients[SIM_MAX_CLIENTS];
static int count = 32, start_ms = 250, debug;
static struct bss_profile bss[SIM_MAX_BSS];
static int bss_count;
static int client_bss[SIM_MAX_CLIENTS];
static sim_suite_t suite;
static int mac_even;
static volatile sig_atomic_t running = 1;
static struct sim_tx_rate rate, data_rate;
static unsigned tx_errors;

static void on_signal(int sig) { (void)sig; running = 0; }

static uint64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static int parse_mac(const char *s, uint8_t out[6], int base)
{
	for (int i = 0; i < 6; i++) {
		if (!s[0] || !s[1] || strspn(s, "0123456789abcdefABCDEF") != 2)
			return 0;
		out[i] = (uint8_t)strtoul(s, NULL, 16);
		s += 2;
		if (!*s) return i == 5 || (base && i == 3);
		if (*s++ != ':') return 0;
	}
	return 0;
}

static int number(const char *s, int min, int max)
{
	char *end;
	errno = 0;
	long n = strtol(s, &end, 10);
	return !errno && s != end && !*end && n >= min && n <= max ? (int)n : -1;
}

static int open_monitor(const char *name)
{
	unsigned idx = if_nametoindex(name);
	if (!idx) return -1;
	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
	if (fd < 0) return -1;
	int sndbuf = 4 << 20;
	setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
	struct ifreq ifr = {0};
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
	if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) goto fail;
	if (ifr.ifr_hwaddr.sa_family != ARPHRD_IEEE80211_RADIOTAP) {
		errno = EPROTOTYPE;
		goto fail;
	}
	uint8_t aps[SIM_MAX_BSS][6];
	for (int i = 0; i < bss_count; i++)
		memcpy(aps[i], bss[i].bssid, 6);
	if (sim_attach_filter_multi(fd, &aps[0][0], bss_count,
				    clients[0].mac, clients[count - 1].mac) < 0) goto fail;
	struct sockaddr_ll addr = {
		.sll_family = AF_PACKET, .sll_ifindex = (int)idx,
		.sll_protocol = htons(ETH_P_ALL),
	};
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) goto fail;
	return fd;
fail:
	close(fd);
	return -1;
}

static int parse_data_rate(const char *s, struct sim_tx_rate *r)
{
	static const struct {
		const char *name;
		enum sim_rt_mode mode;
		uint8_t value, nss, bw;
	} rates[] = {
		{ "ht20",  SIM_RT_HT,  15, 2, 0 },
		{ "ht40",  SIM_RT_HT,  15, 2, 1 },
		{ "vht20", SIM_RT_VHT,  9, 2, 0 },
		{ "vht40", SIM_RT_VHT,  9, 2, 1 },
		{ "vht80", SIM_RT_VHT,  9, 2, 2 },
		{ "he20",  SIM_RT_HE,  11, 2, 0 },
		{ "he40",  SIM_RT_HE,  11, 2, 1 },
		{ "he80",  SIM_RT_HE,  11, 2, 2 },
	};
	for (size_t i = 0; i < sizeof(rates) / sizeof(rates[0]); i++) {
		if (strcmp(s, rates[i].name)) continue;
		r->mode = rates[i].mode;
		r->value = rates[i].value;
		r->nss = rates[i].nss;
		r->bw = rates[i].bw;
		r->sgi = 0;
		return 1;
	}
	return 0;
}

#define SIM_ACK_SLOTS 32
static int ack_fd = -1;
static uint8_t ack_slots[SIM_ACK_SLOTS][6];
static unsigned int ack_next;
static int ack_owner[SIM_ACK_SLOTS];

static int open_ack_control(const char *iface)
{
	(void)iface;
	return open("/sys/module/mt7915e/parameters/sta_ack_slot",
		    O_WRONLY | O_CLOEXEC);
}

static void ack_slot_map(struct sim_client *c, const uint8_t *frame)
{
	char buf[64];
	int idx = (int)(c - clients);
	int slot = -1;
	int settled = c->state == SIM_DHCP_BOUND && c->slaac_ready;
	uint8_t subtype = (frame[0] >> 4) & 0x0f;

	if (ack_fd < 0) return;
	if ((frame[0] & 0x0c) == 0x08 && (subtype == 4 || subtype == 12))
		return; /* null-data keepalive does not need a downlink ACK slot */
	for (int i = 0; i < SIM_ACK_SLOTS; i++) {
		if (!memcmp(ack_slots[i], c->mac, 6)) return;
	}
	for (int i = 0; i < SIM_ACK_SLOTS; i++) {
		if (!ack_slots[i][0]) { slot = i; break; }
	}
	if (slot < 0) {
		int owners[SIM_ACK_SLOTS];
		unsigned char settled_owner[SIM_ACK_SLOTS];
		for (int i = 0; i < SIM_ACK_SLOTS; i++) {
			int owner = ack_owner[i];
			owners[i] = owner;
			settled_owner[i] = owner >= 0 &&
				clients[owner].state == SIM_DHCP_BOUND &&
				clients[owner].slaac_ready;
		}
		slot = sim_ack_pick_slot(owners, settled_owner,
					 SIM_ACK_SLOTS, &ack_next);
	}
	if (slot < 0) return;
	int n = snprintf(buf, sizeof(buf), "%d %d %02x:%02x:%02x:%02x:%02x:%02x\n",
			 sim_band_5g ? 1 : 0, slot,
			 c->mac[0], c->mac[1], c->mac[2], c->mac[3], c->mac[4], c->mac[5]);
	if (lseek(ack_fd, 0, SEEK_SET) < 0 || write(ack_fd, buf, (size_t)n) != n)
		return;
	memcpy(ack_slots[slot], c->mac, 6);
	ack_owner[slot] = idx;
	(void)settled;
}

static void inject(int fd, struct sim_client *c, const uint8_t *frame, int len)
{
	if (len > 0) ack_slot_map(c, frame);
	uint8_t buf[2400 + SIM_TX_RADIOTAP_MAX];
	const struct sim_tx_rate *rt = &rate;
	if (data_rate.mode != SIM_RT_NONE && sim_is_unicast_data(frame, len))
		rt = &data_rate;
	int header = sim_tx_radiotap(buf, rt);
	if (len > 0 && len <= (int)sizeof(buf) - header) {
		memcpy(buf + header, frame, (size_t)len);
		if (send(fd, buf, len + header, 0) == len + header) return;
	} else {
		errno = EMSGSIZE;
	}
	if (tx_errors++ < 10) perror("monitor tx");
	sim_client_tx_failed(c);
}

static void report(uint64_t elapsed)
{
	int states[SIM_DHCP_BOUND + 1] = {0}, slaac = 0;
	for (int i = 0; i < count; i++) {
		states[clients[i].state]++;
		if (clients[i].slaac_ready) slaac++;
	}
	fprintf(stderr, "up %llus | idle %d auth %d assoc %d waiting-M1 %d waiting-M3 %d "
		"connected %d dhcp %d slaac %d tx-errors %u\n", (unsigned long long)(elapsed / 1000),
		states[SIM_IDLE], states[SIM_AUTH_SENT], states[SIM_ASSOC_SENT],
		states[SIM_WAIT_M1], states[SIM_SENT_M2],
		states[SIM_CONNECTED] + states[SIM_DHCP_BOUND], states[SIM_DHCP_BOUND], slaac, tx_errors);
}

static void receive_frame(int fd, const uint8_t *frame, int len)
{
	uint8_t reply[2400];
	int group = frame[4] & 1;
	for (int i = 0; i < count; i++) {
		struct sim_client *c = clients + i;
		if (!group && memcmp(frame + 4, c->mac, 6)) continue;
		enum sim_state before = c->state;
		int conflict = c->dad_conflict;
		struct bss_profile *p = &bss[client_bss[i]];
		int n = sim_handle_frame(c, p->bssid, p->suite, p->ssid, NULL,
					 frame, len, reply, sizeof(reply));
		if (n > 0) inject(fd, c, reply, n);
		if (!conflict && c->dad_conflict)
			fprintf(stderr, "sta %d duplicate %s address\n", i, c->ll_ready ? "SLAAC" : "link-local");
		if (before >= SIM_CONNECTED && c->state == SIM_IDLE && (frame[1] & 0x40) && !n)
			fprintf(stderr, "sta %d rekey: starting a fresh association\n", i);
		if (before != SIM_DHCP_BOUND && c->state == SIM_DHCP_BOUND) {
			char ip[INET_ADDRSTRLEN];
			fprintf(stderr, "sta %d DHCP %s\n", i, inet_ntop(AF_INET, c->spa, ip, sizeof(ip)));
		}
		if (debug && (before != c->state || n > 0 || !group))
			fprintf(stderr, "sta %d rx %02x%02x len %d state %d->%d reply %d\n",
				i, frame[0], frame[1], len, before, c->state, n);
		if (!group) break;
	}
}

static int run(int fd)
{
	uint64_t start = now_ms(), next_report = 0, tick = 0;
	struct pollfd pfd = {.fd = fd, .events = POLLIN};
	uint8_t buf[2400];
	int started = 0;
	while (running) {
		uint64_t now = now_ms();
		if (now >= tick) {
			int active = 0;
			for (int i = 0; i < started; i++) {
				struct sim_client *c = clients + i;
				if (!(c->state == SIM_DHCP_BOUND && c->slaac_ready))
					active++;
			}
			if (started < count && active < SIM_ACK_SLOTS &&
			    now - start >= (uint64_t)started * start_ms)
				started++;
			for (int i = 0; i < started; i++) {
				struct sim_client *c = clients + i;
				struct bss_profile *p = &bss[client_bss[i]];
				int ready = c->slaac_ready;
				int n = sim_client_tick(c, p->bssid, p->ssid, now, buf, sizeof(buf));
				if (n > 0) inject(fd, c, buf, n);
				if (!ready && c->slaac_ready) {
					uint8_t address[16];
					char ip[INET6_ADDRSTRLEN];
					memcpy(address, c->ra_prefix, 8);
					memcpy(address + 8, c->eui64, 8);
					fprintf(stderr, "sta %d SLAAC %s\n", i,
						inet_ntop(AF_INET6, address, ip, sizeof(ip)));
				}
			}
			tick = now + 20;
		}
		if (now >= next_report) {
			report(now - start);
			next_report = now + 10000;
		}
		int ready = poll(&pfd, 1, (int)(tick - now));
		if (!ready || (ready < 0 && errno == EINTR)) continue;
		if (ready < 0 || !(pfd.revents & POLLIN)) return 1;
		int n = (int)recv(fd, buf, sizeof(buf), MSG_TRUNC);
		if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
		if (n < 0) return 1;
		if (n > (int)sizeof(buf)) continue;
		const uint8_t *frame;
		int len = sim_strip_radiotap(buf, n, &frame);
		if (len > 0) receive_frame(fd, frame, len);
	}
	report(now_ms() - start);
	return 0;
}

static int parse_profile(const char *arg, struct bss_profile *p)
{
	char buf[160];
	if (strlen(arg) >= sizeof(buf))
		return 0;
	strcpy(buf, arg);
	char *c1 = strchr(buf, ',');
	char *c2 = strrchr(buf, ',');
	if (!c1 || !c2 || c1 == c2)
		return 0;
	*c1 = 0;
	*c2 = 0;
	if (!parse_mac(buf, p->bssid, 0) || !c1[1] || strlen(c1 + 1) > 32)
		return 0;
	strcpy(p->ssid, c1 + 1);
	int n = number(c2 + 1, 1, SIM_MAX_CLIENTS);
	if (n < 1)
		return 0;
	p->count = n;
	return 1;
}

int main(int argc, char **argv)
{
	const char *iface = "mon0";
	char *pass = NULL;
	char input[66];
	enum sim_mic mic = SIM_MIC_SHA1;
	uint8_t base[6] = {0}, single_bssid[6] = {0};
	const char *single_ssid = NULL;
	struct bss_profile parsed[SIM_MAX_BSS] = {0};
	struct in_addr static_ip = {0};
	int have_base = 0, have_b = 0, have_s = 0, count_set = 0;
	int parsed_count = 0, ch;
	while ((ch = getopt(argc, argv, "i:b:s:S:p:n:r:k:m:M:B:R:D:P:Edh")) != -1) {
		switch (ch) {
		case 'd': debug = 1; break;
		case 'i': iface = optarg; break;
		case 'b': if (!parse_mac(optarg, single_bssid, 0)) goto usage; have_b = 1; break;
		case 'M':
			memset(base, 0, sizeof(base));
			if (!parse_mac(optarg, base, 1) || (base[0] & 3) != 2) goto usage;
			have_base = 1;
			break;
		case 's': single_ssid = optarg; have_s = 1; break;
		case 'P':
			if (parsed_count >= SIM_MAX_BSS || !parse_profile(optarg, &parsed[parsed_count]))
				goto usage;
			parsed_count++;
			break;
		case 'E': mac_even = 1; break;
		case 'B':
			if (!strcmp(optarg, "5g")) sim_band_5g = 1;
			else if (!strcmp(optarg, "2g")) sim_band_5g = 0;
			else goto usage;
			break;
		case 'S':
			if (inet_pton(AF_INET, optarg, &static_ip) != 1 || !(ntohl(static_ip.s_addr) >> 24))
				goto usage;
			break;
		case 'p': pass = optarg; break;
		case 'n': count = number(optarg, 1, SIM_MAX_CLIENTS); count_set = 1; break;
		case 'r': start_ms = number(optarg, 0, 60000); break;
		case 'k':
			if (!strcmp(optarg, "psk2") || !strcmp(optarg, "wpa2")) suite = SIM_SUITE_PSK2;
			else if (!strcmp(optarg, "psk3") || !strcmp(optarg, "wpa3")) suite = SIM_SUITE_PSK3;
			else goto usage;
			break;
		case 'm':
			if (!strcmp(optarg, "sha1")) mic = SIM_MIC_SHA1;
			else if (!strcmp(optarg, "cmac")) mic = SIM_MIC_CMAC;
			else goto usage;
			break;
		case 'R': {
			int r = number(optarg, 1, 54);
			if (r != 24 && r != 36 && r != 48 && r != 54) goto usage;
			rate.mode = SIM_RT_LEGACY;
			rate.value = (uint8_t)r;
			break;
		}
		case 'D':
			if (!parse_data_rate(optarg, &data_rate)) goto usage;
			break;
		default: goto usage;
		}
	}
	if (pass && !strcmp(pass, "-")) {
		if (!fgets(input, sizeof(input), stdin)) goto usage;
		input[strcspn(input, "\n")] = 0;
		pass = input;
	}
	if (optind != argc || start_ms < 0 || strlen(iface) >= IFNAMSIZ ||
	    !pass || strlen(pass) < 8 || strlen(pass) > 63)
		goto usage;
	if (parsed_count > 0) {
		if (have_b || have_s)
			goto usage;
		int total = 0;
		for (int i = 0; i < parsed_count; i++) {
			if (!memcmp(parsed[i].bssid, (uint8_t[6]){0}, 6) ||
			    (parsed[i].bssid[0] & 1) || !parsed[i].ssid[0] ||
			    strlen(parsed[i].ssid) > 32 || parsed[i].count < 1)
				goto usage;
			total += parsed[i].count;
		}
		if (total < 1 || total > SIM_MAX_CLIENTS ||
		    (count_set && count != total))
			goto usage;
		count = total;
		bss_count = parsed_count;
		memcpy(bss, parsed, sizeof(bss[0]) * (size_t)bss_count);
	} else {
		if (!have_b || !have_s ||
		    !memcmp(single_bssid, (uint8_t[6]){0}, 6) ||
		    (single_bssid[0] & 1) || !single_ssid || !single_ssid[0] ||
		    strlen(single_ssid) > 32 || count < 1 || count > SIM_MAX_CLIENTS)
			goto usage;
		bss_count = 1;
		memcpy(bss[0].bssid, single_bssid, 6);
		strcpy(bss[0].ssid, single_ssid);
		bss[0].count = count;
	}
	if (bss_count > 1 && !have_base)
		goto usage;
	if (mac_even && (!have_base || (((base[4] << 8) | base[5]) & 1)))
		goto usage;
	int start_suffix = have_base ? ((base[4] << 8) | base[5]) : 0;
	int last_suffix = start_suffix + (mac_even ? sim_mac_suffix_even(count - 1) : count - 1);
	if (last_suffix > 65535)
		goto usage;
	uint32_t ip = ntohl(static_ip.s_addr);
	if (ip && ip + (uint32_t)(count - 1) < ip) goto usage;
	for (int i = 0; i < bss_count; i++)
		bss[i].suite = suite;
	int ok = 1;
	for (int i = 0; i < bss_count; i++)
		ok &= sim_derive_pmk(pass, bss[i].ssid, bss[i].pmk);
	OPENSSL_cleanse(pass, strlen(pass));
	if (!ok) return 1;
	int idx = 0;
	for (int bi = 0; bi < bss_count; bi++) {
		bss[bi].first = idx;
		for (int k = 0; k < bss[bi].count; k++, idx++) {
			struct sim_client *c = clients + idx;
			int suffix_idx = mac_even ? sim_mac_suffix_even(idx) : idx;
			if (!sim_client_init_pmk(c, bss[bi].bssid, suffix_idx,
						 bss[bi].suite, bss[bi].pmk,
						 have_base ? base : NULL))
				goto usage;
			c->mic = mic;
			client_bss[idx] = bi;
			if (ip) {
				uint32_t addr = htonl(ip + (uint32_t)idx);
				memcpy(c->static_ip, &addr, 4);
				if (c->static_ip[0] == 127 || c->static_ip[0] >= 224) goto usage;
			}
		}
	}
	for (int i = 0; i < bss_count; i++)
		OPENSSL_cleanse(bss[i].pmk, sizeof(bss[i].pmk));
	int fd = open_monitor(iface);
	if (fd < 0) {
		perror("open filtered monitor");
		return 1;
	}
	for (int i = 0; i < SIM_ACK_SLOTS; i++)
		ack_owner[i] = -1;
	ack_fd = open_ack_control(iface);
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	fprintf(stderr, "%s: %d PSK clients (%s%s), %d BSS, interval %dms, %s\n", iface, count,
		suite == SIM_SUITE_PSK3 ? "GCMP-128" : "CCMP-128",
		mac_even ? ", even-parity MAC suffix" : "", bss_count, start_ms,
		ip ? "static" : "DHCP");
	if (rate.mode != SIM_RT_NONE)
		fprintf(stderr, "Requested %d Mb/s; verify the actual RX rate on the AP\n", rate.value);
	if (data_rate.mode != SIM_RT_NONE)
		fprintf(stderr, "Requested unicast data rate mode %d, MCS %u, %u MHz; verify on the AP\n",
			data_rate.mode, data_rate.value, data_rate.bw == 2 ? 80 : data_rate.bw == 1 ? 40 : 20);
	int rc = run(fd);
	close(fd);
	OPENSSL_cleanse(clients, sizeof(clients));
	return rc;
usage:
	fprintf(stderr, "usage: wavetail-sta-sim -i <monitor> -p <psk|-> "
		"(-b <bssid> -s <ssid> | -P <bssid,ssid,count> ...) "
		"[-n clients] [-r start-ms] [-B 2g|5g] [-M mac-base] [-E] [-S ipv4-base] "
		"[-k psk2|wpa2 (CCMP) or psk3|wpa3 (GCMP)] [-m sha1|cmac] "
		"[-R 24|36|48|54] [-D ht20|ht40|vht20|vht40|vht80|he20|he40|he80] [-d]\n"
		"PSK only; no SAE, Enterprise EAP or PMF.\n");
	return ch == 'h' ? 0 : 1;
}

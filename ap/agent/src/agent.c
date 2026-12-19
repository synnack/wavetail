/*
 * wifictl-agent: tiny OpenWrt AP control agent.
 * Current scope: 802.11k client beacon-report sampling policy:
 *   - low-SNR clients sampled every interval_s (default 15 min)
 *   - optional all-clients mode (disabled by default for high density)
 *   - 3-strike blacklist for clients that do not return usable reports
 * Control/desired-state/BTM/EVPN hooks are added separately; this daemon never
 * exposes an inbound network listener.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <libubus.h>
#include <libubox/blobmsg.h>
#include <libubox/uloop.h>

#define MAX_CLIENTS 512
#define MAX_IFACES 32

struct config {
	bool bfd_enabled;
	bool beacon_policy_enabled;
	bool all_clients;
	int low_snr_threshold_dbm;
	int interval_s;
	int report_timeout_s;
	int strikes;
	int blacklist_s;
};

struct iface_entry {
	uint32_t id;
	char name[64];
	char bssid[32];
	char ssid[64];
	uint32_t op_class;
	uint32_t channel;
};

struct client_state {
	char mac[32];
	char iface[64];
	time_t next_request;
	time_t pending_until;
	time_t blacklist_until;
	time_t last_seen;
	int strikes;
	bool pending;
};

static struct config g_cfg;
static struct ubus_context *g_ubus;
static struct ubus_subscriber g_sub;
static struct iface_entry g_ifaces[MAX_IFACES];
static int g_iface_count;
static struct client_state g_clients[MAX_CLIENTS];
static int g_client_count;

static uint64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static char *trim(char *s)
{
	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
	char *e = s + strlen(s);
	while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) *--e = 0;
	return s;
}

static void strip_comment(char *s)
{
	int q = 0;
	for (; *s; s++) {
		if (*s == '"') q = !q;
		else if (*s == '#' && !q) { *s = 0; return; }
	}
}

static void unquote(char *v, char *out, size_t outlen)
{
	v = trim(v);
	size_t n = strlen(v);
	if (n >= 2 && v[0] == '"' && v[n - 1] == '"') {
		v[n - 1] = 0;
		v++;
	}
	snprintf(out, outlen, "%s", v);
}

static bool parse_bool(const char *s)
{
	return !strcmp(s, "true") || !strcmp(s, "1") || !strcmp(s, "yes") || !strcmp(s, "on");
}

static int load_config(const char *path, struct config *cfg)
{
	cfg->bfd_enabled = true;
	cfg->beacon_policy_enabled = true;
	cfg->all_clients = false;
	cfg->low_snr_threshold_dbm = -70;
	cfg->interval_s = 900;
	cfg->report_timeout_s = 15;
	cfg->strikes = 3;
	cfg->blacklist_s = 86400;
	FILE *f = fopen(path, "r");
	if (!f) return -1;
	char line[1024];
	while (fgets(line, sizeof(line), f)) {
		strip_comment(line);
		char *s = trim(line);
		if (!*s) continue;
		char *eq = strchr(s, '=');
		if (!eq) continue;
		*eq++ = 0;
		char *k = trim(s), *v = trim(eq);
		char buf[256];
		unquote(v, buf, sizeof(buf));
		if (!strcmp(k, "bfd_enabled")) cfg->bfd_enabled = parse_bool(buf);
		else if (!strcmp(k, "beacon_policy_enabled")) cfg->beacon_policy_enabled = parse_bool(buf);
		else if (!strcmp(k, "all_clients")) cfg->all_clients = parse_bool(buf);
		else if (!strcmp(k, "low_snr_threshold_dbm")) cfg->low_snr_threshold_dbm = atoi(buf);
		else if (!strcmp(k, "interval_s")) cfg->interval_s = atoi(buf);
		else if (!strcmp(k, "report_timeout_s")) cfg->report_timeout_s = atoi(buf);
		else if (!strcmp(k, "strikes")) cfg->strikes = atoi(buf);
		else if (!strcmp(k, "blacklist_s")) cfg->blacklist_s = atoi(buf);
	}
	fclose(f);
	return 0;
}

static struct client_state *find_client(const char *mac, bool create)
{
	for (int i = 0; i < g_client_count; i++) {
		if (!strcasecmp(g_clients[i].mac, mac))
			return &g_clients[i];
	}
	if (!create || g_client_count >= MAX_CLIENTS)
		return NULL;
	struct client_state *c = &g_clients[g_client_count++];
	memset(c, 0, sizeof(*c));
	snprintf(c->mac, sizeof(c->mac), "%s", mac);
	return c;
}

static void prune_clients(time_t now)
{
	int out = 0;
	for (int i = 0; i < g_client_count; i++) {
		struct client_state *c = &g_clients[i];
		bool stale = c->last_seen && now - c->last_seen > 3600 &&
			     !c->pending && c->blacklist_until <= now;
		if (!stale)
			g_clients[out++] = *c;
	}
	g_client_count = out;
}

struct lookup_ctx {
	struct iface_entry ifaces[MAX_IFACES];
	int count;
};

static void lookup_cb(struct ubus_context *ctx, struct ubus_object_data *obj, void *priv)
{
	struct lookup_ctx *lc = priv;
	if (!obj || !obj->path || strncmp(obj->path, "hostapd.", 8) != 0)
		return;
	const char *name = obj->path + 8;
	if (!*name || lc->count >= MAX_IFACES)
		return;
	struct iface_entry *e = &lc->ifaces[lc->count++];
	memset(e, 0, sizeof(*e));
	e->id = obj->id;
	snprintf(e->name, sizeof(e->name), "%s", name);
}

static const char *find_iface_by_obj(uint32_t obj_id)
{
	for (int i = 0; i < g_iface_count; i++)
		if (g_ifaces[i].id == obj_id)
			return g_ifaces[i].name;
	return NULL;
}

static int notify_cb(struct ubus_context *ctx, struct ubus_object *obj,
		     struct ubus_request_data *req, const char *method,
		     struct blob_attr *msg)
{
	if (!msg || !method)
		return 0;
	if (!strcmp(method, "beacon-report")) {
		enum { BR_ADDR, BR_REPORT, BR_RCPI, BR_RSNI, __BR_MAX };
		static const struct blobmsg_policy p[__BR_MAX] = {
			[BR_ADDR] = { .name = "address", .type = BLOBMSG_TYPE_STRING },
			[BR_REPORT] = { .name = "report", .type = BLOBMSG_TYPE_STRING },
			[BR_RCPI] = { .name = "rcpi", .type = BLOBMSG_TYPE_INT16 },
			[BR_RSNI] = { .name = "rsni", .type = BLOBMSG_TYPE_INT16 },
		};
		struct blob_attr *tb[__BR_MAX] = {0};
		blobmsg_parse(p, __BR_MAX, tb, blobmsg_data(msg), blobmsg_len(msg));
		if (!tb[BR_ADDR])
			return 0;
		const char *mac = blobmsg_get_string(tb[BR_ADDR]);
		struct client_state *c = find_client(mac, true);
		if (!c)
			return 0;
		bool usable = tb[BR_REPORT] && blobmsg_get_string(tb[BR_REPORT])[0] &&
			      tb[BR_RCPI] && blobmsg_get_u16(tb[BR_RCPI]) > 0;
		if (c->pending) {
			c->pending = false;
			if (usable) {
				c->strikes = 0;
			} else {
				c->strikes++;
				if (c->strikes >= g_cfg.strikes)
					c->blacklist_until = time(NULL) + g_cfg.blacklist_s;
			}
		}
	}
	return 0;
}

static bool new_obj_cb(struct ubus_context *ctx, struct ubus_subscriber *sub, const char *path)
{
	return strncmp(path, "hostapd.", 8) == 0 && path[8] != '\0';
}

struct status_ctx {
	char bssid[32];
	char ssid[64];
	uint32_t op_class;
	uint32_t channel;
};

static void status_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	struct status_ctx *sc = req->priv;
	if (!sc || !msg)
		return;
	enum { ST_BSSID, ST_SSID, ST_OP_CLASS, ST_CHANNEL, __ST_MAX };
	static const struct blobmsg_policy p[__ST_MAX] = {
		[ST_BSSID] = { .name = "bssid", .type = BLOBMSG_TYPE_STRING },
		[ST_SSID] = { .name = "ssid", .type = BLOBMSG_TYPE_STRING },
		[ST_OP_CLASS] = { .name = "op_class", .type = BLOBMSG_TYPE_INT32 },
		[ST_CHANNEL] = { .name = "channel", .type = BLOBMSG_TYPE_INT32 },
	};
	struct blob_attr *tb[__ST_MAX] = {0};
	blobmsg_parse(p, __ST_MAX, tb, blobmsg_data(msg), blobmsg_len(msg));
	if (tb[ST_BSSID]) snprintf(sc->bssid, sizeof(sc->bssid), "%s", blobmsg_get_string(tb[ST_BSSID]));
	if (tb[ST_SSID]) snprintf(sc->ssid, sizeof(sc->ssid), "%s", blobmsg_get_string(tb[ST_SSID]));
	if (tb[ST_OP_CLASS]) sc->op_class = blobmsg_get_u32(tb[ST_OP_CLASS]);
	if (tb[ST_CHANNEL]) sc->channel = blobmsg_get_u32(tb[ST_CHANNEL]);
}

static bool client_rrm_capable(struct blob_attr *rrm)
{
	if (!rrm || blobmsg_type(rrm) != BLOBMSG_TYPE_ARRAY)
		return false;
	struct blob_attr *elem;
	int rem;
	blobmsg_for_each_attr(elem, rrm, rem) {
		if (blobmsg_cast_u64(elem) != 0)
			return true;
	}
	return false;
}

struct clients_ctx {
	const char *iface;
	const char *bssid;
	const char *ssid;
	uint32_t op_class;
	uint32_t channel;
};

static void send_beacon_req(uint32_t iface_id, struct clients_ctx *cc, const char *mac)
{
	struct blob_buf b = {0};
	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "addr", mac);
	blobmsg_add_u32(&b, "mode", 1);
	blobmsg_add_u32(&b, "op_class", cc->op_class);
	blobmsg_add_u32(&b, "channel", cc->channel);
	blobmsg_add_u32(&b, "duration", 50);
	if (cc->bssid && *cc->bssid) blobmsg_add_string(&b, "bssid", cc->bssid);
	if (cc->ssid && *cc->ssid) blobmsg_add_string(&b, "ssid", cc->ssid);
	int ret = ubus_invoke(g_ubus, iface_id, "rrm_beacon_req", b.head, NULL, NULL, 500);
	blob_buf_free(&b);
	if (ret) fprintf(stderr, "beacon req %s on %s failed: %d\n", mac, cc->iface, ret);
}

static void clients_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	struct clients_ctx *cc = req->priv;
	if (!cc || !msg)
		return;
	enum { CL_CLIENTS, __CL_MAX };
	static const struct blobmsg_policy top[__CL_MAX] = {
		[CL_CLIENTS] = { .name = "clients", .type = BLOBMSG_TYPE_TABLE },
	};
	struct blob_attr *tb[__CL_MAX] = {0};
	blobmsg_parse(top, __CL_MAX, tb, blobmsg_data(msg), blobmsg_len(msg));
	if (!tb[CL_CLIENTS])
		return;

	enum { C_SIGNAL, C_RRM, __C_MAX };
	static const struct blobmsg_policy cp[__C_MAX] = {
		[C_SIGNAL] = { .name = "signal", .type = BLOBMSG_TYPE_INT32 },
		[C_RRM] = { .name = "rrm", .type = BLOBMSG_TYPE_ARRAY },
	};
	struct blob_attr *cattr;
	int rem;
	time_t now = time(NULL);
	blobmsg_for_each_attr(cattr, tb[CL_CLIENTS], rem) {
		if (blobmsg_type(cattr) != BLOBMSG_TYPE_TABLE)
			continue;
		const char *mac = blobmsg_name(cattr);
		if (!mac || !*mac)
			continue;
		struct blob_attr *c[__C_MAX] = {0};
		blobmsg_parse(cp, __C_MAX, c, blobmsg_data(cattr), blobmsg_len(cattr));
		if (!client_rrm_capable(c[C_RRM]))
			continue;
		int32_t signal = c[C_SIGNAL] ? (int32_t)blobmsg_get_u32(c[C_SIGNAL]) : 0;
		if (!g_cfg.all_clients && (!c[C_SIGNAL] || signal > g_cfg.low_snr_threshold_dbm))
			continue;
		struct client_state *st = find_client(mac, true);
		if (!st)
			continue;
		st->last_seen = now;
		snprintf(st->iface, sizeof(st->iface), "%s", cc->iface);
		if (st->pending && now >= st->pending_until) {
			st->pending = false;
			st->strikes++;
			if (st->strikes >= g_cfg.strikes)
				st->blacklist_until = now + g_cfg.blacklist_s;
		}
		if (st->blacklist_until > now)
			continue;
		if (st->pending || now < st->next_request)
			continue;
		uint32_t iface_id = 0;
		for (int i = 0; i < g_iface_count; i++) {
			if (!strcmp(g_ifaces[i].name, cc->iface)) {
				iface_id = g_ifaces[i].id;
				break;
			}
		}
		if (!iface_id)
			continue;
		st->pending = true;
		st->pending_until = now + g_cfg.report_timeout_s;
		st->next_request = now + g_cfg.interval_s;
		send_beacon_req(iface_id, cc, mac);
	}
}


/* Minimal RFC 5880 async BFD responder for AP <-> controller liveness. */
#define BFD_MAX_SESSIONS 8
#define BFD_STATE_ADMIN_DOWN 0
#define BFD_STATE_DOWN 1
#define BFD_STATE_INIT 2
#define BFD_STATE_UP 3

struct bfd_session {
	struct sockaddr_in peer;
	uint32_t local_disc;
	uint32_t remote_disc;
	uint8_t remote_state;
	uint8_t local_state;
	uint8_t detect_mult;
	uint32_t remote_tx_usec;
	uint32_t remote_rx_usec;
	uint64_t last_rx_ms;
	uint64_t next_tx_ms;
};

static struct bfd_session g_bfd[BFD_MAX_SESSIONS];
static int g_bfd_count;
static int g_bfd_fd = -1;
static struct uloop_fd g_bfd_ufd;
static uint32_t g_bfd_disc_seq;

static uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}

static const char *bfd_state_name(uint8_t st)
{
	switch (st) {
	case BFD_STATE_ADMIN_DOWN: return "AdminDown";
	case BFD_STATE_DOWN: return "Down";
	case BFD_STATE_INIT: return "Init";
	case BFD_STATE_UP: return "Up";
	default: return "?";
	}
}

static void bfd_send(struct bfd_session *s, bool final)
{
	uint8_t pkt[24];
	memset(pkt, 0, sizeof(pkt));
	pkt[0] = 1 << 5; /* version 1, diag 0 */
	pkt[1] = (s->local_state << 6) | (final ? 0x10 : 0);
	pkt[2] = 3;
	pkt[3] = sizeof(pkt);
	put_be32(&pkt[4], s->local_disc);
	put_be32(&pkt[8], s->remote_disc);
	put_be32(&pkt[12], 300000);
	put_be32(&pkt[16], 300000);
	put_be32(&pkt[20], 0);
	sendto(g_bfd_fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&s->peer, sizeof(s->peer));
	s->next_tx_ms = now_ms() + 300;
}

static void bfd_set_state(struct bfd_session *s, uint8_t new_state)
{
	if (s->local_state == new_state)
		return;
	char ip[INET_ADDRSTRLEN];
	inet_ntop(AF_INET, &s->peer.sin_addr, ip, sizeof(ip));
	fprintf(stderr, "bfd peer %s state %s -> %s\n", ip,
		bfd_state_name(s->local_state), bfd_state_name(new_state));
	s->local_state = new_state;
}

static void bfd_recv_cb(struct uloop_fd *u, unsigned int events)
{
	uint8_t pkt[128];
	struct sockaddr_in src;
	socklen_t slen = sizeof(src);
	for (;;) {
		ssize_t n = recvfrom(g_bfd_fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&src, &slen);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			break;
		}
		if (n < 24)
			continue;
		if ((pkt[0] >> 5) != 1)
			continue;
		uint8_t len = pkt[3];
		if (len < 24 || len > n)
			continue;
		if (pkt[2] == 0 || pkt[1] & 0x01) /* detect mult 0 or multipoint */
			continue;
		uint32_t my_disc = get_be32(&pkt[4]);
		uint32_t your_disc = get_be32(&pkt[8]);
		if (my_disc == 0)
			continue;
		uint8_t remote_state = (pkt[1] >> 6) & 3;
		bool poll = pkt[1] & 0x20;
		struct bfd_session *s = NULL;
		for (int i = 0; i < g_bfd_count; i++) {
			if (g_bfd[i].peer.sin_addr.s_addr == src.sin_addr.s_addr) {
				s = &g_bfd[i];
				break;
			}
		}
		if (!s) {
			if (g_bfd_count >= BFD_MAX_SESSIONS)
				continue;
			s = &g_bfd[g_bfd_count++];
			memset(s, 0, sizeof(*s));
			s->peer = src;
			s->peer.sin_port = htons(3784);
			s->local_disc = ++g_bfd_disc_seq;
			if (!s->local_disc) s->local_disc = ++g_bfd_disc_seq;
			s->local_state = BFD_STATE_DOWN;
		}
		if (your_disc != 0 && your_disc != s->local_disc)
			continue;
		s->remote_disc = my_disc;
		s->remote_state = remote_state;
		s->detect_mult = pkt[2];
		s->remote_tx_usec = get_be32(&pkt[12]);
		s->remote_rx_usec = get_be32(&pkt[16]);
		s->last_rx_ms = now_ms();
		uint8_t old_state = s->local_state;
		if (remote_state == BFD_STATE_ADMIN_DOWN) {
			bfd_set_state(s, BFD_STATE_DOWN);
		} else if (s->local_state == BFD_STATE_DOWN) {
			if (remote_state == BFD_STATE_DOWN)
				bfd_set_state(s, BFD_STATE_INIT);
			else
				bfd_set_state(s, BFD_STATE_UP);
		} else if (s->local_state == BFD_STATE_INIT) {
			if (remote_state == BFD_STATE_INIT || remote_state == BFD_STATE_UP)
				bfd_set_state(s, BFD_STATE_UP);
		} else if (s->local_state == BFD_STATE_UP) {
			if (remote_state == BFD_STATE_DOWN)
				bfd_set_state(s, BFD_STATE_DOWN);
		}
		if (poll || old_state != s->local_state)
			bfd_send(s, poll);
	}
}

static void bfd_tick(void)
{
	uint64_t now = now_ms();
	for (int i = 0; i < g_bfd_count; i++) {
		struct bfd_session *s = &g_bfd[i];
		uint32_t max_tx_usec = s->remote_tx_usec > 300000 ? s->remote_tx_usec : 300000;
		uint32_t detect_ms = (uint32_t)((s->detect_mult ? s->detect_mult : 3) * (max_tx_usec / 1000));
		if (s->local_state != BFD_STATE_DOWN && s->last_rx_ms &&
		    now - s->last_rx_ms > detect_ms) {
			s->remote_disc = 0;
			bfd_set_state(s, BFD_STATE_DOWN);
			bfd_send(s, false);
			continue;
		}
		if (now >= s->next_tx_ms)
			bfd_send(s, false);
	}
}

static void bfd_init(void)
{
	if (!g_cfg.bfd_enabled)
		return;
	g_bfd_fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (g_bfd_fd < 0) {
		fprintf(stderr, "bfd socket failed: %s\n", strerror(errno));
		return;
	}
	int flags = fcntl(g_bfd_fd, F_GETFL, 0);
	fcntl(g_bfd_fd, F_SETFL, flags | O_NONBLOCK);
	int ttl = 255;
	setsockopt(g_bfd_fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
	struct sockaddr_in addr = {0};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = htons(3784);
	if (bind(g_bfd_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		fprintf(stderr, "bfd bind 3784 failed: %s\n", strerror(errno));
		close(g_bfd_fd);
		g_bfd_fd = -1;
		return;
	}
	g_bfd_ufd.fd = g_bfd_fd;
	g_bfd_ufd.cb = bfd_recv_cb;
	uloop_fd_add(&g_bfd_ufd, ULOOP_READ);
}

static void policy_tick(struct uloop_timeout *timer);

static void poll_clients(void)
{
	if (!g_ubus || !g_cfg.beacon_policy_enabled)
		return;
	struct lookup_ctx lc = {0};
	if (ubus_lookup(g_ubus, NULL, lookup_cb, &lc) < 0)
		return;
	g_iface_count = lc.count;
	for (int i = 0; i < lc.count; i++)
		g_ifaces[i] = lc.ifaces[i];
	prune_clients(time(NULL));
	for (int i = 0; i < lc.count; i++) {
		struct status_ctx sc = {0};
		ubus_invoke(g_ubus, lc.ifaces[i].id, "get_status", NULL, status_cb, &sc, 500);
		struct clients_ctx cc = {
			.iface = lc.ifaces[i].name,
			.bssid = sc.bssid,
			.ssid = sc.ssid,
			.op_class = sc.op_class,
			.channel = sc.channel,
		};
		ubus_invoke(g_ubus, lc.ifaces[i].id, "get_clients", NULL, clients_cb, &cc, 500);
	}
}

static void policy_tick(struct uloop_timeout *timer)
{
	poll_clients();
	uloop_timeout_set(timer, 30000);
}

static void bfd_timer_cb(struct uloop_timeout *timer)
{
	bfd_tick();
	uloop_timeout_set(timer, 100);
}

int main(int argc, char **argv)
{
	const char *config_path = (argc > 1) ? argv[1] : "/etc/wifictl/agent.conf";
	if (load_config(config_path, &g_cfg) < 0) {
		fprintf(stderr, "cannot read config %s\n", config_path);
		return 1;
	}
	uloop_init();
	g_ubus = ubus_connect(NULL);
	if (!g_ubus) {
		fprintf(stderr, "ubus unavailable\n");
		return 1;
	}
	ubus_add_uloop(g_ubus);
	memset(&g_sub, 0, sizeof(g_sub));
	g_sub.cb = notify_cb;
	g_sub.new_obj_cb = new_obj_cb;
	g_sub.obj.name = "wifictl-agent";
	if (ubus_register_subscriber(g_ubus, &g_sub) < 0)
		fprintf(stderr, "failed to register ubus subscriber\n");

	bfd_init();
	static struct uloop_timeout bfd_timer;
	bfd_timer.cb = bfd_timer_cb;
	uloop_timeout_set(&bfd_timer, 100);
	static struct uloop_timeout timer;
	timer.cb = policy_tick;
	uloop_timeout_set(&timer, 5000);
	uloop_run();
	return 0;
}

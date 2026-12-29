/*
 * End-to-end harness for the C agent bus client.
 *
 * Drives the real ap/agent/src/agent_bus.c over mTLS to a controller bus
 * server. Two modes:
 *
 *   agent_bus_e2e <port> <cert> <key> <ca> <path> <json-body> <timeout-ms>
 *       Send one request, print STATUS/BODY lines, exit 0 on 2xx.
 *
 *   agent_bus_e2e --storm <port> <cert> <key> <ca> <clients> <rounds> <timeout-ms>
 *       Drive N keyed association + EAP conversations over one multiplexed
 *       connection (assoc report, identity, (rounds-1) MD5-style responses),
 *       print DONE lines, exit 0 when all clients completed.
 *
 *   agent_bus_e2e --stdio <port> <cert> <key> <ca> <timeout-ms>
 *       Interactive EAP relay over the real bus client: each stdin line is an
 *       EAP packet hex string; send it as an 802.11 EAPoL frame via
 *       /v1/agent/eap and print "FRAME <hex>" for each returned raw frame,
 *       followed by "END".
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
#include <libubox/uloop.h>
#include <json-c/json.h>
#include "agent_bus.h"
#include "agent_bus.pb.h"
#include <pb_decode.h>
#include "lb_proxy_pkt.h"

static int g_rc = 4;
static uint64_t g_start_ms;
static uint64_t g_timeout_ms;
static struct uloop_timeout g_timeout;

static uint64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void timeout_cb(struct uloop_timeout *t)
{
	(void)t;
	fprintf(stderr, "agent_bus_e2e timeout\n");
	uloop_end();
}

static void single_cb(void *ctx, bool ok, const char *status,
		      const char *body, size_t len)
{
	(void)ctx;
	printf("STATUS %s\n", status ? status : "");
	printf("BODY %.*s\n", (int)len, body ? body : "");
	fflush(stdout);
	g_rc = ok ? 0 : 1;
	uloop_end();
}

/* ---- storm mode ---- */
static int g_clients, g_rounds, g_completed;
static int g_storm_tag;
static int g_failed;
static const unsigned char bssid[6] = {0x02, 0xaa, 0xbb, 0x00, 0x00, 0x10};
static const char *storm_ifaces[3] = {"w2v5", "w5v5", "w6v5"};
static const unsigned char storm_bssids[3][6] = {
	{0x02, 0xaa, 0xbb, 0x00, 0x00, 0x10},
	{0x02, 0xaa, 0xbb, 0x00, 0x00, 0x11},
	{0x02, 0xaa, 0xbb, 0x00, 0x00, 0x12},
};

struct storm_ctx {
	int idx;
	int round;
};

static void storm_send(int idx, int round);

static void storm_cb(void *vctx, bool ok, const char *status,
		     const char *body, size_t len)
{
	struct storm_ctx *ctx = vctx;
	if (!ctx)
		return;
	(void)len;
	if (!ok || !body) {
		fprintf(stderr, "storm client %d round %d failed: %s\n",
			ctx->idx, ctx->round, status ? status : "error");
		g_failed++;
		uloop_end();
		return;
	}
	json_object *root = json_tokener_parse(body);
	if (!root) {
		g_failed++;
		uloop_end();
		return;
	}
	if (ctx->round == 0) {
		json_object *okobj = NULL;
		bool okv = json_object_object_get_ex(root, "ok", &okobj) && okobj &&
			   json_object_get_boolean(okobj);
		json_object_put(root);
		if (!okv) {
			g_failed++;
			uloop_end();
			return;
		}
		int idx = ctx->idx;
		storm_send(idx, 1);
		return;
	}
	json_object *frames = NULL;
	bool valid = json_object_object_get_ex(root, "frames", &frames) &&
		     frames && json_object_get_type(frames) == json_type_array &&
		     json_object_array_length(frames) > 0;
	json_object_put(root);
	if (!valid) {
		fprintf(stderr, "storm client %d round %d: no frames in %s\n",
			ctx->idx, ctx->round, body);
		g_failed++;
		uloop_end();
		return;
	}
	if (ctx->round < g_rounds) {
		int next_round = ctx->round + 1;
		int idx = ctx->idx;
		storm_send(idx, next_round);
	} else {
		g_completed++;
		if (g_completed >= g_clients) {
			uint64_t elapsed = mono_ms() - g_start_ms;
			printf("DONE completed=%d elapsed_ms=%llu\n",
			       g_completed, (unsigned long long)elapsed);
			fflush(stdout);
			g_rc = 0;
			uloop_end();
		}
	}
}

static void storm_send(int idx, int round)
{
	const char *siface = storm_ifaces[idx % 3];
	const unsigned char *sbssid = storm_bssids[idx % 3];
	if (round == 0) {
		char body[300];
		int blen = snprintf(body, sizeof(body),
			"{\"mac\":\"02:02:bb:%02x:%02x:%02x\",\"vlan\":100,\"band\":\"2g\",\"iface\":\"%s\",\"authorized\":false,\"new_assoc\":true}",
			g_storm_tag & 0xff, (idx >> 8) & 0xff, idx & 0xff, siface);
		if (blen <= 0 || blen >= (int)sizeof(body)) {
			g_failed++;
			uloop_end();
			return;
		}
		struct storm_ctx *actx = calloc(1, sizeof(*actx));
		if (!actx) {
			g_failed++;
			uloop_end();
			return;
		}
		actx->idx = idx;
		actx->round = 0;
		if (!agent_bus_request("POST", "/v1/agent/client", body, (size_t)blen,
				       storm_cb, actx)) {
			g_failed++;
			uloop_end();
		}
		return;
	}
	unsigned char mpdu[24 + 8 + 4 + 16];
	size_t n = 0;
	memset(mpdu, 0, sizeof(mpdu));
	mpdu[n++] = 0x08; /* data */
	mpdu[n++] = 0x01; /* ToDS */
	n += 2; /* duration */
	for (int i = 0; i < 6; i++) mpdu[n++] = sbssid[i]; /* addr1 = BSSID */
	mpdu[n++] = 0x02; mpdu[n++] = 0x02; mpdu[n++] = 0xbb;
	mpdu[n++] = (unsigned char)(g_storm_tag & 0xff);
	mpdu[n++] = (unsigned char)((idx >> 8) & 0xff);
	mpdu[n++] = (unsigned char)(idx & 0xff);
	for (int i = 0; i < 6; i++) mpdu[n++] = sbssid[i]; /* addr3 */
	n += 2; /* seq */
	static const unsigned char llc[8] = {0xaa,0xaa,0x03,0,0,0,0x88,0x8e};
	memcpy(mpdu + n, llc, 8); n += 8;
	mpdu[n++] = 2; /* EAPoL version */
	mpdu[n++] = 0; /* EAPoL type EAP */
	unsigned char eap[16];
	size_t elen;
	if (round == 1) {
		/* EAP-Response/Identity "walter" */
		unsigned char ident[] = {2, 1, 0, 11, 1, 'w','a','l','t','e','r'};
		memcpy(eap, ident, sizeof(ident));
		elen = sizeof(ident);
	} else {
		unsigned char md5[] = {2, (unsigned char)round, 0, 10, 4, 16, 1, 2, 3, 4};
		memcpy(eap, md5, sizeof(md5));
		elen = sizeof(md5);
	}
	mpdu[n++] = 0;
	mpdu[n++] = (unsigned char)elen;
	memcpy(mpdu + n, eap, elen); n += elen;

	char frame_hex[600];
	static const char hex[] = "0123456789abcdef";
	for (size_t i = 0; i < n; i++) {
		frame_hex[i * 2] = hex[(mpdu[i] >> 4) & 0xf];
		frame_hex[i * 2 + 1] = hex[mpdu[i] & 0xf];
	}
	frame_hex[n * 2] = 0;

	char body[1400];
	int blen = snprintf(body, sizeof(body),
		"{\"src\":\"02:02:bb:%02x:%02x:%02x\",\"dst\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"iface\":\"%s\",\"frame\":\"%s\"}",
		g_storm_tag & 0xff, (idx >> 8) & 0xff, idx & 0xff,
		sbssid[0], sbssid[1], sbssid[2], sbssid[3], sbssid[4], sbssid[5],
		siface, frame_hex);
	if (blen <= 0 || blen >= (int)sizeof(body)) {
		g_failed++;
		uloop_end();
		return;
	}
	struct storm_ctx *ctx = calloc(1, sizeof(*ctx));
	if (!ctx) {
		g_failed++;
		uloop_end();
		return;
	}
	ctx->idx = idx;
	ctx->round = round;
	if (!agent_bus_request("POST", "/v1/agent/eap", body, (size_t)blen,
			       storm_cb, ctx)) {
		/* agent_bus_request frees ctx on immediate failure */
		g_failed++;
		uloop_end();
	}
}

static struct uloop_timeout g_ready_timer;

static void ready_cb(struct uloop_timeout *t)
{
	(void)t;
	if (!agent_bus_ready()) {
		uloop_timeout_set(t, 1);
		return;
	}
	g_start_ms = mono_ms();
	for (int i = 0; i < g_clients; i++)
		storm_send(i, 0);
}

/* ---- stdio EAP relay mode ---- */
static struct uloop_fd g_stdin_fd;
static char g_stdin_buf[16384];
static size_t g_stdin_len;
static bool g_stdio_inflight;
static int g_stdio_tag = 1;
static bool g_stdio_eof;
static bool g_stdio_failed;

static void stdio_fail(const char *msg)
{
	fprintf(stderr, "stdio error: %s\n", msg);
	fprintf(stdout, "ERROR %s\n", msg);
	fflush(stdout);
	g_stdio_failed = true;
	g_rc = 1;
	uloop_end();
}

static void stdio_process_lines(void);

static void stdio_cb(void *ctx, bool ok, const char *status,
		     const char *body, size_t len)
{
	(void)ctx;
	g_stdio_inflight = false;
	if (!ok || !body) {
		stdio_fail(status ? status : "request failed");
		return;
	}
	json_object *root = json_tokener_parse(body);
	if (!root) {
		stdio_fail("bad response json");
		return;
	}
	json_object *frames = NULL;
	if (!json_object_object_get_ex(root, "frames", &frames) || !frames ||
	    json_object_get_type(frames) != json_type_array) {
		json_object_put(root);
		stdio_fail("missing frames");
		return;
	}
	size_t nframes = json_object_array_length(frames);
	for (size_t i = 0; i < nframes; i++) {
		json_object *e = json_object_array_get_idx(frames, i);
		const char *hex = e ? json_object_get_string(e) : NULL;
		if (!hex) {
			json_object_put(root);
			stdio_fail("bad frame entry");
			return;
		}
		printf("FRAME %s\n", hex);
	}
	json_object_put(root);
	printf("END\n");
	fflush(stdout);
	if (g_stdio_eof)
		uloop_end();
	else
		stdio_process_lines();
	(void)len;
}

static void stdio_send_eap(const char *hex)
{
	size_t hlen = strlen(hex);
	if (hlen == 0 || (hlen & 1) || hlen > 65536) {
		stdio_fail("bad eap hex length");
		return;
	}
	size_t elen = hlen / 2;
	unsigned char *eap = malloc(elen);
	if (!eap) {
		stdio_fail("oom");
		return;
	}
	for (size_t i = 0; i < elen; i++) {
		char hi = hex[i * 2], lo = hex[i * 2 + 1];
		int a = (hi >= '0' && hi <= '9') ? hi - '0' :
			(hi >= 'a' && hi <= 'f') ? hi - 'a' + 10 :
			(hi >= 'A' && hi <= 'F') ? hi - 'A' + 10 : -1;
		int b = (lo >= '0' && lo <= '9') ? lo - '0' :
			(lo >= 'a' && lo <= 'f') ? lo - 'a' + 10 :
			(lo >= 'A' && lo <= 'F') ? lo - 'A' + 10 : -1;
		if (a < 0 || b < 0) {
			free(eap);
			stdio_fail("bad eap hex digit");
			return;
		}
		eap[i] = (unsigned char)((a << 4) | b);
	}
	unsigned char client[6] = {0x02, 0xaa, 0xbb, 0x00, 0x00, (unsigned char)(g_stdio_tag & 0xff)};
	static const unsigned char llc[8] = {0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e};
	size_t mlen = 24 + 8 + 4 + elen;
	unsigned char *mpdu = malloc(mlen);
	if (!mpdu) {
		free(eap);
		stdio_fail("oom");
		return;
	}
	size_t n = 0;
	memset(mpdu, 0, 24);
	mpdu[n++] = 0x08;
	mpdu[n++] = 0x01;
	n += 2;
	for (int i = 0; i < 6; i++) mpdu[n++] = bssid[i];
	for (int i = 0; i < 6; i++) mpdu[n++] = client[i];
	for (int i = 0; i < 6; i++) mpdu[n++] = bssid[i];
	n += 2;
	memcpy(mpdu + n, llc, 8);
	n += 8;
	mpdu[n++] = 2;
	mpdu[n++] = 0;
	mpdu[n++] = (unsigned char)((elen >> 8) & 0xff);
	mpdu[n++] = (unsigned char)(elen & 0xff);
	memcpy(mpdu + n, eap, elen);
	n += elen;
	free(eap);

	char *frame_hex = malloc(n * 2 + 1);
	if (!frame_hex) {
		free(mpdu);
		stdio_fail("oom");
		return;
	}
	static const char hx[] = "0123456789abcdef";
	for (size_t i = 0; i < n; i++) {
		frame_hex[i * 2] = hx[(mpdu[i] >> 4) & 0xf];
		frame_hex[i * 2 + 1] = hx[mpdu[i] & 0xf];
	}
	frame_hex[n * 2] = 0;
	free(mpdu);
	size_t blen = n * 2 + 256;
	char *body = malloc(blen);
	if (!body) {
		free(frame_hex);
		stdio_fail("oom");
		return;
	}
	int len = snprintf(body, blen,
		"{\"src\":\"02:aa:bb:00:00:%02x\",\"dst\":\"02:aa:bb:00:00:10\",\"iface\":\"w2v5\",\"frame\":\"%s\"}",
		g_stdio_tag & 0xff, frame_hex);
	free(frame_hex);
	if (len <= 0 || (size_t)len >= blen) {
		free(body);
		stdio_fail("body overflow");
		return;
	}
	g_stdio_inflight = true;
	if (!agent_bus_request("POST", "/v1/agent/eap", body, (size_t)len,
			       stdio_cb, NULL)) {
		g_stdio_inflight = false;
		free(body);
		stdio_fail("enqueue failed");
		return;
	}
	free(body);
}

static void stdio_process_lines(void)
{
	while (!g_stdio_inflight && !g_stdio_failed) {
		char *nl = memchr(g_stdin_buf, '\n', g_stdin_len);
		if (!nl)
			break;
		size_t line_len = (size_t)(nl - g_stdin_buf);
		*nl = 0;
		char *line = g_stdin_buf;
		if (line_len && line[line_len - 1] == '\r') {
			line[line_len - 1] = 0;
			line_len--;
		}
		memmove(g_stdin_buf, nl + 1, g_stdin_len - line_len - 1);
		g_stdin_len -= line_len + 1;
		if (line_len == 0)
			continue;
		stdio_send_eap(line);
	}
}

static void stdio_stdin_cb(struct uloop_fd *u, unsigned int events)
{
	(void)u;
	(void)events;
	for (;;) {
		if (g_stdin_len >= sizeof(g_stdin_buf) - 1) {
			stdio_fail("stdin line too long");
			return;
		}
		ssize_t n = read(0, g_stdin_buf + g_stdin_len,
				 sizeof(g_stdin_buf) - 1 - g_stdin_len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			stdio_fail("stdin read failed");
			return;
		}
		if (n == 0) {
			g_stdio_eof = true;
			uloop_fd_delete(&g_stdin_fd);
			break;
		}
		g_stdin_len += (size_t)n;
	}
	g_stdin_buf[g_stdin_len] = 0;
	stdio_process_lines();
	if (g_stdio_eof && !g_stdio_inflight && g_stdin_len == 0 && !g_stdio_failed) {
		g_rc = 0;
		uloop_end();
	}
}

static void stdio_ready_cb(struct uloop_timeout *t)
{
	(void)t;
	if (!agent_bus_ready()) {
		uloop_timeout_set(t, 1);
		return;
	}
	g_stdin_fd.fd = 0;
	g_stdin_fd.cb = stdio_stdin_cb;
	uloop_fd_add(&g_stdin_fd, ULOOP_READ);
}

/* ---- dual-controller push/reconnect mode ---- */
static bool g_dual_wait;
static bool g_dual_ready_printed;
static struct uloop_timeout g_dual_ready_timer;

static bool dual_push_cb(const char *path, uint32_t body_format, const char *body, size_t len)
{
	if (body_format == 1 && path && body) {
		pb_istream_t stream = pb_istream_from_buffer((const pb_byte_t *)body, len);
		if (!strcmp(path, "/v1/agent/authorize")) {
			wavetail_AuthorizePush msg = wavetail_AuthorizePush_init_zero;
			if (pb_decode(&stream, wavetail_AuthorizePush_fields, &msg)) {
				printf("PUSH %s {\"authorize\":[", path);
				for (pb_size_t i = 0; i < msg.authorize_count; i++)
					printf("%s{\"mac\":\"%s\",\"method\":\"%s\"}",
					       i ? "," : "", msg.authorize[i].mac,
					       msg.authorize[i].method);
				printf("]}\n");
				fflush(stdout);
				return true;
			}
		} else if (!strcmp(path, "/v1/agent/blacklist")) {
			wavetail_BlacklistPush msg = wavetail_BlacklistPush_init_zero;
			if (pb_decode(&stream, wavetail_BlacklistPush_fields, &msg)) {
				printf("PUSH %s {\"mac\":\"%s\",\"banned\":%s}\n",
				       path, msg.mac, msg.banned ? "true" : "false");
				fflush(stdout);
				return true;
			}
		} else if (!strcmp(path, "/v1/agent/client_action")) {
			wavetail_ClientActionPush msg = wavetail_ClientActionPush_init_zero;
			if (pb_decode(&stream, wavetail_ClientActionPush_fields, &msg)) {
				printf("PUSH %s {\"mac\":\"%s\",\"action\":\"%s\",\"seq\":%llu}\n",
				       path, msg.mac, msg.action, (unsigned long long)msg.seq);
				fflush(stdout);
				return true;
			}
		}
	}
	printf("PUSH %s %.*s\n", path ? path : "", (int)len, body ? body : "");
	fflush(stdout);
	return true;
}

static void dual_ready_cb(struct uloop_timeout *t)
{
	if (!agent_bus_ready_to(0) || !agent_bus_ready_to(1)) {
		uloop_timeout_set(t, 1);
		return;
	}
	g_dual_ready_printed = true;
	printf("READY\n");
	fflush(stdout);
}

static void push_wait_ready_cb(struct uloop_timeout *t)
{
	if (!agent_bus_ready_to(0)) {
		uloop_timeout_set(t, 1);
		return;
	}
	g_dual_ready_printed = true;
	printf("READY\n");
	fflush(stdout);
}

/* ---- local-breakout mDNS policy from desired state ---- */
static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xff);
}

static size_t build_mdns_frame(uint8_t *b, const uint8_t src_mac[6], int response)
{
	memset(b, 0, 512);
	b[0] = 0x01; b[1] = 0x00; b[2] = 0x5e; b[3] = 0; b[4] = 0; b[5] = 0xfb;
	memcpy(b + 6, src_mac, 6);
	b[12] = 0x08; b[13] = 0x00;
	uint8_t *ip = b + 14;
	ip[0] = 0x45; ip[8] = 64; ip[9] = 17;
	uint8_t *udp = ip + 20;
	put16(udp, 5353); put16(udp + 2, 5353);
	uint8_t *dns = udp + 8;
	dns[2] = response ? 0x84 : 0x00; dns[3] = 0;
	dns[4] = 0; dns[5] = 1;
	dns[6] = 0; dns[7] = response ? 1 : 0;
	size_t off = 12;
	const char *parts[3] = {"_ipp", "_tcp", "local"};
	for (int i = 0; i < 3; i++) {
		size_t l = strlen(parts[i]);
		dns[off++] = (uint8_t)l;
		memcpy(dns + off, parts[i], l); off += l;
	}
	dns[off++] = 0;
	dns[off++] = 0; dns[off++] = 12; dns[off++] = 0; dns[off++] = 1;
	if (response) {
		dns[off++] = 0xc0; dns[off++] = 12;
		dns[off++] = 0; dns[off++] = 12; dns[off++] = 0; dns[off++] = 1;
		dns[off++] = 0; dns[off++] = 0; dns[off++] = 0; dns[off++] = 120;
		size_t rdlen_at = off; off += 2;
		size_t rstart = off;
		const char *inst = "Kyocera";
		dns[off++] = (uint8_t)strlen(inst);
		memcpy(dns + off, inst, strlen(inst)); off += strlen(inst);
		dns[off++] = 0xc0; dns[off++] = 12;
		put16(dns + rdlen_at, (uint16_t)(off - rstart));
	}
	size_t dlen = off;
	put16(udp + 4, (uint16_t)(8 + dlen));
	put16(ip + 2, (uint16_t)(20 + 8 + dlen));
	return 14 + 20 + 8 + dlen;
}

static bool safe_mdns_mac(const char *s)
{
	if (!s || strlen(s) != 17) return false;
	for (int i = 0; i < 17; i++) {
		if (i % 3 == 2) {
			if (s[i] != ':') return false;
		} else if (!((s[i] >= '0' && s[i] <= '9') ||
			     (s[i] >= 'a' && s[i] <= 'f') ||
			     (s[i] >= 'A' && s[i] <= 'F'))) return false;
	}
	return true;
}

static bool safe_mdns_service(const char *s)
{
	if (!s || s[0] != '_' || strlen(s) < 6 || strlen(s) > 31) return false;
	for (const char *p = s; *p; p++)
		if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'z') ||
		      (*p >= 'A' && *p <= 'Z') || *p == '_' || *p == '-' || *p == '.'))
			return false;
	return true;
}

static void mdns_policy_cb(void *ctx, bool ok, const char *status,
			   const char *body, size_t len)
{
	(void)ctx;
	(void)status;
	(void)len;
	if (!ok || !body) {
		g_rc = 1;
		uloop_end();
		return;
	}
	json_object *root = json_tokener_parse(body);
	if (!root) {
		g_rc = 1;
		uloop_end();
		return;
	}
	struct lb_mdns_policy pol;
	lb_mdns_policy_reset(&pol);
	json_object *active_obj = NULL, *arr = NULL;
	bool active = json_object_object_get_ex(root, "mdns_whitelist_active", &active_obj) &&
		      active_obj && json_object_get_boolean(active_obj);
	char line[512];
	snprintf(line, sizeof(line), "active %d", active ? 1 : 0);
	lb_mdns_policy_parse_line(&pol, line);
	if (json_object_object_get_ex(root, "mdns_devices", &arr) &&
	    json_object_get_type(arr) == json_type_array) {
		size_t n = json_object_array_length(arr);
		for (size_t i = 0; i < n && i < 64; i++) {
			json_object *d = json_object_array_get_idx(arr, i);
			if (!d || json_object_get_type(d) != json_type_object) continue;
			json_object *mo = NULL, *so = NULL;
			if (!json_object_object_get_ex(d, "mac", &mo) || !mo ||
			    json_object_get_type(mo) != json_type_string) continue;
			const char *mac = json_object_get_string(mo);
			if (!safe_mdns_mac(mac)) continue;
			if (!json_object_object_get_ex(d, "services", &so) || !so ||
			    json_object_get_type(so) != json_type_array) continue;
			snprintf(line, sizeof(line), "device %s", mac);
			size_t m = json_object_array_length(so);
			for (size_t j = 0; j < m && j < 32; j++) {
				json_object *s = json_object_array_get_idx(so, j);
				const char *svc = s ? json_object_get_string(s) : NULL;
				if (safe_mdns_service(svc)) {
					strncat(line, " ", sizeof(line) - strlen(line) - 1);
					strncat(line, svc, sizeof(line) - strlen(line) - 1);
				}
			}
			lb_mdns_policy_parse_line(&pol, line);
		}
	}
	json_object_put(root);
	uint8_t dev[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
	uint8_t client[6] = {0x02, 0xaa, 0xbb, 0x00, 0x00, 0x01};
	uint8_t frame[512];
	char svcs[16][32];
	int nsvc = 0;
	bool is_resp = false;
	size_t flen = build_mdns_frame(frame, dev, 1);
	bool ok_parse = lb_mdns_services(frame, flen, &is_resp, svcs, 16, &nsvc) &&
			is_resp && nsvc == 1 && !strcmp(svcs[0], "_ipp._tcp");
	bool allow_dev = ok_parse && lb_mdns_policy_allows(&pol, dev, svcs, nsvc, true);
	flen = build_mdns_frame(frame, client, 0);
	nsvc = 0;
	bool ok_q = lb_mdns_services(frame, flen, &is_resp, svcs, 16, &nsvc) &&
		    !is_resp && nsvc == 1 && !strcmp(svcs[0], "_ipp._tcp");
	bool allow_query = ok_q && lb_mdns_policy_allows(&pol, client, svcs, nsvc, false);
	bool deny_unknown = lb_mdns_policy_allows(&pol, (uint8_t[6]){1,2,3,4,5,6},
						  (char[1][32]){{"_ipp._tcp"}}, 1, true);
	bool good = ok_parse && ok_q && allow_dev && allow_query && !deny_unknown;
	printf("MDNS_POLICY %s active=%d devices=%d allow_dev=%d allow_query=%d deny_unknown=%d\n",
	       good ? "OK" : "FAIL", active ? 1 : 0, pol.ndevices,
	       allow_dev ? 1 : 0, allow_query ? 1 : 0, deny_unknown ? 1 : 0);
	fflush(stdout);
	g_rc = good ? 0 : 1;
	uloop_end();
}

int main(int argc, char **argv)
{
	if (argc >= 2 && !strcmp(argv[1], "--mdns-policy")) {
		if (argc != 7) {
			fprintf(stderr,
				"usage: %s --mdns-policy port cert key ca timeout_ms\n",
				argv[0]);
			return 2;
		}
		int port = atoi(argv[2]);
		const char *cert = argv[3], *key = argv[4], *ca = argv[5];
		g_timeout_ms = strtoull(argv[6], NULL, 10);
		if (port <= 0 || !g_timeout_ms)
			return 2;
		uloop_init();
		g_timeout.cb = timeout_cb;
		uloop_timeout_set(&g_timeout, (int)g_timeout_ms);
		agent_bus_init(0, "127.0.0.1", port, cert, key, ca, "ap1");
		if (!agent_bus_request("GET", "/v1/agent/desired", "", 0,
				       mdns_policy_cb, NULL)) {
			fprintf(stderr, "enqueue failed\n");
			return 3;
		}
		uloop_run();
		uloop_done();
		return g_rc;
	}
	if (argc >= 2 && !strcmp(argv[1], "--request")) {
		if (argc != 10) {
			fprintf(stderr,
				"usage: %s --request method port cert key ca path body timeout_ms\n",
				argv[0]);
			return 2;
		}
		const char *method = argv[2];
		int port = atoi(argv[3]);
		const char *cert = argv[4], *key = argv[5], *ca = argv[6];
		const char *path = argv[7], *body = argv[8];
		g_timeout_ms = strtoull(argv[9], NULL, 10);
		if (port <= 0 || !g_timeout_ms)
			return 2;
		uloop_init();
		g_timeout.cb = timeout_cb;
		uloop_timeout_set(&g_timeout, (int)g_timeout_ms);
		agent_bus_init(0, "127.0.0.1", port, cert, key, ca, "ap1");
		if (!agent_bus_request(method, path, body, strlen(body), single_cb, NULL)) {
			fprintf(stderr, "enqueue failed\n");
			return 3;
		}
		uloop_run();
		uloop_done();
		return g_rc;
	}
	if (argc == 8 && !strcmp(argv[1], "--pb-binding")) {
		int port = atoi(argv[2]);
		const char *cert = argv[3], *key = argv[4], *ca = argv[5];
		const char *mac = argv[6], *ip = argv[7];
		if (port <= 0)
			return 2;
		uloop_init();
		g_timeout_ms = 5000;
		g_timeout.cb = timeout_cb;
		uloop_timeout_set(&g_timeout, (int)g_timeout_ms);
		agent_bus_init(0, "127.0.0.1", port, cert, key, ca, "ap1");
		wavetail_BindingReport msg = wavetail_BindingReport_init_zero;
		snprintf(msg.mac, sizeof(msg.mac), "%s", mac);
		snprintf(msg.ipv4, sizeof(msg.ipv4), "%s", ip);
		if (!agent_bus_request_pb("POST", "/v1/agent/binding", &msg,
					  wavetail_BindingReport_fields,
					  single_cb, NULL)) {
			fprintf(stderr, "pb enqueue failed\n");
			return 3;
		}
		uloop_run();
		uloop_done();
		return g_rc;
	}
	if (argc == 7 && !strcmp(argv[1], "--pool-wait")) {
		int port = atoi(argv[2]);
		const char *cert = argv[3], *key = argv[4], *ca = argv[5];
		g_timeout_ms = strtoull(argv[6], NULL, 10);
		if (port <= 0 || !g_timeout_ms)
			return 2;
		g_dual_wait = true;
		uloop_init();
		g_timeout.cb = timeout_cb;
		uloop_timeout_set(&g_timeout, (int)g_timeout_ms);
		agent_bus_init_pool(0, "127.0.0.1", port, cert, key, ca, "ap1");
		g_dual_ready_timer.cb = push_wait_ready_cb;
		uloop_timeout_set(&g_dual_ready_timer, 1);
		uloop_run();
		uloop_done();
		return g_dual_ready_printed ? 0 : g_rc;
	}
	if (argc >= 2 && !strcmp(argv[1], "--push-wait")) {
		if (argc != 7) {
			fprintf(stderr,
				"usage: %s --push-wait port cert key ca timeout_ms\n",
				argv[0]);
			return 2;
		}
		int port = atoi(argv[2]);
		const char *cert = argv[3], *key = argv[4], *ca = argv[5];
		g_timeout_ms = strtoull(argv[6], NULL, 10);
		if (port <= 0 || !g_timeout_ms)
			return 2;
		g_dual_wait = true;
		uloop_init();
		g_timeout.cb = timeout_cb;
		uloop_timeout_set(&g_timeout, (int)g_timeout_ms);
		agent_bus_set_push_handler(dual_push_cb);
		agent_bus_init(0, "127.0.0.1", port, cert, key, ca, "ap1");
		g_dual_ready_timer.cb = push_wait_ready_cb;
		uloop_timeout_set(&g_dual_ready_timer, 1);
		uloop_run();
		uloop_done();
		return g_dual_ready_printed ? 0 : g_rc;
	}
	if (argc >= 2 && !strcmp(argv[1], "--dual-wait")) {
		if (argc != 8) {
			fprintf(stderr,
				"usage: %s --dual-wait port0 port1 cert key ca timeout_ms\n",
				argv[0]);
			return 2;
		}
		int port0 = atoi(argv[2]);
		int port1 = atoi(argv[3]);
		const char *cert = argv[4], *key = argv[5], *ca = argv[6];
		g_timeout_ms = strtoull(argv[7], NULL, 10);
		if (port0 <= 0 || port1 <= 0 || !g_timeout_ms)
			return 2;
		g_dual_wait = true;
		uloop_init();
		g_timeout.cb = timeout_cb;
		uloop_timeout_set(&g_timeout, (int)g_timeout_ms);
		agent_bus_set_push_handler(dual_push_cb);
		agent_bus_init(0, "127.0.0.1", port0, cert, key, ca, "ap1");
		agent_bus_init(1, "127.0.0.1", port1, cert, key, ca, "ap1");
		g_dual_ready_timer.cb = dual_ready_cb;
		uloop_timeout_set(&g_dual_ready_timer, 1);
		uloop_run();
		uloop_done();
		if (g_dual_wait && g_dual_ready_printed)
			return 0;
		return g_rc;
	}
	if (argc >= 2 && !strcmp(argv[1], "--stdio")) {
		if (argc != 7 && argc != 8) {
			fprintf(stderr,
				"usage: %s --stdio port cert key ca timeout_ms [tag]\n",
				argv[0]);
			return 2;
		}
		int port = atoi(argv[2]);
		const char *cert = argv[3], *key = argv[4], *ca = argv[5];
		g_timeout_ms = strtoull(argv[6], NULL, 10);
		g_stdio_tag = argc == 8 ? atoi(argv[7]) : 1;
		if (port <= 0 || !g_timeout_ms)
			return 2;
		int fl = fcntl(0, F_GETFL, 0);
		if (fl >= 0)
			(void)fcntl(0, F_SETFL, fl | O_NONBLOCK);
		uloop_init();
		g_timeout.cb = timeout_cb;
		uloop_timeout_set(&g_timeout, (int)g_timeout_ms);
		agent_bus_init(0, "127.0.0.1", port, cert, key, ca, "ap1");
		g_ready_timer.cb = stdio_ready_cb;
		uloop_timeout_set(&g_ready_timer, 1);
		uloop_run();
		uloop_done();
		return g_stdio_failed ? 1 : g_rc;
	}
	if (argc >= 2 && !strcmp(argv[1], "--storm")) {
		if (argc != 9 && argc != 10) {
			fprintf(stderr,
				"usage: %s --storm port cert key ca clients rounds timeout_ms [tag]\n",
				argv[0]);
			return 2;
		}
		int port = atoi(argv[2]);
		const char *cert = argv[3], *key = argv[4], *ca = argv[5];
		g_clients = atoi(argv[6]);
		g_rounds = atoi(argv[7]);
		g_timeout_ms = strtoull(argv[8], NULL, 10);
		g_storm_tag = argc == 10 ? atoi(argv[9]) : 0;
		if (port <= 0 || g_clients <= 0 || g_rounds <= 0 || !g_timeout_ms)
			return 2;
		uloop_init();
		g_timeout.cb = timeout_cb;
		uloop_timeout_set(&g_timeout, (int)g_timeout_ms);
		agent_bus_init(0, "127.0.0.1", port, cert, key, ca, "ap1");
		g_ready_timer.cb = ready_cb;
		uloop_timeout_set(&g_ready_timer, 1);
		uloop_run();
		uloop_done();
		if (g_failed)
			return 1;
		return g_rc;
	}
	if (argc != 8) {
		fprintf(stderr,
			"usage: %s port cert key ca path json-body timeout_ms\n",
			argv[0]);
		return 2;
	}
	int port = atoi(argv[1]);
	const char *cert = argv[2], *key = argv[3], *ca = argv[4];
	const char *path = argv[5], *body = argv[6];
	g_timeout_ms = strtoull(argv[7], NULL, 10);
	if (port <= 0 || !g_timeout_ms)
		return 2;
	uloop_init();
	g_timeout.cb = timeout_cb;
	uloop_timeout_set(&g_timeout, (int)g_timeout_ms);
	agent_bus_init(0, "127.0.0.1", port, cert, key, ca, "ap1");
	if (!agent_bus_request("POST", path, body, strlen(body), single_cb, NULL)) {
		fprintf(stderr, "enqueue failed\n");
		return 3;
	}
	uloop_run();
	uloop_done();
	return g_rc;
}

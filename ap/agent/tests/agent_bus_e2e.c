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
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <libubox/uloop.h>
#include <json-c/json.h>
#include "agent_bus.h"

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
static int g_failed;
static const char *g_iface = "w2v5";
static const char bssid[6] = {0x02, 0xaa, 0xbb, 0x00, 0x00, 0x10};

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
	if (round == 0) {
		char body[300];
		int blen = snprintf(body, sizeof(body),
			"{\"mac\":\"02:02:bb:00:%02x:%02x\",\"vlan\":100,\"band\":\"2g\",\"iface\":\"%s\",\"authorized\":false,\"new_assoc\":true}",
			(idx >> 8) & 0xff, idx & 0xff, g_iface);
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
	for (int i = 0; i < 6; i++) mpdu[n++] = bssid[i]; /* addr1 = BSSID */
	mpdu[n++] = 0x02; mpdu[n++] = 0x02; mpdu[n++] = 0xbb;
	mpdu[n++] = 0x00; mpdu[n++] = (unsigned char)((idx >> 8) & 0xff);
	mpdu[n++] = (unsigned char)(idx & 0xff);
	for (int i = 0; i < 6; i++) mpdu[n++] = bssid[i]; /* addr3 */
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
		"{\"src\":\"02:02:bb:00:%02x:%02x\",\"dst\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"iface\":\"%s\",\"frame\":\"%s\"}",
		(idx >> 8) & 0xff, idx & 0xff,
		bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5],
		g_iface, frame_hex);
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

int main(int argc, char **argv)
{
	if (argc >= 2 && !strcmp(argv[1], "--storm")) {
		if (argc != 9) {
			fprintf(stderr,
				"usage: %s --storm port cert key ca clients rounds timeout_ms\n",
				argv[0]);
			return 2;
		}
		int port = atoi(argv[2]);
		const char *cert = argv[3], *key = argv[4], *ca = argv[5];
		g_clients = atoi(argv[6]);
		g_rounds = atoi(argv[7]);
		g_timeout_ms = strtoull(argv[8], NULL, 10);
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

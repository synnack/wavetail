/*
 * Non-blocking framed mTLS agent bus client.
 *
 * Wire format matches controller/src/agent_bus.rs:
 *   4-byte big-endian length + JSON object.
 * First frame is Hello {ap, proto}; then multiplexed Request/Response
 * frames with u64 ids. The socket and OpenSSL are driven by uloop_fd;
 * nothing here blocks the agent's event loop.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <json-c/json.h>
#include <libubox/uloop.h>
#include "agent_bus.h"

#define MAX_BUS_CONNS 2
#define BUS_PROTO 1
#define BUS_MAX_FRAME (16 * 1024 * 1024)
#define BUS_MAX_PENDING 512
#define BUS_REQUEST_TIMEOUT_MS 5000ULL
#define BUS_CONNECT_TIMEOUT_MS 5000ULL
#define BUS_RETRY_MS 200
#define BUS_PING_MS 10000
#define BUS_TICK_MS 1000

enum bus_state {
	BUS_CLOSED = 0,
	BUS_CONNECTING,
	BUS_HANDSHAKE,
	BUS_HELLO,
	BUS_READY,
};

struct bus_req {
	uint64_t id;
	char *frame;
	size_t frame_len;
	uint64_t at_ms;
	agent_bus_cb_t cb;
	void *ctx;
	struct bus_req *next;
};

struct bus_conn {
	int idx;
	char host[256];
	int port;
	char cert[256], key[256], ca[256];
	char ap_name[128];
	SSL_CTX *ctx;
	SSL *ssl;
	int fd;
	struct uloop_fd ufd;
	struct uloop_timeout retry_timer;
	struct uloop_timeout tick_timer;
	struct uloop_timeout drive_timer;
	enum bus_state state;
	uint64_t state_at_ms;
	uint64_t last_ping_ms;
	uint64_t next_id;
	uint64_t generation;
	bool in_drive;
	bool drive_scheduled;
	bool reinit_pending;
	char next_host[256];
	int next_port;
	char next_cert[256], next_key[256], next_ca[256];
	char next_ap_name[128];
	struct bus_req *pending_head, *pending_tail;
	struct bus_req *out_head, *out_tail;
	unsigned char *wbuf;
	size_t wlen, woff, wpend;
	bool initialized;
	unsigned char *rbuf;
	size_t rlen, rcap;
};

static struct bus_conn g_bus[MAX_BUS_CONNS];
static int g_bus_n;
static bool g_bus_inited;
static agent_bus_push_cb_t g_push_cb;

static uint64_t bus_now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static const char *bus_json_string(json_object *obj, const char *key)
{
	json_object *v = NULL;
	if (!obj || !json_object_object_get_ex(obj, key, &v) || !v)
		return NULL;
	if (json_object_get_type(v) != json_type_string)
		return NULL;
	return json_object_get_string(v);
}

static void bus_fd_cb(struct uloop_fd *u, unsigned int events);
static void bus_tick_cb(struct uloop_timeout *t);
static void bus_retry_cb(struct uloop_timeout *t);
static void bus_drive(struct bus_conn *c);
static void bus_drive_cb(struct uloop_timeout *t);

static struct bus_conn *bus_conn_for_ufd(struct uloop_fd *u)
{
	for (int i = 0; i < g_bus_n; i++)
		if (&g_bus[i].ufd == u)
			return &g_bus[i];
	return NULL;
}

static void bus_free_req(struct bus_req *r)
{
	if (!r)
		return;
	free(r->frame);
	free(r);
}

static void bus_fail_req(struct bus_req *r, const char *status)
{
	if (!r)
		return;
	if (r->cb)
		r->cb(r->ctx, false, status, NULL, 0);
	free(r->ctx);
	bus_free_req(r);
}

static void bus_fail_list(struct bus_req *r, const char *status)
{
	while (r) {
		struct bus_req *next = r->next;
		r->next = NULL;
		bus_fail_req(r, status);
		r = next;
	}
}

static void bus_set_events(struct bus_conn *c, bool want_read, bool want_write)
{
	if (c->fd < 0 || c->state == BUS_CLOSED) {
		if (c->ufd.registered)
			uloop_fd_delete(&c->ufd);
		return;
	}
	unsigned int mask = 0;
	if (want_read)
		mask |= ULOOP_READ;
	if (want_write)
		mask |= ULOOP_WRITE;
	if (!mask) {
		if (c->ufd.registered)
			uloop_fd_delete(&c->ufd);
		return;
	}
	c->ufd.fd = c->fd;
	c->ufd.cb = bus_fd_cb;
	uloop_fd_add(&c->ufd, mask);
}

static void bus_clear_queues(struct bus_conn *c, const char *status)
{
	struct bus_req *r = c->pending_head;
	c->pending_head = c->pending_tail = NULL;
	while (r) {
		struct bus_req *next = r->next;
		bus_fail_req(r, status);
		r = next;
	}
	r = c->out_head;
	c->out_head = c->out_tail = NULL;
	while (r) {
		struct bus_req *next = r->next;
		bus_fail_req(r, status);
		r = next;
	}
}

static void bus_close(struct bus_conn *c, const char *status)
{
	bool was_active = c->state != BUS_CLOSED;
	if (c->drive_timer.pending)
		uloop_timeout_cancel(&c->drive_timer);
	c->drive_scheduled = false;
	if (c->ufd.registered)
		uloop_fd_delete(&c->ufd);
	if (c->ssl) {
		SSL_free(c->ssl);
		c->ssl = NULL;
	}
	if (c->ctx) {
		SSL_CTX_free(c->ctx);
		c->ctx = NULL;
	}
	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
	free(c->wbuf);
	c->wbuf = NULL;
	c->wlen = c->woff = c->wpend = 0;
	free(c->rbuf);
	c->rbuf = NULL;
	c->rlen = c->rcap = 0;
	c->state = BUS_CLOSED;
	bus_clear_queues(c, status ? status : "disconnected");
	if ((was_active || c->state != BUS_CLOSED) && c->state == BUS_CLOSED &&
	    !c->retry_timer.pending)
		uloop_timeout_set(&c->retry_timer, BUS_RETRY_MS);
}

static SSL_CTX *bus_make_ctx(struct bus_conn *c)
{
	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
	if (!ctx)
		return NULL;
	SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	if (SSL_CTX_load_verify_locations(ctx, c->ca, NULL) != 1 ||
	    SSL_CTX_use_certificate_chain_file(ctx, c->cert) != 1 ||
	    SSL_CTX_use_PrivateKey_file(ctx, c->key, SSL_FILETYPE_PEM) != 1 ||
	    SSL_CTX_check_private_key(ctx) != 1) {
		SSL_CTX_free(ctx);
		return NULL;
	}
	return ctx;
}

static bool bus_want_write(struct bus_conn *c, const void *buf, size_t len)
{
	if (c->woff == c->wlen) {
		free(c->wbuf);
		c->wbuf = NULL;
		c->wlen = c->woff = c->wpend = 0;
	}
	if (!len)
		return true;
	size_t need = c->wlen + len;
	if (need > BUS_MAX_FRAME * 4)
		return false;
	unsigned char *nb = realloc(c->wbuf, need);
	if (!nb)
		return false;
	c->wbuf = nb;
	memcpy(c->wbuf + c->wlen, buf, len);
	c->wlen = need;
	return true;
}

static char *bus_make_hello(const char *ap_name, size_t *out_len)
{
	json_object *o = json_object_new_object();
	if (!o)
		return NULL;
	json_object_object_add(o, "t", json_object_new_string("Hello"));
	json_object_object_add(o, "ap", json_object_new_string(ap_name));
	json_object_object_add(o, "proto", json_object_new_int(BUS_PROTO));
	const char *js = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN);
	if (!js) {
		json_object_put(o);
		return NULL;
	}
	size_t jlen = strlen(js);
	if (jlen > BUS_MAX_FRAME) {
		json_object_put(o);
		return NULL;
	}
	unsigned char *frame = malloc(4 + jlen);
	if (!frame) {
		json_object_put(o);
		return NULL;
	}
	frame[0] = (unsigned char)((jlen >> 24) & 0xff);
	frame[1] = (unsigned char)((jlen >> 16) & 0xff);
	frame[2] = (unsigned char)((jlen >> 8) & 0xff);
	frame[3] = (unsigned char)(jlen & 0xff);
	memcpy(frame + 4, js, jlen);
	json_object_put(o);
	*out_len = 4 + jlen;
	return (char *)frame;
}

static void bus_start_connect(struct bus_conn *c)
{
	if (c->state != BUS_CLOSED)
		return;
	if (c->in_drive) {
		/* A failure callback may request a reconnect while bus_drive is
		 * unwinding; defer to the event loop so we never reenter it. */
		if (!c->retry_timer.pending)
			uloop_timeout_set(&c->retry_timer, 0);
		return;
	}
	if (!c->host[0] || c->port <= 0)
		return;
	struct addrinfo hints = {0}, *res = NULL;
	char port[16];
	snprintf(port, sizeof(port), "%d", c->port);
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(c->host, port, &hints, &res) != 0 || !res)
		return;
	int fd = -1;
	bool immediate_connected = false;
	for (int pass = 0; pass < 2 && fd < 0; pass++) {
		for (struct addrinfo *ai = res; ai && fd < 0; ai = ai->ai_next) {
			if (ai->ai_family != (pass ? AF_INET : AF_INET6))
				continue;
			int sfd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
			if (sfd < 0)
				continue;
			int one = 1;
			setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
			int mss = 1400;
			setsockopt(sfd, IPPROTO_TCP, TCP_MAXSEG, &mss, sizeof(mss));
			int fl = fcntl(sfd, F_GETFL, 0);
			if (fl < 0 || fcntl(sfd, F_SETFL, fl | O_NONBLOCK) < 0) {
				close(sfd);
				continue;
			}
			int rc = connect(sfd, ai->ai_addr, ai->ai_addrlen);
			if (rc == 0) {
				fd = sfd;
				c->fd = fd;
				c->state = BUS_CONNECTING;
				c->state_at_ms = bus_now_ms();
				immediate_connected = true;
				break;
			}
			if (errno == EINPROGRESS || errno == EWOULDBLOCK) {
				fd = sfd;
				c->fd = fd;
				c->state = BUS_CONNECTING;
				c->state_at_ms = bus_now_ms();
				break;
			}
			close(sfd);
		}
	}
	freeaddrinfo(res);
	if (fd < 0)
		return;
	if (immediate_connected && !c->in_drive)
		bus_drive(c);
	else
		bus_set_events(c, false, true);
}

static void bus_start_handshake(struct bus_conn *c)
{
	if (c->state != BUS_CONNECTING || c->fd < 0)
		return;
	int soerr = 0;
	socklen_t sl = sizeof(soerr);
	if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0 || soerr) {
		bus_close(c, "connect failed");
		return;
	}
	c->ctx = bus_make_ctx(c);
	if (!c->ctx) {
		bus_close(c, "tls context failed");
		return;
	}
	c->ssl = SSL_new(c->ctx);
	if (!c->ssl) {
		bus_close(c, "tls alloc failed");
		return;
	}
	SSL_set_fd(c->ssl, c->fd);
	SSL_set_mode(c->ssl, SSL_MODE_ENABLE_PARTIAL_WRITE |
			      SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	struct in_addr v4;
	struct in6_addr v6;
	if (inet_pton(AF_INET, c->host, &v4) == 1 ||
	    inet_pton(AF_INET6, c->host, &v6) == 1) {
		/* SNI is optional for IP literals; OpenSSL may reject it. */
		(void)SSL_set_tlsext_host_name(c->ssl, c->host);
		X509_VERIFY_PARAM *param = SSL_get0_param(c->ssl);
		if (X509_VERIFY_PARAM_set1_ip_asc(param, c->host) != 1) {
			bus_close(c, "ip verify setup failed");
			return;
		}
	} else {
		if (SSL_set_tlsext_host_name(c->ssl, c->host) != 1) {
			bus_close(c, "sni failed");
			return;
		}
		if (SSL_set1_host(c->ssl, c->host) != 1) {
			bus_close(c, "host verify setup failed");
			return;
		}
	}
	c->state = BUS_HANDSHAKE;
	c->state_at_ms = bus_now_ms();
	bus_drive(c);
}

static void bus_send_hello(struct bus_conn *c)
{
	size_t hlen = 0;
	char *hello = bus_make_hello(c->ap_name, &hlen);
	if (!hello) {
		bus_close(c, "hello alloc failed");
		return;
	}
	bool ok = bus_want_write(c, hello, hlen);
	free(hello);
	if (!ok) {
		bus_close(c, "hello queue failed");
		return;
	}
	c->state = BUS_HELLO;
	c->state_at_ms = bus_now_ms();
}

static void bus_append_outstanding(struct bus_conn *c, struct bus_req *r)
{
	if (!c->out_head)
		c->out_head = c->out_tail = r;
	else {
		c->out_tail->next = r;
		c->out_tail = r;
	}
}

static void bus_move_pending(struct bus_conn *c)
{
	struct bus_req *r = c->pending_head;
	c->pending_head = c->pending_tail = NULL;
	while (r) {
		struct bus_req *next = r->next;
		r->next = NULL;
		if (!bus_want_write(c, r->frame, r->frame_len)) {
			bus_fail_req(r, "write queue full");
		} else {
			bus_append_outstanding(c, r);
		}
		r = next;
	}
}

static struct bus_req *bus_take_outstanding(struct bus_conn *c, uint64_t id)
{
	struct bus_req *prev = NULL, *r = c->out_head;
	while (r) {
		if (r->id == id) {
			if (prev)
				prev->next = r->next;
			else
				c->out_head = r->next;
			if (c->out_tail == r)
				c->out_tail = prev;
			r->next = NULL;
			return r;
		}
		prev = r;
		r = r->next;
	}
	return NULL;
}

void agent_bus_set_push_handler(agent_bus_push_cb_t cb)
{
	g_push_cb = cb;
}

static void bus_send_push_ack(struct bus_conn *c, uint64_t id, const char *status)
{
	char payload[128];
	int n = snprintf(payload, sizeof(payload),
			 "{\"t\":\"Response\",\"id\":%llu,\"status\":\"%s\",\"body\":[]}",
			 (unsigned long long)id, status ? status : "200 OK");
	if (n <= 0 || n >= (int)sizeof(payload))
		return;
	unsigned char frame[4 + 128];
	if (n > 128)
		return;
	frame[0] = (unsigned char)((n >> 24) & 0xff);
	frame[1] = (unsigned char)((n >> 16) & 0xff);
	frame[2] = (unsigned char)((n >> 8) & 0xff);
	frame[3] = (unsigned char)(n & 0xff);
	memcpy(frame + 4, payload, (size_t)n);
	if (bus_want_write(c, frame, (size_t)n + 4))
		bus_drive(c);
}

static void bus_handle_frame(struct bus_conn *c, const char *json, size_t len)
{
	char *s = malloc(len + 1);
	if (!s)
		return;
	memcpy(s, json, len);
	s[len] = 0;
	json_object *root = json_tokener_parse(s);
	free(s);
	if (!root)
		return;
	const char *t = bus_json_string(root, "t");
	if (t && !strcmp(t, "Hello")) {
		json_object *po = NULL;
		int proto = 0;
		if (json_object_object_get_ex(root, "proto", &po) && po)
			proto = json_object_get_int(po);
		if (c->state == BUS_HELLO && proto == BUS_PROTO) {
			c->state = BUS_READY;
			c->state_at_ms = bus_now_ms();
			c->last_ping_ms = c->state_at_ms;
			bus_move_pending(c);
		} else if (proto != BUS_PROTO) {
			json_object_put(root);
			bus_close(c, "protocol mismatch");
			return;
		}
		json_object_put(root);
		return;
	}
	if (t && !strcmp(t, "Response")) {
		json_object *io = NULL, *bo = NULL;
		uint64_t id = 0;
		if (json_object_object_get_ex(root, "id", &io) && io)
			id = (uint64_t)json_object_get_int64(io);
		const char *status = bus_json_string(root, "status");
		char *body = NULL;
		size_t blen = 0;
		if (json_object_object_get_ex(root, "body", &bo) && bo &&
		    json_object_get_type(bo) == json_type_array) {
			blen = json_object_array_length(bo);
			body = malloc(blen + 1);
			if (body) {
				for (size_t i = 0; i < blen; i++) {
					json_object *e = json_object_array_get_idx(bo, i);
					int v = e ? json_object_get_int(e) : -1;
					if (v < 0 || v > 255) {
						free(body);
						body = NULL;
						blen = 0;
						break;
					}
					body[i] = (char)v;
				}
				if (body)
					body[blen] = 0;
			} else {
				blen = 0;
			}
		}
		struct bus_req *r = bus_take_outstanding(c, id);
		if (r) {
			bool ok = status && !strncmp(status, "200", 3) &&
				  (status[3] == '\0' || status[3] == ' ');
			if (r->cb)
				r->cb(r->ctx, ok, status ? status : "error",
				       body, blen);
			free(r->ctx);
			bus_free_req(r);
		}
		free(body);
		json_object_put(root);
		return;
	}
	if (t && !strcmp(t, "Push")) {
		json_object *io = NULL, *bo = NULL;
		uint64_t id = 0;
		if (json_object_object_get_ex(root, "id", &io) && io)
			id = (uint64_t)json_object_get_int64(io);
		const char *path = bus_json_string(root, "path");
		char *body = NULL;
		size_t blen = 0;
		if (json_object_object_get_ex(root, "body", &bo) && bo &&
		    json_object_get_type(bo) == json_type_array) {
			blen = json_object_array_length(bo);
			body = malloc(blen + 1);
			if (body) {
				for (size_t i = 0; i < blen; i++) {
					json_object *e = json_object_array_get_idx(bo, i);
					int v = e ? json_object_get_int(e) : -1;
					if (v < 0 || v > 255) {
						free(body);
						body = NULL;
						blen = 0;
						break;
					}
					body[i] = (char)v;
				}
				if (body)
					body[blen] = 0;
			} else {
				blen = 0;
			}
		}
		bool handled = false;
		if (g_push_cb && path && body)
			handled = g_push_cb(path, body, blen);
		free(body);
		bus_send_push_ack(c, id, handled ? "200 OK" : "404 Not Found");
		json_object_put(root);
		return;
	}
	json_object_put(root);
}

static void bus_consume_frames(struct bus_conn *c)
{
	uint64_t gen = c->generation;
	size_t off = 0;
	while (c->rlen - off >= 4) {
		size_t flen = (size_t)c->rbuf[off] << 24 |
			      (size_t)c->rbuf[off + 1] << 16 |
			      (size_t)c->rbuf[off + 2] << 8 |
			      (size_t)c->rbuf[off + 3];
		if (flen > BUS_MAX_FRAME) {
			bus_close(c, "frame too large");
			return;
		}
		if (c->rlen - off < 4 + flen)
			break;
		bus_handle_frame(c, (const char *)c->rbuf + off + 4, flen);
		if (c->state == BUS_CLOSED || c->generation != gen)
			return;
		off += 4 + flen;
	}
	if (off) {
		memmove(c->rbuf, c->rbuf + off, c->rlen - off);
		c->rlen -= off;
	}
}

static void bus_drive(struct bus_conn *c)
{
	if (c->in_drive)
		return;
	if (c->state == BUS_CLOSED) {
		bus_start_connect(c);
		return;
	}
	c->in_drive = true;
	bool want_read = false, want_write = false;
	for (;;) {
		bool progress = false;
		if (c->state == BUS_CONNECTING) {
			bus_start_handshake(c);
			if (c->state == BUS_CLOSED || c->state == BUS_CONNECTING) {
				want_write = true;
				break;
			}
			progress = true;
		}
		if (c->state == BUS_HANDSHAKE) {
			int r = SSL_connect(c->ssl);
			if (r <= 0) {
				int err = SSL_get_error(c->ssl, r);
				if (err == SSL_ERROR_WANT_READ)
					want_read = true;
				else if (err == SSL_ERROR_WANT_WRITE)
					want_write = true;
				else {
					bus_close(c, "tls handshake failed");
					break;
				}
			} else {
				bus_send_hello(c);
				if (c->state == BUS_CLOSED)
					break;
				want_write = true;
				progress = true;
			}
		}
		if (c->state == BUS_HELLO || c->state == BUS_READY) {
			while (c->woff < c->wlen) {
				size_t avail = c->wlen - c->woff;
				size_t want = c->wpend ? c->wpend : avail;
				if (want > avail)
					want = avail;
				int n = SSL_write(c->ssl, c->wbuf + c->woff,
						  (int)want);
				if (n > 0) {
					c->woff += (size_t)n;
					c->wpend = 0;
					progress = true;
					continue;
				}
				int err = SSL_get_error(c->ssl, n);
				if (err == SSL_ERROR_WANT_READ) {
					if (!c->wpend)
						c->wpend = want;
					want_read = true;
					break;
				}
				if (err == SSL_ERROR_WANT_WRITE) {
					if (!c->wpend)
						c->wpend = want;
					want_write = true;
					break;
				}
				bus_close(c, "tls write failed");
				break;
			}
			if (c->state == BUS_CLOSED)
				break;
			if (c->woff == c->wlen) {
				free(c->wbuf);
				c->wbuf = NULL;
				c->wlen = c->woff = c->wpend = 0;
			}
			for (;;) {
				if (c->rcap - c->rlen < 4096) {
					size_t maxcap = BUS_MAX_FRAME + 4 + 4096;
					size_t ncap = c->rcap ? c->rcap * 2 : 8192;
					if (ncap > maxcap)
						ncap = maxcap;
					if (ncap <= c->rcap) {
						bus_close(c, "frame buffer full");
						break;
					}
					unsigned char *nb = realloc(c->rbuf, ncap);
					if (!nb) {
						bus_close(c, "oom");
						break;
					}
					c->rbuf = nb;
					c->rcap = ncap;
				}
				int n = SSL_read(c->ssl, c->rbuf + c->rlen,
						 (int)(c->rcap - c->rlen));
				if (n > 0) {
					c->rlen += (size_t)n;
					bus_consume_frames(c);
					if (c->state == BUS_CLOSED)
						break;
					progress = true;
					continue;
				}
				int err = SSL_get_error(c->ssl, n);
				if (err == SSL_ERROR_WANT_READ) {
					want_read = true;
					break;
				}
				if (err == SSL_ERROR_WANT_WRITE) {
					want_write = true;
					break;
				}
				bus_close(c, "tls read failed");
				break;
			}
			if (c->state == BUS_CLOSED)
				break;
			if (c->state == BUS_READY && c->pending_head) {
				bus_move_pending(c);
				progress = true;
			}
			if (c->woff < c->wlen) {
				want_write = true;
				progress = true;
			}
		}
		if (!progress)
			break;
		want_read = false;
		want_write = false;
		if (c->state == BUS_HELLO || c->state == BUS_READY) {
			if (c->woff < c->wlen)
				want_write = true;
			if (c->state == BUS_READY || c->state == BUS_HELLO)
				want_read = true;
		}
	}
	if (c->state != BUS_CLOSED) {
		if (c->state == BUS_CONNECTING) {
			want_read = false;
			want_write = true;
		} else if (c->state == BUS_HELLO || c->state == BUS_READY) {
			want_read = true;
			want_write = c->woff < c->wlen;
		} else if (c->state == BUS_HANDSHAKE) {
			if (!want_read && !want_write)
				want_read = true;
		}
	}
	c->in_drive = false;
	if (c->state != BUS_CLOSED)
		bus_set_events(c, want_read, want_write);
	if (c->reinit_pending) {
		char host[256], cert[256], key[256], ca[256], ap_name[128];
		int port = c->next_port;
		memcpy(host, c->next_host, sizeof(host));
		memcpy(cert, c->next_cert, sizeof(cert));
		memcpy(key, c->next_key, sizeof(key));
		memcpy(ca, c->next_ca, sizeof(ca));
		memcpy(ap_name, c->next_ap_name, sizeof(ap_name));
		c->reinit_pending = false;
		agent_bus_init(c->idx, host, port, cert, key, ca, ap_name);
	}
}

static void bus_fd_cb(struct uloop_fd *u, unsigned int events)
{
	(void)events;
	struct bus_conn *c = bus_conn_for_ufd(u);
	if (!c)
		return;
	bus_drive(c);
}

static void bus_drive_cb(struct uloop_timeout *t)
{
	for (int i = 0; i < g_bus_n; i++) {
		struct bus_conn *c = &g_bus[i];
		if (&c->drive_timer != t)
			continue;
		c->drive_scheduled = false;
		bus_drive(c);
		return;
	}
}

static void bus_retry_cb(struct uloop_timeout *t)
{
	for (int i = 0; i < g_bus_n; i++) {
		if (&g_bus[i].retry_timer == t) {
			if (g_bus[i].state == BUS_CLOSED)
				bus_start_connect(&g_bus[i]);
			return;
		}
	}
}

static void bus_tick_cb(struct uloop_timeout *t)
{
	uint64_t now = bus_now_ms();
	for (int i = 0; i < g_bus_n; i++) {
		struct bus_conn *c = &g_bus[i];
		if (&c->tick_timer != t)
			continue;
		if (c->state == BUS_CONNECTING || c->state == BUS_HANDSHAKE ||
		    c->state == BUS_HELLO) {
			if (now - c->state_at_ms > BUS_CONNECT_TIMEOUT_MS)
				bus_close(c, "connect timeout");
		} else if (c->state == BUS_CLOSED) {
			if (!c->retry_timer.pending)
				bus_start_connect(c);
		} else if (c->state == BUS_READY) {
			if (now - c->last_ping_ms >= BUS_PING_MS) {
				c->last_ping_ms = now;
				unsigned char ping[20];
				int n = snprintf((char *)ping, sizeof(ping),
						 "{\"t\":\"BusPing\"}");
				unsigned char frame[4 + 20];
				frame[0] = (unsigned char)((n >> 24) & 0xff);
				frame[1] = (unsigned char)((n >> 16) & 0xff);
				frame[2] = (unsigned char)((n >> 8) & 0xff);
				frame[3] = (unsigned char)(n & 0xff);
				memcpy(frame + 4, ping, (size_t)n);
				if (!bus_want_write(c, frame, (size_t)n + 4))
					bus_close(c, "ping queue failed");
				else
					bus_drive(c);
			}
		}
		/* Expire stale requests; detach first so callbacks cannot
		 * invalidate iteration pointers. */
		struct bus_req *expired = NULL, *expired_tail = NULL;
		struct bus_req *prev = NULL, *pr = c->pending_head;
		while (pr) {
			struct bus_req *next = pr->next;
			if (now - pr->at_ms > BUS_REQUEST_TIMEOUT_MS) {
				if (prev)
					prev->next = next;
				else
					c->pending_head = next;
				if (c->pending_tail == pr)
					c->pending_tail = prev;
				pr->next = NULL;
				if (!expired)
					expired = expired_tail = pr;
				else {
					expired_tail->next = pr;
					expired_tail = pr;
				}
				pr = next;
				continue;
			}
			prev = pr;
			pr = next;
		}
		prev = NULL;
		struct bus_req *r = c->out_head;
		while (r) {
			struct bus_req *next = r->next;
			if (now - r->at_ms > BUS_REQUEST_TIMEOUT_MS) {
				if (prev)
					prev->next = next;
				else
					c->out_head = next;
				if (c->out_tail == r)
					c->out_tail = prev;
				r->next = NULL;
				if (!expired)
					expired = expired_tail = r;
				else {
					expired_tail->next = r;
					expired_tail = r;
				}
				r = next;
				continue;
			}
			prev = r;
			r = next;
		}
		while (expired) {
			struct bus_req *next = expired->next;
			expired->next = NULL;
			bus_fail_req(expired, "timeout");
			expired = next;
		}
	}
	uloop_timeout_set(t, BUS_TICK_MS);
}

static void bus_cert_cn(const char *cert_path, char *out, size_t outlen)
{
	FILE *f = fopen(cert_path, "r");
	if (!f)
		return;
	X509 *x = PEM_read_X509(f, NULL, NULL, NULL);
	fclose(f);
	if (!x)
		return;
	X509_NAME *name = X509_get_subject_name(x);
	if (name) {
		char cn[256];
		int n = X509_NAME_get_text_by_NID(name, NID_commonName, cn, sizeof(cn));
		if (n > 0 && (size_t)n < outlen) {
			memcpy(out, cn, (size_t)n);
			out[n] = 0;
		}
	}
	X509_free(x);
}

void agent_bus_init(int idx, const char *host, int port,
		    const char *cert, const char *key, const char *ca,
		    const char *ap_name)
{
	if (!g_bus_inited) {
		for (int i = 0; i < MAX_BUS_CONNS; i++)
			g_bus[i].fd = -1;
		g_bus_inited = true;
	}
	if (idx < 0 || idx >= MAX_BUS_CONNS)
		return;
	if (idx >= g_bus_n)
		g_bus_n = idx + 1;
	struct bus_conn *c = &g_bus[idx];
	if (c->initialized && c->in_drive) {
		/* Reinitializing from inside a frame/push callback must not free
		 * buffers or SSL state still in use by the outer bus_drive. */
		snprintf(c->next_host, sizeof(c->next_host), "%s", host ? host : "");
		c->next_port = port;
		snprintf(c->next_cert, sizeof(c->next_cert), "%s", cert ? cert : "");
		snprintf(c->next_key, sizeof(c->next_key), "%s", key ? key : "");
		snprintf(c->next_ca, sizeof(c->next_ca), "%s", ca ? ca : "");
		snprintf(c->next_ap_name, sizeof(c->next_ap_name), "%s", ap_name ? ap_name : "");
		c->reinit_pending = true;
		return;
	}
	struct bus_req *old_pending = NULL, *old_out = NULL;
	if (c->initialized) {
		old_pending = c->pending_head;
		old_out = c->out_head;
		c->pending_head = c->pending_tail = NULL;
		c->out_head = c->out_tail = NULL;
		uloop_timeout_cancel(&c->tick_timer);
		uloop_timeout_cancel(&c->retry_timer);
		uloop_timeout_cancel(&c->drive_timer);
		if (c->ufd.registered)
			uloop_fd_delete(&c->ufd);
		if (c->ssl)
			SSL_free(c->ssl);
		if (c->ctx)
			SSL_CTX_free(c->ctx);
		if (c->fd >= 0)
			close(c->fd);
		free(c->wbuf);
		free(c->rbuf);
	}
	uint64_t generation = c->generation + 1;
	memset(c, 0, sizeof(*c));
	c->idx = idx;
	c->fd = -1;
	c->state = BUS_CLOSED;
	c->generation = generation;
	snprintf(c->host, sizeof(c->host), "%s", host ? host : "");
	c->port = port;
	snprintf(c->cert, sizeof(c->cert), "%s", cert ? cert : "");
	snprintf(c->key, sizeof(c->key), "%s", key ? key : "");
	snprintf(c->ca, sizeof(c->ca), "%s", ca ? ca : "");
	snprintf(c->ap_name, sizeof(c->ap_name), "%s", ap_name ? ap_name : "");
	bus_cert_cn(c->cert, c->ap_name, sizeof(c->ap_name));
	c->retry_timer.cb = bus_retry_cb;
	c->tick_timer.cb = bus_tick_cb;
	c->drive_timer.cb = bus_drive_cb;
	c->initialized = true;
	uloop_timeout_set(&c->tick_timer, BUS_TICK_MS);
	bus_start_connect(c);
	if (old_pending || old_out) {
		bus_fail_list(old_pending, "reinitialized");
		bus_fail_list(old_out, "reinitialized");
	}
}

bool agent_bus_ready(void)
{
	for (int i = 0; i < g_bus_n; i++)
		if (g_bus[i].initialized && g_bus[i].state == BUS_READY)
			return true;
	return false;
}

bool agent_bus_ready_to(int idx)
{
	return idx >= 0 && idx < g_bus_n &&
	       g_bus[idx].initialized && g_bus[idx].state == BUS_READY;
}

static char *bus_build_request(uint64_t id, const char *method,
			       const char *path, const char *body,
			       size_t body_len, size_t *out_len)
{
	if (!method || !path || body_len > (SIZE_MAX - 256) / 4)
		return NULL;
	for (const char *p = method; *p; p++)
		if ((unsigned char)*p < 0x20 || *p == '"' || *p == '\\')
			return NULL;
	for (const char *p = path; *p; p++)
		if ((unsigned char)*p < 0x20 || *p == '"' || *p == '\\')
			return NULL;
	size_t cap = strlen(method) + strlen(path) + 128 + body_len * 4 + 4;
	char *out = malloc(cap);
	if (!out)
		return NULL;
	int n = snprintf(out, cap,
			 "{\"t\":\"Request\",\"id\":%llu,\"method\":\"%s\",\"path\":\"%s\",\"body\":[",
			 (unsigned long long)id, method, path);
	if (n < 0 || (size_t)n >= cap) {
		free(out);
		return NULL;
	}
	size_t pos = (size_t)n;
	for (size_t i = 0; i < body_len; i++) {
		unsigned int v = (unsigned char)body[i];
		if (i)
			out[pos++] = ',';
		if (v >= 100) {
			out[pos++] = (char)('0' + v / 100);
			out[pos++] = (char)('0' + (v / 10) % 10);
			out[pos++] = (char)('0' + v % 10);
		} else if (v >= 10) {
			out[pos++] = (char)('0' + v / 10);
			out[pos++] = (char)('0' + v % 10);
		} else {
			out[pos++] = (char)('0' + v);
		}
	}
	if (pos + 3 >= cap) {
		free(out);
		return NULL;
	}
	out[pos++] = ']';
	out[pos++] = '}';
	out[pos] = 0;
	*out_len = pos;
	return out;
}

static bool bus_enqueue(struct bus_conn *c, const char *method,
			const char *path, const char *body, size_t body_len,
			agent_bus_cb_t cb, void *ctx)
{
	struct bus_req *r = calloc(1, sizeof(*r));
	if (!r) {
		free(ctx);
		return false;
	}
	r->id = ++c->next_id;
	r->at_ms = bus_now_ms();
	r->cb = cb;
	r->ctx = ctx;
	size_t flen = 0;
	char *payload = bus_build_request(r->id, method, path, body, body_len, &flen);
	if (!payload) {
		bus_free_req(r);
		free(ctx);
		return false;
	}
	r->frame = malloc(4 + flen);
	if (!r->frame || 4 + flen > BUS_MAX_FRAME) {
		free(payload);
		bus_free_req(r);
		free(ctx);
		return false;
	}
	r->frame[0] = (unsigned char)((flen >> 24) & 0xff);
	r->frame[1] = (unsigned char)((flen >> 16) & 0xff);
	r->frame[2] = (unsigned char)((flen >> 8) & 0xff);
	r->frame[3] = (unsigned char)(flen & 0xff);
	memcpy(r->frame + 4, payload, flen);
	free(payload);
	r->frame_len = 4 + flen;
	if (c->state == BUS_READY) {
		if (!bus_want_write(c, r->frame, r->frame_len)) {
			bus_free_req(r);
			free(ctx);
			return false;
		}
		bus_append_outstanding(c, r);
		/* Coalesce bursts queued in one event-loop turn into a single
		 * SSL_write; the 0 ms timer fires on the next uloop iteration. */
		if (!c->drive_scheduled && !c->in_drive) {
			c->drive_scheduled = true;
			uloop_timeout_set(&c->drive_timer, 0);
		}
	} else {
		int n = 0;
		for (struct bus_req *q = c->pending_head; q; q = q->next)
			n++;
		if (n >= BUS_MAX_PENDING) {
			bus_free_req(r);
			free(ctx);
			return false;
		}
		if (!c->pending_head)
			c->pending_head = c->pending_tail = r;
		else {
			c->pending_tail->next = r;
			c->pending_tail = r;
		}
	}
	return true;
}

bool agent_bus_request_to(int idx, const char *method, const char *path,
			  const char *body, size_t body_len,
			  agent_bus_cb_t cb, void *ctx)
{
	if (!method || !path || idx < 0 || idx >= g_bus_n ||
	    !g_bus[idx].initialized) {
		free(ctx);
		return false;
	}
	struct bus_conn *c = &g_bus[idx];
	if (c->state == BUS_CLOSED)
		bus_start_connect(c);
	return bus_enqueue(c, method, path, body, body_len, cb, ctx);
}

bool agent_bus_request(const char *method, const char *path,
		       const char *body, size_t body_len,
		       agent_bus_cb_t cb, void *ctx)
{
	if (!method || !path || !g_bus_n) {
		free(ctx);
		return false;
	}
	struct bus_conn *c = NULL;
	for (int i = 0; i < g_bus_n; i++) {
		if (g_bus[i].initialized && g_bus[i].state == BUS_READY) {
			c = &g_bus[i];
			break;
		}
	}
	if (!c) {
		for (int i = 0; i < g_bus_n; i++) {
			if (g_bus[i].initialized && g_bus[i].state != BUS_CLOSED) {
				c = &g_bus[i];
				break;
			}
		}
	}
	if (!c) {
		for (int i = 0; i < g_bus_n; i++) {
			if (g_bus[i].initialized) {
				c = &g_bus[i];
				bus_start_connect(c);
				break;
			}
		}
	}
	if (!c) {
		free(ctx);
		return false;
	}
	return bus_enqueue(c, method, path, body, body_len, cb, ctx);
}
